// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"fmt"
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/radumarias/pqcscope/internal/finding"
	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

type javaVar struct {
	kind string
	rec  int
}

type javaAnalyzer struct {
	*collector
	strs map[string]string
	ints map[string]int
	vars map[string]javaVar
}

// AnalyzeJava runs the tree-sitter Java detector over one file. It covers
// JCA getInstance calls (MessageDigest, Cipher, Signature, KeyAgreement, KEM,
// KeyFactory, KeyPairGenerator, KeyGenerator, Mac, SecretKeyFactory, ...),
// algorithm names held in literals, same-file constants and simple string
// variables, initialize/init key sizes, ECGenParameterSpec /
// NamedParameterSpec / ECNamedCurveTable curves and RSAKeyGenParameterSpec
// sizes, and TLS named groups (setNamedGroups, jdk.tls.namedGroups).
// Classification reuses the eleven catalog classifiers of
// internal/scan/java. Hardcoded keys, key specs, JWT constants and digest
// helpers stay with the lexer/regex fallback (javadetect.Analyze);
// the scanner merges both (see scan.mergeJava).
func AnalyzeJava(path string, src []byte) []finding.Finding {
	tree, ms, err := run(javaGrammar, src)
	if err != nil {
		return nil
	}
	defer tree.Close()
	a := &javaAnalyzer{
		collector: newCollector(path, cat.Language, src),
		strs:      map[string]string{},
		ints:      map[string]int{},
		vars:      map[string]javaVar{},
	}
	for _, m := range ms {
		var name, value sitter.Node
		var ok1, ok2 bool
		if has(m, "decl") {
			name, ok1 = m.node("vname")
			value, ok2 = m.node("vvalue")
		} else if has(m, "assign") {
			name, ok1 = m.node("aname")
			value, ok2 = m.node("avalue")
		}
		if ok1 && ok2 {
			if s, ok := a.evalString(value); ok {
				a.strs[a.text(name)] = s
			} else if n, ok := a.evalInt(value); ok {
				a.ints[a.text(name)] = n
			}
		}
	}
	for _, m := range ms {
		switch {
		case has(m, "call"):
			a.handleCall(m.caps["call"], m.caps["mname"], m.caps["args"])
		case has(m, "new"):
			a.handleNew(m.caps["ctype"], m.caps["cargs"])
		}
	}
	return a.findings()
}

func (a *javaAnalyzer) evalString(n sitter.Node) (string, bool) {
	switch n.Kind() {
	case "string_literal":
		var b strings.Builder
		for _, ch := range namedChildren(n) {
			switch ch.Kind() {
			case "string_fragment", "multiline_string_fragment":
				b.WriteString(a.text(ch))
			case "escape_sequence":
				if v, err := strconv.Unquote(`"` + a.text(ch) + `"`); err == nil {
					b.WriteString(v)
				} else {
					b.WriteString(a.text(ch))
				}
			default:
				return "", false
			}
		}
		return b.String(), true
	case "binary_expression":
		op := n.ChildByFieldName("operator")
		l, ok1 := field(n, "left")
		r, ok2 := field(n, "right")
		if op == nil || a.text(*op) != "+" || !ok1 || !ok2 {
			return "", false
		}
		ls, ok := a.evalString(l)
		if !ok {
			return "", false
		}
		rs, ok := a.evalString(r)
		if !ok {
			return "", false
		}
		return ls + rs, true
	case "parenthesized_expression":
		if ch := namedChildren(n); len(ch) == 1 {
			return a.evalString(ch[0])
		}
	case "identifier":
		v, ok := a.strs[a.text(n)]
		return v, ok
	case "field_access":
		path := strings.Join(strings.Fields(a.text(n)), "")
		if v, ok := cat.DigestConstant(path); ok {
			return v, true
		}
		if f, ok := field(n, "field"); ok {
			v, ok := a.strs[a.text(f)]
			return v, ok
		}
	}
	return "", false
}

func (a *javaAnalyzer) evalInt(n sitter.Node) (int, bool) {
	switch n.Kind() {
	case "decimal_integer_literal", "hex_integer_literal", "octal_integer_literal", "binary_integer_literal":
		s := strings.ReplaceAll(strings.TrimRight(a.text(n), "lL"), "_", "")
		if x, err := strconv.ParseInt(s, 0, 32); err == nil {
			return int(x), true
		}
	case "identifier":
		x, ok := a.ints[a.text(n)]
		return x, ok
	case "field_access":
		if f, ok := field(n, "field"); ok {
			x, ok := a.ints[a.text(f)]
			return x, ok
		}
	case "parenthesized_expression":
		if ch := namedChildren(n); len(ch) == 1 {
			return a.evalInt(ch[0])
		}
	}
	return 0, false
}

// lastName returns the simple name of an identifier, field_access or
// (scoped) type identifier.
func (a *javaAnalyzer) lastName(n sitter.Node) string {
	t := a.text(n)
	if i := strings.LastIndex(t, "."); i >= 0 {
		t = t[i+1:]
	}
	if i := strings.IndexByte(t, '<'); i >= 0 {
		t = t[:i]
	}
	return strings.TrimSpace(t)
}

func (a *javaAnalyzer) handleCall(call, name, args sitter.Node) {
	m := a.text(name)
	obj, hasObj := field(call, "object")
	argv := namedChildren(args)
	switch m {
	case "getInstance":
		if !hasObj {
			return
		}
		recv := a.lastName(obj)
		kind, ok := cat.ReceiverKind(recv)
		if !ok || len(argv) == 0 {
			return
		}
		alg, ok := a.evalString(argv[0])
		if !ok {
			return
		}
		c, got, hidden := cat.ClassifyForKind(kind, alg)
		if !got {
			return
		}
		rule := cat.RuleForKind(kind)
		idx := a.add(rule, cat.RuleTitle(rule), recv+".getInstance", "JCA", c, name)
		if hidden {
			a.recs[idx].hidden = true
		}
		// Variable tracking: `KeyPairGenerator kpg = KeyPairGenerator.getInstance(...)`.
		if p, ok := parent(call); ok {
			switch p.Kind() {
			case "variable_declarator":
				if n, ok := field(p, "name"); ok {
					a.vars[a.text(n)] = javaVar{kind: kind, rec: idx}
				}
			case "assignment_expression":
				if l, ok := field(p, "left"); ok && l.Kind() == "identifier" {
					a.vars[a.text(l)] = javaVar{kind: kind, rec: idx}
				}
			case "method_invocation":
				// Chained: getInstance("RSA").initialize(1024).
				if o, ok := field(p, "object"); ok && o.StartByte() == call.StartByte() && o.EndByte() == call.EndByte() {
					pn, _ := field(p, "name")
					pa, _ := field(p, "arguments")
					if n := a.text(pn); n == "initialize" || n == "init" {
						a.handleInit(pa, javaVar{kind: kind, rec: idx})
					}
				}
			}
		}
	case "initialize", "init":
		if !hasObj || obj.Kind() != "identifier" {
			return
		}
		if v, ok := a.vars[a.text(obj)]; ok {
			a.handleInit(args, v)
		}
	case "setNamedGroups":
		a.tlsGroups(args)
	case "setProperty":
		if len(argv) >= 2 {
			if k, ok := a.evalString(argv[0]); ok && k == "jdk.tls.namedGroups" {
				a.tlsGroups(args)
			}
		}
	case "getParameterSpec":
		if hasObj && a.lastName(obj) == "ECNamedCurveTable" && len(argv) > 0 {
			a.curveSpec(argv[0], "ECNamedCurveTable.getParameterSpec", name)
		}
	}
}

// tlsGroups reads curve names passed to SSLParameters.setNamedGroups or the
// jdk.tls.namedGroups system property.
func (a *javaAnalyzer) tlsGroups(args sitter.Node) {
	walkNamed(args, func(n sitter.Node) {
		if n.Kind() != "string_literal" {
			return
		}
		v, ok := a.evalString(n)
		if !ok || v == "jdk.tls.namedGroups" {
			return
		}
		for _, g := range strings.Split(v, ",") {
			g = strings.TrimSpace(g)
			if g == "" {
				continue
			}
			if strings.Contains(strings.ToLower(g), "mlkem") {
				a.add("java-ec-curve", cat.RuleTitle("java-ec-curve"), "TLS named group", "JSSE",
					cat.Acceptable(g, "kem", cat.OIDFor("ML-KEM-768"), "hybrid post-quantum TLS key exchange group."), n)
				continue
			}
			if cn, ok := cat.NormalizeCurve(g); ok {
				a.add("java-ec-curve", cat.RuleTitle("java-ec-curve"), "TLS named group", "JSSE", cat.ClassifyCurve(cn), n)
			}
		}
	})
}

func (a *javaAnalyzer) handleInit(args sitter.Node, v javaVar) {
	if v.kind != "kpg" && v.kind != "keygen" {
		return
	}
	argv := namedChildren(args)
	if len(argv) == 0 {
		return
	}
	bits, ok := a.evalInt(argv[0])
	if !ok || bits <= 0 {
		return
	}
	r := a.recs[v.rec]
	nc := cat.KeySizeClass(r.cls, v.kind, bits)
	if nc.Algorithm == r.cls.Algorithm && nc.Category == r.cls.Category && nc.Reason == r.cls.Reason {
		return
	}
	r.cls = nc
	r.hidden = false
	r.note = fmt.Sprintf("Key size %d bits is set at line %d.", bits, lineOf(args))
}

func (a *javaAnalyzer) curveSpec(arg sitter.Node, api string, at sitter.Node) {
	nameVal, ok := a.evalString(arg)
	if !ok {
		return
	}
	cn, ok := cat.NormalizeCurve(nameVal)
	if !ok {
		return
	}
	idx := a.add("java-ec-curve", cat.RuleTitle("java-ec-curve"), api, "JCA", cat.ClassifyCurve(cn), at)
	if nameVal != cn {
		a.recs[idx].note = fmt.Sprintf("Source curve name: %q.", nameVal)
	}
}

func (a *javaAnalyzer) handleNew(typ, args sitter.Node) {
	t := a.lastName(typ)
	argv := namedChildren(args)
	if len(argv) == 0 {
		return
	}
	switch t {
	case "ECGenParameterSpec", "NamedParameterSpec":
		a.curveSpec(argv[0], "new "+t, typ)
	case "RSAKeyGenParameterSpec":
		bits, ok := a.evalInt(argv[0])
		if !ok {
			return
		}
		base, _ := cat.ClassifyAsymKey("RSA")
		a.add("java-rsa-keysize", cat.RuleTitle("java-rsa-keysize"), "new RSAKeyGenParameterSpec", "JCA", cat.KeySizeClass(base, "kpg", bits), typ)
	}
}
