// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"path/filepath"
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
	tsjs "github.com/tree-sitter/tree-sitter-javascript/bindings/go"
	tsts "github.com/tree-sitter/tree-sitter-typescript/bindings/go"

	"github.com/radumarias/pqcscope/internal/finding"
	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

// The Node detector walks the syntax tree directly; the query only has to
// compile, so every grammar shares a trivial one.
const nodeQuery = "(program) @program"

var (
	jsGrammar  = &grammar{name: "javascript", ptr: tsjs.Language, source: nodeQuery}
	tsGrammar  = &grammar{name: "typescript", ptr: tsts.LanguageTypescript, source: nodeQuery}
	tsxGrammar = &grammar{name: "tsx", ptr: tsts.LanguageTSX, source: nodeQuery}
)

func nodeGrammarFor(path string) *grammar {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ts", ".mts", ".cts":
		return tsGrammar
	case ".tsx":
		return tsxGrammar
	}
	return jsGrammar // .js .jsx .mjs .cjs (the JavaScript grammar includes JSX)
}

// maxNodeDepth bounds the explicit-stack walk and expression resolution so
// hostile input cannot exhaust memory or the stack.
const (
	maxNodeDepth   = 2000
	maxResolveHops = 64
)

type nodeAnalyzer struct {
	*collector
	root     sitter.Node
	names    map[string]string      // local name -> canonical API path
	strs     map[string]string      // const name -> string value
	ints     map[string]int         // const name -> integer value
	objs     map[string]sitter.Node // const name -> object / array literal
	decls    map[string]int         // how many times a plain name is bound
	params   map[string]bool        // names bound as function parameters
	hasCrypt bool                   // the file binds a local name "crypto"
}

// AnalyzeNode runs the tree-sitter TypeScript/JavaScript detector over one
// file (.ts .tsx .mts .cts .js .jsx .mjs .cjs). It resolves ES imports,
// CommonJS require (including destructuring and member access such as
// require('crypto').webcrypto), TypeScript import-equals, aliases assigned
// from those names and the global WebCrypto object, and reports only calls
// that resolve to a known crypto API, so comments, strings and look-alike
// local functions are not matched.
func AnalyzeNode(path string, src []byte) []finding.Finding {
	g := nodeGrammarFor(path)
	if err := g.load(); err != nil {
		return nil
	}
	p := sitter.NewParser()
	defer p.Close()
	if err := p.SetLanguage(g.lang); err != nil {
		return nil
	}
	tree := p.Parse(src, nil)
	if tree == nil {
		return nil
	}
	defer tree.Close()
	a := &nodeAnalyzer{
		collector: newCollector(path, "node", src),
		root:      *tree.RootNode(),
		names:     map[string]string{},
		strs:      map[string]string{},
		ints:      map[string]int{},
		objs:      map[string]sitter.Node{},
		decls:     map[string]int{},
		params:    map[string]bool{},
	}
	nodes := a.preorder()
	// Pass 1: bindings in source order (imports, requires, aliases,
	// constants), so a later alias can build on an earlier import.
	for _, n := range nodes {
		switch n.Kind() {
		case "import_statement":
			a.addImport(n)
		case "variable_declarator":
			a.addDeclarator(n)
		case "formal_parameters":
			a.addParams(n)
		case "assignment_expression":
			if l, ok := field(n, "left"); ok && l.Kind() == "identifier" {
				a.decls[a.text(l)] += 2 // reassigned: not a constant
			}
		case "function_declaration", "class_declaration":
			if nm, ok := field(n, "name"); ok && a.text(nm) == "crypto" {
				a.hasCrypt = true
			}
		}
	}
	for name, cnt := range a.decls {
		if cnt > 1 || a.params[name] {
			delete(a.strs, name)
			delete(a.ints, name)
			delete(a.objs, name)
		}
	}
	if a.params["crypto"] || a.decls["crypto"] > 0 {
		a.hasCrypt = true
	}
	// Pass 2: calls, constructors, member references and key literals.
	for _, n := range nodes {
		switch n.Kind() {
		case "call_expression":
			if fn, ok := field(n, "function"); ok {
				a.handleCall(n, a.resolve(fn), fn, a.args(n))
			}
		case "new_expression":
			if fn, ok := field(n, "constructor"); ok {
				a.handleNew(n, a.resolve(fn), a.args(n))
			}
		case "member_expression":
			a.handleMember(n)
		case "string", "template_string":
			a.handleKeyLiteral(n)
		}
	}
	return a.findings()
}

// preorder returns every node in source order without recursion.
func (a *nodeAnalyzer) preorder() []sitter.Node {
	type item struct {
		n     sitter.Node
		depth int
	}
	var out []sitter.Node
	stack := []item{{a.root, 0}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if it.n.Kind() == "comment" {
			continue
		}
		out = append(out, it.n)
		if it.depth >= maxNodeDepth {
			continue
		}
		for i := int(it.n.NamedChildCount()) - 1; i >= 0; i-- {
			if ch := it.n.NamedChild(uint(i)); ch != nil {
				stack = append(stack, item{*ch, it.depth + 1})
			}
		}
	}
	return out
}

// ---- bindings ----

// nodeModules maps npm module specifiers to the canonical root of the API
// path. The root doubles as the reported library name.
var nodeModules = map[string]string{
	"crypto":           "node:crypto",
	"node-forge":       "node-forge",
	"jsonwebtoken":     "jsonwebtoken",
	"jose":             "jose",
	"elliptic":         "elliptic",
	"node-rsa":         "node-rsa",
	"crypto-js":        "crypto-js",
	"tweetnacl":        "tweetnacl",
	"jsrsasign":        "jsrsasign",
	"md5":              "md5",
	"blueimp-md5":      "md5",
	"spark-md5":        "md5",
	"sha1":             "sha1",
	"@noble/secp256k1": "@noble/curves.secp256k1",
	"@noble/ed25519":   "@noble/curves.ed25519",
}

// cryptoJSModules maps crypto-js per-algorithm modules to their member.
var cryptoJSModules = map[string]string{
	"md5": "MD5", "sha1": "SHA1", "hmac-md5": "HmacMD5", "hmac-sha1": "HmacSHA1",
	"tripledes": "TripleDES", "rc4": "RC4", "mode-ecb": "mode.ECB", "pbkdf2": "PBKDF2",
	"aes": "AES",
}

func moduleRoot(spec string) string {
	s := strings.TrimPrefix(strings.TrimSpace(spec), "node:")
	if r, ok := nodeModules[s]; ok {
		return r
	}
	switch {
	case strings.HasPrefix(s, "crypto-js/"):
		if m, ok := cryptoJSModules[strings.TrimPrefix(s, "crypto-js/")]; ok {
			return "crypto-js." + m
		}
	case strings.HasPrefix(s, "@noble/curves/"):
		return "@noble/curves"
	case strings.HasPrefix(s, "@noble/hashes/"):
		return "@noble/hashes"
	case strings.HasPrefix(s, "jsonwebtoken/"):
		return "jsonwebtoken"
	}
	return ""
}

// canon folds equivalent spellings of the same API.
func canon(p string) string {
	switch {
	case p == "node:crypto.webcrypto":
		return "webcrypto"
	case strings.HasPrefix(p, "node:crypto.webcrypto."):
		return "webcrypto." + strings.TrimPrefix(p, "node:crypto.webcrypto.")
	case p == "node:crypto.subtle" || strings.HasPrefix(p, "node:crypto.subtle."):
		return "webcrypto." + strings.TrimPrefix(p, "node:crypto.")
	case strings.HasPrefix(p, "node:crypto.default."):
		return "node:crypto." + strings.TrimPrefix(p, "node:crypto.default.")
	case strings.HasPrefix(p, "crypto-js.default"):
		return "crypto-js" + strings.TrimPrefix(p, "crypto-js.default")
	case strings.HasPrefix(p, "@noble/curves.secp256r1"):
		return "@noble/curves.p256" + strings.TrimPrefix(p, "@noble/curves.secp256r1")
	case strings.HasPrefix(p, "@noble/curves.secp384r1"):
		return "@noble/curves.p384" + strings.TrimPrefix(p, "@noble/curves.secp384r1")
	case strings.HasPrefix(p, "@noble/curves.secp521r1"):
		return "@noble/curves.p521" + strings.TrimPrefix(p, "@noble/curves.secp521r1")
	}
	return p
}

func (a *nodeAnalyzer) addImport(n sitter.Node) {
	srcNode, ok := field(n, "source")
	var root string
	if ok {
		if s, ok := a.literal(srcNode); ok {
			root = moduleRoot(s)
		}
	}
	for _, ch := range namedChildren(n) {
		switch ch.Kind() {
		case "import_clause":
			if root == "" {
				continue
			}
			for _, c := range namedChildren(ch) {
				switch c.Kind() {
				case "identifier": // default import
					a.bind(a.text(c), root)
				case "namespace_import":
					for _, id := range namedChildren(c) {
						if id.Kind() == "identifier" {
							a.bind(a.text(id), root)
						}
					}
				case "named_imports":
					for _, spec := range namedChildren(c) {
						if spec.Kind() != "import_specifier" {
							continue
						}
						nm, ok := field(spec, "name")
						if !ok {
							continue
						}
						local := nm
						if al, ok := field(spec, "alias"); ok {
							local = al
						}
						a.bind(a.text(local), canon(root+"."+strings.Trim(a.text(nm), `"'`)))
					}
				}
			}
		case "import_require_clause": // TypeScript: import x = require('m')
			var id, s sitter.Node
			var haveID, haveS bool
			for _, c := range namedChildren(ch) {
				switch c.Kind() {
				case "identifier":
					id, haveID = c, true
				case "string":
					s, haveS = c, true
				}
			}
			if !haveID || !haveS {
				continue
			}
			if v, ok := a.literal(s); ok {
				if r := moduleRoot(v); r != "" {
					a.bind(a.text(id), r)
				}
			}
		}
	}
}

func (a *nodeAnalyzer) bind(name, path string) {
	if name == "" || path == "" {
		return
	}
	if name == "crypto" { // a local binding replaces the global WebCrypto object
		a.hasCrypt = true
	}
	a.names[name] = path
}

func (a *nodeAnalyzer) addDeclarator(n sitter.Node) {
	nm, ok := field(n, "name")
	if !ok {
		return
	}
	if nm.Kind() == "identifier" {
		a.decls[a.text(nm)]++
	}
	val, ok := field(n, "value")
	if !ok {
		return
	}
	val = unwrapExpr(val)
	if p := a.resolve(val); p != "" {
		switch nm.Kind() {
		case "identifier":
			a.bind(a.text(nm), p)
		case "object_pattern":
			a.bindPattern(nm, p)
		}
		return
	}
	if nm.Kind() != "identifier" {
		return
	}
	name := a.text(nm)
	switch val.Kind() {
	case "string", "template_string":
		if s, ok := a.literal(val); ok {
			a.strs[name] = s
		}
	case "number":
		if v, ok := parseJSInt(a.text(val)); ok {
			a.ints[name] = v
		}
	case "object", "array":
		a.objs[name] = val
	case "binary_expression":
		if s, ok := a.evalString(val); ok {
			a.strs[name] = s
		} else if v, ok := a.evalInt(val); ok {
			a.ints[name] = v
		}
	}
}

// bindPattern binds `const { createHash, subtle: s } = <path>`.
func (a *nodeAnalyzer) bindPattern(pat sitter.Node, p string) {
	for _, ch := range namedChildren(pat) {
		switch ch.Kind() {
		case "shorthand_property_identifier_pattern":
			a.bind(a.text(ch), canon(p+"."+a.text(ch)))
		case "pair_pattern":
			k, ok1 := field(ch, "key")
			v, ok2 := field(ch, "value")
			if !ok1 || !ok2 {
				continue
			}
			key := strings.Trim(a.text(k), `"'`)
			switch v.Kind() {
			case "identifier":
				a.bind(a.text(v), canon(p+"."+key))
			case "object_pattern":
				a.bindPattern(v, canon(p+"."+key))
			case "assignment_pattern":
				if l, ok := field(v, "left"); ok && l.Kind() == "identifier" {
					a.bind(a.text(l), canon(p+"."+key))
				}
			}
		case "object_assignment_pattern":
			if l, ok := field(ch, "left"); ok && l.Kind() == "shorthand_property_identifier_pattern" {
				a.bind(a.text(l), canon(p+"."+a.text(l)))
			}
		}
	}
}

func (a *nodeAnalyzer) addParams(n sitter.Node) {
	var visit func(sitter.Node, int)
	visit = func(c sitter.Node, depth int) {
		if depth > 8 {
			return
		}
		switch c.Kind() {
		case "identifier", "shorthand_property_identifier_pattern":
			a.params[a.text(c)] = true
			return
		}
		for _, ch := range namedChildren(c) {
			if ch.Kind() == "type_annotation" {
				continue
			}
			if ch.Kind() == "number" || ch.Kind() == "string" {
				continue
			}
			visit(ch, depth+1)
		}
	}
	for _, ch := range namedChildren(n) {
		if ch.Kind() == "assignment_pattern" {
			if l, ok := field(ch, "left"); ok {
				visit(l, 0)
			}
			continue
		}
		if ch.Kind() == "required_parameter" || ch.Kind() == "optional_parameter" {
			if p, ok := field(ch, "pattern"); ok {
				visit(p, 0)
			}
			continue
		}
		visit(ch, 0)
	}
}

// ---- expressions ----

func unwrapExpr(n sitter.Node) sitter.Node {
	for i := 0; i < maxResolveHops; i++ {
		switch n.Kind() {
		case "parenthesized_expression", "await_expression", "non_null_expression":
			ch := namedChildren(n)
			if len(ch) == 0 {
				return n
			}
			n = ch[0]
		case "as_expression", "satisfies_expression", "type_assertion":
			ch := namedChildren(n)
			found := false
			for _, c := range ch {
				if c.Kind() != "type_arguments" && !strings.HasSuffix(c.Kind(), "_type") && c.Kind() != "type_identifier" {
					n, found = c, true
					break
				}
			}
			if !found {
				return n
			}
		default:
			return n
		}
	}
	return n
}

// resolve returns the canonical API path of an expression ("node:crypto.createHash",
// "webcrypto.subtle.digest", "jsonwebtoken.sign"), or "".
func (a *nodeAnalyzer) resolve(n sitter.Node) string { return a.resolveDepth(n, 0) }

func (a *nodeAnalyzer) resolveDepth(n sitter.Node, depth int) string {
	if depth > maxResolveHops {
		return ""
	}
	n = unwrapExpr(n)
	switch n.Kind() {
	case "identifier":
		name := a.text(n)
		if p, ok := a.names[name]; ok {
			return p
		}
		if a.params[name] || a.decls[name] > 0 {
			return ""
		}
		switch name {
		case "crypto":
			if !a.hasCrypt {
				return "webcrypto" // global WebCrypto (browsers, Deno, Node 19+)
			}
		case "window", "globalThis", "self", "global":
			return "global"
		case "CryptoJS":
			return "" // only via an import or require
		}
		return ""
	case "member_expression", "subscript_expression":
		obj, ok := field(n, "object")
		if !ok {
			return ""
		}
		base := a.resolveDepth(obj, depth+1)
		if base == "" {
			return ""
		}
		var prop string
		if n.Kind() == "member_expression" {
			pn, ok := field(n, "property")
			if !ok {
				return ""
			}
			prop = a.text(pn)
		} else {
			idx, ok := field(n, "index")
			if !ok {
				return ""
			}
			s, ok := a.evalString(idx)
			if !ok {
				return ""
			}
			prop = s
		}
		if base == "global" {
			if prop == "crypto" {
				return "webcrypto"
			}
			return ""
		}
		return canon(base + "." + prop)
	case "call_expression":
		fn, ok := field(n, "function")
		if !ok {
			return ""
		}
		isReq := fn.Kind() == "import" || fn.Kind() == "identifier" && a.text(fn) == "require" && !a.params["require"] && a.decls["require"] == 0
		if !isReq {
			return ""
		}
		args := a.args(n)
		if len(args) == 0 {
			return ""
		}
		if s, ok := a.literal(args[0]); ok {
			return moduleRoot(s)
		}
	}
	return ""
}

func (a *nodeAnalyzer) args(call sitter.Node) []sitter.Node {
	an, ok := field(call, "arguments")
	if !ok || an.Kind() != "arguments" {
		return nil
	}
	return namedChildren(an)
}

// literal returns the value of a string literal or a template string
// without substitutions.
func (a *nodeAnalyzer) literal(n sitter.Node) (string, bool) {
	switch n.Kind() {
	case "string":
		var b strings.Builder
		for _, ch := range namedChildren(n) {
			switch ch.Kind() {
			case "string_fragment":
				b.WriteString(a.text(ch))
			case "escape_sequence":
				b.WriteString(unescapeJS(a.text(ch)))
			}
		}
		return b.String(), true
	case "template_string":
		var b strings.Builder
		for _, ch := range namedChildren(n) {
			switch ch.Kind() {
			case "string_fragment":
				b.WriteString(a.text(ch))
			case "escape_sequence":
				b.WriteString(unescapeJS(a.text(ch)))
			default:
				return "", false
			}
		}
		if len(namedChildren(n)) == 0 {
			t := a.text(n)
			if len(t) >= 2 {
				return t[1 : len(t)-1], true
			}
		}
		return b.String(), true
	}
	return "", false
}

func unescapeJS(s string) string {
	if len(s) == 2 && s[0] == '\\' {
		switch s[1] {
		case 'n':
			return "\n"
		case 't':
			return "\t"
		case 'r':
			return "\r"
		}
		return s[1:]
	}
	return s
}

func (a *nodeAnalyzer) evalString(n sitter.Node) (string, bool) { return a.evalStringDepth(n, 0) }

func (a *nodeAnalyzer) evalStringDepth(n sitter.Node, depth int) (string, bool) {
	if depth > maxResolveHops {
		return "", false
	}
	n = unwrapExpr(n)
	switch n.Kind() {
	case "string", "template_string":
		return a.literal(n)
	case "identifier":
		s, ok := a.strs[a.text(n)]
		return s, ok
	case "binary_expression":
		op, _ := field(n, "operator")
		l, ok1 := field(n, "left")
		r, ok2 := field(n, "right")
		if !ok1 || !ok2 || a.text(op) != "+" {
			return "", false
		}
		ls, ok1 := a.evalStringDepth(l, depth+1)
		rs, ok2 := a.evalStringDepth(r, depth+1)
		if !ok1 || !ok2 {
			return "", false
		}
		return ls + rs, true
	case "member_expression":
		// OBJ.key where OBJ is a const object literal.
		obj, ok := field(n, "object")
		pn, ok2 := field(n, "property")
		if ok && ok2 && obj.Kind() == "identifier" {
			if o, ok := a.objs[a.text(obj)]; ok {
				if v, ok := a.prop(o, a.text(pn)); ok {
					return a.evalStringDepth(v, depth+1)
				}
			}
		}
	}
	return "", false
}

func parseJSInt(s string) (int, bool) {
	s = strings.ReplaceAll(strings.TrimSpace(s), "_", "")
	s = strings.TrimSuffix(s, "n")
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil || v < 0 || v > 1<<20 {
		return 0, false
	}
	return int(v), true
}

func (a *nodeAnalyzer) evalInt(n sitter.Node) (int, bool) {
	n = unwrapExpr(n)
	switch n.Kind() {
	case "number":
		return parseJSInt(a.text(n))
	case "identifier":
		v, ok := a.ints[a.text(n)]
		return v, ok
	case "member_expression":
		obj, ok := field(n, "object")
		pn, ok2 := field(n, "property")
		if ok && ok2 && obj.Kind() == "identifier" {
			if o, ok := a.objs[a.text(obj)]; ok {
				if v, ok := a.prop(o, a.text(pn)); ok && v.Kind() == "number" {
					return parseJSInt(a.text(v))
				}
			}
		}
	}
	return 0, false
}

// object returns the object literal an expression denotes (inline or a
// const name).
func (a *nodeAnalyzer) object(n sitter.Node) (sitter.Node, bool) {
	n = unwrapExpr(n)
	switch n.Kind() {
	case "object":
		return n, true
	case "identifier":
		if o, ok := a.objs[a.text(n)]; ok && o.Kind() == "object" {
			return o, true
		}
	}
	return sitter.Node{}, false
}

// prop returns the value node of key in an object literal (or a const name
// bound to one). The last occurrence wins, as in JavaScript.
func (a *nodeAnalyzer) prop(n sitter.Node, key string) (sitter.Node, bool) {
	o, ok := a.object(n)
	if !ok {
		return sitter.Node{}, false
	}
	var out sitter.Node
	found := false
	for _, ch := range namedChildren(o) {
		switch ch.Kind() {
		case "pair":
			k, ok := field(ch, "key")
			if !ok {
				continue
			}
			kt := a.text(k)
			if k.Kind() == "string" {
				kt, _ = a.literal(k)
			}
			if kt == key {
				if v, ok := field(ch, "value"); ok {
					out, found = v, true
				}
			}
		case "shorthand_property_identifier":
			if a.text(ch) == key {
				out, found = ch, true // its value is the same-named binding
			}
		}
	}
	if found && out.Kind() == "shorthand_property_identifier" {
		// Re-resolve through the identifier tables by text.
		return out, true
	}
	return out, found
}

func (a *nodeAnalyzer) propString(obj sitter.Node, key string) (string, sitter.Node, bool) {
	v, ok := a.prop(obj, key)
	if !ok {
		return "", sitter.Node{}, false
	}
	if v.Kind() == "shorthand_property_identifier" {
		s, ok := a.strs[a.text(v)]
		return s, v, ok
	}
	s, ok := a.evalString(v)
	return s, v, ok
}

func (a *nodeAnalyzer) propInt(obj sitter.Node, key string) (int, bool) {
	v, ok := a.prop(obj, key)
	if !ok {
		return 0, false
	}
	if v.Kind() == "shorthand_property_identifier" {
		i, ok := a.ints[a.text(v)]
		return i, ok
	}
	return a.evalInt(v)
}

// strList returns the string elements of an array literal (inline or const)
// with their nodes, or a single string.
func (a *nodeAnalyzer) strList(n sitter.Node) ([]string, []sitter.Node) {
	n = unwrapExpr(n)
	if n.Kind() == "identifier" {
		if o, ok := a.objs[a.text(n)]; ok {
			n = o
		} else if s, ok := a.strs[a.text(n)]; ok {
			return []string{s}, []sitter.Node{n}
		}
	}
	if n.Kind() != "array" {
		if s, ok := a.evalString(n); ok {
			return []string{s}, []sitter.Node{n}
		}
		return nil, nil
	}
	var ss []string
	var ns []sitter.Node
	for _, ch := range namedChildren(n) {
		if s, ok := a.evalString(ch); ok {
			ss = append(ss, s)
			ns = append(ns, ch)
		}
	}
	return ss, ns
}

// at returns the node to report: a literal argument, or the call itself
// when the value came from a name defined elsewhere.
func at(arg sitter.Node, call sitter.Node) sitter.Node {
	u := unwrapExpr(arg)
	switch u.Kind() {
	case "string", "template_string", "number", "object", "array", "pair":
		return arg
	}
	return call
}

// ---- reporting ----

var nodeRuleTitles = map[string]string{
	"node-rsa-generate-keypair": "RSA key generation with node:crypto",
	"node-crypto-rsa":           "RSA use in JavaScript/TypeScript",
	"node-crypto-dsa":           "DSA use in JavaScript/TypeScript",
	"node-crypto-dh":            "Finite-field Diffie-Hellman in JavaScript/TypeScript",
	"node-crypto-ecdh":          "ECDH key agreement in JavaScript/TypeScript",
	"node-crypto-ecdsa":         "ECDSA use in JavaScript/TypeScript",
	"node-crypto-eddsa":         "EdDSA (Ed25519/Ed448) use in JavaScript/TypeScript",
	"node-crypto-xdh":           "X25519/X448 key agreement in JavaScript/TypeScript",
	"node-ec-key":               "Elliptic-curve key in JavaScript/TypeScript",
	"node-crypto-signature":     "Classical signature with node:crypto",
	"node-weak-hash":            "Weak hash in JavaScript/TypeScript",
	"node-weak-mac":             "Weak HMAC in JavaScript/TypeScript",
	"node-weak-kdf":             "Weak KDF hash in JavaScript/TypeScript",
	"node-weak-cipher":          "Weak cipher or mode in JavaScript/TypeScript",
	"node-aes-key-size":         "AES-128/192 in JavaScript/TypeScript",
	"node-jwt-rs256":            "JWT signed with RS256",
	"node-jwt-algorithm":        "Quantum-vulnerable JWT/JOSE algorithm",
	"node-pqc-algorithm":        "Post-quantum algorithm (inventory)",
	"node-hardcoded-key":        "Hard-coded asymmetric key in JavaScript/TypeScript",
}

func nodeLibrary(p string) string {
	if i := strings.IndexByte(p, '.'); i > 0 {
		p = p[:i]
	}
	if p == "webcrypto" {
		return "WebCrypto"
	}
	return p
}

func nodeAPI(p string) string {
	parts := strings.Split(p, ".")
	if len(parts) > 2 {
		parts = parts[len(parts)-2:]
	}
	if len(parts) == 2 && parts[0] == "node:crypto" {
		return "crypto." + parts[1]
	}
	return strings.Join(parts, ".")
}

func (a *nodeAnalyzer) rep(rule, path string, c cat.Class, n sitter.Node) {
	a.repNote(rule, path, c, n, "")
}

func (a *nodeAnalyzer) repNote(rule, path string, c cat.Class, n sitter.Node, note string) {
	idx := a.add(rule, nodeRuleTitles[rule], nodeAPI(path), nodeLibrary(path), c, n)
	if note != "" && a.recs[idx].note == "" {
		a.recs[idx].note = note
	}
}

// ---- classification helpers ----

// nodeCurve maps OpenSSL / WebCrypto / elliptic / noble spellings
// (prime256v1, P-256, p256, secp256k1, curve25519) to the catalog name.
func nodeCurve(s string) (string, bool) {
	l := strings.ToLower(strings.TrimSpace(s))
	switch l {
	case "curve25519":
		return "X25519", true
	case "curve448":
		return "X448", true
	case "":
		return "", false
	}
	if strings.HasPrefix(l, "sect") {
		return l, true
	}
	return cat.NormalizeCurve(l)
}

func nodeHash(s string) string {
	u := strings.ToUpper(strings.TrimSpace(s))
	u = strings.TrimPrefix(u, "RSA-")
	return strings.NewReplacer("-", "", "_", "").Replace(u)
}

func isWeakHashName(h string) bool { return h == "MD5" || h == "SHA1" || h == "MD4" || h == "SHA" }

func dhGroupBits(name string) (int, bool) {
	switch strings.ToLower(name) {
	case "modp1":
		return 768, true
	case "modp2":
		return 1024, true
	case "modp5":
		return 1536, true
	case "modp14":
		return 2048, true
	case "modp15":
		return 3072, true
	case "modp16":
		return 4096, true
	case "modp17":
		return 6144, true
	case "modp18":
		return 8192, true
	}
	return 0, false
}

func rsaPKE(padding string, bits int) cat.Class {
	t := "RSA/ECB/OAEPPadding"
	if padding == "pkcs1" {
		t = "RSA/ECB/PKCS1Padding"
	}
	c, _ := cat.ClassifyCipher(t)
	if bits > 0 && bits < 2048 {
		s := sized("RSA", bits, true)
		s.Primitive, s.Priority = c.Primitive, c.Priority
		return s
	}
	return c
}

// opensslCipher classifies an OpenSSL cipher name as used by
// createCipheriv ("aes-128-gcm", "aes128", "des-ede3-cbc", "rc4", "bf-cbc").
// It returns the rule ID and false for names that need no finding.
func opensslCipher(name string) (cat.Class, string, bool) {
	l := strings.ToLower(strings.TrimSpace(name))
	l = strings.TrimPrefix(l, "id-")
	switch {
	case strings.HasPrefix(l, "aes"):
		rest := strings.TrimPrefix(strings.TrimPrefix(l, "aes"), "-")
		bits := ""
		for _, b := range []string{"128", "192", "256"} {
			if strings.HasPrefix(rest, b) {
				bits = b
				rest = strings.TrimPrefix(strings.TrimPrefix(rest, b), "-")
			}
		}
		mode := strings.ToUpper(rest)
		if i := strings.IndexByte(mode, '-'); i >= 0 {
			mode = mode[:i]
		}
		if mode == "" {
			mode = "CBC" // OpenSSL "aes128" is AES-128-CBC
		}
		if bits == "" {
			return cat.Class{}, "", false
		}
		c, ok := cat.ClassifyCipher("AES_" + bits + "/" + mode + "/NoPadding")
		if !ok || c.Category == cat.CatAcceptable {
			return cat.Class{}, "", false
		}
		c.Algorithm = strings.ToUpper("AES-" + bits + "-" + mode)
		if mode == "ECB" {
			return c, "node-weak-cipher", true
		}
		return c, "node-aes-key-size", true
	case strings.HasPrefix(l, "des-ede") || l == "des3" || strings.HasPrefix(l, "des3-") || l == "3des":
		c, _ := cat.ClassifyCipher("DESede")
		return c, "node-weak-cipher", true
	case l == "des" || strings.HasPrefix(l, "des-") || l == "desx" || strings.HasPrefix(l, "desx-"):
		c, _ := cat.ClassifyCipher("DES")
		return c, "node-weak-cipher", true
	case strings.HasPrefix(l, "rc4"):
		c, _ := cat.ClassifyCipher("RC4")
		return c, "node-weak-cipher", true
	case strings.HasPrefix(l, "rc2"):
		c, _ := cat.ClassifyCipher("RC2")
		return c, "node-weak-cipher", true
	case l == "bf" || strings.HasPrefix(l, "bf-") || strings.HasPrefix(l, "blowfish"):
		c, _ := cat.ClassifyCipher("Blowfish")
		return c, "node-weak-cipher", true
	case strings.HasPrefix(l, "cast"):
		return cast5Class, "node-weak-cipher", true
	case strings.HasPrefix(l, "idea"):
		return ideaClass, "node-weak-cipher", true
	}
	return cat.Class{}, "", false
}

// forgeCipher classifies node-forge cipher names ("AES-ECB", "3DES-CBC", "DES-CBC", "RC2").
func forgeCipher(name string) (cat.Class, string, bool) {
	u := strings.ToUpper(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(u, "AES-ECB"):
		c, _ := cat.ClassifyCipher("AES/ECB/NoPadding")
		return c, "node-weak-cipher", true
	case strings.HasPrefix(u, "3DES"):
		c, _ := cat.ClassifyCipher("DESede")
		return c, "node-weak-cipher", true
	case strings.HasPrefix(u, "DES"):
		c, _ := cat.ClassifyCipher("DES")
		return c, "node-weak-cipher", true
	case strings.HasPrefix(u, "RC2"):
		c, _ := cat.ClassifyCipher("RC2")
		return c, "node-weak-cipher", true
	}
	return cat.Class{}, "", false
}

// joseAlg classifies a JWS or JWE algorithm name. JWS names use the shared
// JWT catalog; JWE key management (RSA-OAEP*, RSA1_5, ECDH-ES*) is RSA
// encryption or ECDH. HS*, dir, A*KW and PBES2 return false.
func joseAlg(name string) (cat.Class, string, bool) {
	u := strings.ToUpper(strings.TrimSpace(name))
	switch {
	case u == "RSA1_5":
		c := rsaPKE("pkcs1", 0)
		c.Algorithm = "JWE " + name
		return c, "node-jwt-algorithm", true
	case strings.HasPrefix(u, "RSA-OAEP"):
		c := rsaPKE("oaep", 0)
		c.Algorithm = "JWE " + name
		return c, "node-jwt-algorithm", true
	case strings.HasPrefix(u, "ECDH-ES"):
		c, _ := cat.ClassifyKeyAgreement("ECDH")
		c.Algorithm = "JWE " + name
		return c, "node-jwt-algorithm", true
	case u == "ED25519":
		return cat.ClassifyCurve("Ed25519"), "node-jwt-algorithm", true
	case strings.HasPrefix(u, "ML-DSA"):
		c, _ := cat.ClassifySignature(name)
		return c, "node-pqc-algorithm", true
	}
	if c, ok := cat.ClassifyJWT(name); ok {
		if u == "RS256" {
			return c, "node-jwt-rs256", true // same rule ID as the YAML fallback
		}
		return c, "node-jwt-algorithm", true
	}
	return cat.Class{}, "", false
}

// ---- handlers ----

func (a *nodeAnalyzer) arg(args []sitter.Node, i int) (sitter.Node, bool) {
	if i < len(args) {
		return args[i], true
	}
	return sitter.Node{}, false
}

func (a *nodeAnalyzer) handleCall(call sitter.Node, p string, fn sitter.Node, args []sitter.Node) {
	if p == "" {
		a.handleChainCall(call, fn, args)
		return
	}
	switch {
	case strings.HasPrefix(p, "node:crypto."):
		a.nodeCrypto(call, p, strings.TrimPrefix(p, "node:crypto."), args)
	case strings.HasPrefix(p, "webcrypto.subtle."):
		a.subtle(call, p, strings.TrimPrefix(p, "webcrypto.subtle."), args)
	case strings.HasPrefix(p, "jsonwebtoken."):
		a.jsonwebtoken(call, p, args)
	case strings.HasPrefix(p, "jose."):
		a.jose(call, p, args)
	case strings.HasPrefix(p, "node-forge."):
		a.forge(call, p, args)
	case strings.HasPrefix(p, "crypto-js"):
		a.cryptoJS(call, p, args)
	case strings.HasPrefix(p, "@noble/curves."):
		a.noble(call, p)
	case strings.HasPrefix(p, "@noble/hashes."):
		switch lastPart(p) {
		case "md5":
			c, _ := weakDigest("MD5")
			a.rep("node-weak-hash", p, c, call)
		case "sha1":
			c, _ := weakDigest("SHA1")
			a.rep("node-weak-hash", p, c, call)
		}
	case strings.HasPrefix(p, "tweetnacl."):
		a.tweetnacl(call, p)
	case strings.HasPrefix(p, "jsrsasign."):
		a.jsrsasign(call, p, args)
	case p == "md5" || strings.HasPrefix(p, "md5."):
		c, _ := weakDigest("MD5")
		a.rep("node-weak-hash", p, c, call)
	case p == "sha1" || strings.HasPrefix(p, "sha1."):
		c, _ := weakDigest("SHA1")
		a.rep("node-weak-hash", p, c, call)
	}
}

func (a *nodeAnalyzer) handleNew(call sitter.Node, p string, args []sitter.Node) {
	switch {
	case p == "elliptic.ec" || p == "elliptic.eddsa":
		arg, ok := a.arg(args, 0)
		if !ok {
			return
		}
		s, ok := a.evalString(arg)
		if !ok {
			return
		}
		curve, ok := nodeCurve(s)
		if !ok {
			return
		}
		switch curve {
		case "Ed25519", "Ed448":
			a.rep("node-crypto-eddsa", p, cat.ClassifyCurve(curve), at(arg, call))
		case "X25519", "X448":
			a.rep("node-crypto-xdh", p, cat.ClassifyCurve(curve), at(arg, call))
		default:
			a.rep("node-crypto-ecdsa", p, pyECDSAClass(curve), at(arg, call))
		}
	case p == "node-rsa" || p == "node-rsa.default":
		bits, known := 0, false
		if arg, ok := a.arg(args, 0); ok {
			bits, known = a.propInt(arg, "b")
		}
		a.rep("node-crypto-rsa", p, sized("RSA", bits, known), call)
	case strings.HasPrefix(p, "jsrsasign."):
		a.jsrsasign(call, p, args)
	case strings.HasPrefix(p, "node:crypto.") && lastPart(p) == "ECDH":
		// new crypto.ECDH is not public API; ignore.
	}
}

// handleChainCall covers builder chains whose head is a jose constructor:
// new SignJWT(p).setProtectedHeader({ alg: 'ES256' }).
func (a *nodeAnalyzer) handleChainCall(call sitter.Node, fn sitter.Node, args []sitter.Node) {
	fn = unwrapExpr(fn)
	if fn.Kind() != "member_expression" {
		return
	}
	pn, ok := field(fn, "property")
	if !ok || a.text(pn) != "setProtectedHeader" && a.text(pn) != "setProtectedHeaders" {
		return
	}
	obj, _ := field(fn, "object")
	head := ""
	for i := 0; i < maxResolveHops && head == ""; i++ {
		obj = unwrapExpr(obj)
		switch obj.Kind() {
		case "new_expression":
			if c, ok := field(obj, "constructor"); ok {
				head = a.resolve(c)
			}
			if head == "" {
				return
			}
		case "call_expression":
			f, ok := field(obj, "function")
			if !ok {
				return
			}
			f = unwrapExpr(f)
			if f.Kind() != "member_expression" {
				return
			}
			obj, _ = field(f, "object")
		case "member_expression":
			obj, _ = field(obj, "object")
		default:
			return
		}
	}
	if !strings.HasPrefix(head, "jose.") {
		return
	}
	if arg, ok := a.arg(args, 0); ok {
		if s, n, ok := a.propString(arg, "alg"); ok {
			if c, rule, ok := joseAlg(s); ok {
				a.rep(rule, head, c, at(n, call))
			}
		}
	}
}

func (a *nodeAnalyzer) nodeCrypto(call sitter.Node, p, fn string, args []sitter.Node) {
	arg0, has0 := a.arg(args, 0)
	str0, isStr0 := "", false
	if has0 {
		str0, isStr0 = a.evalString(arg0)
	}
	switch fn {
	case "generateKeyPair", "generateKeyPairSync":
		if !isStr0 {
			return
		}
		var opts sitter.Node
		hasOpts := false
		if o, ok := a.arg(args, 1); ok {
			opts, hasOpts = o, true
		}
		a.keyType(call, p, arg0, str0, opts, hasOpts)
	case "generateKey", "generateKeySync":
		if !isStr0 || strings.ToLower(str0) != "aes" {
			return
		}
		if o, ok := a.arg(args, 1); ok {
			if bits, ok := a.propInt(o, "length"); ok {
				if c, ok := aesBitsClass(bits); ok {
					a.rep("node-aes-key-size", p, c, at(arg0, call))
				}
			}
		}
	case "createECDH":
		if isStr0 {
			if curve, ok := nodeCurve(str0); ok {
				a.rep("node-crypto-ecdh", p, ecdhClass(curve), at(arg0, call))
				return
			}
		}
		c, _ := cat.ClassifyKeyAgreement("ECDH")
		a.rep("node-crypto-ecdh", p, c, call)
	case "createDiffieHellman":
		if has0 {
			if bits, ok := a.evalInt(arg0); ok {
				a.rep("node-crypto-dh", p, sized("DH", bits, true), at(arg0, call))
				return
			}
		}
		a.rep("node-crypto-dh", p, sized("DH", 0, false), call)
	case "getDiffieHellman", "createDiffieHellmanGroup", "DiffieHellmanGroup":
		bits, ok := 0, false
		if isStr0 {
			bits, ok = dhGroupBits(str0)
		}
		a.rep("node-crypto-dh", p, sized("DH", bits, ok), at(arg0, call))
	case "diffieHellman":
		c := cat.QuantumVulnerable("DH/ECDH/X25519 (key type from the key)", "key-agree", cat.OIDFor("ECDH"), "key-exchange", cat.RecKEM)
		a.rep("node-crypto-ecdh", p, c, call)
	case "createSign", "createVerify", "sign", "verify":
		if !isStr0 {
			return // crypto.sign(null, ...) is Ed25519/Ed448 or ML-DSA: key type unknown
		}
		a.rep("node-crypto-signature", p, nodeSignClass(str0), at(arg0, call))
	case "createHash", "hash":
		if isStr0 {
			if c, ok := weakDigest(nodeHash(str0)); ok {
				a.rep("node-weak-hash", p, c, at(arg0, call))
			}
		}
	case "createHmac":
		if isStr0 {
			if h := nodeHash(str0); isWeakHashName(h) {
				a.rep("node-weak-mac", p, weakMac(normalizeWeak(h)), at(arg0, call))
			}
		}
	case "pbkdf2", "pbkdf2Sync":
		if d, ok := a.arg(args, 4); ok {
			if s, ok := a.evalString(d); ok {
				if h := nodeHash(s); isWeakHashName(h) {
					a.rep("node-weak-kdf", p, weakKDF(normalizeWeak(h)), at(d, call))
				}
			}
		}
	case "hkdf", "hkdfSync":
		if isStr0 {
			if h := nodeHash(str0); isWeakHashName(h) {
				c := weakKDF(normalizeWeak(h))
				c.Algorithm = "HKDF-" + normalizeWeak(h)
				a.rep("node-weak-kdf", p, c, at(arg0, call))
			}
		}
	case "createCipheriv", "createDecipheriv", "createCipher", "createDecipher":
		if !isStr0 {
			return
		}
		legacy := fn == "createCipher" || fn == "createDecipher"
		note := ""
		if legacy {
			note = "crypto." + fn + " derives the key and IV from a password with one MD5 round (EVP_BytesToKey) and was removed in Node.js 22; use createCipheriv with a random IV."
		}
		if c, rule, ok := opensslCipher(str0); ok {
			a.repNote(rule, p, c, at(arg0, call), note)
		} else if legacy {
			c := cat.ClassicalWeak("crypto."+fn+" ("+str0+")", "kdf", cat.OIDFor("PBKDF2"), "classical", "password-based key derivation with MD5 and no salt.", "createCipheriv with a random IV and a key from scrypt, Argon2id or HKDF")
			a.repNote("node-weak-cipher", p, c, at(arg0, call), note)
		}
	case "publicEncrypt", "privateDecrypt":
		padding := "oaep"
		if o, ok := a.arg(args, 0); ok {
			if v, ok := a.prop(o, "padding"); ok && strings.Contains(a.text(v), "RSA_PKCS1_PADDING") {
				padding = "pkcs1"
			}
		}
		a.rep("node-crypto-rsa", p, rsaPKE(padding, 0), call)
	case "privateEncrypt", "publicDecrypt":
		a.rep("node-crypto-rsa", p, rsaPKE("pkcs1", 0), call)
	case "createPrivateKey", "createPublicKey":
		if !has0 {
			return
		}
		// JWK with a visible key type.
		if f, _, ok := a.propString(arg0, "format"); ok && f == "jwk" {
			if k, ok := a.prop(arg0, "key"); ok {
				a.jwkKey(call, p, k)
			}
		}
	}
}

func normalizeWeak(h string) string {
	if h == "SHA" {
		return "SHA1"
	}
	return h
}

func (a *nodeAnalyzer) jwkKey(call sitter.Node, p string, k sitter.Node) {
	kty, _, ok := a.propString(k, "kty")
	if !ok {
		return
	}
	switch strings.ToUpper(kty) {
	case "RSA":
		a.rep("node-crypto-rsa", p, sized("RSA", 0, false), call)
	case "EC":
		crv, _, _ := a.propString(k, "crv")
		curve, _ := nodeCurve(crv)
		a.rep("node-ec-key", p, ecKeyClass(curve), call)
	case "OKP":
		crv, _, _ := a.propString(k, "crv")
		if curve, ok := nodeCurve(crv); ok {
			rule := "node-crypto-eddsa"
			if curve == "X25519" || curve == "X448" {
				rule = "node-crypto-xdh"
			}
			a.rep(rule, p, cat.ClassifyCurve(curve), call)
		}
	}
}

// keyType handles generateKeyPair(type, options) for node:crypto.
func (a *nodeAnalyzer) keyType(call sitter.Node, p string, arg0 sitter.Node, typ string, opts sitter.Node, hasOpts bool) {
	where := at(arg0, call)
	switch t := strings.ToLower(typ); t {
	case "rsa":
		bits, known := 0, false
		if hasOpts {
			bits, known = a.propInt(opts, "modulusLength")
		}
		a.rep("node-rsa-generate-keypair", p, sized("RSA", bits, known), where)
	case "rsa-pss":
		bits, known := 0, false
		if hasOpts {
			bits, known = a.propInt(opts, "modulusLength")
		}
		a.rep("node-crypto-rsa", p, sized("RSASSA-PSS", bits, known), where)
	case "dsa":
		bits, known := 0, false
		if hasOpts {
			bits, known = a.propInt(opts, "modulusLength")
		}
		a.rep("node-crypto-dsa", p, sized("DSA", bits, known), where)
	case "ec":
		curve := ""
		if hasOpts {
			if s, _, ok := a.propString(opts, "namedCurve"); ok {
				curve, _ = nodeCurve(s)
			}
		}
		a.rep("node-ec-key", p, ecKeyClass(curve), where)
	case "ed25519", "ed448":
		a.rep("node-crypto-eddsa", p, cat.ClassifyCurve(strings.ToUpper(t[:1])+t[1:]), where)
	case "x25519", "x448":
		a.rep("node-crypto-xdh", p, cat.ClassifyCurve(strings.ToUpper(t[:1])+t[1:]), where)
	case "dh":
		bits, known := 0, false
		if hasOpts {
			if b, ok := a.propInt(opts, "primeLength"); ok {
				bits, known = b, true
			} else if g, _, ok := a.propString(opts, "group"); ok {
				bits, known = dhGroupBits(g)
			}
		}
		a.rep("node-crypto-dh", p, sized("DH", bits, known), where)
	default:
		if c, ok := cat.ClassifyAsymKey(typ); ok && c.Category == cat.CatAcceptable {
			a.rep("node-pqc-algorithm", p, c, where)
		}
	}
}

// nodeSignClass classifies the algorithm of createSign / crypto.sign:
// "RSA-SHA256", "sha256", "ecdsa-with-SHA1", "SHA1". A plain digest means the
// key type comes from the key, which createSign only accepts as RSA, EC or DSA.
func nodeSignClass(alg string) cat.Class {
	u := strings.ToUpper(strings.TrimSpace(alg))
	fam := ""
	switch {
	case strings.HasPrefix(u, "RSA-"):
		fam, u = "RSA", strings.TrimPrefix(u, "RSA-")
	case strings.HasPrefix(u, "ECDSA-WITH-"):
		fam, u = "ECDSA", strings.TrimPrefix(u, "ECDSA-WITH-")
	case strings.HasPrefix(u, "DSA-WITH-"):
		fam, u = "DSA", strings.TrimPrefix(u, "DSA-WITH-")
	}
	h := normalizeWeak(strings.NewReplacer("-", "", "_", "").Replace(u))
	if fam != "" {
		if c, ok := cat.ClassifySignature(h + "with" + fam); ok {
			c.Algorithm = alg
			return c
		}
	}
	c, ok := cat.ClassifySignature(h + "withRSA")
	if !ok {
		c, _ = cat.ClassifySignature("RSA")
	}
	c.Algorithm = "RSA/ECDSA/DSA signature (" + alg + ")"
	c.Reason += " The key type (RSA, EC or DSA) comes from the key."
	return c
}

// subtle handles WebCrypto (crypto.subtle, webcrypto.subtle).
func (a *nodeAnalyzer) subtle(call sitter.Node, p, fn string, args []sitter.Node) {
	var idx []int
	switch fn {
	case "generateKey", "digest", "sign", "verify", "encrypt", "decrypt", "deriveBits":
		idx = []int{0}
	case "importKey":
		idx = []int{2}
	case "deriveKey":
		idx = []int{0, 2}
	case "wrapKey":
		idx = []int{3}
	case "unwrapKey":
		idx = []int{3, 4}
	default:
		return
	}
	for _, i := range idx {
		if n, ok := a.arg(args, i); ok {
			a.webAlg(call, p, fn, n)
		}
	}
}

func (a *nodeAnalyzer) webAlg(call sitter.Node, p, fn string, n sitter.Node) {
	name, ok := a.evalString(n)
	isObj := false
	if !ok {
		s, _, ok2 := a.propString(n, "name")
		if !ok2 {
			return
		}
		name, isObj = s, true
	}
	where := at(n, call)
	hashOf := func() string {
		if !isObj {
			return ""
		}
		if s, _, ok := a.propString(n, "hash"); ok {
			return normalizeWeak(nodeHash(s))
		}
		if hv, ok := a.prop(n, "hash"); ok {
			if s, _, ok := a.propString(hv, "name"); ok {
				return normalizeWeak(nodeHash(s))
			}
		}
		return ""
	}
	bitsOf := func(key string) (int, bool) {
		if !isObj {
			return 0, false
		}
		return a.propInt(n, key)
	}
	curveOf := func() string {
		if !isObj {
			return ""
		}
		if s, _, ok := a.propString(n, "namedCurve"); ok {
			c, _ := nodeCurve(s)
			return c
		}
		return ""
	}
	u := strings.ToUpper(name)
	switch {
	case u == "RSA-OAEP":
		bits, known := bitsOf("modulusLength")
		c := rsaPKE("oaep", 0)
		if known {
			c = rsaPKE("oaep", bits)
			if bits >= 2048 {
				c.Algorithm = "RSA-OAEP-" + strconv.Itoa(bits)
			}
		} else {
			c.Algorithm = "RSA-OAEP"
		}
		a.rep("node-crypto-rsa", p, c, where)
	case u == "RSASSA-PKCS1-V1_5" || u == "RSA-PSS":
		bits, known := bitsOf("modulusLength")
		var c cat.Class
		if h := hashOf(); h != "" && fn != "generateKey" || h != "" && isWeakHashName(h) {
			c, _ = cat.ClassifySignature(h + "withRSA")
			if c.Category == "" {
				c = sized("RSA", bits, known)
			}
		} else {
			c = sized("RSA", bits, known)
			c.Primitive = "signature"
		}
		if u == "RSA-PSS" && c.Category == cat.CatQuantumVulnerable {
			c, _ = cat.ClassifySignature("RSASSA-PSS")
			if known {
				c = sized("RSASSA-PSS", bits, true)
			}
		}
		c.Algorithm = name + suffixBits(bits, known)
		a.rep("node-crypto-rsa", p, c, where)
	case u == "ECDSA":
		curve := curveOf()
		c := pyECDSAClass(curve)
		if curve == "" {
			if h := hashOf(); h != "" {
				if sc, ok := cat.ClassifySignature(h + "withECDSA"); ok {
					c = sc
				}
			}
		}
		a.rep("node-crypto-ecdsa", p, c, where)
	case u == "ECDH":
		curve := curveOf()
		if curve == "" {
			c, _ := cat.ClassifyKeyAgreement("ECDH")
			a.rep("node-crypto-ecdh", p, c, where)
			return
		}
		a.rep("node-crypto-ecdh", p, ecdhClass(curve), where)
	case u == "ED25519" || u == "ED448":
		a.rep("node-crypto-eddsa", p, cat.ClassifyCurve(strings.ToUpper(name[:1])+strings.ToLower(name[1:])), where)
	case u == "X25519" || u == "X448":
		a.rep("node-crypto-xdh", p, cat.ClassifyCurve(strings.ToUpper(name)), where)
	case strings.HasPrefix(u, "AES-"):
		if bits, ok := bitsOf("length"); ok {
			if c, ok := aesBitsClass(bits); ok {
				c.Algorithm = u + "-" + strconv.Itoa(bits)
				a.rep("node-aes-key-size", p, c, where)
			}
		}
	case u == "HMAC":
		if h := hashOf(); isWeakHashName(h) {
			a.rep("node-weak-mac", p, weakMac(h), where)
		}
	case u == "PBKDF2" || u == "HKDF":
		if h := hashOf(); isWeakHashName(h) {
			c := weakKDF(h)
			if u == "HKDF" {
				c.Algorithm = "HKDF-" + h
			}
			a.rep("node-weak-kdf", p, c, where)
		}
	case strings.HasPrefix(u, "SHA") || strings.HasPrefix(u, "MD5"):
		if fn == "digest" {
			if c, ok := weakDigest(nodeHash(name)); ok {
				a.rep("node-weak-hash", p, c, where)
			}
		}
	case strings.HasPrefix(u, "ML-KEM") || strings.HasPrefix(u, "ML-DSA") || strings.HasPrefix(u, "SLH-DSA"):
		if c, ok := cat.ClassifyAsymKey(name); ok {
			a.rep("node-pqc-algorithm", p, c, where)
		}
	}
}

func suffixBits(bits int, known bool) string {
	if !known || bits <= 0 {
		return ""
	}
	return "-" + strconv.Itoa(bits)
}

func (a *nodeAnalyzer) jsonwebtoken(call sitter.Node, p string, args []sitter.Node) {
	var opts sitter.Node
	var ok bool
	key := ""
	switch lastPart(p) {
	case "sign":
		opts, ok = a.arg(args, 2)
		key = "algorithm"
	case "verify":
		opts, ok = a.arg(args, 2)
		key = "algorithms"
	default:
		return
	}
	if !ok {
		return
	}
	a.joseAlgs(call, p, opts, key)
}

func (a *nodeAnalyzer) joseAlgs(call sitter.Node, p string, opts sitter.Node, key string) {
	v, ok := a.prop(opts, key)
	if !ok {
		return
	}
	var ss []string
	var ns []sitter.Node
	if v.Kind() == "shorthand_property_identifier" {
		if s, ok := a.strs[a.text(v)]; ok {
			ss, ns = []string{s}, []sitter.Node{call}
		} else if o, ok := a.objs[a.text(v)]; ok {
			ss, ns = a.strList(o)
		}
	} else {
		ss, ns = a.strList(v)
	}
	for i, s := range ss {
		if c, rule, ok := joseAlg(s); ok {
			a.rep(rule, p, c, at(ns[i], call))
		}
	}
}

func (a *nodeAnalyzer) jose(call sitter.Node, p string, args []sitter.Node) {
	switch lastPart(p) {
	case "generateKeyPair":
		if n, ok := a.arg(args, 0); ok {
			if s, ok := a.evalString(n); ok {
				if c, rule, ok := joseAlg(s); ok {
					a.rep(rule, p, c, at(n, call))
				}
			}
		}
	case "importPKCS8", "importSPKI", "importX509", "importJWK":
		if n, ok := a.arg(args, 1); ok {
			if s, ok := a.evalString(n); ok {
				if c, rule, ok := joseAlg(s); ok {
					a.rep(rule, p, c, at(n, call))
				}
			}
		}
	case "jwtVerify", "compactVerify", "flattenedVerify", "generalVerify":
		if n, ok := a.arg(args, 2); ok {
			a.joseAlgs(call, p, n, "algorithms")
		}
	}
}

func (a *nodeAnalyzer) forge(call sitter.Node, p string, args []sitter.Node) {
	rest := strings.TrimPrefix(p, "node-forge.")
	switch {
	case rest == "pki.rsa.generateKeyPair" || rest == "rsa.generateKeyPair":
		bits, known := 0, false
		if n, ok := a.arg(args, 0); ok {
			if b, ok := a.evalInt(n); ok {
				bits, known = b, true
			} else {
				bits, known = a.propInt(n, "bits")
			}
		}
		a.rep("node-crypto-rsa", p, sized("RSA", bits, known), call)
	case rest == "pki.privateKeyFromPem" || rest == "pki.publicKeyFromPem" || rest == "pki.rsa.setPublicKey" ||
		rest == "pki.rsa.setPrivateKey" || rest == "pki.setRsaPublicKey" || rest == "pki.setRsaPrivateKey":
		a.rep("node-crypto-rsa", p, sized("RSA", 0, false), call)
	case strings.HasPrefix(rest, "pki.ed25519.") || strings.HasPrefix(rest, "ed25519."):
		a.rep("node-crypto-eddsa", p, cat.ClassifyCurve("Ed25519"), call)
	case rest == "md.md5.create" || rest == "md5.create":
		c, _ := weakDigest("MD5")
		a.rep("node-weak-hash", p, c, call)
	case rest == "md.sha1.create" || rest == "sha1.create":
		c, _ := weakDigest("SHA1")
		a.rep("node-weak-hash", p, c, call)
	case rest == "cipher.createCipher" || rest == "cipher.createDecipher":
		if n, ok := a.arg(args, 0); ok {
			if s, ok := a.evalString(n); ok {
				if c, rule, ok := forgeCipher(s); ok {
					a.rep(rule, p, c, at(n, call))
				}
			}
		}
	}
}

var cryptoJSWeak = map[string]func() (cat.Class, string){
	"MD5":       func() (cat.Class, string) { c, _ := weakDigest("MD5"); return c, "node-weak-hash" },
	"SHA1":      func() (cat.Class, string) { c, _ := weakDigest("SHA1"); return c, "node-weak-hash" },
	"HmacMD5":   func() (cat.Class, string) { return weakMac("MD5"), "node-weak-mac" },
	"HmacSHA1":  func() (cat.Class, string) { return weakMac("SHA1"), "node-weak-mac" },
	"DES":       func() (cat.Class, string) { c, _ := cat.ClassifyCipher("DES"); return c, "node-weak-cipher" },
	"TripleDES": func() (cat.Class, string) { c, _ := cat.ClassifyCipher("DESede"); return c, "node-weak-cipher" },
	"RC4":       func() (cat.Class, string) { c, _ := cat.ClassifyCipher("RC4"); return c, "node-weak-cipher" },
	"RC4Drop":   func() (cat.Class, string) { c, _ := cat.ClassifyCipher("RC4"); return c, "node-weak-cipher" },
}

func (a *nodeAnalyzer) cryptoJS(call sitter.Node, p string, args []sitter.Node) {
	rest := strings.TrimPrefix(strings.TrimPrefix(p, "crypto-js"), ".")
	parts := strings.Split(rest, ".")
	if len(parts) == 0 {
		return
	}
	head := parts[0]
	if head == "algo" && len(parts) > 1 {
		head = parts[1] // CryptoJS.algo.SHA1.create()
	}
	if f, ok := cryptoJSWeak[head]; ok {
		c, rule := f()
		a.rep(rule, p, c, call)
	}
}

// handleMember reports crypto-js mode references (CryptoJS.mode.ECB) that
// are not themselves the object of a longer member chain or a call.
func (a *nodeAnalyzer) handleMember(n sitter.Node) {
	if par, ok := parent(n); ok {
		switch par.Kind() {
		case "member_expression", "subscript_expression":
			if o, ok := field(par, "object"); ok && o.StartByte() == n.StartByte() && o.EndByte() == n.EndByte() {
				return // part of a longer chain
			}
		case "call_expression":
			if f, ok := field(par, "function"); ok && f.StartByte() == n.StartByte() && f.EndByte() == n.EndByte() {
				return // a call, handled by handleCall
			}
		}
	}
	if p := a.resolve(n); p == "crypto-js.mode.ECB" {
		c, _ := cat.ClassifyCipher("AES/ECB/NoPadding")
		a.rep("node-weak-cipher", p, c, n)
	}
}

func (a *nodeAnalyzer) noble(call sitter.Node, p string) {
	parts := strings.Split(p, ".")
	if len(parts) < 3 {
		return
	}
	curveName, op := parts[1], parts[len(parts)-1]
	switch curveName {
	case "p256", "p384", "p521", "secp256k1":
		curve, _ := nodeCurve(curveName)
		if op == "getSharedSecret" {
			a.rep("node-crypto-ecdh", p, ecdhClass(curve), call)
			return
		}
		a.rep("node-crypto-ecdsa", p, pyECDSAClass(curve), call)
	case "ed25519", "ed448":
		curve := "Ed25519"
		if curveName == "ed448" {
			curve = "Ed448"
		}
		a.rep("node-crypto-eddsa", p, cat.ClassifyCurve(curve), call)
	case "x25519", "x448":
		curve := "X25519"
		if curveName == "x448" {
			curve = "X448"
		}
		a.rep("node-crypto-xdh", p, cat.ClassifyCurve(curve), call)
	case "schnorr":
		a.rep("node-crypto-ecdsa", p, pyECDSAClass("secp256k1"), call)
	}
}

func (a *nodeAnalyzer) tweetnacl(call sitter.Node, p string) {
	rest := strings.TrimPrefix(p, "tweetnacl.")
	rest = strings.TrimPrefix(rest, "default.")
	switch {
	case rest == "box" || strings.HasPrefix(rest, "box.") || rest == "scalarMult" || strings.HasPrefix(rest, "scalarMult."):
		a.rep("node-crypto-xdh", p, cat.ClassifyCurve("X25519"), call)
	case rest == "sign" || strings.HasPrefix(rest, "sign."):
		a.rep("node-crypto-eddsa", p, cat.ClassifyCurve("Ed25519"), call)
	}
}

func (a *nodeAnalyzer) jsrsasign(call sitter.Node, p string, args []sitter.Node) {
	rest := strings.TrimPrefix(p, "jsrsasign.")
	switch rest {
	case "KEYUTIL.generateKeypair":
		n, ok := a.arg(args, 0)
		if !ok {
			return
		}
		typ, ok := a.evalString(n)
		if !ok {
			return
		}
		switch strings.ToUpper(typ) {
		case "RSA":
			bits, known := 0, false
			if b, ok := a.arg(args, 1); ok {
				bits, known = a.evalInt(b)
			}
			a.rep("node-crypto-rsa", p, sized("RSA", bits, known), at(n, call))
		case "EC":
			curve := ""
			if b, ok := a.arg(args, 1); ok {
				if s, ok := a.evalString(b); ok {
					curve, _ = nodeCurve(s)
				}
			}
			a.rep("node-ec-key", p, ecKeyClass(curve), at(n, call))
		}
	case "KJUR.crypto.Signature":
		if n, ok := a.arg(args, 0); ok {
			if s, v, ok := a.propString(n, "alg"); ok {
				if c, ok := cat.ClassifySignature(s); ok {
					rule := "node-crypto-rsa"
					if strings.Contains(strings.ToUpper(s), "ECDSA") {
						rule = "node-crypto-ecdsa"
					} else if strings.HasSuffix(strings.ToUpper(s), "WITHDSA") {
						rule = "node-crypto-dsa"
					}
					a.rep(rule, p, c, at(v, call))
				}
			}
		}
	case "KJUR.crypto.MessageDigest":
		if n, ok := a.arg(args, 0); ok {
			if s, v, ok := a.propString(n, "alg"); ok {
				if c, ok := weakDigest(nodeHash(s)); ok {
					a.rep("node-weak-hash", p, c, at(v, call))
				}
			}
		}
	}
}

// handleKeyLiteral reports PEM / DER asymmetric keys embedded in string
// literals (snippets are masked by BuildFinding).
func (a *nodeAnalyzer) handleKeyLiteral(n sitter.Node) {
	t := a.text(n)
	if !strings.Contains(t, "-----BEGIN") && len(t) < 120 {
		return
	}
	v, ok := a.literal(n)
	if !ok {
		v = t // template with substitutions: scan the raw text
	}
	for _, c := range cat.HardcodedKeys(v) {
		a.rep("node-hardcoded-key", "node:crypto.literal", c, n)
	}
}
