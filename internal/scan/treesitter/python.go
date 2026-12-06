// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/radumarias/pqcscope/internal/finding"
	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

// pyKey scopes a tracked name to the function that assigns it (0 is the
// module scope).
type pyKey struct {
	scope uint
	name  string
}

// pyBytes is the known length of a byte string held in a variable; reported
// is set when the value was already reported where it was created (for
// example AESGCM.generate_key(bit_length=128)).
type pyBytes struct {
	n        int
	reported bool
}

type pyAnalyzer struct {
	*collector
	imports map[string]string // local name -> qualified dotted path
	strs    map[pyKey]string
	ints    map[pyKey]int
	blens   map[pyKey]pyBytes
	dead    map[pyKey]bool // parameters and names assigned more than once
}

// AnalyzePython runs the tree-sitter Python detector over one file. It
// resolves imports and aliases (import hashlib as h, from
// cryptography.hazmat.primitives.asymmetric import rsa as r) and reports only
// calls and references that resolve to a known crypto API, so comments,
// strings and look-alike local names are not matched.
func AnalyzePython(path string, src []byte) []finding.Finding {
	tree, ms, err := run(pythonGrammar, src)
	if err != nil {
		return nil
	}
	defer tree.Close()
	a := &pyAnalyzer{
		collector: newCollector(path, "python", src),
		imports:   map[string]string{},
		strs:      map[pyKey]string{},
		ints:      map[pyKey]int{},
		blens:     map[pyKey]pyBytes{},
		dead:      map[pyKey]bool{},
	}
	// Pass 1: imports, and names that shadow them.
	shadow := map[string]bool{}
	for _, m := range ms {
		switch {
		case has(m, "import"):
			a.addImport(m.caps["import"])
		case has(m, "from"):
			a.addFrom(m.caps["from"])
		case has(m, "assign"):
			if n, ok := m.node("aname"); ok && !inExceptClause(n) {
				// Assignments in except handlers are usually the
				// `except ImportError: mlkem = None` fallback and
				// must not unbind a successful import.
				shadow[a.text(n)] = true
			}
		case has(m, "params"):
			for _, n := range pyParamNames(m.caps["params"]) {
				shadow[a.text(n)] = true
				a.dead[pyKey{a.scopeOf(n), a.text(n)}] = true
			}
		}
	}
	for name := range shadow {
		delete(a.imports, name)
	}
	if len(a.imports) == 0 && !hasMethodHint(src) {
		return nil
	}
	// Pass 2: constants, key lengths (source order, scoped per function).
	for _, m := range ms {
		if has(m, "assign") {
			a.handleAssign(m.caps["aname"], m.caps["aval"])
		}
	}
	// Pass 3: calls, references and JWT header dictionaries.
	for _, m := range ms {
		switch {
		case has(m, "call"):
			a.handleCall(m.caps["call"])
		case has(m, "attr"):
			a.handleAttr(m.caps["attr"])
		case has(m, "dict"):
			a.handleDict(m.caps["dict"])
		}
	}
	a.hideHybridClassical()
	return a.findings()
}

// inExceptClause reports whether n sits inside an except or except* handler.
func inExceptClause(n sitter.Node) bool {
	for p, ok := parent(n); ok; p, ok = parent(p) {
		switch p.Kind() {
		case "except_clause", "except_group_clause":
			return true
		case "function_definition", "module":
			return false
		}
	}
	return false
}

// hideHybridClassical drops X25519/X448 findings when the same file already
// uses ML-KEM. Those calls are the classical half of a hybrid construction
// (for example paramiko's mlkem768x25519-sha256), which is the recommended
// migration, not a standalone quantum-vulnerable exchange.
func (a *pyAnalyzer) hideHybridClassical() {
	hasPyCAMLKEM := false
	for _, r := range a.recs {
		if r.hidden {
			continue
		}
		if r.rule == "python-pqc-algorithm" && r.library == "cryptography" && strings.Contains(strings.ToUpper(r.cls.Algorithm), "ML-KEM") {
			hasPyCAMLKEM = true
			break
		}
	}
	if !hasPyCAMLKEM {
		return
	}
	// Only the PyCA X25519/X448 APIs in this file; PyNaCl or other libraries
	// in the same file are independent uses.
	for _, r := range a.recs {
		if r.rule == "python-crypto-xdh" && r.library == "cryptography" && (r.cls.Algorithm == "X25519" || r.cls.Algorithm == "X448") {
			r.hidden = true
		}
	}
}

// hasMethodHint reports whether a file without crypto imports can still have
// a finding: ssl / pyOpenSSL contexts are often received as parameters.
func hasMethodHint(src []byte) bool {
	s := string(src)
	return strings.Contains(s, "set_ecdh_curve") || strings.Contains(s, "set_tmp_ecdh")
}

var pyTitles = map[string]string{
	"python-rsa-generate-private-key": "RSA key generation with PyCA cryptography",
	"python-rsa-key":                  "RSA key generation or import",
	"python-crypto-rsa":               "RSA signature or encryption padding",
	"python-ec-key":                   "Elliptic-curve key generation or import",
	"python-ec-curve":                 "Elliptic curve",
	"python-crypto-ecdsa":             "ECDSA signature",
	"python-crypto-ecdh":              "ECDH key agreement",
	"python-crypto-eddsa":             "Ed25519 / Ed448 signature",
	"python-crypto-xdh":               "X25519 / X448 key agreement",
	"python-crypto-dh":                "Finite-field Diffie-Hellman",
	"python-crypto-dsa":               "DSA signature",
	"python-ssh-key":                  "SSH key (paramiko)",
	"python-weak-hash":                "Weak hash (MD4, MD5, SHA-1, SHA-224)",
	"python-weak-mac":                 "HMAC over MD5 or SHA-1",
	"python-weak-kdf":                 "PBKDF2 over HMAC-MD5 or HMAC-SHA1",
	"python-weak-cipher":              "Weak or broken cipher or mode (DES, 3DES, RC4, RC2, Blowfish, CAST5, AES-ECB)",
	"python-aes-key-size":             "AES with a 128- or 192-bit key",
	"python-jwt-algorithm":            "JWT/JOSE signing algorithm",
	"python-jwk-generate":             "JWK key generation",
	"python-tls-ecdh-curve":           "TLS ECDH curve pinned (no hybrid PQ group)",
	"python-pqc-algorithm":            "Post-quantum algorithm",
}

func (a *pyAnalyzer) report(rule, api, library string, c cat.Class, n sitter.Node) int {
	return a.add(rule, pyTitles[rule], api, library, c, n)
}

// ---- imports and scopes ----------------------------------------------------

func (a *pyAnalyzer) addImport(stmt sitter.Node) {
	for _, ch := range pyFieldAll(stmt, "name") {
		switch ch.Kind() {
		case "dotted_name":
			// import a.b.c binds a, and a.b.c resolves through attributes.
			full := a.text(ch)
			root := full
			if i := strings.IndexByte(full, '.'); i > 0 {
				root = full[:i]
			}
			a.imports[root] = root
		case "aliased_import":
			n, ok1 := field(ch, "name")
			al, ok2 := field(ch, "alias")
			if ok1 && ok2 {
				a.imports[a.text(al)] = a.text(n)
			}
		}
	}
}

func (a *pyAnalyzer) addFrom(stmt sitter.Node) {
	mod, ok := field(stmt, "module_name")
	if !ok || mod.Kind() != "dotted_name" {
		return // relative imports name project modules, not crypto libraries
	}
	base := a.text(mod)
	for _, ch := range pyFieldAll(stmt, "name") {
		switch ch.Kind() {
		case "dotted_name":
			a.imports[a.text(ch)] = base + "." + a.text(ch)
		case "aliased_import":
			n, ok1 := field(ch, "name")
			al, ok2 := field(ch, "alias")
			if ok1 && ok2 {
				a.imports[a.text(al)] = base + "." + a.text(n)
			}
		}
	}
}

// pyFieldAll returns every child of n stored under field name.
func pyFieldAll(n sitter.Node, name string) []sitter.Node {
	var out []sitter.Node
	for i := uint(0); i < n.NamedChildCount(); i++ {
		if n.FieldNameForNamedChild(uint32(i)) == name {
			if ch := n.NamedChild(i); ch != nil {
				out = append(out, *ch)
			}
		}
	}
	return out
}

func pyParamNames(params sitter.Node) []sitter.Node {
	var out []sitter.Node
	for _, p := range namedChildren(params) {
		switch p.Kind() {
		case "identifier":
			out = append(out, p)
		case "default_parameter", "typed_default_parameter":
			if n, ok := field(p, "name"); ok && n.Kind() == "identifier" {
				out = append(out, n)
			}
		case "typed_parameter", "list_splat_pattern", "dictionary_splat_pattern":
			for _, c := range namedChildren(p) {
				if c.Kind() == "identifier" {
					out = append(out, c)
					break
				}
			}
		}
	}
	return out
}

// scopeOf returns a key for the innermost function or lambda around n.
func (a *pyAnalyzer) scopeOf(n sitter.Node) uint {
	for p, ok := parent(n); ok; p, ok = parent(p) {
		if p.Kind() == "function_definition" || p.Kind() == "lambda" {
			return p.StartByte() + 1
		}
	}
	return 0
}

// lookup finds a tracked name in n's function scope, then the module scope.
func (a *pyAnalyzer) lookup(n sitter.Node) (pyKey, bool) {
	name := a.text(n)
	sc := a.scopeOf(n)
	k := pyKey{sc, name}
	if a.dead[k] {
		return k, false
	}
	if a.known(k) || sc == 0 {
		return k, a.known(k)
	}
	g := pyKey{0, name}
	if a.dead[g] {
		return g, false
	}
	return g, a.known(g)
}

func (a *pyAnalyzer) known(k pyKey) bool {
	_, s := a.strs[k]
	_, i := a.ints[k]
	_, b := a.blens[k]
	return s || i || b
}

func (a *pyAnalyzer) handleAssign(name, val sitter.Node) {
	k := pyKey{a.scopeOf(name), a.text(name)}
	if a.dead[k] {
		return
	}
	s, sok := a.evalString(val)
	i, iok := a.evalInt(val)
	b, bok := a.evalBytes(val)
	if a.known(k) {
		// Reassigned: keep the value only when it is the same.
		same := (sok && a.strs[k] == s) || (iok && a.ints[k] == i) || (bok && a.blens[k].n == b.n)
		if !same {
			delete(a.strs, k)
			delete(a.ints, k)
			delete(a.blens, k)
			a.dead[k] = true
		}
		return
	}
	if sok {
		a.strs[k] = s
	}
	if iok {
		a.ints[k] = i
	}
	if bok {
		a.blens[k] = b
	}
	if !sok && !iok && !bok {
		a.dead[k] = true // assigned something unknown: never resolve it
	}
}

// ---- name resolution -------------------------------------------------------

// qualify resolves an identifier or attribute chain whose root is an import
// to its dotted path ("h.md5" with `import hashlib as h` -> "hashlib.md5").
func (a *pyAnalyzer) qualify(n sitter.Node) string {
	switch n.Kind() {
	case "identifier":
		return a.imports[a.text(n)]
	case "attribute":
		obj, ok1 := field(n, "object")
		at, ok2 := field(n, "attribute")
		if !ok1 || !ok2 {
			return ""
		}
		q := a.qualify(obj)
		if q == "" {
			return ""
		}
		return q + "." + a.text(at)
	}
	return ""
}

// canon maps a qualified path to the short form the tables below use.
func (a *pyAnalyzer) canon(n sitter.Node) string { return pyCanon(a.qualify(n)) }

func pyCanon(q string) string {
	if q == "" {
		return ""
	}
	for _, p := range [][2]string{
		{"cryptography.hazmat.primitives.", "pyca:"},
		{"cryptography.hazmat.decrepit.", "pyca:"},
		{"Cryptodome.", "pcd:"},
		{"Crypto.", "pcd:"},
		{"ecdsa.keys.", "ecdsa."},
		{"ecdsa.curves.", "ecdsa."},
		{"ecdsa.ecdh.", "ecdsa."},
		{"jwt.api_jwt.", "jwt."},
		{"jwt.api_jws.", "jwt."},
		{"jose.constants.", "jose."},
	} {
		if strings.HasPrefix(q, p[0]) {
			return p[1] + q[len(p[0]):]
		}
	}
	if strings.HasPrefix(q, "paramiko.") {
		parts := strings.Split(q, ".")
		if len(parts) >= 3 && strings.ToLower(parts[1]) == parts[1] && strings.HasSuffix(parts[2], "Key") {
			return "paramiko." + strings.Join(parts[2:], ".")
		}
	}
	return q
}

// ---- value evaluation ------------------------------------------------------

func (a *pyAnalyzer) evalString(n sitter.Node) (string, bool) {
	switch n.Kind() {
	case "string":
		s, _, ok := a.stringValue(n)
		return s, ok
	case "concatenated_string":
		var b strings.Builder
		for _, ch := range namedChildren(n) {
			s, ok := a.evalString(ch)
			if !ok {
				return "", false
			}
			b.WriteString(s)
		}
		return b.String(), true
	case "parenthesized_expression":
		if ch := namedChildren(n); len(ch) == 1 {
			return a.evalString(ch[0])
		}
	case "identifier":
		if k, ok := a.lookup(n); ok {
			v, ok := a.strs[k]
			return v, ok
		}
	}
	return "", false
}

// stringValue decodes a string literal. isBytes is true for b"" literals.
// f-strings with interpolations are not evaluated.
func (a *pyAnalyzer) stringValue(n sitter.Node) (s string, isBytes, ok bool) {
	var start, end *sitter.Node
	for i := uint(0); i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		switch ch.Kind() {
		case "string_start":
			start = ch
		case "string_end":
			end = ch
		case "interpolation":
			return "", false, false
		}
	}
	if start == nil || end == nil || end.StartByte() < start.EndByte() {
		return "", false, false
	}
	prefix := strings.ToLower(strings.TrimRight(a.text(*start), `"'`))
	raw := string(a.src[start.EndByte():end.StartByte()])
	isBytes = strings.Contains(prefix, "b")
	if strings.Contains(prefix, "r") {
		return raw, isBytes, true
	}
	v, ok := pyUnescape(raw)
	return v, isBytes, ok
}

// pyUnescape decodes the escape sequences of a non-raw literal.
func pyUnescape(s string) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		i++
		switch e := s[i]; e {
		case '\n':
		case '\\', '\'', '"':
			b.WriteByte(e)
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte(7)
		case 'b':
			b.WriteByte(8)
		case 'f':
			b.WriteByte(12)
		case 'v':
			b.WriteByte(11)
		case 'x':
			if i+2 >= len(s) {
				return "", false
			}
			x, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", false
			}
			b.WriteByte(byte(x))
			i += 2
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			x, _ := strconv.ParseUint(s[i:j], 8, 16)
			b.WriteByte(byte(x))
			i = j - 1
		default:
			return "", false // \N{...}, \u, \U: not needed for key lengths or names
		}
	}
	return b.String(), true
}

func (a *pyAnalyzer) evalInt(n sitter.Node) (int, bool) {
	switch n.Kind() {
	case "integer":
		t := strings.ReplaceAll(strings.ToLower(a.text(n)), "_", "")
		base := 10
		switch {
		case strings.HasPrefix(t, "0x"):
			base, t = 16, t[2:]
		case strings.HasPrefix(t, "0o"):
			base, t = 8, t[2:]
		case strings.HasPrefix(t, "0b"):
			base, t = 2, t[2:]
		}
		x, err := strconv.ParseInt(t, base, 32)
		return int(x), err == nil
	case "identifier":
		if k, ok := a.lookup(n); ok {
			v, ok := a.ints[k]
			return v, ok
		}
	case "parenthesized_expression":
		if ch := namedChildren(n); len(ch) == 1 {
			return a.evalInt(ch[0])
		}
	case "binary_operator":
		l, ok1 := field(n, "left")
		r, ok2 := field(n, "right")
		op, ok3 := field(n, "operator")
		if !ok1 || !ok2 || !ok3 {
			return 0, false
		}
		x, ok1 := a.evalInt(l)
		y, ok2 := a.evalInt(r)
		if !ok1 || !ok2 {
			return 0, false
		}
		switch a.text(op) {
		case "*":
			if x > -1<<20 && x < 1<<20 && y > -1<<20 && y < 1<<20 {
				return x * y, true
			}
		case "+":
			return x + y, true
		case "-":
			return x - y, true
		case "//":
			if y != 0 {
				return x / y, true
			}
		case "<<":
			if y >= 0 && y < 31 {
				return x << uint(y), true
			}
		}
	}
	return 0, false
}

// pyDigestLen is the output size in bytes of hashlib digests, for keys such
// as hashlib.md5(p).digest().
var pyDigestLen = map[string]int{"md5": 16, "sha1": 20, "sha224": 28, "sha256": 32, "sha384": 48, "sha512": 64}

// evalBytes returns the length of a byte string: a literal, os.urandom(n),
// secrets.token_bytes(n), get_random_bytes(n), bytes(n), AESGCM.generate_key,
// a hashlib digest, a [:n] slice or a tracked variable.
func (a *pyAnalyzer) evalBytes(n sitter.Node) (pyBytes, bool) {
	switch n.Kind() {
	case "string":
		s, _, ok := a.stringValue(n)
		if !ok {
			return pyBytes{}, false
		}
		return pyBytes{n: len(s)}, true
	case "identifier":
		if k, ok := a.lookup(n); ok {
			v, ok := a.blens[k]
			return v, ok
		}
	case "parenthesized_expression":
		if ch := namedChildren(n); len(ch) == 1 {
			return a.evalBytes(ch[0])
		}
	case "binary_operator":
		l, _ := field(n, "left")
		r, _ := field(n, "right")
		op, ok := field(n, "operator")
		if !ok || a.text(op) != "*" {
			return pyBytes{}, false
		}
		if b, ok := a.evalBytes(l); ok {
			if k, ok := a.evalInt(r); ok && k >= 0 && k < 1<<16 {
				return pyBytes{n: b.n * k}, true
			}
		}
	case "subscript":
		v, ok1 := field(n, "value")
		sl, ok2 := field(n, "subscript")
		if !ok1 || !ok2 || sl.Kind() != "slice" {
			return pyBytes{}, false
		}
		stop, ok := a.sliceStop(sl)
		if !ok {
			return pyBytes{}, false
		}
		if b, ok := a.evalBytes(v); ok && b.n < stop {
			return pyBytes{n: b.n}, true
		}
		return pyBytes{n: stop}, true
	case "call":
		fn, ok := field(n, "function")
		if !ok {
			return pyBytes{}, false
		}
		pos, kw := a.args(n)
		arg := func(i int, name string) (sitter.Node, bool) { return pyArg(pos, kw, i, name) }
		switch cn := a.canon(fn); cn {
		case "os.urandom", "secrets.token_bytes", "pcd:Random.get_random_bytes", "random.randbytes":
			x, ok := arg(0, "n")
			if !ok {
				if cn == "secrets.token_bytes" {
					return pyBytes{n: 32}, true // DEFAULT_ENTROPY
				}
				return pyBytes{}, false
			}
			if k, ok := a.evalInt(x); ok {
				return pyBytes{n: k}, true
			}
		case "pyca:ciphers.aead.AESGCM.generate_key", "pyca:ciphers.aead.AESCCM.generate_key",
			"pyca:ciphers.aead.AESOCB3.generate_key", "pyca:ciphers.aead.AESGCMSIV.generate_key",
			"pyca:ciphers.aead.AESSIV.generate_key":
			if x, ok := arg(0, "bit_length"); ok {
				if k, ok := a.evalInt(x); ok {
					return pyBytes{n: k / 8, reported: k < 256 && !strings.Contains(cn, "AESSIV")}, true
				}
			}
		}
		if fn.Kind() == "identifier" && (a.text(fn) == "bytes" || a.text(fn) == "bytearray") && len(pos) == 1 && len(kw) == 0 {
			if k, ok := a.evalInt(pos[0]); ok {
				return pyBytes{n: k}, true
			}
		}
		if fn.Kind() == "attribute" {
			obj, _ := field(fn, "object")
			meth, _ := field(fn, "attribute")
			switch a.text(meth) {
			case "encode":
				if s, ok := a.evalString(obj); ok && len(pos) == 0 {
					return pyBytes{n: len(s)}, true
				}
			case "digest":
				if obj.Kind() == "call" {
					if f2, ok := field(obj, "function"); ok {
						q := a.canon(f2)
						if strings.HasPrefix(q, "hashlib.") {
							if l, ok := pyDigestLen[strings.TrimPrefix(q, "hashlib.")]; ok {
								return pyBytes{n: l}, true
							}
						}
					}
				}
			}
		}
	}
	return pyBytes{}, false
}

// sliceStop returns n for a [:n] or [0:n] slice.
func (a *pyAnalyzer) sliceStop(sl sitter.Node) (int, bool) {
	var parts [][]sitter.Node
	cur := []sitter.Node{}
	for i := uint(0); i < sl.ChildCount(); i++ {
		ch := sl.Child(i)
		if ch == nil {
			continue
		}
		if a.text(*ch) == ":" && !ch.IsNamed() {
			parts = append(parts, cur)
			cur = []sitter.Node{}
			continue
		}
		cur = append(cur, *ch)
	}
	parts = append(parts, cur)
	if len(parts) != 2 || len(parts[1]) != 1 {
		return 0, false
	}
	if len(parts[0]) == 1 {
		if x, ok := a.evalInt(parts[0][0]); !ok || x != 0 {
			return 0, false
		}
	} else if len(parts[0]) != 0 {
		return 0, false
	}
	x, ok := a.evalInt(parts[1][0])
	return x, ok && x > 0
}

// args splits a call's arguments into positional ones and keywords.
func (a *pyAnalyzer) args(call sitter.Node) ([]sitter.Node, map[string]sitter.Node) {
	kw := map[string]sitter.Node{}
	var pos []sitter.Node
	al, ok := field(call, "arguments")
	if !ok || al.Kind() != "argument_list" {
		return nil, kw
	}
	for _, ch := range namedChildren(al) {
		switch ch.Kind() {
		case "keyword_argument":
			n, ok1 := field(ch, "name")
			v, ok2 := field(ch, "value")
			if ok1 && ok2 {
				kw[a.text(n)] = v
			}
		case "list_splat", "dictionary_splat":
			pos = append(pos, ch) // unknown arity: keep indices honest
		default:
			pos = append(pos, ch)
		}
	}
	return pos, kw
}

func pyArg(pos []sitter.Node, kw map[string]sitter.Node, i int, name string) (sitter.Node, bool) {
	if name != "" {
		if v, ok := kw[name]; ok {
			return v, true
		}
	}
	if i >= 0 && i < len(pos) {
		if k := pos[i].Kind(); k == "list_splat" || k == "dictionary_splat" {
			return sitter.Node{}, false
		}
		return pos[i], true
	}
	return sitter.Node{}, false
}
