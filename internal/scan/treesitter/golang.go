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

// goVar is what variable tracking knows about a local: the kind of key or
// object it holds (ecdsa, ecdh, ecdh-curve, rsa, ed25519, mathrand) and the
// curve when known.
type goVar struct {
	kind  string
	curve string
}

type goAnalyzer struct {
	*collector
	imports map[string]string // local name -> import path
	ints    map[string]int
	vars    map[string]goVar
}

// AnalyzeGo runs the tree-sitter Go detector over one file. path is copied
// into Finding.File unchanged.
func AnalyzeGo(path string, src []byte) []finding.Finding {
	tree, ms, err := run(goGrammar, src)
	if err != nil {
		return nil
	}
	defer tree.Close()
	a := &goAnalyzer{
		collector: newCollector(path, "go", src),
		imports:   map[string]string{},
		ints:      map[string]int{},
		vars:      map[string]goVar{},
	}
	// Pass 1: imports and integer constants (package-level consts may be
	// declared after their use).
	for _, m := range ms {
		if n, ok := m.node("import"); ok {
			a.addImport(n)
		}
		if n, ok := m.node("const"); ok {
			a.addConst(n)
		}
	}
	if len(a.imports) == 0 {
		return nil
	}
	// Pass 2: everything else, in source order.
	for _, m := range ms {
		switch {
		case has(m, "call"):
			a.handleCall(m.caps["call"])
		case has(m, "ref"):
			a.handleRef(m.caps["ref"])
		case has(m, "lit"):
			a.handleLiteral(m)
		case has(m, "assign"):
			a.handleAssign(m.caps["left"], m.caps["right"])
		case has(m, "str"):
			a.handleString(m.caps["str"])
		}
	}
	return a.findings()
}

func has(m match, name string) bool { _, ok := m.caps[name]; return ok }

func (a *goAnalyzer) addImport(spec sitter.Node) {
	p, ok := field(spec, "path")
	if !ok {
		return
	}
	path, err := strconv.Unquote(a.text(p))
	if err != nil {
		return
	}
	local := ""
	if n, ok := field(spec, "name"); ok {
		local = a.text(n)
	} else {
		parts := strings.Split(path, "/")
		local = parts[len(parts)-1]
		if len(parts) > 1 && len(local) > 1 && local[0] == 'v' && isDigitsOnly(local[1:]) {
			local = parts[len(parts)-2]
		}
		if i := strings.LastIndex(local, ".v"); i > 0 && isDigitsOnly(local[i+2:]) { // gopkg.in/x.v2
			local = local[:i]
		}
		local = strings.TrimPrefix(local, "go-")
		local = strings.ReplaceAll(local, "-", "")
	}
	if local == "_" || local == "." {
		return
	}
	a.imports[local] = path
}

func (a *goAnalyzer) addConst(spec sitter.Node) {
	names := []sitter.Node{}
	for i := uint(0); i < spec.NamedChildCount(); i++ {
		if fn := spec.FieldNameForNamedChild(uint32(i)); fn == "name" {
			names = append(names, *spec.NamedChild(i))
		}
	}
	v, ok := field(spec, "value")
	if !ok {
		return
	}
	vals := namedChildren(v)
	for i, n := range names {
		if i < len(vals) {
			if x, ok := a.evalInt(vals[i]); ok {
				a.ints[a.text(n)] = x
			}
		}
	}
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (a *goAnalyzer) evalInt(n sitter.Node) (int, bool) {
	switch n.Kind() {
	case "int_literal":
		x, err := strconv.ParseInt(strings.ReplaceAll(a.text(n), "_", ""), 0, 32)
		return int(x), err == nil
	case "identifier":
		x, ok := a.ints[a.text(n)]
		return x, ok
	case "parenthesized_expression":
		if ch := namedChildren(n); len(ch) == 1 {
			return a.evalInt(ch[0])
		}
	}
	return 0, false
}

// pkgSel resolves `pkg.Name` to (import path, Name) when pkg is an import.
func (a *goAnalyzer) pkgSel(n sitter.Node) (string, string, bool) {
	if n.Kind() != "selector_expression" {
		return "", "", false
	}
	op, ok1 := field(n, "operand")
	fl, ok2 := field(n, "field")
	if !ok1 || !ok2 || op.Kind() != "identifier" {
		return "", "", false
	}
	path, ok := a.imports[a.text(op)]
	if !ok {
		return "", "", false
	}
	if _, shadow := a.vars[a.text(op)]; shadow {
		return "", "", false
	}
	return path, a.text(fl), true
}

func callParts(call sitter.Node) (sitter.Node, []sitter.Node, bool) {
	fn, ok := field(call, "function")
	if !ok {
		return sitter.Node{}, nil, false
	}
	args, ok := field(call, "arguments")
	if !ok {
		return fn, nil, true
	}
	return fn, namedChildren(args), true
}

// curveOf resolves elliptic.P256(), ecdh.P256() or a tracked curve variable.
func (a *goAnalyzer) curveOf(n sitter.Node) (string, bool) {
	if n.Kind() == "call_expression" {
		fn, _, _ := callParts(n)
		if path, name, ok := a.pkgSel(fn); ok && (path == "crypto/elliptic" || path == "crypto/ecdh") {
			switch name {
			case "P224":
				return "P-224", true
			case "P256":
				return "P-256", true
			case "P384":
				return "P-384", true
			case "P521":
				return "P-521", true
			case "X25519":
				return "X25519", true
			}
		}
	}
	if n.Kind() == "identifier" {
		if v, ok := a.vars[a.text(n)]; ok && v.curve != "" {
			return v.curve, true
		}
	}
	return "", false
}

func (a *goAnalyzer) isMathRand(n sitter.Node) bool {
	switch n.Kind() {
	case "identifier":
		return a.vars[a.text(n)].kind == "mathrand"
	case "call_expression":
		fn, _, _ := callParts(n)
		if path, _, ok := a.pkgSel(fn); ok && (path == "math/rand" || path == "math/rand/v2") {
			return true
		}
	case "selector_expression":
		if path, _, ok := a.pkgSel(n); ok && (path == "math/rand" || path == "math/rand/v2") {
			return true
		}
	}
	return false
}

var goTitles = map[string]string{
	"go-rsa-generate-key":         "RSA key generation with crypto/rsa",
	"go-crypto-rsa":               "RSA signature or encryption with crypto/rsa",
	"go-crypto-ecdsa":             "ECDSA with crypto/ecdsa",
	"go-crypto-ecdh":              "ECDH key agreement with crypto/ecdh",
	"go-ec-curve":                 "Elliptic curve (crypto/elliptic, crypto/ecdh)",
	"go-crypto-dsa":               "DSA with crypto/dsa",
	"go-crypto-ed25519":           "Ed25519 signature",
	"go-x25519":                   "X25519 key agreement (golang.org/x/crypto/curve25519)",
	"go-weak-hash":                "Weak hash (MD4, MD5, SHA-1)",
	"go-weak-cipher":              "Weak or broken cipher (DES, 3DES, RC4, Blowfish, CAST5)",
	"go-tls-curve-preferences":    "tls.Config.CurvePreferences without a hybrid PQ group",
	"go-tls-max-version":          "tls.Config.MaxVersion below TLS 1.3",
	"go-tls-min-version":          "tls.Config.MinVersion allows TLS 1.0/1.1",
	"go-tls-insecure-skip-verify": "tls.Config.InsecureSkipVerify",
	"go-tls-cipher-suite":         "Weak TLS cipher suite",
	"go-ssh-key-exchanges":        "ssh.Config.KeyExchanges without a hybrid PQ algorithm",
	"go-ssh-key-algorithm":        "SSH host key / signature algorithm",
	"go-jwt-algorithm":            "JWT/JOSE signing or key-management algorithm",
	"go-math-rand-key":            "Key generated from math/rand",
	"go-hardcoded-key":            "Hardcoded key material in Go source",
}

func (a *goAnalyzer) report(rule, api, library string, c cat.Class, n sitter.Node) int {
	return a.add(rule, goTitles[rule], api, library, c, n)
}

func ecdsaClass(curve string) cat.Class {
	if curve == "" {
		c, _ := cat.ClassifySignature("ECDSA")
		return c
	}
	c := cat.QuantumVulnerable("ECDSA "+curve, "signature", cat.OIDFor(curve, "EC"), "signatures", cat.RecSig)
	if curve == "P-256" {
		c = cat.EscalateP256(c)
	}
	return c
}

func ecdhClass(curve string) cat.Class {
	switch curve {
	case "":
		c, _ := cat.ClassifyKeyAgreement("ECDH")
		return c
	case "X25519":
		return cat.ClassifyCurve("X25519")
	}
	c := cat.QuantumVulnerable("ECDH "+curve, "key-agree", cat.OIDFor("ECDH"), "key-exchange", cat.RecKEM)
	if curve == "P-256" {
		c = cat.EscalateP256(c)
	}
	return c
}

func mathRandClass(base cat.Class) cat.Class {
	c := cat.ClassicalBroken(base.Algorithm, base.Primitive, base.OID, "vulnerable",
		"the key is generated from math/rand, which is predictable (Go 1.26+ ignores the random source for most key generation unless GODEBUG cryptocustomrand=1, but older toolchains use it).", "crypto/rand and "+base.Rec)
	c.Priority = base.Priority
	return c
}

// handleCall classifies package-level crypto calls and method calls on
// tracked keys. Calls whose function is a plain package selector are also
// matched by the "ref" pattern; the selector is consumed here when handled.
func (a *goAnalyzer) handleCall(call sitter.Node) {
	fn, args, ok := callParts(call)
	if !ok {
		return
	}
	if path, name, ok := a.pkgSel(fn); ok {
		if a.pkgCall(path, name, fn, args) {
			a.consume(fn)
		}
		return
	}
	// Method call on a tracked variable: priv.ECDH(peer), k.Sign(...).
	if fn.Kind() != "selector_expression" {
		return
	}
	op, _ := field(fn, "operand")
	fl, _ := field(fn, "field")
	if op.Kind() != "identifier" {
		return
	}
	v, ok := a.vars[a.text(op)]
	if !ok {
		return
	}
	method := a.text(fl)
	api := a.text(op) + "." + method
	switch {
	case v.kind == "ecdh" && method == "ECDH":
		a.report("go-crypto-ecdh", "(*ecdh.PrivateKey).ECDH", "crypto/ecdh", ecdhClass(v.curve), fl)
	case v.kind == "ecdsa" && method == "Sign":
		a.report("go-crypto-ecdsa", "(*ecdsa.PrivateKey).Sign", "crypto/ecdsa", ecdsaClass(v.curve), fl)
	case v.kind == "rsa" && (method == "Sign" || method == "Decrypt"):
		c, _ := cat.ClassifyAsymKey("RSA")
		a.report("go-crypto-rsa", "(*rsa.PrivateKey)."+method, "crypto/rsa", c, fl)
	case v.kind == "ecdh-curve" && method == "GenerateKey":
		// reported on the curve call itself
		_ = api
	}
}

func (a *goAnalyzer) pkgCall(path, name string, fn sitter.Node, args []sitter.Node) bool {
	arg := func(i int) (sitter.Node, bool) {
		if i < len(args) {
			return args[i], true
		}
		return sitter.Node{}, false
	}
	api := lastElem(path) + "." + name
	switch path {
	case "crypto/rsa":
		switch name {
		case "GenerateKey", "GenerateMultiPrimeKey":
			base, _ := cat.ClassifyAsymKey("RSA")
			c := base
			bitsArg := 1
			if name == "GenerateMultiPrimeKey" {
				bitsArg = 2
			}
			if n, ok := arg(bitsArg); ok {
				if bits, ok := a.evalInt(n); ok && bits > 0 {
					c = cat.KeySizeClass(base, "kpg", bits)
				}
			}
			if r, ok := arg(0); ok && a.isMathRand(r) {
				a.report("go-math-rand-key", api, path, mathRandClass(c), fn)
			}
			a.report("go-rsa-generate-key", api, path, c, fn)
			return true
		case "SignPKCS1v15", "SignPSS", "VerifyPKCS1v15", "VerifyPSS":
			c, _ := cat.ClassifySignature("RSA")
			if strings.Contains(name, "PSS") {
				c, _ = cat.ClassifySignature("RSASSA-PSS")
			}
			a.report("go-crypto-rsa", api, path, c, fn)
			return true
		case "EncryptPKCS1v15", "DecryptPKCS1v15", "DecryptPKCS1v15SessionKey", "EncryptOAEP", "DecryptOAEP":
			alg := "RSA/ECB/OAEPPadding"
			if strings.Contains(name, "PKCS1v15") {
				alg = "RSA/ECB/PKCS1Padding"
			}
			c, _ := cat.ClassifyCipher(alg)
			a.report("go-crypto-rsa", api, path, c, fn)
			return true
		}
	case "crypto/ecdsa":
		switch name {
		case "GenerateKey":
			curve := ""
			if n, ok := arg(0); ok {
				if cv, ok := a.curveOf(n); ok {
					curve = cv
					a.consumeTree(n)
				}
			}
			c := ecdsaClass(curve)
			if r, ok := arg(1); ok && a.isMathRand(r) {
				a.report("go-math-rand-key", api, path, mathRandClass(c), fn)
			}
			a.report("go-crypto-ecdsa", api, path, c, fn)
			return true
		case "Sign", "SignASN1", "Verify", "VerifyASN1":
			curve := ""
			ki := 1
			if strings.HasPrefix(name, "Verify") {
				ki = 0
			}
			if n, ok := arg(ki); ok {
				curve = a.vars[a.text(n)].curve
			}
			a.report("go-crypto-ecdsa", api, path, ecdsaClass(curve), fn)
			return true
		}
	case "crypto/elliptic", "crypto/ecdh":
		if a.isConsumed(fn) {
			return true
		}
		switch name {
		case "P224", "P256", "P384", "P521", "X25519":
			cv, _ := a.curveOf(fnCall(fn))
			if cv == "" {
				cv = map[string]string{"P224": "P-224", "P256": "P-256", "P384": "P-384", "P521": "P-521", "X25519": "X25519"}[name]
			}
			a.report("go-ec-curve", api+"()", path, cat.ClassifyCurve(cv), fn)
			return true
		}
	case "crypto/dsa":
		switch name {
		case "GenerateParameters":
			c, _ := cat.ClassifyAsymKey("DSA")
			if n, ok := arg(2); ok {
				if _, sz, ok := a.pkgSel(n); ok {
					bits := map[string]int{"L1024N160": 1024, "L2048N224": 2048, "L2048N256": 2048, "L3072N256": 3072}[sz]
					if bits > 0 {
						c = cat.KeySizeClass(c, "kpg", bits)
					}
					a.consume(n)
				}
			}
			a.report("go-crypto-dsa", api, path, c, fn)
			return true
		case "GenerateKey", "Sign", "Verify":
			c, _ := cat.ClassifyAsymKey("DSA")
			a.report("go-crypto-dsa", api, path, c, fn)
			return true
		}
	case "crypto/ed25519", "golang.org/x/crypto/ed25519":
		switch name {
		case "GenerateKey", "NewKeyFromSeed", "Sign", "Verify", "VerifyWithOptions":
			c, _ := cat.ClassifySignature("Ed25519")
			if name == "GenerateKey" {
				if r, ok := arg(0); ok && a.isMathRand(r) {
					a.report("go-math-rand-key", api, path, mathRandClass(c), fn)
				}
			}
			a.report("go-crypto-ed25519", api, path, c, fn)
			return true
		}
	case "golang.org/x/crypto/curve25519":
		switch name {
		case "X25519", "ScalarMult", "ScalarBaseMult":
			a.report("go-x25519", api, path, cat.ClassifyCurve("X25519"), fn)
			return true
		}
	}
	// Hash and cipher constructors are handled as references so that
	// hmac.New(sha1.New, k) is caught too.
	return a.pkgRef(path, name, fn)
}

// fnCall returns the call expression whose function is fn (fn's parent).
func fnCall(fn sitter.Node) sitter.Node {
	if p, ok := parent(fn); ok && p.Kind() == "call_expression" {
		return p
	}
	return fn
}

func lastElem(path string) string {
	parts := strings.Split(path, "/")
	l := parts[len(parts)-1]
	if len(parts) > 1 && len(l) > 1 && l[0] == 'v' && isDigitsOnly(l[1:]) {
		l = parts[len(parts)-2]
	}
	return l
}

func (a *goAnalyzer) handleRef(sel sitter.Node) {
	if a.isConsumed(sel) {
		return
	}
	path, name, ok := a.pkgSel(sel)
	if !ok {
		return
	}
	if p, ok := parent(sel); ok && p.Kind() == "call_expression" {
		if f, ok := field(p, "function"); ok && f.StartByte() == sel.StartByte() {
			return // handled by handleCall
		}
	}
	a.pkgRef(path, name, sel)
}

// pkgRef classifies a package-level identifier used as a value or called.
func (a *goAnalyzer) pkgRef(path, name string, n sitter.Node) bool {
	api := lastElem(path) + "." + name
	digest := func(alg string) bool {
		c, _ := cat.ClassifyDigest(alg)
		a.report("go-weak-hash", api, path, c, n)
		return true
	}
	cipher := func(alg string) bool {
		c, _ := cat.ClassifyCipher(alg)
		a.report("go-weak-cipher", api, path, c, n)
		return true
	}
	switch path {
	case "crypto/md5":
		if name == "New" || name == "Sum" {
			return digest("MD5")
		}
	case "crypto/sha1":
		if name == "New" || name == "Sum" {
			return digest("SHA-1")
		}
	case "golang.org/x/crypto/md4":
		if name == "New" {
			return digest("MD4")
		}
	case "crypto/des":
		switch name {
		case "NewCipher":
			return cipher("DES")
		case "NewTripleDESCipher":
			return cipher("DESede")
		}
	case "crypto/rc4":
		if name == "NewCipher" {
			return cipher("RC4")
		}
	case "golang.org/x/crypto/blowfish":
		if name == "NewCipher" || name == "NewSaltedCipher" {
			return cipher("Blowfish")
		}
	case "golang.org/x/crypto/cast5":
		if name == "NewCipher" {
			c := cat.ClassicalWeak("CAST5", "block-cipher", "1.2.840.113533.7.66.10", "classical", "64-bit blocks (Sweet32).", cat.RecAES)
			a.report("go-weak-cipher", api, path, c, n)
			return true
		}
	case "crypto/tls":
		if strings.HasPrefix(name, "TLS_") {
			u := strings.ToUpper(name)
			switch {
			case strings.Contains(u, "RC4"):
				c, _ := cat.ClassifyCipher("RC4")
				a.report("go-tls-cipher-suite", api, path, c, n)
				return true
			case strings.Contains(u, "3DES"):
				c, _ := cat.ClassifyCipher("DESede")
				a.report("go-tls-cipher-suite", api, path, c, n)
				return true
			case strings.HasPrefix(u, "TLS_RSA_WITH_"):
				c := cat.QuantumVulnerable("TLS static RSA key exchange ("+name+")", "pke", cat.OIDFor("RSA"), "key-exchange", cat.RecKEM)
				a.report("go-tls-cipher-suite", api, path, c, n)
				return true
			}
		}
		if name == "VersionSSL30" || name == "VersionTLS10" || name == "VersionTLS11" {
			if a.isConsumed(n) {
				return true
			}
			a.tlsMinVersion(name, n)
			return true
		}
	case "golang.org/x/crypto/ssh":
		if c, ok := sshKeyAlgo(name); ok {
			a.report("go-ssh-key-algorithm", api, path, c, n)
			return true
		}
	}
	if isJWTPath(path) {
		alg := strings.TrimPrefix(name, "SigningMethod")
		if alg == name && !isJOSEPath(path) {
			return false
		}
		if c, ok := cat.ClassifyJWT(alg); ok {
			a.report("go-jwt-algorithm", api, path, c, n)
			return true
		}
		if isJOSEPath(path) {
			switch {
			case strings.HasPrefix(name, "ECDH_ES"):
				c, _ := cat.ClassifyKeyAgreement("ECDH")
				c.Algorithm = "JOSE " + name
				a.report("go-jwt-algorithm", api, path, c, n)
				return true
			case name == "RSA1_5" || strings.HasPrefix(name, "RSA_OAEP"):
				c, _ := cat.ClassifyCipher("RSA")
				c.Algorithm = "JOSE " + name
				a.report("go-jwt-algorithm", api, path, c, n)
				return true
			}
		}
	}
	return false
}

func isJWTPath(path string) bool {
	return strings.Contains(path, "jwt") || isJOSEPath(path)
}

func isJOSEPath(path string) bool {
	return strings.Contains(path, "go-jose") || strings.Contains(path, "square/go-jose") || strings.HasSuffix(path, "/jwa")
}

func sshKeyAlgo(name string) (cat.Class, bool) {
	sig := map[string]string{
		"KeyAlgoRSA": "SHA1withRSA", "SigAlgoRSA": "SHA1withRSA",
		"KeyAlgoRSASHA256": "SHA256withRSA", "SigAlgoRSASHA2256": "SHA256withRSA",
		"KeyAlgoRSASHA512": "SHA512withRSA", "SigAlgoRSASHA2512": "SHA512withRSA",
		"KeyAlgoDSA": "SHA1withDSA", "KeyAlgoECDSA256": "SHA256withECDSA",
		"KeyAlgoECDSA384": "SHA384withECDSA", "KeyAlgoECDSA521": "SHA512withECDSA",
		"KeyAlgoSKECDSA256": "SHA256withECDSA",
	}
	if s, ok := sig[name]; ok {
		c, ok := cat.ClassifySignature(s)
		return c, ok
	}
	if name == "KeyAlgoED25519" || name == "KeyAlgoSKED25519" {
		return cat.ClassifySignature("Ed25519")
	}
	return cat.Class{}, false
}

var tlsVersionNames = map[string]string{"VersionSSL30": "SSL 3.0", "VersionTLS10": "TLS 1.0", "VersionTLS11": "TLS 1.1", "VersionTLS12": "TLS 1.2"}

const oidServerAuth = "1.3.6.1.5.5.7.3.1" // id-kp-serverAuth: TLS server authentication

func (a *goAnalyzer) tlsMinVersion(name string, n sitter.Node) {
	v := tlsVersionNames[name]
	c := cat.ClassicalWeak(v, "other", oidServerAuth, "classical", v+" is deprecated (RFC 8996) and has no post-quantum key exchange.", "MinVersion tls.VersionTLS13 (or at least TLS 1.2)")
	a.report("go-tls-min-version", "tls.Config.MinVersion", "crypto/tls", c, n)
}

// tlsField checks one tls.Config / ssh.Config field set in a composite
// literal or an assignment.
func (a *goAnalyzer) tlsField(key string, val sitter.Node, at sitter.Node) {
	switch key {
	case "CurvePreferences":
		var names []string
		hybrid := false
		walkNamed(val, func(n sitter.Node) {
			if path, name, ok := a.pkgSel(n); ok && path == "crypto/tls" {
				a.consume(n)
				if strings.Contains(strings.ToUpper(name), "MLKEM") {
					hybrid = true
				}
				names = append(names, goCurveName(name))
			}
		})
		if hybrid || len(names) == 0 {
			return
		}
		list := strings.Join(names, ", ")
		c := cat.QuantumVulnerable(list, "key-agree", cat.OIDFor(firstCurve(names), "ECDH"), "key-exchange", cat.RecKEM)
		c.Reason = fmt.Sprintf("hybrid PQ key exchange disabled/omitted: CurvePreferences lists only classical curves (%s), which switches off Go 1.24+'s default tls.X25519MLKEM768; these groups are classically secure, quantum-vulnerable (Shor) and exposed to harvest-now-decrypt-later. Add tls.X25519MLKEM768.", list)
		c.Rec = "hybrid X25519MLKEM768 (add tls.X25519MLKEM768 first in CurvePreferences)"
		a.report("go-tls-curve-preferences", "tls.Config.CurvePreferences", "crypto/tls", c, at)
	case "MinVersion":
		if path, name, ok := a.pkgSel(val); ok && path == "crypto/tls" {
			if _, weak := tlsVersionNames[name]; weak && name != "VersionTLS12" {
				a.consume(val)
				a.tlsMinVersion(name, at)
			}
		}
	case "MaxVersion":
		if path, name, ok := a.pkgSel(val); ok && path == "crypto/tls" {
			if v, ok := tlsVersionNames[name]; ok {
				a.consume(val)
				c := cat.QuantumVulnerable("TLS max "+v, "key-agree", cat.OIDFor("ECDH"), "key-exchange", cat.RecKEM)
				c.Reason = fmt.Sprintf("MaxVersion %s rules out TLS 1.3, so hybrid X25519MLKEM768 can never be negotiated; the classical key exchange is quantum-vulnerable (Shor) and exposed to harvest-now-decrypt-later.", v)
				a.report("go-tls-max-version", "tls.Config.MaxVersion", "crypto/tls", c, at)
			}
		}
	case "InsecureSkipVerify":
		if val.Kind() == "true" {
			c := cat.ClassicalBroken("TLS certificate verification disabled", "other", oidServerAuth, "classical",
				"InsecureSkipVerify accepts any certificate, so connections are open to man-in-the-middle attacks regardless of the key exchange.", "verified certificates (set RootCAs or VerifyPeerCertificate)")
			a.report("go-tls-insecure-skip-verify", "tls.Config.InsecureSkipVerify", "crypto/tls", c, at)
		}
	case "KeyExchanges":
		var names []string
		hybrid := false
		walkNamed(val, func(n sitter.Node) {
			t := ""
			switch n.Kind() {
			case "interpreted_string_literal", "raw_string_literal":
				t = unquoteGo(a.text(n))
				a.consume(n)
			case "selector_expression":
				if _, name, ok := a.pkgSel(n); ok {
					t = name
					a.consume(n)
				}
			}
			if t == "" {
				return
			}
			l := strings.ToLower(t)
			if strings.Contains(l, "mlkem") || strings.Contains(l, "sntrup") {
				hybrid = true
			}
			names = append(names, t)
		})
		if hybrid || len(names) == 0 {
			return
		}
		list := strings.Join(names, ", ")
		c := cat.QuantumVulnerable("SSH KEX "+list, "key-agree", cat.OIDFor("ECDH"), "key-exchange", cat.RecKEM)
		c.Reason = fmt.Sprintf("hybrid PQ key exchange disabled/omitted: ssh.Config.KeyExchanges lists only classical algorithms (%s); add mlkem768x25519-sha256.", list)
		c.Rec = "hybrid mlkem768x25519-sha256"
		a.report("go-ssh-key-exchanges", "ssh.Config.KeyExchanges", "golang.org/x/crypto/ssh", c, at)
	}
}

func firstCurve(names []string) string {
	if len(names) > 0 {
		return names[0]
	}
	return "ECDH"
}

func goCurveName(name string) string {
	switch name {
	case "CurveP256":
		return "P-256"
	case "CurveP384":
		return "P-384"
	case "CurveP521":
		return "P-521"
	}
	return name
}

func walkNamed(n sitter.Node, fn func(sitter.Node)) {
	fn(n)
	for _, ch := range namedChildren(n) {
		walkNamed(ch, fn)
	}
}

func unquoteGo(s string) string {
	if v, err := strconv.Unquote(s); err == nil {
		return v
	}
	return strings.Trim(s, "`\"")
}

func (a *goAnalyzer) handleLiteral(m match) {
	pkg, _ := m.node("lpkg")
	typ, _ := m.node("ltype")
	body, _ := m.node("body")
	path := a.imports[a.text(pkg)]
	t := a.text(typ)
	if !(path == "crypto/tls" && t == "Config") && !(path == "golang.org/x/crypto/ssh" && (t == "Config" || t == "ClientConfig" || t == "ServerConfig")) {
		return
	}
	for _, el := range namedChildren(body) {
		if el.Kind() != "keyed_element" {
			continue
		}
		k, ok1 := field(el, "key")
		v, ok2 := field(el, "value")
		if !ok1 || !ok2 {
			continue
		}
		v = unwrapLiteral(v)
		a.tlsField(strings.TrimSpace(a.text(k)), v, k)
	}
}

func unwrapLiteral(n sitter.Node) sitter.Node {
	if n.Kind() == "literal_element" {
		if ch := namedChildren(n); len(ch) == 1 {
			return ch[0]
		}
	}
	return n
}

// handleAssign tracks variables (`k, _ := ecdsa.GenerateKey(...)`) and
// tls/ssh config fields set by assignment (`cfg.CurvePreferences = ...`).
func (a *goAnalyzer) handleAssign(left, right sitter.Node) {
	ls, rs := namedChildren(left), namedChildren(right)
	if left.Kind() == "identifier" {
		ls = []sitter.Node{left}
	}
	if len(ls) == 0 || len(rs) == 0 {
		return
	}
	if len(ls) == 1 && len(rs) == 1 && ls[0].Kind() == "selector_expression" {
		if fl, ok := field(ls[0], "field"); ok {
			a.tlsField(a.text(fl), rs[0], fl)
		}
		return
	}
	if len(rs) != 1 || rs[0].Kind() != "call_expression" {
		return
	}
	v, ok := a.describe(rs[0])
	if !ok {
		return
	}
	for i, l := range ls {
		if l.Kind() != "identifier" || a.text(l) == "_" {
			continue
		}
		if v.kind == "ed25519" || i == 0 {
			a.vars[a.text(l)] = v
		}
	}
}

// describe says what a call returns, for variable tracking.
func (a *goAnalyzer) describe(call sitter.Node) (goVar, bool) {
	fn, args, _ := callParts(call)
	if path, name, ok := a.pkgSel(fn); ok {
		switch {
		case path == "crypto/ecdsa" && name == "GenerateKey":
			v := goVar{kind: "ecdsa"}
			if len(args) > 0 {
				v.curve, _ = a.curveOf(args[0])
			}
			return v, true
		case path == "crypto/rsa" && (name == "GenerateKey" || name == "GenerateMultiPrimeKey"):
			return goVar{kind: "rsa"}, true
		case (path == "crypto/ed25519" || path == "golang.org/x/crypto/ed25519") && name == "GenerateKey":
			return goVar{kind: "ed25519"}, true
		case path == "crypto/ecdh" || path == "crypto/elliptic":
			if cv, ok := a.curveOf(call); ok {
				return goVar{kind: "ecdh-curve", curve: cv}, true
			}
		case (path == "math/rand" || path == "math/rand/v2") && (name == "New" || name == "NewSource"):
			return goVar{kind: "mathrand"}, true
		}
		return goVar{}, false
	}
	// curve.GenerateKey(...) where curve is ecdh.P256() or a tracked curve.
	if fn.Kind() == "selector_expression" {
		op, _ := field(fn, "operand")
		fl, _ := field(fn, "field")
		if a.text(fl) == "GenerateKey" || a.text(fl) == "NewPrivateKey" {
			if cv, ok := a.curveOf(op); ok {
				return goVar{kind: "ecdh", curve: cv}, true
			}
		}
	}
	return goVar{}, false
}

func (a *goAnalyzer) handleString(n sitter.Node) {
	if a.isConsumed(n) {
		return
	}
	raw := a.text(n)
	if len(raw) < 24 {
		return
	}
	v := unquoteGo(raw)
	for _, c := range cat.HardcodedKeys(v) {
		a.report("go-hardcoded-key", "PEM/DER key literal", "source", c, n)
	}
}
