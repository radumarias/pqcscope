// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	"github.com/radumarias/pqcscope/internal/finding"
	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

type rustVar struct {
	kind  string // ecdsa, ecdh, ed25519, x25519, rsa
	curve string
	crate string
}

type rustAnalyzer struct {
	*collector
	uses  map[string]string // local name -> full path (a::b::C)
	globs []string          // prefixes from `use a::b::*`
	ints  map[string]int
	vars  map[string]rustVar
}

// AnalyzeRust runs the tree-sitter Rust detector over one file. It resolves
// `use` paths and aliases, then classifies calls into RustCrypto crates (rsa,
// p256, p384, p521, k256, ecdsa, ed25519-dalek, x25519-dalek, dsa, sha1, md-5 /
// md5, md4, des, rc4, blowfish), ring, openssl, rustls and jsonwebtoken,
// method calls on tracked keys (sk.sign, secret.diffie_hellman), literal key
// sizes, and hardcoded PEM/DER keys.
func AnalyzeRust(path string, src []byte) []finding.Finding {
	tree, ms, err := run(rustGrammar, src)
	if err != nil {
		return nil
	}
	defer tree.Close()
	a := &rustAnalyzer{
		collector: newCollector(path, "rust", src),
		uses:      map[string]string{},
		ints:      map[string]int{},
		vars:      map[string]rustVar{},
	}
	for _, m := range ms {
		if n, ok := m.node("use"); ok {
			if arg, ok := field(n, "argument"); ok {
				a.addUse(arg, "")
			}
			a.consumeTree(n)
		}
		if n, ok := m.node("const"); ok {
			name, ok1 := field(n, "name")
			val, ok2 := field(n, "value")
			if ok1 && ok2 {
				if x, ok := a.evalInt(val); ok {
					a.ints[a.text(name)] = x
				}
			}
		}
	}
	for _, m := range ms {
		switch {
		case has(m, "let"):
			a.handleLet(m.caps["pat"], m.caps["val"])
		case has(m, "fieldset"):
			a.handleFieldSet(m.caps["fname"], m.caps["fval"])
		case has(m, "call"):
			a.handleCall(m.caps["call"])
		case has(m, "path"):
			a.handlePath(m.caps["path"])
		case has(m, "macro"):
			a.handleMacro(m.caps["macro"])
		case has(m, "variant"):
			a.handleVariant(m.caps["vname"])
		case has(m, "str"):
			a.handleString(m.caps["str"])
		}
	}
	return a.findings()
}

// addUse records local names introduced by a use tree.
func (a *rustAnalyzer) addUse(n sitter.Node, prefix string) {
	join := func(p, s string) string {
		if p == "" {
			return s
		}
		return p + "::" + s
	}
	switch n.Kind() {
	case "identifier", "scoped_identifier", "crate", "self", "super":
		full := join(prefix, compactPath(a.text(n)))
		segs := strings.Split(full, "::")
		last := segs[len(segs)-1]
		if last == "self" && len(segs) > 1 {
			full = strings.Join(segs[:len(segs)-1], "::")
			last = segs[len(segs)-2]
		}
		a.uses[last] = full
	case "use_as_clause":
		p, _ := field(n, "path")
		al, _ := field(n, "alias")
		full := join(prefix, compactPath(a.text(p)))
		if strings.HasSuffix(full, "::self") {
			full = strings.TrimSuffix(full, "::self")
		}
		a.uses[a.text(al)] = full
	case "scoped_use_list":
		p := prefix
		if pn, ok := field(n, "path"); ok {
			p = join(prefix, compactPath(a.text(pn)))
		}
		if l, ok := field(n, "list"); ok {
			a.addUse(l, p)
		}
	case "use_list":
		for _, ch := range namedChildren(n) {
			a.addUse(ch, prefix)
		}
	case "use_wildcard":
		for _, ch := range namedChildren(n) {
			a.globs = append(a.globs, join(prefix, compactPath(a.text(ch))))
			return
		}
		if prefix != "" {
			a.globs = append(a.globs, prefix)
		}
	}
}

var spaceRe = regexp.MustCompile(`\s+`)

// compactPath removes whitespace and turbofish generics from a path.
func compactPath(s string) string {
	s = spaceRe.ReplaceAllString(s, "")
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '<':
			depth++
		case r == '>':
			if depth > 0 {
				depth--
			}
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return strings.ReplaceAll(strings.ReplaceAll(b.String(), "::::", "::"), "::(", "(")
}

// resolve expands the first segment of a path through the use map.
func (a *rustAnalyzer) resolve(path string) string {
	path = strings.TrimSuffix(compactPath(path), "::")
	path = strings.TrimPrefix(path, "::")
	segs := strings.Split(path, "::")
	if full, ok := a.uses[segs[0]]; ok {
		return strings.Join(append([]string{full}, segs[1:]...), "::")
	}
	if _, known := rustCrates[segs[0]]; known {
		return path
	}
	for _, g := range a.globs {
		cand := g + "::" + path
		if _, _, ok := classifyRust(strings.Split(cand, "::"), nil, a); ok {
			return cand
		}
	}
	return path
}

var rustCrates = map[string]bool{
	"rsa": true, "p256": true, "p384": true, "p521": true, "p224": true, "k256": true, "bp256": true, "bp384": true,
	"ecdsa": true, "ed25519_dalek": true, "ed25519": true, "x25519_dalek": true, "dsa": true, "sha1": true,
	"sha1_smol": true, "md5": true, "md4": true, "md2": true, "des": true, "rc4": true, "blowfish": true, "cast5": true,
	"ring": true, "openssl": true, "rustls": true, "jsonwebtoken": true, "jwt_simple": true, "aws_lc_rs": true,
	"chksum_md5": true, "chksum_sha1": true,
}

var rustCurveCrates = map[string]string{
	"p256": "P-256", "p384": "P-384", "p521": "P-521", "p224": "P-224", "k256": "secp256k1",
	"bp256": "brainpoolP256r1", "bp384": "brainpoolP384r1",
}

var rustTitles = map[string]string{
	"rust-rsa-private-key-new":  "RSA key generation with the RustCrypto rsa crate",
	"rust-rsa":                  "RSA with the RustCrypto rsa crate",
	"rust-ecdsa":                "ECDSA (RustCrypto p256/p384/p521/k256/ecdsa)",
	"rust-ecdh":                 "ECDH key agreement (RustCrypto elliptic-curve crates)",
	"rust-ec-curve":             "Elliptic curve key (RustCrypto elliptic-curve crates)",
	"rust-ed25519":              "Ed25519 signature (ed25519-dalek)",
	"rust-x25519":               "X25519 key agreement (x25519-dalek)",
	"rust-dsa":                  "DSA (RustCrypto dsa)",
	"rust-weak-hash":            "Weak hash (MD4, MD5, SHA-1)",
	"rust-md5-hash-selector":    "MD5 selected through an enum variant (verify if integrity-only)",
	"rust-weak-cipher":          "Weak or broken cipher (DES, 3DES, RC4, Blowfish, CAST5)",
	"rust-ring":                 "ring algorithm constant",
	"rust-openssl":              "openssl crate algorithm",
	"rust-rustls-ring-provider": "rustls ring crypto provider (no hybrid PQ key exchange)",
	"rust-rustls-kx-groups":     "rustls kx_groups without a hybrid PQ group",
	"rust-rustls-kx-group":      "rustls classical key-exchange group",
	"rust-jwt-algorithm":        "JWT signing algorithm",
	"rust-hardcoded-key":        "Hardcoded key material in Rust source",
}

type rustHit struct {
	rule, api, library string
	cls                cat.Class
	v                  rustVar // what a call returns, for variable tracking
}

// classifyRust classifies a resolved path. args are the call arguments when
// the path is called (nil for a value reference).
func classifyRust(segs []string, args []sitter.Node, a *rustAnalyzer) (rustHit, bool, bool) {
	if len(segs) == 0 {
		return rustHit{}, false, false
	}
	crate := segs[0]
	last := segs[len(segs)-1]
	joined := strings.Join(segs, "::")
	called := args != nil
	contains := func(names ...string) bool {
		for _, s := range segs {
			for _, n := range names {
				if s == n {
					return true
				}
			}
		}
		return false
	}
	api := joined
	if len(segs) > 2 {
		api = strings.Join(segs[len(segs)-2:], "::")
	}
	h := rustHit{api: api, library: crate}
	switch crate {
	case "rsa":
		if !called || !contains("RsaPrivateKey", "RsaPublicKey", "SigningKey", "VerifyingKey", "BlindedSigningKey", "DecryptingKey", "EncryptingKey", "Pkcs1v15Sign", "Pkcs1v15Encrypt", "Oaep", "Pss") {
			return h, false, true
		}
		base, _ := cat.ClassifyAsymKey("RSA")
		h.cls, h.rule, h.v = base, "rust-rsa", rustVar{kind: "rsa", crate: crate}
		if contains("RsaPrivateKey") && (last == "new" || last == "new_with_exp") {
			h.rule = "rust-rsa-private-key-new"
			if len(args) > 1 && a != nil {
				if bits, ok := a.evalInt(args[1]); ok && bits > 0 {
					h.cls = cat.KeySizeClass(base, "kpg", bits)
				}
			}
		}
		return h, true, true
	case "p256", "p384", "p521", "p224", "k256", "bp256", "bp384", "ecdsa":
		if !called {
			return h, false, true
		}
		curve := rustCurveCrates[crate]
		if crate == "ecdsa" && a != nil {
			curve = ""
		}
		switch {
		case contains("ecdsa", "SigningKey", "VerifyingKey", "Signature") && !contains("ecdh"):
			h.cls, h.rule, h.v = ecdsaClass(curve), "rust-ecdsa", rustVar{kind: "ecdsa", curve: curve, crate: crate}
		case contains("ecdh", "EphemeralSecret", "SharedSecret", "diffie_hellman"):
			h.cls, h.rule, h.v = ecdhClass(curve), "rust-ecdh", rustVar{kind: "ecdh", curve: curve, crate: crate}
		case contains("SecretKey", "PublicKey", "NonZeroScalar"):
			if curve == "" {
				return h, false, true
			}
			h.cls, h.rule, h.v = cat.ClassifyCurve(curve), "rust-ec-curve", rustVar{kind: "eckey", curve: curve, crate: crate}
		default:
			return h, false, true
		}
		return h, true, true
	case "ed25519_dalek", "ed25519":
		if !called || !contains("SigningKey", "Keypair", "SecretKey", "VerifyingKey", "PublicKey", "Signature", "ExpandedSecretKey") {
			return h, false, true
		}
		h.cls, _ = cat.ClassifySignature("Ed25519")
		h.rule, h.v = "rust-ed25519", rustVar{kind: "ed25519", crate: crate}
		return h, true, true
	case "x25519_dalek":
		if !called || !contains("EphemeralSecret", "StaticSecret", "ReusableSecret", "PublicKey", "x25519") {
			return h, false, true
		}
		h.cls, h.rule, h.v = cat.ClassifyCurve("X25519"), "rust-x25519", rustVar{kind: "x25519", curve: "X25519", crate: crate}
		return h, true, true
	case "dsa":
		if strings.HasPrefix(last, "DSA_") {
			c, _ := cat.ClassifyAsymKey("DSA")
			if p := strings.Split(last, "_"); len(p) >= 2 {
				if bits, err := strconv.Atoi(p[1]); err == nil {
					c = cat.KeySizeClass(c, "kpg", bits)
				}
			}
			h.cls, h.rule = c, "rust-dsa"
			return h, true, true
		}
		if !called || !contains("Components", "SigningKey", "VerifyingKey") {
			return h, false, true
		}
		h.cls, _ = cat.ClassifyAsymKey("DSA")
		h.rule = "rust-dsa"
		// Components::generate(rng, KeySize::DSA_1024_160): fold the size in.
		for _, arg := range args {
			segs := strings.Split(compactPath(arg.Utf8Text(a.src)), "::")
			if k, ok, _ := classifyRust(append([]string{"dsa"}, segs[len(segs)-1]), nil, nil); ok && strings.HasPrefix(segs[len(segs)-1], "DSA_") {
				h.cls = k.cls
				a.consumeTree(arg)
			}
		}
		return h, true, true
	case "sha1", "sha1_smol", "md5", "md4", "md2":
		if !called {
			return h, false, true
		}
		alg := map[string]string{"sha1": "SHA-1", "sha1_smol": "SHA-1", "md5": "MD5", "md4": "MD4", "md2": "MD2"}[crate]
		if !contains("Sha1", "Md5", "Md4", "Md2", "compute", "Context") {
			return h, false, true
		}
		h.cls, _ = cat.ClassifyDigest(alg)
		h.rule = "rust-weak-hash"
		return h, true, true
	case "chksum_md5", "chksum_sha1":
		// chksum-md5 / chksum-sha1: chksum_md5::chksum(..), ::hash(..), ::new(),
		// MD5::new() after a use. Any call into the crate is a weak hash.
		if !called {
			return h, false, true
		}
		alg := map[string]string{"chksum_md5": "MD5", "chksum_sha1": "SHA-1"}[crate]
		h.cls, _ = cat.ClassifyDigest(alg)
		h.cls.Reason += " " + verifyIntegrityNote
		h.rule = "rust-weak-hash"
		return h, true, true
	case "des", "rc4", "blowfish", "cast5":
		if !called {
			return h, false, true
		}
		switch {
		case contains("Des"):
			h.cls, _ = cat.ClassifyCipher("DES")
		case contains("TdesEde3", "TdesEde2", "TdesEee3", "TdesEee2"):
			h.cls, _ = cat.ClassifyCipher("DESede")
		case contains("Rc4"):
			h.cls, _ = cat.ClassifyCipher("RC4")
		case contains("Blowfish"):
			h.cls, _ = cat.ClassifyCipher("Blowfish")
		case contains("Cast5"):
			h.cls = cat.ClassicalWeak("CAST5", "block-cipher", "1.2.840.113533.7.66.10", "classical", "64-bit blocks (Sweet32).", cat.RecAES)
		default:
			return h, false, true
		}
		h.rule = "rust-weak-cipher"
		return h, true, true
	case "ring", "aws_lc_rs":
		c, ok := ringConstant(last)
		if !ok {
			return h, false, true
		}
		h.cls, h.rule = c, "rust-ring"
		return h, true, true
	case "openssl":
		return openSSLHit(h, segs, args, a)
	case "rustls":
		switch {
		case contains("ring") && last == "default_provider":
			c := cat.QuantumVulnerable("rustls ring provider (X25519, P-256, P-384)", "key-agree", cat.OIDFor("X25519"), "key-exchange", cat.RecKEM)
			c.Reason = "the rustls ring crypto provider offers only classical key-exchange groups (SECP384R1, X25519, SECP256R1); hybrid X25519MLKEM768 is only available with the aws-lc-rs provider, where it is the default. These groups are classically secure, quantum-vulnerable (Shor) and exposed to harvest-now-decrypt-later; NIST IR 8547 deprecates them after 2030."
			c.Rec = "hybrid X25519MLKEM768 via the rustls aws-lc-rs provider (or rustls-post-quantum)"
			h.cls, h.rule, h.api = c, "rust-rustls-ring-provider", "rustls::crypto::ring::default_provider"
			return h, true, true
		case contains("kx_group"):
			c, ok := rustlsGroup(last)
			if !ok {
				return h, false, true
			}
			h.cls, h.rule = c, "rust-rustls-kx-group"
			return h, true, true
		}
		return h, false, true
	case "jsonwebtoken":
		if contains("Algorithm") {
			if c, ok := cat.ClassifyJWT(last); ok {
				h.cls, h.rule = c, "rust-jwt-algorithm"
				return h, true, true
			}
		}
		return h, false, true
	case "jwt_simple":
		for _, s := range segs {
			if strings.HasSuffix(s, "KeyPair") || strings.HasSuffix(s, "PublicKey") {
				name := strings.TrimSuffix(strings.TrimSuffix(s, "KeyPair"), "PublicKey")
				if name == "Ed25519" {
					name = "EdDSA"
				}
				if c, ok := cat.ClassifyJWT(name); ok {
					h.cls, h.rule = c, "rust-jwt-algorithm"
					return h, true, true
				}
			}
		}
		return h, false, true
	}
	// Enum-path hash selectors such as HashKind::Md5 or Algorithm::MD5: a
	// heuristic on the variant name alone, so severity is capped at medium.
	if len(segs) >= 2 && !rustCrates[crate] && md5Variant(last) && isTypeName(segs[len(segs)-2]) {
		h.cls, h.rule = md5SelectorClass(), "rust-md5-hash-selector"
		return h, true, true
	}
	return h, false, false
}

const verifyIntegrityNote = "Verify if it is only used as an integrity checksum rather than for security."

func md5Variant(name string) bool { return name == "Md5" || name == "MD5" }

func isTypeName(s string) bool { return s != "" && s[0] >= 'A' && s[0] <= 'Z' }

// md5SelectorClass is the classification of an enum variant that selects MD5.
// MD5 is classically broken, but the name match alone does not show that the
// hash is used for security, so the finding is reported at medium severity.
func md5SelectorClass() cat.Class {
	c, _ := cat.ClassifyDigest("MD5")
	c.Severity = "medium"
	c.Reason += " Medium-low confidence: this matches an enum variant named Md5 that selects a hash, not a call into a hash library; verify if integrity-only (a checksum) rather than security-relevant."
	return c
}

func rustlsGroup(name string) (cat.Class, bool) {
	switch strings.ToUpper(name) {
	case "X25519":
		return cat.ClassifyCurve("X25519"), true
	case "SECP256R1":
		return cat.ClassifyCurve("P-256"), true
	case "SECP384R1":
		return cat.ClassifyCurve("P-384"), true
	case "SECP521R1":
		return cat.ClassifyCurve("P-521"), true
	}
	return cat.Class{}, false
}

func ringConstant(name string) (cat.Class, bool) {
	u := strings.ToUpper(name)
	hash := func() string {
		for _, h := range []string{"SHA1", "SHA256", "SHA384", "SHA512"} {
			if strings.Contains(u, h) {
				return h
			}
		}
		return "SHA256"
	}
	switch {
	case strings.HasPrefix(u, "ECDSA_P256_"):
		return ecdsaClass("P-256"), true
	case strings.HasPrefix(u, "ECDSA_P384_"):
		return ecdsaClass("P-384"), true
	case strings.HasPrefix(u, "ECDSA_P521_"):
		return ecdsaClass("P-521"), true
	case strings.HasPrefix(u, "RSA_PSS_"):
		return cat.ClassifySignature("RSASSA-PSS")
	case strings.HasPrefix(u, "RSA_PKCS1_"):
		return cat.ClassifySignature(hash() + "withRSA")
	case u == "ED25519":
		return cat.ClassifySignature("Ed25519")
	case u == "X25519":
		return cat.ClassifyCurve("X25519"), true
	case u == "ECDH_P256":
		return ecdhClass("P-256"), true
	case u == "ECDH_P384":
		return ecdhClass("P-384"), true
	case u == "SHA1_FOR_LEGACY_USE_ONLY" || u == "SHA1":
		return cat.ClassifyDigest("SHA-1")
	case u == "HMAC_SHA1_FOR_LEGACY_USE_ONLY":
		return cat.ClassifyMac("HmacSHA1")
	}
	return cat.Class{}, false
}

var nidCurves = map[string]string{
	"X9_62_PRIME256V1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521", "SECP256K1": "secp256k1",
	"SECP224R1": "P-224", "X9_62_PRIME192V1": "P-192", "BRAINPOOL_P256R1": "brainpoolP256r1",
	"BRAINPOOL_P384R1": "brainpoolP384r1", "BRAINPOOL_P512R1": "brainpoolP512r1",
}

func openSSLHit(h rustHit, segs []string, args []sitter.Node, a *rustAnalyzer) (rustHit, bool, bool) {
	last := segs[len(segs)-1]
	typ := ""
	if len(segs) >= 2 {
		typ = segs[len(segs)-2]
	}
	h.rule = "rust-openssl"
	h.api = typ + "::" + last
	called := args != nil
	switch {
	case typ == "Nid":
		if cv, ok := nidCurves[last]; ok {
			h.cls = cat.ClassifyCurve(cv)
			return h, true, true
		}
	case !called:
		return h, false, true
	case (typ == "Rsa" || typ == "Dsa") && last == "generate":
		base, _ := cat.ClassifyAsymKey(strings.ToUpper(typ))
		h.cls = base
		if len(args) > 0 && a != nil {
			if bits, ok := a.evalInt(args[0]); ok && bits > 0 {
				h.cls = cat.KeySizeClass(base, "kpg", bits)
			}
		}
		return h, true, true
	case typ == "Rsa" || typ == "Dsa" || typ == "Dh" || typ == "EcKey":
		alg := map[string]string{"Rsa": "RSA", "Dsa": "DSA", "Dh": "DH", "EcKey": "EC"}[typ]
		h.cls, _ = cat.ClassifyAsymKey(alg)
		return h, true, true
	case typ == "MessageDigest":
		alg := map[string]string{"md5": "MD5", "sha1": "SHA-1", "md4": "MD4"}[last]
		if alg == "" {
			return h, false, true
		}
		h.cls, _ = cat.ClassifyDigest(alg)
		return h, true, true
	case typ == "sha" && last == "sha1":
		h.cls, _ = cat.ClassifyDigest("SHA-1")
		return h, true, true
	case typ == "Cipher":
		l := strings.ToLower(last)
		var alg string
		switch {
		case strings.HasPrefix(l, "des_ede3"):
			alg = "DESede"
		case strings.HasPrefix(l, "des_"):
			alg = "DES"
		case strings.HasPrefix(l, "rc4"):
			alg = "RC4"
		case strings.HasPrefix(l, "bf_"):
			alg = "Blowfish"
		case strings.HasPrefix(l, "aes_128_") || strings.HasPrefix(l, "aes_192_"):
			alg = "AES_" + l[4:7] + "/" + strings.ToUpper(strings.SplitN(l[8:], "_", 2)[0]) + "/NoPadding"
		case strings.HasSuffix(l, "_ecb") && strings.HasPrefix(l, "aes_"):
			alg = "AES/ECB/NoPadding"
		default:
			return h, false, true
		}
		c, ok := cat.ClassifyCipher(alg)
		if !ok || c.Category == cat.CatAcceptable {
			return h, false, true
		}
		h.cls = c
		return h, true, true
	case typ == "PKey":
		switch last {
		case "generate_x25519":
			h.cls = cat.ClassifyCurve("X25519")
		case "generate_x448":
			h.cls = cat.ClassifyCurve("X448")
		case "generate_ed25519":
			h.cls = cat.ClassifyCurve("Ed25519")
		case "generate_ed448":
			h.cls = cat.ClassifyCurve("Ed448")
		default:
			return h, false, true
		}
		return h, true, true
	case typ == "EcGroup" && last == "from_curve_name":
		// the Nid argument is reported as a value
		return h, false, true
	}
	return h, false, true
}

func (a *rustAnalyzer) evalInt(n sitter.Node) (int, bool) {
	switch n.Kind() {
	case "integer_literal":
		s := strings.ReplaceAll(a.text(n), "_", "")
		for _, suf := range []string{"usize", "u64", "u32", "u16", "i64", "i32", "isize"} {
			s = strings.TrimSuffix(s, suf)
		}
		x, err := strconv.ParseInt(s, 0, 32)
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

func (a *rustAnalyzer) report(h rustHit, n sitter.Node) {
	if h.cls.Category == cat.CatAcceptable {
		return
	}
	a.add(h.rule, rustTitles[h.rule], h.api, h.library, h.cls, n)
}

// handleCall classifies `Path::fn(args)` calls and method calls on tracked
// keys (`sk.sign(..)`, `secret.diffie_hellman(..)`).
func (a *rustAnalyzer) handleCall(call sitter.Node) {
	fn, ok := field(call, "function")
	if !ok {
		return
	}
	argsNode, _ := field(call, "arguments")
	args := namedChildren(argsNode)
	if args == nil {
		args = []sitter.Node{}
	}
	switch fn.Kind() {
	case "scoped_identifier", "identifier":
		if a.isConsumed(fn) {
			return
		}
		full := a.resolve(a.text(fn))
		if h, ok, _ := classifyRust(strings.Split(full, "::"), args, a); ok {
			a.report(h, fn)
			a.consume(fn)
		}
	case "field_expression":
		recv, _ := field(fn, "value")
		meth, _ := field(fn, "field")
		if recv.Kind() != "identifier" {
			return
		}
		v, ok := a.vars[a.text(recv)]
		if !ok {
			return
		}
		m := a.text(meth)
		switch {
		case (v.kind == "ecdsa") && (m == "sign" || m == "try_sign" || m == "sign_prehash" || m == "verify"):
			a.report(rustHit{rule: "rust-ecdsa", api: "SigningKey::" + m, library: v.crate, cls: ecdsaClass(v.curve)}, meth)
		case (v.kind == "ecdh" || v.kind == "eckey") && m == "diffie_hellman":
			a.report(rustHit{rule: "rust-ecdh", api: "EphemeralSecret::diffie_hellman", library: v.crate, cls: ecdhClass(v.curve)}, meth)
		case v.kind == "x25519" && m == "diffie_hellman":
			a.report(rustHit{rule: "rust-x25519", api: "x25519::diffie_hellman", library: v.crate, cls: cat.ClassifyCurve("X25519")}, meth)
		case v.kind == "ed25519" && (m == "sign" || m == "verify" || m == "try_sign"):
			c, _ := cat.ClassifySignature("Ed25519")
			a.report(rustHit{rule: "rust-ed25519", api: "SigningKey::" + m, library: v.crate, cls: c}, meth)
		case v.kind == "rsa" && (m == "sign" || m == "sign_with_rng" || m == "decrypt" || m == "encrypt" || m == "verify"):
			c, _ := cat.ClassifyAsymKey("RSA")
			a.report(rustHit{rule: "rust-rsa", api: "RsaPrivateKey::" + m, library: v.crate, cls: c}, meth)
		}
	}
}

// handlePath classifies value references such as ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
// rustls::crypto::ring::kx_group::X25519 or jsonwebtoken::Algorithm::RS256.
func (a *rustAnalyzer) handlePath(n sitter.Node) {
	if a.isConsumed(n) {
		return
	}
	if p, ok := parent(n); ok {
		switch p.Kind() {
		case "scoped_identifier", "use_declaration", "use_list", "scoped_use_list", "use_as_clause":
			return
		case "call_expression":
			if f, ok := field(p, "function"); ok && f.StartByte() == n.StartByte() {
				return // handled as a call
			}
		}
	}
	t := a.text(n)
	if n.Kind() == "identifier" {
		if _, ok := a.uses[t]; !ok {
			if len(a.globs) == 0 {
				return
			}
		}
		if _, isVar := a.vars[t]; isVar {
			return
		}
	}
	full := a.resolve(t)
	if h, ok, _ := classifyRust(strings.Split(full, "::"), nil, a); ok {
		a.report(h, n)
		a.consume(n)
	}
}

var macroPathRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)+`)

// handleMacro resolves paths inside macro token trees (vec![...], etc.),
// which tree-sitter does not parse as expressions.
func (a *rustAnalyzer) handleMacro(n sitter.Node) {
	if a.isConsumed(n) {
		return
	}
	tt := a.text(n)
	base := n.StartPosition()
	for _, loc := range macroPathRe.FindAllStringIndex(tt, -1) {
		full := a.resolve(tt[loc[0]:loc[1]])
		h, ok, _ := classifyRust(strings.Split(full, "::"), nil, a)
		if !ok {
			continue
		}
		at := n.NamedDescendantForByteRange(n.StartByte()+uint(loc[0]), n.StartByte()+uint(loc[0])+1)
		if at == nil {
			continue
		}
		_ = base
		a.report(h, *at)
	}
}

// handleLet tracks `let sk = SigningKey::random(..)` (also through
// .unwrap(), .expect(..) and ?).
func (a *rustAnalyzer) handleLet(pat, val sitter.Node) {
	name := ""
	switch pat.Kind() {
	case "identifier":
		name = a.text(pat)
	case "mut_pattern":
		if ch := namedChildren(pat); len(ch) > 0 {
			name = a.text(ch[len(ch)-1])
		}
	default:
		return
	}
	root := val
	for {
		switch root.Kind() {
		case "try_expression", "reference_expression", "parenthesized_expression":
			ch := namedChildren(root)
			if len(ch) == 0 {
				return
			}
			root = ch[len(ch)-1]
			continue
		case "call_expression":
			fn, _ := field(root, "function")
			if fn.Kind() == "field_expression" {
				if inner, ok := field(fn, "value"); ok && inner.Kind() == "call_expression" {
					m, _ := field(fn, "field")
					switch a.text(m) {
					case "unwrap", "expect", "unwrap_or_else":
						root = inner
						continue
					}
				}
			}
		}
		break
	}
	if root.Kind() != "call_expression" {
		return
	}
	fn, _ := field(root, "function")
	if fn.Kind() != "scoped_identifier" && fn.Kind() != "identifier" {
		return
	}
	argsNode, _ := field(root, "arguments")
	args := namedChildren(argsNode)
	if args == nil {
		args = []sitter.Node{}
	}
	if h, ok, _ := classifyRust(strings.Split(a.resolve(a.text(fn)), "::"), args, a); ok && h.v.kind != "" {
		a.vars[name] = h.v
	}
}

// handleFieldSet checks `provider.kx_groups = vec![...]` and struct
// literals `kx_groups: vec![...]` for a missing hybrid PQ group.
func (a *rustAnalyzer) handleFieldSet(fname, fval sitter.Node) {
	if a.text(fname) != "kx_groups" {
		return
	}
	t := a.text(fval)
	if strings.Contains(strings.ToUpper(t), "MLKEM") {
		a.consumeTree(fval)
		return
	}
	var names []string
	for _, loc := range macroPathRe.FindAllStringIndex(t, -1) {
		segs := strings.Split(a.resolve(t[loc[0]:loc[1]]), "::")
		if c, ok := rustlsGroup(segs[len(segs)-1]); ok {
			names = append(names, c.Algorithm)
		}
	}
	if len(names) == 0 {
		return
	}
	a.consumeTree(fval)
	list := strings.Join(names, ", ")
	c := cat.QuantumVulnerable(list, "key-agree", cat.OIDFor(names[0], "ECDH"), "key-exchange", cat.RecKEM)
	c.Reason = fmt.Sprintf("hybrid PQ key exchange disabled/omitted: kx_groups lists only classical groups (%s); these are classically secure, quantum-vulnerable (Shor) and exposed to harvest-now-decrypt-later. Add X25519MLKEM768 (aws-lc-rs provider) first.", list)
	c.Rec = "hybrid X25519MLKEM768 (rustls aws-lc-rs provider)"
	a.add("rust-rustls-kx-groups", rustTitles["rust-rustls-kx-groups"], "CryptoProvider.kx_groups", "rustls", c, fname)
}

func (a *rustAnalyzer) handleString(n sitter.Node) {
	raw := a.text(n)
	if len(raw) < 24 {
		return
	}
	var v string
	if n.Kind() == "raw_string_literal" {
		v = strings.TrimLeft(raw, "rb#")
		v = strings.TrimRight(strings.TrimPrefix(v, `"`), "#")
		v = strings.TrimSuffix(v, `"`)
	} else {
		var b strings.Builder
		for _, ch := range namedChildren(n) {
			switch ch.Kind() {
			case "string_content":
				b.WriteString(a.text(ch))
			case "escape_sequence":
				e := a.text(ch)
				switch e {
				case `\n`:
					b.WriteByte('\n')
				case `\t`:
					b.WriteByte('\t')
				case `\r`:
				case "\\\n":
				default:
					if len(e) == 2 {
						b.WriteByte(e[1])
					}
				}
			}
		}
		v = b.String()
	}
	for _, c := range cat.HardcodedKeys(v) {
		a.add("rust-hardcoded-key", rustTitles["rust-hardcoded-key"], "PEM/DER key literal", "source", c, n)
	}
}

// handleVariant reports the declaration of an enum variant named Md5 / MD5
// (for example `enum HashKind { Md5, Sha1, Sha256 }`).
func (a *rustAnalyzer) handleVariant(name sitter.Node) {
	if !md5Variant(a.text(name)) {
		return
	}
	a.add("rust-md5-hash-selector", rustTitles["rust-md5-hash-selector"], "enum variant "+a.text(name), "enum", md5SelectorClass(), name)
}
