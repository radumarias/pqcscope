// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"fmt"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"

	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

// Classification tables for the Python detector. Every rule resolves the
// callee through the import table first (see pyAnalyzer.canon), so
// `hashlib.md5`, `h.md5` (import hashlib as h) and `md5` (from hashlib import
// md5) are the same API, and a local function called md5 is not.

func pyLibrary(cn string) string {
	switch {
	case strings.HasPrefix(cn, "pyca:"):
		return "cryptography"
	case strings.HasPrefix(cn, "pcd:"):
		return "pycryptodome"
	case strings.HasPrefix(cn, "nacl."):
		return "pynacl"
	case strings.HasPrefix(cn, "jwt."):
		return "pyjwt"
	case strings.HasPrefix(cn, "jose."):
		return "python-jose"
	case strings.HasPrefix(cn, "oqs."):
		return "liboqs-python"
	case strings.HasPrefix(cn, "OpenSSL."):
		return "pyopenssl"
	}
	if i := strings.IndexByte(cn, '.'); i > 0 {
		return cn[:i]
	}
	return cn
}

// pyAPI renders the last two path elements: rsa.generate_private_key,
// AES.new, SigningKey.generate.
func pyAPI(cn string) string {
	if i := strings.IndexByte(cn, ':'); i >= 0 {
		cn = cn[i+1:]
	}
	parts := strings.Split(cn, ".")
	if len(parts) > 2 {
		parts = parts[len(parts)-2:]
	}
	return strings.Join(parts, ".")
}

func lastPart(cn string) string {
	if i := strings.LastIndexByte(cn, '.'); i >= 0 {
		return cn[i+1:]
	}
	return cn
}

// pyCurve maps a curve spelling from cryptography (SECP256R1), ecdsa
// (NIST256p), pycryptodome / jwcrypto strings ("P-256", "secp256r1",
// "Ed25519", "curve25519") and OpenSSL names (prime256v1) to the catalog name.
func pyCurve(name string) (string, bool) {
	l := strings.ToLower(strings.TrimSpace(name))
	switch {
	case strings.HasPrefix(l, "nist") && strings.HasSuffix(l, "p") && isDigitsOnly(l[4:len(l)-1]):
		l = "p-" + l[4:len(l)-1]
	case l == "curve25519":
		return "X25519", true
	case l == "curve448":
		return "X448", true
	case strings.HasPrefix(l, "sect"):
		return strings.ToLower(name), true // binary curves: generic EC classification
	}
	return cat.NormalizeCurve(l)
}

func curveClass(curve string) cat.Class {
	switch curve {
	case "X25519", "X448", "Ed25519", "Ed448", "P-192", "P-224", "P-256", "P-384", "P-521", "secp256k1",
		"brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1":
		return cat.ClassifyCurve(curve)
	}
	return cat.QuantumVulnerable(curve, "key-agree", cat.OIDFor("EC"), "key-exchange", cat.RecCurve)
}

func ecKeyClass(curve string) cat.Class {
	if curve == "" {
		c, _ := cat.ClassifyAsymKey("EC")
		return c
	}
	return curveClass(curve)
}

func pyECDSAClass(curve string) cat.Class {
	switch curve {
	case "Ed25519", "Ed448", "P-192":
		c := cat.ClassifyCurve(curve)
		if curve == "P-192" {
			c.Algorithm = "ECDSA P-192"
		}
		return c
	}
	return ecdsaClass(curve)
}

func sized(alg string, bits int, known bool) cat.Class {
	base, _ := cat.ClassifyAsymKey(alg)
	if known && bits > 0 {
		return cat.KeySizeClass(base, "kpg", bits)
	}
	return base
}

func aesBitsClass(bits int) (cat.Class, bool) {
	if bits != 128 && bits != 192 {
		return cat.Class{}, false // AES-256 is acceptable; other sizes are not AES keys
	}
	return cat.KeySizeClass(cat.Acceptable("AES", "block-cipher", cat.OIDFor("AES"), ""), "keygen", bits), true
}

func weakDigest(alg string) (cat.Class, bool) {
	c, ok := cat.ClassifyDigest(alg)
	if !ok || c.Category == cat.CatAcceptable {
		return cat.Class{}, false
	}
	return c, true
}

var cast5Class = cat.ClassicalWeak("CAST5", "block-cipher", "1.2.840.113533.7.66.10", "classical", "64-bit blocks (Sweet32).", cat.RecAES)
var ideaClass = cat.ClassicalWeak("IDEA", "block-cipher", "1.3.6.1.4.1.188.7.1.1.2", "classical", "64-bit blocks (Sweet32).", cat.RecAES)

func weakKDF(hash string) cat.Class {
	if hash == "SHA1" {
		c, _ := cat.ClassifyKDF("PBKDF2WithHmacSHA1")
		return c
	}
	return cat.ClassicalWeak("PBKDF2WithHmac"+hash, "kdf", cat.OIDFor("PBKDF2"), "classical", "PBKDF2 over HMAC-"+hash+" is deprecated.", "PBKDF2WithHmacSHA256 or Argon2id")
}

func weakMac(hash string) cat.Class {
	c, _ := cat.ClassifyMac("Hmac" + hash)
	return c
}

// hashNameOf normalises a hash given as a string ("md5", "sha1", "SHA-1"),
// a hashlib constructor (hashlib.sha1), a pycryptodome hash module (MD5,
// SHA1, SHA) or a cryptography hash instance (hashes.SHA1()). It returns
// "MD5", "SHA1", "MD4", "SHA224", another upper-case name, or "".
func (a *pyAnalyzer) hashNameOf(n sitter.Node) string {
	if s, ok := a.evalString(n); ok {
		u := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(s, "-", ""), "_", ""))
		return u
	}
	if n.Kind() == "call" {
		if fn, ok := field(n, "function"); ok {
			cn := a.canon(fn)
			if strings.HasPrefix(cn, "pyca:hashes.") {
				return strings.ToUpper(strings.ReplaceAll(lastPart(cn), "_", ""))
			}
			if strings.HasPrefix(cn, "pcd:Hash.") && strings.HasSuffix(cn, ".new") {
				return pcdHash(strings.TrimSuffix(strings.TrimPrefix(cn, "pcd:Hash."), ".new"))
			}
		}
		return ""
	}
	cn := a.canon(n)
	switch {
	case strings.HasPrefix(cn, "hashlib."):
		return strings.ToUpper(strings.TrimPrefix(cn, "hashlib."))
	case strings.HasPrefix(cn, "pcd:Hash."):
		return pcdHash(strings.TrimPrefix(cn, "pcd:Hash."))
	case strings.HasPrefix(cn, "pyca:hashes."):
		return strings.ToUpper(strings.ReplaceAll(lastPart(cn), "_", ""))
	}
	return ""
}

func pcdHash(mod string) string {
	switch mod {
	case "SHA":
		return "SHA1"
	case "MD5", "MD4", "MD2", "SHA1", "SHA224":
		return mod
	}
	return strings.ToUpper(mod)
}

func isWeakMacHash(h string) bool { return h == "MD5" || h == "SHA1" }

// ---- calls -----------------------------------------------------------------

func (a *pyAnalyzer) handleCall(call sitter.Node) {
	if a.isConsumed(call) {
		return
	}
	fn, ok := field(call, "function")
	if !ok {
		return
	}
	pos, kw := a.args(call)
	rn := a.resolveNode(fn)
	cn := pyCanon(rn.path)
	a.curNote = viaNote(rn)
	defer func() { a.curNote = "" }()
	if !a.wrap && a.ix != nil {
		if ws := a.ix.wrapsOf(rn); len(ws) > 0 && rn.mod != a.mod {
			// A project function that returns a crypto call: report at this call site.
			for _, w := range ws {
				a.curNote = fmt.Sprintf("Called through %s(), defined in %s:%d, which wraps %s.", rn.sym, rn.mod.rel, w.line, w.api)
				if v := viaNote(rn); v != "" {
					a.curNote += " " + v
				}
				a.report(w.rule, w.api, w.library, w.cls, fn)
			}
			return
		}
	}
	if cn == "" {
		if !a.jwcryptoMethod(fn, pos, kw) {
			a.methodCall(fn, pos, kw)
		}
		return
	}
	arg := func(i int, name string) (sitter.Node, bool) { return pyArg(pos, kw, i, name) }
	intArg := func(i int, name string) (int, bool) {
		if n, ok := arg(i, name); ok {
			return a.evalInt(n)
		}
		return 0, false
	}
	lib, api := pyLibrary(cn), pyAPI(cn)
	rep := func(rule string, c cat.Class) int { return a.report(rule, api, lib, c, fn) }
	consumeArgs := func() {
		for _, p := range pos {
			a.consumeTree(p)
		}
		for _, v := range kw {
			a.consumeTree(v)
		}
	}
	last := lastPart(cn)

	switch cn {
	// ---- cryptography (pyca) asymmetric ----
	case "pyca:asymmetric.rsa.generate_private_key":
		bits, ok := intArg(1, "key_size")
		rep("python-rsa-generate-private-key", sized("RSA", bits, ok))
		return
	case "pyca:asymmetric.padding.PSS":
		c, _ := cat.ClassifySignature("RSASSA-PSS")
		rep("python-crypto-rsa", c)
		consumeArgs()
		return
	case "pyca:asymmetric.padding.OAEP":
		c, _ := cat.ClassifyCipher("RSA/ECB/OAEPPadding")
		rep("python-crypto-rsa", c)
		consumeArgs()
		return
	case "pyca:asymmetric.padding.PKCS1v15":
		c, _ := cat.ClassifySignature("RSA")
		c.Algorithm = "RSA PKCS#1 v1.5"
		rep("python-crypto-rsa", c)
		return
	case "pyca:asymmetric.padding.MGF1":
		consumeArgs() // the MGF1 hash is not a signature or digest use
		return
	case "pyca:asymmetric.ec.generate_private_key", "pyca:asymmetric.ec.derive_private_key",
		"pyca:asymmetric.ec.EllipticCurvePublicKey.from_encoded_point":
		i := 0
		if last == "derive_private_key" {
			i = 1
		}
		curve := ""
		if n, ok := arg(i, "curve"); ok {
			if cv, ok := a.curveOf(n); ok {
				curve = cv
				a.consumeTree(n)
			}
		}
		rep("python-ec-key", ecKeyClass(curve))
		return
	case "pyca:asymmetric.ec.ECDSA":
		c, _ := cat.ClassifySignature("ECDSA")
		rep("python-crypto-ecdsa", c)
		return
	case "pyca:asymmetric.ec.ECDH":
		c, _ := cat.ClassifyKeyAgreement("ECDH")
		rep("python-crypto-ecdh", c)
		return
	case "pyca:asymmetric.dh.generate_parameters":
		bits, ok := intArg(1, "key_size")
		rep("python-crypto-dh", sized("DH", bits, ok))
		return
	case "pyca:asymmetric.dh.DHParameterNumbers":
		rep("python-crypto-dh", sized("DH", 0, false))
		return
	case "pyca:asymmetric.dsa.generate_private_key", "pyca:asymmetric.dsa.generate_parameters":
		bits, ok := intArg(0, "key_size")
		rep("python-crypto-dsa", sized("DSA", bits, ok))
		return
	// ---- cryptography hashes, MACs, KDFs, ciphers ----
	case "pyca:hmac.HMAC":
		if n, ok := arg(1, "algorithm"); ok {
			if h := a.hashNameOf(n); isWeakMacHash(h) {
				rep("python-weak-mac", weakMac(h))
				a.consumeTree(n)
			}
		}
		return
	case "pyca:kdf.pbkdf2.PBKDF2HMAC":
		if n, ok := arg(0, "algorithm"); ok {
			if h := a.hashNameOf(n); isWeakMacHash(h) {
				rep("python-weak-kdf", weakKDF(h))
				a.consumeTree(n)
			}
		}
		return
	case "pyca:ciphers.Cipher":
		an, ok1 := arg(0, "algorithm")
		mn, ok2 := arg(1, "mode")
		if ok1 && ok2 && an.Kind() == "call" && mn.Kind() == "call" {
			af, _ := field(an, "function")
			mf, _ := field(mn, "function")
			if strings.HasPrefix(a.canon(af), "pyca:ciphers.algorithms.AES") && a.canon(mf) == "pyca:ciphers.modes.ECB" {
				c, _ := cat.ClassifyCipher("AES/ECB/NoPadding")
				a.report("python-weak-cipher", "modes.ECB", lib, c, mn)
			}
		}
		return
	case "pyca:ciphers.algorithms.AES", "pyca:ciphers.algorithms.AES128", "pyca:ciphers.algorithms.AES256":
		bits := 0
		switch last {
		case "AES128":
			bits = 128
		case "AES256":
			bits = 256
		default:
			if n, ok := arg(0, "key"); ok {
				if b, ok := a.evalBytes(n); ok && !b.reported {
					bits = b.n * 8
				}
			}
		}
		if c, ok := aesBitsClass(bits); ok {
			rep("python-aes-key-size", c)
		}
		return
	case "pyca:ciphers.algorithms.TripleDES":
		c, _ := cat.ClassifyCipher("DESede")
		rep("python-weak-cipher", c)
		return
	case "pyca:ciphers.algorithms.ARC4":
		c, _ := cat.ClassifyCipher("RC4")
		rep("python-weak-cipher", c)
		return
	case "pyca:ciphers.algorithms.Blowfish":
		c, _ := cat.ClassifyCipher("Blowfish")
		rep("python-weak-cipher", c)
		return
	case "pyca:ciphers.algorithms.CAST5":
		rep("python-weak-cipher", cast5Class)
		return
	case "pyca:ciphers.algorithms.IDEA":
		rep("python-weak-cipher", ideaClass)
		return
	case "pyca:ciphers.aead.AESGCM", "pyca:ciphers.aead.AESCCM", "pyca:ciphers.aead.AESOCB3",
		"pyca:ciphers.aead.AESGCMSIV", "pyca:ciphers.aead.AESSIV":
		if n, ok := arg(0, "key"); ok {
			if b, ok := a.evalBytes(n); ok && !b.reported {
				bits := b.n * 8
				if last == "AESSIV" {
					bits /= 2 // SIV keys are two AES keys
				}
				if c, ok := aesBitsClass(bits); ok {
					rep("python-aes-key-size", c)
				}
			}
		}
		return
	case "pyca:ciphers.aead.AESGCM.generate_key", "pyca:ciphers.aead.AESCCM.generate_key",
		"pyca:ciphers.aead.AESOCB3.generate_key", "pyca:ciphers.aead.AESGCMSIV.generate_key",
		"pyca:ciphers.aead.AESSIV.generate_key":
		if bits, ok := intArg(0, "bit_length"); ok {
			if strings.Contains(cn, "AESSIV") {
				bits /= 2
			}
			if c, ok := aesBitsClass(bits); ok {
				rep("python-aes-key-size", c)
			}
		}
		return

	// ---- hashlib / hmac ----
	case "hashlib.md5", "hashlib.sha1", "hashlib.sha224":
		if c, ok := weakDigest(strings.TrimPrefix(cn, "hashlib.")); ok {
			a.digestUse(rep, c, kw)
		}
		return
	case "hashlib.new":
		if n, ok := arg(0, "name"); ok {
			if s, ok := a.evalString(n); ok {
				if c, ok := weakDigest(strings.ReplaceAll(s, "_", "-")); ok {
					a.digestUse(rep, c, kw)
				}
			}
		}
		return
	case "hashlib.pbkdf2_hmac":
		if n, ok := arg(0, "hash_name"); ok {
			if h := a.hashNameOf(n); isWeakMacHash(h) {
				rep("python-weak-kdf", weakKDF(h))
			}
		}
		return
	case "hmac.new", "hmac.HMAC", "hmac.digest", "pcd:Hash.HMAC.new":
		name := "digestmod"
		if cn == "hmac.digest" {
			name = "digest"
		}
		n, ok := arg(2, name)
		if !ok {
			if cn == "hmac.digest" || len(pos) > 2 {
				return
			}
			c := weakMac("MD5")
			if cn == "pcd:Hash.HMAC.new" {
				c.Reason += " No digestmod given: pycryptodome falls back to its deprecated MD5 default."
			} else {
				c.Reason += " No digestmod given: Python before 3.8 defaults to MD5 (3.8+ raises TypeError)."
			}
			rep("python-weak-mac", c)
			return
		}
		if h := a.hashNameOf(n); isWeakMacHash(h) {
			rep("python-weak-mac", weakMac(h))
		}
		a.consumeTree(n)
		return

	// ---- pycryptodome / PyCrypto ----
	case "pcd:PublicKey.RSA.generate":
		bits, ok := intArg(0, "bits")
		rep("python-rsa-key", sized("RSA", bits, ok))
		return
	case "pcd:PublicKey.RSA.import_key", "pcd:PublicKey.RSA.importKey", "pcd:PublicKey.RSA.construct":
		rep("python-rsa-key", sized("RSA", 0, false))
		return
	case "pcd:PublicKey.ECC.generate", "pcd:PublicKey.ECC.construct", "pcd:PublicKey.ECC.import_key":
		curve := ""
		if n, ok := arg(-1, "curve"); ok {
			if cv, ok := a.curveOf(n); ok {
				curve = cv
			}
		}
		rep("python-ec-key", ecKeyClass(curve))
		return
	case "pcd:PublicKey.DSA.generate":
		bits, ok := intArg(0, "bits")
		rep("python-crypto-dsa", sized("DSA", bits, ok))
		return
	case "pcd:PublicKey.DSA.import_key", "pcd:PublicKey.DSA.importKey", "pcd:PublicKey.DSA.construct":
		rep("python-crypto-dsa", sized("DSA", 0, false))
		return
	case "pcd:PublicKey.ElGamal.generate", "pcd:PublicKey.ElGamal.construct":
		rep("python-crypto-dh", cat.QuantumVulnerable("ElGamal", "pke", cat.OIDFor("DH"), "key-exchange", cat.RecKEM))
		return
	case "pcd:Signature.pkcs1_15.new", "pcd:Signature.PKCS1_v1_5.new":
		c, _ := cat.ClassifySignature("RSA")
		c.Algorithm = "RSA PKCS#1 v1.5"
		rep("python-crypto-rsa", c)
		return
	case "pcd:Signature.pss.new", "pcd:Signature.PKCS1_PSS.new":
		c, _ := cat.ClassifySignature("RSASSA-PSS")
		rep("python-crypto-rsa", c)
		consumeArgs()
		return
	case "pcd:Cipher.PKCS1_OAEP.new":
		c, _ := cat.ClassifyCipher("RSA/ECB/OAEPPadding")
		rep("python-crypto-rsa", c)
		consumeArgs()
		return
	case "pcd:Cipher.PKCS1_v1_5.new":
		c, _ := cat.ClassifyCipher("RSA/ECB/PKCS1Padding")
		rep("python-crypto-rsa", c)
		return
	case "pcd:Signature.DSS.new":
		c := cat.QuantumVulnerable("DSA/ECDSA (DSS)", "signature", cat.OIDFor("ECDSA"), "signatures", cat.RecSig)
		rep("python-crypto-dsa", c)
		return
	case "pcd:Signature.eddsa.new":
		c, _ := cat.ClassifySignature("EdDSA")
		rep("python-crypto-eddsa", c)
		return
	case "pcd:Protocol.DH.key_agreement":
		c, _ := cat.ClassifyKeyAgreement("ECDH")
		rep("python-crypto-ecdh", c)
		return
	case "pcd:Protocol.KDF.PBKDF2":
		prf, okP := arg(4, "prf")
		mod, okM := arg(5, "hmac_hash_module")
		switch {
		case !okP && !okM:
			c := weakKDF("SHA1")
			c.Reason += " No prf or hmac_hash_module given: pycryptodome defaults to HMAC-SHA1."
			rep("python-weak-kdf", c)
		case okM:
			if h := a.hashNameOf(mod); isWeakMacHash(h) {
				rep("python-weak-kdf", weakKDF(h))
			}
			a.consumeTree(mod)
		default:
			_ = prf
		}
		return
	case "pcd:Cipher.AES.new":
		if n, ok := arg(0, "key"); ok {
			if b, ok := a.evalBytes(n); ok && !b.reported {
				if c, ok := aesBitsClass(b.n * 8); ok {
					rep("python-aes-key-size", c)
				}
			}
		}
		mode, ok := arg(1, "mode")
		switch {
		case ok && a.isECBMode(mode):
			c, _ := cat.ClassifyCipher("AES/ECB/NoPadding")
			a.report("python-weak-cipher", "AES.MODE_ECB", lib, c, mode)
			a.consumeTree(mode)
		case !ok && len(pos) == 1 && len(kw) == 0:
			c, _ := cat.ClassifyCipher("AES")
			c.Reason += " No mode given: PyCrypto defaults to ECB (pycryptodome requires a mode)."
			rep("python-weak-cipher", c)
		}
		return
	case "pcd:Cipher.DES.new":
		c, _ := cat.ClassifyCipher("DES")
		rep("python-weak-cipher", c)
		consumeArgs()
		return
	case "pcd:Cipher.DES3.new":
		c, _ := cat.ClassifyCipher("DESede")
		rep("python-weak-cipher", c)
		consumeArgs()
		return
	case "pcd:Cipher.ARC4.new":
		c, _ := cat.ClassifyCipher("RC4")
		rep("python-weak-cipher", c)
		return
	case "pcd:Cipher.ARC2.new":
		c, _ := cat.ClassifyCipher("RC2")
		rep("python-weak-cipher", c)
		consumeArgs()
		return
	case "pcd:Cipher.Blowfish.new":
		c, _ := cat.ClassifyCipher("Blowfish")
		rep("python-weak-cipher", c)
		consumeArgs()
		return
	case "pcd:Cipher.CAST.new":
		rep("python-weak-cipher", cast5Class)
		consumeArgs()
		return

	// ---- python-rsa ----
	case "rsa.newkeys":
		bits, ok := intArg(0, "nbits")
		rep("python-rsa-key", sized("RSA", bits, ok))
		return
	case "rsa.sign", "rsa.sign_hash":
		c, _ := cat.ClassifySignature("RSA")
		if n, ok := arg(2, "hash_method"); ok {
			if s, ok := a.evalString(n); ok {
				h := strings.ReplaceAll(strings.ToUpper(s), "-", "")
				if sc, ok := cat.ClassifySignature(h + "withRSA"); ok {
					c = sc
				}
			}
		}
		rep("python-crypto-rsa", c)
		return
	case "rsa.verify":
		c, _ := cat.ClassifySignature("RSA")
		rep("python-crypto-rsa", c)
		return
	case "rsa.encrypt", "rsa.decrypt":
		c, _ := cat.ClassifyCipher("RSA/ECB/PKCS1Padding")
		rep("python-crypto-rsa", c)
		return
	case "rsa.PrivateKey.load_pkcs1", "rsa.PublicKey.load_pkcs1", "rsa.PublicKey.load_pkcs1_openssl_pem",
		"rsa.PublicKey.load_pkcs1_openssl_der":
		rep("python-rsa-key", sized("RSA", 0, false))
		return

	// ---- ecdsa ----
	case "ecdsa.SigningKey.generate", "ecdsa.SigningKey.from_string", "ecdsa.SigningKey.from_secret_exponent",
		"ecdsa.VerifyingKey.from_string", "ecdsa.VerifyingKey.from_public_point":
		i := 1
		if last == "generate" {
			i = 0
		}
		curve, note := "P-192", " Curve not given: python-ecdsa defaults to NIST192p."
		if n, ok := arg(i, "curve"); ok {
			curve, note = "", ""
			if cv, ok := a.curveOf(n); ok {
				curve = cv
				a.consumeTree(n)
			}
		}
		idx := rep("python-crypto-ecdsa", pyECDSAClass(curve))
		if note != "" {
			a.recs[idx].note = strings.TrimSpace(note)
		}
		return
	case "ecdsa.SigningKey.from_pem", "ecdsa.SigningKey.from_der", "ecdsa.VerifyingKey.from_pem", "ecdsa.VerifyingKey.from_der":
		rep("python-crypto-ecdsa", pyECDSAClass(""))
		return
	case "ecdsa.ECDH":
		curve := ""
		if n, ok := arg(0, "curve"); ok {
			if cv, ok := a.curveOf(n); ok {
				curve = cv
				a.consumeTree(n)
			}
		}
		rep("python-crypto-ecdh", ecdhClass(curve))
		return

	// ---- PyNaCl ----
	case "nacl.signing.SigningKey", "nacl.signing.SigningKey.generate", "nacl.signing.VerifyKey":
		rep("python-crypto-eddsa", cat.ClassifyCurve("Ed25519"))
		return
	case "nacl.public.PrivateKey", "nacl.public.PrivateKey.generate", "nacl.public.PublicKey",
		"nacl.public.Box", "nacl.public.SealedBox":
		rep("python-crypto-xdh", cat.ClassifyCurve("X25519"))
		return

	// ---- paramiko ----
	case "paramiko.RSAKey.generate":
		bits, ok := intArg(0, "bits")
		rep("python-ssh-key", sized("RSA", bits, ok))
		return
	case "paramiko.RSAKey", "paramiko.RSAKey.from_private_key_file", "paramiko.RSAKey.from_private_key":
		rep("python-ssh-key", sized("RSA", 0, false))
		return
	case "paramiko.DSSKey.generate":
		bits, ok := intArg(0, "bits")
		if !ok {
			bits, ok = 1024, true // paramiko's DSSKey.generate default
		}
		rep("python-ssh-key", sized("DSA", bits, ok))
		return
	case "paramiko.DSSKey", "paramiko.DSSKey.from_private_key_file", "paramiko.DSSKey.from_private_key":
		rep("python-ssh-key", sized("DSA", 0, false))
		return
	case "paramiko.ECDSAKey.generate":
		curve := "P-256" // paramiko default: ec.SECP256R1()
		if n, ok := arg(0, "curve"); ok {
			curve = ""
			if cv, ok := a.curveOf(n); ok {
				curve = cv
				a.consumeTree(n)
			}
		} else if bits, ok := intArg(2, "bits"); ok {
			curve = map[int]string{256: "P-256", 384: "P-384", 521: "P-521"}[bits]
		}
		rep("python-ssh-key", pyECDSAClass(curve))
		return
	case "paramiko.ECDSAKey", "paramiko.ECDSAKey.from_private_key_file", "paramiko.ECDSAKey.from_private_key":
		rep("python-ssh-key", pyECDSAClass(""))
		return
	case "paramiko.Ed25519Key", "paramiko.Ed25519Key.from_private_key_file", "paramiko.Ed25519Key.from_private_key":
		rep("python-ssh-key", cat.ClassifyCurve("Ed25519"))
		return

	// ---- JWT ----
	case "jwt.algorithms.RSAAlgorithm", "jwt.algorithms.RSAPSSAlgorithm", "jwt.algorithms.ECAlgorithm", "jwt.algorithms.OKPAlgorithm":
		fam := map[string]string{"RSAAlgorithm": "RS", "RSAPSSAlgorithm": "PS", "ECAlgorithm": "ES", "OKPAlgorithm": "EdDSA"}[last]
		name := fam
		if fam != "EdDSA" {
			name = fam + "256"
			if n, ok := arg(0, "hash_alg"); ok && n.Kind() == "attribute" {
				at, _ := field(n, "attribute")
				if h := strings.TrimPrefix(a.text(at), "SHA"); h == "384" || h == "512" || h == "256" {
					name = fam + h
				}
			} else {
				name = fam + "256"
			}
		}
		if c, ok := cat.ClassifyJWT(name); ok {
			rep("python-jwt-algorithm", c)
		}
		return
	case "jwcrypto.jwk.JWK.generate":
		a.jwkGenerate(rep, kw)
		return
	case "jwcrypto.jwt.JWT":
		if n, ok := kw["algs"]; ok {
			a.jwtAlgs(n, api, lib)
		}
		return
	case "oqs.KeyEncapsulation", "oqs.Signature":
		if n, ok := arg(0, "alg_name"); ok {
			if s, ok := a.evalString(n); ok {
				rep("python-pqc-algorithm", pqcClass(s, last == "Signature"))
			}
		}
		return
	}

	switch {
	case strings.HasPrefix(cn, "pyca:asymmetric.ed25519.") || strings.HasPrefix(cn, "pyca:asymmetric.ed448."):
		if last == "generate" || last == "from_private_bytes" || last == "from_public_bytes" {
			alg := "Ed25519"
			if strings.Contains(cn, "ed448") {
				alg = "Ed448"
			}
			rep("python-crypto-eddsa", cat.ClassifyCurve(alg))
		}
	case strings.HasPrefix(cn, "pyca:asymmetric.x25519.") || strings.HasPrefix(cn, "pyca:asymmetric.x448."):
		if last == "generate" || last == "from_private_bytes" || last == "from_public_bytes" {
			alg := "X25519"
			if strings.Contains(cn, "x448") {
				alg = "X448"
			}
			rep("python-crypto-xdh", cat.ClassifyCurve(alg))
		}
	case strings.HasPrefix(cn, "pyca:asymmetric.ec."):
		if a.isConsumed(fn) {
			return
		}
		if cv, ok := pyCurve(last); ok && strings.ToUpper(last[:1]) == last[:1] {
			rep("python-ec-curve", curveClass(cv))
		}
	case strings.HasPrefix(cn, "pyca:asymmetric.mlkem."):
		rep("python-pqc-algorithm", pqcClass("ML-KEM"+pqcLevel(last), false))
	case strings.HasPrefix(cn, "pyca:asymmetric.mldsa."):
		rep("python-pqc-algorithm", pqcClass("ML-DSA"+pqcLevel(last), true))
	case strings.HasPrefix(cn, "pyca:hashes."):
		if c, ok := weakDigest(strings.ReplaceAll(last, "_", "/")); ok {
			rep("python-weak-hash", c)
		}
	case strings.HasPrefix(cn, "pcd:Hash.") && last == "new":
		if c, ok := weakDigest(pcdHash(strings.TrimSuffix(strings.TrimPrefix(cn, "pcd:Hash."), ".new"))); ok {
			rep("python-weak-hash", c)
		}
	case strings.HasPrefix(cn, "jwt.") || strings.HasPrefix(cn, "jose."):
		i := -1
		switch last {
		case "encode", "decode", "decode_complete", "verify":
			i = 2
		case "sign":
			i = 3
		default:
			return
		}
		if n, ok := arg(-1, "algorithm"); ok {
			a.jwtAlgs(n, api, lib)
		} else if n, ok := arg(-1, "algorithms"); ok {
			a.jwtAlgs(n, api, lib)
		} else if n, ok := arg(i, ""); ok {
			a.jwtAlgs(n, api, lib)
		}
	}
}

// digestUse reports a weak hashlib digest. usedforsecurity=False declares a
// non-security use (checksums, cache keys): it is kept as low-severity
// inventory instead of a critical finding.
func (a *pyAnalyzer) digestUse(rep func(string, cat.Class) int, c cat.Class, kw map[string]sitter.Node) {
	if v, ok := kw["usedforsecurity"]; ok && a.text(v) == "False" {
		c.Severity = "low"
		c.Reason += " Declared usedforsecurity=False (non-security use); verify it is integrity-only."
	}
	rep("python-weak-hash", c)
}

func (a *pyAnalyzer) isECBMode(n sitter.Node) bool {
	if n.Kind() == "integer" {
		return a.text(n) == "1" // pycryptodome MODE_ECB == 1
	}
	cn := a.canon(n)
	return strings.HasPrefix(cn, "pcd:Cipher.") && strings.HasSuffix(cn, ".MODE_ECB")
}

// curveOf resolves a curve argument: ec.SECP256R1(), ec.SECP256R1, ecdsa
// NIST256p, a curve string or a variable holding one.
func (a *pyAnalyzer) curveOf(n sitter.Node) (string, bool) {
	if n.Kind() == "call" {
		if fn, ok := field(n, "function"); ok {
			n = fn
		}
	}
	if s, ok := a.evalString(n); ok {
		return pyCurve(s)
	}
	cn := a.canon(n)
	switch {
	case strings.HasPrefix(cn, "pyca:asymmetric.ec."), strings.HasPrefix(cn, "ecdsa."):
		return pyCurve(lastPart(cn))
	}
	return "", false
}

func (a *pyAnalyzer) jwtAlgs(n sitter.Node, api, lib string) {
	switch n.Kind() {
	case "list", "tuple", "set":
		for _, ch := range namedChildren(n) {
			a.jwtAlgs(ch, api, lib)
		}
		return
	case "attribute", "identifier":
		if cn := a.canon(n); strings.HasPrefix(cn, "jose.ALGORITHMS.") {
			if c, ok := cat.ClassifyJWT(lastPart(cn)); ok {
				a.report("python-jwt-algorithm", api, lib, c, n)
			}
			a.consume(n)
			return
		}
		if q, ok := a.evalStrSeq(n); ok {
			a.jwtSeq(q, n, api, lib)
			return
		}
	case "binary_operator", "call", "parenthesized_expression":
		if q, ok := a.evalStrSeq(n); ok {
			a.jwtSeq(q, n, api, lib)
		}
		return
	}
	if s, ok := a.evalString(n); ok {
		if c, ok := cat.ClassifyJWT(s); ok {
			saved := a.curNote
			a.curNote = joinNote(saved, a.originOf(n))
			a.report("python-jwt-algorithm", api, lib, c, n)
			a.curNote = saved
		}
	}
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + " " + b
}

// jwtSeq reports every non-HMAC algorithm of a list held in a variable at
// the place it is used, noting where the list is defined.
func (a *pyAnalyzer) jwtSeq(q []string, n sitter.Node, api, lib string) {
	saved := a.curNote
	a.curNote = joinNote(saved, a.originOf(n))
	for _, s := range q {
		if c, ok := cat.ClassifyJWT(s); ok {
			a.report("python-jwt-algorithm", api, lib, c, n)
		}
	}
	a.curNote = saved
}

// jwcryptoMethod handles jwcrypto calls on instances (JWS.add_signature,
// JWS.verify) in files that import jwcrypto. add_signature takes the
// algorithm as alg= or second argument, verify only as alg=.
func (a *pyAnalyzer) jwcryptoMethod(fn sitter.Node, pos []sitter.Node, kw map[string]sitter.Node) bool {
	if fn.Kind() != "attribute" {
		return false
	}
	used := false
	for _, q := range a.imports {
		if q == "jwcrypto" || strings.HasPrefix(q, "jwcrypto.") {
			used = true
			break
		}
	}
	if !used {
		return false
	}
	at, _ := field(fn, "attribute")
	var n sitter.Node
	var ok bool
	switch a.text(at) {
	case "add_signature":
		n, ok = pyArg(pos, kw, 1, "alg")
	case "verify":
		n, ok = kw["alg"]
	default:
		return false
	}
	if ok {
		a.jwtAlgs(n, a.text(at), "jwcrypto")
	}
	return false
}

func (a *pyAnalyzer) jwkGenerate(rep func(string, cat.Class) int, kw map[string]sitter.Node) {
	str := func(k string) string {
		if n, ok := kw[k]; ok {
			s, _ := a.evalString(n)
			return s
		}
		return ""
	}
	switch strings.ToUpper(str("kty")) {
	case "RSA":
		bits, ok := 0, false
		if n, has := kw["size"]; has {
			bits, ok = a.evalInt(n)
		}
		rep("python-jwk-generate", sized("RSA", bits, ok))
	case "EC":
		cv, _ := pyCurve(str("crv"))
		rep("python-jwk-generate", ecKeyClass(cv))
	case "OKP":
		if cv, ok := pyCurve(str("crv")); ok {
			rep("python-jwk-generate", curveClass(cv))
		}
	}
}

func pqcLevel(name string) string {
	for _, l := range []string{"512", "768", "1024", "44", "65", "87"} {
		if strings.Contains(name, l) {
			return "-" + l
		}
	}
	return ""
}

func pqcClass(name string, sig bool) cat.Class {
	u := strings.ToUpper(name)
	if c, ok := cat.ClassifyAsymKey(u); ok && c.Category == cat.CatAcceptable {
		c.Algorithm = name
		return c
	}
	prim := "kem"
	if sig {
		prim = "signature"
	}
	return cat.Acceptable(name, prim, cat.OIDFor(u, "ML-KEM-768"), "post-quantum algorithm (liboqs).")
}

// methodCall handles calls whose receiver is not an import: SSL contexts
// (ssl.SSLContext.set_ecdh_curve, pyOpenSSL Context.set_tmp_ecdh).
func (a *pyAnalyzer) methodCall(fn sitter.Node, pos []sitter.Node, kw map[string]sitter.Node) {
	if fn.Kind() != "attribute" || len(pos) != 1 {
		return
	}
	at, _ := field(fn, "attribute")
	arg := pos[0]
	var curve string
	var ok bool
	switch a.text(at) {
	case "set_ecdh_curve":
		curve, ok = a.evalString(arg)
	case "set_tmp_ecdh":
		if arg.Kind() == "call" {
			f2, _ := field(arg, "function")
			p2, _ := a.args(arg)
			if f2.Kind() == "attribute" && len(p2) == 1 {
				m, _ := field(f2, "attribute")
				if a.text(m) == "get_elliptic_curve" {
					curve, ok = a.evalString(p2[0])
				}
			}
		}
	default:
		return
	}
	if !ok || strings.TrimSpace(curve) == "" {
		return
	}
	lib := "ssl"
	if a.text(at) == "set_tmp_ecdh" {
		lib = "pyopenssl"
	}
	var c cat.Class
	if strings.Contains(strings.ToLower(curve), "mlkem") {
		c = cat.Acceptable(curve, "kem", cat.OIDFor("ML-KEM-768"), "hybrid post-quantum TLS key exchange group.")
	} else {
		c = hybridOff("TLS ECDH group "+curve,
			fmt.Sprintf("%s pins TLS key exchange to the single group %q (CPython calls SSL_CTX_set1_groups with one group), so hybrid X25519MLKEM768 cannot be negotiated even with OpenSSL 3.5+.", a.text(at), curve))
	}
	a.report("python-tls-ecdh-curve", a.text(at), lib, c, at)
}

// ---- references ------------------------------------------------------------

// handleAttr classifies a crypto attribute used as a value (not called):
// hashlib.sha1 passed as a hash function, a curve class, a JOSE algorithm
// constant or AES.MODE_ECB.
func (a *pyAnalyzer) handleAttr(n sitter.Node) {
	if a.isConsumed(n) {
		return
	}
	if p, ok := parent(n); ok {
		switch p.Kind() {
		case "attribute":
			if obj, ok := field(p, "object"); ok && obj.StartByte() == n.StartByte() && obj.EndByte() == n.EndByte() {
				return
			}
		case "call":
			if fn, ok := field(p, "function"); ok && fn.StartByte() == n.StartByte() && fn.EndByte() == n.EndByte() {
				return
			}
		}
	}
	rn := a.resolveNode(n)
	cn := pyCanon(rn.path)
	if cn == "" {
		return
	}
	a.curNote = viaNote(rn)
	defer func() { a.curNote = "" }()
	lib, api := pyLibrary(cn), pyAPI(cn)
	last := lastPart(cn)
	switch {
	case cn == "hashlib.md5" || cn == "hashlib.sha1" || cn == "hashlib.sha224":
		if c, ok := weakDigest(last); ok {
			a.report("python-weak-hash", api, lib, c, n)
		}
	case strings.HasPrefix(cn, "pyca:hashes."):
		if c, ok := weakDigest(strings.ReplaceAll(last, "_", "/")); ok {
			a.report("python-weak-hash", api, lib, c, n)
		}
	case strings.HasPrefix(cn, "pyca:asymmetric.ec.") || (strings.HasPrefix(cn, "ecdsa.") && strings.Count(cn, ".") == 1):
		if cv, ok := pyCurve(last); ok && last != "" && strings.ToUpper(last[:1]) == last[:1] {
			a.report("python-ec-curve", api, lib, curveClass(cv), n)
		}
	case strings.HasPrefix(cn, "jose.ALGORITHMS."):
		if c, ok := cat.ClassifyJWT(last); ok {
			a.report("python-jwt-algorithm", api, lib, c, n)
		}
	case strings.HasPrefix(cn, "pcd:Cipher.AES.") && last == "MODE_ECB":
		c, _ := cat.ClassifyCipher("AES/ECB/NoPadding")
		a.report("python-weak-cipher", api, lib, c, n)
	}
}

// handleDict reports JOSE header and JWK dictionaries with a quantum-vulnerable
// "alg" ({"alg": "RS256"}).
func (a *pyAnalyzer) handleDict(d sitter.Node) {
	for _, p := range namedChildren(d) {
		if p.Kind() != "pair" {
			continue
		}
		k, ok1 := field(p, "key")
		v, ok2 := field(p, "value")
		if !ok1 || !ok2 {
			continue
		}
		if ks, ok := a.evalString(k); !ok || ks != "alg" {
			continue
		}
		if vs, ok := a.evalString(v); ok {
			if c, ok := cat.ClassifyJWT(vs); ok {
				a.report("python-jwt-algorithm", `{"alg": ...}`, "JOSE", c, v)
			}
		}
	}
}
