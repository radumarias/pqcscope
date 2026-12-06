// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package java

import (
	"fmt"
	"regexp"
	"strings"
)

// Categories explain why a primitive is flagged. They are kept separate from
// the verdict so reports can say "classically secure, quantum-vulnerable"
// instead of lumping everything into "broken".
const (
	CatQuantumVulnerable = "quantum-vulnerable" // classically secure, broken by Shor
	CatClassicalBroken   = "classical-broken"   // broken today without a quantum computer
	CatClassicalWeak     = "classical-weak"     // weak parameters or mode; Grover-weakened
	CatHardcodedKey      = "hardcoded-key"      // key material committed in source
	CatAcceptable        = "acceptable"
)

// Verdicts are the three-level quantum-risk summary.
const (
	VerdictBroken     = "broken"
	VerdictWeak       = "weak"
	VerdictAcceptable = "acceptable"
)

// class is the classification of one algorithm use.
type class struct {
	Algorithm string
	Primitive string // CycloneDX primitive: hash, signature, pke, key-agree, kem, block-cipher, stream-cipher, mac, kdf, ae
	OID       string
	Category  string
	Quantum   string // vulnerable, weakened, classical, safe
	Priority  string // key-exchange, signatures, ecdsa-p256, classical-weak, inventory, hndl
	Severity  string // overrides Severity(Category) when set
	Reason    string
	Rec       string
}

// Verdict maps a category to broken, weak, or acceptable.
func Verdict(category string) string {
	switch category {
	case CatQuantumVulnerable, CatClassicalBroken, CatHardcodedKey:
		return VerdictBroken
	case CatClassicalWeak:
		return VerdictWeak
	default:
		return VerdictAcceptable
	}
}

// Severity maps a category to a pqcscope severity name.
func Severity(category string) string {
	switch category {
	case CatClassicalBroken, CatHardcodedKey:
		return "critical"
	case CatQuantumVulnerable:
		return "high"
	case CatClassicalWeak:
		return "medium"
	default:
		return "info"
	}
}

// Detection notes.
//
// Every Shor-vulnerable primitive (RSA, DH, DSA, ECDSA, ECDH and every EC curve:
// P-256/secp256r1/prime256v1, P-384, P-521, secp256k1, brainpool*, X25519/X448,
// Ed25519/Ed448) is labelled category "quantum-vulnerable" with verdict
// "broken" in the quantum-risk sense, never "acceptable". The recommendation is
// to migrate to hybrid X25519MLKEM768 / ML-KEM-768 and ML-DSA.
//
// Timeline: NIST IR 8547 deprecates quantum-vulnerable algorithms after 2030
// and disallows them after 2035. NIST announced on 2026-12-03 that a stricter
// deprecation timeline is coming, so treat these dates as upper bounds.
//
// ECDSA P-256 (secp256r1) is called out separately: Chrome stops trusting CA
// keys that use ECDSA P-256 from 2027-03-15
// (https://blog.google/security/keeping-https-connections-safe-in-chrome/).
const noteChromeP256 = "Chrome stops trusting CA keys using ECDSA P-256 from 2027-03-15 (https://blog.google/security/keeping-https-connections-safe-in-chrome/); NIST announced on 2026-12-03 that a stricter deprecation timeline is coming."

const (
	recKEM   = "hybrid X25519MLKEM768 / ML-KEM-768 for key exchange"
	recSig   = "ML-DSA-65 for signatures (hybrid with a classical signature during transition)"
	recCurve = "hybrid X25519MLKEM768 / ML-KEM-768 for key exchange and ML-DSA-65 for signatures"
	recAES   = "AES-256-GCM"
	recSHA   = "SHA-256 or stronger (SHA-384, SHA-512, SHA3-256)"
)

func quantumVulnerable(alg, prim, oid, prio, rec string) class {
	return class{
		Algorithm: alg, Primitive: prim, OID: oid, Category: CatQuantumVulnerable,
		Quantum: "vulnerable", Priority: prio, Rec: rec,
		Reason: fmt.Sprintf("%s is classically secure, quantum-vulnerable (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035; migrate to %s.", alg, rec),
	}
}

// escalateP256 raises an ECDSA P-256 finding above every other quantum-vulnerable
// curve: severity critical and priority "ecdsa-p256" (ranked first in the text
// report), with the Chrome 2027-03-15 note.
func escalateP256(c class) class {
	c.Severity = "critical"
	c.Priority = "ecdsa-p256"
	c.Reason += " " + noteChromeP256
	return c
}

func classicalBroken(alg, prim, oid, quantum, why, rec string) class {
	return class{
		Algorithm: alg, Primitive: prim, OID: oid, Category: CatClassicalBroken,
		Quantum: quantum, Priority: "classical", Rec: rec,
		Reason: fmt.Sprintf("%s is classically broken: %s Replace it now with %s.", alg, why, rec),
	}
}

func classicalWeak(alg, prim, oid, quantum, why, rec string) class {
	return class{
		Algorithm: alg, Primitive: prim, OID: oid, Category: CatClassicalWeak,
		Quantum: quantum, Priority: "classical-weak", Rec: rec,
		Reason: fmt.Sprintf("%s is weak: %s Prefer %s.", alg, why, rec),
	}
}

func acceptable(alg, prim, oid, why string) class {
	return class{
		Algorithm: alg, Primitive: prim, OID: oid, Category: CatAcceptable,
		Quantum: "safe", Priority: "inventory", Rec: "",
		Reason: fmt.Sprintf("%s: %s No migration needed.", alg, why),
	}
}

// oids maps upper-cased algorithm names to dotted OIDs.
var oids = map[string]string{
	"RSA": "1.2.840.113549.1.1.1", "RSASSA-PSS": "1.2.840.113549.1.1.10",
	"EC": "1.2.840.10045.2.1", "ECDSA": "1.2.840.10045.2.1", "ECDH": "1.3.132.1.12",
	"DSA": "1.2.840.10040.4.1", "DH": "1.2.840.113549.1.3.1",
	"X25519": "1.3.101.110", "X448": "1.3.101.111", "ED25519": "1.3.101.112", "ED448": "1.3.101.113",
	"MD2": "1.2.840.113549.2.2", "MD4": "1.2.840.113549.2.4", "MD5": "1.2.840.113549.2.5",
	"SHA-1": "1.3.14.3.2.26", "SHA-224": "2.16.840.1.101.3.4.2.4", "SHA-256": "2.16.840.1.101.3.4.2.1",
	"SHA-384": "2.16.840.1.101.3.4.2.2", "SHA-512": "2.16.840.1.101.3.4.2.3",
	"SHA-512/224": "2.16.840.1.101.3.4.2.5", "SHA-512/256": "2.16.840.1.101.3.4.2.6",
	"SHA3-224": "2.16.840.1.101.3.4.2.7", "SHA3-256": "2.16.840.1.101.3.4.2.8",
	"SHA3-384": "2.16.840.1.101.3.4.2.9", "SHA3-512": "2.16.840.1.101.3.4.2.10",
	"AES": "2.16.840.1.101.3.4.1", "DES": "1.3.14.3.2.7", "3DES": "1.2.840.113549.3.7",
	"RC4": "1.2.840.113549.3.4", "RC2": "1.2.840.113549.3.2", "BLOWFISH": "1.3.6.1.4.1.3029.1.2",
	"CHACHA20": "1.2.840.113549.1.9.16.3.18",
	"HMACMD5":  "1.3.6.1.5.5.8.1.1", "HMACSHA1": "1.2.840.113549.2.7", "HMACSHA224": "1.2.840.113549.2.8",
	"HMACSHA256": "1.2.840.113549.2.9", "HMACSHA384": "1.2.840.113549.2.10", "HMACSHA512": "1.2.840.113549.2.11",
	"PBKDF2": "1.2.840.113549.1.5.12", "PBEWITHMD5ANDDES": "1.2.840.113549.1.5.3",
	"MD2WITHRSA": "1.2.840.113549.1.1.2", "MD5WITHRSA": "1.2.840.113549.1.1.4", "SHA1WITHRSA": "1.2.840.113549.1.1.5",
	"SHA224WITHRSA": "1.2.840.113549.1.1.14", "SHA256WITHRSA": "1.2.840.113549.1.1.11",
	"SHA384WITHRSA": "1.2.840.113549.1.1.12", "SHA512WITHRSA": "1.2.840.113549.1.1.13",
	"SHA1WITHECDSA": "1.2.840.10045.4.1", "SHA224WITHECDSA": "1.2.840.10045.4.3.1",
	"SHA256WITHECDSA": "1.2.840.10045.4.3.2", "SHA384WITHECDSA": "1.2.840.10045.4.3.3",
	"SHA512WITHECDSA": "1.2.840.10045.4.3.4", "SHA1WITHDSA": "1.2.840.10040.4.3",
	"SHA256WITHDSA": "2.16.840.1.101.3.4.3.2",
	"ML-KEM-512":    "2.16.840.1.101.3.4.4.1", "ML-KEM-768": "2.16.840.1.101.3.4.4.2", "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
	"ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18", "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
	"SLH-DSA": "2.16.840.1.101.3.4.3.20",
	// curves
	"P-192": "1.2.840.10045.3.1.1", "P-224": "1.3.132.0.33", "P-256": "1.2.840.10045.3.1.7",
	"P-384": "1.3.132.0.34", "P-521": "1.3.132.0.35", "SECP256K1": "1.3.132.0.10",
	"BRAINPOOLP256R1": "1.3.36.3.3.2.8.1.1.7", "BRAINPOOLP384R1": "1.3.36.3.3.2.8.1.1.11",
	"BRAINPOOLP512R1": "1.3.36.3.3.2.8.1.1.13",
}

func oidFor(name string, fallbacks ...string) string {
	if o, ok := oids[strings.ToUpper(name)]; ok {
		return o
	}
	for _, f := range fallbacks {
		if o, ok := oids[strings.ToUpper(f)]; ok {
			return o
		}
	}
	return oids["RSA"]
}

// classifyDigest handles MessageDigest.getInstance and commons-codec constants.
func classifyDigest(alg string) (class, bool) {
	u := strings.ToUpper(strings.TrimSpace(alg))
	switch u {
	case "MD2", "MD4", "MD5":
		return classicalBroken(u, "hash", oidFor(u), "classical", "practical collision attacks exist.", recSHA), true
	case "SHA-1", "SHA1", "SHA":
		return classicalBroken("SHA-1", "hash", oidFor("SHA-1"), "classical", "practical collision attacks exist (SHAttered).", recSHA), true
	case "SHA-224", "SHA224":
		return classicalWeak("SHA-224", "hash", oidFor("SHA-224"), "classical", "224-bit output gives only 112-bit collision resistance.", recSHA), true
	case "SHA-512/224":
		return classicalWeak("SHA-512/224", "hash", oidFor(u), "classical", "224-bit output gives only 112-bit collision resistance.", recSHA), true
	case "SHA-256", "SHA256", "SHA-384", "SHA384", "SHA-512", "SHA512", "SHA-512/256":
		name := normalizeSHA(u)
		return acceptable(name, "hash", oidFor(name), "hash with at least 128-bit quantum collision resistance."), true
	}
	if strings.HasPrefix(u, "SHA3-") || strings.HasPrefix(u, "SHAKE") {
		return acceptable(u, "hash", oidFor(u, "SHA3-256"), "SHA-3 family hash."), true
	}
	return class{}, false
}

func normalizeSHA(u string) string {
	switch u {
	case "SHA256":
		return "SHA-256"
	case "SHA384":
		return "SHA-384"
	case "SHA512":
		return "SHA-512"
	}
	return u
}

var sigRe = regexp.MustCompile(`^([A-Z0-9-]+)WITH([A-Z0-9-]+?)(ANDMGF1)?(INP1363FORMAT)?$`)

// classifySignature handles Signature.getInstance names such as SHA256withRSA.
func classifySignature(alg string) (class, bool) {
	orig := strings.TrimSpace(alg)
	u := strings.ToUpper(orig)
	switch {
	case strings.HasPrefix(u, "ML-DSA") || strings.HasPrefix(u, "SLH-DSA") || strings.HasPrefix(u, "HSS/LMS") || u == "LMS":
		return acceptable(orig, "signature", oidFor(u, "ML-DSA-65"), "post-quantum signature scheme."), true
	case u == "RSASSA-PSS" || u == "RSA-PSS":
		return quantumVulnerable(orig, "signature", oidFor("RSASSA-PSS"), "signatures", recSig), true
	case u == "ED25519" || u == "ED448" || u == "EDDSA":
		return quantumVulnerable(orig, "signature", oidFor(u, "ED25519"), "signatures", recSig), true
	case u == "RSA" || u == "ECDSA" || u == "DSA":
		return quantumVulnerable(orig, "signature", oidFor(u), "signatures", recSig), true
	}
	m := sigRe.FindStringSubmatch(u)
	if m == nil {
		return class{}, false
	}
	hash, sig := m[1], m[2]
	fam := ""
	switch {
	case strings.HasPrefix(sig, "RSA"):
		fam = "RSA"
	case strings.HasPrefix(sig, "ECDSA"):
		fam = "ECDSA"
	case strings.HasPrefix(sig, "DSA"):
		fam = "DSA"
	default:
		return class{}, false
	}
	oid := oidFor(strings.ReplaceAll(strings.ReplaceAll(hash+"WITH"+fam, "-", ""), "SHA1WITH", "SHA1WITH"), fam)
	if hash == "MD2" || hash == "MD5" || hash == "SHA1" || hash == "SHA-1" {
		c := classicalBroken(orig, "signature", oid, "vulnerable",
			hash+" signatures are forgeable with practical collision attacks, and "+fam+" is also quantum-vulnerable (Shor).", recSig)
		return c, true
	}
	c := quantumVulnerable(orig, "signature", oid, "signatures", recSig)
	if fam == "ECDSA" && (hash == "SHA256" || hash == "SHA-256") {
		c = escalateP256(c) // SHA256withECDSA is almost always paired with P-256
	}
	return c, true
}

// classifyCipher handles Cipher.getInstance transformations like AES/GCM/NoPadding.
func classifyCipher(alg string) (class, bool) {
	orig := strings.TrimSpace(alg)
	parts := strings.Split(strings.ToUpper(orig), "/")
	base := parts[0]
	mode := ""
	if len(parts) > 1 {
		mode = parts[1]
	}
	switch {
	case base == "RSA":
		c := quantumVulnerable(orig, "pke", oidFor("RSA"), "key-exchange", recKEM)
		if len(parts) > 2 && strings.Contains(parts[2], "PKCS1") {
			c.Reason += " PKCS#1 v1.5 padding is also exposed to Bleichenbacher attacks; use OAEP until migrated."
		}
		return c, true
	case base == "ECIES":
		return quantumVulnerable(orig, "pke", oidFor("EC"), "key-exchange", recKEM), true
	case strings.HasPrefix(base, "ML-KEM"):
		return acceptable(orig, "kem", oidFor(base, "ML-KEM-768"), "post-quantum KEM."), true
	case base == "AES" || strings.HasPrefix(base, "AES_") || strings.HasPrefix(base, "AES-"):
		return classifyAES(orig, base, mode)
	case base == "AESWRAP" || base == "AESWRAPPAD":
		return acceptable(orig, "block-cipher", oidFor("AES"), "AES key wrap."), true
	case base == "DES":
		return classicalBroken("DES", "block-cipher", oidFor("DES"), "classical", "56-bit keys can be brute-forced.", recAES), true
	case base == "DESEDE" || base == "TRIPLEDES" || base == "3DES":
		return classicalWeak("3DES", "block-cipher", oidFor("3DES"), "classical", "64-bit blocks (Sweet32) and NIST disallows it after 2023.", recAES), true
	case base == "RC4" || base == "ARCFOUR":
		return classicalBroken("RC4", "stream-cipher", oidFor("RC4"), "classical", "keystream biases allow plaintext recovery.", recAES), true
	case base == "RC2":
		return classicalBroken("RC2", "block-cipher", oidFor("RC2"), "classical", "64-bit blocks and weak key schedule.", recAES), true
	case base == "BLOWFISH":
		return classicalWeak("Blowfish", "block-cipher", oidFor("BLOWFISH"), "classical", "64-bit blocks (Sweet32).", recAES), true
	case base == "CHACHA20" || base == "CHACHA20-POLY1305":
		return acceptable(orig, "stream-cipher", oidFor("CHACHA20"), "256-bit key stream cipher."), true
	case strings.HasPrefix(base, "PBEWITH"):
		return classifyKDF(orig)
	}
	return class{}, false
}

func classifyAES(orig, base, mode string) (class, bool) {
	bits := 0
	switch {
	case strings.Contains(base, "128"):
		bits = 128
	case strings.Contains(base, "192"):
		bits = 192
	case strings.Contains(base, "256"):
		bits = 256
	}
	switch {
	case mode == "" && bits == 0:
		return classicalWeak(orig, "block-cipher", oidFor("AES"), "weakened",
			"bare \"AES\" silently defaults to ECB mode with an unspecified key size.", recAES), true
	case mode == "ECB":
		return classicalWeak(orig, "block-cipher", oidFor("AES"), "weakened",
			"ECB mode leaks plaintext patterns.", recAES), true
	case bits == 128:
		return classicalWeak(orig, "block-cipher", oidFor("AES"), "weakened",
			"AES-128 keeps only about 64-bit security against Grover's algorithm.", recAES), true
	case bits == 192:
		return classicalWeak(orig, "block-cipher", oidFor("AES"), "weakened",
			"AES-192 keeps only about 96-bit security against Grover's algorithm.", recAES), true
	case bits == 256:
		return acceptable(orig, "block-cipher", oidFor("AES"), "AES-256 keeps about 128-bit security against Grover's algorithm."), true
	}
	return acceptable(orig, "block-cipher", oidFor("AES"),
		"authenticated or chained mode chosen; key length comes from the key, so make sure it is 256-bit."), true
}

// classifyKeyAgreement handles KeyAgreement.getInstance and KEM.getInstance.
func classifyKeyAgreement(alg string) (class, bool) {
	orig := strings.TrimSpace(alg)
	u := strings.ToUpper(orig)
	switch {
	case u == "ECDH" || u == "ECDHC" || u == "ECMQV":
		return quantumVulnerable(orig, "key-agree", oidFor("ECDH"), "key-exchange", recKEM), true
	case u == "DH" || u == "DIFFIEHELLMAN":
		return quantumVulnerable(orig, "key-agree", oidFor("DH"), "key-exchange", recKEM), true
	case u == "X25519" || u == "X448" || u == "XDH":
		return quantumVulnerable(orig, "key-agree", oidFor(u, "X25519"), "key-exchange", recKEM), true
	case u == "DHKEM":
		return quantumVulnerable(orig, "kem", oidFor("X25519"), "key-exchange", recKEM), true
	case strings.HasPrefix(u, "ML-KEM"):
		return acceptable(orig, "kem", oidFor(u, "ML-KEM-768"), "post-quantum KEM."), true
	}
	return class{}, false
}

// classifyAsymKey handles KeyPairGenerator, KeyFactory and related names.
func classifyAsymKey(alg string) (class, bool) {
	orig := strings.TrimSpace(alg)
	u := strings.ToUpper(orig)
	switch {
	case u == "RSA" || u == "RSASSA-PSS":
		return quantumVulnerable(orig, "pke", oidFor(u), "signatures", recSig), true
	case u == "EC" || u == "ECDSA":
		return quantumVulnerable(orig, "signature", oidFor("EC"), "signatures", recSig), true
	case u == "DSA":
		return quantumVulnerable(orig, "signature", oidFor("DSA"), "signatures", recSig), true
	case u == "ED25519" || u == "ED448" || u == "EDDSA":
		return quantumVulnerable(orig, "signature", oidFor(u, "ED25519"), "signatures", recSig), true
	case u == "DH" || u == "DIFFIEHELLMAN":
		return quantumVulnerable(orig, "key-agree", oidFor("DH"), "key-exchange", recKEM), true
	case u == "ECDH" || u == "X25519" || u == "X448" || u == "XDH":
		return quantumVulnerable(orig, "key-agree", oidFor(u, "ECDH"), "key-exchange", recKEM), true
	case strings.HasPrefix(u, "ML-KEM"):
		return acceptable(orig, "kem", oidFor(u, "ML-KEM-768"), "post-quantum KEM."), true
	case strings.HasPrefix(u, "ML-DSA"):
		return acceptable(orig, "signature", oidFor(u, "ML-DSA-65"), "post-quantum signature scheme."), true
	case strings.HasPrefix(u, "SLH-DSA"):
		return acceptable(orig, "signature", oidFor("SLH-DSA"), "post-quantum hash-based signature scheme."), true
	}
	return class{}, false
}

// classifyMac handles Mac.getInstance.
func classifyMac(alg string) (class, bool) {
	orig := strings.TrimSpace(alg)
	u := strings.ToUpper(orig)
	switch u {
	case "HMACMD5":
		return classicalWeak(orig, "mac", oidFor(u), "classical", "built on MD5; no longer acceptable.", "HmacSHA256 or stronger"), true
	case "HMACSHA1":
		return classicalWeak(orig, "mac", oidFor(u), "classical", "built on SHA-1; deprecated.", "HmacSHA256 or stronger"), true
	case "HMACSHA224", "HMACSHA256", "HMACSHA384", "HMACSHA512":
		return acceptable(orig, "mac", oidFor(u), "HMAC over SHA-2."), true
	}
	if strings.HasPrefix(u, "HMACSHA3-") {
		return acceptable(orig, "mac", oidFor("HMACSHA256"), "HMAC over SHA-3."), true
	}
	return class{}, false
}

// classifyKDF handles SecretKeyFactory names such as PBKDF2WithHmacSHA1.
func classifyKDF(alg string) (class, bool) {
	orig := strings.TrimSpace(alg)
	u := strings.ToUpper(orig)
	switch {
	case u == "PBKDF2WITHHMACSHA1":
		return classicalWeak(orig, "kdf", oidFor("PBKDF2"), "classical", "PBKDF2 over HMAC-SHA1 is deprecated.", "PBKDF2WithHmacSHA256 or Argon2id"), true
	case strings.HasPrefix(u, "PBKDF2WITHHMACSHA"):
		return acceptable(orig, "kdf", oidFor("PBKDF2"), "PBKDF2 over HMAC-SHA2."), true
	case strings.HasPrefix(u, "PBEWITHMD5"):
		return classicalBroken(orig, "kdf", oidFor("PBEWITHMD5ANDDES"), "classical", "uses MD5 and single DES.", "PBKDF2WithHmacSHA256 with AES-256-GCM"), true
	case strings.HasPrefix(u, "PBEWITH"):
		return classicalWeak(orig, "kdf", oidFor("PBKDF2"), "classical", "legacy PBE scheme with weak ciphers or hashes.", "PBKDF2WithHmacSHA256 with AES-256-GCM"), true
	}
	return class{}, false
}

// classifySymmetricName handles KeyGenerator / SecretKeyFactory symmetric names.
func classifySymmetricName(alg string) (class, bool) {
	u := strings.ToUpper(strings.TrimSpace(alg))
	switch u {
	case "DES", "DESEDE", "TRIPLEDES", "3DES", "RC4", "ARCFOUR", "RC2", "BLOWFISH", "CHACHA20":
		return classifyCipher(u)
	}
	return class{}, false
}

// keySizeClass reclassifies a generated key after initialize(bits).
func keySizeClass(base class, kind string, bits int) class {
	name := strings.ToUpper(base.Algorithm)
	// strip any previous size suffix
	if i := strings.IndexByte(name, '-'); i > 0 && (strings.HasPrefix(name, "RSA-") || strings.HasPrefix(name, "DSA-") || strings.HasPrefix(name, "DH-") || strings.HasPrefix(name, "EC-")) {
		name = name[:i]
	}
	switch {
	case kind == "keygen" && name == "AES":
		alg := fmt.Sprintf("AES-%d", bits)
		switch {
		case bits >= 256:
			return acceptable(alg, "block-cipher", oidFor("AES"), "256-bit key keeps about 128-bit security against Grover's algorithm.")
		default:
			return classicalWeak(alg, "block-cipher", oidFor("AES"), "weakened",
				fmt.Sprintf("a %d-bit key keeps only about %d-bit security against Grover's algorithm.", bits, bits/2), recAES)
		}
	case name == "EC" || name == "ECDSA" || name == "ECDH":
		if cn, ok := curveFromBits(bits); ok {
			return classifyCurve(cn)
		}
		return base
	case name == "RSA" || name == "DSA" || name == "DH" || name == "DIFFIEHELLMAN" || name == "RSASSA-PSS":
		canon := name
		if name == "DIFFIEHELLMAN" {
			canon = "DH"
		}
		if name == "RSASSA-PSS" {
			canon = "RSA"
		}
		alg := fmt.Sprintf("%s-%d", canon, bits)
		if bits < 2048 {
			c := classicalBroken(alg, base.Primitive, base.OID, "vulnerable",
				fmt.Sprintf("a %d-bit key is below the 2048-bit minimum and can be factored/attacked classically; it is also quantum-vulnerable (Shor).", bits), base.Rec)
			c.Priority = base.Priority
			return c
		}
		c := quantumVulnerable(alg, base.Primitive, base.OID, base.Priority, base.Rec)
		return c
	}
	return base
}

func curveFromBits(bits int) (string, bool) {
	switch bits {
	case 192:
		return "P-192", true
	case 224:
		return "P-224", true
	case 256:
		return "P-256", true
	case 384:
		return "P-384", true
	case 521:
		return "P-521", true
	}
	return "", false
}

// normalizeCurve maps curve aliases to a canonical name.
func normalizeCurve(s string) (string, bool) {
	l := strings.ToLower(strings.TrimSpace(s))
	switch {
	case l == "x25519" || l == "x448" || l == "ed25519" || l == "ed448":
		return strings.ToUpper(l[:1]) + l[1:], true
	case strings.Contains(l, "brainpool"):
		for _, sz := range []string{"256", "384", "512"} {
			if strings.Contains(l, "p"+sz) {
				return "brainpoolP" + sz + "r1", true
			}
		}
		return "", false
	case strings.Contains(l, "256k1"):
		return "secp256k1", true
	}
	for _, sz := range []string{"192", "224", "256", "384", "521"} {
		if strings.Contains(l, "secp"+sz+"r1") || strings.Contains(l, "prime"+sz+"v1") ||
			strings.Contains(l, "p-"+sz) || strings.Contains(l, "p"+sz) && !strings.Contains(l, "brainpool") ||
			sz == "192" && strings.Contains(l, "192v1") {
			return "P-" + sz, true
		}
	}
	return "", false
}

// classifyCurve classifies a named EC curve or XDH/EdDSA parameter set.
func classifyCurve(name string) class {
	switch name {
	case "X25519", "X448":
		return quantumVulnerable(name, "key-agree", oidFor(name), "key-exchange", recKEM)
	case "Ed25519", "Ed448":
		return quantumVulnerable(name, "signature", oidFor(name), "signatures", recSig)
	case "P-256":
		return escalateP256(quantumVulnerable(name, "key-agree", oidFor(name), "key-exchange", recCurve))
	case "P-192":
		c := classicalBroken(name, "key-agree", oidFor(name), "vulnerable", "a 192-bit curve gives only about 96-bit classical security and is also quantum-vulnerable (Shor).", recKEM)
		c.Priority = "key-exchange"
		return c
	}
	return quantumVulnerable(name, "key-agree", oidFor(name, "EC"), "key-exchange", recCurve)
}
