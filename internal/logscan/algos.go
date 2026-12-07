// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package logscan

import (
	"regexp"
	"strings"

	"github.com/radumarias/pqcscope/internal/scan/java"
)

// Token kinds understood by Classify. Each backend (regex, Coraza, model
// span extraction) only finds tokens; turning a token into an algorithm,
// category and OID always goes through these deterministic tables, which
// reuse the Java detector's shared catalog.
const (
	KindCipherSuite = "cipher-suite" // ECDHE-RSA-AES128-GCM-SHA256, TLS_RSA_WITH_RC4_128_SHA
	KindGroup       = "group"        // X25519, secp256r1, X25519MLKEM768
	KindSigAlg      = "sigalg"       // rsa_pss_rsae_sha256, ecdsa_secp256r1_sha256, SHA1-RSA
	KindSSHKex      = "ssh-kex"      // curve25519-sha256, diffie-hellman-group1-sha1
	KindSSHHostKey  = "ssh-hostkey"  // ssh-rsa, ssh-ed25519, ecdsa-sha2-nistp256
	KindSSHCipher   = "ssh-cipher"   // aes128-ctr, 3des-cbc, arcfour
	KindSSHMAC      = "ssh-mac"      // hmac-sha1, hmac-md5
	KindSSHUserKey  = "ssh-userkey"  // RSA, ED25519, ECDSA in "Accepted publickey ... ssh2: RSA SHA256:..."
	KindDHKey       = "dh-key"       // OpenSSL "dh key too small"
	KindAny         = "any"          // unknown context: try every table
)

// Class is the shared classification type.
type Class = java.Class

var hybridRe = regexp.MustCompile(`(?i)mlkem|kyber|sntrup|frodo|hqc`)

// IsHybridPQ reports whether a group or kex token is a hybrid or pure
// post-quantum key exchange (never flagged as classical).
func IsHybridPQ(tok string) bool { return hybridRe.MatchString(tok) }

// Classify maps one token of the given kind to zero or more classifications.
// A cipher suite yields up to four (key exchange, authentication, bulk
// cipher, MAC). Acceptable algorithms are returned too; callers decide
// whether to report them.
func Classify(kind, tok string) []Class {
	tok = strings.Trim(strings.TrimSpace(tok), `"'[](),;`)
	if tok == "" {
		return nil
	}
	switch kind {
	case KindCipherSuite:
		return classifySuite(tok)
	case KindGroup:
		return one(classifyGroup(tok))
	case KindSigAlg:
		return one(classifySigAlg(tok))
	case KindSSHKex:
		return classifySSHKex(tok)
	case KindSSHHostKey:
		return one(classifySSHHostKey(tok))
	case KindSSHCipher:
		return one(classifySSHCipher(tok))
	case KindSSHMAC:
		return one(classifySSHMAC(tok))
	case KindSSHUserKey:
		return one(classifySSHUserKey(tok))
	case KindDHKey:
		c := java.ClassicalWeak("DH", "key-agree", java.OIDFor("DH"), "vulnerable", "the peer offered a Diffie-Hellman group below 2048 bits (Logjam range); DH is also quantum-vulnerable (Shor).", java.RecKEM)
		c.Priority = "key-exchange"
		return []Class{c}
	case KindAny:
		for _, k := range []string{KindCipherSuite, KindSSHKex, KindSSHHostKey, KindSSHCipher, KindSSHMAC, KindSigAlg, KindGroup} {
			if cs := Classify(k, tok); len(cs) > 0 {
				return cs
			}
		}
	}
	return nil
}

func one(c Class, ok bool) []Class {
	if !ok {
		return nil
	}
	return []Class{c}
}

var hybridOK = func(tok string) Class {
	return java.Acceptable(tok, "kem", java.OIDFor("ML-KEM-768"), "hybrid post-quantum key exchange (ML-KEM / sntrup with a classical component).")
}

func classifyGroup(tok string) (Class, bool) {
	if IsHybridPQ(tok) {
		return hybridOK(tok), true
	}
	l := strings.ToLower(tok)
	switch l {
	case "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192":
		return java.QuantumVulnerable("DH-"+strings.TrimPrefix(l, "ffdhe"), "key-agree", java.OIDFor("DH"), "key-exchange", java.RecKEM), true
	}
	if name, ok := java.NormalizeCurve(strings.TrimPrefix(l, "tls.")); ok {
		c := java.ClassifyCurve(name)
		if name == "Ed25519" || name == "Ed448" {
			return c, true
		}
		return c, true
	}
	return Class{}, false
}

// TLS signature schemes (RFC 8446 names), JSSE names and Go x509 names.
func classifySigAlg(tok string) (Class, bool) {
	l := strings.ToLower(tok)
	switch {
	case strings.HasPrefix(l, "mldsa") || strings.HasPrefix(l, "ml-dsa"):
		return java.Acceptable(tok, "signature", java.OIDFor("ML-DSA-65"), "post-quantum signature scheme."), true
	case strings.Contains(l, "md5"):
		return java.ClassicalBroken(tok, "signature", java.OIDFor("MD5WITHRSA"), "vulnerable", "MD5-based signatures are forgeable (chosen-prefix collisions).", java.RecSig), true
	case strings.Contains(l, "sha1") || l == "rsa_pkcs1_sha1" || l == "ecdsa_sha1":
		oid := java.OIDFor("SHA1WITHRSA")
		if strings.Contains(l, "ecdsa") {
			oid = java.OIDFor("SHA1WITHECDSA")
		} else if strings.Contains(l, "dsa") && !strings.Contains(l, "rsa") {
			oid = java.OIDFor("SHA1WITHDSA")
		}
		return java.ClassicalBroken(tok, "signature", oid, "vulnerable", "SHA-1 signatures are forgeable (SHAttered, chosen-prefix collisions).", java.RecSig), true
	case strings.HasPrefix(l, "rsa_pss") || strings.HasPrefix(l, "rsassa-pss"):
		return java.QuantumVulnerable(tok, "signature", java.OIDFor("RSASSA-PSS"), "signatures", java.RecSig), true
	case strings.HasPrefix(l, "rsa_pkcs1") || strings.Contains(l, "withrsa") || strings.HasSuffix(l, "-rsa"):
		return java.QuantumVulnerable(tok, "signature", java.OIDFor("SHA256WITHRSA"), "signatures", java.RecSig), true
	case strings.HasPrefix(l, "ecdsa_secp256r1") || l == "ecdsa-sha256":
		return java.EscalateP256(java.QuantumVulnerable(tok, "signature", java.OIDFor("SHA256WITHECDSA"), "ecdsa-p256", java.RecSig)), true
	case strings.HasPrefix(l, "ecdsa"):
		return java.QuantumVulnerable(tok, "signature", java.OIDFor("SHA384WITHECDSA"), "signatures", java.RecSig), true
	case l == "ed25519" || l == "ed448":
		return java.QuantumVulnerable(tok, "signature", java.OIDFor(l), "signatures", java.RecSig), true
	}
	return Class{}, false
}

var (
	ianaSuiteRe = regexp.MustCompile(`^(?:TLS|SSL)_([A-Z0-9]+(?:_[A-Z0-9]+)*?)_WITH_([A-Z0-9_]+?)_(SHA|SHA256|SHA384|MD5|CCM|CCM_8)$`)
	tls13Re     = regexp.MustCompile(`^TLS_(AES_128_GCM|AES_256_GCM|CHACHA20_POLY1305|AES_128_CCM|AES_128_CCM_8)_SHA(256|384)$`)
	// OpenSSL names: [KX-][AU-]CIPHER[-MODE]-MAC, e.g. ECDHE-ECDSA-AES256-GCM-SHA384,
	// AES128-SHA, DES-CBC3-SHA, RC4-MD5, EDH-RSA-DES-CBC3-SHA.
	opensslSuiteRe = regexp.MustCompile(`^(?:(ECDHE|EECDH|DHE|EDH|ECDH|DH|ADH|AECDH|PSK|RSA|SRP|kRSA)-)?(?:(RSA|ECDSA|DSS|PSK|aNULL)-)?((?:AES|CAMELLIA|ARIA|DES|RC4|RC2|CHACHA20|IDEA|SEED|NULL)[A-Z0-9-]*?)-(SHA|SHA256|SHA384|MD5|POLY1305)$`)
)

// LooksLikeSuite reports whether tok has the shape of an IANA or OpenSSL
// cipher-suite name.
func LooksLikeSuite(tok string) bool {
	return tls13Re.MatchString(tok) || ianaSuiteRe.MatchString(tok) || opensslSuiteRe.MatchString(tok)
}

func classifySuite(tok string) []Class {
	up := strings.ToUpper(tok)
	if i := strings.IndexByte(up, '('); i > 0 { // JSSE "TLS_..._SHA384(0xC030)"
		up = up[:i]
	}
	if m := tls13Re.FindStringSubmatch(up); m != nil {
		// TLS 1.3 suites carry no key exchange or signature; AEAD only.
		return []Class{bulkClass(m[1])}
	}
	var kx, au, bulk, mac string
	if m := ianaSuiteRe.FindStringSubmatch(up); m != nil {
		parts := strings.SplitN(m[1], "_", 2)
		kx = parts[0]
		if len(parts) == 2 {
			au = parts[1]
		} else if kx == "RSA" {
			au = "RSA"
		}
		bulk, mac = m[2], m[3]
	} else if m := opensslSuiteRe.FindStringSubmatch(up); m != nil {
		kx, au, bulk, mac = m[1], m[2], m[3], m[4]
		if kx == "" && au == "" {
			kx, au = "RSA", "RSA" // AES128-SHA, RC4-MD5: static RSA key transport
		}
		if kx == "RSA" && au == "" {
			au = "RSA"
		}
		if kx == "PSK" && au == "" {
			au = "PSK"
		}
	} else {
		return nil
	}
	var out []Class
	switch kx {
	case "ECDHE", "EECDH", "ECDH", "AECDH":
		out = append(out, java.QuantumVulnerable("ECDHE", "key-agree", java.OIDFor("ECDH"), "key-exchange", java.RecKEM))
	case "DHE", "EDH", "DH", "ADH":
		out = append(out, java.QuantumVulnerable("DHE", "key-agree", java.OIDFor("DH"), "key-exchange", java.RecKEM))
	case "RSA", "KRSA":
		c := java.QuantumVulnerable("RSA key transport", "pke", java.OIDFor("RSA"), "key-exchange", java.RecKEM)
		c.Reason += " Static RSA key exchange also has no forward secrecy."
		out = append(out, c)
	}
	switch au {
	case "RSA":
		if kx != "RSA" && kx != "KRSA" {
			out = append(out, java.QuantumVulnerable("RSA", "signature", java.OIDFor("RSA"), "signatures", java.RecSig))
		}
	case "ECDSA":
		out = append(out, java.QuantumVulnerable("ECDSA", "signature", java.OIDFor("ECDSA"), "signatures", java.RecSig))
	case "DSS":
		out = append(out, java.QuantumVulnerable("DSA", "signature", java.OIDFor("DSA"), "signatures", java.RecSig))
	case "ANULL", "ANON":
		out = append(out, java.ClassicalBroken("anonymous (aNULL) authentication", "signature", java.OIDFor("RSA"), "vulnerable", "the handshake is unauthenticated and open to man-in-the-middle attacks.", java.RecSig))
	}
	if bulk != "" {
		out = append(out, bulkClass(bulk))
	}
	if mac == "MD5" {
		out = append(out, java.ClassicalBroken("HMAC-MD5", "mac", java.OIDFor("HMACMD5"), "classical", "MD5 is broken; suites using it are obsolete.", "AEAD suites (AES-GCM, ChaCha20-Poly1305)"))
	}
	return out
}

func bulkClass(b string) Class {
	b = strings.ToUpper(strings.ReplaceAll(b, "_", "-"))
	switch {
	case strings.HasPrefix(b, "NULL"):
		return java.ClassicalBroken("NULL cipher", "block-cipher", java.OIDFor("AES"), "classical", "traffic is not encrypted at all.", "AES-256-GCM")
	case strings.HasPrefix(b, "RC4"):
		c, _ := java.ClassifyCipher("RC4")
		return c
	case strings.Contains(b, "3DES") || strings.Contains(b, "DES-CBC3") || strings.Contains(b, "DES-EDE3"):
		c, _ := java.ClassifyCipher("DESede")
		return c
	case strings.HasPrefix(b, "DES"):
		c, _ := java.ClassifyCipher("DES")
		return c
	case strings.HasPrefix(b, "RC2") || strings.HasPrefix(b, "IDEA") || strings.HasPrefix(b, "SEED"):
		return java.ClassicalWeak(b, "block-cipher", java.OIDFor("RC2"), "classical", "legacy 64/128-bit block cipher no longer offered by modern TLS stacks.", "AES-256-GCM")
	case strings.HasPrefix(b, "CHACHA20"):
		c, _ := java.ClassifyCipher("ChaCha20-Poly1305")
		return c
	case strings.HasPrefix(b, "AES-256") || strings.HasPrefix(b, "AES256"):
		c, _ := java.ClassifyCipher("AES_256/GCM/NoPadding")
		c.Algorithm = "AES-256"
		return c
	case strings.HasPrefix(b, "AES"):
		c, _ := java.ClassifyCipher("AES_128/GCM/NoPadding")
		c.Algorithm = "AES-128"
		return c
	case strings.HasPrefix(b, "CAMELLIA") || strings.HasPrefix(b, "ARIA"):
		return java.Acceptable(b, "block-cipher", java.OIDFor("AES"), "128-bit block cipher; not quantum-relevant beyond Grover.")
	}
	return java.Acceptable(b, "block-cipher", java.OIDFor("AES"), "bulk cipher.")
}

func classifySSHKex(tok string) []Class {
	l := strings.ToLower(tok)
	if IsHybridPQ(l) {
		return []Class{hybridOK(tok)}
	}
	var out []Class
	switch {
	case strings.HasPrefix(l, "curve25519"):
		out = append(out, java.QuantumVulnerable("X25519 ("+tok+")", "key-agree", java.OIDFor("X25519"), "key-exchange", java.RecKEM))
	case strings.HasPrefix(l, "curve448"):
		out = append(out, java.QuantumVulnerable("X448 ("+tok+")", "key-agree", java.OIDFor("X448"), "key-exchange", java.RecKEM))
	case strings.HasPrefix(l, "ecdh-sha2-nistp256"):
		out = append(out, java.QuantumVulnerable("ECDH P-256 ("+tok+")", "key-agree", java.OIDFor("P-256"), "key-exchange", java.RecKEM))
	case strings.HasPrefix(l, "ecdh-sha2-"):
		out = append(out, java.QuantumVulnerable("ECDH ("+tok+")", "key-agree", java.OIDFor("ECDH"), "key-exchange", java.RecKEM))
	case l == "diffie-hellman-group1-sha1":
		c := java.ClassicalBroken("DH group1 (1024-bit) ("+tok+")", "key-agree", java.OIDFor("DH"), "vulnerable", "the 1024-bit Oakley group 2 is within reach of nation-state precomputation (Logjam) and uses SHA-1.", java.RecKEM)
		c.Priority = "key-exchange"
		out = append(out, c)
	case strings.HasPrefix(l, "diffie-hellman-"):
		out = append(out, java.QuantumVulnerable("DH ("+tok+")", "key-agree", java.OIDFor("DH"), "key-exchange", java.RecKEM))
		if strings.HasSuffix(l, "-sha1") {
			c, _ := java.ClassifyDigest("SHA-1")
			out = append(out, c)
		}
	case strings.HasPrefix(l, "gss-"):
		out = append(out, java.QuantumVulnerable("GSS DH ("+tok+")", "key-agree", java.OIDFor("DH"), "key-exchange", java.RecKEM))
	}
	return out
}

func classifySSHHostKey(tok string) (Class, bool) {
	l := strings.ToLower(strings.TrimSuffix(strings.ToLower(tok), "-cert-v01@openssh.com"))
	switch {
	case l == "ssh-rsa":
		return java.ClassicalBroken("ssh-rsa (RSA/SHA-1)", "signature", java.OIDFor("SHA1WITHRSA"), "vulnerable", "ssh-rsa signs with SHA-1 and is disabled by default since OpenSSH 8.8.", java.RecSig), true
	case l == "rsa-sha2-256" || l == "rsa-sha2-512":
		return java.QuantumVulnerable("RSA ("+tok+")", "signature", java.OIDFor("RSA"), "signatures", java.RecSig), true
	case l == "ssh-dss":
		return java.ClassicalBroken("DSA (ssh-dss)", "signature", java.OIDFor("DSA"), "vulnerable", "1024-bit DSA with SHA-1; removed from OpenSSH defaults.", java.RecSig), true
	case strings.HasPrefix(l, "ecdsa-sha2-nistp256"):
		return java.EscalateP256(java.QuantumVulnerable("ECDSA P-256 ("+tok+")", "signature", java.OIDFor("P-256"), "ecdsa-p256", java.RecSig)), true
	case strings.HasPrefix(l, "ecdsa-sha2-") || strings.HasPrefix(l, "sk-ecdsa"):
		return java.QuantumVulnerable("ECDSA ("+tok+")", "signature", java.OIDFor("ECDSA"), "signatures", java.RecSig), true
	case l == "ssh-ed25519" || strings.HasPrefix(l, "sk-ssh-ed25519"):
		return java.QuantumVulnerable("Ed25519 ("+tok+")", "signature", java.OIDFor("ED25519"), "signatures", java.RecSig), true
	case l == "ssh-ed448":
		return java.QuantumVulnerable("Ed448 ("+tok+")", "signature", java.OIDFor("ED448"), "signatures", java.RecSig), true
	}
	return Class{}, false
}

func classifySSHUserKey(tok string) (Class, bool) {
	switch strings.ToUpper(tok) {
	case "RSA":
		return java.QuantumVulnerable("RSA user key", "signature", java.OIDFor("RSA"), "signatures", java.RecSig), true
	case "DSA":
		return java.ClassicalBroken("DSA user key", "signature", java.OIDFor("DSA"), "vulnerable", "1024-bit DSA with SHA-1.", java.RecSig), true
	case "ECDSA", "ECDSA-SK":
		return java.QuantumVulnerable("ECDSA user key", "signature", java.OIDFor("ECDSA"), "signatures", java.RecSig), true
	case "ED25519", "ED25519-SK":
		return java.QuantumVulnerable("Ed25519 user key", "signature", java.OIDFor("ED25519"), "signatures", java.RecSig), true
	}
	return Class{}, false
}

func classifySSHCipher(tok string) (Class, bool) {
	l := strings.ToLower(tok)
	switch {
	case strings.HasPrefix(l, "3des"):
		c, _ := java.ClassifyCipher("DESede")
		return c, true
	case strings.HasPrefix(l, "arcfour"):
		c, _ := java.ClassifyCipher("RC4")
		return c, true
	case strings.HasPrefix(l, "blowfish") || strings.HasPrefix(l, "cast128"):
		c, _ := java.ClassifyCipher("Blowfish")
		return c, true
	case strings.HasSuffix(l, "-cbc") && strings.HasPrefix(l, "aes"):
		return java.ClassicalWeak(tok, "block-cipher", java.OIDFor("AES"), "classical", "CBC mode in SSH is vulnerable to plaintext-recovery attacks and is disabled by default.", "chacha20-poly1305@openssh.com or aes256-gcm@openssh.com"), true
	case strings.HasPrefix(l, "aes") || strings.HasPrefix(l, "chacha20"):
		return java.Acceptable(tok, "ae", java.OIDFor("AES"), "modern symmetric cipher."), true
	}
	return Class{}, false
}

func classifySSHMAC(tok string) (Class, bool) {
	l := strings.ToLower(tok)
	switch {
	case strings.HasPrefix(l, "hmac-md5"):
		c, _ := java.ClassifyMac("HmacMD5")
		return c, true
	case strings.HasPrefix(l, "hmac-sha1") || strings.HasPrefix(l, "hmac-ripemd160"):
		c, _ := java.ClassifyMac("HmacSHA1")
		return c, true
	case strings.HasPrefix(l, "umac-64"):
		return java.ClassicalWeak(tok, "mac", java.OIDFor("HMACSHA1"), "classical", "64-bit tag.", "hmac-sha2-256-etm@openssh.com"), true
	case strings.HasPrefix(l, "hmac-sha2") || strings.HasPrefix(l, "umac-128"):
		return java.Acceptable(tok, "mac", java.OIDFor("HMACSHA256"), "modern MAC."), true
	}
	return Class{}, false
}
