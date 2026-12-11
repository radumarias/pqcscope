// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package swift detects quantum-vulnerable and classically weak cryptography
// in Swift sources: CryptoKit, the Security framework (SecKey), CommonCrypto,
// CryptoSwift and the Swift JWT libraries (JWTKit, SwiftJWT). It is pure Go
// (the lexdetect tokenizer), so it runs with and without cgo.
package swift

import (
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/scan/java"
	lx "github.com/radumarias/pqcscope/internal/scan/lexdetect"
)

// Language is the language name used in findings.
const Language = "swift"

// Rule IDs.
const (
	RuleCryptoKit = "swift-cryptokit"
	RuleSecKey    = "swift-seckey"
	RuleHash      = "swift-weak-hash"
	RuleCipher    = "swift-weak-cipher"
	RuleJWT       = "swift-jwt-algorithm"
)

var titles = map[string]string{
	RuleCryptoKit: "quantum-vulnerable CryptoKit key",
	RuleSecKey:    "quantum-vulnerable Security framework key or algorithm",
	RuleHash:      "broken hash function",
	RuleCipher:    "weak or broken cipher",
	RuleJWT:       "quantum-vulnerable JWT algorithm",
}

var syntax = lx.Syntax{TripleQuotes: true}

// Analyze scans one Swift file. path is copied into Finding.File.
func Analyze(path string, src []byte) []finding.Finding {
	s := string(src)
	toks := lx.Lex(s, syntax)
	e := lx.NewEmitter(path, Language, s)
	add := func(rule, api, lib string, c java.Class, t lx.Token) {
		e.Add(rule, titles[rule], api, lib, c, t, "")
	}
	cryptoSwift := strings.Contains(s, "import CryptoSwift")
	for i, t := range toks {
		if t.Kind != lx.Ident {
			continue
		}
		// Only the end of a chain: P256.Signing.PrivateKey is seen once, at PrivateKey.
		if i+1 < len(toks) && toks[i+1].Kind == lx.Punct && (toks[i+1].Text == "." || toks[i+1].Text == "?.") && i+2 < len(toks) && toks[i+2].Kind == lx.Ident {
			continue
		}
		ch := lx.ChainAt(toks, i)
		call := i+1 < len(toks) && toks[i+1].Text == "("
		// Implicit member expressions: .rsaSignatureMessagePKCS1v15SHA1
		implicit := ch.Start >= 1 && toks[ch.Start-1].Kind == lx.Punct && toks[ch.Start-1].Text == "." && len(ch.Parts) == 1
		if cl, api, ok := cryptoKit(ch.Parts); ok {
			add(RuleCryptoKit, api, "CryptoKit", cl, toks[ch.Start])
			continue
		}
		if cl, ok := secConst(t.Text); ok {
			add(RuleSecKey, t.Text, "Security", cl, t)
			continue
		}
		if cl, ok := secAlgorithm(t.Text); ok && (implicit || (len(ch.Parts) >= 2 && ch.Parts[len(ch.Parts)-2] == "SecKeyAlgorithm")) {
			add(RuleSecKey, "SecKeyAlgorithm."+t.Text, "Security", cl, t)
			continue
		}
		if cl, ok := commonCrypto(t.Text); ok {
			rule := RuleCipher
			if cl.Primitive == "hash" {
				rule = RuleHash
			}
			add(rule, t.Text, "CommonCrypto", cl, t)
			continue
		}
		if call && len(ch.Parts) >= 1 {
			last := ch.Parts[len(ch.Parts)-1]
			if jwt, ok := jwtSigner(ch, last); ok {
				if cl, ok := java.ClassifyJWT(jwt); ok {
					add(RuleJWT, ch.Name, "JWTKit/SwiftJWT", cl, t)
				}
				continue
			}
			if cryptoSwift {
				switch last {
				case "md5", "sha1", "MD5", "SHA1":
					alg := strings.ToUpper(last)
					if alg == "SHA1" {
						alg = "SHA-1"
					}
					if cl, ok := java.ClassifyDigest(alg); ok {
						add(RuleHash, last, "CryptoSwift", cl, t)
					}
				case "Blowfish":
					if cl, ok := java.ClassifyCipher("Blowfish"); ok {
						add(RuleCipher, last, "CryptoSwift", cl, t)
					}
				}
			}
		}
	}
	return e.Findings()
}

// cryptoKit classifies CryptoKit key types such as P256.Signing.PrivateKey,
// Curve25519.KeyAgreement.PublicKey and Insecure.MD5.
func cryptoKit(parts []string) (java.Class, string, bool) {
	for k := 0; k+1 < len(parts); k++ {
		ns, kind := parts[k], parts[k+1]
		api := strings.Join(parts[k:], ".")
		switch ns {
		case "P256", "P384", "P521":
			curve := map[string]string{"P256": "P-256", "P384": "P-384", "P521": "P-521"}[ns]
			switch kind {
			case "Signing":
				sig := map[string]string{"P256": "SHA256withECDSA", "P384": "SHA384withECDSA", "P521": "SHA512withECDSA"}[ns]
				cl, ok := java.ClassifySignature(sig)
				return cl, api, ok
			case "KeyAgreement":
				return java.ClassifyCurve(curve), api, true
			}
		case "Curve25519":
			switch kind {
			case "Signing":
				cl, ok := java.ClassifyAsymKey("Ed25519")
				return cl, api, ok
			case "KeyAgreement":
				cl, ok := java.ClassifyAsymKey("X25519")
				return cl, api, ok
			}
		case "Insecure":
			switch kind {
			case "MD5":
				cl, ok := java.ClassifyDigest("MD5")
				return cl, api, ok
			case "SHA1":
				cl, ok := java.ClassifyDigest("SHA-1")
				return cl, api, ok
			}
		}
	}
	return java.Class{}, "", false
}

func secConst(name string) (java.Class, bool) {
	switch name {
	case "kSecAttrKeyTypeRSA":
		return java.ClassifyAsymKey("RSA")
	case "kSecAttrKeyTypeEC", "kSecAttrKeyTypeECSECPrimeRandom":
		return java.ClassifyAsymKey("EC")
	}
	return java.Class{}, false
}

// secAlgorithm classifies SecKeyAlgorithm members.
func secAlgorithm(name string) (java.Class, bool) {
	l := name
	switch {
	case strings.HasPrefix(l, "rsaSignature"):
		switch {
		case strings.HasSuffix(l, "SHA1"), strings.HasSuffix(l, "MD5"):
			return java.ClassifySignature("SHA1withRSA")
		default:
			return java.ClassifySignature("SHA256withRSA")
		}
	case strings.HasPrefix(l, "rsaEncryption"):
		return java.ClassifyAsymKey("RSA")
	case strings.HasPrefix(l, "ecdsaSignature"):
		if strings.HasSuffix(l, "SHA1") {
			return java.ClassifySignature("SHA1withECDSA")
		}
		return java.ClassifySignature("SHA256withECDSA")
	case strings.HasPrefix(l, "ecdhKeyExchange"):
		return java.ClassifyKeyAgreement("ECDH")
	case strings.HasPrefix(l, "eciesEncryption"):
		return java.ClassifyKeyAgreement("ECDH")
	}
	return java.Class{}, false
}

func commonCrypto(name string) (java.Class, bool) {
	switch name {
	case "CC_MD5", "CC_MD5_Init":
		return java.ClassifyDigest("MD5")
	case "CC_MD4":
		return java.ClassifyDigest("MD4")
	case "CC_SHA1", "CC_SHA1_Init":
		return java.ClassifyDigest("SHA-1")
	case "kCCAlgorithmDES":
		return java.ClassifyCipher("DES")
	case "kCCAlgorithm3DES":
		return java.ClassifyCipher("DESede")
	case "kCCAlgorithmRC4":
		return java.ClassifyCipher("RC4")
	case "kCCAlgorithmRC2":
		return java.ClassifyCipher("RC2")
	case "kCCAlgorithmBlowfish":
		return java.ClassifyCipher("Blowfish")
	case "kCCOptionECBMode":
		return java.ClassifyCipher("AES/ECB/PKCS5Padding")
	}
	return java.Class{}, false
}

// jwtSigner recognises JWTKit .rs256(key:) / .es256(key:) / .eddsa and SwiftJWT
// JWTSigner.rs256(privateKey:).
func jwtSigner(ch lx.Chain, last string) (string, bool) {
	l := strings.ToLower(last)
	if len(l) != 5 || !(strings.HasPrefix(l, "rs") || strings.HasPrefix(l, "ps") || strings.HasPrefix(l, "es")) {
		if l != "eddsa" {
			return "", false
		}
	}
	owner := ""
	if len(ch.Parts) >= 2 {
		owner = ch.Parts[len(ch.Parts)-2]
	}
	if owner != "JWTSigner" && owner != "signers" && !(len(ch.Parts) == 1) {
		return "", false
	}
	if l == "eddsa" {
		return "EdDSA", true
	}
	return strings.ToUpper(l), true
}
