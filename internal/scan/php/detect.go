// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package php detects quantum-vulnerable and classically weak cryptography
// in PHP sources: the OpenSSL extension, hash functions, mcrypt, libsodium,
// phpseclib 2/3, firebase/php-jwt and lcobucci/jwt. It is pure Go (the
// lexdetect tokenizer), so it runs the same with and without cgo.
package php

import (
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/scan/java"
	lx "github.com/radumarias/pqcscope/internal/scan/lexdetect"
)

// Language is the language name used in findings.
const Language = "php"

// Rule IDs.
const (
	RuleKey       = "php-asymmetric-key"
	RuleSignature = "php-signature"
	RuleKeyAgree  = "php-key-agreement"
	RuleHash      = "php-weak-hash"
	RuleCipher    = "php-weak-cipher"
	RuleJWT       = "php-jwt-algorithm"
)

var titles = map[string]string{
	RuleKey:       "quantum-vulnerable asymmetric key generation",
	RuleSignature: "quantum-vulnerable signature",
	RuleKeyAgree:  "quantum-vulnerable key agreement",
	RuleHash:      "broken hash function",
	RuleCipher:    "weak or broken cipher",
	RuleJWT:       "quantum-vulnerable JWT algorithm",
}

var syntax = lx.Syntax{HashComments: true, DollarIdents: true, Heredocs: true}

// Analyze scans one PHP file. path is copied into Finding.File.
func Analyze(path string, src []byte) []finding.Finding {
	s := string(src)
	toks := lx.Lex(s, syntax)
	e := lx.NewEmitter(path, Language, s)
	add := func(rule, api, lib string, c java.Class, t lx.Token, note string) {
		e.Add(rule, titles[rule], api, lib, c, t, note)
	}
	used := map[int]bool{} // identifier tokens already reported through a call
	for _, c := range lx.Calls(toks) {
		at := toks[c.End]
		name := strings.ToLower(c.Parts[len(c.Parts)-1])
		global := !c.Member && len(c.Parts) == 1
		switch {
		case global && name == "openssl_pkey_new":
			callToks := toks[c.End+1 : c.Close]
			kt := "RSA"
			if v, ok := lx.KeyedValue(callToks, "private_key_type"); ok && len(v) == 1 && v[0].Kind == lx.Ident {
				if k, ok := keyTypes[v[0].Text]; ok {
					kt = k
				}
				markIdents(toks, c, used)
			}
			cl, _ := java.ClassifyAsymKey(kt)
			if kt == "RSA" || kt == "DSA" || kt == "DH" {
				if v, ok := lx.KeyedValue(callToks, "private_key_bits"); ok {
					if bits, ok := lx.Int(v); ok {
						cl = java.KeySizeClass(cl, "kpg", bits)
					}
				}
			}
			if kt == "EC" {
				if v, ok := lx.KeyedValue(callToks, "curve_name"); ok {
					if name, ok := lx.Str(v); ok {
						if n, ok := java.NormalizeCurve(name); ok {
							cl = java.ClassifyCurve(n)
						}
					}
				}
			}
			add(RuleKey, "openssl_pkey_new", "ext-openssl", cl, at, "")
		case global && (name == "openssl_sign" || name == "openssl_verify"):
			alg := "SHA1withRSA" // OPENSSL_ALGO_SHA1 is the default
			if len(c.Args) >= 4 {
				alg = "SHA256withRSA"
				a := c.Args[3]
				if len(a) == 1 && a[0].Kind == lx.Ident {
					switch a[0].Text {
					case "OPENSSL_ALGO_SHA1", "OPENSSL_ALGO_DSS1":
						alg = "SHA1withRSA"
					case "OPENSSL_ALGO_MD5", "OPENSSL_ALGO_MD4":
						alg = "MD5withRSA"
					}
					used[c.Close-1] = true
				} else if v, ok := lx.Str(a); ok && (strings.EqualFold(v, "sha1") || strings.EqualFold(v, "md5")) {
					alg = strings.ToUpper(v) + "withRSA"
				}
			}
			cl, ok := java.ClassifySignature(alg)
			if ok {
				add(RuleSignature, name, "ext-openssl", cl, at, "The key type comes from the key; RSA is assumed for the classification.")
			}
		case global && (name == "openssl_dh_compute_key" || name == "openssl_pkey_derive"):
			alg := "DH"
			if name == "openssl_pkey_derive" {
				alg = "ECDH"
			}
			if cl, ok := java.ClassifyKeyAgreement(alg); ok {
				add(RuleKeyAgree, name, "ext-openssl", cl, at, "")
			}
		case global && (name == "md5" || name == "md5_file" || name == "sha1" || name == "sha1_file"):
			if cl, ok := java.ClassifyDigest(strings.TrimSuffix(strings.ToUpper(name), "_FILE")); ok {
				add(RuleHash, name, "php-core", cl, at, "")
			}
		case global && (name == "hash" || name == "hash_file" || name == "hash_init" || name == "hash_hmac" || name == "hash_hmac_file" || name == "hash_pbkdf2"):
			if len(c.Args) == 0 {
				continue
			}
			if v, ok := lx.Str(c.Args[0]); ok {
				if cl, ok := weakDigest(v); ok {
					add(RuleHash, name, "ext-hash", cl, at, "")
				}
			}
		case global && (name == "openssl_encrypt" || name == "openssl_decrypt" || name == "openssl_seal" || name == "openssl_open"):
			idx := 1
			if name == "openssl_seal" || name == "openssl_open" {
				idx = 4
			}
			if len(c.Args) > idx {
				if v, ok := lx.Str(c.Args[idx]); ok {
					if cl, ok := weakCipher(v); ok {
						add(RuleCipher, name, "ext-openssl", cl, at, "")
					}
				}
			}
		case global && strings.HasPrefix(name, "sodium_crypto_"):
			if alg, ok := sodium(name); ok {
				cl, _ := java.ClassifyAsymKey(alg)
				rule := RuleKeyAgree
				if alg == "Ed25519" {
					rule = RuleSignature
				}
				add(rule, name, "ext-sodium", cl, at, "")
			}
		case len(c.Parts) >= 2 && (c.HasSuffix("RSA.createKey", false) || c.HasSuffix("DSA.createKey", false) || c.HasSuffix("DH.createKey", false)):
			kt := c.Parts[len(c.Parts)-2]
			cl, _ := java.ClassifyAsymKey(kt)
			if len(c.Args) >= 1 && kt != "DH" {
				if bits, ok := lx.Int(c.Args[0]); ok {
					cl = java.KeySizeClass(cl, "kpg", bits)
				}
			}
			add(RuleKey, c.Name, "phpseclib", cl, at, "")
		case len(c.Parts) >= 2 && c.HasSuffix("EC.createKey", false):
			cl, _ := java.ClassifyAsymKey("EC")
			if len(c.Args) >= 1 {
				if v, ok := lx.Str(c.Args[0]); ok {
					switch strings.ToLower(v) {
					case "ed25519", "ed448":
						cl, _ = java.ClassifyAsymKey("Ed25519")
					case "curve25519", "curve448":
						cl, _ = java.ClassifyAsymKey("X25519")
					default:
						if n, ok := java.NormalizeCurve(v); ok {
							cl = java.ClassifyCurve(n)
						}
					}
				}
			}
			add(RuleKey, c.Name, "phpseclib", cl, at, "")
		case c.HasSuffix("JWT.encode", false) && len(c.Args) >= 3:
			if v, ok := lx.Str(c.Args[2]); ok {
				if cl, ok := java.ClassifyJWT(v); ok {
					add(RuleJWT, "JWT::encode", "firebase/php-jwt", cl, at, "")
				}
			}
		case c.New && c.Parts[len(c.Parts)-1] == "Key" && len(c.Args) >= 2:
			if v, ok := lx.Str(c.Args[1]); ok {
				if cl, ok := java.ClassifyJWT(v); ok {
					add(RuleJWT, "new Key", "firebase/php-jwt", cl, at, "")
				}
			}
		}
	}
	// Identifiers outside the calls above: key-type and algorithm constants
	// in option arrays, mcrypt cipher constants, lcobucci/jwt signers.
	for i, t := range toks {
		if t.Kind != lx.Ident || used[i] {
			continue
		}
		if kt, ok := keyTypes[t.Text]; ok {
			cl, _ := java.ClassifyAsymKey(kt)
			add(RuleKey, t.Text, "ext-openssl", cl, t, "")
			continue
		}
		if alg, ok := mcrypt[t.Text]; ok {
			if cl, ok := java.ClassifyCipher(alg); ok {
				add(RuleCipher, t.Text, "ext-mcrypt", cl, t, "mcrypt is removed from PHP 7.2; use ext-sodium or openssl_encrypt with aes-256-gcm.")
			}
			continue
		}
		if i+1 < len(toks) && (toks[i+1].Text == "(" || toks[i+1].Text == ";" || toks[i+1].Text == ",") {
			ch := lx.ChainAt(toks, i)
			if ch.New || toks[i+1].Text != "(" {
				for suffix, jwt := range lcobucci {
					if ch.HasSuffix(suffix, false) && len(ch.Parts) >= 2 {
						if cl, ok := java.ClassifyJWT(jwt); ok {
							add(RuleJWT, ch.Name, "lcobucci/jwt", cl, t, "")
						}
					}
				}
			}
		}
	}
	return e.Findings()
}

func markIdents(toks []lx.Token, c lx.Call, used map[int]bool) {
	for j := c.End + 1; j < c.Close && j < len(toks); j++ {
		if toks[j].Kind == lx.Ident {
			used[j] = true
		}
	}
}

var keyTypes = map[string]string{
	"OPENSSL_KEYTYPE_RSA":     "RSA",
	"OPENSSL_KEYTYPE_DSA":     "DSA",
	"OPENSSL_KEYTYPE_DH":      "DH",
	"OPENSSL_KEYTYPE_EC":      "EC",
	"OPENSSL_KEYTYPE_X25519":  "X25519",
	"OPENSSL_KEYTYPE_ED25519": "Ed25519",
}

var mcrypt = map[string]string{
	"MCRYPT_DES":       "DES",
	"MCRYPT_3DES":      "DESede",
	"MCRYPT_TRIPLEDES": "DESede",
	"MCRYPT_BLOWFISH":  "Blowfish",
	"MCRYPT_RC2":       "RC2",
	"MCRYPT_ARCFOUR":   "RC4",
	"MCRYPT_RC4":       "RC4",
}

// lcobucci/jwt signer classes (new Signer\Rsa\Sha256()).
var lcobucci = map[string]string{
	"Rsa.Sha256": "RS256", "Rsa.Sha384": "RS384", "Rsa.Sha512": "RS512",
	"Ecdsa.Sha256": "ES256", "Ecdsa.Sha384": "ES384", "Ecdsa.Sha512": "ES512",
	"Signer.Eddsa": "EdDSA",
}

func weakDigest(v string) (java.Class, bool) {
	switch strings.ToLower(v) {
	case "md5", "md4", "md2", "sha1":
		cl, ok := java.ClassifyDigest(strings.ToUpper(v))
		return cl, ok
	}
	return java.Class{}, false
}

// weakCipher maps an OpenSSL cipher name to the Java catalogue and keeps
// only weak or broken ones.
func weakCipher(v string) (java.Class, bool) {
	l := strings.ToLower(strings.TrimSpace(v))
	var name string
	switch {
	case strings.HasPrefix(l, "des-ede3") || strings.HasPrefix(l, "des-ede") || l == "des3":
		name = "DESede"
	case strings.HasPrefix(l, "des"):
		name = "DES"
	case strings.HasPrefix(l, "rc4"):
		name = "RC4"
	case strings.HasPrefix(l, "rc2"):
		name = "RC2"
	case strings.HasPrefix(l, "bf"):
		name = "Blowfish"
	case strings.HasPrefix(l, "aes") && strings.HasSuffix(l, "-ecb"):
		name = "AES/ECB/PKCS5Padding"
	default:
		return java.Class{}, false
	}
	cl, ok := java.ClassifyCipher(name)
	if !ok || java.Verdict(cl.Category) == "acceptable" {
		return java.Class{}, false
	}
	return cl, true
}

// sodium maps libsodium functions to their public-key algorithm.
func sodium(fn string) (string, bool) {
	switch {
	case strings.HasPrefix(fn, "sodium_crypto_sign"):
		return "Ed25519", true
	case strings.HasPrefix(fn, "sodium_crypto_box"), strings.HasPrefix(fn, "sodium_crypto_kx"), strings.HasPrefix(fn, "sodium_crypto_scalarmult"):
		return "X25519", true
	}
	return "", false
}
