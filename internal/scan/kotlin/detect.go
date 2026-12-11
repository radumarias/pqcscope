// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package kotlin detects quantum-vulnerable and classically weak cryptography
// in Kotlin sources. Kotlin calls the same JCA/JCE, Bouncy Castle and JWT
// libraries as Java, so the pure-Go Java lexer detector runs first (rule IDs
// java-*), and this package adds what that detector cannot see in Kotlin:
// constructor calls without "new" (ECGenParameterSpec("secp256r1"),
// RSAKeyGenParameterSpec(1024, ...)) and Android KeyProperties constants. It is pure Go, so it runs with and without cgo.
package kotlin

import (
	"strconv"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/scan/java"
	lx "github.com/radumarias/pqcscope/internal/scan/lexdetect"
)

// Language is the language name used in findings.
const Language = "kotlin"

// Rule IDs added by this package (the JCA rules keep their java-* IDs).
const (
	RuleKeySpec = "kotlin-key-spec"
	RuleAndroid = "kotlin-android-keystore"
	RuleJWT     = "kotlin-jwt-algorithm"
	RuleDigest  = "kotlin-weak-digest"
)

var titles = map[string]string{
	RuleKeySpec: "quantum-vulnerable key parameters",
	RuleAndroid: "quantum-vulnerable or weak Android Keystore algorithm",
	RuleDigest:  "broken hash function",
}

var syntax = lx.Syntax{TripleQuotes: true, SingleQuoteIsChar: true}

// Analyze scans one Kotlin file (.kt, .kts). path is copied into Finding.File.
func Analyze(path string, src []byte) []finding.Finding {
	base := java.Analyze(path, src)
	for i := range base {
		base[i].Language = Language
	}
	have := map[string]bool{}
	for _, f := range base {
		have[lineAlg(f.Line, f.Algorithm)] = true
	}
	s := string(src)
	toks := lx.Lex(s, syntax)
	e := lx.NewEmitter(path, Language, s)
	add := func(rule, api, lib string, c java.Class, t lx.Token) {
		if have[lineAlg(t.Line, c.Algorithm)] {
			return
		}
		e.Add(rule, titles[rule], api, lib, c, t, "")
	}
	for _, c := range lx.Calls(toks) {
		at := toks[c.End]
		last := c.Parts[len(c.Parts)-1]
		switch last {
		case "ECGenParameterSpec":
			if len(c.Args) >= 1 {
				if v, ok := lx.Str(c.Args[0]); ok {
					if n, ok := java.NormalizeCurve(v); ok {
						add(RuleKeySpec, "ECGenParameterSpec", "JCA", java.ClassifyCurve(n), at)
					}
				}
			}
		case "NamedParameterSpec":
			if len(c.Args) >= 1 {
				if v, ok := lx.Str(c.Args[0]); ok {
					if cl, ok := java.ClassifyAsymKey(v); ok && cl.Category == java.CatQuantumVulnerable {
						add(RuleKeySpec, "NamedParameterSpec", "JCA", cl, at)
					}
				}
			}
		case "RSAKeyGenParameterSpec":
			if len(c.Args) >= 1 {
				cl, _ := java.ClassifyAsymKey("RSA")
				if bits, ok := lx.Int(c.Args[0]); ok {
					cl = java.KeySizeClass(cl, "kpg", bits)
				}
				add(RuleKeySpec, "RSAKeyGenParameterSpec", "JCA", cl, at)
			}
		}
	}
	for i, t := range toks {
		if t.Kind != lx.Ident {
			continue
		}
		ch := lx.ChainAt(toks, i)
		if i+1 < len(toks) && toks[i+1].Kind == lx.Punct && (toks[i+1].Text == "." || toks[i+1].Text == "?.") {
			continue // not the end of the chain
		}
		if len(ch.Parts) >= 2 && ch.Parts[len(ch.Parts)-2] == "KeyProperties" {
			if cl, ok := androidConst(t.Text); ok {
				add(RuleAndroid, "KeyProperties."+t.Text, "Android Keystore", cl, t)
			}
		}
	}
	return append(base, e.Findings()...)
}

func lineAlg(line int, alg string) string { return strings.ToLower(alg) + "\x00" + strconv.Itoa(line) }

func androidConst(name string) (java.Class, bool) {
	switch name {
	case "KEY_ALGORITHM_RSA":
		return java.ClassifyAsymKey("RSA")
	case "KEY_ALGORITHM_EC":
		return java.ClassifyAsymKey("EC")
	case "KEY_ALGORITHM_XDH":
		return java.ClassifyAsymKey("X25519")
	case "DIGEST_MD5":
		return java.ClassifyDigest("MD5")
	case "DIGEST_SHA1":
		return java.ClassifyDigest("SHA-1")
	case "KEY_ALGORITHM_3DES":
		return java.ClassifyCipher("DESede")
	case "BLOCK_MODE_ECB":
		return java.ClassifyCipher("AES/ECB/PKCS5Padding")
	}
	return java.Class{}, false
}
