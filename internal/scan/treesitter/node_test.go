// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

// Recall and precision on every Node fixture: each "// EXPECT" line is
// reported and nothing else is (acceptable inventory such as ML-DSA is
// allowed anywhere). negatives.js has no markers, so it must stay silent.
func TestNodeFixtureMarkers(t *testing.T) {
	t.Parallel()
	var files []string
	for _, ext := range []string{"js", "mjs", "cjs", "ts", "tsx"} {
		m, err := filepath.Glob(filepath.Join("..", "..", "..", "testdata", "fixtures", "node", "treesitter", "*."+ext))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	if len(files) < 6 {
		t.Fatalf("expected at least 6 Node fixtures, got %d", len(files))
	}
	for _, f := range files {
		name, src := fixture(t, "node", "treesitter", filepath.Base(f))
		t.Run(name, func(t *testing.T) {
			fs := AnalyzeNode(name, src)
			for _, x := range fs {
				if x.Language != "node" {
					t.Errorf("language %q", x.Language)
				}
			}
			checkMarkers(t, src, fs)
		})
	}
}

func nodeFindings(t *testing.T, file string) map[string]finding.Finding {
	t.Helper()
	name, src := fixture(t, "node", "treesitter", file)
	out := map[string]finding.Finding{}
	for _, f := range AnalyzeNode(name, src) {
		out[fmt.Sprintf("%d %s", f.Line, f.Algorithm)] = f
	}
	return out
}

// Exact classification for the lines that exercise the shared catalog: key
// sizes, the P-256 escalation, AES-128 as classical-weak/medium, weak MACs
// and KDFs vs weak digests, and the rule IDs the YAML fallback shares.
func TestNodeClassification(t *testing.T) {
	t.Parallel()
	got := nodeFindings(t, "node_crypto.js")
	cases := []struct {
		key, rule, severity, category string
	}{
		{"10 RSA-2048", "node-rsa-generate-keypair", "high", "quantum-vulnerable"},
		{"11 RSA-1024", "node-rsa-generate-keypair", "critical", "classical-broken"},
		{"12 RSA-3072", "node-crypto-rsa", "high", "quantum-vulnerable"},
		{"14 P-256", "node-ec-key", "critical", "quantum-vulnerable"},
		{"15 secp256k1", "node-ec-key", "high", "quantum-vulnerable"},
		{"16 Ed25519", "node-crypto-eddsa", "high", "quantum-vulnerable"},
		{"17 X25519", "node-crypto-xdh", "high", "quantum-vulnerable"},
		{"18 DH-1024", "node-crypto-dh", "critical", "classical-broken"},
		{"19 ml-dsa-65", "node-pqc-algorithm", "info", "acceptable"},
		{"23 ECDH P-256", "node-crypto-ecdh", "critical", "quantum-vulnerable"},
		{"25 DH-512", "node-crypto-dh", "critical", "classical-broken"},
		{"30 MD5", "node-weak-hash", "critical", "classical-broken"},
		{"31 SHA-1", "node-weak-hash", "critical", "classical-broken"},
		{"33 HmacSHA1", "node-weak-mac", "medium", "classical-weak"},
		{"35 PBKDF2WithHmacSHA1", "node-weak-kdf", "medium", "classical-weak"},
		{"40 AES-128-GCM", "node-aes-key-size", "medium", "classical-weak"},
		{"41 AES-192-CBC", "node-aes-key-size", "medium", "classical-weak"},
		{"43 AES-256-ECB", "node-weak-cipher", "medium", "classical-weak"},
		{"44 3DES", "node-weak-cipher", "medium", "classical-weak"},
		{"45 DES", "node-weak-cipher", "critical", "classical-broken"},
		{"46 RC4", "node-weak-cipher", "critical", "classical-broken"},
		{"51 RSA-SHA256", "node-crypto-signature", "high", "quantum-vulnerable"},
		{"52 RSA/ECDSA/DSA signature (sha1)", "node-crypto-signature", "critical", "classical-broken"},
		{"55 RSA/ECB/OAEPPadding", "node-crypto-rsa", "high", "quantum-vulnerable"},
		{"56 RSA/ECB/PKCS1Padding", "node-crypto-rsa", "high", "quantum-vulnerable"},
	}
	for _, c := range cases {
		f, ok := got[c.key]
		if !ok {
			t.Errorf("missing %q; have %v", c.key, keys(got))
			continue
		}
		if f.RuleID != c.rule || f.Severity != c.severity || f.Category != c.category {
			t.Errorf("%s: got %s/%s/%s, want %s/%s/%s", c.key, f.RuleID, f.Severity, f.Category, c.rule, c.severity, c.category)
		}
		if f.Library != "node:crypto" {
			t.Errorf("%s: library %q", c.key, f.Library)
		}
	}
	if f := got["14 P-256"]; !strings.Contains(f.Message, "Chrome") {
		t.Errorf("P-256 escalation note missing: %q", f.Message)
	}
	if f := got["56 RSA/ECB/PKCS1Padding"]; !strings.Contains(f.Message, "Bleichenbacher") {
		t.Errorf("PKCS#1 v1.5 note missing: %q", f.Message)
	}
}

func keys(m map[string]finding.Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestNodeLibrariesAndJWT(t *testing.T) {
	t.Parallel()
	got := nodeFindings(t, "libs.mjs")
	want := map[string]string{
		"14 JWT RS256":         "node-jwt-rs256",
		"17 JWT ES256":         "node-jwt-algorithm",
		"23 JWT PS384":         "node-jwt-algorithm",
		"24 JWT EdDSA":         "node-jwt-algorithm",
		"25 JWE RSA-OAEP-256":  "node-jwt-algorithm",
		"29 RSA-2048":          "node-crypto-rsa",
		"32 RSA-512":           "node-crypto-rsa",
		"34 AES/ECB/NoPadding": "node-weak-cipher",
		"37 ECDSA secp256k1":   "node-crypto-ecdsa",
		"38 X25519":            "node-crypto-xdh",
		"39 Ed25519":           "node-crypto-eddsa",
		"40 ECDSA P-256":       "node-crypto-ecdsa",
		"42 SHA-1":             "node-weak-hash",
	}
	for k, rule := range want {
		f, ok := got[k]
		if !ok {
			t.Errorf("missing %q; have %v", k, keys(got))
			continue
		}
		if f.RuleID != rule {
			t.Errorf("%s: rule %s, want %s", k, f.RuleID, rule)
		}
	}
	if f := got["17 JWT ES256"]; f.Severity != "critical" || f.Library != "jsonwebtoken" {
		t.Errorf("ES256 should be escalated like P-256 and attributed to jsonwebtoken: %+v", f)
	}
	if f := got["32 RSA-512"]; f.Library != "node-rsa" || f.Category != "classical-broken" {
		t.Errorf("node-rsa 512: %+v", f)
	}
}

func TestNodeWebCrypto(t *testing.T) {
	t.Parallel()
	got := nodeFindings(t, "webcrypto.ts")
	for _, k := range []string{"8 RSA-OAEP-2048", "9 ECDSA P-256", "11 RSASSA-PKCS1-v1_5-1024", "12 AES-GCM-128", "19 SHA-1", "20 SHA384withECDSA"} {
		f, ok := got[k]
		if !ok {
			t.Errorf("missing %q; have %v", k, keys(got))
			continue
		}
		if f.Library != "WebCrypto" {
			t.Errorf("%s: library %q", k, f.Library)
		}
	}
	if f := got["9 ECDSA P-256"]; f.Severity != "critical" {
		t.Errorf("WebCrypto ECDSA P-256 must be escalated: %+v", f)
	}
}

// Every supported extension parses with the right grammar, and a file that
// does not parse cleanly still returns what can be resolved.
func TestNodeGrammars(t *testing.T) {
	t.Parallel()
	src := []byte("import { createHash } from 'crypto';\ncreateHash('md5');\n")
	for _, ext := range []string{".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"} {
		fs := AnalyzeNode("a"+ext, src)
		if len(fs) != 1 || fs[0].Algorithm != "MD5" || fs[0].Line != 2 {
			t.Errorf("%s: %+v", ext, fs)
		}
	}
	ts := []byte("import crypto = require('crypto');\nconst h = (crypto as any).createHash('sha1') as unknown as string;\n")
	if fs := AnalyzeNode("a.ts", ts); len(fs) != 1 || fs[0].Algorithm != "SHA-1" {
		t.Errorf("TypeScript import-equals / as-expression: %+v", fs)
	}
	broken := []byte("const crypto = require('crypto');\ncrypto.createHash('md5');\nfunction (((\n")
	if fs := AnalyzeNode("b.js", broken); len(fs) != 1 {
		t.Errorf("partial parse: %+v", fs)
	}
}

func TestNodeAliases(t *testing.T) {
	t.Parallel()
	src := []byte(`const c = require('crypto');
const { subtle } = c.webcrypto;
const hash = c.createHash;
const { createHash: h2 } = require('node:crypto');
const opts = { modulusLength: 1024 };
hash('md5');
h2('sha1');
subtle.digest('SHA-1', new Uint8Array());
c.generateKeyPairSync('rsa', opts);
c['createHash']('md4');
`)
	fs := AnalyzeNode("alias.js", src)
	lines := map[int]string{}
	for _, f := range fs {
		lines[f.Line] = f.Algorithm
	}
	want := map[int]string{6: "MD5", 7: "SHA-1", 8: "SHA-1", 9: "RSA-1024", 10: "MD4"}
	for l, alg := range want {
		if lines[l] != alg {
			t.Errorf("line %d: got %q, want %q (all: %v)", l, lines[l], alg, lines)
		}
	}
	if len(fs) != len(want) {
		t.Errorf("got %d findings, want %d: %v", len(fs), len(want), lines)
	}
}

func FuzzNodeDetector(f *testing.F) {
	for _, s := range []string{
		"import c from 'crypto'; c.createHash('md5')",
		"const { subtle } = require('crypto').webcrypto; subtle.generateKey({name:'ECDSA', namedCurve:'P-256'})",
		"new (require('elliptic').ec)('p256')",
		"`${`${a}`}`",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, ext := range []string{".js", ".ts", ".tsx"} {
			for _, x := range AnalyzeNode("f"+ext, []byte(s)) {
				if x.Line < 1 || x.RuleID == "" {
					t.Fatalf("bad finding %+v", x)
				}
			}
		}
	})
}
