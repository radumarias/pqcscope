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

// pyExpectMarkers returns the 1-based lines that carry a "# EXPECT" comment.
func pyExpectMarkers(src []byte) map[int]bool {
	out := map[int]bool{}
	for i, l := range strings.Split(string(src), "\n") {
		if strings.Contains(l, "# EXPECT") {
			out[i+1] = true
		}
	}
	return out
}

// Recall and precision on every Python fixture: each "# EXPECT" line is
// reported, and nothing else is (acceptable inventory such as ML-KEM is
// allowed anywhere). negatives.py has no markers, so it must stay silent.
func TestPythonFixtureMarkers(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "testdata", "fixtures", "python", "treesitter", "*.py"))
	if err != nil || len(files) < 7 {
		t.Fatalf("fixtures: %v (%d files)", err, len(files))
	}
	for _, f := range files {
		name, src := fixture(t, "python", "treesitter", filepath.Base(f))
		t.Run(name, func(t *testing.T) {
			fs := AnalyzePython(name, src)
			want := pyExpectMarkers(src)
			got := map[int]bool{}
			for _, x := range fs {
				checkComplete(t, x)
				if x.Language != "python" {
					t.Errorf("language %q", x.Language)
				}
				if x.Verdict == "acceptable" {
					continue
				}
				got[x.Line] = true
				if !want[x.Line] {
					t.Errorf("unexpected finding on unmarked line %d: %s %s (%s)", x.Line, x.RuleID, x.Algorithm, x.Snippet)
				}
			}
			for l := range want {
				if !got[l] {
					t.Errorf("EXPECT line %d not detected", l)
				}
			}
		})
	}
}

func pyFindings(t *testing.T, file string) map[string]finding.Finding {
	t.Helper()
	name, src := fixture(t, "python", "treesitter", file)
	out := map[string]finding.Finding{}
	for _, f := range AnalyzePython(name, src) {
		out[fmt.Sprintf("%d %s", f.Line, f.Algorithm)] = f
	}
	return out
}

// Exact classification (algorithm, rule, severity, category) for the lines
// that exercise the shared catalog: key sizes, the P-256 escalation, the
// classical-weak AES-128 treatment, weak MACs vs weak digests, and
// usedforsecurity=False.
func TestPythonClassification(t *testing.T) {
	t.Parallel()
	cases := []struct {
		file, key, rule, sev, cat string
	}{
		{"pyca_asym.py", "13 RSA-2048", "python-rsa-generate-private-key", "high", "quantum-vulnerable"},
		{"pyca_asym.py", "14 RSA-1024", "python-rsa-generate-private-key", "critical", "classical-broken"},
		{"pyca_asym.py", "15 RSA-3072", "python-rsa-generate-private-key", "high", "quantum-vulnerable"},
		{"pyca_asym.py", "16 P-256", "python-ec-key", "critical", "quantum-vulnerable"},
		{"pyca_asym.py", "17 P-384", "python-ec-key", "high", "quantum-vulnerable"},
		{"pyca_asym.py", "20 X25519", "python-crypto-xdh", "high", "quantum-vulnerable"},
		{"pyca_asym.py", "23 DH-2048", "python-crypto-dh", "high", "quantum-vulnerable"},
		{"pyca_asym.py", "24 DSA-1024", "python-crypto-dsa", "critical", "classical-broken"},
		{"pyca_asym.py", "31 RSASSA-PSS", "python-crypto-rsa", "high", "quantum-vulnerable"},
		{"hashes.py", "11 MD5", "python-weak-hash", "critical", "classical-broken"},
		{"hashes.py", "16 MD5", "python-weak-hash", "low", "classical-broken"},
		{"hashes.py", "17 SHA-224", "python-weak-hash", "medium", "classical-weak"},
		{"hashes.py", "18 HmacSHA1", "python-weak-mac", "medium", "classical-weak"},
		{"hashes.py", "22 PBKDF2WithHmacSHA1", "python-weak-kdf", "medium", "classical-weak"},
		{"aes_keys.py", "14 AES-128", "python-aes-key-size", "medium", "classical-weak"},
		{"aes_keys.py", "17 AES-192", "python-aes-key-size", "medium", "classical-weak"},
		{"aes_keys.py", "21 AES/ECB/NoPadding", "python-weak-cipher", "medium", "classical-weak"},
		{"pycryptodome.py", "24 HmacMD5", "python-weak-mac", "medium", "classical-weak"},
		{"pycryptodome.py", "27 DES", "python-weak-cipher", "critical", "classical-broken"},
		{"jwt_tokens.py", "11 JWT RS256", "python-jwt-algorithm", "high", "quantum-vulnerable"},
		{"jwt_tokens.py", "12 JWT ES256", "python-jwt-algorithm", "critical", "quantum-vulnerable"},
		{"misc_libs.py", "18 ECDSA P-192", "python-crypto-ecdsa", "critical", "classical-broken"},
		{"misc_libs.py", "28 TLS ECDH group prime256v1", "python-tls-ecdh-curve", "high", "quantum-vulnerable"},
		{"misc_libs.py", "31 ML-KEM-768", "python-pqc-algorithm", "info", "acceptable"},
	}
	cache := map[string]map[string]finding.Finding{}
	for _, c := range cases {
		if cache[c.file] == nil {
			cache[c.file] = pyFindings(t, c.file)
		}
		f, ok := cache[c.file][c.key]
		if !ok {
			t.Errorf("%s: no finding %q", c.file, c.key)
			continue
		}
		if f.RuleID != c.rule || f.Severity != c.sev || f.Category != c.cat {
			t.Errorf("%s %s: got %s/%s/%s, want %s/%s/%s", c.file, c.key, f.RuleID, f.Severity, f.Category, c.rule, c.sev, c.cat)
		}
	}
	// HS256 next to ES256 on line 12 is not reported; MD5 on the AES-128 line is.
	jwt := cache["jwt_tokens.py"]
	for k := range jwt {
		if strings.Contains(k, "HS") {
			t.Errorf("HS* reported: %s", k)
		}
	}
	if _, ok := cache["aes_keys.py"]["19 MD5"]; !ok {
		t.Error("aes_keys.py:19 MD5 digest used as key not reported")
	}
	if f := cache["hashes.py"]["16 MD5"]; !strings.Contains(f.Message, "usedforsecurity=False") {
		t.Errorf("usedforsecurity note missing: %s", f.Message)
	}
	if f := cache["misc_libs.py"]["18 ECDSA P-192"]; !strings.Contains(f.Message, "NIST192p") {
		t.Errorf("default-curve note missing: %s", f.Message)
	}
}

// Import forms and aliases resolve to the same API; names that only look
// like crypto APIs do not.
func TestPythonImportAliases(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"import hashlib as h\nh.md5(b'')\n":                                                                      "MD5",
		"from hashlib import md5 as m\nm(b'')\n":                                                                 "MD5",
		"import Crypto.PublicKey.RSA\nCrypto.PublicKey.RSA.generate(2048)\n":                                     "RSA-2048",
		"import Cryptodome.Hash.SHA1 as S\nS.new(b'')\n":                                                         "SHA-1",
		"from cryptography.hazmat.primitives.asymmetric import rsa as r\nr.generate_private_key(65537, 4096)\n":  "RSA-4096",
		"from cryptography.hazmat.primitives.asymmetric import ec as e\ne.generate_private_key(e.SECP256R1())\n": "P-256",
		"import cryptography.hazmat.primitives.hashes as hs\nhs.SHA1()\n":                                        "SHA-1",
		"from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES\nTripleDES(k)\n":                  "3DES",
		"from paramiko.rsakey import RSAKey\nRSAKey.generate(bits=1024)\n":                                       "RSA-1024",
	}
	for src, alg := range cases {
		fs := AnalyzePython("x.py", []byte(src))
		if len(fs) != 1 || fs[0].Algorithm != alg {
			t.Errorf("%q: got %v, want one %s finding", src, algs(fs), alg)
		}
	}
	for _, src := range []string{
		"md5(b'')\n", // not imported
		"import hashlib\nhashlib = None\nhashlib.md5()\n", // reassigned: import no longer trusted
		"import hashlib\ndef f(hashlib):\n    return hashlib.md5()\n",
		"from .crypto import rsa\nrsa.newkeys(512)\n", // relative import: project module
		"import jwt\njwt.encode(p, k, algorithm='HS512')\n",
		"import hashlib\nx = 'hashlib.md5(data)'  # hashlib.md5(data)\n",
		"import ssl\nctx.set_ecdh_curve(name)\n", // curve not determinable
		"import ssl\nctx.set_ecdh_curve('X25519MLKEM768')\n",
	} {
		for _, f := range AnalyzePython("x.py", []byte(src)) {
			if f.Verdict != "acceptable" {
				t.Errorf("%q: unexpected %s %s", src, f.RuleID, f.Algorithm)
			}
		}
	}
}

func algs(fs []finding.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Algorithm)
	}
	return out
}

// Broken or hostile input must not panic and must not report anything odd.
func TestPythonMalformedInput(t *testing.T) {
	t.Parallel()
	for _, src := range []string{
		"", "import", "from import x", "import hashlib\nhashlib.md5(", "def (:\n  hashlib.new(",
		"import hashlib\nhashlib.new(*names)\n", "import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(os.urandom(**kw))\n",
		"x = b'\\x' \nimport hashlib\nhashlib.new('\\N{DIGIT ONE}')\n",
		strings.Repeat("(", 20000) + "\nimport hashlib\nhashlib.md5()\n",
		"import os\nk = os.urandom(10**100)\n",
		"import os\nk = b'a' * 99999999999\n",
	} {
		AnalyzePython("x.py", []byte(src))
	}
}

// A try/except ImportError fallback must not unbind the imported name, and
// X25519 used next to ML-KEM in the same file is the classical half of a
// hybrid, not a standalone finding. A file that only uses X25519 is still
// reported, and a straight reassignment of an import is still ignored.
func TestPythonHybridAndOptionalImport(t *testing.T) {
	t.Parallel()
	hybrid := "try:\n    from cryptography.hazmat.primitives.asymmetric import mlkem\n    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nexcept ImportError:\n    mlkem = None\n\ndef run():\n    k = mlkem.MLKEM768PrivateKey.generate()\n    x = X25519PrivateKey.generate()\n    return k, x\n"
	fs := AnalyzePython("kex_mlkem.py", []byte(hybrid))
	var got []string
	for _, f := range fs {
		got = append(got, f.Algorithm+"/"+f.RuleID+"/"+f.Severity)
		if f.RuleID == "python-crypto-xdh" {
			t.Errorf("X25519 next to ML-KEM should be suppressed: %+v", f)
		}
	}
	found := false
	for _, f := range fs {
		if f.RuleID == "python-pqc-algorithm" && strings.Contains(f.Algorithm, "ML-KEM") && f.Verdict == "acceptable" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ML-KEM after except ImportError fallback not detected: %v", got)
	}

	alone := "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\nX25519PrivateKey.generate()\n"
	fs = AnalyzePython("kex.py", []byte(alone))
	if len(fs) != 1 || fs[0].Algorithm != "X25519" {
		t.Errorf("standalone X25519: %v", algs(fs))
	}

	// Reassignment outside an except still unbinds the import.
	rebind := "import hashlib\nhashlib = None\nhashlib.md5(b'')\n"
	for _, f := range AnalyzePython("x.py", []byte(rebind)) {
		if f.Verdict != "acceptable" {
			t.Errorf("rebound hashlib should be ignored: %s %s", f.RuleID, f.Algorithm)
		}
	}
}

// FuzzPythonDetector checks that no input panics the Python detector. `go
// test` runs the seeds; use `go test -fuzz FuzzPythonDetector` to explore.
func FuzzPythonDetector(f *testing.F) {
	f.Add("import hashlib as h\nh.md5(b'x', usedforsecurity=False)\n")
	f.Add("from Crypto.Cipher import AES\nAES.new(b'\\x00' * 16, AES.MODE_ECB)\n")
	f.Add("import jwt\njwt.decode(t, k, algorithms=['RS256', 'HS256'])\nd = {'alg': 'ES256'}\n")
	f.Add("import os\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nk = os.urandom(16)[:8]\nAESGCM(k)\n")
	f.Fuzz(func(t *testing.T, s string) {
		AnalyzePython("x.py", []byte(s))
	})
}

// JWT algorithm lists in variables: every algorithm of the list is reported
// at the use, HS* never is, and the note says where the list is defined.
func TestPythonJWTVariableLists(t *testing.T) {
	t.Parallel()
	name, src := fixture(t, "python", "treesitter", "jwt_vars.py")
	fs := AnalyzePython(name, src)
	algs := map[int][]string{}
	for _, f := range fs {
		algs[f.Line] = append(algs[f.Line], f.Algorithm)
	}
	for _, f := range fs {
		if strings.HasPrefix(f.Algorithm, "HS") || strings.Contains(f.Algorithm, "HMAC") {
			t.Errorf("HMAC algorithm reported: %+v", f)
		}
	}
	find := func(marker string) int {
		for i, l := range strings.Split(string(src), "\n") {
			if strings.Contains(l, marker) {
				return i + 1
			}
		}
		t.Fatalf("marker %q not found", marker)
		return 0
	}
	if got := len(algs[find("algorithms=ALGS)  # EXPECT")]); got != 2 { // RS256 and ES256
		t.Errorf("ALGS list: %d findings, want 2", got)
	}
	if got := len(algs[find("algorithms=COMBINED)")]); got != 3 {
		t.Errorf("COMBINED list: %d findings, want 3", got)
	}
	f := mustOne(t, fs, find("algorithms=self.ALGORITHMS"), "python-jwt-algorithm")
	if !strings.Contains(f.Message, "defined on line") {
		t.Errorf("no origin note: %s", f.Message)
	}
}
