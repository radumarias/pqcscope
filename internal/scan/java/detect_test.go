// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package java

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

const fixtureDir = "../../../testdata/fixtures/java"

type want struct {
	Line      int
	Algorithm string
	Verdict   string
	Category  string
}

func analyzeFixture(t *testing.T, rel string) []finding.Finding {
	t.Helper()
	path := filepath.Join(fixtureDir, filepath.FromSlash(rel))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return Analyze(rel, b)
}

func analyzeSrc(src string) []finding.Finding {
	return Analyze("T.java", []byte(src))
}

// TestFixtures checks the complete, ordered finding list of every Java
// fixture: line, algorithm, verdict, category. Extra or missing findings fail.
// The week1/ fixtures are the Java samples from the week-1 scanner comparison
// (IBM CBOMkit / sonar-cryptography style); the others cover more JCA patterns.
func TestFixtures(t *testing.T) {
	cases := []struct {
		file string
		want []want
	}{
		{"CommentsAndNegatives.java", []want{
			{12, "SHA-256", "acceptable", "acceptable"},
			{13, "SHA3-256", "acceptable", "acceptable"},
			{14, "AES/GCM/NoPadding", "acceptable", "acceptable"},
			{15, "AES_256/GCM/NoPadding", "acceptable", "acceptable"},
			{16, "AES-256", "acceptable", "acceptable"},
			{18, "ML-KEM-768", "acceptable", "acceptable"},
			{19, "ML-KEM-768", "acceptable", "acceptable"},
			{20, "ML-DSA-65", "acceptable", "acceptable"},
			{21, "ML-DSA", "acceptable", "acceptable"},
			{22, "SLH-DSA-SHA2-128s", "acceptable", "acceptable"},
			{23, "HmacSHA512", "acceptable", "acceptable"},
		}},
		{"Curves.java", []want{
			{11, "EC", "broken", "quantum-vulnerable"},
			{12, "P-256", "broken", "quantum-vulnerable"},
			{13, "P-384", "broken", "quantum-vulnerable"},
			{14, "P-521", "broken", "quantum-vulnerable"},
			{15, "secp256k1", "broken", "quantum-vulnerable"},
			{16, "brainpoolP256r1", "broken", "quantum-vulnerable"},
			{17, "P-256", "broken", "quantum-vulnerable"},
			{18, "XDH", "broken", "quantum-vulnerable"},
			{18, "X25519", "broken", "quantum-vulnerable"},
			{19, "XDH", "broken", "quantum-vulnerable"},
			{19, "X448", "broken", "quantum-vulnerable"},
			{20, "Ed25519", "broken", "quantum-vulnerable"},
			{21, "EdDSA", "broken", "quantum-vulnerable"},
			{21, "Ed448", "broken", "quantum-vulnerable"},
			{22, "XDH", "broken", "quantum-vulnerable"},
			{23, "X25519MLKEM768", "acceptable", "acceptable"},
			{23, "X25519", "broken", "quantum-vulnerable"},
			{24, "P-384", "broken", "quantum-vulnerable"},
			{24, "X25519", "broken", "quantum-vulnerable"},
			{28, "JWT ES256", "broken", "quantum-vulnerable"},
			{29, "JWT RSA256", "broken", "quantum-vulnerable"},
		}},
		{"Extended.java", []want{
			{13, "SHA-1", "broken", "classical-broken"},
			{14, "MD2", "broken", "classical-broken"},
			{16, "SHA-224", "weak", "classical-weak"},
			{17, "SHA-512", "acceptable", "acceptable"},
			{21, "RSA-1024", "broken", "classical-broken"},
			{23, "RSA-1024", "broken", "classical-broken"},
			{25, "RSA-3072", "broken", "quantum-vulnerable"},
			{27, "RSA-512", "broken", "classical-broken"},
			{28, "DH-1024", "broken", "classical-broken"},
			{30, "DSA", "broken", "quantum-vulnerable"},
			{31, "P-384", "broken", "quantum-vulnerable"},
			{33, "AES-128", "weak", "classical-weak"},
			{35, "AES-256", "acceptable", "acceptable"},
			{40, "RSA/ECB/PKCS1Padding", "broken", "quantum-vulnerable"},
			{41, "AES", "weak", "classical-weak"},
			{42, "AES/ECB/PKCS5Padding", "weak", "classical-weak"},
			{43, "DES", "broken", "classical-broken"},
			{44, "3DES", "weak", "classical-weak"},
			{45, "RC4", "broken", "classical-broken"},
			{46, "AES_128/GCM/NoPadding", "weak", "classical-weak"},
			{47, "AES_256/GCM/NoPadding", "acceptable", "acceptable"},
			{51, "SHA1withRSA", "broken", "classical-broken"},
			{52, "SHA256withRSA", "broken", "quantum-vulnerable"},
			{53, "SHA256withECDSA", "broken", "quantum-vulnerable"},
			{54, "SHA256withDSA", "broken", "quantum-vulnerable"},
			{55, "Ed25519", "broken", "quantum-vulnerable"},
			{56, "MD5withRSA", "broken", "classical-broken"},
			{60, "DH", "broken", "quantum-vulnerable"},
			{61, "XDH", "broken", "quantum-vulnerable"},
			{62, "ECDH", "broken", "quantum-vulnerable"},
			{66, "HmacMD5", "weak", "classical-weak"},
			{67, "HmacSHA1", "weak", "classical-weak"},
			{68, "PBKDF2WithHmacSHA1", "weak", "classical-weak"},
		}},
		{"HardcodedKeys.java", []want{
			{12, "RSA", "broken", "hardcoded-key"},
			{13, "EC", "broken", "hardcoded-key"},
			{14, "RSA", "broken", "hardcoded-key"},
			{15, "RSA", "broken", "quantum-vulnerable"},
			{16, "RSA", "broken", "quantum-vulnerable"},
			{19, "RSA", "broken", "quantum-vulnerable"},
			{20, "RSA", "broken", "quantum-vulnerable"},
			{21, "EC", "broken", "hardcoded-key"},
			{22, "RSA", "broken", "quantum-vulnerable"},
			{23, "RSA-1024", "broken", "classical-broken"},
			{26, "RSA", "broken", "quantum-vulnerable"},
		}},
		{"RsaKeygen.java", []want{
			{7, "RSA-2048", "broken", "quantum-vulnerable"},
		}},
		{"week1/Ecdh.java", []want{
			{6, "ECDH", "broken", "quantum-vulnerable"},
		}},
		{"week1/EcdsaSign.java", []want{
			{6, "EC", "broken", "quantum-vulnerable"},
			{7, "P-256", "broken", "quantum-vulnerable"},
			{9, "SHA256withECDSA", "broken", "quantum-vulnerable"},
		}},
		{"week1/JwtRs256.java", []want{
			{6, "JWT RS256", "broken", "quantum-vulnerable"},
		}},
		{"week1/Negative.java", []want{
			{7, "SHA-256", "acceptable", "acceptable"},
			{8, "HmacSHA256", "acceptable", "acceptable"},
			{9, "AES/GCM/NoPadding", "acceptable", "acceptable"},
		}},
		{"week1/RsaKeygen.java", []want{
			{5, "RSA-2048", "broken", "quantum-vulnerable"},
		}},
		{"week1/TlsCurves.java", []want{
			{8, "X25519", "broken", "quantum-vulnerable"},
			{8, "P-256", "broken", "quantum-vulnerable"},
		}},
		{"week1/WeakHash.java", []want{
			{5, "MD5", "broken", "classical-broken"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			got := analyzeFixture(t, tc.file)
			if len(got) != len(tc.want) {
				for _, g := range got {
					t.Logf("got %d %s %s %s", g.Line, g.Algorithm, g.Verdict, g.Category)
				}
				t.Fatalf("got %d findings, want %d", len(got), len(tc.want))
			}
			for i, w := range tc.want {
				g := got[i]
				if g.Line != w.Line || g.Algorithm != w.Algorithm || g.Verdict != w.Verdict || g.Category != w.Category {
					t.Errorf("finding %d: got %d %q %s/%s, want %d %q %s/%s", i,
						g.Line, g.Algorithm, g.Verdict, g.Category, w.Line, w.Algorithm, w.Verdict, w.Category)
				}
				if g.File != tc.file {
					t.Errorf("finding %d: File = %q, want %q", i, g.File, tc.file)
				}
			}
		})
	}
}

// TestWeek1GroundTruthRecall measures recall against the Java rows of the
// week-1 ground_truth.csv: every EXPECT row needs a broken/weak finding on its
// line, and no NEG row may get one.
func TestWeek1GroundTruthRecall(t *testing.T) {
	f, err := os.Open(filepath.Join(fixtureDir, "week1", "ground_truth_java.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	expect, hit, neg, negClean := 0, 0, 0, 0
	for _, r := range rows[1:] {
		line, _ := strconv.Atoi(r[1])
		flagged := false
		for _, g := range analyzeFixture(t, r[0]) {
			if g.Line == line && (g.Verdict == VerdictBroken || g.Verdict == VerdictWeak) {
				flagged = true
			}
		}
		switch r[2] {
		case "EXPECT":
			expect++
			if flagged {
				hit++
			} else {
				t.Errorf("missed %s:%s (%s)", r[0], r[1], r[3])
			}
		case "NEG":
			neg++
			if !flagged {
				negClean++
			} else {
				t.Errorf("false positive on NEG row %s:%s (%s)", r[0], r[1], r[3])
			}
		}
	}
	t.Logf("Java recall %d/%d, negatives clean %d/%d", hit, expect, negClean, neg)
	if expect == 0 || hit != expect || negClean != neg {
		t.Fatalf("recall %d/%d, clean negatives %d/%d", hit, expect, negClean, neg)
	}
}

// TestCommentsAndStringsIgnored makes sure code inside comments, string
// literals and text blocks is never reported, and acceptable algorithms are
// never flagged broken or weak.
func TestCommentsAndStringsIgnored(t *testing.T) {
	for _, g := range analyzeFixture(t, "CommentsAndNegatives.java") {
		if g.Line < 12 {
			t.Errorf("finding in comment/string at line %d: %s", g.Line, g.Algorithm)
		}
		if g.Verdict != VerdictAcceptable || g.Severity != "info" {
			t.Errorf("line %d %s: verdict %s severity %s, want acceptable/info", g.Line, g.Algorithm, g.Verdict, g.Severity)
		}
	}
}

func TestInlineCases(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantAlgs []string // in order; nil means no findings
		verdict  string   // verdict of the first finding
		line     int      // line of the first finding, 0 to skip
	}{
		{"line comment", "// MessageDigest.getInstance(\"MD5\")\nclass A{}", nil, "", 0},
		{"block comment", "/* Cipher.getInstance(\"DES\") */\nclass A{}", nil, "", 0},
		{"javadoc", "/**\n * KeyPairGenerator.getInstance(\"RSA\")\n */\nclass A{}", nil, "", 0},
		{"string literal", "class A{ String s = \"MessageDigest.getInstance(\\\"MD5\\\")\"; }", nil, "", 0},
		{"unassigned call", "class A{ void f() throws Exception {\nMessageDigest.getInstance(\"MD5\").digest(b);\n}}", []string{"MD5"}, VerdictBroken, 2},
		{"returned call", "class A{ MessageDigest f() throws Exception {\nreturn MessageDigest.getInstance(\"SHA1\");\n}}", []string{"SHA-1"}, VerdictBroken, 2},
		{"qualified receiver", "class A{ void f() throws Exception { java.security.MessageDigest.getInstance(\"MD5\"); }}", []string{"MD5"}, VerdictBroken, 1},
		{"multi-line args", "class A{ void f() throws Exception {\nSignature.getInstance(\n  \"SHA1withRSA\"\n);\n}}", []string{"SHA1withRSA"}, VerdictBroken, 2},
		{"constant", "class A{ static final String ALG=\"MD5\"; void f() throws Exception {\nMessageDigest.getInstance(ALG);\n}}", []string{"MD5"}, VerdictBroken, 2},
		{"constant declared after use", "class A{ void f() throws Exception {\nMessageDigest.getInstance(ALG);\n}\nstatic final String ALG=\"MD5\";}", []string{"MD5"}, VerdictBroken, 2},
		{"concatenation", "class A{ void f() throws Exception { Signature.getInstance(\"SHA\" + \"1with\" + \"RSA\"); }}", []string{"SHA1withRSA"}, VerdictBroken, 1},
		{"unresolved variable", "class A{ void f(String a) throws Exception { MessageDigest.getInstance(a); }}", nil, "", 0},
		{"provider argument", "class A{ void f() throws Exception { MessageDigest.getInstance(\"MD5\", \"BC\"); }}", []string{"MD5"}, VerdictBroken, 1},
		{"commons-codec constant", "class A{ void f() throws Exception { MessageDigest.getInstance(MessageDigestAlgorithms.SHA_1); }}", []string{"SHA-1"}, VerdictBroken, 1},
		{"DigestUtils helper", "class A{ void f() { DigestUtils.md5Hex(s); }}", []string{"MD5"}, VerdictBroken, 1},
		{"sha-256 acceptable", "class A{ void f() throws Exception { MessageDigest.getInstance(\"SHA-256\"); }}", []string{"SHA-256"}, VerdictAcceptable, 1},
		{"sha-224 weak", "class A{ void f() throws Exception { MessageDigest.getInstance(\"SHA-224\"); }}", []string{"SHA-224"}, VerdictWeak, 1},
		{"sha3 acceptable", "class A{ void f() throws Exception { MessageDigest.getInstance(\"SHA3-512\"); }}", []string{"SHA3-512"}, VerdictAcceptable, 1},
		{"AES-256 acceptable", "class A{ void f() throws Exception { Cipher.getInstance(\"AES_256/GCM/NoPadding\"); }}", []string{"AES_256/GCM/NoPadding"}, VerdictAcceptable, 1},
		{"bare AES weak", "class A{ void f() throws Exception { Cipher.getInstance(\"AES\"); }}", []string{"AES"}, VerdictWeak, 1},
		{"AES-128 weak", "class A{ void f() throws Exception { Cipher.getInstance(\"AES_128/CBC/PKCS5Padding\"); }}", []string{"AES_128/CBC/PKCS5Padding"}, VerdictWeak, 1},
		{"3DES weak", "class A{ void f() throws Exception { Cipher.getInstance(\"DESede/CBC/PKCS5Padding\"); }}", []string{"3DES"}, VerdictWeak, 1},
		{"DES broken", "class A{ void f() throws Exception { Cipher.getInstance(\"DES\"); }}", []string{"DES"}, VerdictBroken, 1},
		{"RC4 broken", "class A{ void f() throws Exception { Cipher.getInstance(\"ARCFOUR\"); }}", []string{"RC4"}, VerdictBroken, 1},
		{"RSA cipher", "class A{ void f() throws Exception { Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\"); }}", []string{"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"}, VerdictBroken, 1},
		{"ML-KEM acceptable", "class A{ void f() throws Exception { KEM.getInstance(\"ML-KEM-768\"); }}", []string{"ML-KEM-768"}, VerdictAcceptable, 1},
		{"ML-DSA acceptable", "class A{ void f() throws Exception { KeyPairGenerator.getInstance(\"ML-DSA-65\"); }}", []string{"ML-DSA-65"}, VerdictAcceptable, 1},
		{"SLH-DSA acceptable", "class A{ void f() throws Exception { Signature.getInstance(\"SLH-DSA\"); }}", []string{"SLH-DSA"}, VerdictAcceptable, 1},
		{"unknown receiver", "class A{ void f() throws Exception { Foo.getInstance(\"MD5\"); }}", nil, "", 0},
		{"rsa initialize chain", "class A{ void f() throws Exception {\nKeyPairGenerator.getInstance(\"RSA\").initialize(1024);\n}}", []string{"RSA-1024"}, VerdictBroken, 2},
		{"rsa 2048", "class A{ void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\ng.initialize(2048);\n}}", []string{"RSA-2048"}, VerdictBroken, 2},
		{"RSAKeyGenParameterSpec 1024", "class A{ Object o = new RSAKeyGenParameterSpec(1024, F4); }", []string{"RSA-1024"}, VerdictBroken, 1},
		{"EC initialize bits", "class A{ void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\ng.initialize(256);\n}}", []string{"P-256"}, VerdictBroken, 2},
		{"AES keygen 128", "class A{ void f() throws Exception {\nKeyGenerator g = KeyGenerator.getInstance(\"AES\");\ng.init(128);\n}}", []string{"AES-128"}, VerdictWeak, 2},
		{"AES keygen without size", "class A{ void f() throws Exception { KeyGenerator.getInstance(\"AES\"); }}", nil, "", 0},
		{"pem private key", "class A{ String k = \"-----BEGIN RSA PRIVATE KEY-----\\nAAAA\\n-----END RSA PRIVATE KEY-----\"; }", []string{"RSA"}, VerdictBroken, 1},
		{"pem text block", "class A{ String k = \"\"\"\n  -----BEGIN EC PRIVATE KEY-----\n  AAAA\n  -----END EC PRIVATE KEY-----\n  \"\"\"; }", []string{"EC"}, VerdictBroken, 1},
		{"pem public only header text", "class A{ String k = \"see -----BEGIN CERTIFICATE----- docs\"; }", nil, "", 0},
		{"jwt hs256 fine", "class A{ Object o = Jwts.SIG.HS256; }", nil, "", 0},
		{"jwt es256", "class A{ Object o = Jwts.SIG.ES256; }", []string{"JWT ES256"}, VerdictBroken, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := analyzeSrc(tc.src)
			var algs []string
			for _, g := range got {
				algs = append(algs, g.Algorithm)
			}
			if strings.Join(algs, "|") != strings.Join(tc.wantAlgs, "|") {
				t.Fatalf("algorithms = %v, want %v", algs, tc.wantAlgs)
			}
			if len(got) == 0 {
				return
			}
			if got[0].Verdict != tc.verdict {
				t.Errorf("verdict = %s, want %s", got[0].Verdict, tc.verdict)
			}
			if tc.line != 0 && got[0].Line != tc.line {
				t.Errorf("line = %d, want %d", got[0].Line, tc.line)
			}
		})
	}
}

// TestQuantumVulnerableLabelling covers the owner rule: every Shor-vulnerable
// primitive, including all EC curves, is quantum-vulnerable (verdict broken),
// never acceptable, and carries the migration recommendation.
func TestQuantumVulnerableLabelling(t *testing.T) {
	names := []string{
		`new ECGenParameterSpec("secp256r1")`, `new ECGenParameterSpec("prime256v1")`, `new ECGenParameterSpec("P-256")`,
		`new ECGenParameterSpec("secp384r1")`, `new ECGenParameterSpec("P-384")`,
		`new ECGenParameterSpec("secp521r1")`, `new ECGenParameterSpec("P-521")`, `new ECGenParameterSpec("secp256k1")`,
		`new ECGenParameterSpec("brainpoolP256r1")`, `new ECGenParameterSpec("brainpoolP384r1")`, `new ECGenParameterSpec("brainpoolP512r1")`,
		`new NamedParameterSpec("X25519")`, `new NamedParameterSpec("X448")`,
		`new NamedParameterSpec("Ed25519")`, `new NamedParameterSpec("Ed448")`,
		`KeyPairGenerator.getInstance("XDH")`, `KeyPairGenerator.getInstance("Ed25519")`, `KeyPairGenerator.getInstance("EdDSA")`,
		`KeyAgreement.getInstance("XDH")`, `KeyAgreement.getInstance("X25519")`, `KeyAgreement.getInstance("ECDH")`, `KeyAgreement.getInstance("DH")`,
		`Signature.getInstance("SHA384withECDSA")`, `Signature.getInstance("SHA256withRSA")`, `Signature.getInstance("EdDSA")`,
		`KeyPairGenerator.getInstance("RSA")`, `KeyPairGenerator.getInstance("DSA")`, `KeyPairGenerator.getInstance("EC")`,
	}
	for _, n := range names {
		t.Run(n, func(t *testing.T) {
			got := analyzeSrc("class A{ Object o = " + n + "; }")
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1", len(got))
			}
			g := got[0]
			if g.Category != CatQuantumVulnerable || g.Verdict != VerdictBroken || g.Quantum != "vulnerable" {
				t.Errorf("category=%s verdict=%s quantum=%s, want quantum-vulnerable/broken/vulnerable", g.Category, g.Verdict, g.Quantum)
			}
			wantSev := "high"
			if g.Algorithm == "P-256" || g.Algorithm == "SHA256withECDSA" {
				wantSev = "critical" // ECDSA P-256 is escalated above other curves
			}
			if g.Severity != wantSev {
				t.Errorf("severity = %s, want %s", g.Severity, wantSev)
			}
			for _, sub := range []string{"classically secure, quantum-vulnerable (Shor)", "NIST IR 8547 deprecates it after 2030 and disallows it after 2035"} {
				if !strings.Contains(g.Message, sub) {
					t.Errorf("message missing %q: %s", sub, g.Message)
				}
			}
			if !strings.Contains(g.Remediation, "ML-KEM-768") && !strings.Contains(g.Remediation, "ML-DSA") {
				t.Errorf("remediation does not recommend ML-KEM/ML-DSA: %s", g.Remediation)
			}
			if strings.Contains(g.Message, "classically broken") {
				t.Errorf("Shor-only primitive described as classically broken: %s", g.Message)
			}
			if g.OID == "" {
				t.Error("missing OID")
			}
		})
	}
}

func TestKeyExchangeRecommendsHybridMLKEM(t *testing.T) {
	g := analyzeSrc(`class A{ Object o = KeyAgreement.getInstance("ECDH"); }`)[0]
	if !strings.Contains(g.Remediation, "hybrid X25519MLKEM768 / ML-KEM-768") {
		t.Errorf("remediation = %q", g.Remediation)
	}
	if g.Priority != "key-exchange" {
		t.Errorf("priority = %s, want key-exchange (HNDL first)", g.Priority)
	}
}

func TestP256ChromeNote(t *testing.T) {
	for _, src := range []string{
		`class A{ Object o = new ECGenParameterSpec("secp256r1"); }`,
		`class A{ Object o = new ECGenParameterSpec("prime256v1"); }`,
		`class A{ Object o = Signature.getInstance("SHA256withECDSA"); }`,
		`class A{ Object o = Jwts.SIG.ES256; }`,
	} {
		g := analyzeSrc(src)[0]
		for _, sub := range []string{"2027-03-15", "keeping-https-connections-safe-in-chrome", "2026-12-03"} {
			if !strings.Contains(g.Message, sub) {
				t.Errorf("%s: message missing %q", src, sub)
			}
		}
	}
	// Other curves must not carry the P-256 note.
	g := analyzeSrc(`class A{ Object o = new ECGenParameterSpec("secp384r1"); }`)[0]
	if strings.Contains(g.Message, "2027-03-15") {
		t.Errorf("P-384 finding carries the P-256 Chrome note: %s", g.Message)
	}
}

func TestP256RankedAboveOtherCurves(t *testing.T) {
	p256 := analyzeSrc(`class A{ Object o = new ECGenParameterSpec("prime256v1"); }`)[0]
	p384 := analyzeSrc(`class A{ Object o = new ECGenParameterSpec("secp384r1"); }`)[0]
	x25519 := analyzeSrc(`class A{ Object o = new NamedParameterSpec("X25519"); }`)[0]
	if p256.Severity != "critical" || p256.Priority != "ecdsa-p256" {
		t.Errorf("P-256: severity %s priority %s", p256.Severity, p256.Priority)
	}
	for _, g := range []finding.Finding{p384, x25519} {
		if g.Severity != "high" || g.Priority == "ecdsa-p256" {
			t.Errorf("%s: severity %s priority %s, want high / not ecdsa-p256", g.Algorithm, g.Severity, g.Priority)
		}
	}
	for _, src := range []string{
		`class A{ Object o = Signature.getInstance("SHA256withECDSA"); }`,
		`class A{ Object o = Jwts.SIG.ES256; }`,
		"class A{ void f() throws Exception {\nKeyPairGenerator g = KeyPairGenerator.getInstance(\"EC\");\ng.initialize(256);\n}}",
	} {
		g := analyzeSrc(src)[0]
		if g.Severity != "critical" || g.Priority != "ecdsa-p256" {
			t.Errorf("%s: severity %s priority %s", src, g.Severity, g.Priority)
		}
	}
	// SHA-384 ECDSA is not escalated.
	if g := analyzeSrc(`class A{ Object o = Signature.getInstance("SHA384withECDSA"); }`)[0]; g.Severity != "high" {
		t.Errorf("SHA384withECDSA severity %s", g.Severity)
	}
}

func TestX25519RecommendsHybrid(t *testing.T) {
	for _, src := range []string{
		`class A{ Object o = KeyAgreement.getInstance("XDH"); }`,
		`class A{ Object o = KeyPairGenerator.getInstance("XDH"); }`,
		`class A{ Object o = new NamedParameterSpec("X25519"); }`,
	} {
		g := analyzeSrc(src)[0]
		if g.Verdict == VerdictAcceptable || g.Category != CatQuantumVulnerable || !strings.Contains(g.Remediation, "X25519MLKEM768") {
			t.Errorf("%s: verdict %s category %s remediation %q", src, g.Verdict, g.Category, g.Remediation)
		}
	}
}

func TestClassicalBrokenWording(t *testing.T) {
	for _, src := range []string{
		`class A{ Object o = MessageDigest.getInstance("MD5"); }`,
		`class A{ Object o = Signature.getInstance("SHA1withRSA"); }`,
		`class A{ Object o = Cipher.getInstance("DES"); }`,
		`class A{ Object o = Cipher.getInstance("RC4"); }`,
		"class A{ void f() throws Exception { KeyPairGenerator.getInstance(\"RSA\").initialize(1024); }}",
	} {
		g := analyzeSrc(src)[0]
		if g.Category != CatClassicalBroken || g.Severity != "critical" || !strings.Contains(g.Message, "classically broken") {
			t.Errorf("%s: category=%s severity=%s message=%q", src, g.Category, g.Severity, g.Message)
		}
	}
}

func TestHardcodedKeys(t *testing.T) {
	got := analyzeFixture(t, "HardcodedKeys.java")
	byLine := map[int]finding.Finding{}
	for _, g := range got {
		if g.RuleID == "java-hardcoded-key" {
			byLine[g.Line] = g
		}
	}
	for line, sev := range map[int]string{12: "critical", 13: "critical", 14: "critical", 15: "high", 16: "high", 20: "high", 21: "critical", 22: "high", 23: "critical", 26: "high"} {
		g, ok := byLine[line]
		if !ok {
			t.Errorf("no hardcoded-key finding at line %d", line)
			continue
		}
		if g.Severity != sev {
			t.Errorf("line %d: severity %s, want %s", line, g.Severity, sev)
		}
		if g.Verdict != VerdictBroken {
			t.Errorf("line %d: verdict %s, want broken", line, g.Verdict)
		}
	}
	if g := byLine[12]; !strings.Contains(g.Message, "private key") {
		t.Errorf("private key message: %s", g.Message)
	}
	if g := byLine[23]; g.Algorithm != "RSA-1024" {
		t.Errorf("1024-bit modulus algorithm = %s", g.Algorithm)
	}
}

func TestKeyMaterialNeverReported(t *testing.T) {
	blob := regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)
	for _, g := range analyzeFixture(t, "HardcodedKeys.java") {
		for _, field := range []string{g.Snippet, g.Message, g.Remediation} {
			if blob.MatchString(field) {
				t.Errorf("line %d leaks key-like material: %q", g.Line, field)
			}
		}
	}
}

func TestAllFixtureFindingsHaveMetadata(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(fixtureDir, "*.java"))
	more, _ := filepath.Glob(filepath.Join(fixtureDir, "week1", "*.java"))
	for _, f := range append(files, more...) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range Analyze(filepath.Base(f), b) {
			if g.OID == "" || g.Algorithm == "" || g.API == "" || g.Verdict == "" || g.Category == "" || g.Severity == "" || g.RuleID == "" || g.Line < 1 || g.Column < 1 || g.Snippet == "" {
				t.Errorf("%s:%d incomplete finding: %+v", f, g.Line, g)
			}
		}
	}
}

func TestVerdictAndSeverityMapping(t *testing.T) {
	cases := []struct{ cat, verdict, sev string }{
		{CatQuantumVulnerable, VerdictBroken, "high"},
		{CatClassicalBroken, VerdictBroken, "critical"},
		{CatHardcodedKey, VerdictBroken, "critical"},
		{CatClassicalWeak, VerdictWeak, "medium"},
		{CatAcceptable, VerdictAcceptable, "info"},
	}
	for _, c := range cases {
		if Verdict(c.cat) != c.verdict || Severity(c.cat) != c.sev {
			t.Errorf("%s: verdict %s severity %s, want %s/%s", c.cat, Verdict(c.cat), Severity(c.cat), c.verdict, c.sev)
		}
	}
}

func TestTLSNamedGroups(t *testing.T) {
	got := analyzeSrc(`class A{ void f(SSLParameters p) {
p.setNamedGroups(new String[] {"X25519MLKEM768", "secp256r1"});
System.setProperty("jdk.tls.namedGroups", "secp384r1, x25519");
}}`)
	var algs []string
	for _, g := range got {
		algs = append(algs, g.Algorithm+":"+g.Verdict+"@"+strconv.Itoa(g.Line))
	}
	wantAlgs := []string{"X25519MLKEM768:acceptable@2", "P-256:broken@2", "P-384:broken@3", "X25519:broken@3"}
	if strings.Join(algs, " ") != strings.Join(wantAlgs, " ") {
		t.Fatalf("got %v, want %v", algs, wantAlgs)
	}
}
