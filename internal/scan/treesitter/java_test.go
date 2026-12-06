// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	javadetect "github.com/radumarias/pqcscope/internal/scan/java"
)

// fallbackOnly are the Java rules that stay with the lexer/regex fallback.
var fallbackOnly = map[string]bool{"java-hardcoded-key": true, "java-jwt-algorithm": true, "java-digest-helper": true}

// TestJavaParityWithLexer checks that the tree-sitter Java path reproduces
// every getInstance / key size / curve / TLS group finding of the lexer path
// (same line, rule, algorithm and message), i.e. the coverage of the eleven
// catalog classifiers was migrated, and that it adds nothing the lexer would
// not report.
func TestJavaParityWithLexer(t *testing.T) {
	var files []string
	for _, g := range []string{"java/*.java", "java/week1/*.java", "config/*.java"} {
		m, _ := filepath.Glob(filepath.Join("..", "..", "..", "testdata", "fixtures", g))
		files = append(files, m...)
	}
	if len(files) < 10 {
		t.Fatalf("found only %d Java fixtures", len(files))
	}
	total := 0
	for _, f := range files {
		name, src := fixture(t, mustRel(t, f)...)
		ts := AnalyzeJava(name, src)
		fb := javadetect.Analyze(name, src)
		key := func(line int, rule, alg, msg string) string { return fmt.Sprintf("%d|%s|%s|%s", line, rule, alg, msg) }
		tsk, fbk := map[string]bool{}, map[string]bool{}
		for _, x := range ts {
			tsk[key(x.Line, x.RuleID, x.Algorithm, x.Message)] = true
			checkComplete(t, x)
		}
		for _, x := range fb {
			k := key(x.Line, x.RuleID, x.Algorithm, x.Message)
			fbk[k] = true
			if fallbackOnly[x.RuleID] {
				continue
			}
			total++
			if !tsk[k] {
				t.Errorf("%s:%d %s %s: lexer finding missing from tree-sitter path", name, x.Line, x.RuleID, x.Algorithm)
			}
		}
		for _, x := range ts {
			if !fbk[key(x.Line, x.RuleID, x.Algorithm, x.Message)] {
				t.Errorf("%s:%d %s %s: tree-sitter finding not produced by the lexer", name, x.Line, x.RuleID, x.Algorithm)
			}
		}
	}
	if total < 50 {
		t.Errorf("parity covered only %d findings", total)
	}
}

func mustRel(t *testing.T, p string) []string {
	t.Helper()
	rel, err := filepath.Rel(filepath.Join("..", "..", "..", "testdata", "fixtures"), p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(filepath.ToSlash(rel), "/")
}

func TestJavaWeek1TreeSitterOnly(t *testing.T) {
	cases := map[string]struct {
		line int
		alg  string
	}{
		"RsaKeygen.java": {5, "RSA-2048"}, "WeakHash.java": {5, "MD5"}, "Ecdh.java": {6, "ECDH"},
		"EcdsaSign.java": {9, "SHA256withECDSA"}, "TlsCurves.java": {8, "P-256"},
	}
	for file, c := range cases {
		name, src := fixture(t, "java", "week1", file)
		var ok bool
		for _, f := range AnalyzeJava(name, src) {
			ok = ok || f.Line == c.line && f.Algorithm == c.alg
		}
		if !ok {
			t.Errorf("%s:%d %s not found by the tree-sitter path", file, c.line, c.alg)
		}
	}
	// JWT constants are fallback-only by design.
	name, src := fixture(t, "java", "week1", "JwtRs256.java")
	if fs := AnalyzeJava(name, src); len(fs) != 0 {
		t.Errorf("JwtRs256.java: tree-sitter path should leave JWT constants to the fallback, got %+v", fs)
	}
	name, src = fixture(t, "java", "week1", "Negative.java")
	for _, f := range AnalyzeJava(name, src) {
		if f.Verdict != "acceptable" {
			t.Errorf("negative flagged: %+v", f)
		}
	}
}

func TestJavaTreeSitterResolvesConstantsAndVariables(t *testing.T) {
	src := []byte(`class A {
  static final String ALG = "SHA" + "-1";
  static final int BITS = 1024;
  void f() throws Exception {
    String t = "DES/CBC/PKCS5Padding";
    java.security.MessageDigest.getInstance(ALG);
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(BITS);
    Cipher.getInstance(t);
    KeyPairGenerator.getInstance("EC").initialize(256);
    MessageDigest.getInstance(MessageDigestAlgorithms.MD5);
    // MessageDigest.getInstance("MD5") in a comment
    String s = "MessageDigest.getInstance(\"MD5\")";
  }
}`)
	fs := AnalyzeJava("A.java", src)
	want := map[int]string{6: "SHA-1", 7: "RSA-1024", 9: "DES", 10: "P-256", 11: "MD5"}
	got := map[int]string{}
	for _, f := range fs {
		got[f.Line] = f.Algorithm
	}
	for l, a := range want {
		if got[l] != a {
			t.Errorf("line %d: got %q want %q (all %+v)", l, got[l], a, got)
		}
	}
	if len(fs) != len(want) {
		t.Errorf("got %d findings, want %d: %+v", len(fs), len(want), got)
	}
}
