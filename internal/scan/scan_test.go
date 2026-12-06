// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/radumarias/pqcscope/internal/rules"
)

func fixturesRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures")
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestScanFixtures(t *testing.T) {
	t.Parallel()
	loaded, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Dir(fixturesRoot(t), loaded)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("expected findings in testdata/fixtures")
	}

	gotLang := map[string]int{}
	gotRule := map[string]int{}
	var sawReturnStyle, sawAssignStyle bool
	for _, f := range findings {
		if f.OID == "" {
			t.Errorf("finding %s at %s:%d is missing an OID", f.RuleID, f.File, f.Line)
		}
		gotLang[f.Language]++
		gotRule[f.RuleID]++
		if f.RuleID == "go-rsa-generate-key" && filepath.Base(f.File) == "rsa_keygen.go" {
			if f.Line == 10 {
				sawAssignStyle = true
			}
			if f.Line == 15 {
				sawReturnStyle = true
			}
		}
	}
	for _, lang := range Languages() {
		if gotLang[lang] == 0 {
			t.Errorf("expected at least one finding in %s fixtures", lang)
		}
	}
	if !sawAssignStyle || !sawReturnStyle {
		t.Fatalf("expected both assignment and return styles of rsa.GenerateKey, assign=%v return=%v", sawAssignStyle, sawReturnStyle)
	}
	if gotRule["node-jwt-rs256"] == 0 {
		t.Error("expected node-jwt-rs256 on the Node fixture")
	}
}

func TestMissingPath(t *testing.T) {
	t.Parallel()
	_, err := Dir(filepath.Join(t.TempDir(), "does-not-exist"), nil)
	if err == nil {
		t.Fatal("expected error for missing path")
	}
}

func TestJavaDetectorRunsOnJavaFixtures(t *testing.T) {
	t.Parallel()
	findings, err := DirWithOptions(filepath.Join(fixturesRoot(t), "java"), nil, Options{Languages: []string{"java"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("expected Java detector findings")
	}
	var sawMD5, sawP256, sawKey bool
	for _, f := range findings {
		if f.Language != "java" || f.Verdict == "" || f.OID == "" {
			t.Fatalf("bad finding %+v", f)
		}
		sawMD5 = sawMD5 || f.Algorithm == "MD5"
		sawP256 = sawP256 || f.Algorithm == "P-256"
		sawKey = sawKey || f.RuleID == "java-hardcoded-key"
	}
	if !sawMD5 || !sawP256 || !sawKey {
		t.Fatalf("missing expected detections md5=%v p256=%v key=%v", sawMD5, sawP256, sawKey)
	}
}

func TestJavaDetectorSupersedesDuplicateYAMLHits(t *testing.T) {
	t.Parallel()
	loaded, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := Dir(filepath.Join(fixturesRoot(t), "java", "RsaKeygen.java"), loaded)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range findings {
		if f.Line == 7 {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want exactly one finding on the getInstance line, got %d", n)
	}
}

func TestLanguageFilter(t *testing.T) {
	t.Parallel()
	findings, err := DirWithOptions(fixturesRoot(t), mustRules(t), Options{Languages: []string{"go"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if f.Language != "go" {
			t.Fatalf("--lang go returned a %s finding", f.Language)
		}
	}
	if len(findings) == 0 {
		t.Fatal("expected Go findings")
	}
}

func mustRules(t *testing.T) []rules.Rule {
	t.Helper()
	loaded, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	return loaded
}

func TestParseLanguages(t *testing.T) {
	t.Parallel()
	got, err := ParseLanguages([]string{"Java, ts", "js", "golang"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "java" || got[1] != "node" || got[2] != "go" {
		t.Fatalf("got %v", got)
	}
	if _, err := ParseLanguages([]string{"cobol"}); err == nil {
		t.Fatal("expected error for unknown language")
	}
}

func TestConfigDetectorSelectedByLang(t *testing.T) {
	t.Parallel()
	root := filepath.Join(fixturesRoot(t), "config")
	findings, err := DirWithOptions(root, mustRules(t), Options{Languages: []string{"config"}})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, f := range findings {
		if f.Language != "config" || f.Verdict != "broken" || f.Category != "quantum-vulnerable" {
			t.Fatalf("bad finding %+v", f)
		}
		files[f.File] = true
	}
	for _, want := range []string{"nginx-classical.conf", "sshd_config_classical", "curves_classical.go", "haproxy-classical.cfg", "tls-classical.properties"} {
		if !files[want] {
			t.Errorf("no finding in %s", want)
		}
	}
	for _, neg := range []string{"nginx-hybrid.conf", "sshd_config_hybrid", "curves_hybrid.go", "apache-hybrid.conf"} {
		if files[neg] {
			t.Errorf("hybrid config %s was flagged", neg)
		}
	}

	// --lang java must not run the config detector on the same tree.
	java, err := DirWithOptions(root, mustRules(t), Options{Languages: []string{"java"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range java {
		if f.Language == "config" {
			t.Fatalf("--lang java produced a config finding: %+v", f)
		}
	}

	// The default scan includes the config detector.
	all, err := Dir(root, mustRules(t))
	if err != nil {
		t.Fatal(err)
	}
	var sawConfig bool
	for _, f := range all {
		sawConfig = sawConfig || f.Language == "config"
	}
	if !sawConfig {
		t.Fatal("default scan did not run the config detector")
	}
}
