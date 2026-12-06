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
