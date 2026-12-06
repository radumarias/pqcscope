// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

// loadFixture reads testdata/fixtures/<parts...> (no build tag: the Cargo
// tests run with and without cgo).
func loadFixture(t *testing.T, parts ...string) (string, []byte) {
	t.Helper()
	p := filepath.Join(append([]string{"..", "..", "..", "testdata", "fixtures"}, parts...)...)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.ToSlash(filepath.Join(parts[1:]...)), b
}

func findAt(fs []finding.Finding, line int, rule string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.Line == line && f.RuleID == rule {
			out = append(out, f)
		}
	}
	return out
}

func oneAt(t *testing.T, fs []finding.Finding, line int, rule string) finding.Finding {
	t.Helper()
	got := findAt(fs, line, rule)
	if len(got) != 1 {
		t.Fatalf("want exactly one %s finding at line %d, got %d: %+v", rule, line, len(got), fs)
	}
	return got[0]
}

func contains(t *testing.T, what, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("%s: missing %q in %q", what, sub, s)
		}
	}
}
