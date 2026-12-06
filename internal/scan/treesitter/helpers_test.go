// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

func fixture(t *testing.T, parts ...string) (string, []byte) {
	t.Helper()
	p := filepath.Join(append([]string{"..", "..", "..", "testdata", "fixtures"}, parts...)...)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Base(p), b
}

// expectMarkers returns the 1-based lines that carry an "// EXPECT" comment.
func expectMarkers(src []byte) map[int]bool {
	out := map[int]bool{}
	for i, l := range strings.Split(string(src), "\n") {
		if strings.Contains(l, "// EXPECT") {
			out[i+1] = true
		}
	}
	return out
}

// checkMarkers asserts recall (every EXPECT line flagged) and precision
// (every flagged line marked) for a fixture with EXPECT comments.
func checkMarkers(t *testing.T, src []byte, findings []finding.Finding) {
	t.Helper()
	want := expectMarkers(src)
	got := map[int]bool{}
	for _, f := range findings {
		if f.Verdict == "acceptable" {
			continue
		}
		got[f.Line] = true
		if !want[f.Line] {
			t.Errorf("unexpected finding on unmarked line %d: %s %s", f.Line, f.RuleID, f.Algorithm)
		}
		checkComplete(t, f)
	}
	for l := range want {
		if !got[l] {
			t.Errorf("EXPECT line %d not detected", l)
		}
	}
}

var longB64 = regexp.MustCompile(`[A-Za-z0-9+/=]{40,}`)

func checkComplete(t *testing.T, f finding.Finding) {
	t.Helper()
	if f.OID == "" || f.Verdict == "" || f.Category == "" || f.Severity == "" || f.Algorithm == "" || f.RuleID == "" || f.Title == "" {
		t.Errorf("incomplete finding %+v", f)
	}
	if strings.HasSuffix(f.RuleID, "hardcoded-key") && longB64.MatchString(f.Snippet) {
		t.Errorf("key material not masked in snippet: %q", f.Snippet)
	}
}

func byLine(fs []finding.Finding, line int) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.Line == line {
			out = append(out, f)
		}
	}
	return out
}

func mustOne(t *testing.T, fs []finding.Finding, line int, rule string) finding.Finding {
	t.Helper()
	for _, f := range byLine(fs, line) {
		if f.RuleID == rule {
			return f
		}
	}
	t.Fatalf("no %s finding on line %d; have %+v", rule, line, byLine(fs, line))
	return finding.Finding{}
}
