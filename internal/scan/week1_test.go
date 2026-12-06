// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/scan/treesitter"
)

type truth struct {
	file, kind, name string
	line             int
}

// loadTruth reads a week-1 ground_truth_*.csv (path,line,kind,name; paths
// start with "week1/").
func loadTruth(t *testing.T, path string) []truth {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var out []truth
	for _, r := range rows[1:] {
		n, err := strconv.Atoi(r[1])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, truth{file: strings.TrimPrefix(r[0], "week1/"), line: n, kind: r[2], name: r[3]})
	}
	return out
}

// week1Score runs the real scan pipeline (--lang <lang>) over a week-1 tree
// and scores it against the ground truth: an EXPECT item is detected when a
// non-acceptable finding sits on its exact line; a NEG item is a false
// positive when a non-acceptable finding sits on its line.
func week1Score(t *testing.T, lang string) (expect, detected, neg, fps int, misses []string) {
	t.Helper()
	dir := filepath.Join(fixturesRoot(t), lang, "week1")
	gt := loadTruth(t, filepath.Join(dir, "ground_truth_"+lang+".csv"))
	findings, err := DirWithOptions(dir, mustRules(t), Options{Languages: []string{lang}})
	if err != nil {
		t.Fatal(err)
	}
	at := map[string][]finding.Finding{}
	for _, f := range findings {
		if f.Language != lang {
			t.Fatalf("--lang %s produced a %s finding", lang, f.Language)
		}
		if f.OID == "" || f.Verdict == "" || f.Category == "" {
			t.Errorf("incomplete finding %+v", f)
		}
		k := fmt.Sprintf("%s:%d", f.File, f.Line)
		at[k] = append(at[k], f)
	}
	flagged := func(file string, line int) bool {
		for _, f := range at[fmt.Sprintf("%s:%d", file, line)] {
			if f.Verdict != "acceptable" {
				return true
			}
		}
		return false
	}
	for _, g := range gt {
		switch g.kind {
		case "EXPECT":
			expect++
			if flagged(g.file, g.line) {
				detected++
			} else {
				misses = append(misses, fmt.Sprintf("%s:%d %s", g.file, g.line, g.name))
			}
		case "NEG":
			neg++
			if flagged(g.file, g.line) {
				fps++
			}
		}
	}
	return
}

func TestWeek1GroundTruth(t *testing.T) {
	t.Parallel()
	want := map[string][2]int{"java": {6, 3}, "go": {7, 3}, "rust": {7, 3}} // EXPECT, NEG rows
	total := 0
	for _, lang := range []string{"java", "go", "rust"} {
		gt := loadTruth(t, filepath.Join(fixturesRoot(t), lang, "week1", "ground_truth_"+lang+".csv"))
		e, n := 0, 0
		for _, g := range gt {
			if g.kind == "EXPECT" {
				e++
			} else {
				n++
			}
		}
		if e != want[lang][0] || n != want[lang][1] {
			t.Errorf("%s ground truth has %d EXPECT / %d NEG rows, want %v", lang, e, n, want[lang])
		}
		total += e
	}
	if total != 20 {
		t.Errorf("week-1 Rust+Go+Java known-vulnerable samples = %d, want 20", total)
	}
}

func TestJavaWeek1Detection(t *testing.T) {
	t.Parallel()
	e, d, n, fp, misses := week1Score(t, "java")
	t.Logf("java week-1: detected %d/%d, false positives %d/%d", d, e, fp, n)
	if d != e || fp != 0 {
		t.Fatalf("java week-1: detected %d/%d (misses %v), false positives %d", d, e, misses, fp)
	}
}

func TestGoWeek1Detection(t *testing.T) {
	t.Parallel()
	if !treesitter.Available {
		t.Skip("tree-sitter layer needs cgo")
	}
	e, d, n, fp, misses := week1Score(t, "go")
	t.Logf("go week-1: detected %d/%d, false positives %d/%d", d, e, fp, n)
	if d != e || fp != 0 {
		t.Fatalf("go week-1: detected %d/%d (misses %v), false positives %d", d, e, misses, fp)
	}
}

func TestRustWeek1Detection(t *testing.T) {
	t.Parallel()
	if !treesitter.Available {
		t.Skip("tree-sitter layer needs cgo")
	}
	e, d, n, fp, misses := week1Score(t, "rust")
	t.Logf("rust week-1: detected %d/%d, false positives %d/%d", d, e, fp, n)
	if d != e || fp != 0 {
		t.Fatalf("rust week-1: detected %d/%d (misses %v), false positives %d", d, e, misses, fp)
	}
}

func TestJavaMergeDedupe(t *testing.T) {
	t.Parallel()
	ts := []finding.Finding{
		{RuleID: "java-jca-key-pair", Line: 5, Column: 30, Algorithm: "RSA-2048"},
		{RuleID: "java-ec-curve", Line: 9, Column: 5, Algorithm: "P-256"},
	}
	fb := []finding.Finding{
		{RuleID: "java-jca-key-pair", Line: 5, Column: 30, Algorithm: "RSA-2048"},  // duplicate: dropped
		{RuleID: "java-hardcoded-key", Line: 5, Column: 60, Algorithm: "RSA"},      // fallback-only rule: kept
		{RuleID: "java-jwt-algorithm", Line: 2, Column: 1, Algorithm: "JWT RS256"}, // fallback-only rule: kept
	}
	got := mergeJava(ts, fb)
	if len(got) != 4 {
		t.Fatalf("merge kept %d findings, want 4: %+v", len(got), got)
	}
	if got[0].RuleID != "java-jwt-algorithm" || got[1].RuleID != "java-jca-key-pair" || got[2].RuleID != "java-hardcoded-key" {
		t.Fatalf("merge order: %+v", got)
	}
	// Without the tree-sitter side the fallback is returned unchanged.
	if len(mergeJava(nil, fb)) != len(fb) {
		t.Fatal("fallback-only merge dropped findings")
	}
}

func TestJavaNoDuplicateRuleLines(t *testing.T) {
	t.Parallel()
	findings, err := DirWithOptions(filepath.Join(fixturesRoot(t), "java"), mustRules(t), Options{Languages: []string{"java"}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, f := range findings {
		seen[fmt.Sprintf("%s:%d:%s:%s", f.File, f.Line, f.RuleID, f.Algorithm)]++
	}
	for k, n := range seen {
		if n > 1 {
			t.Errorf("%s reported %d times", k, n)
		}
	}
}

func TestGoTreeSitterSupersedesYAMLRule(t *testing.T) {
	t.Parallel()
	if !treesitter.Available {
		t.Skip("tree-sitter layer needs cgo")
	}
	findings, err := Dir(filepath.Join(fixturesRoot(t), "go", "rsa_keygen.go"), mustRules(t))
	if err != nil {
		t.Fatal(err)
	}
	perLine := map[int]int{}
	for _, f := range findings {
		perLine[f.Line]++
		if f.RuleID != "go-rsa-generate-key" || f.Algorithm != "RSA-2048" || f.Verdict != "broken" {
			t.Errorf("unexpected finding %+v", f)
		}
	}
	if perLine[10] != 1 || perLine[15] != 1 || len(findings) != 2 {
		t.Fatalf("want one tree-sitter finding on lines 10 and 15, got %v", perLine)
	}
}

func TestGoCurvePreferencesNotDoubleReported(t *testing.T) {
	t.Parallel()
	if !treesitter.Available {
		t.Skip("tree-sitter layer needs cgo")
	}
	path := filepath.Join(fixturesRoot(t), "go", "week1", "fixtures.go")
	all, err := Dir(path, mustRules(t))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range all {
		if f.Line == 43 {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("default scan reported line 43 %d times, want 1 (config detector)", n)
	}
	goOnly, err := DirWithOptions(path, mustRules(t), Options{Languages: []string{"go"}})
	if err != nil {
		t.Fatal(err)
	}
	var saw bool
	for _, f := range goOnly {
		saw = saw || f.Line == 43 && f.RuleID == "go-tls-curve-preferences"
	}
	if !saw {
		t.Fatal("--lang go did not report CurvePreferences")
	}
}

func TestManifestsAreScanned(t *testing.T) {
	t.Parallel()
	for lang, file := range map[string]string{"go": "go.mod", "rust": "Cargo.toml"} {
		findings, err := DirWithOptions(filepath.Join(fixturesRoot(t), lang, "week1", file), nil, Options{Languages: []string{lang}})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) == 0 || findings[0].Line == 0 {
			t.Errorf("%s: no manifest finding", file)
		}
	}
}
