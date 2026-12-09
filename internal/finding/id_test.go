// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"regexp"
	"testing"
)

func base() Finding {
	return Finding{
		RuleID: "go-rsa-generate-key", File: "pkg/keys.go", Line: 10, Column: 9,
		Snippet: "return rsa.GenerateKey(rand.Reader, 2048)", Algorithm: "RSA-2048", API: "rsa.GenerateKey",
		Severity: "high", Message: "m",
	}
}

func idOf(t *testing.T, f Finding, baseDir string) string {
	t.Helper()
	fs := []Finding{f}
	AssignIDs(fs, baseDir)
	return fs[0].ID
}

func TestIDShapeAndDeterminism(t *testing.T) {
	t.Parallel()
	a, b := idOf(t, base(), ""), idOf(t, base(), "")
	if a != b {
		t.Fatalf("same finding, different IDs: %s %s", a, b)
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(a) {
		t.Fatalf("ID %q is not 16 hex digits", a)
	}
}

func TestIDIgnoresPositionAndNonIdentityFields(t *testing.T) {
	t.Parallel()
	want := idOf(t, base(), "")
	for name, mut := range map[string]func(*Finding){
		"line":      func(f *Finding) { f.Line += 40 },
		"column":    func(f *Finding) { f.Column += 4 },
		"severity":  func(f *Finding) { f.Severity = "low" },
		"message":   func(f *Finding) { f.Message = "different text, even with Cargo.toml:25" },
		"pathclass": func(f *Finding) { f.PathClass = "test" },
		"remediate": func(f *Finding) { f.Remediation = "x" },
		"snippet whitespace": func(f *Finding) {
			f.Snippet = "\treturn   rsa.GenerateKey(rand.Reader,\t2048)  "
		},
		"path separators": func(f *Finding) { f.File = `.\pkg\\keys.go` },
	} {
		f := base()
		mut(&f)
		if got := idOf(t, f, ""); got != want {
			t.Errorf("%s changed the ID: %s != %s", name, got, want)
		}
	}
}

func TestIDChangesWithIdentity(t *testing.T) {
	t.Parallel()
	seen := map[string]string{"base": idOf(t, base(), "")}
	for name, mut := range map[string]func(*Finding){
		"rule":      func(f *Finding) { f.RuleID = "go-rsa-other" },
		"file":      func(f *Finding) { f.File = "pkg/other.go" },
		"algorithm": func(f *Finding) { f.Algorithm = "RSA-4096" },
		"api":       func(f *Finding) { f.API = "rsa.GenerateMultiPrimeKey" },
		"library":   func(f *Finding) { f.Library = "crypto/rsa" },
		"snippet":   func(f *Finding) { f.Snippet = "return rsa.GenerateKey(rand.Reader, 4096)" },
	} {
		f := base()
		mut(&f)
		id := idOf(t, f, "")
		for other, oid := range seen {
			if id == oid {
				t.Errorf("%s and %s share ID %s", name, other, id)
			}
		}
		seen[name] = id
	}
}

func TestIDUsesRepoRelativePath(t *testing.T) {
	t.Parallel()
	// Scanning the repository root and scanning services/api must agree.
	f := base()
	f.File = "services/api/keys.go"
	atRoot := idOf(t, f, "")
	f.File = "keys.go"
	inSub := idOf(t, f, "services/api")
	if atRoot != inSub {
		t.Fatalf("scan root changed the ID: %s != %s", atRoot, inSub)
	}
	if got := idOf(t, f, ""); got == atRoot {
		t.Fatal("a different repo path must give a different ID")
	}
}

func TestIDDuplicatesAreDistinctAndOrderIndependent(t *testing.T) {
	t.Parallel()
	mk := func(line int) Finding { f := base(); f.Line = line; return f }
	a := []Finding{mk(10), mk(30), mk(20)}
	AssignIDs(a, "")
	ids := map[string]bool{a[0].ID: true, a[1].ID: true, a[2].ID: true}
	if len(ids) != 3 {
		t.Fatalf("duplicate findings share IDs: %v", ids)
	}
	// Same findings in another order, shifted down by 5 lines.
	b := []Finding{mk(25), mk(15), mk(35)}
	AssignIDs(b, "")
	if b[1].ID != a[0].ID || b[0].ID != a[2].ID || b[2].ID != a[1].ID {
		t.Fatalf("occurrence IDs not stable under order and line shifts: a=%v b=%v", a, b)
	}
}

func TestNormalizePath(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"a/b.go": "a/b.go", "./a/b.go": "a/b.go", `a\b.go`: "a/b.go", "a//b.go": "a/b.go",
		"a/./b.go": "a/b.go", "": "", ".": "", "a/../b.go": "b.go",
	} {
		if got := NormalizePath(in); got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}
