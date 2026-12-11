// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// waiverRepo is a work tree with one RSA finding, and its finding ID.
func waiverRepo(t *testing.T) (root, id string) {
	t.Helper()
	root = repoWith(t, map[string]string{"k.go": rsaGo})
	got := scanIDs(t, root)
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %+v", got)
	}
	return root, got[0].id
}

func writeWaivers(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir, "waivers.yml", body)
	return filepath.Join(dir, "waivers.yml")
}

func TestWaiverExcludesFromFailOn(t *testing.T) {
	t.Parallel()
	root, id := waiverRepo(t)
	if code := exitCode(t, func() error { _, err := runScan(t, root, "--fail-on", "low"); return err }()); code != 2 {
		t.Fatalf("without waivers: exit %d, want 2", code)
	}
	w := writeWaivers(t, fmt.Sprintf("waivers:\n  - id: %s\n    reason: legacy export tool\n    expires: 2999-12-31\n", id))
	out, err := runScan(t, root, "--fail-on", "low", "--waivers", w)
	if code := exitCode(t, err); code != 0 {
		t.Fatalf("waived: exit %d, want 0\n%s", code, out)
	}
	for _, want := range []string{"(1 waived)", "waived until 2999-12-31: legacy export tool (does not trip --fail-on)"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q:\n%s", want, out)
		}
	}
}

func TestWaiverExpiredCountsAgain(t *testing.T) {
	t.Parallel()
	root, id := waiverRepo(t)
	w := writeWaivers(t, fmt.Sprintf("waivers:\n  - id: %s\n    reason: old\n    expires: 2001-01-01\n", id))
	out, err := runScan(t, root, "--fail-on", "low", "--waivers", w)
	if code := exitCode(t, err); code != 2 {
		t.Fatalf("expired waiver: exit %d, want 2\n%s", code, out)
	}
	if !strings.Contains(out, "expired on 2001-01-01") || strings.Contains(out, "waived") && strings.Contains(out, "(1 waived)") {
		t.Errorf("expired waiver output:\n%s", out)
	}
}

func TestWaiverUnusedWarns(t *testing.T) {
	t.Parallel()
	root, _ := waiverRepo(t)
	w := writeWaivers(t, "waivers:\n  - id: 00000000000000ff\n    reason: fixed\n")
	out, err := runScan(t, root, "--waivers", w)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "waiver 00000000000000ff matches no finding") {
		t.Errorf("no unused warning:\n%s", out)
	}
}

func TestWaiverMarkedInSARIFAndCBOM(t *testing.T) {
	t.Parallel()
	root, id := waiverRepo(t)
	w := writeWaivers(t, fmt.Sprintf("waivers:\n  - id: %s\n    reason: accepted risk\n    expires: 2999-12-31\n", id))

	var doc struct {
		Runs []struct {
			Results []struct {
				Suppressions []struct {
					Kind, Status, Justification string
				} `json:"suppressions"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(scanAll(t, root, "--format", "sarif", "--waivers", w)), &doc); err != nil {
		t.Fatal(err)
	}
	r := doc.Runs[0].Results[0]
	if len(r.Suppressions) != 1 || r.Suppressions[0].Kind != "external" || r.Suppressions[0].Status != "accepted" || r.Suppressions[0].Justification != "accepted risk" {
		t.Errorf("suppressions: %+v", r.Suppressions)
	}
	if r.Properties["waived"] != true || r.Properties["waiverExpires"] != "2999-12-31" {
		t.Errorf("properties: %+v", r.Properties)
	}

	cbomOut := scanAll(t, root, "--format", "cbom", "--waivers", w)
	for _, want := range []string{`"pqcscope:waived"`, `"pqcscope:waiver-reason"`, `"accepted risk"`, `"pqcscope:waiver-expires"`} {
		if !strings.Contains(cbomOut, want) {
			t.Errorf("CBOM missing %s", want)
		}
	}
	// Without --waivers nothing is marked.
	if plain := scanAll(t, root, "--format", "sarif"); strings.Contains(plain, "suppressions") {
		t.Error("suppressions without --waivers")
	}
}

func TestWaiverFileErrors(t *testing.T) {
	t.Parallel()
	root, _ := waiverRepo(t)
	for name, p := range map[string]string{
		"missing":   filepath.Join(t.TempDir(), "nope.yml"),
		"no reason": writeWaivers(t, "waivers:\n  - id: 0123456789abcdef\n"),
	} {
		_, err := runScan(t, root, "--waivers", p)
		if err == nil || !strings.Contains(err.Error(), "--waivers") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
