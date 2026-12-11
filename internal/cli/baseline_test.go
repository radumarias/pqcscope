// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// sarifStates returns "<uri> <baselineState>" per SARIF result.
func sarifStates(t *testing.T, body string) map[string]string {
	t.Helper()
	var doc struct {
		Runs []struct {
			Results []struct {
				BaselineState string `json:"baselineState"`
				Locations     []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("%v\n%s", err, body)
	}
	out := map[string]string{}
	for _, r := range doc.Runs[0].Results {
		out[r.Locations[0].PhysicalLocation.ArtifactLocation.URI] = r.BaselineState
	}
	return out
}

// The ratchet: a finding that is already in the base ref's report does not
// trip --fail-on; one the change introduces does. Baselines in every report
// format work.
func TestBaselineRatchet(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"sarif", "cbom", "text"} {
		format := format
		t.Run(format, func(t *testing.T) {
			t.Parallel()
			root := repoWith(t, map[string]string{"old.go": rsaGo})
			base := filepath.Join(t.TempDir(), "base."+format)
			if out, err := runScan(t, root, "--format", format, "--output", base); err != nil {
				t.Fatalf("baseline scan: %v\n%s", err, out)
			}

			// Nothing new: the pre-existing finding is reported but does not fail.
			out, err := runScan(t, root, "--format", "sarif", "--fail-on", "low", "--baseline", base)
			if code := exitCode(t, err); code != 0 {
				t.Fatalf("unchanged tree: exit %d, want 0\n%s", code, out)
			}
			if got := sarifStates(t, out); got["old.go"] != "unchanged" || len(got) != 1 {
				t.Fatalf("unchanged tree: states %v", got)
			}

			// A new finding trips the gate.
			writeFile(t, root, "new.go", rsaGo+"\nfunc H() { rsa.GenerateKey(rand.Reader, 1024) }\n")
			out, err = runScan(t, root, "--format", "sarif", "--fail-on", "low", "--baseline", base)
			if code := exitCode(t, err); code != 2 {
				t.Fatalf("new finding: exit %d, want 2\n%s", code, out)
			}
			got := sarifStates(t, out)
			if got["old.go"] != "unchanged" || got["new.go"] != "new" {
				t.Fatalf("new finding: states %v", got)
			}
			if !strings.Contains(err.Error(), "not in the baseline") {
				t.Errorf("gate message %q does not mention the baseline", err.Error())
			}
		})
	}
}

// Moving a finding to another line keeps its ID, so the ratchet still treats
// it as pre-existing.
func TestBaselineSurvivesLineMoves(t *testing.T) {
	t.Parallel()
	root := repoWith(t, map[string]string{"k.go": rsaGo})
	base := filepath.Join(t.TempDir(), "base.sarif")
	if out, err := runScan(t, root, "--format", "sarif", "--output", base); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	writeFile(t, root, "k.go", "// a comment\n// another one\n\n"+rsaGo)
	out, err := runScan(t, root, "--fail-on", "low", "--baseline", base)
	if code := exitCode(t, err); code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
}

func TestBaselineMarkedInTextAndCBOM(t *testing.T) {
	t.Parallel()
	root := repoWith(t, map[string]string{"old.go": rsaGo})
	base := filepath.Join(t.TempDir(), "base.sarif")
	if out, err := runScan(t, root, "--format", "sarif", "--output", base); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	writeFile(t, root, "new.go", "package y\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc N() { rsa.GenerateKey(rand.Reader, 3072) }\n")

	txt := scanAll(t, root, "--baseline", base)
	for _, want := range []string{"(1 new, 1 in the baseline)", "baseline: unchanged", "baseline: new"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text report missing %q:\n%s", want, txt)
		}
	}
	cbomOut := scanAll(t, root, "--format", "cbom", "--baseline", base)
	for _, want := range []string{`"pqcscope:baseline-state"`, `"unchanged"`, `"new"`} {
		if !strings.Contains(cbomOut, want) {
			t.Errorf("CBOM missing %s", want)
		}
	}
	// Without --baseline nothing is marked.
	if plain := scanAll(t, root); strings.Contains(plain, "baseline:") {
		t.Errorf("baseline marks without --baseline:\n%s", plain)
	}
}

// Without --baseline the gate is unchanged, and the baseline does not
// override the path-class rules.
func TestBaselineKeepsPathClassGate(t *testing.T) {
	t.Parallel()
	root := repoWith(t, map[string]string{"old.go": rsaGo})
	base := filepath.Join(t.TempDir(), "base.sarif")
	if out, err := runScan(t, root, "--format", "sarif", "--output", base); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	writeFile(t, root, "x_test.go", rsaGo)
	if code := exitCode(t, func() error { _, err := runScan(t, root, "--fail-on", "low", "--baseline", base); return err }()); code != 0 {
		t.Fatalf("new test-path finding tripped the gate: exit %d", code)
	}
	if code := exitCode(t, func() error {
		_, err := runScan(t, root, "--fail-on", "low", "--baseline", base, "--fail-on-include-nonproduct")
		return err
	}()); code != 2 {
		t.Fatalf("--fail-on-include-nonproduct: exit %d, want 2", code)
	}
}

func TestBaselineErrors(t *testing.T) {
	t.Parallel()
	root := repoWith(t, map[string]string{"old.go": rsaGo})
	dir := t.TempDir()
	cases := map[string]string{
		"missing.sarif": "",
		"junk.txt":      "hello\n",
		"noids.sarif":   `{"version":"2.1.0","runs":[{"results":[{"ruleId":"x"}]}]}`,
	}
	for name, body := range cases {
		p := filepath.Join(dir, name)
		if body != "" {
			writeFile(t, dir, name, body)
		}
		_, err := runScan(t, root, "--baseline", p)
		if err == nil || !strings.Contains(err.Error(), "--baseline") {
			t.Errorf("%s: err = %v, want a --baseline error", name, err)
		}
		if ee, ok := err.(*ExitError); ok && ee.Code == 2 {
			t.Errorf("%s: exit 2, want a plain error", name)
		}
	}
}
