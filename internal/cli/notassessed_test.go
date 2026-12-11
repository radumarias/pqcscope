// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/scan/treesitter"
)

// notAssessedRepo has one file for each kind of gap the scan can report.
func notAssessedRepo(t *testing.T) string {
	t.Helper()
	return repoWith(t, map[string]string{
		"main.go":                 rsaGo,
		"broken.go":               "package x\n\nfunc (\n",
		"android/App.kt":          "fun main() {}\n",
		"android/Other.kt":        "fun other() {}\n",
		"web/pnpm-lock.yaml":      "lockfileVersion: '9.0'\n",
		"certs/server.pem":        "not really a cert\n",
		"web/node_modules/x/i.js": "require('crypto')\n",
		"bin/blob.go":             "package x\x00\x01",
		"README.md":               "# not listed\n",
	})
}

func TestNotAssessedText(t *testing.T) {
	t.Parallel()
	out := scanAll(t, notAssessedRepo(t))
	wants := []string{
		"Not assessed (",
		"unsupported-language: kotlin, 2 files",
		"unsupported-file: pnpm-lock.yaml, 1 file (e.g. web/pnpm-lock.yaml)",
		"unsupported-file: certificate or key, 1 file (e.g. certs/server.pem)",
		"skipped-directory: node_modules, 1 directory (e.g. web/node_modules)",
		"binary: bin/blob.go",
	}
	if treesitter.Available {
		wants = append(wants, "parse-error: broken.go:3")
	} else {
		wants = append(wants, "detector-disabled: go, ")
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "README.md") {
		t.Errorf("README.md listed as not assessed:\n%s", out)
	}
}

func TestNotAssessedLangFilter(t *testing.T) {
	t.Parallel()
	out := scanAll(t, notAssessedRepo(t), "--lang", "java")
	if !strings.Contains(out, "language-not-selected: go, ") {
		t.Errorf("go files not listed as not selected:\n%s", out)
	}
}

func TestNotAssessedSARIF(t *testing.T) {
	t.Parallel()
	var doc struct {
		Runs []struct {
			Invocations []struct {
				ExecutionSuccessful        bool `json:"executionSuccessful"`
				ToolExecutionNotifications []struct {
					Level      string `json:"level"`
					Descriptor struct {
						ID string `json:"id"`
					} `json:"descriptor"`
					Locations []struct {
						PhysicalLocation struct {
							ArtifactLocation struct {
								URI string `json:"uri"`
							} `json:"artifactLocation"`
						} `json:"physicalLocation"`
					} `json:"locations"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
			Properties struct {
				NotAssessed []struct {
					Reason  string `json:"reason"`
					Subject string `json:"subject"`
					Count   int    `json:"count"`
				} `json:"notAssessed"`
			} `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(scanAll(t, notAssessedRepo(t), "--format", "sarif")), &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	if len(run.Invocations) != 1 || !run.Invocations[0].ExecutionSuccessful {
		t.Fatalf("invocations: %+v", run.Invocations)
	}
	ns := run.Invocations[0].ToolExecutionNotifications
	if len(ns) == 0 || len(ns) != len(run.Properties.NotAssessed) {
		t.Fatalf("%d notifications, %d notAssessed", len(ns), len(run.Properties.NotAssessed))
	}
	ids := map[string]bool{}
	binaryURI := ""
	for _, n := range ns {
		ids[n.Descriptor.ID] = true
		if n.Descriptor.ID == "pqcscope/not-assessed/binary" && len(n.Locations) == 1 {
			binaryURI = n.Locations[0].PhysicalLocation.ArtifactLocation.URI
		}
	}
	for _, id := range []string{"pqcscope/not-assessed/unsupported-language", "pqcscope/not-assessed/skipped-directory"} {
		if !ids[id] {
			t.Errorf("missing notification %s: %v", id, ids)
		}
	}
	if binaryURI != "bin/blob.go" {
		t.Errorf("binary notification location %q", binaryURI)
	}
	found := false
	for _, e := range run.Properties.NotAssessed {
		if e.Reason == "unsupported-language" && e.Subject == "kotlin" && e.Count == 2 {
			found = true
		}
	}
	if !found {
		t.Errorf("properties.notAssessed: %+v", run.Properties.NotAssessed)
	}
}

func TestNotAssessedCBOM(t *testing.T) {
	t.Parallel()
	var doc struct {
		Metadata struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(scanAll(t, notAssessedRepo(t), "--format", "cbom")), &doc); err != nil {
		t.Fatal(err)
	}
	count, kotlin := "", false
	for _, p := range doc.Metadata.Properties {
		switch p.Name {
		case "pqcscope:not-assessed-count":
			count = p.Value
		case "pqcscope:not-assessed":
			var e struct{ Reason, Subject string }
			if err := json.Unmarshal([]byte(p.Value), &e); err != nil {
				t.Fatalf("value %q: %v", p.Value, err)
			}
			if e.Reason == "unsupported-language" && e.Subject == "kotlin" {
				kotlin = true
			}
		}
	}
	if count == "" || count == "0" || !kotlin {
		t.Errorf("CBOM metadata properties: %+v", doc.Metadata.Properties)
	}
}

// A tree with nothing to report has no section, and output is unchanged.
func TestNotAssessedAbsentWhenFullyCovered(t *testing.T) {
	t.Parallel()
	root := repoWith(t, map[string]string{"main.go": rsaGo})
	if out := scanAll(t, root); strings.Contains(out, "Not assessed") && treesitter.Available {
		t.Errorf("unexpected section:\n%s", out)
	}
	if out := scanAll(t, root, "--format", "sarif"); strings.Contains(out, "toolExecutionNotifications") && treesitter.Available {
		t.Errorf("unexpected notifications:\n%s", out)
	}
}
