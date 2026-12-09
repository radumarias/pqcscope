// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"encoding/json"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

func TestRenderSARIF(t *testing.T) {
	t.Parallel()
	body, err := Render(Meta{ToolName: "pqcscope", ToolVersion: "0.0.0-dev"}, []finding.Finding{{
		RuleID:   "go-rsa-generate-key",
		Title:    "RSA key generation",
		Message:  "rsa.GenerateKey is quantum-vulnerable",
		File:     "internal/foo.go",
		Line:     15,
		Column:   9,
		Severity: "medium",
		Snippet:  "return rsa.GenerateKey(rand.Reader, 2048)",
		OID:      "1.2.840.113549.1.1.1",
	}})
	if err != nil {
		t.Fatal(err)
	}
	var doc document
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" {
		t.Fatalf("version: %s", doc.Version)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("unexpected runs: %+v", doc.Runs)
	}
	res := doc.Runs[0].Results[0]
	if res.RuleID != "go-rsa-generate-key" {
		t.Fatalf("ruleId: %s", res.RuleID)
	}
	if res.Level != "warning" {
		t.Fatalf("level: %s", res.Level)
	}
	if res.Locations[0].PhysicalLocation.Region.StartLine != 15 {
		t.Fatalf("startLine: %d", res.Locations[0].PhysicalLocation.Region.StartLine)
	}
}

// textObjects are the SARIF properties that Render fills from a text value.
// The SARIF 2.1.0 schema requires "text" in all of them except snippet, and
// GitHub's SARIF upload rejects a document that fails the schema.
var textObjects = map[string]bool{
	"message":          true,
	"shortDescription": true,
	"fullDescription":  true,
	"help":             true,
	"snippet":          true,
}

// checkTextObjects fails for every text object under v that has no text.
func checkTextObjects(t *testing.T, where string, v any) {
	t.Helper()
	switch v := v.(type) {
	case map[string]any:
		for key, child := range v {
			at := where + "." + key
			if textObjects[key] {
				obj, _ := child.(map[string]any)
				if s, _ := obj["text"].(string); s == "" {
					t.Errorf("%s has no text: %v", at, child)
				}
			}
			checkTextObjects(t, at, child)
		}
	case []any:
		for _, child := range v {
			checkTextObjects(t, where+"[]", child)
		}
	}
}

func TestRenderSARIFOmitsEmptyTextObjects(t *testing.T) {
	t.Parallel()
	body, err := Render(Meta{}, []finding.Finding{
		// No title, message, citations or snippet.
		{RuleID: "rust-cargo-dependency", File: "Cargo.toml", Line: 25, Severity: "high"},
		{
			RuleID:    "go-rsa-generate-key",
			Title:     "RSA key generation",
			Message:   "rsa.GenerateKey is quantum-vulnerable",
			File:      "internal/foo.go",
			Line:      15,
			Severity:  "medium",
			Snippet:   "return rsa.GenerateKey(rand.Reader, 2048)",
			Citations: []string{"NIST IR 8547"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Decode into generic values: the document struct cannot tell a missing
	// object from an empty one.
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	checkTextObjects(t, "$", doc)

	run := doc["runs"].([]any)[0].(map[string]any)
	rules := run["tool"].(map[string]any)["driver"].(map[string]any)["rules"].([]any)
	results := run["results"].([]any)
	region := func(i int) map[string]any {
		loc := results[i].(map[string]any)["locations"].([]any)[0].(map[string]any)
		return loc["physicalLocation"].(map[string]any)["region"].(map[string]any)
	}

	bare := rules[0].(map[string]any)
	if _, ok := bare["help"]; ok {
		t.Errorf("rule without citations has help: %v", bare["help"])
	}
	if got := bare["fullDescription"].(map[string]any)["text"]; got != "rust-cargo-dependency" {
		t.Errorf("fullDescription should fall back to the rule id, got %v", got)
	}
	if _, ok := region(0)["snippet"]; ok {
		t.Errorf("result without a snippet has snippet: %v", region(0)["snippet"])
	}

	cited := rules[1].(map[string]any)
	if got := cited["help"].(map[string]any)["text"]; got != "NIST IR 8547" {
		t.Errorf("help text: %v", got)
	}
	if got := region(1)["snippet"].(map[string]any)["text"]; got != "return rsa.GenerateKey(rand.Reader, 2048)" {
		t.Errorf("snippet text: %v", got)
	}
}

func TestRenderSARIFBaseDir(t *testing.T) {
	t.Parallel()
	findings := []finding.Finding{{RuleID: "rust-weak-hash", File: "src/lib.rs", Line: 79, Severity: "high"}}
	for base, want := range map[string]string{
		"":            "src/lib.rs",
		"crates/core": "crates/core/src/lib.rs",
	} {
		body, err := Render(Meta{BaseDir: base}, findings)
		if err != nil {
			t.Fatal(err)
		}
		var doc document
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		got := doc.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
		if got != want {
			t.Errorf("BaseDir %q: uri %q, want %q", base, got, want)
		}
	}
}

func TestRenderSARIFPathClass(t *testing.T) {
	t.Parallel()
	body, err := Render(Meta{}, []finding.Finding{
		{RuleID: "r", File: "a.go", Line: 1, Severity: "high", PathClass: "product"},
		{RuleID: "r", File: "a_test.go", Line: 1, Severity: "high", PathClass: "test", Algorithm: "RSA-2048", Verdict: "weak"},
		{RuleID: "r", File: "old.go", Line: 1, Severity: "high"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc document
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	res := doc.Runs[0].Results
	if res[0].Properties["pathClass"] != "product" {
		t.Fatalf("product result properties: %v", res[0].Properties)
	}
	if res[1].Properties["pathClass"] != "test" || res[1].Properties["algorithm"] != "RSA-2048" {
		t.Fatalf("test result properties: %v", res[1].Properties)
	}
	if _, ok := res[2].Properties["pathClass"]; ok {
		t.Fatalf("unclassified finding must not carry pathClass: %v", res[2].Properties)
	}
	// Tagging never changes the SARIF level.
	if res[0].Level != "error" || res[1].Level != "error" {
		t.Fatalf("levels: %s %s", res[0].Level, res[1].Level)
	}
}

func TestRenderSARIFPartialFingerprints(t *testing.T) {
	t.Parallel()
	body, err := Render(Meta{}, []finding.Finding{
		{RuleID: "r", File: "a.go", Line: 1, Severity: "high", ID: "0123456789abcdef"},
		{RuleID: "r", File: "b.go", Line: 1, Severity: "high"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	results := doc["runs"].([]any)[0].(map[string]any)["results"].([]any)
	fp, ok := results[0].(map[string]any)["partialFingerprints"].(map[string]any)
	if !ok || fp["pqcscopeFindingId/v1"] != "0123456789abcdef" || len(fp) != 1 {
		t.Fatalf("partialFingerprints: %v", results[0])
	}
	if _, ok := results[1].(map[string]any)["partialFingerprints"]; ok {
		t.Fatalf("a finding without an ID must not carry partialFingerprints: %v", results[1])
	}
}
