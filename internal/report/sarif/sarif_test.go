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
