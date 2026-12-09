// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/radumarias/pqcscope/internal/finding"
)

func TestRenderIncludesSpecAndOID(t *testing.T) {
	t.Parallel()
	findings := []finding.Finding{{
		RuleID:    "go-rsa-generate-key",
		Title:     "RSA key generation",
		Message:   "rsa.GenerateKey is quantum-vulnerable",
		File:      "rsa.go",
		Line:      10,
		Severity:  "medium",
		Library:   "crypto/rsa",
		OID:       "1.2.840.113549.1.1.1",
		Primitive: "signature",
	}}
	body, err := Render(Meta{
		ToolName:    "pqcscope",
		ToolVersion: "0.0.0-dev",
		Target:      ".",
		Timestamp:   time.Date(2026, 12, 6, 17, 0, 0, 0, time.UTC),
		Serial:      "urn:uuid:00000000-0000-0000-0000-000000000001",
	}, findings)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["bomFormat"] != "CycloneDX" {
		t.Fatalf("bomFormat: %v", doc["bomFormat"])
	}
	if doc["specVersion"] != "1.7" {
		t.Fatalf("specVersion: %v", doc["specVersion"])
	}
	if !strings.Contains(string(body), `"oid": "1.2.840.113549.1.1.1"`) {
		t.Fatalf("expected algorithm OID in CBOM, got:\n%s", body)
	}
	if !strings.Contains(string(body), `"assetType": "algorithm"`) {
		t.Fatal("expected cryptographic-asset algorithm")
	}
}

func TestRenderRejectsMissingOID(t *testing.T) {
	t.Parallel()
	_, err := Render(Meta{}, []finding.Finding{{
		RuleID: "x",
		File:   "a.go",
		Line:   1,
	}})
	if err == nil {
		t.Fatal("expected error when OID is missing")
	}
}

func TestRenderPathClassProperty(t *testing.T) {
	t.Parallel()
	body, err := Render(Meta{}, []finding.Finding{
		{RuleID: "a", File: "a.go", OID: "1.2.3", PathClass: "test"},
		{RuleID: "b", File: "b.go", OID: "1.2.3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 2 {
		t.Fatalf("components: %d", len(doc.Components))
	}
	got := doc.Components[0].Properties
	if len(got) != 1 || got[0].Name != "pqcscope:path-class" || got[0].Value != "test" {
		t.Fatalf("properties: %+v", got)
	}
	if len(doc.Components[1].Properties) != 0 {
		t.Fatalf("unclassified finding must not carry path-class: %+v", doc.Components[1].Properties)
	}
}

func TestRenderFindingIDProperty(t *testing.T) {
	t.Parallel()
	body, err := Render(Meta{}, []finding.Finding{{RuleID: "a", File: "a.go", OID: "1.2.3", ID: "0123456789abcdef"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"name": "pqcscope:finding-id"`) || !strings.Contains(string(body), `"value": "0123456789abcdef"`) {
		t.Fatalf("missing finding-id property:\n%s", body)
	}
}
