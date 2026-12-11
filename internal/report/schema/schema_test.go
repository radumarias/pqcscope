// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package schema_test

import (
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/report/cbom"
	"github.com/radumarias/pqcscope/internal/report/sarif"
	"github.com/radumarias/pqcscope/internal/report/schema"
	"github.com/radumarias/pqcscope/internal/rules"
	"github.com/radumarias/pqcscope/internal/scan"
)

// TestFixtureReportsMatchSchemas renders every fixture finding from every
// detector (whichever are built in this cgo mode) and validates both reports.
func TestFixtureReportsMatchSchemas(t *testing.T) {
	loaded, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	findings, err := scan.DirWithOptions("../../../testdata/fixtures", loaded, scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) == 0 {
		t.Fatal("no fixture findings")
	}
	c, err := cbom.Render(cbom.Meta{ToolName: "pqcscope", ToolVersion: "test", Target: "fixtures"}, findings)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.ValidateCBOM(c); err != nil {
		t.Errorf("CBOM: %v", err)
	}
	s, err := sarif.Render(sarif.Meta{ToolName: "pqcscope", ToolVersion: "test"}, findings)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.ValidateSARIF(s); err != nil {
		t.Errorf("SARIF: %v", err)
	}
}

func TestInvalidDocumentsRejected(t *testing.T) {
	cases := []struct {
		name string
		fn   func([]byte) error
		doc  string
		want string
	}{
		{"cbom bad serial", schema.ValidateCBOM, `{"bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":"urn:uuid:nope","version":1}`, "serialNumber"},
		{"cbom bad primitive", schema.ValidateCBOM, `{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"type":"cryptographic-asset","name":"x","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"magic"}}}]}`, "primitive"},
		{"sarif empty help", schema.ValidateSARIF, `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x","rules":[{"id":"r","help":{}}]}},"results":[]}]}`, "text"},
		{"sarif bad level", schema.ValidateSARIF, `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[{"ruleId":"r","level":"fatal","message":{"text":"m"}}]}]}`, "level"},
		{"not json", schema.ValidateSARIF, `{`, "not JSON"},
	}
	for _, tc := range cases {
		err := tc.fn([]byte(tc.doc))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want error mentioning %q", tc.name, err, tc.want)
		}
	}
}
