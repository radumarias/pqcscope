// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package text

import (
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

func TestRenderPathClassLine(t *testing.T) {
	t.Parallel()
	out := string(Render([]finding.Finding{
		{RuleID: "a", File: "a.go", Line: 1, Severity: "high", PathClass: "product"},
		{RuleID: "b", File: "b_test.go", Line: 2, Severity: "high", PathClass: "test"},
		{RuleID: "c", File: "c.go", Line: 3, Severity: "high"},
	}))
	if n := strings.Count(out, "path class:"); n != 1 {
		t.Fatalf("want exactly one path class line, got %d:\n%s", n, out)
	}
	if !strings.Contains(out, "path class: test") {
		t.Fatalf("missing test path class:\n%s", out)
	}
}

func TestRenderIDLine(t *testing.T) {
	t.Parallel()
	out := string(Render([]finding.Finding{
		{RuleID: "a", File: "a.go", Line: 1, Severity: "high", ID: "0123456789abcdef"},
		{RuleID: "b", File: "b.go", Line: 2, Severity: "high"},
	}))
	if n := strings.Count(out, "   id: "); n != 1 || !strings.Contains(out, "id: 0123456789abcdef") {
		t.Fatalf("want one id line:\n%s", out)
	}
}
