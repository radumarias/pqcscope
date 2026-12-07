// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package schema

import (
	"fmt"
	"regexp"
	"time"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/report/cbom"
	"github.com/radumarias/pqcscope/internal/report/sarif"
	"github.com/radumarias/pqcscope/internal/severity"
)

var oidRe = regexp.MustCompile(`^[0-2](?:\.(?:0|[1-9][0-9]*))+$`)

// ValidateFindings is the shared gate for findings or annotations that did
// not come straight from a deterministic detector (model-extracted log
// spans, advisor annotations). It checks the finding model invariants, then
// renders the findings (with any advisories) as CycloneDX 1.7 and SARIF
// 2.1.0 and validates both documents against the vendored schemas. Callers
// drop anything that fails, with a warning.
func ValidateFindings(fs []finding.Finding, advisories map[string]finding.Advisory) error {
	for _, f := range fs {
		if f.RuleID == "" || f.File == "" || f.Line < 1 {
			return fmt.Errorf("finding %q at %s:%d: rule, file and a positive line are required", f.RuleID, f.File, f.Line)
		}
		if !oidRe.MatchString(f.OID) {
			return fmt.Errorf("finding %s at %s:%d: %q is not a dotted OID", f.RuleID, f.File, f.Line, f.OID)
		}
		if _, err := severity.Parse(f.Severity); err != nil {
			return fmt.Errorf("finding %s at %s:%d: %w", f.RuleID, f.File, f.Line, err)
		}
		if f.Confidence < 0 || f.Confidence > 1 {
			return fmt.Errorf("finding %s at %s:%d: confidence %v outside [0,1]", f.RuleID, f.File, f.Line, f.Confidence)
		}
	}
	for fp, a := range advisories {
		switch a.Verdict {
		case "likely-real", "likely-false-positive", "unsure":
		default:
			return fmt.Errorf("advisory %s: verdict %q is not likely-real, likely-false-positive or unsure", fp, a.Verdict)
		}
		if a.Confidence < 0 || a.Confidence > 1 {
			return fmt.Errorf("advisory %s: confidence %v outside [0,1]", fp, a.Confidence)
		}
		if a.Model == "" || a.PromptVersion == "" {
			return fmt.Errorf("advisory %s: model and prompt version are required", fp)
		}
	}
	c, err := cbom.Render(cbom.Meta{ToolName: "pqcscope", Target: "validation", Timestamp: time.Unix(0, 0).UTC(), Advisories: advisories}, fs)
	if err != nil {
		return err
	}
	if err := ValidateCBOM(c); err != nil {
		return err
	}
	s, err := sarif.Render(sarif.Meta{ToolName: "pqcscope", Advisories: advisories}, fs)
	if err != nil {
		return err
	}
	return ValidateSARIF(s)
}
