// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package finding

import "github.com/radumarias/pqcscope/internal/severity"

// Finding is one rule match. The same identifier fields are used in CBOM, SARIF, and text output.
type Finding struct {
	RuleID      string
	Title       string
	Message     string
	Language    string
	Library     string
	File        string
	Line        int
	Column      int
	Snippet     string
	Severity    string
	Primitive   string
	Quantum     string
	Priority    string
	Citations   []string
	Remediation string
	OID         string

	// Set by detectors that classify a specific algorithm (for example the
	// Java detector). Empty for plain substring rules.
	Algorithm string // e.g. RSA-2048, SHA-1, P-256
	API       string // e.g. MessageDigest.getInstance
	Verdict   string // broken, weak, or acceptable (quantum-risk verdict)
	Category  string // quantum-vulnerable, classical-broken, classical-weak, hardcoded-key, acceptable

	// PathClass is the class of File: product, test, vendor or docs (see
	// internal/pathclass). Empty is treated as product.
	PathClass string

	// ID is the stable finding ID set by AssignIDs: the same finding gets the
	// same ID across runs, and the ID does not change when unrelated code
	// moves it to another line. Empty until AssignIDs has run.
	ID string

	// Waived is set by a waiver file (--waivers) that accepts this finding by
	// its ID. A waived finding is still reported but does not trip --fail-on.
	Waived bool
	// WaiverReason is the reason given in the waiver file.
	WaiverReason string
	// WaiverExpires is the waiver's last day (YYYY-MM-DD), or empty.
	WaiverExpires string
	// BaselineState is set by the pull-request ratchet (--baseline):
	// BaselineNew for a finding the baseline report does not have,
	// BaselineUnchanged for one it has. Empty when no baseline was given.
	BaselineState string
}

// Baseline states, the same values SARIF uses for result.baselineState.
const (
	BaselineNew       = "new"
	BaselineUnchanged = "unchanged"
)

// InBaseline reports whether the ratchet found this finding in the baseline.
// Such a finding is still reported but does not trip --fail-on.
func (f Finding) InBaseline() bool {
	return f.BaselineState == BaselineUnchanged
}

// IsProduct reports whether the finding is in a product path. An unset
// PathClass counts as product.
func (f Finding) IsProduct() bool {
	return f.PathClass == "" || f.PathClass == "product"
}

// MaxSeverity returns the highest severity among findings, or Info if there are none.
func MaxSeverity(findings []Finding) severity.Level {
	return MaxSeverityWhere(findings, nil)
}

// MaxSeverityWhere is MaxSeverity over the findings for which keep returns
// true. A nil keep keeps every finding.
func MaxSeverityWhere(findings []Finding, keep func(Finding) bool) severity.Level {
	max := severity.Info
	for _, f := range findings {
		if keep != nil && !keep(f) {
			continue
		}
		lvl, err := severity.Parse(f.Severity)
		if err != nil {
			continue
		}
		if lvl > max {
			max = lvl
		}
	}
	return max
}
