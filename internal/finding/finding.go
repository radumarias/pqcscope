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
}

// MaxSeverity returns the highest severity among findings, or Info if there are none.
func MaxSeverity(findings []Finding) severity.Level {
	max := severity.Info
	for _, f := range findings {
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
