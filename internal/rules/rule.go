// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"
)

// Rule is one YAML detection rule. Metadata lives in the document so that
// cryptanalysis or policy updates can change YAML without changing Go.
type Rule struct {
	ID          string   `yaml:"id"`
	Language    string   `yaml:"language"`
	Library     string   `yaml:"library"`
	Primitive   string   `yaml:"primitive"`
	Quantum     string   `yaml:"quantum"`
	Severity    string   `yaml:"severity"`
	Priority    string   `yaml:"priority"`
	OID         string   `yaml:"oid"`
	Title       string   `yaml:"title"`
	Description string   `yaml:"description"`
	Pattern     string   `yaml:"pattern"`
	Query       string   `yaml:"query"`
	Citations   []string `yaml:"citations"`
	Remediation string   `yaml:"remediation"`
}

// Validate checks required fields on a rule document.
func Validate(r Rule) error {
	var missing []string
	if strings.TrimSpace(r.ID) == "" {
		missing = append(missing, "id")
	}
	if strings.TrimSpace(r.Language) == "" {
		missing = append(missing, "language")
	}
	if strings.TrimSpace(r.Severity) == "" {
		missing = append(missing, "severity")
	}
	if strings.TrimSpace(r.Pattern) == "" && strings.TrimSpace(r.Query) == "" {
		missing = append(missing, "pattern or query")
	}
	if len(missing) > 0 {
		return fmt.Errorf("rule %q is missing %s", r.ID, strings.Join(missing, ", "))
	}
	return nil
}
