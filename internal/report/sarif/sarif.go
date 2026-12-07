// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"encoding/json"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/severity"
)

// Meta is tool metadata included in the SARIF run.
type Meta struct {
	ToolName       string
	ToolVersion    string
	InformationURI string
	// Advisories are optional second-pass annotations keyed by
	// finding.Fingerprint. They are written as the pqcscope.advisory result
	// property and never change a result's ruleId, level or location.
	Advisories map[string]finding.Advisory
}

// Render encodes findings as SARIF 2.1.0.
func Render(meta Meta, findings []finding.Finding) ([]byte, error) {
	if meta.ToolName == "" {
		meta.ToolName = "pqcscope"
	}
	if meta.InformationURI == "" {
		meta.InformationURI = "https://github.com/radumarias/pqcscope"
	}

	rules := make([]sarifRule, 0)
	seen := map[string]struct{}{}
	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		if _, ok := seen[f.RuleID]; !ok {
			seen[f.RuleID] = struct{}{}
			help := strings.TrimSpace(strings.Join(f.Citations, ", "))
			rules = append(rules, sarifRule{
				ID:               f.RuleID,
				Name:             f.Title,
				ShortDescription: text{Text: firstNonEmpty(f.Title, f.RuleID)},
				FullDescription:  optText(firstNonEmpty(f.Message, f.Title, f.RuleID)),
				Help:             optText(help),
				Properties: map[string]any{
					"severity":    f.Severity,
					"priority":    f.Priority,
					"primitive":   f.Primitive,
					"quantum":     f.Quantum,
					"oid":         f.OID,
					"remediation": f.Remediation,
				},
			})
		}
		var props map[string]any
		if f.Algorithm != "" || f.Verdict != "" {
			props = map[string]any{
				"algorithm": f.Algorithm,
				"api":       f.API,
				"verdict":   f.Verdict,
				"category":  f.Category,
				"oid":       f.OID,
			}
		}
		if f.Confidence > 0 || f.Source != "" {
			if props == nil {
				props = map[string]any{}
			}
			if f.Confidence > 0 {
				props["confidence"] = f.Confidence
			}
			if f.Source != "" {
				props["source"] = f.Source
			}
		}
		if a, ok := meta.Advisories[finding.Fingerprint(f)]; ok {
			if props == nil {
				props = map[string]any{}
			}
			props["pqcscope.advisory"] = advisoryProps(a)
		}
		results = append(results, sarifResult{
			Properties: props,
			RuleID:     f.RuleID,
			Level:      sarifLevel(f.Severity),
			Message:    text{Text: firstNonEmpty(f.Message, f.Title, f.RuleID)},
			Locations: []location{{
				PhysicalLocation: physicalLocation{
					ArtifactLocation: artifactLocation{URI: f.File},
					Region: region{
						StartLine:   f.Line,
						StartColumn: f.Column,
						Snippet:     optText(f.Snippet),
					},
				},
			}},
		})
	}

	doc := document{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []run{{
			Tool: tool{Driver: driver{
				Name:           meta.ToolName,
				Version:        meta.ToolVersion,
				InformationURI: meta.InformationURI,
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

func advisoryProps(a finding.Advisory) map[string]any {
	ev := make([]map[string]any, 0, len(a.Evidence))
	for _, e := range a.Evidence {
		ev = append(ev, map[string]any{"start": e.Start, "end": e.End, "text": e.Text})
	}
	return map[string]any{
		"advisoryOnly":  true,
		"fingerprint":   a.Fingerprint,
		"verdict":       a.Verdict,
		"confidence":    a.Confidence,
		"rationale":     a.Rationale,
		"evidence":      ev,
		"model":         a.Model,
		"promptVersion": a.PromptVersion,
		"cached":        a.Cached,
	}
}

func sarifLevel(sev string) string {
	lvl, err := severity.Parse(sev)
	if err != nil {
		return "warning"
	}
	switch {
	case lvl >= severity.High:
		return "error"
	case lvl >= severity.Low:
		return "warning"
	default:
		return "note"
	}
}

// optText returns nil for an empty string so that optional SARIF message
// objects are omitted instead of being written as {} (the schema requires
// "text" whenever a message object is present).
func optText(s string) *text {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return &text{Text: s}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return ""
}

type document struct {
	Version string `json:"version"`
	Schema  string `json:"$schema"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool    tool          `json:"tool"`
	Results []sarifResult `json:"results"`
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription text           `json:"shortDescription"`
	FullDescription  *text          `json:"fullDescription,omitempty"`
	Help             *text          `json:"help,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   text       `json:"message"`
	Locations []location `json:"locations,omitempty"`
	// Properties carries per-result algorithm, verdict and category when a
	// detector classifies a specific algorithm.
	Properties map[string]any `json:"properties,omitempty"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           region           `json:"region"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

type region struct {
	StartLine   int   `json:"startLine,omitempty"`
	StartColumn int   `json:"startColumn,omitempty"`
	Snippet     *text `json:"snippet,omitempty"`
}

type text struct {
	Text string `json:"text,omitempty"`
}
