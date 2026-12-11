// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/radumarias/pqcscope/internal/coverage"
	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/severity"
)

// Meta is tool metadata included in the SARIF run.
type Meta struct {
	ToolName       string
	ToolVersion    string
	InformationURI string
	// BaseDir is the scanned directory as a slash-separated path from the
	// root of its repository. Render puts it in front of every result path,
	// because GitHub code scanning reads a relative path from the repository
	// root. Empty leaves the paths relative to the scanned directory.
	BaseDir string
	// NotAssessed is what the scan could not cover. It becomes
	// invocations[0].toolExecutionNotifications and run properties.notAssessed.
	NotAssessed []coverage.Entry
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
				FullDescription:  text{Text: firstNonEmpty(f.Message, f.Title, f.RuleID)},
				Help:             text{Text: help},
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
		if f.PathClass != "" {
			if props == nil {
				props = map[string]any{}
			}
			props["pathClass"] = f.PathClass
		}
		var fingerprints map[string]string
		if f.ID != "" {
			fingerprints = map[string]string{finding.SARIFFingerprintKey: f.ID}
		}
		var suppressions []suppression
		if f.Waived {
			suppressions = []suppression{{Kind: "external", Status: "accepted", Justification: f.WaiverReason}}
			if props == nil {
				props = map[string]any{}
			}
			props["waived"] = true
			if f.WaiverExpires != "" {
				props["waiverExpires"] = f.WaiverExpires
			}
		}
		results = append(results, sarifResult{
			BaselineState:       f.BaselineState,
			Suppressions:        suppressions,
			Properties:          props,
			PartialFingerprints: fingerprints,
			RuleID:              f.RuleID,
			Level:               sarifLevel(f.Severity),
			Message:             text{Text: firstNonEmpty(f.Message, f.Title, f.RuleID)},
			Locations: []location{{
				PhysicalLocation: physicalLocation{
					ArtifactLocation: artifactLocation{URI: path.Join(meta.BaseDir, f.File)},
					Region: region{
						StartLine:   f.Line,
						StartColumn: f.Column,
						Snippet:     text{Text: f.Snippet},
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
			Results:     results,
			Invocations: invocations(meta),
			Properties:  runProperties(meta),
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// invocations reports each "Not assessed" entry as a tool execution
// notification (SARIF 2.1.0 section 3.58), the place SARIF has for files a
// tool could not analyse. Per-file entries carry the file as a location.
func invocations(meta Meta) []invocation {
	if len(meta.NotAssessed) == 0 {
		return nil
	}
	inv := invocation{ExecutionSuccessful: true}
	for _, e := range meta.NotAssessed {
		n := notification{
			Level:      "note",
			Message:    text{Text: coverage.Summary(e)},
			Descriptor: &descriptorRef{ID: "pqcscope/not-assessed/" + string(e.Reason)},
		}
		if e.Reason == coverage.DetectorDisabled || e.Reason == coverage.ParseError {
			n.Level = "warning"
		}
		if e.Path != "" {
			loc := location{PhysicalLocation: physicalLocation{
				ArtifactLocation: artifactLocation{URI: path.Join(meta.BaseDir, e.Path)},
			}}
			if e.Line > 0 {
				loc.PhysicalLocation.Region = region{StartLine: e.Line}
			}
			n.Locations = []location{loc}
		}
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, n)
	}
	return []invocation{inv}
}

func runProperties(meta Meta) map[string]any {
	if len(meta.NotAssessed) == 0 {
		return nil
	}
	return map[string]any{"notAssessed": meta.NotAssessed}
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
	Tool        tool           `json:"tool"`
	Invocations []invocation   `json:"invocations,omitempty"`
	Results     []sarifResult  `json:"results"`
	Properties  map[string]any `json:"properties,omitempty"`
}

type invocation struct {
	ExecutionSuccessful        bool           `json:"executionSuccessful"`
	ToolExecutionNotifications []notification `json:"toolExecutionNotifications,omitempty"`
}

type notification struct {
	Level      string         `json:"level"`
	Message    text           `json:"message"`
	Descriptor *descriptorRef `json:"descriptor,omitempty"`
	Locations  []location     `json:"locations,omitempty"`
}

type descriptorRef struct {
	ID string `json:"id"`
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

// Optional text objects use omitzero, not omitempty: omitempty never drops a
// struct, and the SARIF schema requires "text" in fullDescription and help, so
// an empty object makes the file invalid.
type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription text           `json:"shortDescription"`
	FullDescription  text           `json:"fullDescription,omitzero"`
	Help             text           `json:"help,omitzero"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   text       `json:"message"`
	Locations []location `json:"locations,omitempty"`
	// PartialFingerprints carries the stable finding ID under
	// finding.SARIFFingerprintKey. It lets code scanning, and later the
	// ratchet and waivers, recognise the same finding across runs.
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	// BaselineState is "new" or "unchanged" when the scan ran with
	// --baseline (SARIF 2.1.0 section 3.27.24), and absent otherwise.
	BaselineState string `json:"baselineState,omitempty"`
	// Suppressions marks a finding accepted by a waiver file (SARIF 2.1.0
	// section 3.27.23): kind "external", status "accepted", with the reason.
	Suppressions []suppression `json:"suppressions,omitempty"`
	// Properties carries per-result algorithm, verdict and category when a
	// detector classifies a specific algorithm.
	Properties map[string]any `json:"properties,omitempty"`
}

type suppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status,omitempty"`
	Justification string `json:"justification,omitempty"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           region           `json:"region,omitzero"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

type region struct {
	StartLine   int  `json:"startLine,omitempty"`
	StartColumn int  `json:"startColumn,omitempty"`
	Snippet     text `json:"snippet,omitzero"`
}

type text struct {
	Text string `json:"text,omitempty"`
}
