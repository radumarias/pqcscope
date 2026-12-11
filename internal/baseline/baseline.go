// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package baseline reads the stable finding IDs out of an earlier pqcscope
// report and marks the findings of a new scan as new or unchanged against it.
// It is what the pull-request ratchet (--baseline) is built on: scan the base
// ref, then let only findings the pull request introduces trip --fail-on.
package baseline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
)

// Set is the set of stable finding IDs in a baseline report.
type Set map[string]struct{}

// Has reports whether id is in the baseline.
func (s Set) Has(id string) bool {
	_, ok := s[id]
	return ok
}

// Load reads a baseline report from path. See Parse for the accepted formats.
func Load(path string) (Set, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read baseline: %w", err)
	}
	s, err := Parse(body)
	if err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	return s, nil
}

// Parse reads the finding IDs out of a pqcscope report in any of its formats:
// SARIF (results[].partialFingerprints["pqcscopeFindingId/v1"]), CycloneDX
// CBOM (component property pqcscope:finding-id) or text ("id:" lines).
//
// A report with no findings is a valid, empty baseline. A report that has
// findings but no IDs (written by a pqcscope release from before stable IDs,
// or with another ID scheme version) is an error: treating it as empty would
// make every finding look new.
func Parse(body []byte) (Set, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty file")
	}
	if trimmed[0] == '{' {
		return parseJSON(trimmed)
	}
	return parseText(string(trimmed))
}

func parseJSON(body []byte) (Set, error) {
	var doc struct {
		BOMFormat string `json:"bomFormat"`
		Runs      []struct {
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
		Components []struct {
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("not a SARIF or CycloneDX report: %w", err)
	}
	s := Set{}
	switch {
	case doc.BOMFormat == "CycloneDX":
		missing := 0
		for _, c := range doc.Components {
			found := false
			for _, p := range c.Properties {
				if p.Name == "pqcscope:finding-id" && p.Value != "" {
					s[p.Value] = struct{}{}
					found = true
				}
			}
			if !found {
				missing++
			}
		}
		if missing > 0 && len(s) == 0 {
			return nil, fmt.Errorf("%d CBOM component(s) but no pqcscope:finding-id property; regenerate the baseline with this pqcscope version", missing)
		}
	case doc.Runs != nil:
		missing := 0
		for _, r := range doc.Runs {
			for _, res := range r.Results {
				if id := res.PartialFingerprints[finding.SARIFFingerprintKey]; id != "" {
					s[id] = struct{}{}
				} else {
					missing++
				}
			}
		}
		if missing > 0 && len(s) == 0 {
			return nil, fmt.Errorf("%d SARIF result(s) but no partialFingerprints[%q]; regenerate the baseline with this pqcscope version", missing, finding.SARIFFingerprintKey)
		}
	default:
		return nil, fmt.Errorf("JSON is neither SARIF (runs) nor CycloneDX (bomFormat)")
	}
	return s, nil
}

var (
	textIDRe     = regexp.MustCompile(`(?m)^\s+id: ([0-9a-f]{16})\s*$`)
	textHeaderRe = regexp.MustCompile(`(?m)^pqcscope: (no findings|\d+ finding\(s\))`)
)

func parseText(body string) (Set, error) {
	if !textHeaderRe.MatchString(body) {
		return nil, fmt.Errorf("not a pqcscope report (want SARIF, CycloneDX CBOM or the text format)")
	}
	s := Set{}
	for _, m := range textIDRe.FindAllStringSubmatch(body, -1) {
		s[m[1]] = struct{}{}
	}
	if len(s) == 0 && !strings.Contains(body, "pqcscope: no findings") {
		return nil, fmt.Errorf("text report has findings but no id: lines; regenerate the baseline with this pqcscope version")
	}
	return s, nil
}

// Apply sets BaselineState on every finding: unchanged when its ID is in s,
// new otherwise (including a finding without an ID). It returns the number of
// new findings.
func Apply(findings []finding.Finding, s Set) int {
	n := 0
	for i := range findings {
		if findings[i].ID != "" && s.Has(findings[i].ID) {
			findings[i].BaselineState = finding.BaselineUnchanged
		} else {
			findings[i].BaselineState = finding.BaselineNew
			n++
		}
	}
	return n
}
