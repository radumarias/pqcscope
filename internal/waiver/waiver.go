// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package waiver reads a waiver file and accepts known findings by their
// stable finding ID. A waived finding is still reported, marked as waived with
// its reason, but does not trip --fail-on.
package waiver

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope/internal/finding"
)

// DateLayout is the layout of the optional expires field.
const DateLayout = "2006-01-02"

// Waiver accepts one finding by its stable ID.
type Waiver struct {
	// ID is the stable finding ID (16 hex digits), as in SARIF
	// partialFingerprints["pqcscopeFindingId/v1"].
	ID string `yaml:"id"`
	// Reason says why the finding is accepted. Required.
	Reason string `yaml:"reason"`
	// Expires is the last day (YYYY-MM-DD, UTC) the waiver applies. Empty
	// means it does not expire.
	Expires string `yaml:"expires,omitempty"`
}

// File is the waiver file document.
type File struct {
	Waivers []Waiver `yaml:"waivers"`
}

var idRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

// Load reads and validates a waiver file.
func Load(path string) ([]Waiver, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ws, err := Parse(body)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ws, nil
}

// Parse decodes and validates a waiver document. Every waiver needs an id of
// 16 lowercase hex digits and a non-empty reason; expires, when set, is a
// YYYY-MM-DD date. An ID may appear only once. Unknown keys are rejected, so
// a typo such as "expire:" does not silently make a waiver permanent.
func Parse(body []byte) ([]Waiver, error) {
	var doc File
	dec := yaml.NewDecoder(bytes.NewReader(body))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	seen := map[string]bool{}
	for i := range doc.Waivers {
		w := &doc.Waivers[i]
		w.ID = strings.TrimSpace(w.ID)
		w.Reason = strings.TrimSpace(w.Reason)
		w.Expires = strings.TrimSpace(w.Expires)
		where := fmt.Sprintf("waiver %d", i+1)
		if w.ID != "" {
			where = fmt.Sprintf("waiver %d (%s)", i+1, w.ID)
		}
		if !idRe.MatchString(w.ID) {
			return nil, fmt.Errorf("%s: id must be a finding ID of 16 lowercase hex digits", where)
		}
		if seen[w.ID] {
			return nil, fmt.Errorf("%s: id is waived twice", where)
		}
		seen[w.ID] = true
		if w.Reason == "" {
			return nil, fmt.Errorf("%s: reason is required", where)
		}
		if w.Expires != "" {
			if _, err := time.Parse(DateLayout, w.Expires); err != nil {
				return nil, fmt.Errorf("%s: expires %q is not a YYYY-MM-DD date", where, w.Expires)
			}
		}
	}
	return doc.Waivers, nil
}

// Expired reports whether w no longer applies at now. A waiver applies through
// the whole of its expires day in UTC.
func (w Waiver) Expired(now time.Time) bool {
	if w.Expires == "" {
		return false
	}
	day, err := time.Parse(DateLayout, w.Expires)
	if err != nil {
		return true
	}
	return !now.UTC().Before(day.AddDate(0, 0, 1))
}

// Result says what Apply did.
type Result struct {
	// Waived is the number of findings marked as waived.
	Waived int
	// Expired lists waivers that matched a finding but have expired; those
	// findings are not waived.
	Expired []Waiver
	// Unused lists active waivers that matched no finding (the finding was
	// fixed, or its ID changed).
	Unused []Waiver
}

// Apply marks every finding whose ID has an active waiver as waived, in place.
func Apply(findings []finding.Finding, waivers []Waiver, now time.Time) Result {
	byID := make(map[string]Waiver, len(waivers))
	for _, w := range waivers {
		byID[w.ID] = w
	}
	used := map[string]bool{}
	var res Result
	expiredSeen := map[string]bool{}
	for i := range findings {
		w, ok := byID[findings[i].ID]
		if !ok || findings[i].ID == "" {
			continue
		}
		used[w.ID] = true
		if w.Expired(now) {
			if !expiredSeen[w.ID] {
				expiredSeen[w.ID] = true
				res.Expired = append(res.Expired, w)
			}
			continue
		}
		findings[i].Waived = true
		findings[i].WaiverReason = w.Reason
		findings[i].WaiverExpires = w.Expires
		res.Waived++
	}
	for _, w := range waivers {
		if !used[w.ID] && !w.Expired(now) {
			res.Unused = append(res.Unused, w)
		}
	}
	return res
}
