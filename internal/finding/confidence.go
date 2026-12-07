// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
)

// Confidence levels assigned by ScoreConfidence. They are deterministic: the
// same finding always gets the same score.
const (
	ConfidenceHigh        = 0.9  // the algorithm name is literally at the reported location
	ConfidenceString      = 0.7  // the algorithm name is held in a string literal (config-style selection)
	ConfidenceIndirect    = 0.55 // the algorithm was resolved through a variable, constant or helper
	ConfidencePartial     = 0.5  // plain substring rule hit without algorithm classification
	ConfidenceHybridGroup = 0.4  // classical name appears inside a hybrid PQ group (X25519 in X25519MLKEM768)
)

var hybridMarkers = []string{"MLKEM", "KYBER", "SNTRUP", "FRODO", "HQC", "BIKE"}

// ScoreConfidence returns a deterministic confidence for f. It is only a
// hint for the optional advisor pass; it does not influence the result set.
func ScoreConfidence(f Finding) float64 {
	snip := strings.ToUpper(f.Snippet)
	compact := alnum(snip)
	if f.Category == "quantum-vulnerable" || f.Quantum == "vulnerable" {
		for _, m := range hybridMarkers {
			if strings.Contains(compact, m) {
				return ConfidenceHybridGroup
			}
		}
	}
	if f.Algorithm == "" && f.Verdict == "" {
		return ConfidencePartial
	}
	core := leadingToken(strings.ToUpper(f.Algorithm))
	if core == "" || f.Snippet == "" {
		return ConfidenceHigh
	}
	idx := strings.Index(snip, core)
	if idx < 0 && !strings.Contains(compact, core) {
		return ConfidenceIndirect
	}
	if idx > 0 {
		if q := snip[idx-1]; q == '"' || q == '\'' || q == '`' {
			return ConfidenceString
		}
	}
	return ConfidenceHigh
}

// Fingerprint is a stable identity for a finding, independent of confidence,
// advisories and output format: rule, location, algorithm and the
// whitespace-normalised snippet.
func Fingerprint(f Finding) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%d\x00%s\x00%s",
		f.RuleID, f.File, f.Line, f.Column, f.Algorithm, strings.Join(strings.Fields(f.Snippet), " "))))
	return hex.EncodeToString(h[:8])
}

func alnum(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// leadingToken returns the leading letter run of an algorithm name, e.g.
// RSA from RSA-2048 or SHA from SHA-1; for names that start with a digit
// (3DES) it returns the leading alphanumeric run.
func leadingToken(s string) string {
	end := 0
	for end < len(s) && (s[end] >= 'A' && s[end] <= 'Z' || s[end] >= '0' && s[end] <= '9' && end == 0) {
		end++
	}
	if end < len(s) && s[0] >= '0' && s[0] <= '9' {
		for end < len(s) && (s[end] >= 'A' && s[end] <= 'Z' || s[end] >= '0' && s[end] <= '9') {
			end++
		}
	}
	return s[:end]
}

// Advisory is an optional second-pass annotation on one finding. It is
// attached by fingerprint and is never allowed to change the finding.
type Advisory struct {
	Fingerprint   string
	Verdict       string // likely-real, likely-false-positive, unsure
	Confidence    float64
	Rationale     string
	Evidence      []Evidence
	Model         string // model or backend id, e.g. @cf/cloudflare/clairic
	PromptVersion string
	Cached        bool
}

// Evidence is a byte span inside the finding snippet that supports an
// advisory verdict. Text has been verified to equal Snippet[Start:End].
type Evidence struct {
	Start int
	End   int
	Text  string
}
