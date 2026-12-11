// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package text

import (
	"fmt"
	"sort"
	"strings"

	"github.com/radumarias/pqcscope/internal/coverage"
	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/severity"
)

var priorityOrder = map[string]int{
	"ecdsa-p256":     0, // ECDSA P-256: Chrome stops trusting CA keys using it from 2027-03-15
	"hndl":           0,
	"key-exchange":   0,
	"signatures":     1,
	"signature":      1,
	"toolchain":      2,
	"classical":      3,
	"classical-weak": 3,
	"inventory":      4,
}

// Render writes a human-readable prioritized finding list.
func Render(findings []finding.Finding) []byte {
	return RenderReport(findings, nil)
}

// RenderReport is Render followed by a "Not assessed" section listing what
// the scan could not cover. With no entries it is the same as Render.
func RenderReport(findings []finding.Finding, notAssessed []coverage.Entry) []byte {
	out := renderFindings(findings)
	if len(notAssessed) == 0 {
		return out
	}
	var b strings.Builder
	b.Write(out)
	if len(findings) == 0 {
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "Not assessed (%d), what this scan could not cover:\n", len(notAssessed))
	for _, e := range notAssessed {
		fmt.Fprintf(&b, "- %s\n", coverage.Summary(e))
	}
	return []byte(b.String())
}

func renderFindings(findings []finding.Finding) []byte {
	var b strings.Builder
	if len(findings) == 0 {
		b.WriteString("pqcscope: no findings\n")
		return []byte(b.String())
	}

	sorted := append([]finding.Finding(nil), findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		pi, pj := priorityRank(sorted[i].Priority), priorityRank(sorted[j].Priority)
		if pi != pj {
			return pi < pj
		}
		si, _ := severity.Parse(sorted[i].Severity)
		sj, _ := severity.Parse(sorted[j].Severity)
		if si != sj {
			return si > sj
		}
		if sorted[i].File != sorted[j].File {
			return sorted[i].File < sorted[j].File
		}
		return sorted[i].Line < sorted[j].Line
	})

	baselineNote := ""
	newCount, withBaseline := 0, false
	for _, f := range sorted {
		if f.BaselineState != "" {
			withBaseline = true
		}
		if f.BaselineState == finding.BaselineNew {
			newCount++
		}
	}
	if withBaseline {
		baselineNote = fmt.Sprintf(" (%d new, %d in the baseline)", newCount, len(sorted)-newCount)
	}
	waivedNote := ""
	waived := 0
	for _, f := range sorted {
		if f.Waived {
			waived++
		}
	}
	if waived > 0 {
		waivedNote = fmt.Sprintf(" (%d waived)", waived)
	}
	fmt.Fprintf(&b, "pqcscope: %d finding(s)%s%s, HNDL key exchange ranked above signatures\n\n", len(sorted), baselineNote, waivedNote)
	for i, f := range sorted {
		title := f.Title
		if title == "" {
			title = f.RuleID
		}
		if f.Algorithm != "" {
			if f.API != "" {
				title = fmt.Sprintf("%s via %s", f.Algorithm, f.API)
			} else {
				title = f.Algorithm
			}
		}
		fmt.Fprintf(&b, "%d. [%s] %s\n", i+1, strings.ToUpper(f.Severity), title)
		fmt.Fprintf(&b, "   %s:%d\n", f.File, f.Line)
		if f.ID != "" {
			fmt.Fprintf(&b, "   id: %s\n", f.ID)
		}
		switch f.BaselineState {
		case finding.BaselineUnchanged:
			b.WriteString("   baseline: unchanged (already in the baseline; does not trip --fail-on)\n")
		case finding.BaselineNew:
			b.WriteString("   baseline: new\n")
		}
		if f.Waived {
			until := ""
			if f.WaiverExpires != "" {
				until = " until " + f.WaiverExpires
			}
			fmt.Fprintf(&b, "   waived%s: %s (does not trip --fail-on)\n", until, collapseSpace(f.WaiverReason))
		}
		if !f.IsProduct() {
			fmt.Fprintf(&b, "   path class: %s (does not trip --fail-on unless --fail-on-include-nonproduct)\n", f.PathClass)
		}
		if f.Verdict != "" {
			if f.Category != "" && f.Category != f.Verdict {
				fmt.Fprintf(&b, "   verdict: %s (%s)\n", f.Verdict, f.Category)
			} else {
				fmt.Fprintf(&b, "   verdict: %s\n", f.Verdict)
			}
		}
		if f.Snippet != "" {
			fmt.Fprintf(&b, "   %s\n", f.Snippet)
		}
		if f.Message != "" {
			fmt.Fprintf(&b, "   %s\n", collapseSpace(f.Message))
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "   remediation: %s\n", f.Remediation)
		}
		if len(f.Citations) > 0 {
			fmt.Fprintf(&b, "   citations: %s\n", strings.Join(f.Citations, ", "))
		}
		b.WriteString("\n")
	}
	return []byte(b.String())
}

func priorityRank(p string) int {
	if n, ok := priorityOrder[strings.ToLower(strings.TrimSpace(p))]; ok {
		return n
	}
	return 9
}

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
