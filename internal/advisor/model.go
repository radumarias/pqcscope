// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package advisor

import (
	"context"
	"fmt"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/model"
)

// PromptVersion of ModelAdvisor. Bump it whenever buildState or the field
// specs change.
const PromptVersion = "advisor-v1"

// ModelAdvisor adapts any typed-extraction model.Backend to Advisor. The
// prompt is extractive: the verdict is selected verbatim from a list written
// into the state and evidence must be copied from the snippet, so every
// answer can be checked against the text that was sent.
type ModelAdvisor struct {
	Backend model.Backend
}

// ID implements Advisor.
func (m ModelAdvisor) ID() string { return m.Backend.ID() }

// PromptVersion implements Advisor.
func (m ModelAdvisor) PromptVersion() string { return PromptVersion }

const snippetMarker = "SNIPPET:\n"

func buildState(r Request) (string, int) {
	var b strings.Builder
	fmt.Fprintf(&b, "A deterministic cryptography scanner flagged the snippet below.\n")
	fmt.Fprintf(&b, "Rule: %s\nAlgorithm: %s\nCategory: %s\nScanner confidence: %.2f\nScanner message: %s\n",
		r.RuleID, r.Algorithm, r.Category, r.Confidence, r.Message)
	b.WriteString("Known false-positive pattern: a classical name inside a hybrid post-quantum group (X25519 inside X25519MLKEM768) is not classical-only use.\n")
	b.WriteString("Possible verdicts: likely-real | likely-false-positive | unsure\n")
	b.WriteString(snippetMarker)
	start := b.Len()
	b.WriteString(r.Snippet)
	b.WriteString("\n")
	return b.String(), start
}

var fields = map[string]model.FieldSpec{
	"verdict":  {Type: "text", Instructions: "Copy exactly one of the possible verdicts: is the flagged use of the algorithm real?"},
	"evidence": {Type: "list", Items: "text", Instructions: "Exact fragments of the SNIPPET that support the verdict."},
}

// Advise implements Advisor.
func (m ModelAdvisor) Advise(ctx context.Context, r Request) (Advice, error) {
	state, snipStart := buildState(r)
	resp, err := m.Backend.Extract(ctx, model.Request{State: state, Fields: fields})
	if err != nil {
		return Advice{}, err
	}
	v, ok := resp.Answers["verdict"]
	if !ok {
		return Advice{}, fmt.Errorf("no verdict field in response")
	}
	verdict, ok := v.Text()
	if !ok {
		return Advice{Verdict: Unsure, Confidence: 1 - v.PNull, Rationale: "model returned no verdict"}, nil
	}
	verdict = strings.TrimSpace(verdict)
	if len(v.Span) == 2 {
		if _, _, err := model.VerifySpan(state, v.Span, verdict); err != nil {
			return Advice{}, fmt.Errorf("verdict span: %w", err)
		}
	}
	adv := Advice{Verdict: verdict, Confidence: v.Confidence}
	ev := resp.Answers["evidence"]
	items := ev.List()
	var quoted []string
	for i, text := range items {
		if i >= len(ev.Spans) {
			return Advice{}, fmt.Errorf("evidence %q has no span", text)
		}
		bs, be, err := model.VerifySpan(state, ev.Spans[i], text)
		if err != nil {
			return Advice{}, fmt.Errorf("evidence: %w", err)
		}
		if bs < snipStart || be > snipStart+len(r.Snippet) {
			return Advice{}, fmt.Errorf("evidence %q is outside the snippet", text)
		}
		adv.Evidence = append(adv.Evidence, finding.Evidence{Start: bs - snipStart, End: be - snipStart, Text: text})
		quoted = append(quoted, fmt.Sprintf("%q", text))
	}
	adv.Rationale = fmt.Sprintf("%s selected %s", resp.Model, verdict)
	if resp.Model == "" {
		adv.Rationale = fmt.Sprintf("%s selected %s", m.ID(), verdict)
	}
	if len(quoted) > 0 {
		adv.Rationale += " citing " + strings.Join(quoted, ", ")
	}
	return adv, nil
}
