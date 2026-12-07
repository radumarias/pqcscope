// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package advisor is the optional second pass over ambiguous findings.
//
// EXPERIMENTAL and OFF BY DEFAULT. After every deterministic detector has
// finished and the result set, severities, fingerprints and --fail-on
// outcome are final, Run sends only findings whose deterministic Confidence
// is below a threshold to an Advisor and attaches what it says as an
// annotation (finding.Advisory). An advisory never adds, removes or changes
// a finding, a severity, a CBOM component or the exit code.
//
// The Advisor interface is provider-agnostic: the core never imports a
// provider. ModelAdvisor adapts any model.Backend (Cloudflare Workers AI
// Clairic, an OpenAI-compatible local model server, a test fake). Swapping
// models changes only the annotations, which are namespaced and cached by
// model id + prompt version + finding fingerprint.
package advisor

import (
	"context"
	"fmt"
	"time"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/report/schema"
)

// Verdicts an advisor may return.
const (
	LikelyReal          = "likely-real"
	LikelyFalsePositive = "likely-false-positive"
	Unsure              = "unsure"
)

// Span locates an ambiguous finding in its source. Byte offsets are
// optional (zero when the detector reports only line and column).
type Span struct {
	File        string
	StartLine   int
	StartColumn int
	EndLine     int
	EndColumn   int
	StartByte   int
	EndByte     int
}

// Request is one ambiguous finding.
type Request struct {
	Fingerprint string
	RuleID      string
	Span        Span
	Confidence  float64 // the detector's deterministic confidence
	Snippet     string  // the source or log text at Span
	Algorithm   string
	Category    string
	Message     string
}

// Advice is an advisor's answer. Evidence offsets are byte offsets into
// Request.Snippet; Run verifies each one against the snippet.
type Advice struct {
	Verdict    string
	Confidence float64
	Rationale  string
	Evidence   []finding.Evidence
}

// Advisor is the provider-agnostic second-pass interface.
type Advisor interface {
	// ID is the model or backend id, e.g. "@cf/cloudflare/clairic".
	ID() string
	// PromptVersion changes whenever the prompt or field schema changes, so
	// cached advisories from an older prompt are not reused.
	PromptVersion() string
	Advise(ctx context.Context, req Request) (Advice, error)
}

// Options configure Run.
type Options struct {
	Threshold   float64       // only findings with 0 < Confidence < Threshold are sent (default 0.6)
	Timeout     time.Duration // bound on the whole pass (default 30s)
	MaxFindings int           // cap on findings sent per run (default 200)
	Cache       Cache         // optional; default in-memory
	Warn        func(string)
}

// DefaultThreshold is the default --advisor-threshold.
const DefaultThreshold = 0.6

// Ambiguous reports whether f qualifies for the advisor pass.
func Ambiguous(f finding.Finding, threshold float64) bool {
	return f.Confidence > 0 && f.Confidence < threshold
}

// Run annotates ambiguous findings. findings is read-only: the returned map
// (keyed by finding.Fingerprint) is the only output. Provider errors,
// timeouts and invalid answers are warnings, never scan failures.
func Run(ctx context.Context, adv Advisor, findings []finding.Finding, opt Options) map[string]finding.Advisory {
	if opt.Threshold <= 0 {
		opt.Threshold = DefaultThreshold
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 30 * time.Second
	}
	if opt.MaxFindings <= 0 {
		opt.MaxFindings = 200
	}
	if opt.Cache == nil {
		opt.Cache = NewMemoryCache()
	}
	warn := opt.Warn
	if warn == nil {
		warn = func(string) {}
	}
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()

	out := map[string]finding.Advisory{}
	sent := 0
	for _, f := range findings {
		if !Ambiguous(f, opt.Threshold) {
			continue
		}
		fp := finding.Fingerprint(f)
		if _, done := out[fp]; done {
			continue
		}
		key := CacheKey(adv.ID(), adv.PromptVersion(), fp)
		if a, ok := opt.Cache.Get(key); ok {
			a.Cached = true
			out[fp] = a
			continue
		}
		if sent >= opt.MaxFindings {
			warn(fmt.Sprintf("advisor: stopped after %d findings (cap)", opt.MaxFindings))
			break
		}
		if ctx.Err() != nil {
			warn("advisor: timeout reached; remaining ambiguous findings have no advisory")
			break
		}
		sent++
		req := Request{
			Fingerprint: fp, RuleID: f.RuleID, Confidence: f.Confidence, Snippet: f.Snippet,
			Algorithm: f.Algorithm, Category: f.Category, Message: f.Message,
			Span: Span{File: f.File, StartLine: f.Line, StartColumn: f.Column, EndLine: f.Line},
		}
		advice, err := adv.Advise(ctx, req)
		if err != nil {
			warn(fmt.Sprintf("advisor %s: %s:%d: %v", adv.ID(), f.File, f.Line, err))
			continue
		}
		a, err := accept(f, fp, adv, advice)
		if err != nil {
			warn(fmt.Sprintf("advisor %s: %s:%d: advisory rejected: %v", adv.ID(), f.File, f.Line, err))
			continue
		}
		opt.Cache.Put(key, a)
		out[fp] = a
	}
	return out
}

// accept verifies evidence spans against the snippet and validates the
// annotation with the same schema gate as every other result.
func accept(f finding.Finding, fp string, adv Advisor, advice Advice) (finding.Advisory, error) {
	for _, e := range advice.Evidence {
		if e.Start < 0 || e.End > len(f.Snippet) || e.Start >= e.End || f.Snippet[e.Start:e.End] != e.Text {
			return finding.Advisory{}, fmt.Errorf("evidence span [%d,%d) %q is not in the snippet", e.Start, e.End, e.Text)
		}
	}
	a := finding.Advisory{
		Fingerprint: fp, Verdict: advice.Verdict, Confidence: advice.Confidence, Rationale: advice.Rationale,
		Evidence: advice.Evidence, Model: adv.ID(), PromptVersion: adv.PromptVersion(),
	}
	if err := schema.ValidateFindings([]finding.Finding{f}, map[string]finding.Advisory{fp: a}); err != nil {
		return finding.Advisory{}, err
	}
	return a, nil
}
