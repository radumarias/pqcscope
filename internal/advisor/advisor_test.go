// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package advisor

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/model"
	"github.com/radumarias/pqcscope/internal/report/sarif"
	"github.com/radumarias/pqcscope/internal/report/schema"
)

// fakeBackend answers the advisor prompt: it selects verdict from the
// state's verdict list and cites evidence copied from the snippet. Knobs
// let tests inject invalid answers.
type fakeBackend struct {
	id        string
	verdict   string
	evidence  []string
	badSpan   bool
	calls     int
	sleep     time.Duration
	lastState string
}

func (f *fakeBackend) ID() string { return f.id }

func runeSpan(state, s string) []int {
	i := strings.LastIndex(state, s)
	if i < 0 {
		return []int{0, len(s)}
	}
	r := utf8.RuneCountInString(state[:i])
	return []int{r, r + utf8.RuneCountInString(s)}
}

func (f *fakeBackend) Extract(ctx context.Context, req model.Request) (model.Response, error) {
	f.calls++
	f.lastState = req.State
	if f.sleep > 0 {
		select {
		case <-time.After(f.sleep):
		case <-ctx.Done():
			return model.Response{}, ctx.Err()
		}
	}
	vraw, _ := json.Marshal(f.verdict)
	var vspan []int
	if i := strings.Index(req.State, f.verdict); i >= 0 {
		vspan = runeSpan(req.State[:strings.Index(req.State, "SNIPPET:")], f.verdict)
	}
	eraw, _ := json.Marshal(f.evidence)
	var espans [][]int
	for _, e := range f.evidence {
		sp := runeSpan(req.State, e)
		if f.badSpan {
			sp = []int{0, len(e)}
		}
		espans = append(espans, sp)
	}
	return model.Response{
		Model: f.id,
		Answers: map[string]model.Answer{
			"verdict":  {Type: "text", Value: vraw, Span: vspan, Confidence: 0.83},
			"evidence": {Type: "list", Value: eraw, Spans: espans, Confidence: 0.8},
		},
		Usage: model.Usage{InputTokens: 50, Passes: 2},
	}, nil
}

func sample() []finding.Finding {
	return []finding.Finding{
		{RuleID: "config-nginx-ssl-ecdh-curve", Title: "t", File: "nginx.conf", Line: 3, Column: 1, Severity: "high",
			Primitive: "key-agree", Quantum: "vulnerable", OID: "1.3.101.110", Algorithm: "X25519", Verdict: "broken",
			Category: "quantum-vulnerable", Snippet: "ssl_ecdh_curve X25519MLKEM768:X25519;", Confidence: finding.ConfidenceHybridGroup},
		{RuleID: "java-messagedigest", Title: "t", File: "A.java", Line: 9, Column: 5, Severity: "critical",
			Primitive: "hash", Quantum: "classical", OID: "1.3.14.3.2.26", Algorithm: "SHA-1", Verdict: "broken",
			Category: "classical-broken", Snippet: `MessageDigest.getInstance("SHA-1")`, Confidence: finding.ConfidenceString},
	}
}

func TestOnlyAmbiguousFindingsAreAnnotatedAndResultsUnchanged(t *testing.T) {
	fs := sample()
	before := append([]finding.Finding(nil), fs...)
	fb := &fakeBackend{id: "fake-a", verdict: LikelyFalsePositive, evidence: []string{"X25519MLKEM768"}}
	adv := Run(t.Context(), ModelAdvisor{Backend: fb}, fs, Options{})
	if fb.calls != 1 || len(adv) != 1 {
		t.Fatalf("calls=%d advisories=%d", fb.calls, len(adv))
	}
	if !reflect.DeepEqual(before, fs) {
		t.Fatal("advisor modified findings")
	}
	a := adv[finding.Fingerprint(fs[0])]
	if a.Verdict != LikelyFalsePositive || a.Model != "fake-a" || a.PromptVersion != PromptVersion ||
		len(a.Evidence) != 1 || fs[0].Snippet[a.Evidence[0].Start:a.Evidence[0].End] != "X25519MLKEM768" {
		t.Fatalf("advisory: %+v", a)
	}
	if !strings.Contains(fb.lastState, "Possible verdicts:") {
		t.Fatal("prompt must list verdicts")
	}
	// The annotated SARIF still validates and keeps the same results.
	doc, err := sarif.Render(sarif.Meta{Advisories: adv}, fs)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.ValidateSARIF(doc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), `"pqcscope.advisory"`) || !strings.Contains(string(doc), `"advisoryOnly": true`) {
		t.Fatal("SARIF lacks advisory property")
	}
}

func TestInvalidAdvicesRejected(t *testing.T) {
	fs := sample()[:1]
	cases := []struct {
		name string
		fb   *fakeBackend
	}{
		{"verdict not in vocabulary", &fakeBackend{id: "fake", verdict: "definitely-real"}},
		{"hallucinated evidence span", &fakeBackend{id: "fake", verdict: LikelyReal, evidence: []string{"X25519MLKEM768"}, badSpan: true}},
		{"evidence outside snippet", &fakeBackend{id: "fake", verdict: LikelyReal, evidence: []string{"Possible verdicts"}}},
	}
	for _, tc := range cases {
		var warns []string
		adv := Run(t.Context(), ModelAdvisor{Backend: tc.fb}, fs, Options{Warn: func(s string) { warns = append(warns, s) }})
		if len(adv) != 0 || len(warns) != 1 {
			t.Errorf("%s: advisories=%v warns=%q", tc.name, adv, warns)
		}
	}
}

func TestCacheAndModelSwapDoNotDrift(t *testing.T) {
	fs := sample()
	path := filepath.Join(t.TempDir(), "advisor-cache.json")
	fc, err := OpenFileCache(path)
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeBackend{id: "fake-a", verdict: LikelyFalsePositive, evidence: []string{"X25519MLKEM768"}}
	first := Run(t.Context(), ModelAdvisor{Backend: a}, fs, Options{Cache: fc})
	if err := fc.Save(); err != nil {
		t.Fatal(err)
	}
	fc2, _ := OpenFileCache(path)
	second := Run(t.Context(), ModelAdvisor{Backend: a}, fs, Options{Cache: fc2})
	fp := finding.Fingerprint(fs[0])
	if a.calls != 1 || !second[fp].Cached || second[fp].Verdict != first[fp].Verdict {
		t.Fatalf("cache: calls=%d %+v", a.calls, second[fp])
	}
	// Swapping the model only changes the annotation (new namespace), never findings.
	b := &fakeBackend{id: "fake-b", verdict: LikelyReal}
	before := append([]finding.Finding(nil), fs...)
	swapped := Run(t.Context(), ModelAdvisor{Backend: b}, fs, Options{Cache: fc2})
	if b.calls != 1 || swapped[fp].Model != "fake-b" || swapped[fp].Cached || !reflect.DeepEqual(before, fs) {
		t.Fatalf("swap: %+v", swapped[fp])
	}
	if CacheKey("fake-a", PromptVersion, fp) == CacheKey("fake-b", PromptVersion, fp) ||
		CacheKey("fake-a", "advisor-v1", fp) == CacheKey("fake-a", "advisor-v2", fp) {
		t.Fatal("cache keys must be namespaced by model and prompt version")
	}
}

func TestTimeoutBoundsThePass(t *testing.T) {
	fs := sample()
	fs[1].Confidence = 0.3
	var warns []string
	slow := &fakeBackend{id: "slow", verdict: LikelyReal, sleep: time.Second}
	start := time.Now()
	adv := Run(t.Context(), ModelAdvisor{Backend: slow}, fs, Options{Timeout: 50 * time.Millisecond, Warn: func(s string) { warns = append(warns, s) }})
	if time.Since(start) > 500*time.Millisecond || len(adv) != 0 || len(warns) == 0 {
		t.Fatalf("took %v adv=%v warns=%q", time.Since(start), adv, warns)
	}
}

func TestThreshold(t *testing.T) {
	fb := &fakeBackend{id: "fake", verdict: LikelyReal}
	Run(t.Context(), ModelAdvisor{Backend: fb}, sample(), Options{Threshold: 0.8})
	if fb.calls != 2 {
		t.Fatalf("threshold 0.8 should send both findings, sent %d", fb.calls)
	}
}
