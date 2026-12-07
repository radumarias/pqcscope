// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package logscan

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/radumarias/pqcscope/internal/model"
	"github.com/radumarias/pqcscope/internal/report/schema"
)

// fakeClairic mimics the Workers AI REST endpoint. For every token in
// tokens found in the state it answers with a correct rune-offset span; for
// every entry in hallucinate it answers with a span that does not match.
type fakeClairic struct {
	mu          sync.Mutex
	tokens      []string
	hallucinate []string
	states      []string
	auth        []string
}

func (f *fakeClairic) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Model  string                     `json:"model"`
		State  string                     `json:"state"`
		Fields map[string]model.FieldSpec `json:"fields"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Model != "clairic" || !strings.HasSuffix(r.URL.Path, "/accounts/acct/ai/run/@cf/cloudflare/clairic") {
		http.Error(w, "bad request", 400)
		return
	}
	f.mu.Lock()
	f.states = append(f.states, req.State)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	f.mu.Unlock()
	var values []string
	var spans [][]int
	for _, tok := range f.tokens {
		if i := strings.Index(req.State, tok); i >= 0 {
			s := utf8.RuneCountInString(req.State[:i])
			values = append(values, tok)
			spans = append(spans, []int{s, s + utf8.RuneCountInString(tok)})
		}
	}
	for _, tok := range f.hallucinate {
		values = append(values, tok)
		spans = append(spans, []int{0, len(tok)}) // points at the timestamp, not the token
	}
	vraw, _ := json.Marshal(values)
	json.NewEncoder(w).Encode(map[string]any{
		"success": true, "errors": []any{},
		"result": map[string]any{
			"model":   "clairic-27b",
			"answers": map[string]any{TokensField: map[string]any{"type": "list", "value": json.RawMessage(vraw), "spans": spans, "confidence": 0.97}},
			"usage":   map[string]any{"input_tokens": 100, "passes": 1},
		},
	})
}

func clairicOpts(t *testing.T, fake *fakeClairic, batch int, warn *[]string) Options {
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	be := &model.Clairic{AccountID: "acct", Token: "test-token-not-real", BaseURL: srv.URL, Client: srv.Client()}
	return Options{
		Model: ModelOptions{Backend: be, BatchSize: batch},
		Warn:  func(s string) { *warn = append(*warn, s) },
	}
}

func TestClairicSpansVerifiedAndClassifiedDeterministically(t *testing.T) {
	var warns []string
	fake := &fakeClairic{tokens: []string{"rc4-md5", "sha1WithRSAEncryption", "nightly"}, hallucinate: []string{"RC4-SHA"}}
	fs := scanFixture(t, "unstructured.log", "clairic", clairicOpts(t, fake, 32, &warns))

	// Line 4 is handled by the regex backend and never sent; lines 1 and 3
	// are unstructured and crypto-looking; line 2 has no crypto hint.
	if len(fake.states) != 1 || strings.Contains(fake.states[0], "export finished") || strings.Contains(fake.states[0], "ECDHE") {
		t.Fatalf("sent states: %q", fake.states)
	}
	if fake.auth[0] != "Bearer test-token-not-real" {
		t.Fatalf("auth header not sent")
	}
	byAlg := map[string]int{}
	for _, f := range fs {
		if f.Source == SourceClairic {
			byAlg[f.Algorithm] = f.Line
			if f.Confidence != 0.5 || f.RuleID != "log-model-span" {
				t.Errorf("model finding: %+v", f)
			}
		} else if f.Line != 4 {
			t.Errorf("deterministic finding on unexpected line: %+v", f)
		}
	}
	if byAlg["RSA key transport"] != 1 || byAlg["RC4"] != 1 || byAlg["HMAC-MD5"] != 1 || byAlg["sha1WithRSAEncryption"] != 3 {
		t.Fatalf("model findings: %v\n%s", byAlg, dump(fs))
	}
	// "nightly" is a verified span but not a crypto token: dropped silently.
	// "RC4-SHA" is a hallucinated span: rejected with a warning.
	if len(warns) != 1 || !strings.Contains(warns[0], "span rejected") || !strings.Contains(warns[0], "RC4-SHA") {
		t.Fatalf("warnings: %q", warns)
	}
	if err := schema.ValidateFindings(fs, nil); err != nil {
		t.Fatal(err)
	}
}

func TestClairicBatching(t *testing.T) {
	var warns []string
	fake := &fakeClairic{tokens: []string{"rc4-md5"}}
	c, err := New("clairic", clairicOpts(t, fake, 2, &warns))
	if err != nil {
		t.Fatal(err)
	}
	var in strings.Builder
	for i := 0; i < 5; i++ {
		in.WriteString("worker agreed on rc4-md5 cipher with partner\n")
		in.WriteString("unrelated line\n")
	}
	agg := NewAggregator()
	if err := Stream(t.Context(), strings.NewReader(in.String()), "b.log", c, 0, agg); err != nil {
		t.Fatal(err)
	}
	// 5 candidate lines, batch size 2 -> 2 full batches + 1 flushed at EOF.
	if len(fake.states) != 3 || strings.Count(fake.states[0], "\n") != 2 || strings.Count(fake.states[2], "\n") != 1 {
		t.Fatalf("batches: %q", fake.states)
	}
	// The fake answers the first occurrence per batch; rc4-md5 classifies
	// as RSA key transport + RC4 + HMAC-MD5: 3 findings x 3 batches.
	if agg.Count() != 9 || len(agg.Findings()) != 3 {
		t.Fatalf("raw findings: %d", agg.Count())
	}
}

func TestClairicBudgetStopsCalls(t *testing.T) {
	var warns []string
	fake := &fakeClairic{tokens: []string{"rc4-md5"}}
	opts := clairicOpts(t, fake, 1, &warns)
	opts.Model.Backend = &model.Budgeted{Backend: opts.Model.Backend, MaxInputTokens: 150}
	c, _ := New("clairic", opts)
	agg := NewAggregator()
	in := strings.Repeat("partner cipher rc4-md5 agreed\n", 5)
	if err := Stream(t.Context(), strings.NewReader(in), "b.log", c, 0, agg); err != nil {
		t.Fatal(err)
	}
	if len(fake.states) != 2 || len(warns) != 1 || !strings.Contains(warns[0], "budget") {
		t.Fatalf("calls=%d warns=%q", len(fake.states), warns)
	}
}

func TestClairicNeedsBackend(t *testing.T) {
	if _, err := New("clairic", Options{}); err == nil {
		t.Fatal("clairic without a backend must fail")
	}
}
