// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package model is the provider-agnostic boundary to optional model
// backends. Nothing in the scanner core imports a provider: the log
// pipeline's "clairic" classifier and the second-pass advisor depend only on
// the Backend interface below, and each provider (Cloudflare Workers AI
// Clairic, any OpenAI-compatible endpoint such as a local model server, or a
// test fake) is one implementation of it.
//
// EXPERIMENTAL and OFF BY DEFAULT. pqcscope is rule-based with no LLM in
// the default path; a backend is only constructed when the user passes an
// explicit flag, and credentials come only from the environment.
//
// The contract is typed extraction with spans: the caller sends a text
// "state" and typed fields; text answers carry character spans into the
// state, which callers MUST verify against the text they sent (VerifySpan)
// before using a value.
package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"unicode/utf8"
)

// FieldSpec is one typed field to extract (Clairic field schema subset).
type FieldSpec struct {
	Type         string   `json:"type"`            // text, number, date, list, estimate
	Items        string   `json:"items,omitempty"` // for list: text, number, date
	Instructions string   `json:"instructions,omitempty"`
	Min          *float64 `json:"min,omitempty"`
	Max          *float64 `json:"max,omitempty"`
	Step         *float64 `json:"step,omitempty"`
}

// Request is one extraction call.
type Request struct {
	State  string               `json:"state"`
	Fields map[string]FieldSpec `json:"fields"`
}

// Answer is one field's answer.
type Answer struct {
	Type       string          `json:"type"`
	Value      json.RawMessage `json:"value"`
	Span       []int           `json:"span,omitempty"`  // [start, end) character offsets for text answers
	Spans      [][]int         `json:"spans,omitempty"` // per list item
	Confidence float64         `json:"confidence"`
	PNull      float64         `json:"p_null"`
}

// Usage is the provider-reported cost basis.
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
	Passes       int `json:"passes"`
}

// Response is one extraction result.
type Response struct {
	Model     string            `json:"model"`
	Answers   map[string]Answer `json:"answers"`
	Truncated bool              `json:"truncated"`
	Usage     Usage             `json:"usage"`
}

// Backend is a typed-extraction model provider.
type Backend interface {
	// ID identifies the model for caching and annotations, e.g.
	// "@cf/cloudflare/clairic" or "openai-compat:llama3.1".
	ID() string
	Extract(ctx context.Context, req Request) (Response, error)
}

// Text returns a text answer's string value; ok is false for null.
func (a Answer) Text() (string, bool) {
	var s *string
	if json.Unmarshal(a.Value, &s) != nil || s == nil {
		return "", false
	}
	return *s, true
}

// List returns a list answer's string items.
func (a Answer) List() []string {
	var items []*string
	if json.Unmarshal(a.Value, &items) != nil {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, s := range items {
		if s == nil {
			out = append(out, "")
			continue
		}
		out = append(out, *s)
	}
	return out
}

// Number returns a numeric answer's value.
func (a Answer) Number() (float64, bool) {
	var f *float64
	if json.Unmarshal(a.Value, &f) != nil || f == nil {
		return 0, false
	}
	return *f, true
}

// VerifySpan checks that span [start,end) of state is exactly want and
// returns the byte offsets. Providers document "character offsets"; both
// rune and byte offsets are accepted, nothing else. A span that does not
// reproduce want verbatim is a hallucination and is rejected.
func VerifySpan(state string, span []int, want string) (int, int, error) {
	if len(span) != 2 || span[0] < 0 || span[1] <= span[0] {
		return 0, 0, fmt.Errorf("invalid span %v", span)
	}
	if bs, be, ok := runeToByte(state, span[0], span[1]); ok && state[bs:be] == want {
		return bs, be, nil
	}
	if span[1] <= len(state) && state[span[0]:span[1]] == want {
		return span[0], span[1], nil
	}
	return 0, 0, fmt.Errorf("span %v does not match %q in the input", span, want)
}

func runeToByte(s string, start, end int) (int, int, bool) {
	bs, be, i := -1, -1, 0
	for off := range s {
		if i == start {
			bs = off
		}
		if i == end {
			be = off
			break
		}
		i++
	}
	if i == end && be < 0 && utf8.RuneCountInString(s) == end {
		be = len(s)
	}
	return bs, be, bs >= 0 && be >= bs
}

// ErrBudget is returned once a Budgeted backend has spent its token budget.
var ErrBudget = errors.New("model token budget exhausted")

// Budgeted wraps a backend and refuses calls after MaxInputTokens input
// tokens (as reported by the provider) have been used. Zero means no limit.
type Budgeted struct {
	Backend
	MaxInputTokens int

	mu   sync.Mutex
	used int
}

// Extract forwards to the wrapped backend while budget remains.
func (b *Budgeted) Extract(ctx context.Context, req Request) (Response, error) {
	b.mu.Lock()
	if b.MaxInputTokens > 0 && b.used >= b.MaxInputTokens {
		b.mu.Unlock()
		return Response{}, ErrBudget
	}
	b.mu.Unlock()
	resp, err := b.Backend.Extract(ctx, req)
	b.mu.Lock()
	b.used += resp.Usage.InputTokens
	b.mu.Unlock()
	return resp, err
}

// Used returns the input tokens spent so far.
func (b *Budgeted) Used() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}
