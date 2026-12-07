// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package logscan is the optional log-parsing pipeline: it streams log input
// line by line through a swappable Classifier and turns the resulting tokens
// into ordinary findings, which flow into the same text, SARIF and
// CycloneDX 1.7 CBOM writers (and the same schema validation) as source
// findings.
//
// Pipeline:
//
//	Open(path|-|.gz) -> Stream (bufio, bounded line size, ctx-cancellable)
//	  -> Classifier.Classify(line) / Flush() -> Aggregator (dedup + counts)
//	  -> []finding.Finding -> report writers -> schema validation
//
// Backends are registered by name (Register) and selected with
// `pqcscope logs --classifier <name>`:
//
//   - "regex" (default): deterministic regex + small state machine for
//     structured logs (nginx/Apache/HAProxy TLS fields, OpenSSH sshd,
//     Java JSSE handshake debug, OpenSSL and Go TLS errors, JSON/logfmt).
//   - "coraza": SecLang rule engine (build tag `coraza` only).
//   - "clairic": optional, off by default, experimental. A hosted model
//     extracts candidate spans from unstructured lines; spans are verified
//     against the line and classified by the same deterministic tables.
//
// Classification of a token (cipher suite, group, SSH algorithm, ...) is
// always done by Classify in algos.go, never by a backend or a model.
package logscan

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/radumarias/pqcscope/internal/finding"
)

// Language is the language value of log findings.
const Language = "logs"

// Line is one log line handed to a classifier.
type Line struct {
	Source string // file path, or "-" / "stdin" for standard input
	Number int    // 1-based line number
	Text   string // line without the trailing newline; may be truncated to Options.MaxLineBytes
}

// Classifier is the swappable detection backend. A classifier instance is
// used for exactly one stream and called from one goroutine, so it may keep
// state between lines (multi-line handshakes, batches).
type Classifier interface {
	// Name is the registry name, e.g. "regex".
	Name() string
	// Classify inspects one line and returns findings for it (it may also
	// return findings for earlier buffered lines).
	Classify(ctx context.Context, line Line) ([]finding.Finding, error)
	// Flush is called once at end of stream so stateful or batching
	// backends can emit what they still hold.
	Flush(ctx context.Context) ([]finding.Finding, error)
}

// Options configures a classifier instance.
type Options struct {
	// MaxLineBytes caps one line; longer lines are truncated (the remainder
	// is skipped) so memory stays bounded. Default DefaultMaxLineBytes.
	MaxLineBytes int
	// Model holds settings for model-backed backends (clairic). Ignored by
	// deterministic backends.
	Model ModelOptions
	// Warn receives non-fatal warnings (dropped spans, rejected results).
	Warn func(string)
}

// Factory builds a classifier for one stream.
type Factory func(Options) (Classifier, error)

// Backend describes a registered classifier.
type Backend struct {
	Name         string
	Description  string
	Experimental bool // printed in --help; experimental backends are never the default
	Factory      Factory
}

// DefaultClassifier is used when --classifier is not given.
const DefaultClassifier = "regex"

var (
	regMu    sync.RWMutex
	registry = map[string]Backend{}
)

// Register adds a backend. It panics on duplicate names (registration
// happens in init functions).
func Register(b Backend) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := registry[b.Name]; dup {
		panic("logscan: duplicate classifier " + b.Name)
	}
	registry[b.Name] = b
}

// Backends lists registered backends sorted by name.
func Backends() []Backend {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Backend, 0, len(registry))
	for _, b := range registry {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// New builds the named classifier.
func New(name string, opts Options) (Classifier, error) {
	if name == "" {
		name = DefaultClassifier
	}
	regMu.RLock()
	b, ok := registry[name]
	regMu.RUnlock()
	if !ok {
		var names []string
		for _, b := range Backends() {
			names = append(names, b.Name)
		}
		return nil, fmt.Errorf("unknown log classifier %q (available: %v)", name, names)
	}
	if opts.MaxLineBytes <= 0 {
		opts.MaxLineBytes = DefaultMaxLineBytes
	}
	if opts.Warn == nil {
		opts.Warn = func(string) {}
	}
	return b.Factory(opts)
}
