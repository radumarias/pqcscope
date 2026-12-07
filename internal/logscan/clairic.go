// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package logscan

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/model"
	"github.com/radumarias/pqcscope/internal/report/schema"
)

// SourceClairic tags findings whose token span came from a model.
const SourceClairic = "clairic"

func init() {
	Register(Backend{
		Name:         "clairic",
		Description:  "EXPERIMENTAL, opt-in: regex first, then a model (Clairic by default, or any OpenAI-compatible endpoint) extracts candidate spans from unstructured lines; spans are verified and classified by pqcscope's own tables; findings are tagged source=clairic and excluded from --fail-on by default. Sends log lines off the machine.",
		Experimental: true,
		Factory: func(o Options) (Classifier, error) {
			if o.Model.Backend == nil {
				return nil, errors.New("clairic classifier needs a model backend (pass --model-backend and set its environment variables)")
			}
			if o.Model.BatchSize <= 0 {
				o.Model.BatchSize = 32
			}
			if o.Model.BatchBytes <= 0 {
				o.Model.BatchBytes = 16 << 10
			}
			return &modelClassifier{opts: o, regex: &regexClassifier{opts: o}}, nil
		},
	})
}

// cryptoHint pre-filters lines worth sending: anything else never leaves
// the machine.
var cryptoHint = regexp.MustCompile(`(?i)tls|ssl|cipher|ssh|kex|rsa|ecdsa|ecdh|dhe|x25519|curve|aes|3des|rc4|sha-?1|md5|handshake|x509|cert|crypto|sig(?:alg|nature)|kyber|mlkem`)

// TokensField is the typed field requested from the model.
const TokensField = "crypto_tokens"

var tokensSpec = model.FieldSpec{
	Type:  "list",
	Items: "text",
	Instructions: "Every cryptographic algorithm name, TLS cipher suite, TLS or SSH key-exchange group, " +
		"signature algorithm, SSH host key or cipher name that appears in the log lines. Copy each exactly as written, one per item.",
}

type modelClassifier struct {
	opts    Options
	regex   *regexClassifier
	pending []Line
	bytes   int
	stopped bool
}

func (m *modelClassifier) Name() string { return "clairic" }

func (m *modelClassifier) Classify(ctx context.Context, line Line) ([]finding.Finding, error) {
	out, err := m.regex.Classify(ctx, line)
	if err != nil {
		return nil, err
	}
	// Only unstructured lines the deterministic rules could not read, and
	// that look crypto-related at all, are sent.
	if len(out) > 0 || m.stopped || !cryptoHint.MatchString(line.Text) {
		return out, nil
	}
	m.pending = append(m.pending, line)
	m.bytes += len(line.Text) + 1
	if len(m.pending) >= m.opts.Model.BatchSize || m.bytes >= m.opts.Model.BatchBytes {
		more, err := m.flushBatch(ctx)
		return append(out, more...), err
	}
	return out, nil
}

func (m *modelClassifier) Flush(ctx context.Context) ([]finding.Finding, error) {
	return m.flushBatch(ctx)
}

// flushBatch sends the pending lines as one state and verifies every span.
func (m *modelClassifier) flushBatch(ctx context.Context) ([]finding.Finding, error) {
	if len(m.pending) == 0 {
		return nil, nil
	}
	lines := m.pending
	m.pending, m.bytes = nil, 0

	var sb strings.Builder
	starts := make([]int, len(lines))
	for i, l := range lines {
		starts[i] = sb.Len()
		sb.WriteString(l.Text)
		sb.WriteByte('\n')
	}
	state := sb.String()
	resp, err := m.opts.Model.Backend.Extract(ctx, model.Request{State: state, Fields: map[string]model.FieldSpec{TokensField: tokensSpec}})
	if err != nil {
		if errors.Is(err, model.ErrBudget) {
			m.stopped = true
			m.opts.Warn("model token budget exhausted; remaining lines use the deterministic regex backend only")
			return nil, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// A provider failure never fails the scan: deterministic results stand.
		m.opts.Warn(fmt.Sprintf("model backend %s failed for %d line(s): %v", m.opts.Model.Backend.ID(), len(lines), err))
		return nil, nil
	}
	ans, ok := resp.Answers[TokensField]
	if !ok {
		return nil, nil
	}
	items := ans.List()
	modelID := resp.Model
	if modelID == "" {
		modelID = m.opts.Model.Backend.ID()
	}
	var out []finding.Finding
	seen := map[string]bool{}
	for i, tok := range items {
		if i >= len(ans.Spans) {
			m.opts.Warn(fmt.Sprintf("model returned %q without a span; dropped", tok))
			continue
		}
		bs, be, err := model.VerifySpan(state, ans.Spans[i], tok)
		if err != nil || strings.Contains(state[bs:be], "\n") {
			m.opts.Warn(fmt.Sprintf("model span rejected (not verbatim in the input): %v", err))
			continue
		}
		li := lineIndex(starts, bs)
		line := lines[li]
		classes := Classify(KindAny, tok)
		if len(classes) == 0 {
			continue // not a token pqcscope can classify deterministically
		}
		for _, c := range classes {
			f, ok := Build(line, RuleTLSCipher, "", c)
			if !ok {
				continue
			}
			f.RuleID = "log-model-span"
			f.Title = "Quantum-vulnerable or weak algorithm in unstructured log line (model-extracted span)"
			f.API = fmt.Sprintf("model-extracted span %q at col %d (%s)", tok, bs-starts[li]+1, modelID)
			f.Column = bs - starts[li] + 1
			f.Source = SourceClairic
			f.Confidence = finding.ConfidencePartial
			k := fmt.Sprintf("%d\x00%s", line.Number, f.Algorithm)
			if seen[k] {
				continue
			}
			seen[k] = true
			// Same gate as every non-deterministic result: finding invariants
			// plus CycloneDX 1.7 and SARIF 2.1.0 schema validation.
			if err := schema.ValidateFindings([]finding.Finding{f}, nil); err != nil {
				m.opts.Warn(fmt.Sprintf("model-derived finding rejected by validation: %v", err))
				continue
			}
			out = append(out, f)
		}
	}
	return out, nil
}

func lineIndex(starts []int, off int) int {
	i := 0
	for j, s := range starts {
		if s <= off {
			i = j
		}
	}
	return i
}

func init() {
	ruleTitles["log-model-span"] = "Quantum-vulnerable or weak algorithm in unstructured log line (model-extracted span)"
}
