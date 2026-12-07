// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package logscan

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
)

// DefaultMaxLineBytes is the default per-line cap (1 MiB).
const DefaultMaxLineBytes = 1 << 20

// Open opens a log input: "-" is standard input, and gzip input (by magic
// bytes, whatever the extension) is decompressed transparently.
func Open(path string, stdin io.Reader) (io.ReadCloser, error) {
	var rc io.ReadCloser
	if path == "-" {
		rc = io.NopCloser(stdin)
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		rc = f
	}
	br := bufio.NewReaderSize(rc, 64<<10)
	magic, _ := br.Peek(2)
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			rc.Close()
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return struct {
			io.Reader
			io.Closer
		}{zr, closers{zr, rc}}, nil
	}
	return struct {
		io.Reader
		io.Closer
	}{br, rc}, nil
}

type closers []io.Closer

func (c closers) Close() error {
	var errs []error
	for _, x := range c {
		errs = append(errs, x.Close())
	}
	return errors.Join(errs...)
}

// Lines reads r line by line and calls fn for each. Memory is bounded by
// maxLine: longer lines are truncated and the rest of the line is skipped.
// CRLF endings are trimmed. It stops on ctx cancellation or the first error
// from fn.
func Lines(ctx context.Context, r io.Reader, maxLine int, fn func(n int, text string) error) error {
	if maxLine <= 0 {
		maxLine = DefaultMaxLineBytes
	}
	br := bufio.NewReaderSize(r, 64<<10)
	buf := make([]byte, 0, 4096)
	n := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		buf = buf[:0]
		truncated := false
		var readErr error
		for {
			chunk, err := br.ReadSlice('\n')
			if !truncated {
				room := maxLine - len(buf)
				if len(chunk) > room {
					buf = append(buf, chunk[:room]...)
					truncated = true
				} else {
					buf = append(buf, chunk...)
				}
			}
			if err == bufio.ErrBufferFull {
				continue
			}
			readErr = err
			break
		}
		if len(buf) == 0 && readErr != nil {
			if readErr == io.EOF {
				return nil
			}
			return readErr
		}
		n++
		line := bytes.TrimRight(buf, "\r\n")
		if err := fn(n, string(line)); err != nil {
			return err
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

// Stream runs one classifier over one input and adds its findings to agg.
func Stream(ctx context.Context, r io.Reader, source string, c Classifier, maxLine int, agg *Aggregator) error {
	err := Lines(ctx, r, maxLine, func(n int, text string) error {
		fs, err := c.Classify(ctx, Line{Source: source, Number: n, Text: text})
		if err != nil {
			return fmt.Errorf("%s:%d: %w", source, n, err)
		}
		agg.Add(fs...)
		return nil
	})
	if err != nil {
		return err
	}
	fs, err := c.Flush(ctx)
	if err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	agg.Add(fs...)
	return nil
}

// Aggregator deduplicates log findings so memory grows with the number of
// distinct (source, rule, algorithm, api) combinations, not with log size.
// The first occurrence keeps its line and snippet; later ones are counted.
type Aggregator struct {
	order  []string
	byKey  map[string]*finding.Finding
	counts map[string]int
}

// NewAggregator returns an empty aggregator.
func NewAggregator() *Aggregator {
	return &Aggregator{byKey: map[string]*finding.Finding{}, counts: map[string]int{}}
}

// Add records findings.
func (a *Aggregator) Add(fs ...finding.Finding) {
	for _, f := range fs {
		k := strings.Join([]string{f.File, f.RuleID, f.Algorithm, f.API, f.Source}, "\x00")
		if _, ok := a.byKey[k]; !ok {
			f := f
			a.byKey[k] = &f
			a.order = append(a.order, k)
		}
		a.counts[k]++
	}
}

// Findings returns the deduplicated findings in first-seen order; messages
// of repeated findings note the occurrence count.
func (a *Aggregator) Findings() []finding.Finding {
	out := make([]finding.Finding, 0, len(a.order))
	for _, k := range a.order {
		f := *a.byKey[k]
		if n := a.counts[k]; n > 1 {
			f.Message += fmt.Sprintf(" Seen %d times in this log (first at line %d).", n, f.Line)
		}
		out = append(out, f)
	}
	return out
}

// Count returns how many raw findings were added.
func (a *Aggregator) Count() int {
	n := 0
	for _, c := range a.counts {
		n += c
	}
	return n
}
