// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package logscan

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

func TestLinesTruncatesAndTrimsCRLF(t *testing.T) {
	long := strings.Repeat("A", 5000)
	in := "first\r\n" + long + "\nlast-without-newline"
	var got []string
	err := Lines(context.Background(), strings.NewReader(in), 100, func(n int, text string) error {
		got = append(got, text)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "first" || len(got[1]) != 100 || got[2] != "last-without-newline" {
		t.Fatalf("got %d lines: %q", len(got), got)
	}
}

func TestLinesContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &endless{line: []byte("TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256\n")}
	n := 0
	err := Lines(ctx, r, 0, func(int, string) error {
		n++
		if n == 1000 {
			cancel()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) || n != 1000 {
		t.Fatalf("err=%v n=%d", err, n)
	}
}

type endless struct {
	line []byte
	off  int
}

func (e *endless) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		c := copy(p[n:], e.line[e.off:])
		n += c
		e.off = (e.off + c) % len(e.line)
	}
	return n, nil
}

// TestStreamingConstantMemory streams 100k lines (about 13 MB) from a
// generator and checks that findings stay deduplicated and the heap does not
// grow with the input.
func TestStreamingConstantMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const lines = 100_000
	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < lines; i++ {
			fmt.Fprintf(pw, "203.0.113.%d - - [07/Dec/2026:06:00:01 +0200] \"GET /%d HTTP/1.1\" 200 612 \"-\" \"curl\" TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256\n", i%250, i)
		}
		pw.Close()
	}()
	c, _ := New("regex", Options{})
	agg := NewAggregator()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if err := Stream(context.Background(), pr, "big.log", c, 0, agg); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	fs := agg.Findings()
	if len(fs) != 3 || agg.Count() != 3*lines {
		t.Fatalf("got %d findings from %d raw", len(fs), agg.Count())
	}
	if !strings.Contains(fs[0].Message, fmt.Sprintf("Seen %d times", lines)) {
		t.Fatalf("message: %s", fs[0].Message)
	}
	if growth := int64(after.HeapAlloc) - int64(before.HeapAlloc); growth > 8<<20 {
		t.Fatalf("heap grew by %d bytes for a streamed input", growth)
	}
}

func TestOpenGzipAndStdin(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(fixtures, "auth-sshd.log"))
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(raw)
	zw.Close()
	path := filepath.Join(t.TempDir(), "auth.log.1") // no .gz extension: detected by magic bytes
	if err := os.WriteFile(path, gz.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	count := func(rc io.ReadCloser) int {
		defer rc.Close()
		c, _ := New("regex", Options{})
		agg := NewAggregator()
		if err := Stream(context.Background(), rc, "x", c, 0, agg); err != nil {
			t.Fatal(err)
		}
		return len(agg.Findings())
	}
	rc, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(rc); n != 9 {
		t.Fatalf("gzip: %d findings", n)
	}
	rc, err = Open("-", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if n := count(rc); n != 9 {
		t.Fatalf("stdin: %d findings", n)
	}
}

// upperClassifier is a test backend: it reports any line containing
// "LEGACY-RC4" as RC4, proving a backend can be swapped in by name without
// touching Stream, the aggregator or the report writers.
type upperClassifier struct{ flushed bool }

func (u *upperClassifier) Name() string { return "test-legacy" }
func (u *upperClassifier) Classify(_ context.Context, l Line) ([]finding.Finding, error) {
	if !strings.Contains(l.Text, "LEGACY-RC4") {
		return nil, nil
	}
	f, _ := Build(l, RuleTLSCipher, "test backend", Classify(KindCipherSuite, "RC4-MD5")[1])
	return []finding.Finding{f}, nil
}
func (u *upperClassifier) Flush(context.Context) ([]finding.Finding, error) {
	u.flushed = true
	return nil, nil
}

func TestClassifierSwap(t *testing.T) {
	var made *upperClassifier
	Register(Backend{Name: "test-legacy", Description: "test", Factory: func(Options) (Classifier, error) {
		made = &upperClassifier{}
		return made, nil
	}})
	in := "x LEGACY-RC4 y\nTLSv1.2 ECDHE-RSA-AES128-GCM-SHA256\n"
	run := func(name string) []finding.Finding {
		c, err := New(name, Options{})
		if err != nil {
			t.Fatal(err)
		}
		agg := NewAggregator()
		if err := Stream(context.Background(), strings.NewReader(in), "swap.log", c, 0, agg); err != nil {
			t.Fatal(err)
		}
		return agg.Findings()
	}
	a, b := run("regex"), run("test-legacy")
	if len(a) != 3 || len(b) != 1 || b[0].Algorithm != "RC4" || b[0].Line != 1 || !made.flushed {
		t.Fatalf("regex=%s test=%s", dump(a), dump(b))
	}
	if _, err := New("nope", Options{}); err == nil || !strings.Contains(err.Error(), "regex") {
		t.Fatalf("unknown backend error: %v", err)
	}
}
