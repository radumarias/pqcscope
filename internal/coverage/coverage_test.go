// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package coverage

import (
	"strings"
	"testing"
)

func TestNilCollectorIsANoOp(t *testing.T) {
	t.Parallel()
	var c *Collector
	c.Add(UnsupportedLanguage, "kotlin", "a.kt", "")
	c.File(TooLarge, "big.go", 0, "")
	if got := c.Entries(); got != nil {
		t.Fatalf("entries: %v", got)
	}
}

func TestCollectorAggregatesAndOrders(t *testing.T) {
	t.Parallel()
	c := &Collector{}
	for _, p := range []string{"a.kt", "b.kt", "c.kt", "d.kt"} {
		c.Add(UnsupportedLanguage, "kotlin", p, "language not supported yet")
	}
	c.Add(SkippedDirectory, "node_modules", "web/node_modules", "not walked")
	c.File(ParseError, "x/broken.go", 7, "syntax error")
	c.File(ParseError, "x/broken.go", 7, "syntax error") // recorded once
	c.Add(DetectorDisabled, "go", "a.go", "no cgo")

	es := c.Entries()
	if len(es) != 4 {
		t.Fatalf("entries: %+v", es)
	}
	want := []Reason{DetectorDisabled, ParseError, UnsupportedLanguage, SkippedDirectory}
	for i, r := range want {
		if es[i].Reason != r {
			t.Fatalf("order: got %v at %d, want %v (%+v)", es[i].Reason, i, r, es)
		}
	}
	k := es[2]
	if k.Count != 4 || len(k.Examples) != 3 {
		t.Errorf("kotlin: %+v", k)
	}
	s := Summary(k)
	if !strings.Contains(s, "kotlin, 4 files (e.g. a.kt, b.kt, c.kt, ...)") {
		t.Errorf("summary %q", s)
	}
	if s := Summary(es[1]); s != "parse-error: x/broken.go:7 - syntax error" {
		t.Errorf("parse summary %q", s)
	}
	if s := Summary(es[3]); !strings.Contains(s, "1 directory") {
		t.Errorf("dir summary %q", s)
	}
}

func TestUnsupported(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"app/Main.kt":        "kotlin",
		"lib/app.rb":         "ruby",
		"ios/App.swift":      "swift",
		"web/pnpm-lock.yaml": "pnpm-lock.yaml",
		"pom.xml":            "Maven pom.xml",
		"certs/server.PEM":   "certificate or key",
		"x/App.csproj":       "NuGet",
		"run.sh":             "shell",
	}
	for p, want := range cases {
		_, subject, _, ok := Unsupported(p)
		if !ok || subject != want {
			t.Errorf("%s: %q %v, want %q", p, subject, ok, want)
		}
	}
	for _, p := range []string{"README.md", "logo.png", "main.go", "data.json", "Makefile"} {
		if _, _, _, ok := Unsupported(p); ok {
			t.Errorf("%s: listed as unsupported", p)
		}
	}
}
