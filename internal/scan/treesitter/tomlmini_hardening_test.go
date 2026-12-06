// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"strings"
	"testing"
)

// A crafted file with millions of nested brackets must not overflow the
// goroutine stack (a fatal, unrecoverable error); it is cut off at
// maxTOMLDepth and the rest of the file is still readable.
func TestTOMLDeepNestingDoesNotOverflow(t *testing.T) {
	for _, open := range []string{"[", "{a=", "[{a="} {
		src := "a = " + strings.Repeat(open, 5_000_000) + "\n"
		parseTOML(src)
		AnalyzeCargo("Cargo.toml", []byte(src))
		AnalyzeCargoLock("Cargo.lock", []byte(src))
	}
	ts := parseTOML("a = [[[1]]]\nb = { c = { d = [1] } }\n")
	if n := len(ts[0].Entries); n != 2 {
		t.Fatalf("ordinary nesting must still parse, got %d entries", n)
	}
}

// Windows line endings: line numbers, values and findings are the same as
// with \n, and no \r leaks into a value or a snippet.
func TestCargoFilesWithCRLF(t *testing.T) {
	lock := "version = 4\n\n" +
		lockPkgText("app", "0.1.0", "rustls", "ring") +
		lockPkgText("ring", "0.17.14") +
		lockPkgText("rustls", "0.23.44", "ring")
	toml := "[package]\nname = \"app\"\n\n[dependencies]\nrustls = { version = \"0.23\", default-features = false,\n  features = [\n    \"ring\",\n  ] }\n"
	for name, pair := range map[string][2]string{
		"lf":   {lock, toml},
		"crlf": {strings.ReplaceAll(lock, "\n", "\r\n"), strings.ReplaceAll(toml, "\n", "\r\n")},
	} {
		hits := AnalyzeCargoLock("Cargo.lock", []byte(pair[0]))
		if len(hits) != 2 {
			t.Fatalf("%s: want ring and rustls hits, got %d", name, len(hits))
		}
		for _, h := range hits {
			if strings.Contains(h.Finding.Snippet, "\r") || strings.Contains(h.Finding.Message, "\r") {
				t.Errorf("%s: carriage return leaked into %+v", name, h.Finding)
			}
		}
		fs := AnalyzeCargo("Cargo.toml", []byte(pair[1]))
		if len(fs) != 1 || fs[0].RuleID != "rust-cargo-rustls-ring" || fs[0].Line != 5 {
			t.Errorf("%s: manifest findings: %+v", name, fs)
		}
	}
}

// FuzzCargoParsers checks that no input panics or hangs the TOML reader and
// the Cargo.toml / Cargo.lock analysers. `go test` runs the seeds; use
// `go test -fuzz FuzzCargoParsers` to explore.
func FuzzCargoParsers(f *testing.F) {
	f.Add("[dependencies]\nrustls = { version = \"0.23\", default-features = false, features = [\"ring\"] }\n[dependencies.iroh]\nversion = \"1\"\n[target.'cfg(unix)'.dependencies]\nquinn = \"0.11\"\n")
	f.Add("[[package]]\nname = \"ring\"\nversion = \"0.17.1\"\nsource = \"registry+x\"\ndependencies = [\n \"a 1.0 (registry+x)\",\n]\n[[package]]\nname = \"a\"\nversion = \"1.0\"\n")
	f.Add("a.b.c = \"\"\"x\ny\"\"\"\n'k' = '''z'''\n[\"q.r\".s]\n[[x.y]]\n")
	f.Add("a = [\n[dependencies\nx = { y = [\r\n")
	f.Fuzz(func(t *testing.T, s string) {
		parseTOML(s)
		fs := AnalyzeCargo("Cargo.toml", []byte(s))
		AnalyzeCargoLock("Cargo.lock", []byte(s))
		NoteRingResolution(fs, []byte(s))
	})
}
