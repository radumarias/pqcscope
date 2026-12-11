// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package coverage records what a scan could not assess: files in languages
// or formats pqcscope does not support, directories the walk skips, files too
// large or binary to read, files with syntax errors, and detectors that are
// not compiled in. Reports list it as "Not assessed", so a clean report is
// not mistaken for a clean repository.
package coverage

import (
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Reason says why something was not assessed.
type Reason string

const (
	// UnsupportedLanguage: source files in a language pqcscope does not
	// scan yet. Aggregated per language.
	UnsupportedLanguage Reason = "unsupported-language"
	// UnsupportedFile: dependency manifests, lockfiles, certificates and
	// keys of a format pqcscope does not read yet. Aggregated per format.
	UnsupportedFile Reason = "unsupported-file"
	// SkippedDirectory: directories the walk never enters (node_modules,
	// vendor, target, dist, build). Aggregated per directory name.
	SkippedDirectory Reason = "skipped-directory"
	// Symlink: symbolic links, which the walk does not follow.
	Symlink Reason = "symlink"
	// TooLarge: a supported file over the size limit. One entry per file.
	TooLarge Reason = "too-large"
	// Binary: a supported file that contains NUL bytes. One entry per file.
	Binary Reason = "binary"
	// ParseError: a supported file with syntax errors. The detectors still
	// ran, but code in the broken region may be missed. One entry per file.
	ParseError Reason = "parse-error"
	// NotSelected: files of a supported language that --lang left out.
	// Aggregated per language.
	NotSelected Reason = "language-not-selected"
	// DetectorDisabled: files whose tree-sitter detector is not compiled in
	// (a build without cgo). Aggregated per language.
	DetectorDisabled Reason = "detector-disabled"
)

// maxExamples bounds the example paths kept for an aggregated entry.
const maxExamples = 3

// Entry is one line of the "Not assessed" list.
type Entry struct {
	Reason Reason `json:"reason"`
	// Subject is what the entry is about: a path relative to the scanned
	// path for a per-file entry, otherwise a language, format or directory
	// name.
	Subject string `json:"subject"`
	// Count is the number of files (or directories, for SkippedDirectory)
	// the entry covers.
	Count int `json:"count"`
	// Examples are up to three paths for an aggregated entry.
	Examples []string `json:"examples,omitempty"`
	// Detail is a short human-readable explanation.
	Detail string `json:"detail,omitempty"`
	// Path is set for a per-file entry: the file, relative to the scanned
	// path, slash-separated.
	Path string `json:"path,omitempty"`
	// Line is the first line with a syntax error, for ParseError.
	Line int `json:"line,omitempty"`
}

// Collector accumulates entries during a scan. A nil *Collector is valid and
// records nothing, so scan code can call it unconditionally. It is safe for
// concurrent use.
type Collector struct {
	mu   sync.Mutex
	agg  map[aggKey]*Entry
	file []Entry
	seen map[string]bool
}

type aggKey struct {
	reason  Reason
	subject string
}

// Add records one file or directory under an aggregated entry (reason,
// subject), keeping the first few paths as examples. The detail of the first
// call wins.
func (c *Collector) Add(reason Reason, subject, path, detail string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.agg == nil {
		c.agg = map[aggKey]*Entry{}
	}
	k := aggKey{reason, subject}
	e, ok := c.agg[k]
	if !ok {
		e = &Entry{Reason: reason, Subject: subject, Detail: detail}
		c.agg[k] = e
	}
	e.Count++
	if path != "" && len(e.Examples) < maxExamples {
		e.Examples = append(e.Examples, filepath.ToSlash(path))
	}
}

// File records a per-file entry. The same (reason, path) is recorded once.
func (c *Collector) File(reason Reason, path string, line int, detail string) {
	if c == nil {
		return
	}
	p := filepath.ToSlash(path)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]bool{}
	}
	key := string(reason) + "\x00" + p
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	c.file = append(c.file, Entry{Reason: reason, Subject: p, Path: p, Count: 1, Line: line, Detail: detail})
}

// order is the report order of reasons: what most affects trust first.
var order = map[Reason]int{
	DetectorDisabled:    0,
	ParseError:          1,
	TooLarge:            2,
	Binary:              3,
	UnsupportedLanguage: 4,
	UnsupportedFile:     5,
	NotSelected:         6,
	SkippedDirectory:    7,
	Symlink:             8,
}

// Entries returns the recorded entries sorted by reason, then subject.
func (c *Collector) Entries() []Entry {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Entry, 0, len(c.agg)+len(c.file))
	for _, e := range c.agg {
		cp := *e
		cp.Examples = append([]string(nil), e.Examples...)
		out = append(out, cp)
	}
	out = append(out, c.file...)
	sort.SliceStable(out, func(i, j int) bool {
		if oi, oj := order[out[i].Reason], order[out[j].Reason]; oi != oj {
			return oi < oj
		}
		return out[i].Subject < out[j].Subject
	})
	return out
}

// Summary renders an entry as one line of text, for example
// "unsupported-language: kotlin, 12 files (e.g. app/Main.kt, ...)".
func Summary(e Entry) string {
	var b strings.Builder
	b.WriteString(string(e.Reason))
	b.WriteString(": ")
	b.WriteString(e.Subject)
	if e.Path != "" {
		if e.Line > 0 {
			b.WriteString(":")
			b.WriteString(itoa(e.Line))
		}
	} else {
		unit := "file"
		if e.Reason == SkippedDirectory {
			unit = "directory"
		}
		b.WriteString(", ")
		b.WriteString(itoa(e.Count))
		b.WriteString(" ")
		if e.Count == 1 {
			b.WriteString(unit)
		} else if unit == "directory" {
			b.WriteString("directories")
		} else {
			b.WriteString(unit + "s")
		}
		if len(e.Examples) > 0 {
			b.WriteString(" (e.g. ")
			b.WriteString(strings.Join(e.Examples, ", "))
			if e.Count > len(e.Examples) {
				b.WriteString(", ...")
			}
			b.WriteString(")")
		}
	}
	if e.Detail != "" {
		b.WriteString(" - ")
		b.WriteString(e.Detail)
	}
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// unsupportedLanguages maps source file extensions to languages pqcscope
// does not scan yet.
var unsupportedLanguages = map[string]string{
	".php": "php", ".kt": "kotlin", ".kts": "kotlin", ".swift": "swift",
	".rb": "ruby", ".cs": "csharp", ".c": "c", ".h": "c",
	".cc": "c++", ".cpp": "c++", ".cxx": "c++", ".hpp": "c++", ".hh": "c++", ".hxx": "c++",
	".m": "objective-c", ".mm": "objective-c", ".scala": "scala", ".dart": "dart",
	".ex": "elixir", ".exs": "elixir", ".erl": "erlang", ".clj": "clojure",
	".lua": "lua", ".pl": "perl", ".pm": "perl", ".groovy": "groovy",
	".vb": "visual-basic", ".fs": "fsharp", ".hs": "haskell", ".zig": "zig",
	".sol": "solidity", ".sh": "shell", ".bash": "shell", ".ps1": "powershell",
}

// unsupportedNames maps file names to formats pqcscope does not read yet.
var unsupportedNames = map[string]string{
	"pnpm-lock.yaml":     "pnpm-lock.yaml",
	"bun.lockb":          "bun.lockb",
	"bun.lock":           "bun.lock",
	"deno.lock":          "deno.lock",
	"go.work":            "go.work",
	"pom.xml":            "Maven pom.xml",
	"build.gradle":       "Gradle build file",
	"build.gradle.kts":   "Gradle build file",
	"gradle.lockfile":    "gradle.lockfile",
	"composer.json":      "Composer (PHP)",
	"composer.lock":      "Composer (PHP)",
	"Gemfile":            "Bundler (Ruby)",
	"Gemfile.lock":       "Bundler (Ruby)",
	"Package.swift":      "Swift Package Manager",
	"Package.resolved":   "Swift Package Manager",
	"Podfile.lock":       "CocoaPods",
	"packages.lock.json": "NuGet",
	"mix.lock":           "Mix (Elixir)",
	"Pipfile":            "Pipfile (use Pipfile.lock)",
	"setup.cfg":          "setup.cfg",
	"conanfile.txt":      "Conan (C/C++)",
	"vcpkg.json":         "vcpkg (C/C++)",
}

// keyCertExts are certificate and key files: certificate inventory is not
// covered yet.
var keyCertExts = map[string]bool{
	".pem": true, ".crt": true, ".cer": true, ".der": true, ".p12": true,
	".pfx": true, ".jks": true, ".keystore": true, ".key": true, ".p7b": true, ".csr": true,
}

// Unsupported classifies a file pqcscope does not read. It returns the
// reason and subject, or ok false for a file that is not a recognised
// unsupported kind (images, docs and other data are not listed).
func Unsupported(path string) (reason Reason, subject, detail string, ok bool) {
	base := filepath.Base(path)
	if s, ok := unsupportedNames[base]; ok {
		return UnsupportedFile, s, "dependency manifest or lockfile format not read yet", true
	}
	ext := strings.ToLower(filepath.Ext(base))
	if strings.HasSuffix(strings.ToLower(base), ".csproj") {
		return UnsupportedFile, "NuGet", "dependency manifest or lockfile format not read yet", true
	}
	if lang, ok := unsupportedLanguages[ext]; ok {
		if lang == "shell" {
			return UnsupportedLanguage, lang, "only TLS and SSH settings are checked (config detector); other crypto use in scripts is not", true
		}
		return UnsupportedLanguage, lang, "language not supported yet", true
	}
	if keyCertExts[ext] {
		return UnsupportedFile, "certificate or key", "certificate and key inventory not covered yet", true
	}
	return "", "", "", false
}
