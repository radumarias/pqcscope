// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package pathclass classifies a finding's file path as product, test, vendor
// or docs. Findings in non-product paths are still reported and tagged; only
// the --fail-on gate ignores them by default.
//
// Classification looks at the slash-separated path relative to the scanned
// path (the finding's File), so it never depends on where the repository is
// checked out. Directory names and file names are matched case-insensitively.
// When several classes apply the order is vendor, test, docs, product.
package pathclass

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
)

// Class names. Product is the default.
const (
	Product = "product"
	Test    = "test"
	Vendor  = "vendor"
	Docs    = "docs"
)

// Valid reports whether c is one of the four class names.
func Valid(c string) bool {
	switch c {
	case Product, Test, Vendor, Docs:
		return true
	}
	return false
}

var vendorDirs = set("vendor", "node_modules", "third_party", "third-party", "thirdparty", "bower_components")

var testDirs = set("test", "tests", "__tests__", "__mocks__", "spec", "specs", "testdata", "fixtures", "__fixtures__", "e2e")

var docsDirs = set("docs", "doc", "documentation", "examples", "example", "samples", "sample")

// jsTestExts are the extensions for *.test.<ext> and *.spec.<ext>.
var jsTestExts = set("js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts")

var docsExts = set(".md", ".mdx", ".rst", ".adoc")

func set(v ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(v))
	for _, s := range v {
		m[s] = struct{}{}
	}
	return m
}

// Override assigns Class to every path matching Glob. See ParseOverride.
type Override struct {
	Glob  string
	Class string
}

// ParseOverride parses "glob=class", for example "integration/**=test". The
// glob is slash-separated; "*" matches within one path segment and "**"
// matches any number of segments. A glob without "/" matches any directory or
// file name at any depth ("legacy=vendor"). A glob with "/" is anchored at
// the scanned path ("src/gen/**=vendor"). A trailing "/" means "everything
// below". The class is product, test, vendor or docs.
func ParseOverride(s string) (Override, error) {
	i := strings.LastIndex(s, "=")
	if i <= 0 || i == len(s)-1 {
		return Override{}, fmt.Errorf("invalid path-class %q (want glob=class, class is product, test, vendor or docs)", s)
	}
	glob, class := strings.TrimSpace(s[:i]), strings.ToLower(strings.TrimSpace(s[i+1:]))
	if !Valid(class) {
		return Override{}, fmt.Errorf("invalid path-class %q: unknown class %q (want product, test, vendor or docs)", s, class)
	}
	if _, err := path.Match(strings.ReplaceAll(glob, "**", "*"), ""); err != nil {
		return Override{}, fmt.Errorf("invalid path-class %q: %w", s, err)
	}
	return Override{Glob: filepath.ToSlash(glob), Class: class}, nil
}

// Classifier classifies paths. The zero value uses the built-in patterns only.
type Classifier struct {
	// Overrides are tried first, in order; the first match wins.
	Overrides []Override
}

// Classify returns the class of a path relative to the scanned path.
func (c Classifier) Classify(rel string) string {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	for _, o := range c.Overrides {
		if matchGlob(o.Glob, rel) {
			return o.Class
		}
	}
	return Builtin(rel)
}

// Builtin classifies rel with the built-in patterns only.
func Builtin(rel string) string {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	parts := strings.Split(rel, "/")
	dirs, file := parts[:len(parts)-1], strings.ToLower(parts[len(parts)-1])
	for _, d := range dirs {
		if _, ok := vendorDirs[strings.ToLower(d)]; ok {
			return Vendor
		}
	}
	for _, d := range dirs {
		if _, ok := testDirs[strings.ToLower(d)]; ok {
			return Test
		}
	}
	if isTestFile(file) {
		return Test
	}
	for _, d := range dirs {
		if _, ok := docsDirs[strings.ToLower(d)]; ok {
			return Docs
		}
	}
	if _, ok := docsExts[path.Ext(file)]; ok {
		return Docs
	}
	return Product
}

func isTestFile(name string) bool {
	switch {
	case strings.HasSuffix(name, "_test.go"),
		strings.HasSuffix(name, "_test.py"), strings.HasPrefix(name, "test_") && strings.HasSuffix(name, ".py"), name == "conftest.py",
		strings.HasSuffix(name, "_test.rs"),
		strings.HasSuffix(name, "test.java"), strings.HasSuffix(name, "tests.java"), strings.HasSuffix(name, "testcase.java"):
		return true
	}
	// *.test.<ext> and *.spec.<ext> for JavaScript and TypeScript.
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if _, ok := jsTestExts[strings.TrimPrefix(ext, ".")]; ok {
		if e2 := path.Ext(stem); e2 == ".test" || e2 == ".spec" {
			return true
		}
	}
	return false
}

// matchGlob implements the override glob described in ParseOverride.
func matchGlob(glob, rel string) bool {
	if glob == "" {
		return false
	}
	if strings.HasSuffix(glob, "/") {
		glob += "**"
	}
	segs := strings.Split(rel, "/")
	if !strings.Contains(glob, "/") {
		for _, s := range segs {
			if ok, _ := path.Match(glob, s); ok {
				return true
			}
		}
		return false
	}
	return matchSegs(strings.Split(strings.TrimPrefix(glob, "/"), "/"), segs)
}

func matchSegs(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(segs); i++ {
				if matchSegs(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], segs[0]); !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// Tag sets PathClass on every finding, in place, and returns the slice.
func (c Classifier) Tag(findings []finding.Finding) []finding.Finding {
	for i := range findings {
		findings[i].PathClass = c.Classify(findings[i].File)
	}
	return findings
}
