// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/rules"
	configdetect "github.com/radumarias/pqcscope/internal/scan/config"
	javadetect "github.com/radumarias/pqcscope/internal/scan/java"
)

const maxFileBytes = 2 << 20

var skipDirs = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"vendor":       {},
	"target":       {},
	"dist":         {},
	"build":        {},
	".idea":        {},
}

// Options narrows a scan.
type Options struct {
	// Languages limits the scan to these languages (java, python, go, node,
	// rust, config). Empty means every supported language. Use ParseLanguages to
	// normalise user input.
	Languages []string
}

// ParseLanguages normalises a --lang value such as "java,ts" into canonical
// language names and rejects unknown ones.
func ParseLanguages(values []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p == "" {
				continue
			}
			switch p {
			case "js", "javascript", "ts", "typescript", "node":
				p = "node"
			case "conf", "configs", "configuration":
				p = "config"
			case "golang":
				p = "go"
			case "py":
				p = "python"
			case "rs":
				p = "rust"
			}
			known := false
			for _, l := range Languages() {
				if l == p {
					known = true
				}
			}
			if !known {
				return nil, fmt.Errorf("unknown language %q (want %s)", part, strings.Join(Languages(), ", "))
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func (o Options) wants(lang string) bool {
	if len(o.Languages) == 0 {
		return true
	}
	for _, l := range o.Languages {
		if l == lang {
			return true
		}
	}
	return false
}

// Dir walks root and applies loaded rules to every supported language.
func Dir(root string, loaded []rules.Rule) ([]finding.Finding, error) {
	return DirWithOptions(root, loaded, Options{})
}

// DirWithOptions walks root and applies loaded rules. The current engine matches the
// rule Pattern substring and records a finding for every matching line.
// Tree-sitter Query execution is not wired up yet; Query is stored on the
// rule for the later engine. Java files are additionally analysed by the
// internal/scan/java detector.
func DirWithOptions(root string, loaded []rules.Rule, opts Options) ([]finding.Finding, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		f, err := scanFile(root, filepath.Dir(root), loaded, opts)
		if err != nil {
			return nil, err
		}
		return f, nil
	}

	var out []finding.Finding
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if _, skip := skipDirs[d.Name()]; skip {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		hits, err := scanFile(path, root, loaded, opts)
		if err != nil {
			return err
		}
		out = append(out, hits...)
		return nil
	})
	return out, err
}

func scanFile(path, root string, loaded []rules.Rule, opts Options) ([]finding.Finding, error) {
	lang := languageFor(path)
	runLang := lang != "" && opts.wants(lang)
	// The config detector (hybrid PQ key exchange disabled or omitted) also
	// reads Go and Java sources, so it is selected by "config", not by the
	// file's own language.
	runConfig := opts.wants("config") && configdetect.Recognize(path)
	if !runLang && !runConfig {
		return nil, nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(body) > maxFileBytes || bytes.IndexByte(body, 0) >= 0 {
		return nil, nil
	}

	rel := path
	if root != "" {
		if r, err := filepath.Rel(root, path); err == nil {
			rel = r
		}
	}
	rel = filepath.ToSlash(rel)

	var out []finding.Finding
	if runConfig {
		out = append(out, configdetect.Analyze(rel, body)...)
	}
	if !runLang {
		return out, nil
	}
	covered := map[int]bool{}
	if lang == "java" {
		jf := javadetect.Analyze(rel, body)
		for _, f := range jf {
			covered[f.Line] = true
		}
		out = append(out, jf...)
	}
	lines := strings.Split(string(body), "\n")
	for _, rule := range loaded {
		if !languageMatch(rule.Language, lang) {
			continue
		}
		if rule.Pattern == "" {
			continue
		}
		for i, line := range lines {
			col := strings.Index(line, rule.Pattern)
			if col < 0 {
				continue
			}
			if lang == "java" && covered[i+1] {
				continue // the Java detector already reported this line
			}
			out = append(out, finding.Finding{
				RuleID:      rule.ID,
				Title:       rule.Title,
				Message:     firstNonEmpty(rule.Description, rule.Title, rule.ID),
				Language:    lang,
				Library:     rule.Library,
				File:        rel,
				Line:        i + 1,
				Column:      col + 1,
				Snippet:     strings.TrimSpace(line),
				Severity:    rule.Severity,
				Primitive:   rule.Primitive,
				Quantum:     rule.Quantum,
				Priority:    rule.Priority,
				Citations:   append([]string(nil), rule.Citations...),
				Remediation: rule.Remediation,
				OID:         rule.OID,
			})
		}
	}
	return out, nil
}

func languageFor(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".java":
		return "java"
	case ".py":
		return "python"
	case ".go":
		return "go"
	case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		return "node"
	case ".rs":
		return "rust"
	default:
		return ""
	}
}

func languageMatch(ruleLang, fileLang string) bool {
	a := strings.ToLower(strings.TrimSpace(ruleLang))
	b := strings.ToLower(fileLang)
	if a == b {
		return true
	}
	if a == "javascript" || a == "typescript" {
		return b == "node"
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return ""
}

// Languages scanned in v0.1 ("config" is the TLS/SSH configuration detector). Used by tests and help text.
func Languages() []string {
	return []string{"java", "python", "go", "node", "rust", "config"}
}
