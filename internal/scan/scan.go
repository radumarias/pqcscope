// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/rules"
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

// Dir walks root and applies loaded rules. The current engine matches the
// rule Pattern substring and records a finding for every matching line.
// Tree-sitter Query execution is not wired up yet; Query is stored on the
// rule for the later engine.
func Dir(root string, loaded []rules.Rule) ([]finding.Finding, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		f, err := scanFile(root, filepath.Dir(root), loaded)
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
		hits, err := scanFile(path, root, loaded)
		if err != nil {
			return err
		}
		out = append(out, hits...)
		return nil
	})
	return out, err
}

func scanFile(path, root string, loaded []rules.Rule) ([]finding.Finding, error) {
	lang := languageFor(path)
	if lang == "" {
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

// Languages scanned in v0.1. Used by tests and help text.
func Languages() []string {
	return []string{"java", "python", "go", "node", "rust"}
}
