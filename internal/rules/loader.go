// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope/internal/rules/builtin"
)

// Load returns built-in rules plus any extra YAML documents from rulesDir.
func Load(rulesDir string) ([]Rule, error) {
	loaded, err := loadFS(builtin.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("built-in rules: %w", err)
	}
	if strings.TrimSpace(rulesDir) != "" {
		extra, err := LoadDir(rulesDir)
		if err != nil {
			return nil, err
		}
		loaded = append(loaded, extra...)
	}
	sort.Slice(loaded, func(i, j int) bool { return loaded[i].ID < loaded[j].ID })
	return loaded, nil
}

// LoadDir reads *.yml and *.yaml rule documents from a directory (non-recursive).
func LoadDir(dir string) ([]Rule, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("rules-dir %s: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		ext := strings.ToLower(filepath.Ext(name))
		if ext == ".yml" || ext == ".yaml" {
			files = append(files, filepath.Join(dir, name))
		}
	}
	sort.Strings(files)
	var out []Rule
	for _, path := range files {
		body, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		rule, err := parseRule(body)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, rule)
	}
	return out, nil
}

func loadFS(fsys fs.FS, root string) ([]Rule, error) {
	var out []Rule
	err := fs.WalkDir(fsys, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yml" && ext != ".yaml" {
			return nil
		}
		body, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		rule, err := parseRule(body)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, rule)
		return nil
	})
	return out, err
}

func parseRule(body []byte) (Rule, error) {
	var rule Rule
	if err := yaml.Unmarshal(body, &rule); err != nil {
		return Rule{}, err
	}
	if err := Validate(rule); err != nil {
		return Rule{}, err
	}
	return rule, nil
}
