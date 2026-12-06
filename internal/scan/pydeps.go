// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/rules/pypi"
	"github.com/radumarias/pqcscope/internal/scan/treesitter"
)

// Python dependency files: requirements*.txt (and *.txt under a
// requirements/ directory), Pipfile.lock and poetry.lock. They are collected
// during the walk and analysed at the end, so -r includes can be followed and
// every file is reported once.

// maxPyDepFiles bounds how many requirements files one scan follows through
// -r includes.
const maxPyDepFiles = 1000

func pyDepFormat(path string) string {
	base := filepath.Base(path)
	switch base {
	case "Pipfile.lock":
		return "Pipfile.lock"
	case "poetry.lock":
		return "poetry.lock"
	}
	lb := strings.ToLower(base)
	if strings.HasSuffix(lb, ".txt") && (strings.Contains(lb, "requirements") || strings.EqualFold(filepath.Base(filepath.Dir(path)), "requirements")) {
		return "requirements"
	}
	return ""
}

var devTokenRe = regexp.MustCompile(`[-_./]+`)

// devByName reports whether a requirements file name marks it as
// development-only (requirements-dev.txt, test-requirements.txt,
// requirements/docs.txt, ...).
func devByName(rel string) string {
	name := strings.ToLower(strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel)))
	for _, t := range devTokenRe.Split(name, -1) {
		switch t {
		case "dev", "devel", "develop", "development", "test", "tests", "testing", "docs", "doc", "lint", "typing", "ci":
			return "file name " + filepath.Base(rel)
		}
	}
	return ""
}

type pyDepFile struct {
	abs, rel, format string
	body             []byte
	deps             []treesitter.PyDep
	note             string
}

// pyDepFindings analyses the collected Python dependency files.
func pyDepFindings(root string, paths []string) ([]finding.Finding, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	relOf := func(abs string) string {
		if r, err := filepath.Rel(rootAbs, abs); err == nil {
			return filepath.ToSlash(r)
		}
		return filepath.ToSlash(abs)
	}
	files := map[string]*pyDepFile{}
	var order []string
	parent := map[string]string{} // union-find over -r include edges
	var find func(string) string
	find = func(x string) string {
		if parent[x] == "" || parent[x] == x {
			parent[x] = x
			return x
		}
		parent[x] = find(parent[x])
		return parent[x]
	}
	union := func(a, b string) { parent[find(a)] = find(b) }

	var queue []string
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		if _, ok := files[abs]; ok {
			continue
		}
		body, ok, err := readDepFile(abs)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		files[abs] = &pyDepFile{abs: abs, rel: relOf(abs), format: pyDepFormat(abs), body: body}
		order = append(order, abs)
		queue = append(queue, abs)
	}
	for len(queue) > 0 {
		abs := queue[0]
		queue = queue[1:]
		f := files[abs]
		switch f.format {
		case "Pipfile.lock":
			f.deps = treesitter.ParsePipfileLock(f.body)
			continue
		case "poetry.lock":
			f.deps = treesitter.ParsePoetryLock(f.body)
			continue
		}
		deps, incs := treesitter.ParseRequirements(f.body)
		f.deps = deps
		for _, inc := range incs {
			if inc.Constraint || strings.Contains(inc.Path, "://") {
				continue // constraints install nothing; remote includes are not fetched
			}
			target := inc.Path
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(abs), filepath.FromSlash(target))
			}
			target = filepath.Clean(target)
			if r, err := filepath.Rel(rootAbs, target); err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
				continue // stay inside the scanned tree
			}
			union(abs, target)
			if _, ok := files[target]; ok || len(files) >= maxPyDepFiles {
				continue
			}
			body, ok, err := readDepFile(target)
			if err != nil || !ok {
				continue // a missing include is not fatal
			}
			files[target] = &pyDepFile{
				abs: target, rel: relOf(target), format: "requirements", body: body,
				note: fmt.Sprintf("Included from %s:%d.", f.rel, inc.Line),
			}
			order = append(order, target)
			queue = append(queue, target)
		}
	}
	present := map[string]map[string]bool{}
	for _, abs := range order {
		r := find(abs)
		if present[r] == nil {
			present[r] = map[string]bool{}
		}
		for _, d := range files[abs].deps {
			present[r][pypi.Normalize(d.Name)] = true
		}
	}
	sort.Strings(order)
	var out []finding.Finding
	for _, abs := range order {
		f := files[abs]
		opt := treesitter.PyDepOptions{Format: f.format, Present: present[find(abs)], Note: f.note}
		if f.format == "requirements" {
			opt.Format = filepath.Base(f.rel)
			opt.DevFile = devByName(f.rel)
		}
		out = append(out, treesitter.AnalyzePyDeps(f.rel, f.body, f.deps, opt)...)
	}
	return out, nil
}

func readDepFile(path string) ([]byte, bool, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, false, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxLockBytes {
		return nil, false, nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	if bytes.IndexByte(body, 0) >= 0 {
		return nil, false, nil
	}
	return body, true, nil
}
