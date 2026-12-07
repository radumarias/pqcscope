// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/rules/npm"
	"github.com/radumarias/pqcscope/internal/scan/treesitter"
)

// Node dependency files: package-lock.json, npm-shrinkwrap.json, yarn.lock
// and package.json. They are collected during the walk and analysed at the
// end, so a package declared in package.json and resolved by a lockfile in
// the same directory (or, for workspaces, in a parent directory inside the
// scanned tree) is reported once, on the lockfile line, with the
// declaration in the note.

func nodeDepFormat(path string) string {
	switch filepath.Base(path) {
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "package.json":
		return filepath.Base(path)
	}
	return ""
}

type nodeDepFile struct {
	abs, rel, format string
	body             []byte
	deps             []treesitter.NpmDep
}

func nodeDepFindings(root string, paths []string) ([]finding.Finding, error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	files := map[string]*nodeDepFile{}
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
		rel := filepath.ToSlash(abs)
		if r, err := filepath.Rel(rootAbs, abs); err == nil {
			rel = filepath.ToSlash(r)
		}
		f := &nodeDepFile{abs: abs, rel: rel, format: nodeDepFormat(abs), body: body}
		switch f.format {
		case "yarn.lock":
			f.deps = treesitter.ParseYarnLock(body)
		case "package.json":
			f.deps = treesitter.ParsePackageJSON(body)
		default:
			f.deps = treesitter.ParsePackageLock(body)
		}
		files[abs] = f
	}
	mergeNodeManifests(files, rootAbs)
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []finding.Finding
	for _, k := range keys {
		f := files[k]
		out = append(out, treesitter.AnalyzeNpmDeps(f.rel, f.body, f.deps, treesitter.NpmDepOptions{Format: f.format})...)
	}
	return out, nil
}

// mergeNodeManifests drops package.json entries that a lockfile resolves and
// notes the declaration on the lockfile entries instead. For yarn.lock,
// which has no dev flag, a package declared only in devDependencies marks
// the lockfile entries of that name dev-only and direct.
func mergeNodeManifests(files map[string]*nodeDepFile, rootAbs string) {
	keys := make([]string, 0, len(files))
	for abs := range files {
		keys = append(keys, abs)
	}
	sort.Strings(keys)
	for _, abs := range keys {
		f := files[abs]
		if f.format != "package.json" || len(f.deps) == 0 {
			continue
		}
		lock := findNodeLock(files, filepath.Dir(abs), rootAbs)
		if lock == nil {
			continue
		}
		inLock := map[string][]int{}
		for i, d := range lock.deps {
			n := npm.Normalize(d.Name)
			inLock[n] = append(inLock[n], i)
		}
		prod := map[string]bool{}
		for _, d := range f.deps {
			if d.Dev == "" {
				prod[npm.Normalize(d.Name)] = true
			}
		}
		kept := f.deps[:0]
		for _, d := range f.deps {
			n := npm.Normalize(d.Name)
			idx, ok := inLock[n]
			if !ok {
				kept = append(kept, d) // not resolved (stale lock): keep the declaration
				continue
			}
			decl := fmt.Sprintf("Declared in %s:%d", f.rel, d.Line)
			if d.Spec != "" {
				decl += " (" + d.Spec + ")"
			}
			decl += "."
			annotated := false
			for _, i := range idx {
				ld := &lock.deps[i]
				// The declaration belongs on a direct (or unlabelled)
				// lockfile entry, not on a nested/transitive copy
				// (for example node-forge 0.10.0 under some-lib).
				if ld.Direct == -1 {
					continue
				}
				annotated = true
				if !strings.Contains(ld.Note, decl) {
					ld.Note = strings.TrimSpace(ld.Note + " " + decl)
				}
				if lock.format == "yarn.lock" {
					ld.Direct = 1
					if d.Dev != "" && !prod[n] && ld.Dev == "" {
						ld.Dev = "package.json devDependencies"
					}
				}
			}
			if !annotated {
				kept = append(kept, d) // only transitive copies in the lock
			}
		}
		f.deps = kept
	}
}

func findNodeLock(files map[string]*nodeDepFile, dir, rootAbs string) *nodeDepFile {
	for {
		for _, name := range []string{"npm-shrinkwrap.json", "package-lock.json", "yarn.lock"} {
			if f := files[filepath.Join(dir, name)]; f != nil {
				return f
			}
		}
		if dir == rootAbs {
			return nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return nil
		}
		if r, err := filepath.Rel(rootAbs, parent); err != nil || strings.HasPrefix(r, "..") {
			return nil
		}
		dir = parent
	}
}
