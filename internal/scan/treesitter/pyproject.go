// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/radumarias/pqcscope/internal/rules/pypi"
)

// pyproject.toml and uv.lock, read with tomlmini (plain Go, no tree-sitter).
// pyproject.toml gives declared specifiers (PEP 621 [project] dependencies
// and optional-dependencies, PEP 735 [dependency-groups], Poetry
// [tool.poetry.*dependencies] and groups, legacy [tool.uv] dev-dependencies);
// uv.lock gives resolved versions and, through the dependency graph of the
// workspace's own packages, which packages are reached only from dependency
// groups (dev-only).

var devGroupTokenRe = regexp.MustCompile(`[-_.]+`)

// devGroupName reports whether an extra or group name marks development-only
// use (dev, test, docs, lint, typing, ci, ...).
func devGroupName(name string) bool {
	for _, t := range devGroupTokenRe.Split(strings.ToLower(name), -1) {
		switch t {
		case "dev", "devel", "develop", "development", "test", "tests", "testing", "docs", "doc", "lint", "linting", "typing", "types", "ci", "mypy", "coverage", "bench", "benchmark":
			return true
		}
	}
	return false
}

// ParsePyproject reads the dependency declarations of a pyproject.toml.
func ParsePyproject(src []byte) []PyDep {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	idx := newLineIndex([]byte(text))
	var out []PyDep
	// pep508 adds every string element of an array of PEP 508 requirements.
	pep508 := func(v any, line int, dev string) {
		arr, ok := v.([]any)
		if !ok {
			return
		}
		off := lineOffset(idx, line)
		for _, e := range arr {
			s, ok := e.(string)
			if !ok {
				continue // {include-group = "..."} and other tables
			}
			l := line
			if at := strings.Index(text[min(off, len(text)):], s); at >= 0 {
				l = idx.line(off + at)
				off += at + len(s)
			}
			d, ok := parseRequirement(strings.TrimSpace(s))
			if !ok {
				continue
			}
			d.Line, d.Dev = l, dev
			out = append(out, d)
		}
	}
	// poetry adds one Poetry dependency (name = "^1.2" or a table).
	poetry := func(name string, v any, line int, dev string) {
		if strings.EqualFold(name, "python") {
			return
		}
		d := PyDep{Name: name, Line: line, Dev: dev}
		switch x := v.(type) {
		case string:
			d.Spec = x
		case map[string]any:
			if s, ok := asString(x["version"]); ok {
				d.Spec = s
			} else {
				for _, k := range []string{"git", "path", "url"} {
					if s, ok := asString(x[k]); ok {
						d.Spec = k + " " + s
					}
				}
			}
			d.Extras = normExtras(asStrings(x["extras"]))
		case []any:
			d.Spec = "multiple constraints"
		default:
			return
		}
		d.Version = poetryPinned(d.Spec)
		out = append(out, d)
	}
	for _, t := range parseTOML(text) {
		if t.IsArray {
			continue
		}
		for _, e := range t.Entries {
			key := append(append([]string(nil), t.Name...), e.Key...)
			switch {
			case eqPath(key, "project", "dependencies"):
				pep508(e.Value, e.Line, "")
			case len(key) == 3 && eqPath(key[:2], "project", "optional-dependencies"):
				dev := ""
				if devGroupName(key[2]) {
					dev = "pyproject.toml optional extra " + key[2]
				}
				pep508(e.Value, e.Line, dev)
			case eqPath(key, "project", "optional-dependencies"):
				forEachTable(e.Value, func(k string, v any) {
					dev := ""
					if devGroupName(k) {
						dev = "pyproject.toml optional extra " + k
					}
					pep508(v, e.Line, dev)
				})
			case len(key) == 2 && key[0] == "dependency-groups":
				pep508(e.Value, e.Line, "PEP 735 dependency group "+key[1])
			case eqPath(key, "dependency-groups"):
				forEachTable(e.Value, func(k string, v any) { pep508(v, e.Line, "PEP 735 dependency group "+k) })
			case eqPath(key, "tool", "uv", "dev-dependencies"):
				pep508(e.Value, e.Line, "[tool.uv] dev-dependencies")
			case len(key) == 4 && eqPath(key[:3], "tool", "poetry", "dependencies"):
				poetry(key[3], e.Value, e.Line, "")
			case len(key) == 4 && eqPath(key[:3], "tool", "poetry", "dev-dependencies"):
				poetry(key[3], e.Value, e.Line, "[tool.poetry.dev-dependencies]")
			case len(key) == 6 && eqPath(key[:3], "tool", "poetry", "group") && key[4] == "dependencies":
				dev := ""
				if key[3] != "main" {
					dev = "Poetry group " + key[3]
				}
				poetry(key[5], e.Value, e.Line, dev)
			case eqPath(key, "tool", "poetry", "dependencies"):
				forEachTable(e.Value, func(k string, v any) { poetry(k, v, e.Line, "") })
			case eqPath(key, "tool", "poetry", "dev-dependencies"):
				forEachTable(e.Value, func(k string, v any) { poetry(k, v, e.Line, "[tool.poetry.dev-dependencies]") })
			}
		}
	}
	return out
}

func eqPath(key []string, want ...string) bool {
	if len(key) != len(want) {
		return false
	}
	for i := range key {
		if key[i] != want[i] {
			return false
		}
	}
	return true
}

func forEachTable(v any, fn func(string, any)) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fn(k, m[k])
	}
}

func normExtras(es []string) []string {
	var out []string
	for _, e := range es {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, pypi.Normalize(e))
		}
	}
	return out
}

func lineOffset(idx lineIndex, line int) int {
	if line-1 >= 0 && line-1 < len(idx) {
		return idx[line-1]
	}
	return 0
}

var poetryExactRe = regexp.MustCompile(`^\s*(?:==?\s*)?(\d+(?:\.\d+)*(?:[a-zA-Z0-9.+-]*))\s*$`)

// poetryPinned returns the version of an exact Poetry constraint ("1.2.3",
// "==1.2.3", "=1.2.3"), or "".
func poetryPinned(spec string) string {
	if m := poetryExactRe.FindStringSubmatch(spec); m != nil && !strings.Contains(spec, "*") {
		return m[1]
	}
	return ""
}

// ParseUvLock reads the [[package]] tables of a uv.lock. A package is
// dev-only when it is reachable from a workspace package's
// [package.dev-dependencies] groups but not from its dependencies or
// optional-dependencies. Workspace packages (source editable, virtual or
// directory) are the roots; without roots nothing is marked dev-only.
func ParseUvLock(src []byte) []PyDep {
	type pkg struct {
		d               PyDep
		root            bool
		deps, opt, devs []string
		devGroups       map[string][]string // group -> names
	}
	var pkgs []*pkg
	var cur *pkg
	names := func(v any) []string {
		var out []string
		arr, _ := v.([]any)
		for _, e := range arr {
			if m, ok := e.(map[string]any); ok {
				if s, ok := asString(m["name"]); ok {
					out = append(out, pypi.Normalize(s))
				}
			}
		}
		return out
	}
	for _, t := range parseTOML(string(src)) {
		switch {
		case t.IsArray && eqPath(t.Name, "package"):
			cur = &pkg{d: PyDep{Line: t.Line}, devGroups: map[string][]string{}}
			pkgs = append(pkgs, cur)
			for _, e := range t.Entries {
				if len(e.Key) != 1 {
					continue
				}
				switch e.Key[0] {
				case "name":
					cur.d.Name, _ = asString(e.Value)
					cur.d.Line = e.Line
				case "version":
					cur.d.Version, _ = asString(e.Value)
					cur.d.Spec = cur.d.Version
				case "source":
					if m, ok := e.Value.(map[string]any); ok {
						for _, k := range []string{"editable", "virtual", "directory"} {
							if _, ok := m[k]; ok {
								cur.root = true
							}
						}
					}
				case "dependencies":
					cur.deps = append(cur.deps, names(e.Value)...)
				case "optional-dependencies":
					forEachTable(e.Value, func(_ string, v any) { cur.opt = append(cur.opt, names(v)...) })
				case "dev-dependencies":
					forEachTable(e.Value, func(g string, v any) { cur.devGroups[g] = append(cur.devGroups[g], names(v)...) })
				}
			}
		case t.IsArray:
			cur = nil
		case cur != nil && eqPath(t.Name, "package", "optional-dependencies"):
			for _, e := range t.Entries {
				cur.opt = append(cur.opt, names(e.Value)...)
			}
		case cur != nil && eqPath(t.Name, "package", "dev-dependencies"):
			for _, e := range t.Entries {
				if len(e.Key) == 1 {
					cur.devGroups[e.Key[0]] = append(cur.devGroups[e.Key[0]], names(e.Value)...)
				}
			}
		case len(t.Name) > 0 && t.Name[0] == "package":
			// [package.metadata] and other sub-tables: not needed.
		default:
			cur = nil
		}
	}
	edges := map[string][]string{}
	for _, p := range pkgs {
		n := pypi.Normalize(p.d.Name)
		edges[n] = append(edges[n], p.deps...)
		edges[n] = append(edges[n], p.opt...)
		for _, g := range p.devGroups {
			edges[n] = append(edges[n], g...)
		}
	}
	reach := func(start []string) map[string]bool {
		seen := map[string]bool{}
		queue := append([]string(nil), start...)
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			if seen[n] {
				continue
			}
			seen[n] = true
			queue = append(queue, edges[n]...)
		}
		return seen
	}
	var runtimeStart, devStart []string
	devVia := map[string]string{}
	hasRoot := false
	for _, p := range pkgs {
		if !p.root {
			continue
		}
		hasRoot = true
		runtimeStart = append(runtimeStart, pypi.Normalize(p.d.Name))
	}
	// Runtime: roots and what their dependencies / extras reach, without
	// following dev groups of the roots themselves.
	runtime := map[string]bool{}
	if hasRoot {
		saved := map[string][]string{}
		for _, p := range pkgs {
			if p.root {
				n := pypi.Normalize(p.d.Name)
				saved[n] = edges[n]
				edges[n] = append(append([]string(nil), p.deps...), p.opt...)
			}
		}
		runtime = reach(runtimeStart)
		for n, e := range saved {
			edges[n] = e
		}
		for _, p := range pkgs {
			if !p.root {
				continue
			}
			groups := make([]string, 0, len(p.devGroups))
			for g := range p.devGroups {
				groups = append(groups, g)
			}
			sort.Strings(groups)
			for _, g := range groups {
				for _, n := range p.devGroups[g] {
					devStart = append(devStart, n)
					if devVia[n] == "" {
						devVia[n] = g
					}
				}
			}
		}
	}
	dev := reach(devStart)
	var out []PyDep
	for _, p := range pkgs {
		if p.root || p.d.Name == "" {
			continue // the project itself
		}
		d := p.d
		n := pypi.Normalize(d.Name)
		if hasRoot && dev[n] && !runtime[n] {
			if g := devVia[n]; g != "" {
				d.Dev = fmt.Sprintf("uv.lock dependency group %s", g)
			} else {
				d.Dev = "uv.lock: reached only from dependency groups"
			}
		}
		out = append(out, d)
	}
	return out
}
