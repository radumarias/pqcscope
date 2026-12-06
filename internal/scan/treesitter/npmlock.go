// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/rules/npm"
	cat "github.com/radumarias/pqcscope/internal/scan/java"
	"github.com/radumarias/pqcscope/internal/severity"
)

// Node dependency files: package-lock.json / npm-shrinkwrap.json (lockfile
// v1 "dependencies" tree and v2/v3 "packages" map), yarn.lock (classic v1
// and Berry) and package.json, matched against the curated list in
// internal/rules/npm. Plain Go (no tree-sitter), so it works with and
// without cgo.

const ruleNodeLockfile = "node-lockfile-crypto"

// NpmDep is one dependency entry.
type NpmDep struct {
	Name    string // npm name (scoped names keep @scope/)
	Version string // installed / exact version, "" when unknown
	Spec    string // range as declared (package.json) or "" for lockfiles
	Line    int
	Dev     string // non-empty when the entry is dev-only: why
	Note    string // appended to the finding
	Direct  int    // 1 direct, -1 transitive, 0 unknown
}

// maxJSONDepth bounds the lockfile JSON walk.
const maxJSONDepth = 256

// jval is a decoded JSON value that remembers the line of each object key.
type jval struct {
	str   string
	isStr bool
	b     bool
	keys  []string
	lines []int
	obj   map[string]*jval
}

func (v *jval) get(k string) *jval {
	if v == nil || v.obj == nil {
		return nil
	}
	return v.obj[k]
}

func (v *jval) s(k string) string {
	if x := v.get(k); x != nil && x.isStr {
		return x.str
	}
	return ""
}

func (v *jval) truthy(k string) bool {
	x := v.get(k)
	return x != nil && x.b
}

func decodeJSONLines(src []byte) (*jval, bool) {
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.UseNumber()
	idx := newLineIndex(src)
	v, ok := decodeJV(dec, idx, 0)
	return v, ok
}

func decodeJV(dec *json.Decoder, idx lineIndex, depth int) (*jval, bool) {
	if depth > maxJSONDepth {
		return nil, false
	}
	t, err := dec.Token()
	if err != nil {
		return nil, false
	}
	switch x := t.(type) {
	case json.Delim:
		switch x {
		case '{':
			v := &jval{obj: map[string]*jval{}}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return v, false
				}
				k, _ := kt.(string)
				line := idx.line(int(dec.InputOffset()) - 1)
				child, ok := decodeJV(dec, idx, depth+1)
				if child != nil {
					if _, dup := v.obj[k]; !dup {
						v.keys = append(v.keys, k)
						v.lines = append(v.lines, line)
					}
					v.obj[k] = child
				}
				if !ok {
					return v, false
				}
			}
			if _, err := dec.Token(); err != nil {
				return v, false
			}
			return v, true
		case '[':
			for dec.More() {
				if _, ok := decodeJV(dec, idx, depth+1); !ok {
					return &jval{}, false
				}
			}
			if _, err := dec.Token(); err != nil {
				return &jval{}, false
			}
			return &jval{}, true
		}
	case string:
		return &jval{str: x, isStr: true}, true
	case bool:
		return &jval{b: x}, true
	}
	return &jval{}, true
}

// ParsePackageLock reads package-lock.json / npm-shrinkwrap.json. Lockfile
// v2 and v3 are read from the "packages" map (entries under node_modules/;
// workspace links are skipped), v1 from the nested "dependencies" tree.
// "dev": true marks dev-only entries; v2/v3 entries are marked direct when
// the root package ("") declares them. Malformed JSON returns what was read.
func ParsePackageLock(src []byte) []NpmDep {
	root, _ := decodeJSONLines(src)
	if root == nil || root.obj == nil {
		return nil
	}
	var out []NpmDep
	if pk := root.get("packages"); pk != nil && pk.obj != nil {
		direct := map[string]bool{}
		hasRoot := false
		if r := pk.get(""); r != nil {
			hasRoot = true
			for _, sec := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
				if d := r.get(sec); d != nil {
					for _, k := range d.keys {
						direct[k] = true
					}
				}
			}
		}
		for i, key := range pk.keys {
			if key == "" {
				continue
			}
			e := pk.obj[key]
			if e == nil || e.truthy("link") {
				continue
			}
			name := e.s("name")
			j := strings.LastIndex(key, "node_modules/")
			if j >= 0 {
				if name == "" {
					name = key[j+len("node_modules/"):]
				}
			} else if name == "" {
				continue // a workspace folder without a name
			}
			d := NpmDep{Name: name, Version: e.s("version"), Line: pk.lines[i]}
			if e.truthy("dev") {
				d.Dev = "package-lock.json dev"
			}
			if hasRoot {
				d.Direct = -1
				if direct[name] && strings.Count(key, "node_modules/") == 1 && strings.HasPrefix(key, "node_modules/") {
					d.Direct = 1
				}
			}
			out = append(out, d)
		}
		return out
	}
	var walk func(deps *jval, depth int)
	walk = func(deps *jval, depth int) {
		if deps == nil || deps.obj == nil || depth > maxJSONDepth {
			return
		}
		for i, name := range deps.keys {
			e := deps.obj[name]
			if e == nil || e.obj == nil {
				continue
			}
			d := NpmDep{Name: name, Version: e.s("version"), Line: deps.lines[i]}
			if e.truthy("dev") {
				d.Dev = "package-lock.json dev"
			}
			if depth > 0 {
				d.Direct = -1
			}
			out = append(out, d)
			walk(e.get("dependencies"), depth+1)
		}
	}
	walk(root.get("dependencies"), 0)
	return out
}

// ParsePackageJSON reads the dependency sections of a package.json. Version
// is set only for an exact version ("1.2.3"); ranges stay in Spec.
func ParsePackageJSON(src []byte) []NpmDep {
	root, _ := decodeJSONLines(src)
	if root == nil || root.obj == nil {
		return nil
	}
	var out []NpmDep
	for _, sec := range []string{"dependencies", "optionalDependencies", "peerDependencies", "devDependencies"} {
		d := root.get(sec)
		if d == nil || d.obj == nil {
			continue
		}
		for i, name := range d.keys {
			v := d.obj[name]
			if v == nil || !v.isStr {
				continue
			}
			dep := NpmDep{Name: name, Spec: v.str, Line: d.lines[i], Direct: 1}
			if exactSemverRe.MatchString(strings.TrimSpace(v.str)) {
				dep.Version = strings.TrimPrefix(strings.TrimSpace(v.str), "=")
			}
			if sec == "devDependencies" {
				dep.Dev = "package.json devDependencies"
			}
			out = append(out, dep)
		}
	}
	return out
}

var exactSemverRe = regexp.MustCompile(`^=?v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?$`)

// ParseYarnLock reads yarn.lock: classic v1 (`"a@^1", a@^2:` headers and
// `version "1.2.3"`) and Berry (`"a@npm:^1.0.0":` headers and
// `version: 1.2.3`). The __metadata block and workspace entries are skipped.
func ParseYarnLock(src []byte) []NpmDep {
	text := strings.TrimPrefix(strings.ReplaceAll(string(src), "\r\n", "\n"), "\ufeff")
	lines := strings.Split(text, "\n")
	var out []NpmDep
	cur := -1
	for i, raw := range lines {
		if strings.TrimSpace(raw) == "" || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		line := strings.TrimSpace(raw)
		if indent == 0 {
			cur = -1
			if !strings.HasSuffix(line, ":") {
				continue
			}
			head := strings.TrimSuffix(line, ":")
			if head == "__metadata" {
				continue
			}
			name := ""
			for _, spec := range strings.Split(head, ",") {
				n, workspace := yarnSpecName(strings.Trim(strings.TrimSpace(spec), `"`))
				if workspace {
					name = ""
					break
				}
				if n != "" && name == "" {
					name = n
				}
			}
			if name == "" {
				continue
			}
			out = append(out, NpmDep{Name: name, Line: i + 1})
			cur = len(out) - 1
			continue
		}
		if cur < 0 || indent != 2 && !(indent == 1 && raw[0] == '\t') {
			continue // only the entry's own properties, not nested dependency lists
		}
		switch {
		case strings.HasPrefix(line, "version:"):
			out[cur].Version = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "version:")), `"`)
		case strings.HasPrefix(line, "version "):
			out[cur].Version = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "version ")), `"`)
		}
	}
	return out
}

// yarnSpecName returns the package name of a yarn.lock descriptor
// ("@scope/a@^1", "a@npm:^1.0.0", alias "a@npm:b@^1" -> "b"). workspace is
// true for workspace:/link:/portal: entries.
func yarnSpecName(spec string) (name string, workspace bool) {
	if spec == "" {
		return "", false
	}
	at := strings.Index(spec[1:], "@")
	if at < 0 {
		return spec, false
	}
	at++
	name, rng := spec[:at], spec[at+1:]
	switch {
	case strings.HasPrefix(rng, "workspace:") || strings.HasPrefix(rng, "link:") || strings.HasPrefix(rng, "portal:"):
		return name, true
	case strings.HasPrefix(rng, "npm:"):
		r := strings.TrimPrefix(rng, "npm:")
		if j := strings.LastIndex(r, "@"); j > 0 { // alias: a@npm:real@^1
			return r[:j], false
		}
	case strings.HasPrefix(rng, "patch:"):
		inner := strings.TrimPrefix(rng, "patch:")
		if j := strings.Index(inner, "#"); j >= 0 {
			inner = inner[:j]
		}
		inner = strings.ReplaceAll(inner, "%3A", ":")
		if n, _ := yarnSpecName(inner); n != "" {
			return n, false
		}
	}
	return name, false
}

// NpmDepOptions carries what AnalyzeNpmDeps needs beyond the entries.
type NpmDepOptions struct {
	Format string // "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "package.json"
	Note   string // appended to every finding
}

// AnalyzeNpmDeps matches dependency entries against the curated list and
// returns one finding per package and version, at the entry's line. Dev-only
// entries are lowered one severity step; lockfile findings are capped at
// high and hash packages at medium, as for Python.
func AnalyzeNpmDeps(path string, src []byte, deps []NpmDep, opt NpmDepOptions) []finding.Finding {
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	order := make([]int, len(deps))
	for i := range order {
		order[i] = i
	}
	// Prefer a non-dev entry, then a direct one, then the first in the file.
	sort.SliceStable(order, func(i, j int) bool {
		a, b := deps[order[i]], deps[order[j]]
		if (a.Dev == "") != (b.Dev == "") {
			return a.Dev == ""
		}
		return a.Direct > b.Direct
	})
	seen := map[string]bool{}
	var out []finding.Finding
	for _, i := range order {
		d := deps[i]
		norm := npm.Normalize(d.Name)
		p, ok := npm.Lookup(norm)
		if !ok {
			continue
		}
		key := norm + "@" + d.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		r := p.Resolve(d.Version)
		c, ok := pyPackageClass(r, d.Version)
		if !ok {
			continue
		}
		sev := severityOfClass(c)
		if c.Primitive == "hash" && sev.AtLeast(severity.High) {
			sev = severity.Medium
		}
		if sev > severity.High {
			sev = severity.High
		}
		if d.Dev != "" && sev > severity.Info {
			sev--
		}
		c.Severity = sev.String()
		ver := d.Version
		if ver == "" {
			ver = "version not pinned"
			if d.Spec != "" {
				ver += " (" + d.Spec + ")"
			}
		}
		note := fmt.Sprintf("%s: %s %s.", opt.Format, d.Name, ver)
		switch d.Direct {
		case 1:
			if opt.Format != "package.json" {
				note += " Direct dependency."
			}
		case -1:
			note += " Transitive dependency."
		}
		if d.Dev != "" {
			note += " Dev-only (" + d.Dev + "), severity lowered."
		}
		if d.Note != "" {
			note += " " + d.Note
		}
		if opt.Note != "" {
			note += " " + opt.Note
		}
		if opt.Format == "package.json" {
			note += " Declared dependency only: see source findings for actual use. Source: " + r.Source
		} else {
			note += " Lockfile presence only: see source findings for actual use. Source: " + r.Source
		}
		col := 1
		if d.Line-1 < len(lines) && d.Line >= 1 {
			col = len(lines[d.Line-1]) - len(strings.TrimLeft(lines[d.Line-1], " \t")) + 1
		}
		out = append(out, cat.BuildFinding(cat.FindingSpec{
			Path: path, Lines: lines, Language: "node", Rule: ruleNodeLockfile,
			Title: "Crypto package in a Node lockfile or package.json",
			API:   opt.Format + " entry", Library: norm, Class: c,
			Line: d.Line, Col: col, Note: note,
		}))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}
