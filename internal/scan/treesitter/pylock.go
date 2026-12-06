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
	"github.com/radumarias/pqcscope/internal/rules/pypi"
	cat "github.com/radumarias/pqcscope/internal/scan/java"
	"github.com/radumarias/pqcscope/internal/severity"
)

// Python dependency files: requirements*.txt, Pipfile.lock and poetry.lock
// (pyproject.toml and uv.lock are parsed in pyproject.go), matched against the curated list in internal/rules/pypi. Plain Go (no
// tree-sitter), so it works with and without cgo.

const rulePyLockfile = "python-lockfile-crypto"

// PyDep is one dependency entry.
type PyDep struct {
	Name    string   // as written
	Version string   // exact pinned / locked version, "" when unknown
	Spec    string   // specifier as written (">=41,<43", "@ https://...", "editable")
	Extras  []string // requested extras (requirements files only)
	Line    int
	Dev     string // non-empty when the entry is dev-only: why
	Note    string // appended to the finding (e.g. "Declared in pyproject.toml:12.")
}

// PyInclude is a -r / -c reference in a requirements file.
type PyInclude struct {
	Path       string
	Line       int
	Constraint bool // -c: restricts versions, installs nothing
}

var (
	reqNameRe    = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[^\]]*\])?\s*(.*)$`)
	reqOptRe     = regexp.MustCompile(`\s--?[A-Za-z]`)
	reqCommentRe = regexp.MustCompile(`(^|\s)#.*$`)
	eggRe        = regexp.MustCompile(`[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)`)
	directRefRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*@\s*\S`)
)

// ParseRequirements reads a pip requirements file: comments, line
// continuations, -r/-c includes, -e editables, extras, environment markers,
// per-requirement options such as --hash, and pinned (==, ===) or unpinned
// specifiers. Unknown options and unparsable lines are skipped.
func ParseRequirements(src []byte) ([]PyDep, []PyInclude) {
	text := strings.ReplaceAll(string(src), "\r\n", "\n")
	text = strings.TrimPrefix(text, "\ufeff")
	phys := strings.Split(text, "\n")
	var deps []PyDep
	var incs []PyInclude
	for i := 0; i < len(phys); i++ {
		start := i + 1
		line := reqCommentRe.ReplaceAllString(strings.TrimRight(phys[i], "\r"), "")
		for strings.HasSuffix(strings.TrimRight(line, " \t"), `\`) && i+1 < len(phys) {
			line = strings.TrimSuffix(strings.TrimRight(line, " \t"), `\`)
			i++
			line += " " + reqCommentRe.ReplaceAllString(strings.TrimRight(phys[i], "\r"), "")
		}
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimRight(line, " \t"), `\`))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "-") {
			opt, val := splitOption(line)
			switch opt {
			case "-r", "--requirement":
				if val != "" {
					incs = append(incs, PyInclude{Path: val, Line: start})
				}
			case "-c", "--constraint":
				if val != "" {
					incs = append(incs, PyInclude{Path: val, Line: start, Constraint: true})
				}
			case "-e", "--editable":
				if m := eggRe.FindStringSubmatch(val); m != nil {
					deps = append(deps, PyDep{Name: m[1], Spec: "editable " + val, Line: start})
				}
			}
			continue
		}
		if d, ok := parseRequirement(line); ok {
			d.Line = start
			deps = append(deps, d)
		}
	}
	return deps, incs
}

// splitOption splits "-r file", "-rfile", "--requirement=file" and
// "--requirement file".
func splitOption(line string) (string, string) {
	if strings.HasPrefix(line, "--") {
		if i := strings.IndexAny(line, "= \t"); i > 0 {
			return line[:i], strings.TrimSpace(line[i+1:])
		}
		return line, ""
	}
	if len(line) < 2 {
		return line, ""
	}
	return line[:2], strings.TrimSpace(line[2:])
}

func parseRequirement(line string) (PyDep, bool) {
	// Direct references (name @ url) and URL/path lines.
	direct := directRefRe.MatchString(line)
	if !direct && (strings.Contains(line, "://") || strings.HasPrefix(line, ".") || strings.HasPrefix(line, "/")) {
		if m := eggRe.FindStringSubmatch(line); m != nil {
			return PyDep{Name: m[1], Spec: line}, true
		}
		return PyDep{}, false
	}
	if loc := reqOptRe.FindStringIndex(line); loc != nil {
		line = strings.TrimSpace(line[:loc[0]]) // --hash=..., --config-settings ...
	}
	if direct {
		if i := strings.Index(line, " ;"); i >= 0 {
			line = line[:i]
		}
	} else if i := strings.IndexByte(line, ';'); i >= 0 {
		line = line[:i] // environment marker
	}
	m := reqNameRe.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return PyDep{}, false
	}
	d := PyDep{Name: m[1]}
	if m[2] != "" {
		for _, e := range strings.Split(strings.Trim(m[2], "[]"), ",") {
			if e = strings.TrimSpace(e); e != "" {
				d.Extras = append(d.Extras, pypi.Normalize(e))
			}
		}
	}
	rest := strings.TrimSpace(m[3])
	rest = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(rest, "("), ")"))
	d.Spec = rest
	if strings.HasPrefix(rest, "@") {
		return d, true
	}
	if rest != "" && !strings.ContainsAny(rest[:1], "=<>!~") {
		return PyDep{}, false // not a requirement line
	}
	d.Version = pinnedVersion(rest)
	return d, true
}

// pinnedVersion returns the version of a single ==/=== clause without a
// wildcard, or "".
func pinnedVersion(spec string) string {
	if spec == "" || strings.Contains(spec, ",") {
		return ""
	}
	s := strings.TrimSpace(spec)
	switch {
	case strings.HasPrefix(s, "==="):
		s = s[3:]
	case strings.HasPrefix(s, "=="):
		s = s[2:]
	default:
		return ""
	}
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "*") || strings.ContainsAny(s, " \t") {
		return ""
	}
	return s
}

// ParsePipfileLock reads the "default" and "develop" sections of a
// Pipfile.lock. Lines are taken from the decoder's offset after each package
// key. Malformed JSON stops parsing; what was read so far is returned.
func ParsePipfileLock(src []byte) []PyDep {
	dec := json.NewDecoder(bytes.NewReader(src))
	idx := newLineIndex(src)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var out []PyDep
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return out
		}
		section, _ := kt.(string)
		if section != "default" && section != "develop" {
			var skip json.RawMessage
			if dec.Decode(&skip) != nil {
				return out
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('{') {
			return out
		}
		for dec.More() {
			nt, err := dec.Token()
			if err != nil {
				return out
			}
			name, _ := nt.(string)
			line := idx.line(int(dec.InputOffset()))
			var raw json.RawMessage
			if dec.Decode(&raw) != nil {
				return out
			}
			var v map[string]any
			_ = json.Unmarshal(raw, &v)
			d := PyDep{Name: name, Line: line}
			if s, ok := v["version"].(string); ok {
				d.Spec = s
				d.Version = pinnedVersion(s)
			}
			if section == "develop" {
				d.Dev = "Pipfile.lock develop section"
			}
			if name != "" {
				out = append(out, d)
			}
		}
		if _, err := dec.Token(); err != nil {
			return out
		}
	}
	return out
}

// ParsePoetryLock reads the [[package]] tables of a poetry.lock. Poetry 1.x
// marks dev packages with category = "dev"; lock format 2 (Poetry 2) lists
// groups, and a package outside the "main" group is dev-only.
func ParsePoetryLock(src []byte) []PyDep {
	var out []PyDep
	for _, t := range parseTOML(string(src)) {
		if !t.IsArray || len(t.Name) != 1 || t.Name[0] != "package" {
			continue
		}
		d := PyDep{Line: t.Line}
		var groups []string
		for _, e := range t.Entries {
			if len(e.Key) != 1 {
				continue
			}
			switch e.Key[0] {
			case "name":
				d.Name, _ = asString(e.Value)
				d.Line = e.Line
			case "version":
				d.Version, _ = asString(e.Value)
				d.Spec = d.Version
			case "category":
				if c, _ := asString(e.Value); c == "dev" {
					d.Dev = `poetry.lock category "dev"`
				}
			case "groups":
				groups = asStrings(e.Value)
			}
		}
		if len(groups) > 0 {
			main := false
			for _, g := range groups {
				if g == "main" {
					main = true
				}
			}
			if !main {
				d.Dev = fmt.Sprintf("poetry.lock groups %s", strings.Join(groups, ", "))
			}
		}
		if d.Name != "" {
			out = append(out, d)
		}
	}
	return out
}

type lineIndex []int

func newLineIndex(src []byte) lineIndex {
	idx := lineIndex{0}
	for i, b := range src {
		if b == '\n' {
			idx = append(idx, i+1)
		}
	}
	return idx
}

// line returns the 1-based line of byte offset off.
func (l lineIndex) line(off int) int {
	return sort.Search(len(l), func(i int) bool { return l[i] > off })
}

// PyDepOptions carries what AnalyzePyDeps needs beyond the entries.
type PyDepOptions struct {
	Format  string          // "requirements", "Pipfile.lock", "poetry.lock", "pyproject.toml", "uv.lock"
	Present map[string]bool // normalised names in the same file or include tree
	Note    string          // appended to every finding (e.g. "Included from requirements.txt:3.")
	DevFile string          // non-empty when the whole file is dev-only by name
}

// AnalyzePyDeps matches dependency entries against the curated list and
// returns one finding per package and version, at the entry's line.
func AnalyzePyDeps(path string, src []byte, deps []PyDep, opt PyDepOptions) []finding.Finding {
	lines := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	// Prefer a default (non-dev) entry over a dev entry of the same package.
	order := make([]int, len(deps))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool { return deps[order[i]].Dev == "" && deps[order[j]].Dev != "" })
	seen := map[string]bool{}
	var out []finding.Finding
	for _, i := range order {
		d := deps[i]
		norm := pypi.Normalize(d.Name)
		p, ok := pypi.Lookup(norm)
		if !ok {
			continue
		}
		key := norm + "@" + d.Version
		if seen[key] {
			continue
		}
		if len(p.RequiresAny) > 0 && !requiresMet(p, d, opt.Present) {
			continue
		}
		seen[key] = true
		r := p.Resolve(d.Version)
		c, ok := pyPackageClass(r, d.Version)
		if !ok {
			continue
		}
		dev := d.Dev
		if dev == "" {
			dev = opt.DevFile
		}
		sev := severityOfClass(c)
		if c.Primitive == "hash" && sev.AtLeast(severity.High) {
			sev = severity.Medium
		}
		if sev > severity.High {
			sev = severity.High
		}
		if dev != "" && sev > severity.Info {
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
		if dev != "" {
			note += " Dev-only (" + dev + "), severity lowered."
		}
		if d.Note != "" {
			note += " " + d.Note
		}
		if opt.Note != "" {
			note += " " + opt.Note
		}
		if opt.Format == "pyproject.toml" {
			note += " Declared dependency only: see source findings for actual use. Source: " + r.Source
		} else {
			note += " Lockfile presence only: see source findings for actual use. Source: " + r.Source
		}
		col := 1
		if d.Line-1 < len(lines) && d.Line >= 1 {
			col = len(lines[d.Line-1]) - len(strings.TrimLeft(lines[d.Line-1], " \t")) + 1
		}
		out = append(out, cat.BuildFinding(cat.FindingSpec{
			Path: path, Lines: lines, Language: "python", Rule: rulePyLockfile,
			Title: "Crypto package in a Python requirements or lock file",
			API:   opt.Format + " entry", Library: norm, Class: c,
			Line: d.Line, Col: col, Note: note,
		}))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

func requiresMet(p *pypi.Package, d PyDep, present map[string]bool) bool {
	for _, r := range p.RequiresAny {
		if present[r] {
			return true
		}
	}
	for _, e := range p.Extras {
		for _, x := range d.Extras {
			if x == e {
				return true
			}
		}
	}
	return false
}

func severityOfClass(c cat.Class) severity.Level {
	s := c.Severity
	if s == "" {
		s = cat.Severity(c.Category)
	}
	lvl, _ := severity.Parse(s)
	return lvl
}

func pyPackageClass(r pypi.Package, version string) (cat.Class, bool) {
	rec := r.Recommendation
	if a, ok := recAliases[rec]; ok {
		rec = a
	}
	why := strings.ReplaceAll(r.Why, "{version}", version)
	oid := cat.OIDFor(r.OID)
	var c cat.Class
	switch r.Verdict {
	case pypi.VerdictQuantumVulnerable:
		c = cat.QuantumVulnerable(r.Algorithm, r.Primitive, oid, r.Priority, rec)
		if r.Inventory {
			c.Reason = fmt.Sprintf("%s: %s Its public-key algorithms are classically secure, quantum-vulnerable (Shor); NIST IR 8547 deprecates them after 2030.", r.Algorithm, why)
		} else if why != "" {
			c.Reason += " " + why
		}
	case pypi.VerdictClassicalBroken:
		c = cat.ClassicalBroken(r.Algorithm, r.Primitive, oid, "classical", why, rec)
	case pypi.VerdictClassicalWeak:
		c = cat.ClassicalWeak(r.Algorithm, r.Primitive, oid, "classical", why, rec)
	case pypi.VerdictAcceptable:
		c = cat.Acceptable(r.Algorithm, r.Primitive, oid, why)
	default:
		return cat.Class{}, false
	}
	if r.Severity != "" {
		c.Severity = r.Severity
	}
	if r.Priority != "" {
		c.Priority = r.Priority
	}
	return c, true
}
