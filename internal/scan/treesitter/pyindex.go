// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"path"
	"sort"
	"strings"

	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

// PyIndex is a project-local symbol table for the Python modules of one
// scan root, used to correlate imports and uses across files (cgo builds;
// without cgo it stays empty). It is built in two passes before the
// per-file analysis:
//
//  1. Add records, per module, the names bound by module-level imports
//     (relative imports resolved against the module's package, star imports
//     and __all__), and module-level and top-level class constants: strings,
//     string lists/tuples/sets and integers.
//  2. AddWrappers analyses the modules that have module-level functions and
//     records "wrappers": functions whose return value is a call the
//     detector classifies (def make_key(): return rsa.generate_private_key(...),
//     also through a local variable that is returned).
//
// During the analysis, an import that names a project module is resolved
// through re-exports (from .a import _rsa in a package __init__.py, then
// from pkg import _rsa elsewhere) to the crypto API it stands for; a call to
// a wrapper from another module is reported at the call site; and constants
// imported from another module (JWT algorithm lists, key sizes) are
// evaluated. Limits: re-export chains are followed up to pyMaxResolve hops;
// wrappers are one level deep (a function returning a wrapper's result is
// not a wrapper itself) and only module-level functions count (no methods,
// no calls through attributes of instances); there is no data flow through
// function arguments or across assignments in other modules beyond simple
// constants.
type PyIndex struct {
	root  string                 // base name of the scan root (for a root that is itself a package)
	mods  map[string][]*pyModule // dotted name -> candidates
	byRel map[string]*pyModule
}

// pyMaxResolve bounds how many re-export hops one name resolution follows.
const pyMaxResolve = 12

type pyModule struct {
	name, rel, dir string
	pkg            string // package for relative imports; "" for a top-level script
	isInit         bool
	imports        map[string]string // module-level name -> absolute dotted target
	stars          []string          // star-imported modules (absolute)
	all            []string          // __all__, when given
	hasAll         bool
	consts         map[string]pyConst // NAME or Class.NAME
	wraps          map[string][]pyWrap
	funcs          bool // has module-level functions (candidates for wrappers)
}

type pyConst struct {
	str    string
	strOK  bool
	seq    []string
	seqOK  bool
	num    int
	numOK  bool
	line   int
	module *pyModule
}

type pyWrap struct {
	rule, title, api, library string
	cls                       cat.Class
	line                      int
}

// NewPyIndex prepares an index for the given .py files (paths relative to
// the scan root, slash-separated). rootName is the base name of the scan
// root, used as the package name when the root itself has an __init__.py.
func NewPyIndex(rootName string, rels []string) *PyIndex {
	ix := &PyIndex{root: rootName, mods: map[string][]*pyModule{}, byRel: map[string]*pyModule{}}
	hasInit := map[string]bool{}
	for _, r := range rels {
		if path.Base(r) == "__init__.py" {
			hasInit[path.Dir(r)] = true
		}
	}
	sort.Strings(rels)
	for _, r := range rels {
		dir := path.Dir(r)
		base := strings.TrimSuffix(path.Base(r), ".py")
		var parts []string
		for d := dir; hasInit[d]; d = path.Dir(d) {
			if d == "." {
				if rootName != "" && rootName != "." && rootName != "/" {
					parts = append([]string{rootName}, parts...)
				}
				break
			}
			parts = append([]string{path.Base(d)}, parts...)
		}
		m := &pyModule{rel: r, dir: dir, isInit: base == "__init__",
			imports: map[string]string{}, consts: map[string]pyConst{}, wraps: map[string][]pyWrap{}}
		if m.isInit {
			m.name = strings.Join(parts, ".")
			m.pkg = m.name
		} else {
			m.name = strings.Join(append(parts, base), ".")
			m.pkg = strings.Join(parts, ".")
		}
		ix.byRel[r] = m
		if m.name != "" {
			ix.mods[m.name] = append(ix.mods[m.name], m)
		}
		// Also register the path from the scan root (src/pkg/mod.py ->
		// src.pkg.mod) for namespace packages without __init__.py.
		full := strings.TrimSuffix(r, ".py")
		full = strings.TrimSuffix(strings.TrimSuffix(full, "__init__"), "/")
		full = strings.ReplaceAll(full, "/", ".")
		if full != "" && full != m.name {
			ix.mods[full] = append(ix.mods[full], m)
		}
	}
	return ix
}

func (ix *PyIndex) module(rel string) *pyModule {
	if ix == nil {
		return nil
	}
	return ix.byRel[rel]
}

// lookup finds the module with an absolute dotted name. Ambiguous names
// (two top-level scripts called utils.py) resolve to the candidate in the
// importer's directory, else the one sharing the longest directory prefix,
// else nothing.
func (ix *PyIndex) lookup(name string, from *pyModule) *pyModule {
	c := ix.mods[name]
	switch len(c) {
	case 0:
		return nil
	case 1:
		return c[0]
	}
	if from == nil {
		return nil
	}
	best, bestLen, tie := (*pyModule)(nil), -1, false
	for _, m := range c {
		l := commonDirLen(m.dir, from.dir)
		switch {
		case l > bestLen:
			best, bestLen, tie = m, l, false
		case l == bestLen:
			tie = true
		}
	}
	if tie {
		return nil
	}
	return best
}

func commonDirLen(a, b string) int {
	pa, pb := strings.Split(a, "/"), strings.Split(b, "/")
	n := 0
	for n < len(pa) && n < len(pb) && pa[n] == pb[n] {
		n++
	}
	return n
}

// absModule turns a relative import (level dots, then name) in module m into
// an absolute module name, or "" when it leaves the package.
func (m *pyModule) absModule(level int, name string) string {
	if m == nil || level <= 0 {
		return name
	}
	if m.pkg == "" {
		return ""
	}
	parts := strings.Split(m.pkg, ".")
	if level-1 > len(parts)-1 {
		return ""
	}
	base := strings.Join(parts[:len(parts)-(level-1)], ".")
	if name == "" {
		return base
	}
	return base + "." + name
}

// exports returns the names a star import of m binds.
func (m *pyModule) exports() []string {
	if m.hasAll {
		return m.all
	}
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if n != "" && !strings.HasPrefix(n, "_") && !strings.Contains(n, ".") && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for n := range m.imports {
		add(n)
	}
	for n := range m.consts {
		add(n)
	}
	for n := range m.wraps {
		add(n)
	}
	sort.Strings(out)
	return out
}

func (m *pyModule) binds(name string) bool {
	if _, ok := m.imports[name]; ok {
		return true
	}
	if _, ok := m.consts[name]; ok {
		return true
	}
	_, ok := m.wraps[name]
	return ok
}

// pyResolved is the result of resolving a dotted path through the index.
type pyResolved struct {
	path string
	via  []string  // project files whose re-exports were followed
	mod  *pyModule // project module the path ends in, if any
	sym  string    // symbol in mod ("" for the module itself)
	rest string    // attribute path after sym (Class.ATTR -> "ATTR")
}

// resolve rewrites a dotted path whose prefix is a project module: a name
// that module imports is replaced by its target, repeatedly.
func (ix *PyIndex) resolve(p string, from *pyModule) pyResolved {
	r := pyResolved{path: p}
	if ix == nil || p == "" {
		return r
	}
	for hop := 0; hop < pyMaxResolve; hop++ {
		parts := strings.Split(r.path, ".")
		var m *pyModule
		k := 0
		for k = len(parts); k >= 1; k-- {
			if m = ix.lookup(strings.Join(parts[:k], "."), from); m != nil {
				break
			}
		}
		if m == nil {
			r.mod, r.sym, r.rest = nil, "", ""
			return r
		}
		r.mod, r.sym, r.rest = m, "", ""
		if k == len(parts) {
			return r
		}
		sym, rest := parts[k], parts[k+1:]
		r.sym, r.rest = sym, strings.Join(rest, ".")
		next := ""
		if t, ok := m.imports[sym]; ok {
			next = t
		} else if _, ok := m.consts[sym]; !ok {
			if _, ok := m.wraps[sym]; !ok {
				for _, s := range m.stars {
					if sm := ix.lookup(s, m); sm != nil && sm != m && sm.binds(sym) {
						next = s + "." + sym
						break
					}
				}
			}
		}
		if next == "" {
			return r
		}
		if len(rest) > 0 {
			next += "." + strings.Join(rest, ".")
		}
		r.via = append(r.via, m.rel)
		r.path = next
		from = m
	}
	return r
}

// constOf returns the project constant a resolved path names.
func (ix *PyIndex) constOf(r pyResolved) (pyConst, bool) {
	if ix == nil || r.mod == nil || r.sym == "" {
		return pyConst{}, false
	}
	key := r.sym
	if r.rest != "" {
		key += "." + r.rest
	}
	c, ok := r.mod.consts[key]
	return c, ok
}

func (ix *PyIndex) wrapsOf(r pyResolved) []pyWrap {
	if ix == nil || r.mod == nil || r.sym == "" || r.rest != "" {
		return nil
	}
	return r.mod.wraps[r.sym]
}

// NeedsWrapperPass reports whether AddWrappers should analyse rel.
func (ix *PyIndex) NeedsWrapperPass(rel string) bool {
	m := ix.module(rel)
	return m != nil && m.funcs
}
