// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	sitter "github.com/tree-sitter/go-tree-sitter"

	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

// Add is pass 1 of the project index: it records the module-level imports,
// star imports, __all__ and constants of one file. Call it for every file
// before AddWrappers or any AnalyzePythonProject.
func (ix *PyIndex) Add(rel string, src []byte) {
	m := ix.module(rel)
	if m == nil {
		return
	}
	a, tree, ok := newPyAnalyzer(rel, src, ix, true, false)
	if !ok {
		return
	}
	defer tree.Close()
	for k, v := range a.imports {
		m.imports[k] = v
	}
	if q, ok := a.seqs[pyKey{0, "__all__"}]; ok {
		m.all, m.hasAll = q, true
	}
	exported := func(k pyKey) bool {
		return k.scope == 0 && (a.modLvl[k.name] || containsDot(k.name))
	}
	set := func(k pyKey, f func(c *pyConst)) {
		if !exported(k) {
			return
		}
		c := m.consts[k.name]
		c.line, c.module = a.lines[k], m
		f(&c)
		m.consts[k.name] = c
	}
	for k, v := range a.strs {
		v := v
		set(k, func(c *pyConst) { c.str, c.strOK = v, true })
	}
	for k, v := range a.ints {
		v := v
		set(k, func(c *pyConst) { c.num, c.numOK = v, true })
	}
	for k, v := range a.seqs {
		v := v
		set(k, func(c *pyConst) { c.seq, c.seqOK = v, true })
	}
}

func containsDot(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			return true
		}
	}
	return false
}

// AddWrappers is pass 2: for files with module-level functions it records
// the functions that return a call the detector classifies (directly or
// through a local variable that is assigned once and returned). Wrappers are
// one level deep: this pass does not apply other wrappers.
func (ix *PyIndex) AddWrappers(rel string, src []byte) {
	m := ix.module(rel)
	if m == nil || !m.funcs {
		return
	}
	a, tree, ok := newPyAnalyzer(rel, src, ix, false, true)
	if !ok {
		return
	}
	defer tree.Close()
	root := tree.RootNode()
	for i := uint(0); i < root.NamedChildCount(); i++ {
		st := root.NamedChild(i)
		if st == nil {
			continue
		}
		def := *st
		if def.Kind() == "decorated_definition" {
			d, ok := field(def, "definition")
			if !ok {
				continue
			}
			def = d
		}
		if def.Kind() != "function_definition" {
			continue
		}
		nm, ok1 := field(def, "name")
		body, ok2 := field(def, "body")
		if !ok1 || !ok2 {
			continue
		}
		name := a.text(nm)
		for _, ret := range pyReturns(body, 0) {
			ch := namedChildren(ret)
			if len(ch) != 1 {
				continue
			}
			call, ok := ch[0], ch[0].Kind() == "call"
			if ch[0].Kind() == "identifier" {
				call, ok = a.calls[pyKey{def.StartByte() + 1, a.text(ch[0])}]
			}
			if !ok {
				continue
			}
			fn, ok := field(call, "function")
			if !ok {
				continue
			}
			for _, r := range a.recs {
				if r.start == fn.StartByte() && !r.hidden && r.cls.Category != cat.CatAcceptable {
					m.wraps[name] = append(m.wraps[name], pyWrap{rule: r.rule, title: r.title, api: r.api, library: r.library, cls: r.cls, line: r.line})
				}
			}
		}
	}
}

// pyReturns collects the return statements of a function body without
// entering nested functions, classes or lambdas.
func pyReturns(n sitter.Node, depth int) []sitter.Node {
	if depth > 200 {
		return nil
	}
	var out []sitter.Node
	for i := uint(0); i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		if ch == nil {
			continue
		}
		switch ch.Kind() {
		case "return_statement":
			out = append(out, *ch)
		case "function_definition", "class_definition", "lambda":
		default:
			out = append(out, pyReturns(*ch, depth+1)...)
		}
	}
	return out
}
