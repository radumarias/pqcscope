// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"path/filepath"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

// SyntaxErrorLine parses src with the grammar of lang (rust, go, java,
// python or node; path picks the TypeScript, TSX or JavaScript grammar) and
// returns the 1-based line of the first syntax error (an ERROR or MISSING
// node), or 0 when the file parses cleanly or lang has no grammar here. The
// detectors still analyse a file with errors, but code in the broken region
// can be missed.
func SyntaxErrorLine(lang, path string, src []byte) int {
	var g *grammar
	switch lang {
	case "rust":
		if filepath.Base(path) == "Cargo.toml" || filepath.Base(path) == "Cargo.lock" {
			return 0
		}
		g = rustGrammar
	case "go":
		if filepath.Base(path) == "go.mod" {
			return 0
		}
		g = goGrammar
	case "java":
		g = javaGrammar
	case "python":
		g = pythonGrammar
	case "node":
		g = nodeGrammarFor(path)
	default:
		return 0
	}
	if err := g.load(); err != nil {
		return 0
	}
	p := sitter.NewParser()
	defer p.Close()
	if err := p.SetLanguage(g.lang); err != nil {
		return 0
	}
	tree := p.Parse(src, nil)
	if tree == nil {
		return 1
	}
	defer tree.Close()
	n := tree.RootNode()
	if !n.HasError() {
		return 0
	}
	// Descend into the first child that contains an error until the error
	// node itself. The depth bound keeps hostile input from looping long.
	for depth := 0; depth < 10000; depth++ {
		if n.IsError() || n.IsMissing() {
			break
		}
		var next *sitter.Node
		for i := uint(0); i < n.ChildCount(); i++ {
			c := n.Child(i)
			if c != nil && (c.HasError() || c.IsError() || c.IsMissing()) {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		n = next
	}
	return int(n.StartPosition().Row) + 1
}
