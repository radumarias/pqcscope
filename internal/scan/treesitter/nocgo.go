// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build !cgo

package treesitter

import "github.com/radumarias/pqcscope/internal/finding"

// Available reports whether the tree-sitter layer was compiled in (it needs cgo).
const Available = false

// AnalyzeRust is a no-op without cgo.
func AnalyzeRust(path string, src []byte) []finding.Finding { return nil }

// AnalyzeGo is a no-op without cgo.
func AnalyzeGo(path string, src []byte) []finding.Finding { return nil }

// AnalyzeJava is a no-op without cgo.
func AnalyzeJava(path string, src []byte) []finding.Finding { return nil }

// AnalyzePython is a no-op without cgo.
func AnalyzePython(path string, src []byte) []finding.Finding { return nil }

// AnalyzeNode is a no-op without cgo.
func AnalyzeNode(path string, src []byte) []finding.Finding { return nil }

// AnalyzePythonProject is a no-op without cgo.
func AnalyzePythonProject(path string, src []byte, ix *PyIndex) []finding.Finding { return nil }

// Add is a no-op without cgo.
func (ix *PyIndex) Add(rel string, src []byte) {}

// AddWrappers is a no-op without cgo.
func (ix *PyIndex) AddWrappers(rel string, src []byte) {}
