// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package treesitter is pqcscope's tree-sitter parsing layer for Rust, Go, Java and
// Python source. It parses each file with the official tree-sitter grammars
// (github.com/tree-sitter/go-tree-sitter plus tree-sitter-rust, -go, -java and -python),
// runs tree-sitter queries to find crypto API uses, and classifies them with
// the shared catalog in internal/scan/java, so every language reports the same
// verdicts, categories, severities and OIDs.
//
// The grammars are C code, so this layer needs cgo. Builds with
// CGO_ENABLED=0 compile the stub in nocgo.go instead: Available reports
// false, the Analyze functions return nothing, and the scanner falls back to
// the pure-Go Java lexer and the YAML substring rules for Python, Rust and Go.
package treesitter
