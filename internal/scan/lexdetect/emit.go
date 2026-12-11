// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package lexdetect

import (
	"fmt"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/scan/java"
)

// Emitter collects findings for one file, at most one per line, rule and
// algorithm.
type Emitter struct {
	Path, Language string
	Lines          []string
	seen           map[string]bool
	out            []finding.Finding
}

// NewEmitter returns an emitter for the file at path (as reported).
func NewEmitter(path, language, src string) *Emitter {
	return &Emitter{Path: path, Language: language, Lines: Lines(src), seen: map[string]bool{}}
}

// Add records a finding for class c at tok.
func (e *Emitter) Add(rule, title, api, library string, c java.Class, tok Token, note string) {
	key := fmt.Sprintf("%d\x00%s\x00%s", tok.Line, rule, c.Algorithm)
	if e.seen[key] {
		return
	}
	e.seen[key] = true
	e.out = append(e.out, java.BuildFinding(java.FindingSpec{
		Path: e.Path, Lines: e.Lines, Language: e.Language, Rule: rule, Title: title,
		API: api, Library: library, Class: c, Line: tok.Line, Col: tok.Col, Note: note,
	}))
}

// Findings returns what was recorded.
func (e *Emitter) Findings() []finding.Finding { return e.out }

// KeyedValue finds "'key' => value" (PHP arrays) or "key: value" / "key =
// value" anywhere in toks and returns the value tokens up to the next comma or
// closing bracket at the same depth.
func KeyedValue(toks []Token, key string) ([]Token, bool) {
	for i := 0; i+2 < len(toks); i++ {
		if (toks[i].Kind == String || toks[i].Kind == Ident) && toks[i].Text == key && toks[i+1].Kind == Punct &&
			(toks[i+1].Text == "=>" || toks[i+1].Text == ":" || toks[i+1].Text == "=") {
			var v []Token
			depth := 0
			for _, t := range toks[i+2:] {
				if t.Kind == Punct {
					switch t.Text {
					case "(", "[", "{":
						depth++
					case ")", "]", "}":
						if depth == 0 {
							return v, true
						}
						depth--
					case ",":
						if depth == 0 {
							return v, true
						}
					}
				}
				v = append(v, t)
			}
			return v, true
		}
	}
	return nil, false
}
