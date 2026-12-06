// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"strings"
)

// A small TOML reader for Cargo.toml and Cargo.lock. It keeps the line of
// every table header and key (the standard TOML libraries do not report
// positions) and understands what those files use: tables, arrays of tables,
// dotted and quoted keys, basic and literal strings (also multi-line), arrays
// and inline tables that span several lines, and comments. Values are string,
// bool, []any, map[string]any or tomlRaw (numbers, dates). A malformed line is
// skipped instead of failing the whole file; an unterminated array, inline
// table or multi-line string ends parsing at that point, and nesting deeper
// than maxTOMLDepth is rejected so hostile input cannot exhaust the stack.

type tomlRaw string

// maxTOMLDepth bounds array and inline-table nesting. Cargo files nest a few
// levels at most; the limit keeps the recursive reader from overflowing the
// goroutine stack on a crafted file.
const maxTOMLDepth = 64

type tomlEntry struct {
	Key   []string // dotted key parts
	Line  int
	Value any
}

type tomlTable struct {
	Name    []string // header parts; nil for the root table
	IsArray bool     // [[name]]
	Line    int
	Entries []tomlEntry
}

type tomlParser struct {
	s     string
	pos   int
	line  int
	depth int // current array / inline-table nesting
}

func parseTOML(src string) []tomlTable {
	p := &tomlParser{s: strings.ReplaceAll(src, "\r\n", "\n"), line: 1}
	tables := []tomlTable{{}}
	for {
		p.skipBlank()
		if p.eof() {
			break
		}
		if p.peek() == '[' {
			t, ok := p.header()
			if ok {
				tables = append(tables, t)
			} else {
				p.skipLine()
			}
			continue
		}
		start := p.pos
		line := p.line
		key, ok := p.key()
		if !ok {
			p.pos, p.line = start, line
			p.skipLine()
			continue
		}
		p.skipSpaces()
		if p.peek() != '=' {
			p.skipLine()
			continue
		}
		p.pos++
		p.skipSpaces()
		v, ok := p.value()
		if !ok {
			p.skipLine()
			continue
		}
		cur := &tables[len(tables)-1]
		cur.Entries = append(cur.Entries, tomlEntry{Key: key, Line: line, Value: v})
		p.skipToEOL()
	}
	return tables
}

func (p *tomlParser) eof() bool { return p.pos >= len(p.s) }

func (p *tomlParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.s[p.pos]
}

func (p *tomlParser) next() byte {
	c := p.peek()
	p.pos++
	if c == '\n' {
		p.line++
	}
	return c
}

func (p *tomlParser) skipSpaces() {
	for !p.eof() && (p.s[p.pos] == ' ' || p.s[p.pos] == '\t') {
		p.pos++
	}
}

// skipBlank skips whitespace, newlines and comments.
func (p *tomlParser) skipBlank() {
	for !p.eof() {
		switch p.s[p.pos] {
		case ' ', '\t', '\n':
			p.next()
		case '#':
			p.skipComment()
		default:
			return
		}
	}
}

func (p *tomlParser) skipComment() {
	for !p.eof() && p.s[p.pos] != '\n' {
		p.pos++
	}
}

func (p *tomlParser) skipLine() {
	for !p.eof() && p.s[p.pos] != '\n' {
		p.pos++
	}
	if !p.eof() {
		p.next()
	}
}

// skipToEOL skips trailing spaces and a comment after a value, then the
// newline.
func (p *tomlParser) skipToEOL() {
	p.skipSpaces()
	if p.peek() == '#' {
		p.skipComment()
	}
	if p.peek() == '\n' {
		p.next()
	} else if !p.eof() {
		p.skipLine() // garbage after the value
	}
}

func (p *tomlParser) header() (tomlTable, bool) {
	line := p.line
	p.pos++ // [
	arr := false
	if p.peek() == '[' {
		arr = true
		p.pos++
	}
	p.skipSpaces()
	parts, ok := p.keyParts(func(c byte) bool { return c == ']' })
	if !ok {
		return tomlTable{}, false
	}
	if p.peek() != ']' {
		return tomlTable{}, false
	}
	p.pos++
	if arr {
		if p.peek() != ']' {
			return tomlTable{}, false
		}
		p.pos++
	}
	p.skipToEOL()
	return tomlTable{Name: parts, IsArray: arr, Line: line}, true
}

func (p *tomlParser) key() ([]string, bool) {
	return p.keyParts(func(c byte) bool { return c == '=' })
}

// keyParts reads dotted key parts up to (not including) a terminator.
func (p *tomlParser) keyParts(term func(byte) bool) ([]string, bool) {
	var parts []string
	for {
		p.skipSpaces()
		c := p.peek()
		var part string
		switch {
		case c == '"':
			s, ok := p.basicString()
			if !ok {
				return nil, false
			}
			part = s
		case c == '\'':
			s, ok := p.literalString()
			if !ok {
				return nil, false
			}
			part = s
		default:
			start := p.pos
			for !p.eof() {
				ch := p.s[p.pos]
				if ch == '.' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '#' || term(ch) {
					break
				}
				p.pos++
			}
			part = p.s[start:p.pos]
			if part == "" {
				return nil, false
			}
		}
		parts = append(parts, part)
		p.skipSpaces()
		if p.peek() == '.' {
			p.pos++
			continue
		}
		return parts, true
	}
}

func (p *tomlParser) value() (any, bool) {
	switch c := p.peek(); {
	case c == '"':
		return p.basicStringAny()
	case c == '\'':
		return p.literalStringAny()
	case c == '[':
		return p.array()
	case c == '{':
		return p.inlineTable()
	case c == 0 || c == '\n':
		return nil, false
	}
	start := p.pos
	for !p.eof() {
		ch := p.s[p.pos]
		if ch == ',' || ch == ']' || ch == '}' || ch == '\n' || ch == '#' || ch == ' ' || ch == '\t' {
			break
		}
		p.pos++
	}
	tok := p.s[start:p.pos]
	if tok == "" {
		return nil, false
	}
	switch tok {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return tomlRaw(tok), true
}

func (p *tomlParser) basicStringAny() (any, bool) { s, ok := p.basicString(); return s, ok }

func (p *tomlParser) literalStringAny() (any, bool) { s, ok := p.literalString(); return s, ok }

func (p *tomlParser) basicString() (string, bool) {
	if strings.HasPrefix(p.s[p.pos:], `"""`) {
		p.pos += 3
		if p.peek() == '\n' {
			p.next()
		}
		var b strings.Builder
		for !p.eof() {
			if strings.HasPrefix(p.s[p.pos:], `"""`) {
				p.pos += 3
				return b.String(), true
			}
			c := p.next()
			if c == '\\' && !p.eof() {
				b.WriteByte(unescape(p.next()))
				continue
			}
			b.WriteByte(c)
		}
		return "", false
	}
	p.pos++
	var b strings.Builder
	for !p.eof() {
		c := p.s[p.pos]
		switch c {
		case '"':
			p.pos++
			return b.String(), true
		case '\n':
			return "", false
		case '\\':
			p.pos++
			if p.eof() {
				return "", false
			}
			b.WriteByte(unescape(p.s[p.pos]))
			p.pos++
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
	return "", false
}

func unescape(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 't':
		return '\t'
	case 'r':
		return '\r'
	}
	return c
}

func (p *tomlParser) literalString() (string, bool) {
	if strings.HasPrefix(p.s[p.pos:], `'''`) {
		p.pos += 3
		if p.peek() == '\n' {
			p.next()
		}
		start := p.pos
		for !p.eof() {
			if strings.HasPrefix(p.s[p.pos:], `'''`) {
				s := p.s[start:p.pos]
				p.pos += 3
				return s, true
			}
			p.next()
		}
		return "", false
	}
	p.pos++
	start := p.pos
	for !p.eof() {
		c := p.s[p.pos]
		if c == '\'' {
			s := p.s[start:p.pos]
			p.pos++
			return s, true
		}
		if c == '\n' {
			return "", false
		}
		p.pos++
	}
	return "", false
}

func (p *tomlParser) array() (any, bool) {
	if p.depth >= maxTOMLDepth {
		return nil, false
	}
	p.depth++
	defer func() { p.depth-- }()
	p.pos++ // [
	out := []any{}
	for {
		p.skipBlank()
		if p.eof() {
			return nil, false
		}
		if p.peek() == ']' {
			p.pos++
			return out, true
		}
		v, ok := p.value()
		if !ok {
			return nil, false
		}
		out = append(out, v)
		p.skipBlank()
		if p.peek() == ',' {
			p.pos++
		}
	}
}

func (p *tomlParser) inlineTable() (any, bool) {
	if p.depth >= maxTOMLDepth {
		return nil, false
	}
	p.depth++
	defer func() { p.depth-- }()
	p.pos++ // {
	out := map[string]any{}
	for {
		p.skipBlank()
		if p.eof() {
			return nil, false
		}
		if p.peek() == '}' {
			p.pos++
			return out, true
		}
		key, ok := p.key()
		if !ok {
			return nil, false
		}
		p.skipSpaces()
		if p.peek() != '=' {
			return nil, false
		}
		p.pos++
		p.skipSpaces()
		v, ok := p.value()
		if !ok {
			return nil, false
		}
		setPath(out, key, v)
		p.skipBlank()
		if p.peek() == ',' {
			p.pos++
		}
	}
}

// setPath stores v under a dotted key path in m.
func setPath(m map[string]any, key []string, v any) {
	for _, k := range key[:len(key)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			m[k] = next
		}
		m = next
	}
	m[key[len(key)-1]] = v
}

func asString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case tomlRaw:
		return string(x), true
	}
	return "", false
}

func asStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
