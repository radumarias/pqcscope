// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

// A small JavaScript/TypeScript lexer for the YAML substring rules (the
// fallback without cgo, and the rules that still run next to the tree-sitter
// detector). Without it "// crypto.createHash('md5')" in a comment would be
// reported. jsMask blanks comments, and in the code view also the contents
// of string, template and regular-expression literals. Template
// substitutions (${...}) stay code, including nested templates. Masked
// bytes become spaces; line breaks are kept, so line and column numbers
// stay valid.

// maxJSTemplateDepth bounds template nesting so hostile input cannot
// exhaust the stack; anything deeper is treated as literal content.
const maxJSTemplateDepth = 32

type jsMasker struct {
	src  []byte
	code []byte // comments and literal contents blanked
	text []byte // comments blanked; literals kept
	// prev is the last significant byte outside comments, and prevWord the
	// identifier or keyword that ended there, for regex-vs-division.
	prev     byte
	prevWord string
}

// jsMask returns two views of src with the same length and line breaks:
// code, where comments and the contents of every literal are blanked, and
// text, where only comments are blanked. Patterns without a quote character
// are matched against code; patterns that target a literal
// (algorithm: 'RS256') against text.
func jsMask(src []byte) (code, text []byte) {
	m := &jsMasker{src: src, code: append([]byte(nil), src...), text: append([]byte(nil), src...)}
	i := 0
	if len(src) > 1 && src[0] == '#' && src[1] == '!' { // hashbang
		for i < len(src) && src[i] != '\n' {
			i++
		}
		blank(m.code, 0, i)
		blank(m.text, 0, i)
	}
	m.codeRun(i, 0, false)
	return m.code, m.text
}

// codeRun lexes code from i. Inside a template substitution (inSub) it
// returns the index just past the closing brace.
func (m *jsMasker) codeRun(i, depth int, inSub bool) int {
	braces := 0
	s := m.src
	for i < len(s) {
		c := s[i]
		switch {
		case c == '/' && i+1 < len(s) && s[i+1] == '/':
			j := i
			for j < len(s) && s[j] != '\n' {
				j++
			}
			blank(m.code, i, j)
			blank(m.text, i, j)
			i = j
			continue
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			j := i + 2
			for j+1 < len(s) && !(s[j] == '*' && s[j+1] == '/') {
				j++
			}
			j += 2
			if j > len(s) {
				j = len(s)
			}
			blank(m.code, i, j)
			blank(m.text, i, j)
			i = j
			continue
		case c == '\'' || c == '"':
			i = m.quoted(i, c)
			m.prev, m.prevWord = c, ""
			continue
		case c == '`':
			i = m.template(i, depth)
			m.prev, m.prevWord = '`', ""
			continue
		case c == '/' && m.regexAllowed():
			i = m.regex(i)
			m.prev, m.prevWord = '/', ""
			continue
		case inSub && c == '{':
			braces++
		case inSub && c == '}':
			if braces == 0 {
				return i + 1
			}
			braces--
		}
		if isIdentByte(c) {
			j := i
			for j < len(s) && isIdentByte(s[j]) {
				j++
			}
			m.prev, m.prevWord = s[j-1], string(s[i:j])
			i = j
			continue
		}
		if c != ' ' && c != '\t' && c != '\n' && c != '\r' {
			m.prev, m.prevWord = c, ""
		}
		i++
	}
	return i
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}

// regexAllowed reports whether a '/' starts a regular expression literal
// rather than a division, from the previous significant token.
func (m *jsMasker) regexAllowed() bool {
	if m.prevWord != "" {
		switch m.prevWord {
		case "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await":
			return true
		}
		return false
	}
	switch m.prev {
	case 0, '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^':
		return true
	}
	return false
}

// quoted masks a '...' or "..." literal; an unescaped line break ends it.
func (m *jsMasker) quoted(i int, q byte) int {
	s := m.src
	j := i + 1
	for j < len(s) {
		if s[j] == '\\' && j+1 < len(s) {
			j += 2
			continue
		}
		if s[j] == q {
			blank(m.code, i+1, j)
			return j + 1
		}
		if s[j] == '\n' {
			break
		}
		j++
	}
	blank(m.code, i+1, j)
	return j
}

func (m *jsMasker) template(i, depth int) int {
	s := m.src
	j := i + 1
	start := j
	for j < len(s) {
		switch {
		case s[j] == '\\' && j+1 < len(s):
			j += 2
			continue
		case s[j] == '`':
			blank(m.code, start, j)
			return j + 1
		case s[j] == '$' && j+1 < len(s) && s[j+1] == '{' && depth < maxJSTemplateDepth:
			blank(m.code, start, j)
			j = m.codeRun(j+2, depth+1, true)
			start = j
			continue
		}
		j++
	}
	blank(m.code, start, j)
	return j
}

// regex masks a /.../flags literal; it ends at an unescaped '/' outside a
// character class, or at a line break.
func (m *jsMasker) regex(i int) int {
	s := m.src
	j := i + 1
	inClass := false
	for j < len(s) && s[j] != '\n' {
		switch {
		case s[j] == '\\' && j+1 < len(s):
			j += 2
			continue
		case s[j] == '[':
			inClass = true
		case s[j] == ']':
			inClass = false
		case s[j] == '/' && !inClass:
			blank(m.code, i+1, j)
			j++
			for j < len(s) && isIdentByte(s[j]) {
				j++
			}
			return j
		}
		j++
	}
	blank(m.code, i+1, j)
	return j
}
