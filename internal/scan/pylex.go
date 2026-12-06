// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

// A small Python lexer for the YAML substring fallback. Without cgo the
// tree-sitter Python detector is absent and the YAML rules match raw lines,
// so "# rsa.generate_private_key" in a comment or a docstring would be
// reported. pyMask blanks those regions before matching. It understands
// comments, single- and triple-quoted strings with string prefixes (r, b, u,
// f, t and their combinations), backslash escapes and line continuations,
// f-string interpolations (kept as code, including nested strings) and
// docstrings, which it recognises as logical lines made only of string
// literals. Masked bytes become spaces; line breaks are kept, so line and
// column numbers stay valid.

// maxPyFStringDepth bounds f-string nesting so hostile input cannot exhaust
// the stack; anything deeper is treated as string content.
const maxPyFStringDepth = 32

type pyMasker struct {
	src  []byte
	code []byte // comments and every string literal's contents blanked
	text []byte // comments and docstrings blanked; other strings kept
	// Current logical line (top level only), for docstring detection.
	lineHasTok   bool
	lineAllStr   bool
	lineStrSpans [][2]int
}

// pyMask returns two views of src with the same length and line breaks:
// code, where comments and the contents of every string literal are blanked
// (f-string interpolations stay visible), and text, where only comments and
// docstrings are blanked. Patterns without a quote character are matched
// against code; patterns that target a literal (algorithm="RS256") against
// text.
func pyMask(src []byte) (code, text []byte) {
	m := &pyMasker{
		src:        src,
		code:       append([]byte(nil), src...),
		text:       append([]byte(nil), src...),
		lineAllStr: true,
	}
	m.codeRun(0, 0, false)
	m.endLogicalLine()
	return m.code, m.text
}

func blank(b []byte, from, to int) {
	for i := from; i < to && i < len(b); i++ {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
}

func (m *pyMasker) endLogicalLine() {
	if m.lineHasTok && m.lineAllStr {
		for _, s := range m.lineStrSpans {
			blank(m.text, s[0], s[1])
		}
	}
	m.lineHasTok, m.lineAllStr, m.lineStrSpans = false, true, m.lineStrSpans[:0]
}

func (m *pyMasker) codeTok(top bool) {
	if top {
		m.lineHasTok = true
		m.lineAllStr = false
	}
}

// codeRun lexes code from i. Inside an f-string interpolation (fdepth > 0)
// it stops at the "}" that closes it and returns that index; at the top
// level it runs to the end of the input, where logical lines are tracked.
// oneLine is set inside a single-quoted f-string: a line break there ends
// the (unterminated) literal and is returned as is.
func (m *pyMasker) codeRun(i, fdepth int, oneLine bool) int {
	src := m.src
	n := len(src)
	top := fdepth == 0
	depth := 0
	for i < n {
		c := src[i]
		switch {
		case c == '#':
			j := i
			for j < n && src[j] != '\n' {
				j++
			}
			blank(m.code, i, j)
			blank(m.text, i, j)
			i = j
		case c == '\\' && i+1 < n && (src[i+1] == '\n' || (src[i+1] == '\r' && i+2 < n && src[i+2] == '\n')):
			i += 2 // line continuation: the logical line goes on
			if src[i-1] == '\r' {
				i++
			}
		case c == '\n' && oneLine:
			return i
		case c == '\n':
			if top && depth == 0 {
				m.endLogicalLine()
			}
			i++
		case c == ';' && top && depth == 0:
			m.endLogicalLine()
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			i++
		case c == '"' || c == '\'':
			i = m.str(i, i, "", fdepth, top)
		case isPyIdentStart(c):
			j := i
			for j < n && isPyIdentByte(src[j]) {
				j++
			}
			if j < n && (src[j] == '"' || src[j] == '\'') && isPyStrPrefix(src[i:j]) {
				i = m.str(i, j, string(src[i:j]), fdepth, top)
				continue
			}
			m.codeTok(top)
			i = j
		case c == '(' || c == '[' || c == '{':
			depth++
			if c != '(' { // ("a" "b") is still a string-only statement
				m.codeTok(top)
			}
			i++
		case c == ')' || c == ']' || c == '}':
			if c == '}' && fdepth > 0 && depth == 0 {
				return i
			}
			if depth > 0 {
				depth--
			}
			if c != ')' {
				m.codeTok(top)
			}
			i++
		default:
			m.codeTok(top)
			i++
		}
	}
	return i
}

func isPyIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isPyIdentByte(c byte) bool { return isPyIdentStart(c) || (c >= '0' && c <= '9') }

func isPyStrPrefix(p []byte) bool {
	if len(p) == 0 || len(p) > 2 {
		return false
	}
	seen := map[byte]bool{}
	for _, c := range p {
		switch c | 0x20 {
		case 'r', 'b', 'u', 'f', 't':
			if seen[c|0x20] {
				return false
			}
			seen[c|0x20] = true
		default:
			return false
		}
	}
	if seen['u'] && len(p) > 1 {
		return false
	}
	if seen['b'] && (seen['f'] || seen['t']) {
		return false
	}
	return true
}

// str lexes a string literal whose prefix starts at start and whose opening
// quote is at q. It returns the index just past the closing quote.
func (m *pyMasker) str(start, q int, prefix string, fdepth int, top bool) int {
	src := m.src
	n := len(src)
	quote := src[q]
	triple := q+2 < n && src[q+1] == quote && src[q+2] == quote
	raw, interp := false, false
	for i := 0; i < len(prefix); i++ {
		switch prefix[i] | 0x20 {
		case 'r':
			raw = true
		case 'f', 't':
			interp = true
		}
	}
	_ = raw // backslashes never end a literal, raw or not ("\"" and r"\"" both continue)
	if interp && fdepth >= maxPyFStringDepth {
		interp = false
	}
	i := q + 1
	if triple {
		i = q + 3
	}
	contentFrom := i
	closed := func(at int) bool {
		if triple {
			return at+2 < n && src[at] == quote && src[at+1] == quote && src[at+2] == quote
		}
		return src[at] == quote
	}
	end := n
	for i < n {
		c := src[i]
		if closed(i) {
			blank(m.code, contentFrom, i)
			end = i + 1
			if triple {
				end = i + 3
			}
			break
		}
		if !triple && c == '\n' {
			blank(m.code, contentFrom, i) // unterminated: stop at the line end
			end = i
			break
		}
		if c == '\\' && i+1 < n {
			if interp && (src[i+1] == '{' || src[i+1] == '}') {
				i++
				continue
			}
			i += 2
			continue
		}
		if interp && c == '{' {
			if i+1 < n && src[i+1] == '{' {
				i += 2
				continue
			}
			blank(m.code, contentFrom, i)
			j := m.codeRun(i+1, fdepth+1, !triple)
			if j >= n || src[j] != '}' {
				end, contentFrom = j, j // unterminated interpolation
				break
			}
			i = j + 1
			contentFrom = i
			continue
		}
		i++
	}
	if end == n && contentFrom < n {
		blank(m.code, contentFrom, n)
	}
	if end > n {
		end = n
	}
	if top {
		m.lineHasTok = true
		if interp {
			m.lineAllStr = false // an f-string statement is code, never a docstring
		} else {
			m.lineStrSpans = append(m.lineStrSpans, [2]int{start, end})
		}
	}
	return end
}
