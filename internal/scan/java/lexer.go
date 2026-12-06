// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package java

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokKind int

const (
	tokIdent tokKind = iota
	tokString
	tokNumber
	tokPunct
)

// token is one lexical element. Comments and whitespace never become tokens,
// and string-literal contents never become identifiers, so code inside a
// comment or a string cannot trigger a detection.
type token struct {
	kind tokKind
	text string // identifier, punctuation or number text; decoded value for strings
	line int    // 1-based
	col  int    // 1-based, in bytes
}

// lex turns Java source into tokens. It understands line and block comments,
// string and char literals with escapes, and Java 15 text blocks.
func lex(src string) []token {
	var toks []token
	line, lineStart := 1, 0
	i := 0
	n := len(src)
	newline := func(pos int) {
		line++
		lineStart = pos + 1
	}
	for i < n {
		c := src[i]
		switch {
		case c == '\n':
			newline(i)
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f':
			i++
		case c == '/' && i+1 < n && src[i+1] == '/':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			i += 2
			for i < n && !(src[i] == '*' && i+1 < n && src[i+1] == '/') {
				if src[i] == '\n' {
					newline(i)
				}
				i++
			}
			i += 2
		case strings.HasPrefix(src[i:], `"""`):
			startLine, startCol := line, i-lineStart+1
			i += 3
			var b strings.Builder
			for i < n && !strings.HasPrefix(src[i:], `"""`) {
				if src[i] == '\\' && i+1 < n {
					if src[i+1] == '\n' { // line continuation
						newline(i + 1)
						i += 2
						continue
					}
					i = readEscape(src, i, &b)
					continue
				}
				if src[i] == '\n' {
					newline(i)
				}
				b.WriteByte(src[i])
				i++
			}
			i += 3
			toks = append(toks, token{tokString, dedentBlock(b.String()), startLine, startCol})
		case c == '"':
			startCol := i - lineStart + 1
			i++
			var b strings.Builder
			for i < n && src[i] != '"' && src[i] != '\n' {
				if src[i] == '\\' && i+1 < n {
					i = readEscape(src, i, &b)
					continue
				}
				b.WriteByte(src[i])
				i++
			}
			i++ // closing quote
			toks = append(toks, token{tokString, b.String(), line, startCol})
		case c == '\'':
			i++
			for i < n && src[i] != '\'' && src[i] != '\n' {
				if src[i] == '\\' {
					i++
				}
				i++
			}
			i++
		case isIdentStart(src, i):
			start := i
			for i < n {
				r, sz := utf8.DecodeRuneInString(src[i:])
				if !(r == '_' || r == '$' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
					break
				}
				i += sz
			}
			toks = append(toks, token{tokIdent, src[start:i], line, start - lineStart + 1})
		case c >= '0' && c <= '9':
			start := i
			for i < n && (isAlnum(src[i]) || src[i] == '_' || src[i] == '.') {
				i++
			}
			toks = append(toks, token{tokNumber, src[start:i], line, start - lineStart + 1})
		default:
			toks = append(toks, token{tokPunct, string(c), line, i - lineStart + 1})
			i++
		}
	}
	return toks
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentStart(src string, i int) bool {
	r, _ := utf8.DecodeRuneInString(src[i:])
	return r == '_' || r == '$' || unicode.IsLetter(r)
}

// readEscape decodes one backslash escape starting at src[i] and returns the
// index after it.
func readEscape(src string, i int, b *strings.Builder) int {
	c := src[i+1]
	switch c {
	case 'n':
		b.WriteByte('\n')
	case 't':
		b.WriteByte('\t')
	case 'r':
		b.WriteByte('\r')
	case 'b', 'f', 's':
		b.WriteByte(' ')
	case 'u':
		j := i + 1
		for j < len(src) && src[j] == 'u' {
			j++
		}
		if j+4 <= len(src) {
			if v, err := strconv.ParseUint(src[j:j+4], 16, 32); err == nil {
				b.WriteRune(rune(v))
				return j + 4
			}
		}
		b.WriteByte('u')
	default:
		b.WriteByte(c)
	}
	return i + 2
}

// dedentBlock applies the text-block rule: drop the opening line break and
// the common indentation.
func dedentBlock(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	lines := strings.Split(s, "\n")
	minIndent := -1
	for idx, l := range lines {
		if strings.TrimSpace(l) == "" && idx != len(lines)-1 {
			continue
		}
		ind := len(l) - len(strings.TrimLeft(l, " \t"))
		if minIndent < 0 || ind < minIndent {
			minIndent = ind
		}
	}
	if minIndent > 0 {
		for idx, l := range lines {
			if len(l) >= minIndent {
				lines[idx] = l[minIndent:]
			} else {
				lines[idx] = strings.TrimLeft(l, " \t")
			}
		}
	}
	return strings.Join(lines, "\n")
}
