// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package config

import "strings"

// stripHashComments blanks "#" comments (at line start or after whitespace),
// keeping line breaks so line numbers stay valid.
func stripHashComments(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		inQuote := byte(0)
		for j := 0; j < len(l); j++ {
			c := l[j]
			switch {
			case inQuote != 0:
				if c == inQuote {
					inQuote = 0
				}
			case c == '"' || c == '\'':
				inQuote = c
			case c == '#' && (j == 0 || l[j-1] == ' ' || l[j-1] == '\t'):
				lines[i] = l[:j]
				j = len(l)
			}
		}
	}
	return strings.Join(lines, "\n")
}

// stripSlashComments blanks // and /* */ comments in Go or Java, honouring
// string, raw-string and rune literals, and keeps line breaks.
func stripSlashComments(text string) string {
	var b strings.Builder
	n := len(text)
	for i := 0; i < n; i++ {
		c := text[i]
		switch {
		case c == '/' && i+1 < n && text[i+1] == '/':
			for i < n && text[i] != '\n' {
				i++
			}
			if i < n {
				b.WriteByte('\n')
			}
		case c == '/' && i+1 < n && text[i+1] == '*':
			i += 2
			for i < n && !(text[i] == '*' && i+1 < n && text[i+1] == '/') {
				if text[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			i++
		case c == '"' || c == '\'' || c == '`':
			b.WriteByte(c)
			for i++; i < n && text[i] != c; i++ {
				if text[i] == '\\' && c != '`' && i+1 < n {
					b.WriteByte(text[i])
					i++
				}
				if text[i] == '\n' && c != '`' {
					break
				}
				b.WriteByte(text[i])
			}
			if i < n {
				b.WriteByte(text[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
