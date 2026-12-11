// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package lexdetect is the shared pure-Go layer for the lexer-based language
// detectors (PHP, Kotlin, Swift). It tokenizes source with comments removed
// and string literals decoded, then exposes calls (a possibly qualified name
// followed by an argument list) and bare identifier chains, so a detector
// matches API use without matching comments or text inside strings. It needs
// no cgo.
package lexdetect

import (
	"strings"
)

// Syntax selects the lexical rules of a language.
type Syntax struct {
	HashComments      bool // # starts a line comment (PHP), except #[ attributes
	TripleQuotes      bool // """raw or multi-line strings""" (Kotlin, Swift)
	DollarIdents      bool // $name is an identifier (PHP variables)
	Heredocs          bool // PHP <<<EOT ... EOT
	SingleQuoteIsChar bool // 'x' is a character literal, not a string (Kotlin)
}

// Kind is a token kind.
type Kind int

// Token kinds.
const (
	Ident Kind = iota
	String
	Number
	Punct
)

// Token is one lexical token. Text is the decoded value for strings.
type Token struct {
	Kind Kind
	Text string
	Line int // 1-based
	Col  int // 1-based, in bytes
}

// Lex tokenizes src.
func Lex(src string, syn Syntax) []Token {
	var toks []Token
	line, lineStart := 1, 0
	n := len(src)
	i := 0
	adv := func(to int) {
		for ; i < to && i < n; i++ {
			if src[i] == '\n' {
				line++
				lineStart = i + 1
			}
		}
	}
	for i < n {
		c := src[i]
		col := i - lineStart + 1
		switch {
		case c == '\n' || c == ' ' || c == '\t' || c == '\r' || c == '\f':
			adv(i + 1)
		case c == '/' && i+1 < n && src[i+1] == '/':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '#' && syn.HashComments && !(i+1 < n && src[i+1] == '['):
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				adv(n)
			} else {
				adv(i + 2 + end + 2)
			}
		case syn.Heredocs && strings.HasPrefix(src[i:], "<<<"):
			startLine := line
			j := i + 3
			for j < n && (src[j] == ' ' || src[j] == '\'' || src[j] == '"') {
				j++
			}
			k := j
			for k < n && isIdentByte(src[k]) {
				k++
			}
			label := src[j:k]
			if label == "" {
				toks = append(toks, Token{Punct, "<<<", line, col})
				adv(i + 3)
				continue
			}
			// The body ends at a line whose first non-blank text is the label.
			body := ""
			end := n
			if nl := strings.IndexByte(src[k:], '\n'); nl >= 0 {
				p := k + nl + 1
				for p < n {
					q := p
					for q < n && (src[q] == ' ' || src[q] == '\t') {
						q++
					}
					if strings.HasPrefix(src[q:], label) && (q+len(label) >= n || !isIdentByte(src[q+len(label)])) {
						body = src[k+nl+1 : p]
						end = q + len(label)
						break
					}
					nl2 := strings.IndexByte(src[p:], '\n')
					if nl2 < 0 {
						p = n
						break
					}
					p += nl2 + 1
				}
			}
			toks = append(toks, Token{String, body, startLine, col})
			adv(end)
		case syn.TripleQuotes && strings.HasPrefix(src[i:], "\"\"\""):
			end := strings.Index(src[i+3:], "\"\"\"")
			stop := n
			text := src[i+3:]
			if end >= 0 {
				text = src[i+3 : i+3+end]
				stop = i + 3 + end + 3
			}
			toks = append(toks, Token{String, text, line, col})
			adv(stop)
		case c == '"' || c == '\'' || (c == '\u0060' && !syn.TripleQuotes):
			if c == '\'' && syn.SingleQuoteIsChar {
				j := i + 1
				if j < n && src[j] == '\\' {
					j++
				}
				j++
				if j < n && src[j] == '\'' {
					toks = append(toks, Token{Punct, "'", line, col})
					adv(j + 1)
					continue
				}
			}
			var b strings.Builder
			j := i + 1
			for j < n && src[j] != c {
				if src[j] == '\\' && j+1 < n {
					switch src[j+1] {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					default:
						b.WriteByte(src[j+1])
					}
					j += 2
					continue
				}
				if src[j] == '\n' && c != '\'' && c != '"' {
					break
				}
				b.WriteByte(src[j])
				j++
			}
			toks = append(toks, Token{String, b.String(), line, col})
			adv(j + 1)
		case isIdentStart(c) || (syn.DollarIdents && c == '$' && i+1 < n && isIdentStart(src[i+1])):
			j := i + 1
			for j < n && isIdentByte(src[j]) {
				j++
			}
			toks = append(toks, Token{Ident, src[i:j], line, col})
			i = j
		case c >= '0' && c <= '9':
			j := i + 1
			for j < n && (isIdentByte(src[j]) || src[j] == '.') {
				j++
			}
			toks = append(toks, Token{Number, src[i:j], line, col})
			i = j
		default:
			for _, p := range []string{"?->", "::", "->", "=>", "?."} {
				if strings.HasPrefix(src[i:], p) {
					toks = append(toks, Token{Punct, p, line, col})
					i += len(p)
					goto next
				}
			}
			toks = append(toks, Token{Punct, string(c), line, col})
			i++
		next:
		}
	}
	return toks
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentByte(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

// separators join the parts of a qualified name.
var separators = map[string]bool{".": true, "::": true, "->": true, "?->": true, "?.": true, "\\": true}

// Chain is a qualified name ending at token End, parts joined with ".".
// Member reports whether the first part is itself preceded by a member access
// (so "x->hash(" is a method call, not the global function hash).
type Chain struct {
	Name   string
	Parts  []string
	Start  int // index of the first identifier
	End    int // index of the last identifier
	Member bool
	New    bool // preceded by "new"
}

// ChainAt builds the chain that ends at identifier token i.
func ChainAt(toks []Token, i int) Chain {
	parts := []string{toks[i].Text}
	start := i
	for start >= 2 && toks[start-1].Kind == Punct && separators[toks[start-1].Text] && toks[start-2].Kind == Ident {
		start -= 2
		parts = append([]string{toks[start].Text}, parts...)
	}
	ch := Chain{Name: strings.Join(parts, "."), Parts: parts, Start: start, End: i}
	if start >= 1 && toks[start-1].Kind == Punct && separators[toks[start-1].Text] && toks[start-1].Text != "\\" {
		ch.Member = true
	}
	if start >= 1 && toks[start-1].Kind == Punct && toks[start-1].Text == "\\" {
		// A leading namespace separator (\md5(...)) is still the global function.
		if start >= 2 && toks[start-2].Kind == Ident && strings.EqualFold(toks[start-2].Text, "new") {
			ch.New = true
		}
	}
	if start >= 1 && toks[start-1].Kind == Ident && strings.EqualFold(toks[start-1].Text, "new") {
		ch.New = true
	}
	return ch
}

// HasSuffix reports whether the chain ends with the dotted name suffix,
// comparing whole parts (case-sensitive unless fold).
func (c Chain) HasSuffix(suffix string, fold bool) bool {
	want := strings.Split(suffix, ".")
	if len(want) > len(c.Parts) {
		return false
	}
	got := c.Parts[len(c.Parts)-len(want):]
	for k := range want {
		if fold && !strings.EqualFold(got[k], want[k]) || !fold && got[k] != want[k] {
			return false
		}
	}
	return true
}

// Call is a chain followed by a parenthesised argument list. Args are split
// at top-level commas. Trailing lambdas and named arguments stay as tokens.
type Call struct {
	Chain
	Args  [][]Token
	Close int // index of the closing parenthesis
}

// Calls returns every call in toks.
func Calls(toks []Token) []Call {
	var out []Call
	for i := 0; i+1 < len(toks); i++ {
		if toks[i].Kind != Ident || toks[i+1].Kind != Punct || toks[i+1].Text != "(" {
			continue
		}
		c := Call{Chain: ChainAt(toks, i)}
		depth := 0
		var cur []Token
		j := i + 1
		for ; j < len(toks); j++ {
			t := toks[j]
			if t.Kind == Punct {
				switch t.Text {
				case "(", "[", "{":
					depth++
					if depth == 1 {
						continue
					}
				case ")", "]", "}":
					depth--
					if depth == 0 {
						if len(cur) > 0 {
							c.Args = append(c.Args, cur)
						}
						goto done
					}
				case ",":
					if depth == 1 {
						c.Args = append(c.Args, cur)
						cur = nil
						continue
					}
				}
			}
			cur = append(cur, t)
		}
	done:
		c.Close = j
		out = append(out, c)
	}
	return out
}

// Str returns the value of an argument that is a single string literal
// (string concatenation and interpolation are not resolved).
func Str(arg []Token) (string, bool) {
	if len(arg) == 1 && arg[0].Kind == String {
		return arg[0].Text, true
	}
	return "", false
}

// Int returns the value of an argument that is a single decimal number.
func Int(arg []Token) (int, bool) {
	if len(arg) != 1 || arg[0].Kind != Number {
		return 0, false
	}
	v := 0
	for _, r := range strings.ReplaceAll(arg[0].Text, "_", "") {
		if r < '0' || r > '9' {
			return 0, false
		}
		v = v*10 + int(r-'0')
		if v > 1<<20 {
			return 0, false
		}
	}
	return v, true
}

// Named returns the tokens after "name:" or "name =" or "'name' =>" in a
// named or keyed argument list, for Kotlin/Swift labels and PHP arrays.
func Named(args [][]Token, name string) ([]Token, bool) {
	for _, a := range args {
		if len(a) >= 3 && (a[0].Kind == Ident || a[0].Kind == String) && a[0].Text == name && a[1].Kind == Punct && (a[1].Text == ":" || a[1].Text == "=" || a[1].Text == "=>") {
			return a[2:], true
		}
	}
	return nil, false
}

// Lines splits src into lines for snippets.
func Lines(src string) []string { return strings.Split(src, "\n") }
