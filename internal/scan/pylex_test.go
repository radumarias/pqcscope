// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/rules"
)

func TestPyMaskViews(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src, code, text string
	}{
		{"comment", "x = 1  # rsa.x\n", "x = 1         \n", "x = 1         \n"},
		{"hash in string", "s = 'a#b'  # c\n", "s = '   '     \n", "s = 'a#b'     \n"},
		{"docstring", "def f():\n    \"\"\"doc\"\"\"\n", "def f():\n    \"\"\"   \"\"\"\n", "def f():\n             \n"},
		{"multi-line docstring keeps lines", "'''a\nb'''\nx\n", "''' \n '''\nx\n", "    \n    \nx\n"},
		{"f-string interpolation", "f'a{b(\"c\")}d'\n", "f' {b(\" \")} '\n", "f'a{b(\"c\")}d'\n"},
		{"escaped braces", "f'{{x}}'\n", "f'     '\n", "f'{{x}}'\n"},
		{"escaped quote", `s = "a\"b" + c` + "\n", `s = "    " + c` + "\n", `s = "a\"b" + c` + "\n"},
		{"raw string", `r"\"x" + y` + "\n", `r"   " + y` + "\n", `r"\"x" + y` + "\n"},
		{"implicit concat statement", "('a'\n 'b')\n", "(' '\n ' ')\n", "(   \n    )\n"},
		{"string argument is not a docstring", "f('a')\n", "f(' ')\n", "f('a')\n"},
		{"unterminated", "s = 'abc\nx = 1\n", "s = '   \nx = 1\n", "s = 'abc\nx = 1\n"},
		{"prefix-like identifier", "rb = 1; br'x'\n", "rb = 1; br' '\n", "rb = 1;      \n"},
		{"not a prefix", "abc'x'\n", "abc' '\n", "abc'x'\n"},
		{"continuation", "x = 1 + \\\n  2\n'doc'\n", "x = 1 + \\\n  2\n'   '\n", "x = 1 + \\\n  2\n     \n"},
	}
	for _, c := range cases {
		code, text := pyMask([]byte(c.src))
		if string(code) != c.code {
			t.Errorf("%s: code\n got %q\nwant %q", c.name, code, c.code)
		}
		if string(text) != c.text {
			t.Errorf("%s: text\n got %q\nwant %q", c.name, text, c.text)
		}
		if len(code) != len(c.src) || len(text) != len(c.src) || strings.Count(string(code), "\n") != strings.Count(c.src, "\n") {
			t.Errorf("%s: length or line count changed", c.name)
		}
	}
}

// Hostile input: deep f-string nesting and unterminated literals must not
// panic or overflow the stack, and the views keep the input's length.
func TestPyMaskHostile(t *testing.T) {
	t.Parallel()
	inputs := []string{
		strings.Repeat("f'{", 10000),
		strings.Repeat(`f"""{`, 5000) + strings.Repeat(`}"""`, 5000),
		strings.Repeat("(", 100000),
		"'''", `"\`, "f'{", "f'{'", "#", "\\", "f'{x!r:{y}}'",
	}
	for _, in := range inputs {
		code, text := pyMask([]byte(in))
		if len(code) != len(in) || len(text) != len(in) {
			t.Errorf("length changed for %.20q", in)
		}
	}
}

func FuzzPyMask(f *testing.F) {
	for _, s := range []string{"x # c\n", "'''a\n'''", "f'{a}'", `r"\"`, "('a'\n'b')"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		code, text := pyMask([]byte(s))
		if len(code) != len(s) || len(text) != len(s) {
			t.Fatalf("length changed")
		}
		for i := range s {
			if (s[i] == '\n') != (code[i] == '\n') || (s[i] == '\n') != (text[i] == '\n') {
				t.Fatalf("line break moved at %d", i)
			}
		}
	})
}

// The YAML fallback for Python, with and without cgo, never reports a
// comment, a docstring or text inside a string literal; real calls (also
// inside f-string interpolations and after a continuation) are reported on
// the "# EXPECT" lines. A custom rule pack exercises the YAML path with cgo,
// where the built-in Python rule is superseded by the tree-sitter detector.
func TestPythonCommentsNotMatched(t *testing.T) {
	t.Parallel()
	path := filepath.Join(fixturesRoot(t), "python", "comments", "comments.py")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]bool{}
	for i, l := range strings.Split(string(src), "\n") {
		if strings.Contains(l, "# EXPECT") {
			want[i+1] = true
		}
	}
	custom := rules.Rule{
		ID: "custom-python-rsa", Language: "python", Title: "custom", Severity: "medium",
		Pattern: "rsa.generate_private_key", Quantum: "vulnerable", OID: "1.2.840.113549.1.1.1",
	}
	for _, set := range []struct {
		name  string
		rules []rules.Rule
	}{{"builtin", mustRules(t)}, {"custom", []rules.Rule{custom}}} {
		fs, err := DirWithOptions(path, set.rules, Options{Languages: []string{"python"}})
		if err != nil {
			t.Fatal(err)
		}
		got := map[int]bool{}
		for _, f := range fs {
			if !want[f.Line] {
				t.Errorf("%s: finding on unmarked line %d: %s %q", set.name, f.Line, f.RuleID, f.Snippet)
			}
			got[f.Line] = true
		}
		if set.name == "custom" {
			// With cgo the tree-sitter detector already covers these lines,
			// so the custom rule is dropped there; without cgo it reports them.
			continue
		}
		for l := range want {
			if !got[l] {
				t.Errorf("%s: EXPECT line %d not reported", set.name, l)
			}
		}
	}
}

// A pattern that targets a literal (it contains a quote) still matches
// string contents, but never a comment or a docstring.
func TestPythonQuotedPatternUsesTextView(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := "import jwt\n# jwt.encode(p, k, algorithm=\"RS256\")\n\"\"\"algorithm=\"RS256\" in a docstring\"\"\"\nt = jwt.encode(p, k, algorithm=\"RS256\")\n"
	if err := os.WriteFile(filepath.Join(dir, "a.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	r := rules.Rule{ID: "custom-jwt", Language: "python", Title: "jwt", Severity: "high", Pattern: `algorithm="RS256"`, OID: "1.2.840.113549.1.1.11"}
	fs, err := DirWithOptions(dir, []rules.Rule{r}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.RuleID == "custom-jwt" && f.Line != 4 {
			t.Errorf("custom rule matched line %d: %q", f.Line, f.Snippet)
		}
	}
}
