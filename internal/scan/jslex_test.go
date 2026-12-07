// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"strings"
	"testing"
)

func TestJSMask(t *testing.T) {
	t.Parallel()
	src := "#!/usr/bin/env node\n" +
		"const a = 'x' // generateKeyPairSync('rsa'\n" +
		"/* createHash('md5')\n   still comment */ const b = \"createHash('md5')\";\n" +
		"const t = `tpl ${ f(`inner ${'q'}`) } createECDH(`;\n" +
		"const r = /createECDH\\(/g, d = x / 2 / y;\n" +
		"return /createECDH(/.test(s);\n" +
		"crypto.createHash('sha1');\n"
	code, text := jsMask([]byte(src))
	if len(code) != len(src) || len(text) != len(src) {
		t.Fatal("length changed")
	}
	if strings.Count(string(code), "\n") != strings.Count(src, "\n") {
		t.Fatal("line breaks changed")
	}
	cl := strings.Split(string(code), "\n")
	tl := strings.Split(string(text), "\n")
	if strings.TrimSpace(cl[0]) != "" {
		t.Errorf("hashbang kept: %q", cl[0])
	}
	if strings.Contains(tl[1], "generateKeyPairSync") || strings.Contains(tl[2], "md5") {
		t.Errorf("comment kept in text view: %q %q", tl[1], tl[2])
	}
	if !strings.Contains(tl[3], "createHash('md5')") || strings.Contains(cl[3], "createHash") {
		t.Errorf("string literal views wrong: text %q code %q", tl[3], cl[3])
	}
	if strings.Contains(cl[4], "createECDH") || !strings.Contains(cl[4], "f(") {
		t.Errorf("template views wrong: %q", cl[4])
	}
	if strings.Contains(cl[5], "createECDH") || !strings.Contains(cl[5], "x / 2 / y") {
		t.Errorf("regex vs division wrong: %q", cl[5])
	}
	if strings.Contains(cl[6], "createECDH") {
		t.Errorf("regex after return kept: %q", cl[6])
	}
	if !strings.Contains(tl[7], "crypto.createHash('sha1')") || !strings.Contains(cl[7], "crypto.createHash(") {
		t.Errorf("code line changed: %q / %q", cl[7], tl[7])
	}
}

func FuzzJSMask(f *testing.F) {
	for _, s := range []string{"a/b/c", "`${`${`x`}`}`", "/[/]/.test(x)", "'unterminated\n", "/* open", "#!x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		code, text := jsMask([]byte(s))
		if len(code) != len(s) || len(text) != len(s) {
			t.Fatal("length changed")
		}
		for i := 0; i < len(s); i++ {
			if (s[i] == '\n') != (code[i] == '\n') || (s[i] == '\n') != (text[i] == '\n') {
				t.Fatalf("line break moved at %d", i)
			}
		}
	})
}
