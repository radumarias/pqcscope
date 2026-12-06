// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package java

import "testing"

func TestLexSkipsCommentsAndKeepsLines(t *testing.T) {
	src := "// c1\n/* b\nc */ int a = 1; // tail \"x\"\nString s = \"q\\\"z\";\nchar c = '\"';\nString t = \"\"\"\n  hi\n  there\n  \"\"\";\nint z;"
	toks := lex(src)
	type tk struct {
		text string
		line int
	}
	var got []tk
	for _, t := range toks {
		got = append(got, tk{t.text, t.line})
	}
	want := []tk{
		{"int", 3}, {"a", 3}, {"=", 3}, {"1", 3}, {";", 3},
		{"String", 4}, {"s", 4}, {"=", 4}, {`q"z`, 4}, {";", 4},
		{"char", 5}, {"c", 5}, {"=", 5}, {";", 5},
		{"String", 6}, {"t", 6}, {"=", 6}, {"hi\nthere\n", 6}, {";", 9},
		{"int", 10}, {"z", 10}, {";", 10},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d tokens %v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("token %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestLexUnterminatedInputDoesNotPanic(t *testing.T) {
	for _, s := range []string{`"abc`, `/* open`, `"""open`, `'`, "\"x\\", `"\u12`} {
		_ = lex(s)
	}
}
