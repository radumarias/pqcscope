// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package kotlin

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var expectRe = regexp.MustCompile("expect: (\\S+) (.+)$")

// Every "expect:" line in the fixture must produce exactly that rule and
// algorithm, and no other line may produce a finding.
func TestFixture(t *testing.T) {
	src, err := os.ReadFile("../../../testdata/fixtures/kotlin/Crypto.kt")
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]string{}
	for i, line := range strings.Split(string(src), "\n") {
		if m := expectRe.FindStringSubmatch(line); m != nil && !strings.HasPrefix(strings.TrimSpace(line), "//") {
			want[i+1] = m[1] + " " + strings.TrimSpace(m[2])
		}
	}
	got := map[int][]string{}
	for _, f := range Analyze("Crypto.kt", src) {
		got[f.Line] = append(got[f.Line], f.RuleID+" "+f.Algorithm)
		if f.Language != Language || f.OID == "" || f.File != "Crypto.kt" {
			t.Errorf("bad finding %+v", f)
		}
	}
	for line, w := range want {
		g := got[line]
		if len(g) != 1 || g[0] != w {
			t.Errorf("line %d: got %v, want [%s]", line, g, w)
		}
	}
	var extra []int
	for line := range got {
		if _, ok := want[line]; !ok {
			extra = append(extra, line)
		}
	}
	sort.Ints(extra)
	for _, line := range extra {
		t.Errorf("line %d: unexpected %v", line, got[line])
	}
}
