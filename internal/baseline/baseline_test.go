// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

func TestParseFormats(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		body string
		want []string
	}{
		"sarif":       {`{"version":"2.1.0","runs":[{"results":[{"partialFingerprints":{"pqcscopeFindingId/v1":"00000000000000aa"}},{"partialFingerprints":{"pqcscopeFindingId/v1":"00000000000000bb"}}]}]}`, []string{"00000000000000aa", "00000000000000bb"}},
		"sarif empty": {`{"version":"2.1.0","runs":[{"results":[]}]}`, nil},
		"cbom":        {`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"properties":[{"name":"pqcscope:finding-id","value":"00000000000000cc"}]}]}`, []string{"00000000000000cc"}},
		"cbom empty":  {`{"bomFormat":"CycloneDX","specVersion":"1.7"}`, nil},
		"text":        {"pqcscope: 1 finding(s), HNDL key exchange ranked above signatures\n\n1. [HIGH] RSA\n   a.go:3\n   id: 00000000000000dd\n", []string{"00000000000000dd"}},
		"text crlf":   {"pqcscope: 1 finding(s), x\r\n\r\n1. [HIGH] RSA\r\n   id: 00000000000000ee\r\n", []string{"00000000000000ee"}},
		"text empty":  {"pqcscope: no findings\n", nil},
		"bom":         {"\xef\xbb\xbf{\"version\":\"2.1.0\",\"runs\":[]}", nil},
	}
	for name, c := range cases {
		s, err := Parse([]byte(c.body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(s) != len(c.want) {
			t.Errorf("%s: %d IDs, want %d", name, len(s), len(c.want))
		}
		for _, id := range c.want {
			if !s.Has(id) {
				t.Errorf("%s: missing %s", name, id)
			}
		}
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"empty":         "  \n",
		"junk":          "not a report",
		"other json":    `{"foo":1}`,
		"broken json":   `{"runs":`,
		"sarif no ids":  `{"runs":[{"results":[{"ruleId":"x"}]}]}`,
		"cbom no ids":   `{"bomFormat":"CycloneDX","components":[{"name":"x"}]}`,
		"text no ids":   "pqcscope: 2 finding(s), x\n\n1. [HIGH] RSA\n",
		"sarif v2 only": `{"runs":[{"results":[{"partialFingerprints":{"pqcscopeFindingId/v2":"00000000000000aa"}}]}]}`,
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestApply(t *testing.T) {
	t.Parallel()
	fs := []finding.Finding{{ID: "a"}, {ID: "b"}, {ID: ""}}
	n := Apply(fs, Set{"a": {}})
	if n != 2 {
		t.Fatalf("new = %d, want 2", n)
	}
	if fs[0].BaselineState != finding.BaselineUnchanged || !fs[0].InBaseline() {
		t.Errorf("a: %q", fs[0].BaselineState)
	}
	if fs[1].BaselineState != finding.BaselineNew || fs[2].BaselineState != finding.BaselineNew {
		t.Errorf("b, empty: %q %q", fs[1].BaselineState, fs[2].BaselineState)
	}
}
