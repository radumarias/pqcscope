// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package waiver

import (
	"strings"
	"testing"
	"time"

	"github.com/radumarias/pqcscope/internal/finding"
)

func TestParseValid(t *testing.T) {
	t.Parallel()
	ws, err := Parse([]byte(`waivers:
  - id: 0123456789abcdef
    reason: "  Legacy export tool, tracked in PQC-12  "
    expires: 2027-06-30
  - id: fedcba9876543210
    reason: test vector
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 2 || ws[0].Reason != "Legacy export tool, tracked in PQC-12" || ws[0].Expires != "2027-06-30" || ws[1].Expires != "" {
		t.Fatalf("got %+v", ws)
	}
	if ws, err := Parse([]byte("")); err != nil || len(ws) != 0 {
		t.Fatalf("empty file: %v %v", ws, err)
	}
	if ws, err := Parse([]byte("waivers: []\n")); err != nil || len(ws) != 0 {
		t.Fatalf("empty list: %v %v", ws, err)
	}
}

func TestParseRejects(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"short id":     "waivers:\n  - id: abc\n    reason: x\n",
		"upper id":     "waivers:\n  - id: 0123456789ABCDEF\n    reason: x\n",
		"no reason":    "waivers:\n  - id: 0123456789abcdef\n",
		"blank reason": "waivers:\n  - id: 0123456789abcdef\n    reason: '  '\n",
		"bad date":     "waivers:\n  - id: 0123456789abcdef\n    reason: x\n    expires: 30/06/2027\n",
		"duplicate":    "waivers:\n  - id: 0123456789abcdef\n    reason: x\n  - id: 0123456789abcdef\n    reason: y\n",
		"typo key":     "waivers:\n  - id: 0123456789abcdef\n    reason: x\n    expire: 2027-01-01\n",
		"not yaml":     "waivers: [\n",
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestExpired(t *testing.T) {
	t.Parallel()
	w := Waiver{ID: "0123456789abcdef", Reason: "x", Expires: "2027-06-30"}
	if w.Expired(time.Date(2027, 6, 30, 23, 59, 0, 0, time.UTC)) {
		t.Error("expired during its last day")
	}
	if !w.Expired(time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("not expired the day after")
	}
	if (Waiver{ID: w.ID, Reason: "x"}).Expired(time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("waiver without expires expired")
	}
}

func TestApply(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	fs := []finding.Finding{{ID: "000000000000000a"}, {ID: "000000000000000b"}, {ID: "000000000000000c"}, {ID: ""}}
	ws := []Waiver{
		{ID: "000000000000000a", Reason: "accepted", Expires: "2027-01-01"},
		{ID: "000000000000000b", Reason: "old", Expires: "2026-01-01"},
		{ID: "00000000000000ff", Reason: "fixed already"},
	}
	res := Apply(fs, ws, now)
	if res.Waived != 1 || !fs[0].Waived || fs[0].WaiverReason != "accepted" || fs[0].WaiverExpires != "2027-01-01" {
		t.Fatalf("a: %+v %+v", res, fs[0])
	}
	if fs[1].Waived || fs[2].Waived || fs[3].Waived {
		t.Fatalf("waived too much: %+v", fs)
	}
	if len(res.Expired) != 1 || res.Expired[0].ID != "000000000000000b" {
		t.Errorf("expired: %+v", res.Expired)
	}
	if len(res.Unused) != 1 || !strings.HasSuffix(res.Unused[0].ID, "ff") {
		t.Errorf("unused: %+v", res.Unused)
	}
}
