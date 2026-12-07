// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/rules/pypi"
)

func TestCuratedListLoads(t *testing.T) {
	t.Parallel()
	if err := Validate(); err != nil {
		t.Fatal(err)
	}
	names := Names()
	if len(names) < 15 {
		t.Fatalf("expected at least 15 curated packages, got %d", len(names))
	}
	for _, n := range names {
		p, ok := Lookup(n)
		if !ok {
			t.Fatalf("%s: lookup failed", n)
		}
		if p.Algorithm == "" || p.Primitive == "" || p.OID == "" || p.Why == "" || p.Source == "" {
			t.Errorf("%s: incomplete entry %+v", n, p)
		}
		switch p.Verdict {
		case pypi.VerdictQuantumVulnerable, pypi.VerdictClassicalBroken, pypi.VerdictClassicalWeak, pypi.VerdictAcceptable:
		default:
			t.Errorf("%s: verdict %q", n, p.Verdict)
		}
		if p.Severity == "critical" {
			t.Errorf("%s: lockfile entries are never critical", n)
		}
	}
	for _, want := range []string{"node-forge", "node-rsa", "elliptic", "jsrsasign", "jsonwebtoken", "jose", "crypto-js", "tweetnacl", "@noble/curves"} {
		if _, ok := Lookup(want); !ok {
			t.Errorf("missing %s", want)
		}
	}
	if _, ok := Lookup("Node-Forge"); !ok {
		t.Error("lookup should be case-insensitive")
	}
}

// crypto-js before 4.2.0 has the PBKDF2 SHA-1 / one-iteration default
// (CVE-2023-46233); the gate must only match those versions.
func TestCryptoJSVariant(t *testing.T) {
	t.Parallel()
	p, _ := Lookup("crypto-js")
	if r := p.Resolve("4.1.1"); r.Severity != "high" || !strings.Contains(r.Why, "CVE-2023-46233") {
		t.Errorf("4.1.1: %+v", r)
	}
	if r := p.Resolve("4.2.0"); r.Severity != "medium" || strings.Contains(r.Why, "CVE") {
		t.Errorf("4.2.0: %+v", r)
	}
	if r := p.Resolve(""); r.Severity != "medium" {
		t.Errorf("unknown version: %+v", r)
	}
}
