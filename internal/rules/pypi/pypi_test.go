// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package pypi

import (
	"strings"
	"testing"
)

func TestEmbeddedListLoads(t *testing.T) {
	if err := Validate(); err != nil {
		t.Fatal(err)
	}
	for _, n := range Names() {
		p, _ := Lookup(n)
		if p.Source == "" || p.Verdict == "" || p.Algorithm == "" {
			t.Errorf("%s: missing source, verdict or algorithm", n)
		}
		if p.Severity == "critical" {
			t.Errorf("%s: lockfile-only entries must not be critical", n)
		}
	}
	if _, ok := Lookup("oqs"); ok {
		t.Error("the PyPI package oqs is unrelated to Open Quantum Safe and must not be listed")
	}
}

func TestNormalizeAndLookup(t *testing.T) {
	for in, want := range map[string]string{"PyJWT": "pyjwt", "M2Crypto": "m2crypto", "python_jose": "python-jose", "liboqs.python": "liboqs-python", "Py__Crypto--dome": "py-crypto-dome"} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
	if _, ok := Lookup("PyCryptodomeX"); !ok {
		t.Error("PyCryptodomeX not found")
	}
}

func TestResolveCryptographyGates(t *testing.T) {
	p, _ := Lookup("cryptography")
	for v, want := range map[string]string{
		"41.0.7":    "has no ML-KEM",
		"47.0.0":    "only when built against AWS-LC",
		"48.0.0":    "ships ML-KEM",
		"51.0.1":    "ships ML-KEM",
		"48.0.0rc1": "ships ML-KEM",
		"":          "version not pinned",
	} {
		r := p.Resolve(v)
		if !strings.Contains(r.Why, want) {
			t.Errorf("%q: why %q lacks %q", v, r.Why, want)
		}
	}
	if r := p.Resolve("48.0.1"); r.Severity != "info" {
		t.Errorf("48.0.1 severity %q, want info", r.Severity)
	}
	if r := p.Resolve("46.0.3"); r.Severity != "low" {
		t.Errorf("46.0.3 severity %q, want low", r.Severity)
	}
}

func TestRelease(t *testing.T) {
	for in, want := range map[string]string{"2.0.0rc1": "2.0.0", "1!3.2": "3.2", "v1.2.3.post1": "1.2.3", "abc": "", "41.0": "41.0"} {
		if got := Release(in); got != want {
			t.Errorf("Release(%q) = %q, want %q", in, got, want)
		}
	}
}
