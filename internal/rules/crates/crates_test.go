// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package crates

import "testing"

func TestEmbeddedFilesParse(t *testing.T) {
	if err := Validate(); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, name := range Names() {
		if seen[name] {
			t.Errorf("duplicate crate %q", name)
		}
		seen[name] = true
		c, _ := Lookup(name)
		switch c.Verdict {
		case VerdictQuantumVulnerable, VerdictClassicalBroken, VerdictClassicalWeak, VerdictHybridDisabled:
		default:
			t.Errorf("%s: bad verdict %q", name, c.Verdict)
		}
		if c.Algorithm == "" || c.Primitive == "" || c.OID == "" || c.Recommendation == "" {
			t.Errorf("%s: algorithm, primitive, oid and recommendation are required: %+v", name, c)
		}
		for _, v := range c.Variants {
			switch v.Verdict {
			case "", VerdictNone, VerdictQuantumVulnerable, VerdictClassicalBroken, VerdictClassicalWeak, VerdictHybridDisabled:
			default:
				t.Errorf("%s: bad variant verdict %q", name, v.Verdict)
			}
		}
	}
	for _, f := range Features() {
		if f.Crate == "" || len(f.Features) == 0 || f.Backend == "" || f.Why == "" || f.Source == "" {
			t.Errorf("feature entry incomplete: %+v", f)
		}
	}
}

func TestRequiredCratesCovered(t *testing.T) {
	for _, name := range []string{
		"ring", "rustls", "rsa", "p256", "p384", "k256", "ecdsa", "ed25519-dalek", "x25519-dalek", "dsa",
		"md5", "md-5", "chksum-md5", "sha1", "sha-1", "sha1_smol", "chksum-sha1", "md4", "des", "rc4",
		"openssl", "openssl-sys",
	} {
		if _, ok := Lookup(name); !ok {
			t.Errorf("crate %q is missing from rust-crypto-crates.yml", name)
		}
	}
	if _, ok := Lookup("sha2"); ok {
		t.Error("sha2 must not be in the crypto crate list")
	}
}

func TestLookupNormalisesDashAndUnderscore(t *testing.T) {
	for _, n := range []string{"chksum_md5", "chksum-md5", "ed25519_dalek", "x25519_dalek", "openssl_sys", "md_5"} {
		if _, ok := Lookup(n); !ok {
			t.Errorf("Lookup(%q) failed", n)
		}
	}
	if c, ok := Lookup("sha1_smol"); !ok || c.Name != "sha1_smol" {
		t.Errorf("sha1_smol exact name: %+v %v", c, ok)
	}
}

func TestVersionGates(t *testing.T) {
	for _, tc := range []struct {
		gate, ver string
		want      bool
	}{
		{"", "0.1.0", true},
		{"<0.23.27", "0.23.26", true},
		{"<0.23.27", "0.23.27", false},
		{"<0.23.27", "0.22.9", true},
		{"<0.23.27", "0.21.12", true},
		{">=0.23.27", "0.23.27", true},
		{">=0.23.27", "0.23.44", true},
		{">=0.23.27", "0.24.0-dev.3", true},
		{">=0.23.27", "1.0.0", true},
		{">=0.23.27", "0.23.9", false},
		{">=1.0.0 <2.0.0", "1.9.3", true},
		{">=1.0.0 <2.0.0", "2.0.0", false},
		{">0.5", "0.5.0", false},
		{"=0.5.1", "0.5.1", true},
		{">=0.23.27", "", false},
		{">=0.23.27", "banana", false},
		{"~1", "1.0.0", false}, // unknown operator never matches
	} {
		if got := VersionMatches(tc.gate, tc.ver); got != tc.want {
			t.Errorf("VersionMatches(%q, %q) = %v, want %v", tc.gate, tc.ver, got, tc.want)
		}
	}
}

func TestRustlsVariants(t *testing.T) {
	c, _ := Lookup("rustls")
	for _, tc := range []struct {
		name    string
		version string
		deps    []string
		verdict string
	}{
		{"old with aws-lc-rs", "0.23.26", []string{"aws-lc-rs"}, VerdictHybridDisabled},
		{"old with ring", "0.23.26", []string{"ring"}, VerdictHybridDisabled},
		{"0.21 line", "0.21.12", []string{"ring"}, VerdictHybridDisabled},
		{"boundary with aws-lc-rs", "0.23.27", []string{"aws-lc-rs"}, VerdictNone},
		{"new with aws-lc-rs", "0.23.44", []string{"aws-lc-rs", "rustls-pki-types"}, VerdictNone},
		{"new with both providers", "0.23.44", []string{"aws-lc-rs", "ring"}, VerdictNone},
		{"new with ring only", "0.23.44", []string{"ring"}, VerdictHybridDisabled},
		{"new with custom provider", "0.23.44", []string{"rustls-pki-types"}, VerdictNone},
	} {
		deps := map[string]bool{}
		for _, d := range tc.deps {
			deps[d] = true
		}
		if got := c.Resolve(tc.version, deps).Verdict; got != tc.verdict {
			t.Errorf("%s: verdict %q, want %q", tc.name, got, tc.verdict)
		}
	}
}

func TestFeatureMapCoversRequiredBackends(t *testing.T) {
	want := map[string]string{
		"iroh": "tls-ring", "rustls": "ring", "quinn": "rustls-ring", "reqwest": "rustls-tls",
		"tokio-rustls": "ring", "hyper-rustls": "ring",
	}
	for crate, feat := range want {
		found := false
		for _, f := range FeaturesFor(crate) {
			for _, name := range f.Features {
				if name == feat {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("no mapping for %s feature %q", crate, feat)
		}
	}
	if len(FeaturesFor("tokio_rustls")) == 0 {
		t.Error("FeaturesFor should accept an underscore crate name")
	}
}
