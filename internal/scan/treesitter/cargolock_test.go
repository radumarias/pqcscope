// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"strings"
	"testing"
)

func hitFor(t *testing.T, hits []LockHit, crate, version string) LockHit {
	t.Helper()
	var got []LockHit
	for _, h := range hits {
		if h.Crate == crate && strings.Contains(h.Finding.Message, crate+" "+version+",") {
			got = append(got, h)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one hit for %s %s, got %d (hits: %d)", crate, version, len(got), len(hits))
	}
	return got[0]
}

func lockPkgText(name, version string, deps ...string) string {
	s := "[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\n"
	if name != "root" && name != "app" {
		s += "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	}
	if len(deps) > 0 {
		s += "dependencies = [\n"
		for _, d := range deps {
			s += " \"" + d + "\",\n"
		}
		s += "]\n"
	}
	return s + "\n"
}

// Fix 1: the syncoxiders-style lockfile reports ring, rustls and ed25519-dalek
// at their Cargo.lock lines with the dependency path from the workspace crate.
func TestCargoLockSyncoxidersFixture(t *testing.T) {
	name, src := loadFixture(t, "rust", "syncoxiders", "Cargo.lock")
	hits := AnalyzeCargoLock(name, src)
	if len(hits) != 4 {
		t.Fatalf("want ring, rustls, ed25519-dalek and the direct chksum-md5, got %d: %+v", len(hits), hits)
	}
	ring := hitFor(t, hits, "ring", "0.17.14")
	if ring.Finding.Line != 82 || ring.Finding.Severity != "high" || ring.Direct {
		t.Errorf("ring: %+v", ring.Finding)
	}
	contains(t, "ring message", ring.Finding.Message, "transitive via p2p-transfer → iroh → rustls → ring", "no post-quantum", "aws-lc-rs")
	if ring.Finding.RuleID != "rust-lockfile-crypto" || ring.Finding.Library != "ring" || ring.Finding.File != name {
		t.Errorf("ring identity: %+v", ring.Finding)
	}
	if ring.Finding.Verdict != "broken" || ring.Finding.Category != "quantum-vulnerable" || ring.Finding.OID == "" {
		t.Errorf("ring verdict/category/OID: %+v", ring.Finding)
	}

	rustls := hitFor(t, hits, "rustls", "0.23.44")
	if rustls.Finding.Line != 93 || rustls.Finding.Severity != "high" {
		t.Errorf("rustls: %+v", rustls.Finding)
	}
	contains(t, "rustls message", rustls.Finding.Message, "transitive via p2p-transfer → iroh → rustls", "ring provider", "hybrid PQ key exchange disabled/omitted")

	ed := hitFor(t, hits, "ed25519-dalek", "3.0.0")
	if ed.Finding.Line != 36 || ed.Finding.Algorithm != "Ed25519" || ed.Finding.Severity != "high" {
		t.Errorf("ed25519-dalek: %+v", ed.Finding)
	}
	contains(t, "ed25519 message", ed.Finding.Message, "transitive via p2p-transfer → iroh → ed25519-dalek", "ML-DSA")

	md5 := hitFor(t, hits, "chksum-md5", "0.0.0")
	if !md5.Direct || md5.Finding.Severity != "critical" || md5.Finding.Algorithm != "MD5" {
		t.Errorf("chksum-md5 should be a direct critical MD5 hit: %+v", md5)
	}
	contains(t, "chksum-md5 message", md5.Finding.Message, "direct dependency of file-tree-merge")
	for _, h := range hits {
		if h.Crate == "sha2" || h.Crate == "iroh" || h.Crate == "cc" {
			t.Errorf("%s must not be flagged", h.Crate)
		}
	}
}

func TestCargoLockVersionGates(t *testing.T) {
	lock := func(rustlsVer string, rustlsDeps ...string) string {
		return `version = 4

` + lockPkgText("app", "0.1.0", "rustls") + lockPkgText("rustls", rustlsVer, rustlsDeps...)
	}
	for _, tc := range []struct {
		name    string
		version string
		deps    []string
		want    bool
		contain []string
	}{
		{"0.23.26 with aws-lc-rs has no default hybrid", "0.23.26", []string{"aws-lc-rs"}, true, []string{"does not prefer hybrid X25519MLKEM768", "aws-lc-rs provider", "0.23.27"}},
		{"0.23.26 with ring", "0.23.26", []string{"ring"}, true, []string{"ring provider"}},
		{"0.22 line", "0.22.4", []string{"ring"}, true, []string{"rustls 0.22.4"}},
		{"0.23.27 with aws-lc-rs prefers X25519MLKEM768", "0.23.27", []string{"aws-lc-rs"}, false, nil},
		{"0.23.44 with aws-lc-rs", "0.23.44", []string{"aws-lc-rs", "rustls-pki-types"}, false, nil},
		{"0.23.44 with ring", "0.23.44", []string{"ring"}, true, []string{"runs on the ring provider", "no ML-KEM"}},
		{"0.23.44 with both providers", "0.23.44", []string{"ring", "aws-lc-rs"}, false, nil},
		{"0.23.44 with a custom provider", "0.23.44", []string{"rustls-pki-types"}, false, nil},
	} {
		hits := AnalyzeCargoLock("Cargo.lock", []byte(lock(tc.version, tc.deps...)))
		var rustls []LockHit
		for _, h := range hits {
			if h.Crate == "rustls" {
				rustls = append(rustls, h)
			}
		}
		if tc.want != (len(rustls) == 1) || len(rustls) > 1 {
			t.Errorf("%s: rustls hits = %d, want reported=%v", tc.name, len(rustls), tc.want)
			continue
		}
		if tc.want {
			if rustls[0].Finding.Severity != "high" || !rustls[0].Direct {
				t.Errorf("%s: %+v", tc.name, rustls[0])
			}
			contains(t, tc.name, rustls[0].Finding.Message, tc.contain...)
		}
	}
}

func TestCargoLockOneFindingPerCrateAndVersion(t *testing.T) {
	src := "version = 4\n\n" +
		lockPkgText("app", "0.1.0", "old", "rustls 0.23.44") +
		lockPkgText("old", "1.0.0", "rustls 0.21.12 (registry+https://github.com/rust-lang/crates.io-index)") +
		lockPkgText("rustls", "0.21.12", "ring 0.16.20") +
		lockPkgText("rustls", "0.23.44", "ring 0.17.14") +
		lockPkgText("ring", "0.16.20") + lockPkgText("ring", "0.17.14")
	hits := AnalyzeCargoLock("Cargo.lock", []byte(src))
	if len(hits) != 4 {
		t.Fatalf("want 2 rustls + 2 ring findings, got %d", len(hits))
	}
	contains(t, "old rustls", hitFor(t, hits, "rustls", "0.21.12").Finding.Message, "transitive via app → old → rustls")
	contains(t, "new rustls", hitFor(t, hits, "rustls", "0.23.44").Finding.Message, "direct dependency of app")
	contains(t, "old ring", hitFor(t, hits, "ring", "0.16.20").Finding.Message, "transitive via app → old → rustls → ring")
	contains(t, "new ring", hitFor(t, hits, "ring", "0.17.14").Finding.Message, "transitive via app → rustls → ring")
}

func TestCargoLockCuratedCrateClassifications(t *testing.T) {
	src := "version = 4\n\n" + lockPkgText("app", "0.1.0", "p256", "p384", "k256", "ecdsa", "rsa", "dsa", "x25519-dalek", "sha1", "sha-1", "sha1_smol", "chksum-sha1", "md-5", "md4", "des", "rc4", "openssl", "openssl-sys") +
		lockPkgText("p256", "0.13.2") + lockPkgText("p384", "0.13.1") + lockPkgText("k256", "0.13.4") + lockPkgText("ecdsa", "0.16.9") +
		lockPkgText("rsa", "0.9.8") + lockPkgText("dsa", "0.6.3") + lockPkgText("x25519-dalek", "2.0.1") + lockPkgText("sha1", "0.10.6") +
		lockPkgText("sha-1", "0.9.8") + lockPkgText("sha1_smol", "1.0.1") + lockPkgText("chksum-sha1", "0.0.0") + lockPkgText("md-5", "0.10.6") +
		lockPkgText("md4", "0.10.2") + lockPkgText("des", "0.8.1") + lockPkgText("rc4", "0.1.0") + lockPkgText("openssl", "0.10.73") + lockPkgText("openssl-sys", "0.9.109")
	hits := AnalyzeCargoLock("Cargo.lock", []byte(src))
	want := map[string]struct{ sev, alg string }{
		"p256": {"critical", "P-256"}, "p384": {"high", "P-384"}, "k256": {"high", "secp256k1"}, "ecdsa": {"high", "ECDSA"},
		"rsa": {"high", "RSA"}, "dsa": {"high", "DSA"}, "x25519-dalek": {"high", "X25519"},
		"sha1": {"critical", "SHA-1"}, "sha-1": {"critical", "SHA-1"}, "sha1_smol": {"critical", "SHA-1"}, "chksum-sha1": {"critical", "SHA-1"},
		"md-5": {"critical", "MD5"}, "md4": {"critical", "MD4"}, "des": {"critical", "DES"}, "rc4": {"critical", "RC4"},
		"openssl": {"medium", ""}, "openssl-sys": {"medium", ""},
	}
	if len(hits) != len(want) {
		t.Fatalf("want %d hits, got %d", len(want), len(hits))
	}
	for _, h := range hits {
		w, ok := want[h.Crate]
		if !ok {
			t.Errorf("unexpected hit %s", h.Crate)
			continue
		}
		if h.Finding.Severity != w.sev || (w.alg != "" && h.Finding.Algorithm != w.alg) || !h.Direct {
			t.Errorf("%s: severity %s algorithm %s direct=%v", h.Crate, h.Finding.Severity, h.Finding.Algorithm, h.Direct)
		}
	}
	p256 := hitFor(t, hits, "p256", "0.13.2")
	contains(t, "p256", p256.Finding.Message, "2027-03-15")
	if p256.Finding.Priority != "ecdsa-p256" {
		t.Errorf("p256 priority %q", p256.Finding.Priority)
	}
	contains(t, "x25519", hitFor(t, hits, "x25519-dalek", "2.0.1").Finding.Remediation, "X25519MLKEM768")
	contains(t, "openssl", hitFor(t, hits, "openssl-sys", "0.9.109").Finding.Remediation, "OpenSSL 3.5")
}

func TestCargoLockNegatives(t *testing.T) {
	for _, dir := range []string{"no-crypto-lock", "aws-lc-rs"} {
		name, src := loadFixture(t, "rust", "syncoxiders", "negative", dir, "Cargo.lock")
		if hits := AnalyzeCargoLock(name, src); len(hits) != 0 {
			t.Errorf("%s: lockfile flagged: %+v", dir, hits)
		}
	}
	if hits := AnalyzeCargoLock("Cargo.lock", []byte("")); hits != nil {
		t.Errorf("empty lock: %+v", hits)
	}
	// sha2, blake3, aws-lc-rs and rustls-pki-types are not in the list.
	src := "version = 4\n\n" + lockPkgText("app", "0.1.0", "sha2", "blake3", "aws-lc-rs") + lockPkgText("sha2", "0.10.9") + lockPkgText("blake3", "1.8.2") + lockPkgText("aws-lc-rs", "1.14.0")
	if hits := AnalyzeCargoLock("Cargo.lock", []byte(src)); len(hits) != 0 {
		t.Errorf("sha2/blake3/aws-lc-rs flagged: %+v", hits)
	}
}

func TestCargoLockUnreachablePackage(t *testing.T) {
	src := "version = 4\n\n" + lockPkgText("app", "0.1.0") + lockPkgText("ring", "0.17.14")
	hits := AnalyzeCargoLock("Cargo.lock", []byte(src))
	if len(hits) != 1 || hits[0].Direct {
		t.Fatalf("hits: %+v", hits)
	}
	contains(t, "unreachable", hits[0].Finding.Message, "not reachable from a workspace crate")
}
