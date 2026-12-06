// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"strings"
	"testing"
)

func TestRustWeek1Source(t *testing.T) {
	name, src := fixture(t, "rust", "week1", "src", "lib.rs")
	fs := AnalyzeRust(name, src)
	for line, rule := range map[int]string{
		12: "rust-rsa-private-key-new", 17: "rust-ecdsa", 22: "rust-ecdh",
		26: "rust-weak-hash", 31: "rust-jwt-algorithm", 35: "rust-rustls-ring-provider",
	} {
		checkComplete(t, mustOne(t, fs, line, rule))
	}
	for _, neg := range []int{41, 42, 44} {
		if got := byLine(fs, neg); len(got) != 0 {
			t.Errorf("negative line %d flagged: %+v", neg, got)
		}
	}
	if f := mustOne(t, fs, 12, "rust-rsa-private-key-new"); f.Algorithm != "RSA-2048" || f.Severity != "high" {
		t.Errorf("RsaPrivateKey::new(.., 2048): %+v", f)
	}
	if f := mustOne(t, fs, 17, "rust-ecdsa"); f.Algorithm != "ECDSA P-256" || f.Severity != "critical" || !strings.Contains(f.Message, "2027-03-15") {
		t.Errorf("p256 sk.sign not escalated: %+v", f)
	}
	if f := mustOne(t, fs, 36, "rust-rustls-kx-groups"); !strings.Contains(f.Message, "hybrid PQ key exchange disabled/omitted") {
		t.Errorf("kx_groups: %+v", f)
	}
}

func TestRustExtendedMarkers(t *testing.T) {
	name, src := fixture(t, "rust", "extended", "extended.rs")
	checkMarkers(t, src, AnalyzeRust(name, src))
}

func TestRustUseAliasesGlobsAndSizes(t *testing.T) {
	name, src := fixture(t, "rust", "extended", "extended.rs")
	fs := AnalyzeRust(name, src)
	if f := mustOne(t, fs, 22, "rust-ring"); f.Algorithm != "ECDSA P-256" || f.Severity != "critical" {
		t.Errorf("ring alias sig::ECDSA_P256_*: %+v", f)
	}
	if f := mustOne(t, fs, 29, "rust-openssl"); f.Algorithm != "RSA-1024" || f.Category != "classical-broken" {
		t.Errorf("openssl Rsa::generate(BITS): %+v", f)
	}
	if f := mustOne(t, fs, 34, "rust-weak-cipher"); f.Algorithm != "DES" {
		t.Errorf("des glob import: %+v", f)
	}
	if got := byLine(fs, 35); len(got) != 1 || got[0].Algorithm != "DSA-1024" {
		t.Errorf("dsa KeySize::DSA_1024_160 should fold into one finding: %+v", got)
	}
	if f := mustOne(t, fs, 28, "rust-x25519"); f.Severity != "high" || !strings.Contains(f.Remediation, "X25519MLKEM768") {
		t.Errorf("x25519 diffie_hellman: %+v", f)
	}
	if f := mustOne(t, fs, 37, "rust-jwt-algorithm"); f.Severity != "critical" {
		t.Errorf("jsonwebtoken ES256 should be escalated: %+v", f)
	}
}

func TestRustClean(t *testing.T) {
	name, src := fixture(t, "rust", "clean", "clean.rs")
	if fs := AnalyzeRust(name, src); len(fs) != 0 {
		t.Fatalf("clean Rust file flagged: %+v", fs)
	}
	name, src = fixture(t, "rust", "clean", "Cargo.toml")
	if fs := AnalyzeCargo(name, src); len(fs) != 0 {
		t.Fatalf("clean Cargo.toml flagged: %+v", fs)
	}
}

func TestRustCargo(t *testing.T) {
	name, src := fixture(t, "rust", "week1", "Cargo.toml")
	fs := AnalyzeCargo(name, src)
	mustOne(t, fs, 7, "rust-cargo-rustls-ring")
	for line, alg := range map[int]string{8: "RSA", 9: "P-256", 10: "MD5"} {
		if f := mustOne(t, fs, line, "rust-cargo-dependency"); f.Algorithm != alg {
			t.Errorf("line %d: %+v", line, f)
		}
	}
	if len(fs) != 4 {
		t.Errorf("want 4 Cargo findings (sha2, hmac, aes-gcm, jsonwebtoken, rand are not flagged), got %d", len(fs))
	}
}
