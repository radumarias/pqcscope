// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"strings"
	"testing"
)

func TestGoWeek1Source(t *testing.T) {
	name, src := fixture(t, "go", "week1", "fixtures.go")
	fs := AnalyzeGo(name, src)
	for line, rule := range map[int]string{
		20: "go-rsa-generate-key", 25: "go-crypto-ecdsa", 30: "go-crypto-ecdh",
		34: "go-weak-hash", 38: "go-jwt-algorithm", 43: "go-tls-curve-preferences",
	} {
		f := mustOne(t, fs, line, rule)
		checkComplete(t, f)
	}
	for _, neg := range []int{47, 48, 50, 51} {
		if got := byLine(fs, neg); len(got) != 0 {
			t.Errorf("negative line %d flagged: %+v", neg, got)
		}
	}
	if f := mustOne(t, fs, 20, "go-rsa-generate-key"); f.Algorithm != "RSA-2048" || f.Category != "quantum-vulnerable" || f.Severity != "high" {
		t.Errorf("rsa.GenerateKey 2048: %+v", f)
	}
}

func TestGoP256EscalatedAndX25519Hybrid(t *testing.T) {
	name, src := fixture(t, "go", "week1", "fixtures.go")
	fs := AnalyzeGo(name, src)
	p := mustOne(t, fs, 24, "go-crypto-ecdsa")
	if p.Algorithm != "ECDSA P-256" || p.Severity != "critical" || p.Priority != "ecdsa-p256" || !strings.Contains(p.Message, "2027-03-15") {
		t.Errorf("ECDSA P-256 not escalated: %+v", p)
	}
	if p.OID != "1.2.840.10045.3.1.7" {
		t.Errorf("P-256 OID = %s", p.OID)
	}
	name, src = fixture(t, "go", "extended", "extended.go")
	fs = AnalyzeGo(name, src)
	x := mustOne(t, fs, 38, "go-x25519")
	if x.Severity != "high" || x.Category != "quantum-vulnerable" || !strings.Contains(x.Remediation, "X25519MLKEM768") || x.OID != "1.3.101.110" {
		t.Errorf("X25519: %+v", x)
	}
}

func TestGoExtendedMarkers(t *testing.T) {
	name, src := fixture(t, "go", "extended", "extended.go")
	checkMarkers(t, src, AnalyzeGo(name, src))
}

func TestGoAliasConstAndMathRand(t *testing.T) {
	name, src := fixture(t, "go", "extended", "extended.go")
	fs := AnalyzeGo(name, src)
	if f := mustOne(t, fs, 28, "go-rsa-generate-key"); f.Algorithm != "RSA-1024" || f.Category != "classical-broken" || f.Severity != "critical" {
		t.Errorf("aliased rsapkg.GenerateKey(weakBits): %+v", f)
	}
	if f := mustOne(t, fs, 45, "go-math-rand-key"); f.Category != "classical-broken" {
		t.Errorf("math/rand key: %+v", f)
	}
	if f := mustOne(t, fs, 36, "go-crypto-dsa"); f.Algorithm != "DSA-1024" {
		t.Errorf("dsa L1024N160: %+v", f)
	}
}

func TestGoTLSConfigChecks(t *testing.T) {
	name, src := fixture(t, "go", "extended", "extended.go")
	fs := AnalyzeGo(name, src)
	for line, rule := range map[int]string{
		50: "go-tls-min-version", 51: "go-tls-insecure-skip-verify", 52: "go-tls-cipher-suite",
		54: "go-tls-max-version", 55: "go-tls-curve-preferences", 61: "go-ssh-key-exchanges", 62: "go-ssh-key-algorithm",
	} {
		mustOne(t, fs, line, rule)
	}
	if f := mustOne(t, fs, 55, "go-tls-curve-preferences"); !strings.Contains(f.Message, "hybrid PQ key exchange disabled/omitted") {
		t.Errorf("CurvePreferences message: %s", f.Message)
	}
}

func TestGoClean(t *testing.T) {
	name, src := fixture(t, "go", "clean", "clean.go")
	if fs := AnalyzeGo(name, src); len(fs) != 0 {
		t.Fatalf("clean Go file flagged: %+v", fs)
	}
	name, src = fixture(t, "go", "clean", "go.mod")
	if fs := AnalyzeGoMod(name, src); len(fs) != 0 {
		t.Fatalf("go 1.24 module flagged: %+v", fs)
	}
}

func TestGoModToolchainPin(t *testing.T) {
	name, src := fixture(t, "go", "week1", "go.mod")
	fs := AnalyzeGoMod(name, src)
	f := mustOne(t, fs, 3, "go-toolchain-pin")
	if f.Category != "quantum-vulnerable" || !strings.Contains(f.Message, "1.24") {
		t.Errorf("go 1.22 pin: %+v", f)
	}
	fs = AnalyzeGoMod("go.mod", []byte("module x\n\ngo 1.25\n\ngodebug tlsmlkem=0\n"))
	if len(fs) != 1 || fs[0].Line != 5 {
		t.Errorf("godebug tlsmlkem=0: %+v", fs)
	}
}

func TestGoCommentsAndStringsIgnored(t *testing.T) {
	src := []byte("package x\n\nimport \"crypto/md5\"\n\n// md5.Sum(d)\nvar s = \"md5.Sum(d)\"\nvar _ = md5.New\n")
	fs := AnalyzeGo("x.go", src)
	if len(fs) != 1 || fs[0].Line != 7 || fs[0].Algorithm != "MD5" {
		t.Fatalf("want only the md5.New reference on line 7: %+v", fs)
	}
}
