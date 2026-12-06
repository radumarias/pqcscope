// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

const fixtureDir = "../../../testdata/fixtures/config"

func analyzeFixture(t *testing.T, name string) []finding.Finding {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return Analyze(name, b)
}

type want struct {
	line int
	rule string
}

// TestPositiveFixtures: configs that drop or omit hybrid PQ key exchange.
func TestPositiveFixtures(t *testing.T) {
	cases := []struct {
		file string
		want []want
	}{
		{"nginx-classical.conf", []want{{5, "config-nginx-ssl-ecdh-curve"}}},
		{"openssl-classical.cnf", []want{{11, "config-openssl-groups"}}},
		{"openssl-removed.cnf", []want{{2, "config-openssl-groups"}}},
		{"openssl-flags.sh", []want{{2, "config-openssl-groups"}}},
		{"haproxy-classical.cfg", []want{{2, "config-haproxy-curves"}, {4, "config-haproxy-curves"}}},
		{"apache-classical.conf", []want{{2, "config-apache-openssl-conf-cmd"}, {3, "config-apache-openssl-conf-cmd"}}},
		{"sshd_config_classical", []want{{2, "config-openssh-kex-algorithms"}}},
		{"sshd_config_removed", []want{{1, "config-openssh-kex-algorithms"}}},
		{"curves_classical.go", []want{{9, "config-go-curve-preferences"}}},
		{"curves_godebug.go", []want{{1, "config-go-godebug"}}},
		{"Dockerfile.nomlkem", []want{{2, "config-go-godebug"}}},
		{"tls-classical.properties", []want{{2, "config-java-tls-named-groups"}}},
		{"run-classical.sh", []want{{2, "config-java-tls-named-groups"}}},
		{"NamedGroups.java", []want{{5, "config-java-tls-named-groups"}}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			got := analyzeFixture(t, tc.file)
			if len(got) != len(tc.want) {
				for _, g := range got {
					t.Logf("got %d %s %q", g.Line, g.RuleID, g.Algorithm)
				}
				t.Fatalf("got %d findings, want %d", len(got), len(tc.want))
			}
			for i, w := range tc.want {
				g := got[i]
				if g.Line != w.line || g.RuleID != w.rule {
					t.Errorf("finding %d: %d %s, want %d %s", i, g.Line, g.RuleID, w.line, w.rule)
				}
				if g.Verdict != "broken" || g.Category != "quantum-vulnerable" || g.Severity != "high" ||
					g.Quantum != "vulnerable" || g.Priority != "key-exchange" || g.OID == "" || g.Algorithm == "" || g.API == "" {
					t.Errorf("finding %d has wrong labels: %+v", i, g)
				}
				if !strings.Contains(g.Message, "hybrid PQ key exchange") {
					t.Errorf("message lacks 'hybrid PQ key exchange': %s", g.Message)
				}
				if g.Language != Language || g.File != tc.file {
					t.Errorf("language %q file %q", g.Language, g.File)
				}
			}
		})
	}
}

// TestNegativeFixtures: configs that keep a hybrid group, extend the defaults,
// or leave the choice to the library must not be flagged.
func TestNegativeFixtures(t *testing.T) {
	for _, f := range []string{
		"nginx-hybrid.conf", "nginx-auto.conf", "openssl-hybrid.cnf", "haproxy-hybrid.cfg", "apache-hybrid.conf",
		"sshd_config_hybrid", "sshd_config_sntrup", "sshd_config_plus", "curves_hybrid.go", "tls-hybrid.properties",
	} {
		t.Run(f, func(t *testing.T) {
			if got := analyzeFixture(t, f); len(got) != 0 {
				t.Fatalf("unexpected findings: %+v", got)
			}
		})
	}
}

func TestMessagesNameTheFix(t *testing.T) {
	g := analyzeFixture(t, "nginx-classical.conf")[0]
	for _, sub := range []string{
		"hybrid PQ key exchange disabled/omitted", "X25519:prime256v1:secp384r1", "add X25519MLKEM768",
		"NIST IR 8547 deprecates it after 2030 and disallows it after 2035",
	} {
		if !strings.Contains(g.Message, sub) {
			t.Errorf("message missing %q: %s", sub, g.Message)
		}
	}
	if g.OID != "1.3.101.110" {
		t.Errorf("OID = %s, want the X25519 OID", g.OID)
	}
	if got := analyzeFixture(t, "sshd_config_classical")[0]; !strings.Contains(got.Message, "mlkem768x25519-sha256") {
		t.Errorf("ssh message lacks the hybrid kex name: %s", got.Message)
	}
	if got := analyzeFixture(t, "openssl-removed.cnf")[0]; !strings.Contains(got.Message, "hybrid PQ key exchange disabled") {
		t.Errorf("removal message: %s", got.Message)
	}
	if got := analyzeFixture(t, "curves_classical.go")[0]; !strings.Contains(got.Message, "tls.X25519MLKEM768") {
		t.Errorf("go message: %s", got.Message)
	}
}

func TestInlineCases(t *testing.T) {
	cases := []struct {
		name, file, src string
		want            int
	}{
		{"nginx list with hybrid anywhere", "n.conf", "ssl_ecdh_curve X25519:X25519MLKEM768;", 0},
		{"nginx lowercase hybrid", "n.conf", "ssl_ecdh_curve x25519mlkem768:x25519;", 0},
		{"nginx secp only", "n.conf", "ssl_ecdh_curve secp384r1;", 1},
		{"nginx trailing comment", "n.conf", "ssl_ecdh_curve prime256v1; # hybrid X25519MLKEM768 later", 1},
		{"obsolete draft kyber", "n.conf", "ssl_ecdh_curve X25519Kyber768Draft00:X25519;", 1},
		{"openssl DEFAULT only", "openssl.cnf", "Groups = DEFAULT", 0},
		{"openssl optional hybrid", "openssl.cnf", "Groups = ?X25519MLKEM768:X25519", 0},
		{"Groups key outside an openssl file", "app.conf", "Groups = X25519:P-256", 0},
		{"curl style double dash ignored", "x.sh", "curl --curves X25519 https://example.org", 0},
		{"haproxy default-server", "haproxy.cfg", "ssl-default-server-curves P-256", 1},
		{"ssh prefix caret keeps defaults", "sshd_config", "KexAlgorithms ^curve25519-sha256", 0},
		{"ssh removal of unrelated kex", "sshd_config", "KexAlgorithms -diffie-hellman-group1-sha1", 0},
		{"ssh -o flag", "ssh.sh", "ssh -o KexAlgorithms=curve25519-sha256 host", 1},
		{"ssh commented", "sshd_config", "# KexAlgorithms curve25519-sha256", 0},
		{"go curve list empty", "a.go", "package a\nvar _ = tls.Config{CurvePreferences: []tls.CurveID{}}", 0},
		{"go mlkem 1024 variant", "a.go", "package a\nvar _ = tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}", 0},
		{"go string mentions godebug", "a.go", "package a\nvar s = \"x\"", 0},
		{"godebug env in yaml", "d.yml", "env:\n  - GODEBUG=tlsmlkem=0", 1},
		{"jdk property unrelated file type", "notes.txt", "jdk.tls.namedGroups=x25519", 0},
		{"jdk quoted system property", "App.java", "class A{ static{ System.setProperty(\"jdk.tls.namedGroups\", \"X25519MLKEM768\"); } }", 0},
		{"jdk property with comment", "p.properties", "#jdk.tls.namedGroups=x25519\njdk.tls.namedGroups=X25519MLKEM768,x25519", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Analyze(tc.file, []byte(tc.src))
			if len(got) != tc.want {
				t.Fatalf("got %d findings %+v, want %d", len(got), got, tc.want)
			}
		})
	}
}

func TestRecognize(t *testing.T) {
	for _, p := range []string{"nginx.conf", "a/openssl.cnf", "haproxy.cfg", "etc/ssh/sshd_config", "etc/ssh/sshd_config.d/10-x.conf", "main.go", "App.java", "Dockerfile", "run.sh", "app.properties", "values.yaml"} {
		if !Recognize(p) {
			t.Errorf("Recognize(%q) = false", p)
		}
	}
	for _, p := range []string{"image.png", "README.md", "main.py", "notes.txt", "lib.rs"} {
		if Recognize(p) {
			t.Errorf("Recognize(%q) = true", p)
		}
	}
}

func TestAnalyzeIgnoresUnrecognizedFiles(t *testing.T) {
	if got := Analyze("notes.txt", []byte("ssl_ecdh_curve X25519;")); got != nil {
		t.Fatalf("got %+v", got)
	}
}

func TestStripComments(t *testing.T) {
	if got := stripHashComments("a # b\n  # c\nd \"#x\" e"); got != "a \n  \nd \"#x\" e" {
		t.Errorf("hash: %q", got)
	}
	src := "a // b\n/* c\nd */ e \"//\" `//` f"
	if got := stripSlashComments(src); got != "a \n\n e \"//\" `//` f" {
		t.Errorf("slash: %q", got)
	}
	if got := strings.Count(stripSlashComments(src), "\n"); got != strings.Count(src, "\n") {
		t.Errorf("line count changed: %d", got)
	}
}
