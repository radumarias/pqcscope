// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/scan/treesitter"
)

func TestVersionCommand(t *testing.T) {
	t.Parallel()
	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "pqcscope ") {
		t.Fatalf("version output: %q", buf.String())
	}
}

func TestRulesList(t *testing.T) {
	t.Parallel()
	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"rules", "list"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "go-rsa-generate-key") {
		t.Fatalf("rules list missing go-rsa-generate-key:\n%s", out)
	}
}

func TestScanTextAndFailOn(t *testing.T) {
	t.Parallel()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fixtures := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures", "go")

	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"scan", fixtures, "--format", "text", "--fail-on", "medium"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected exit error for --fail-on medium")
	}
	exitErr, ok := err.(*ExitError)
	if !ok {
		t.Fatalf("expected *ExitError, got %T: %v", err, err)
	}
	if exitErr.Code != 2 {
		t.Fatalf("exit code %d, want 2", exitErr.Code)
	}
	if !strings.Contains(buf.String(), "rsa.GenerateKey") && !strings.Contains(buf.String(), "RSA") {
		t.Fatalf("scan output missing RSA finding:\n%s", buf.String())
	}
}

// "none" switches the gate off: the scan still reports its findings and exits
// 0. The workflow in AGENTS.md uses it for the CBOM step. An explicit empty
// value and the flag's default behave the same way.
func TestScanFailOnNoneNeverTrips(t *testing.T) {
	t.Parallel()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fixtures := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures", "go")

	for _, args := range [][]string{
		{"--fail-on", "none"},
		{"--fail-on", "NONE"},
		{"--fail-on", ""},
		{},
	} {
		cmd := NewRoot()
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs(append([]string{"scan", fixtures, "--format", "text"}, args...))
		if err := cmd.Execute(); err != nil {
			t.Errorf("scan %v: %v, want exit 0", args, err)
		}
		// The config detector reports these with and without cgo.
		if !strings.Contains(buf.String(), "[HIGH]") {
			t.Errorf("scan %v: the report should still list a high finding", args)
		}
	}
}

func TestScanUnknownFormat(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := NewRoot()
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	cmd.SetArgs([]string{"scan", dir, "--format", "xml"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for unknown format")
	}
}

func TestScanLangJava(t *testing.T) {
	t.Parallel()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fixtures := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures")

	run := func(args ...string) (string, error) {
		cmd := NewRoot()
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return buf.String(), err
	}

	out, err := run("scan", "--lang", "java", fixtures)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MD5 via MessageDigest.getInstance", "verdict: broken (classical-broken)", "verdict: broken (quantum-vulnerable)", "P-256"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q", want)
		}
	}
	if strings.Contains(out, "rsa_keygen.go") || strings.Contains(out, "rsa_keygen.py") {
		t.Error("--lang java output includes other languages")
	}

	for _, format := range []string{"sarif", "cbom"} {
		out, err := run("scan", "--lang", "java", "--format", format, filepath.Join(fixtures, "java"))
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if !strings.Contains(out, "quantum-vulnerable") && format == "sarif" {
			t.Errorf("sarif output lacks category property")
		}
		if !strings.Contains(out, "pqcscope:verdict") && format == "cbom" {
			t.Errorf("cbom output lacks verdict property")
		}
	}

	if _, err := run("scan", "--lang", "cobol", fixtures); err == nil {
		t.Error("expected error for unknown --lang")
	}
	if _, err := run("scan", "--lang", "java", "--fail-on", "high", fixtures); err == nil {
		t.Error("expected --fail-on high to trip on Java fixtures")
	}
}

func TestScanLangConfig(t *testing.T) {
	t.Parallel()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fixtures := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures", "config")
	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"scan", "--lang", "config", fixtures})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"hybrid PQ key exchange disabled/omitted", "add X25519MLKEM768", "nginx ssl_ecdh_curve", "OpenSSH KexAlgorithms"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
	if strings.Contains(out, "nginx-hybrid.conf") {
		t.Error("hybrid nginx config was flagged")
	}
}

func TestScanLangRustAndGo(t *testing.T) {
	t.Parallel()
	if !treesitter.Available {
		t.Skip("tree-sitter layer needs cgo")
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	fixtures := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures")
	for _, tc := range []struct {
		lang string
		want []string
		not  []string
	}{
		{"rust", []string{"rust-rsa-private-key-new", "rust-ecdsa", "rust-rustls-ring-provider", "verdict: broken (quantum-vulnerable)"}, []string{"fixtures.go", ".java"}},
		{"go", []string{"go-rsa-generate-key", "go-crypto-ecdh", "go-tls-curve-preferences", "go-toolchain-pin"}, []string{"lib.rs", ".java"}},
		{"java", []string{"java-jca-key-pair", "java-jwt-algorithm"}, []string{"lib.rs", "fixtures.go"}},
	} {
		cmd := NewRoot()
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs([]string{"scan", "--lang", tc.lang, "--format", "sarif", filepath.Join(fixtures, tc.lang, "week1")})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%s: %v", tc.lang, err)
		}
		out := buf.String()
		cmd = NewRoot()
		tbuf := new(bytes.Buffer)
		cmd.SetOut(tbuf)
		cmd.SetErr(tbuf)
		cmd.SetArgs([]string{"scan", "--lang", tc.lang, filepath.Join(fixtures, tc.lang, "week1")})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%s text: %v", tc.lang, err)
		}
		out += tbuf.String()
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("--lang %s output missing %q", tc.lang, w)
			}
		}
		for _, n := range tc.not {
			if strings.Contains(out, n) {
				t.Errorf("--lang %s output mentions %q", tc.lang, n)
			}
		}
	}
}

func TestScanRejectsGitURLAndMissingPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		target string
		want   []string
	}{
		{"https://github.com/radumarias/syncoxiders", []string{"git URL", "git clone https://github.com/radumarias/syncoxiders"}},
		{"git@github.com:radumarias/syncoxiders.git", []string{"git URL", "git clone"}},
		{"ssh://git@github.com/radumarias/syncoxiders.git", []string{"git URL"}},
		{filepath.Join(t.TempDir(), "does-not-exist"), []string{"does not exist"}},
	} {
		cmd := NewRoot()
		cmd.SetOut(new(bytes.Buffer))
		cmd.SetErr(new(bytes.Buffer))
		cmd.SetArgs([]string{"scan", tc.target})
		err := cmd.Execute()
		if err == nil {
			t.Fatalf("%s: expected an error", tc.target)
		}
		if _, isExit := err.(*ExitError); isExit {
			t.Errorf("%s: a bad target is a plain error (exit 1), got %T", tc.target, err)
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q lacks %q", tc.target, err.Error(), w)
			}
		}
	}
}

func TestScanExistingPathWithURLLookingNameIsAllowed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := NewRoot()
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	cmd.SetArgs([]string{"scan", dir})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("scanning an empty directory: %v", err)
	}
}

func TestScanLangPython(t *testing.T) {
	t.Parallel()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	project := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures", "python", "project")
	run := func(args ...string) (string, error) {
		cmd := NewRoot()
		buf := new(bytes.Buffer)
		cmd.SetOut(buf)
		cmd.SetErr(buf)
		cmd.SetArgs(args)
		err := cmd.Execute()
		return buf.String(), err
	}
	out, err := run("scan", "--lang", "py", project)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"via requirements.txt entry", "requirements.txt:11", "PyCrypto", "Included from"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q", want)
		}
	}
	if treesitter.Available {
		for _, want := range []string{"JWT RS256 via jwt.encode", "SHA-1 via hashes.SHA1", "RSA-2048 via rsa.generate_private_key"} {
			if !strings.Contains(out, want) {
				t.Errorf("text output missing %q", want)
			}
		}
	}
	// pycrypto in requirements.txt is high: --fail-on high exits 2.
	_, err = run("scan", "--lang", "python", "--fail-on", "high", project)
	exitErr, ok := err.(*ExitError)
	if !ok || exitErr.Code != 2 {
		t.Fatalf("--fail-on high: %v, want exit code 2", err)
	}
	// A single requirements file can be scanned directly, in every format.
	for _, format := range []string{"sarif", "cbom"} {
		out, err := run("scan", "--format", format, filepath.Join(project, "requirements.txt"))
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if !strings.Contains(out, "python-lockfile-crypto") && format == "sarif" {
			t.Errorf("sarif output lacks the lockfile rule")
		}
		if !strings.Contains(out, "pqcscope:verdict") && format == "cbom" {
			t.Errorf("cbom output lacks verdict property")
		}
	}
}
