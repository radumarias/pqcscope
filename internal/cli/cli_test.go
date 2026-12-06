// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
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
