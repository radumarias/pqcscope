// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/report/schema"
)

func logFixture(t *testing.T, name string) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures", "logs", name)
}

func runLogs(t *testing.T, stdin io.Reader, args ...string) (string, error) {
	t.Helper()
	cmd := NewRoot()
	out := new(bytes.Buffer)
	cmd.SetOut(out)
	cmd.SetErr(new(bytes.Buffer))
	if stdin != nil {
		cmd.SetIn(stdin)
	}
	cmd.SetArgs(append([]string{"logs"}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func TestLogsReportsValidate(t *testing.T) {
	t.Parallel()
	in := []string{logFixture(t, "access-nginx.log"), logFixture(t, "auth-sshd.log")}
	sarifOut, err := runLogs(t, nil, append(in, "--format", "sarif")...)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.ValidateSARIF([]byte(sarifOut)); err != nil || !strings.Contains(sarifOut, "log-ssh-kex") {
		t.Fatalf("sarif: %v", err)
	}
	if !strings.Contains(sarifOut, "pqcscopeFindingId/v1") {
		t.Error("log findings have no stable IDs")
	}
	cbomOut, err := runLogs(t, nil, append(in, "--format", "cbom")...)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.ValidateCBOM([]byte(cbomOut)); err != nil {
		t.Fatalf("cbom: %v", err)
	}
	txt, err := runLogs(t, nil, in...)
	if err != nil || !strings.Contains(txt, "finding(s)") {
		t.Fatalf("text: %v\n%s", err, txt)
	}
}

func TestLogsStdinAndFailOn(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(logFixture(t, "auth-sshd.log"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runLogs(t, bytes.NewReader(raw), "-"); err != nil {
		t.Fatalf("default gate is none: %v", err)
	}
	_, err = runLogs(t, bytes.NewReader(raw), "-", "--fail-on", "low")
	if code := exitCode(t, err); code != 2 {
		t.Fatalf("--fail-on low: exit %d, want 2", code)
	}
	if _, err := runLogs(t, nil, filepath.Join(t.TempDir(), "missing.log")); err == nil {
		t.Fatal("missing input: no error")
	}
}

// Source scans never read logs.
func TestScanDoesNotReadLogs(t *testing.T) {
	t.Parallel()
	out := scanAll(t, filepath.Dir(logFixture(t, "auth-sshd.log")), "--format", "sarif")
	if strings.Contains(out, "log-ssh") {
		t.Fatal("scan reported log findings")
	}
}
