// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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

func run(t *testing.T, stdin io.Reader, args ...string) (string, string, error) {
	t.Helper()
	cmd := NewRoot()
	out, errb := new(bytes.Buffer), new(bytes.Buffer)
	cmd.SetOut(out)
	cmd.SetErr(errb)
	if stdin != nil {
		cmd.SetIn(stdin)
	}
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), errb.String(), err
}

func TestLogsCommandFormatsValidate(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"sarif", "cbom"} {
		out, _, err := run(t, nil, "logs", logFixture(t, "access-nginx.log"), logFixture(t, "auth-sshd.log"), "--format", format, "--validate")
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if format == "sarif" {
			if err := schema.ValidateSARIF([]byte(out)); err != nil || !strings.Contains(out, "log-ssh-kex") {
				t.Fatalf("sarif: %v", err)
			}
		} else if err := schema.ValidateCBOM([]byte(out)); err != nil || !strings.Contains(out, "1.2.840.10045.3.1.7") {
			t.Fatalf("cbom: %v", err)
		}
	}
}

func TestLogsStdinAndFailOn(t *testing.T) {
	t.Parallel()
	raw, _ := os.ReadFile(logFixture(t, "go-tls.log"))
	out, _, err := run(t, bytes.NewReader(raw), "logs", "-", "--fail-on", "high")
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 2 || !strings.Contains(out, "SHA1-RSA") || !strings.Contains(out, "stdin:2") {
		t.Fatalf("err=%v out=%s", err, out)
	}
}

func TestScanWithLogsIsOptIn(t *testing.T) {
	t.Parallel()
	_, file, _, _ := runtime.Caller(0)
	src := filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures", "go")
	plain, _, _ := run(t, nil, "scan", src)
	withLogs, _, _ := run(t, nil, "scan", src, "--logs", logFixture(t, "auth-sshd.log"))
	if strings.Contains(plain, "auth-sshd.log") || !strings.Contains(withLogs, "auth-sshd.log") {
		t.Fatal("log findings must appear only with --logs")
	}
}

// fakeClairic answers both the log span extraction and the advisor prompt.
func fakeClairic(t *testing.T, calls *int) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		var req struct {
			State  string         `json:"state"`
			Fields map[string]any `json:"fields"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		answers := map[string]any{}
		if _, ok := req.Fields["crypto_tokens"]; ok {
			i := strings.Index(req.State, "rc4-md5")
			answers["crypto_tokens"] = map[string]any{"type": "list", "value": []string{"rc4-md5"}, "spans": [][]int{{i, i + 7}}, "confidence": 0.9}
		}
		if _, ok := req.Fields["verdict"]; ok {
			i := strings.Index(req.State, "likely-real")
			answers["verdict"] = map[string]any{"type": "text", "value": "likely-real", "span": []int{i, i + 11}, "confidence": 0.7}
			answers["evidence"] = map[string]any{"type": "list", "value": []string{}, "spans": [][]int{}}
		}
		json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"model": "clairic-27b", "answers": answers, "usage": map[string]any{"input_tokens": 10}}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Not parallel: uses t.Setenv.
func TestExperimentalClairicIsOptInAndNeverGates(t *testing.T) {
	calls := 0
	srv := fakeClairic(t, &calls)
	t.Setenv("CLOUDFLARE_ACCOUNT_ID", "acct")
	t.Setenv("CLOUDFLARE_API_TOKEN", "test-token")
	t.Setenv("PQCSCOPE_CLAIRIC_BASE_URL", srv.URL)
	in := "2026-12-07 partner gateway agreed on rc4-md5 for the upload\n"

	// Default classifier: no network, no findings for the unstructured line.
	out, _, err := run(t, strings.NewReader(in), "logs", "-", "--fail-on", "low")
	if err != nil || calls != 0 || !strings.Contains(out, "no findings") {
		t.Fatalf("default: err=%v calls=%d out=%s", err, calls, out)
	}
	// Opt-in: model-extracted findings are reported but excluded from --fail-on.
	out, stderr, err := run(t, strings.NewReader(in), "logs", "-", "--classifier", "clairic", "--fail-on", "low", "--format", "sarif", "--validate")
	if err != nil || calls != 1 || !strings.Contains(out, `"source": "clairic"`) || !strings.Contains(stderr, "EXPERIMENTAL") {
		t.Fatalf("clairic: err=%v calls=%d stderr=%s", err, calls, stderr)
	}
	if strings.Contains(stderr, "test-token") || strings.Contains(out, "test-token") {
		t.Fatal("token leaked")
	}
	_, _, err = run(t, strings.NewReader(in), "logs", "-", "--classifier", "clairic", "--fail-on", "low", "--fail-on-include-model")
	var ee *ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("--fail-on-include-model should gate: %v", err)
	}
}

func TestAdvisorAnnotatesWithoutChangingExitOrFindings(t *testing.T) {
	calls := 0
	srv := fakeClairic(t, &calls)
	t.Setenv("CLOUDFLARE_ACCOUNT_ID", "acct")
	t.Setenv("CLOUDFLARE_API_TOKEN", "test-token")
	t.Setenv("PQCSCOPE_CLAIRIC_BASE_URL", srv.URL)
	in := "ssl_protocol=TLSv1.3 ssl_curve=X25519 note=X25519MLKEM768-fallback\n"
	base, _, baseErr := run(t, strings.NewReader(in), "logs", "-", "--format", "sarif", "--fail-on", "high")
	adv, _, advErr := run(t, strings.NewReader(in), "logs", "-", "--format", "sarif", "--fail-on", "high", "--advisor", "clairic", "--validate")
	var e1, e2 *ExitError
	if !errors.As(baseErr, &e1) || !errors.As(advErr, &e2) || e1.Code != e2.Code {
		t.Fatalf("exit codes differ: %v vs %v", baseErr, advErr)
	}
	if calls != 1 || !strings.Contains(adv, `"pqcscope.advisory"`) || strings.Contains(base, "pqcscope.advisory") {
		t.Fatalf("calls=%d", calls)
	}
	strip := func(s string) int { return strings.Count(s, `"ruleId"`) }
	if strip(base) != strip(adv) {
		t.Fatal("advisor changed the result set")
	}
}
