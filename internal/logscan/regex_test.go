// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package logscan

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/report/cbom"
	"github.com/radumarias/pqcscope/internal/report/sarif"
	"github.com/radumarias/pqcscope/internal/report/schema"
)

const fixtures = "../../testdata/fixtures/logs"

func scanFixture(t *testing.T, name, classifier string, opts Options) []finding.Finding {
	t.Helper()
	c, err := New(classifier, opts)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(fixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	agg := NewAggregator()
	if err := Stream(context.Background(), f, name, c, 0, agg); err != nil {
		t.Fatal(err)
	}
	return agg.Findings()
}

type want struct {
	rule string
	alg  string
	line int
}

func has(fs []finding.Finding, w want) bool {
	for _, f := range fs {
		if f.RuleID == w.rule && f.Algorithm == w.alg && f.Line == w.line {
			return true
		}
	}
	return false
}

func dump(fs []finding.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.RuleID + " " + f.Algorithm + " line " + strconv.Itoa(f.Line) + "\n")
	}
	return b.String()
}

// TestPatterns checks every supported log pattern against its fixture.
func TestPatterns(t *testing.T) {
	cases := []struct {
		file  string
		wants []want
		count int // exact number of deduplicated findings
	}{
		{"access-nginx.log", []want{
			{RuleTLSCipher, "ECDHE", 1}, {RuleTLSCipher, "RSA", 1}, {RuleTLSCipher, "AES-128", 1},
			{RuleTLSCipher, "RSA key transport", 3}, {RuleTLSCipher, "3DES", 3},
			{RuleTLSCipher, "RC4", 4}, {RuleTLSCipher, "HMAC-MD5", 4},
			{RuleField, "X25519", 6}, {RuleField, "P-256", 7},
		}, 11},
		{"ssl_request-apache.log", []want{
			{RuleTLSCipher, "ECDSA", 1}, {RuleTLSCipher, "RSA key transport", 2}, {RuleTLSCipher, "DHE", 3},
		}, 5},
		{"auth-sshd.log", []want{
			{RuleSSHKex, "X25519 (curve25519-sha256)", 1}, {RuleSSHHostKey, "RSA (rsa-sha2-512)", 2},
			{RuleSSHUserKey, "RSA user key", 4}, {RuleSSHHostKey, "Ed25519 (ssh-ed25519)", 6},
			{RuleSSHCipher, "aes128-cbc", 7}, {RuleSSHMAC, "HmacSHA1", 7},
			{RuleSSHOffer, "DH group1 (1024-bit) (diffie-hellman-group1-sha1)", 8},
		}, 9},
		{"jsse-debug.log", []want{
			{RuleJSSE, "ECDHE", 15}, {RuleJSSE, "RSA", 15}, {RuleJSSE, "P-256", 27}, {RuleJSSE, "rsa_pss_rsae_sha256", 31},
		}, 4},
		{"errors-openssl.log", []want{
			{RuleOpenSSLErr, "DH", 1}, {RuleOpenSSLErr, "sha1WithRSA", 2}, {RuleTLSCipher, "ECDHE", 3}, {RuleTLSGroup, "X25519", 4},
		}, 5},
		{"go-tls.log", []want{{RuleGoTLSErr, "SHA1-RSA", 2}}, 1},
		{"app-json.log", []want{
			{RuleField, "ECDHE", 1}, {RuleField, "P-256", 1}, {RuleField, "RSA key transport", 3}, {RuleField, "X25519", 3},
			{RuleField, "ecdsa_secp256r1_sha256", 4}, {RuleField, "ssh-rsa (RSA/SHA-1)", 5},
			{RuleField, "DH (diffie-hellman-group14-sha1)", 5}, {RuleDeprecation, "TripleDES", 6},
		}, 14},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			fs := scanFixture(t, tc.file, "regex", Options{})
			for _, w := range tc.wants {
				if !has(fs, w) {
					t.Errorf("missing %+v; got:\n%s", w, dump(fs))
				}
			}
			if len(fs) != tc.count {
				t.Errorf("got %d findings, want %d:\n%s", len(fs), tc.count, dump(fs))
			}
			for _, f := range fs {
				if f.Language != Language || f.OID == "" {
					t.Errorf("bad finding %+v", f)
				}
			}
			validateReports(t, fs)
		})
	}
}

// TestNoFalsePositives covers lines that must not be reported.
func TestNoFalsePositives(t *testing.T) {
	c, _ := New("regex", Options{})
	for _, line := range []string{
		`ssl_protocol=TLSv1.3 ssl_cipher=TLS_AES_256_GCM_SHA384 ssl_curve=X25519MLKEM768`, // hybrid group, not classical X25519
		`debug1: kex: algorithm: mlkem768x25519-sha256`,
		`debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com`,
		`Negotiated TLS1.3 group: X25519MLKEM768`,
		`level=info tls_cipher=TLS_CHACHA20_POLY1305_SHA256 curve=X25519MLKEM768`,
		`ssl_curves=X25519:prime256v1:secp384r1`, // offered list, not negotiated
		`GET /api/DES-CHECK HTTP/1.1 200`,        // ordinary words
		`user changed password; SHA256 digest stored`,
		`2026-12-07 nightly export finished in 12s`,
	} {
		fs, err := c.Classify(context.Background(), Line{Source: "x.log", Number: 1, Text: line})
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) != 0 {
			t.Errorf("%q: unexpected %s", line, dump(fs))
		}
	}
}

func TestClassifySuiteShapes(t *testing.T) {
	cases := map[string][]string{
		"ECDHE-ECDSA-AES256-GCM-SHA384":                 {"ECDHE", "ECDSA", "AES-256"},
		"TLS_RSA_WITH_RC4_128_SHA":                      {"RSA key transport", "RC4"},
		"TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA":             {"DHE", "DSA", "3DES"},
		"EDH-RSA-DES-CBC3-SHA":                          {"DHE", "RSA", "3DES"},
		"TLS_AES_128_GCM_SHA256":                        {"AES-128"},
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384(0xC030)": {"ECDHE", "RSA", "AES-256"},
	}
	for suite, algs := range cases {
		got := Classify(KindCipherSuite, suite)
		if len(got) != len(algs) {
			t.Errorf("%s: got %d classes %+v", suite, len(got), got)
			continue
		}
		for i, a := range algs {
			if got[i].Algorithm != a {
				t.Errorf("%s[%d]: got %s want %s", suite, i, got[i].Algorithm, a)
			}
		}
	}
}

// validateReports renders findings as CBOM and SARIF and checks both against
// the embedded schemas.
func validateReports(t *testing.T, fs []finding.Finding) {
	t.Helper()
	doc, err := cbom.Render(cbom.Meta{ToolName: "pqcscope", ToolVersion: "test", Target: "logs"}, fs)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.ValidateCBOM(doc); err != nil {
		t.Errorf("cbom schema: %v", err)
	}
	doc, err = sarif.Render(sarif.Meta{ToolName: "pqcscope", ToolVersion: "test"}, fs)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.ValidateSARIF(doc); err != nil {
		t.Errorf("sarif schema: %v", err)
	}
}
