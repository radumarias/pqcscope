// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package finding

import "testing"

func TestScoreConfidence(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want float64
	}{
		{"hybrid group", Finding{Algorithm: "X25519", Category: "quantum-vulnerable", Snippet: `ssl_ecdh_curve X25519MLKEM768:X25519;`}, ConfidenceHybridGroup},
		{"substring rule", Finding{RuleID: "go-rsa-generate-key", Snippet: "rsa.GenerateKey(rand.Reader, 2048)"}, ConfidencePartial},
		{"literal", Finding{Algorithm: "RSA-2048", Verdict: "broken", Snippet: "KeyPairGenerator.getInstance(RSA)"}, ConfidenceHigh},
		{"string literal", Finding{Algorithm: "SHA-1", Verdict: "broken", Snippet: `MessageDigest.getInstance("SHA-1")`}, ConfidenceString},
		{"via variable", Finding{Algorithm: "SHA-1", Verdict: "broken", Snippet: `MessageDigest.getInstance(algo)`}, ConfidenceIndirect},
	}
	for _, tc := range cases {
		if got := ScoreConfidence(tc.f); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestFingerprintIgnoresConfidenceAndSource(t *testing.T) {
	a := Finding{RuleID: "r", File: "a.go", Line: 3, Algorithm: "RSA", Snippet: "x  y"}
	b := a
	b.Confidence, b.Source, b.Message = 0.3, "clairic", "different"
	b.Snippet = "x y"
	if Fingerprint(a) != Fingerprint(b) {
		t.Fatal("fingerprint must not depend on confidence, source, message or whitespace")
	}
	b.Line = 4
	if Fingerprint(a) == Fingerprint(b) {
		t.Fatal("fingerprint must depend on location")
	}
}
