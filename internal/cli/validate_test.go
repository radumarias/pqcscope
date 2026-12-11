// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"strings"
	"testing"
)

// --validate passes for every fixture report and is a no-op for text.
func TestScanValidate(t *testing.T) {
	t.Parallel()
	for _, format := range []string{"sarif", "cbom", "text"} {
		out, err := runScan(t, fixturesDir(t), "--format", format, "--validate")
		if err != nil {
			t.Errorf("%s: %v", format, err)
		}
		if strings.TrimSpace(out) == "" {
			t.Errorf("%s: empty output", format)
		}
	}
}

func TestCBOMSerialIsUUID(t *testing.T) {
	t.Parallel()
	out := scanAll(t, fixturesDir(t), "--format", "cbom")
	if !strings.Contains(out, "\"serialNumber\": \"urn:uuid:") || strings.Contains(out, "urn:uuid:pqcscope-") {
		t.Errorf("serialNumber is not a UUID URN")
	}
}
