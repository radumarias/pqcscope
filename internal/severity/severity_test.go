// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package severity

import "testing"

func TestParseAndOrder(t *testing.T) {
	t.Parallel()
	low, err := Parse("LOW")
	if err != nil {
		t.Fatal(err)
	}
	high, err := Parse("high")
	if err != nil {
		t.Fatal(err)
	}
	if !high.AtLeast(low) {
		t.Fatal("high should be at least low")
	}
	if low.AtLeast(high) {
		t.Fatal("low should not be at least high")
	}
	if _, err := Parse("urgent"); err == nil {
		t.Fatal("expected error for unknown severity")
	}
	none, err := Parse("none")
	if err != nil {
		t.Fatal(err)
	}
	if none != Info {
		t.Fatalf("none: got %v want Info", none)
	}
}
