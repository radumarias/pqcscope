// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package severity

import (
	"fmt"
	"strings"
)

// Level is an ordered finding severity. Info is inventory-only and never trips --fail-on.
type Level int

const (
	Info Level = iota
	Low
	Medium
	High
	Critical
)

// Parse accepts a severity name (case-insensitive). "none" maps to Info.
func Parse(s string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none", "info":
		return Info, nil
	case "low":
		return Low, nil
	case "medium", "med":
		return Medium, nil
	case "high":
		return High, nil
	case "critical", "crit":
		return Critical, nil
	default:
		return Info, fmt.Errorf("unknown severity %q (want none, low, medium, or high)", s)
	}
}

// String returns the canonical lower-case name.
func (l Level) String() string {
	switch l {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	case Critical:
		return "critical"
	default:
		return "info"
	}
}

// AtLeast reports whether l is at or above threshold.
func (l Level) AtLeast(threshold Level) bool {
	return l >= threshold
}
