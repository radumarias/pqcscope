// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package version

import (
	"runtime/debug"
	"strings"
	"testing"
)

func reset(t *testing.T) {
	v, c, d := Version, Commit, Date
	t.Cleanup(func() { Version, Commit, Date = v, c, d })
	Version, Commit, Date = "0.0.0-dev", "", ""
}

func TestBuildInfoFillsUnstampedBuild(t *testing.T) {
	reset(t)
	fillFromBuildInfo(func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Main: debug.Module{Version: "v0.2.0"},
			Settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: "0123456789abcdef0123"},
				{Key: "vcs.time", Value: "2026-12-11T00:00:00Z"},
			},
		}, true
	})
	if got := String(); got != "0.2.0 (commit 0123456789ab, built 2026-12-11T00:00:00Z)" {
		t.Fatalf("String() = %q", got)
	}
}

func TestLdflagsWin(t *testing.T) {
	reset(t)
	Version, Commit, Date = "1.2.3", "deadbeef", "2026-01-02T03:04:05Z"
	fillFromBuildInfo(func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Main:     debug.Module{Version: "v9.9.9"},
			Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "ffff"}, {Key: "vcs.modified", Value: "true"}},
		}, true
	})
	if got := String(); got != "1.2.3 (commit deadbeef, built 2026-01-02T03:04:05Z)" {
		t.Fatalf("String() = %q", got)
	}
}

func TestDevelBuildKeepsDevVersion(t *testing.T) {
	reset(t)
	fillFromBuildInfo(func() (*debug.BuildInfo, bool) {
		return &debug.BuildInfo{
			Main:     debug.Module{Version: "(devel)"},
			Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}, {Key: "vcs.modified", Value: "true"}},
		}, true
	})
	if got := String(); !strings.HasPrefix(got, "0.0.0-dev (commit abc-dirty") {
		t.Fatalf("String() = %q", got)
	}
}
