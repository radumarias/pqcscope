// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package version

import (
	"runtime/debug"
	"strings"
)

// Set at build time with -ldflags "-X <pkg>.Version=... -X <pkg>.Commit=...
// -X <pkg>.Date=...", where <pkg> is
// github.com/radumarias/pqcscope/internal/version. The Makefile, the
// Dockerfile, the GitHub Action and the release workflow all do this.
var (
	Version = "0.0.0-dev"
	Commit  = ""
	Date    = ""
)

func init() { fillFromBuildInfo(debug.ReadBuildInfo) }

// fillFromBuildInfo covers builds without ldflags: go install of a tagged
// module version records that version, and a build from a git checkout
// records the commit and its time.
func fillFromBuildInfo(read func() (*debug.BuildInfo, bool)) {
	bi, ok := read()
	if !ok || bi == nil {
		return
	}
	if Version == "0.0.0-dev" {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			Version = strings.TrimPrefix(v, "v")
		}
	}
	dirty, fromVCS := false, false
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			if Commit == "" {
				Commit, fromVCS = s.Value, true
			}
		case "vcs.time":
			if Date == "" {
				Date = s.Value
			}
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if dirty && fromVCS {
		Commit += "-dirty"
	}
}

// String is the one-line version, for example
// "0.2.0 (commit 0123456789ab, built 2026-12-11T00:00:00Z)".
func String() string {
	var extra []string
	if Commit != "" {
		c, suffix := strings.CutSuffix(Commit, "-dirty")
		if len(c) > 12 {
			c = c[:12]
		}
		if suffix {
			c += "-dirty"
		}
		extra = append(extra, "commit "+c)
	}
	if Date != "" {
		extra = append(extra, "built "+Date)
	}
	if len(extra) == 0 {
		return Version
	}
	return Version + " (" + strings.Join(extra, ", ") + ")"
}
