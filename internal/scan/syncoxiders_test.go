// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/rules"
	"github.com/radumarias/pqcscope/internal/scan/treesitter"
)

func scanSyncoxiders(t *testing.T, sub ...string) []finding.Finding {
	t.Helper()
	loaded, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(append([]string{fixturesRoot(t), "rust", "syncoxiders"}, sub...)...)
	fs, err := Dir(root, loaded)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func summarise(fs []finding.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, fmt.Sprintf("%s:%d %s %s", f.File, f.Line, f.RuleID, f.Severity))
	}
	sort.Strings(out)
	return out
}

// The three syncoxiders false negatives, end to end through the scanner: the
// pipeline must report exactly these findings, deduplicated.
func TestPipelineSyncoxidersExactFindings(t *testing.T) {
	t.Parallel()
	fs := scanSyncoxiders(t)
	want := []string{
		// fix 1: Cargo.lock (chksum-md5 is direct, so its Cargo.toml finding wins)
		"Cargo.lock:36 rust-lockfile-crypto high",
		"Cargo.lock:82 rust-lockfile-crypto high",
		"Cargo.lock:93 rust-lockfile-crypto high",
		// fix 2: iroh default features and iroh tls-ring under the wasm cfg
		"p2p-transfer/Cargo.toml:12 rust-cargo-tls-backend high",
		"p2p-transfer/Cargo.toml:18 rust-cargo-tls-backend high",
		// fix 3, manifest side: chksum-md5 is MD5
		"file-tree-merge/Cargo.toml:8 rust-cargo-dependency critical",
	}
	if treesitter.Available {
		// fix 3, source side
		want = append(want,
			"file-tree-merge/src/lib.rs:11 rust-weak-hash critical",
			"file-tree-merge/src/lib.rs:11 rust-md5-hash-selector medium",
			"file-tree-merge/src/apply_change.rs:9 rust-md5-hash-selector medium",
			"file-tree-merge/src/change_tree_merge.rs:3 rust-md5-hash-selector medium",
		)
	}
	sort.Strings(want)
	got := summarise(fs)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings differ.\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}

	by := map[string]finding.Finding{}
	for _, f := range fs {
		by[fmt.Sprintf("%s:%d:%s", f.File, f.Line, f.RuleID)] = f
	}
	ring := by["Cargo.lock:82:rust-lockfile-crypto"]
	if !strings.Contains(ring.Message, "transitive via p2p-transfer → iroh → rustls → ring") {
		t.Errorf("ring path: %s", ring.Message)
	}
	for _, key := range []string{"p2p-transfer/Cargo.toml:12:rust-cargo-tls-backend", "p2p-transfer/Cargo.toml:18:rust-cargo-tls-backend"} {
		if !strings.Contains(by[key].Message, "Cargo.lock confirms that ring 0.17.14 resolves") {
			t.Errorf("%s: ring resolution note missing: %s", key, by[key].Message)
		}
	}
	for _, f := range fs {
		if f.OID == "" || f.Verdict == "" || f.Category == "" || f.Remediation == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
	}
}

func TestPipelineSyncoxidersNegativeFixtures(t *testing.T) {
	t.Parallel()
	for _, dir := range []string{"aws-lc-rs", "sha2-only", "no-crypto-lock"} {
		if fs := scanSyncoxiders(t, "negative", dir); len(fs) != 0 {
			t.Errorf("%s: %v", dir, summarise(fs))
		}
	}
}

func TestPipelineLangRustSelectsLockfile(t *testing.T) {
	t.Parallel()
	loaded, _ := rules.Load("")
	root := filepath.Join(fixturesRoot(t), "rust", "syncoxiders")
	only, err := DirWithOptions(root, loaded, Options{Languages: []string{"go"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(only) != 0 {
		t.Errorf("--lang go must not read Cargo files: %v", summarise(only))
	}
	rust, err := DirWithOptions(root, loaded, Options{Languages: []string{"rust"}})
	if err != nil {
		t.Fatal(err)
	}
	var locks int
	for _, f := range rust {
		if f.File == "Cargo.lock" {
			locks++
		}
	}
	if locks != 3 {
		t.Errorf("--lang rust: %d lockfile findings, want 3", locks)
	}
}

func TestPipelineLockfileAsSingleFile(t *testing.T) {
	t.Parallel()
	loaded, _ := rules.Load("")
	fs, err := Dir(filepath.Join(fixturesRoot(t), "rust", "syncoxiders", "Cargo.lock"), loaded)
	if err != nil {
		t.Fatal(err)
	}
	// With no Cargo.toml in the scan, the direct chksum-md5 hit is kept too.
	if len(fs) != 4 {
		t.Fatalf("want 4 lockfile findings, got %v", summarise(fs))
	}
}

// A direct dependency keeps its Cargo.toml finding and loses the duplicate
// lockfile one; a direct dependency without a Cargo.toml finding keeps the
// lockfile finding.
func TestPipelineDirectDependencyDedupe(t *testing.T) {
	t.Parallel()
	loaded, _ := rules.Load("")
	fs, err := Dir(filepath.Join(fixturesRoot(t), "rust", "syncoxiders", "file-tree-merge"), loaded)
	if err != nil {
		t.Fatal(err)
	}
	// file-tree-merge has no Cargo.lock of its own: only the manifest finding.
	if got := summarise(fs); len(got) == 0 || strings.Contains(strings.Join(got, "\n"), "Cargo.lock") {
		t.Errorf("unexpected: %v", got)
	}
	out := []finding.Finding{{File: "member/Cargo.toml", RuleID: "rust-cargo-dependency", Library: "chksum-md5"}}
	if !reportedInManifest(out, ".", "chksum_md5") || !reportedInManifest(out, "member", "chksum-md5") || reportedInManifest(out, "other", "chksum-md5") {
		t.Error("reportedInManifest scoping is wrong")
	}
}
