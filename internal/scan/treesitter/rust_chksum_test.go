// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import "testing"

// Fix 3: chksum_md5 calls and Md5-named enum variants, modelled on
// syncoxiders' file-tree-merge.
func TestRustChksumMd5Fixture(t *testing.T) {
	name, src := fixture(t, "rust", "syncoxiders", "file-tree-merge", "src", "lib.rs")
	fs := AnalyzeRust(name, src)
	call := oneAt(t, fs, 11, "rust-weak-hash")
	if call.Algorithm != "MD5" || call.Severity != "critical" || call.Category != "classical-broken" || call.API != "chksum_md5::chksum" || call.Library != "chksum_md5" {
		t.Errorf("chksum_md5::chksum: %+v", call)
	}
	contains(t, "call message", call.Message, "integrity checksum", "SHA-256")
	checkComplete(t, call)

	sel := oneAt(t, fs, 11, "rust-md5-hash-selector")
	if sel.Algorithm != "MD5" || sel.Severity != "medium" || sel.Category != "classical-broken" || sel.API != "HashKind::Md5" {
		t.Errorf("HashKind::Md5 selector: %+v", sel)
	}
	contains(t, "selector message", sel.Message, "verify if integrity-only", "Medium-low confidence")
	for _, f := range fs {
		if f.Line != 11 {
			t.Errorf("only line 11 should be flagged in lib.rs (Sha1/Sha256 arms are fine): %+v", f)
		}
	}
}

func TestRustMd5SelectorUsesAndDeclaration(t *testing.T) {
	name, src := fixture(t, "rust", "syncoxiders", "file-tree-merge", "src", "apply_change.rs")
	fs := AnalyzeRust(name, src)
	if len(fs) != 1 {
		t.Fatalf("want only the HashKind::Md5 argument (comment, string and Sha256 are not flagged), got %+v", fs)
	}
	oneAt(t, fs, 9, "rust-md5-hash-selector")

	name, src = fixture(t, "rust", "syncoxiders", "file-tree-merge", "src", "change_tree_merge.rs")
	fs = AnalyzeRust(name, src)
	if len(fs) != 1 {
		t.Fatalf("want only the Md5 variant declaration, got %+v", fs)
	}
	f := oneAt(t, fs, 3, "rust-md5-hash-selector")
	if f.API != "enum variant Md5" || f.Severity != "medium" {
		t.Errorf("variant declaration: %+v", f)
	}
}

func TestRustChksumMd5Forms(t *testing.T) {
	src := []byte(`use chksum_md5::chksum;
use chksum_md5::MD5;
use chksum_sha1 as sha;

fn f(data: &[u8]) {
    let a = chksum(data);                  // 6: use-imported call
    let b = chksum_md5::hash(data);        // 7: path call
    let c = MD5::new();                    // 8: type through use
    let d = sha::chksum(data);             // 9: chksum-sha1 through an alias
    let t: Option<chksum_md5::Digest> = None; // 10: type only, no call
}
`)
	fs := AnalyzeRust("x.rs", src)
	for _, line := range []int{6, 7, 8} {
		if f := oneAt(t, fs, line, "rust-weak-hash"); f.Algorithm != "MD5" || f.Severity != "critical" {
			t.Errorf("line %d: %+v", line, f)
		}
	}
	if f := oneAt(t, fs, 9, "rust-weak-hash"); f.Algorithm != "SHA-1" {
		t.Errorf("chksum_sha1 alias: %+v", f)
	}
	if got := byLine(fs, 10); len(got) != 0 {
		t.Errorf("type-only reference flagged: %+v", got)
	}
}

func TestRustMd5SelectorIsConservative(t *testing.T) {
	src := []byte(`use md5::Md5;
use std::fmt::Debug;

enum Kind { Md5, Sha256 }
mod algo { pub const Md5: u8 = 1; }

fn f(k: Kind, d: &[u8]) -> u8 {
    let a = Kind::Md5;                 // 8: enum selector
    let b = Md5;                       // 9: bare name without a variant path
    let c = algo::Md5;                 // 10: constant (not a type path) -> lowercase module
    let e = Algorithm::MD5;            // 11: uppercase spelling
    let g = Kind::Sha256;              // 12: other variant
    let h = "Kind::Md5";               // 13: string
    // Kind::Md5                       // 14: comment
    match k { Kind::Md5 => 1, _ => 0 } // 15: pattern
}
`)
	fs := AnalyzeRust("x.rs", src)
	want := map[int]bool{4: true, 8: true, 11: true, 15: true}
	for _, f := range fs {
		if f.RuleID != "rust-md5-hash-selector" || !want[f.Line] {
			t.Errorf("unexpected finding: line %d %s %s", f.Line, f.RuleID, f.API)
		}
		delete(want, f.Line)
	}
	for line := range want {
		t.Errorf("missing selector finding on line %d", line)
	}
}

func TestRustSha2OnlyNegativeFixture(t *testing.T) {
	name, src := fixture(t, "rust", "syncoxiders", "negative", "sha2-only", "src", "lib.rs")
	if fs := AnalyzeRust(name, src); len(fs) != 0 {
		t.Fatalf("sha2/blake3 selector flagged: %+v", fs)
	}
}
