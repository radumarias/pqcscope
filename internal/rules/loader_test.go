// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadBuiltin(t *testing.T) {
	t.Parallel()
	loaded, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) < 2 {
		t.Fatalf("expected at least two built-in rules, got %d", len(loaded))
	}
	seen := map[string]struct{}{}
	for _, r := range loaded {
		if r.ID == "" {
			t.Fatal("rule with empty id")
		}
		if r.OID == "" {
			t.Fatalf("rule %s is missing an OID (CycloneDX 1.7 CBOM requires one)", r.ID)
		}
		if _, ok := seen[r.ID]; ok {
			t.Fatalf("duplicate rule id %s", r.ID)
		}
		seen[r.ID] = struct{}{}
	}
	for _, id := range []string{"go-rsa-generate-key", "rust-rsa-private-key-new"} {
		if _, ok := seen[id]; !ok {
			t.Fatalf("missing built-in rule %s", id)
		}
	}
}

func TestValidateRejectsIncomplete(t *testing.T) {
	t.Parallel()
	err := Validate(Rule{Language: "go", Severity: "medium"})
	if err == nil {
		t.Fatal("expected validation error")
	}
}

func TestLoadDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	body := []byte(`id: extra-md5
language: go
library: crypto/md5
primitive: hash
quantum: classical-weak
severity: low
priority: classical
oid: 1.2.840.113549.2.5
title: MD5
pattern: md5.New
`)
	if err := os.WriteFile(filepath.Join(dir, "extra.yml"), body, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range loaded {
		if r.ID == "extra-md5" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected extra-md5 from --rules-dir")
	}
}
