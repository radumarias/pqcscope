// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"path/filepath"
	"strings"
	"testing"
)

// A package.json declaration is noted only on the direct lockfile entry.
// A nested copy of the same package (node-forge 0.10.0 under some-lib)
// keeps its own finding, without the declaration note, and package.json
// itself is not reported when the lockfile resolved the package.
func TestNodeLockfileDeclarationOnDirectOnly(t *testing.T) {
	t.Parallel()
	root := filepath.Join(fixturesRoot(t), "node", "deps", "npm-v3")
	fs, err := DirWithOptions(root, nil, Options{Languages: []string{"node"}})
	if err != nil {
		t.Fatal(err)
	}
	var direct, nested, manifest int
	for _, f := range fs {
		if strings.HasSuffix(f.File, "package.json") {
			manifest++
			t.Errorf("package.json should have been merged into the lockfile: %+v", f)
		}
		if f.Library != "node-forge" {
			continue
		}
		switch {
		case strings.Contains(f.Message, "1.3.1") && f.Line == 34:
			direct++
			if !strings.Contains(f.Message, "Declared in") || !strings.Contains(f.Message, "Direct") {
				t.Errorf("direct node-forge should mention the package.json declaration: %s", f.Message)
			}
		case strings.Contains(f.Message, "0.10.0"):
			nested++
			if strings.Contains(f.Message, "Declared in") {
				t.Errorf("transitive node-forge 0.10.0 must not inherit the declaration note: %s", f.Message)
			}
			if !strings.Contains(f.Message, "Transitive") {
				t.Errorf("nested node-forge should be marked transitive: %s", f.Message)
			}
		}
	}
	if direct != 1 || nested != 1 {
		t.Errorf("node-forge findings: direct=%d nested=%d (want 1 and 1)", direct, nested)
	}
}

func TestNodeYarnClassicMergesManifest(t *testing.T) {
	t.Parallel()
	root := filepath.Join(fixturesRoot(t), "node", "deps", "yarn-classic")
	fs, err := DirWithOptions(root, nil, Options{Languages: []string{"node"}})
	if err != nil {
		t.Fatal(err)
	}
	var jose, nacl, manifest int
	for _, f := range fs {
		if strings.HasSuffix(f.File, "package.json") {
			manifest++
		}
		switch f.Library {
		case "jose":
			jose++
			if !strings.Contains(f.Message, "Declared in") {
				t.Errorf("jose should mention package.json: %s", f.Message)
			}
		case "tweetnacl":
			nacl++
			if !strings.Contains(f.Message, "Dev-only") || f.Severity != "info" {
				t.Errorf("tweetnacl should be lowered as dev: sev=%s msg=%s", f.Severity, f.Message)
			}
		}
	}
	if jose != 1 || nacl != 1 || manifest != 0 {
		t.Errorf("jose=%d nacl=%d manifest=%d", jose, nacl, manifest)
	}
}

func TestNodeManifestOnlyWithoutLockfile(t *testing.T) {
	t.Parallel()
	root := filepath.Join(fixturesRoot(t), "node", "deps", "manifest-only")
	fs, err := DirWithOptions(root, nil, Options{Languages: []string{"node"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fs {
		got[f.Library] = f.Severity
	}
	if got["sha1"] != "medium" || got["jose"] != "low" || got["spark-md5"] != "info" {
		t.Errorf("manifest-only findings: %v", got)
	}
	if _, ok := got["left-pad"]; ok {
		t.Error("left-pad is not a curated crypto package")
	}
}
