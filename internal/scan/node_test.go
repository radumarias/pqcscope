// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/scan/treesitter"
)

// The Node YAML rules match over the jslex.go views in every build:
// comments never match and a pattern without quotes never matches inside a
// string. With cgo the tree-sitter detector supersedes them (and reports
// the code line itself); without cgo the YAML rules run alone.
func TestNodeYAMLFallbackIgnoresComments(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	src := "const crypto = require('crypto');\n" +
		"// crypto.createHash('md5') in a comment\n" +
		"/* crypto.generateKeyPairSync('rsa', {}) */\n" +
		"const doc = 'createECDH(';\n" +
		"crypto.createHash('md5');\n" +
		"crypto.createECDH('prime256v1');\n"
	path := filepath.Join(dir, "app.js")
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, err := Dir(path, mustRules(t))
	if err != nil {
		t.Fatal(err)
	}
	lines := map[int]bool{}
	for _, f := range findings {
		lines[f.Line] = true
		if treesitter.Available && strings.HasPrefix(f.RuleID, "node-yaml-") {
			t.Errorf("YAML fallback rule %s ran next to the tree-sitter detector", f.RuleID)
		}
		if !treesitter.Available && !strings.HasPrefix(f.RuleID, "node-yaml-") {
			t.Errorf("unexpected rule %s without cgo", f.RuleID)
		}
	}
	for _, l := range []int{2, 3, 4} {
		if lines[l] {
			t.Errorf("line %d (comment or string) reported", l)
		}
	}
	for _, l := range []int{5, 6} {
		if !lines[l] {
			t.Errorf("line %d not reported", l)
		}
	}
}

// The default scan of the Node fixtures reports every language detector
// line through the tree-sitter layer when it is compiled in.
func TestNodeDetectorRunsOnNodeFixtures(t *testing.T) {
	t.Parallel()
	if !treesitter.Available {
		t.Skip("tree-sitter layer needs cgo")
	}
	findings, err := DirWithOptions(filepath.Join(fixturesRoot(t), "node", "treesitter"), mustRules(t), Options{Languages: mustLangs(t, "ts")})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, f := range findings {
		if f.Language != "node" {
			t.Fatalf("language %q", f.Language)
		}
		files[filepath.Base(f.File)] = true
		if filepath.Base(f.File) == "negatives.js" {
			t.Errorf("negatives.js reported: %+v", f)
		}
	}
	for _, want := range []string{"node_crypto.js", "webcrypto.ts", "libs.mjs", "component.tsx", "keys.cjs"} {
		if !files[want] {
			t.Errorf("no findings in %s", want)
		}
	}
}

func mustLangs(t *testing.T, v ...string) []string {
	t.Helper()
	l, err := ParseLanguages(v)
	if err != nil {
		t.Fatal(err)
	}
	return l
}
