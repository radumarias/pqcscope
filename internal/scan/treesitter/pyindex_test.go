// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build cgo

package treesitter

import (
	"strings"
	"testing"
)

func buildIndex(t *testing.T, files map[string]string) *PyIndex {
	t.Helper()
	var rels []string
	for r := range files {
		rels = append(rels, r)
	}
	ix := NewPyIndex("proj", append([]string(nil), rels...))
	for r, s := range files {
		ix.Add(r, []byte(s))
	}
	for r, s := range files {
		ix.AddWrappers(r, []byte(s))
	}
	return ix
}

func TestPyIndexModuleNamesAndRelativeImports(t *testing.T) {
	t.Parallel()
	ix := buildIndex(t, map[string]string{
		"pkg/__init__.py":     "",
		"pkg/sub/__init__.py": "",
		"pkg/sub/m.py":        "from .. import top\nfrom ..top import X as Y\nfrom ... import toofar\n",
		"pkg/top.py":          "X = 3\n",
		"loose.py":            "",
	})
	for name, rel := range map[string]string{"pkg": "pkg/__init__.py", "pkg.sub": "pkg/sub/__init__.py", "pkg.sub.m": "pkg/sub/m.py", "pkg.top": "pkg/top.py", "loose": "loose.py"} {
		if m := ix.lookup(name, nil); m == nil || m.rel != rel {
			t.Errorf("module %q: %+v", name, m)
		}
	}
	m := ix.module("pkg/sub/m.py")
	if m.imports["top"] != "pkg.top" || m.imports["Y"] != "pkg.top.X" {
		t.Errorf("relative imports: %v", m.imports)
	}
	if _, ok := m.imports["toofar"]; ok {
		t.Errorf("import beyond the top package was resolved: %v", m.imports)
	}
	if c, ok := ix.constOf(ix.resolve("pkg.sub.m.Y", nil)); !ok || !c.numOK || c.num != 3 {
		t.Errorf("constant through alias: %+v %v", c, ok)
	}
}

// Circular re-exports, star imports and deep chains must terminate.
func TestPyIndexCyclesAndStars(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"c/__init__.py": "",
		"c/a.py":        "from .b import thing\n",
		"c/b.py":        "from .a import thing\n",
		"c/s.py":        "from .a import *\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n__all__ = ['rsa']\n",
		"c/use.py":      "from .s import *\nrsa.generate_private_key(65537, 2048)\n",
	}
	for i := 0; i < 40; i++ {
		files["c/ch"+string(rune('a'+i%26))+strings.Repeat("x", i/26)+".py"] = ""
	}
	ix := buildIndex(t, files)
	if r := ix.resolve("c.a.thing", nil); r.path == "" {
		t.Fatal("empty resolution")
	}
	if got := AnalyzePythonProject("c/use.py", []byte(files["c/use.py"]), ix); len(got) != 1 {
		t.Errorf("star import of a crypto module: %d findings", len(got))
	}
}

// Without an index (single-file scan) AnalyzePython behaves as before.
func TestPythonProjectNilIndex(t *testing.T) {
	t.Parallel()
	src := "from . import helpers\nhelpers.make_key()\n"
	if got := AnalyzePythonProject("a.py", []byte(src), nil); len(got) != 0 {
		t.Errorf("findings without index: %v", got)
	}
}
