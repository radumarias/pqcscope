// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/scan/treesitter"
)

func scanPython(t *testing.T, sub ...string) []finding.Finding {
	t.Helper()
	root := filepath.Join(append([]string{fixturesRoot(t), "python"}, sub...)...)
	fs, err := DirWithOptions(root, mustRules(t), Options{Languages: []string{"python"}})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// The Python phase end to end: tree-sitter source findings (YAML fallback
// without cgo), requirements files with a -r include outside the naming
// pattern and a -c constraints file that is never reported, Pipfile.lock with
// a develop section, and poetry.lock in lock format 2 (groups) and 1
// (category). The per-rule fixtures under treesitter/ are checked by the
// treesitter package; here they only must not leak into other files.
func TestPipelinePythonExactFindings(t *testing.T) {
	t.Parallel()
	fs := scanPython(t)
	want := []string{
		"pipenv/Pipfile.lock:19 python-lockfile-crypto info",        // cryptography 48.0.1 (ML-KEM available); develop duplicate dropped
		"pipenv/Pipfile.lock:26 python-lockfile-crypto low",         // python-jose
		"pipenv/Pipfile.lock:38 python-lockfile-crypto low",         // ecdsa, develop: medium -> low
		"poetry/legacy/poetry.lock:2 python-lockfile-crypto medium", // paramiko
		"poetry/legacy/poetry.lock:10 python-lockfile-crypto low",   // pycryptodome, category dev
		"poetry/poetry.lock:4 python-lockfile-crypto low",           // cryptography 46.0.3, no ML-KEM
		"poetry/poetry.lock:21 python-lockfile-crypto low",          // pyjwt (cryptography present)
		"poetry/poetry.lock:33 python-lockfile-crypto info",         // liboqs-python (acceptable); oqs not listed
		"poetry/poetry.lock:42 python-lockfile-crypto low",          // rsa, groups [dev]
		"project/requirements-dev.txt:2 python-lockfile-crypto low", // pycryptodomex, dev by file name
		"project/requirements.txt:6 python-lockfile-crypto low",     // cryptography 41.0.7 with hashes
		"project/requirements.txt:9 python-lockfile-crypto low",     // PyJWT[crypto]
		"project/requirements.txt:11 python-lockfile-crypto high",   // pycrypto, unmaintained
		"project/requirements.txt:12 python-lockfile-crypto medium", // ecdsa, unpinned
		"project/requirements.txt:13 python-lockfile-crypto medium", // rsa (duplicate on 14 dropped)
		"project/requirements/base.txt:2 python-lockfile-crypto medium",
		"project/requirements/base.txt:3 python-lockfile-crypto medium",
		"project/shared/crypto.in:2 python-lockfile-crypto low", // reached only through -r
	}
	if treesitter.Available {
		want = append(want,
			"project/app.py:8 python-rsa-generate-private-key high",
			"project/app.py:12 python-jwt-algorithm high",
			"project/app.py:16 python-weak-hash critical",
			"rsa_keygen.py:6 python-rsa-generate-private-key high",
		)
	} else {
		// YAML substring fallback over the lexed view (pylex.go): the
		// comment on line 19 is not matched.
		want = append(want,
			"project/app.py:8 python-rsa-generate-private-key medium",
			"rsa_keygen.py:6 python-rsa-generate-private-key medium",
		)
	}
	sort.Strings(want)
	var got []string
	for _, s := range summarise(fs) {
		if !hasAnyPrefix(s, "treesitter/", "comments/", "uv/", "pyproject/", "xfile/") {
			got = append(got, s)
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings differ.\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	by := map[string]finding.Finding{}
	for _, f := range fs {
		by[fmt.Sprintf("%s:%d", f.File, f.Line)] = f
		yamlFallback := !treesitter.Available && f.RuleID == "python-rsa-generate-private-key"
		if f.OID == "" || f.Language != "python" || !yamlFallback && (f.Verdict == "" || f.Category == "") {
			t.Errorf("incomplete finding: %+v", f)
		}
		if f.File == "project/constraints.txt" {
			t.Errorf("constraints file reported: %+v", f)
		}
		if f.RuleID == "python-lockfile-crypto" && f.Severity == "critical" {
			t.Errorf("lockfile-only finding is critical: %+v", f)
		}
	}
	if m := by["project/shared/crypto.in:2"].Message; !strings.Contains(m, "Included from project/requirements/base.txt:4") {
		t.Errorf("include note: %s", m)
	}
	if m := by["pipenv/Pipfile.lock:38"].Message; !strings.Contains(m, "Dev-only (Pipfile.lock develop section)") {
		t.Errorf("develop note: %s", m)
	}
	if m := by["project/requirements.txt:12"].Message; !strings.Contains(m, "version not pinned") {
		t.Errorf("unpinned note: %s", m)
	}
	if treesitter.Available {
		for _, f := range fs {
			if f.File == "treesitter/negatives.py" {
				t.Errorf("negatives.py reported: %s:%d %s", f.File, f.Line, f.RuleID)
			}
		}
	}
}

// Scanning one lockfile or requirements file directly, and language
// selection: --lang java must not read Python dependency files.
func TestPythonDependencyFileSelection(t *testing.T) {
	t.Parallel()
	one, err := DirWithOptions(filepath.Join(fixturesRoot(t), "python", "project", "requirements", "base.txt"), mustRules(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	got := summarise(one)
	want := []string{"base.txt:2 python-lockfile-crypto medium", "base.txt:3 python-lockfile-crypto medium"}
	// ../shared/crypto.in lies outside the scanned directory and is not followed.
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("single file: %v, want %v", got, want)
	}
	fs, err := DirWithOptions(filepath.Join(fixturesRoot(t), "python"), mustRules(t), Options{Languages: []string{"java"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("--lang java read Python files: %v", summarise(fs))
	}
	none, err := DirWithOptions(filepath.Join(fixturesRoot(t), "python", "poetry", "poetry.lock"), mustRules(t), Options{Languages: []string{"rust"}})
	if err != nil || len(none) != 0 {
		t.Fatalf("--lang rust on poetry.lock: %v %v", summarise(none), err)
	}
}

func TestPyDepFormatAndDevNames(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]string{
		"requirements.txt": "requirements", "dev-requirements.txt": "requirements", "requirements/base.txt": "requirements",
		"Pipfile.lock": "Pipfile.lock", "poetry.lock": "poetry.lock", "Pipfile": "", "pyproject.toml": "pyproject.toml", "uv.lock": "uv.lock", "notes.txt": "",
		"requirements.in": "",
	} {
		if got := pyDepFormat(filepath.FromSlash(path)); got != want {
			t.Errorf("pyDepFormat(%q) = %q, want %q", path, got, want)
		}
	}
	for path, dev := range map[string]bool{
		"requirements.txt": false, "requirements-dev.txt": true, "test-requirements.txt": true,
		"requirements/docs.txt": true, "requirements/base.txt": false, "requirements_prod.txt": false,
	} {
		if got := devByName(path) != ""; got != dev {
			t.Errorf("devByName(%q) = %v, want %v", path, got, dev)
		}
	}
}

// pyproject.toml and uv.lock end to end: entries the lockfile resolves are
// reported once, on the lockfile line, with the pyproject declaration in the
// note (also for a uv workspace member whose lock is in the parent
// directory); a declaration missing from the lock stays on pyproject.toml;
// dev groups lower severity; a pyproject without a lock reports specifiers.
func TestPipelinePyprojectAndUvLock(t *testing.T) {
	t.Parallel()
	fs := append(scanPython(t, "uv"), scanPython(t, "pyproject")...)
	want := []string{
		"pyproject.toml:10 python-lockfile-crypto medium", // uv/: ecdsa, not in the lock
		"uv.lock:17 python-lockfile-crypto low",           // cryptography 44.0.1
		"uv.lock:25 python-lockfile-crypto medium",        // paramiko (optional extra ssh)
		"uv.lock:34 python-lockfile-crypto low",           // pyjwt (cryptography present)
		"uv.lock:44 python-lockfile-crypto medium",        // pynacl (member)
		"uv.lock:57 python-lockfile-crypto low",           // rsa, dependency group dev
		"pyproject.toml:5 python-lockfile-crypto medium",  // pyproject/: pycryptodome==3.21.0
		"pyproject.toml:6 python-lockfile-crypto low",     // cryptography, unpinned
		"pyproject.toml:10 python-lockfile-crypto info",   // python-jose (low), optional extra test
		"pyproject.toml:16 python-lockfile-crypto low",    // coincurve, [tool.uv] dev
		"pyproject.toml:20 python-lockfile-crypto medium", // paramiko 3.4.0 (Poetry)
		"pyproject.toml:21 python-lockfile-crypto high",   // pycrypto
		"pyproject.toml:22 python-lockfile-crypto low",    // pyjwt[crypto]
		"pyproject.toml:25 python-lockfile-crypto low",    // ecdsa, Poetry group dev
		"pyproject.toml:28 python-lockfile-crypto low",    // pyopenssl, group main (list severity low)
	}
	sort.Strings(want)
	got := summarise(fs)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings differ.\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
	by := map[string]finding.Finding{}
	for _, f := range scanPython(t, "uv") {
		by[fmt.Sprintf("%s:%d", f.File, f.Line)] = f
	}
	for key, frag := range map[string]string{
		"uv.lock:17": "Declared in pyproject.toml:7 (>=44).",
		"uv.lock:44": "Declared in member/pyproject.toml:5 (>=1.5).",
		"uv.lock:57": "Dev-only (uv.lock dependency group dev)",
		"uv.lock:25": "uv.lock: paramiko 3.5.0.",
	} {
		if m := by[key].Message; !strings.Contains(m, frag) {
			t.Errorf("%s: want %q in %q", key, frag, m)
		}
	}
	// Scanning the manifest alone reports its declarations.
	one, err := DirWithOptions(filepath.Join(fixturesRoot(t), "python", "uv", "member", "pyproject.toml"), mustRules(t), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := summarise(one); strings.Join(got, "|") != "pyproject.toml:5 python-lockfile-crypto medium" {
		t.Fatalf("single manifest: %v", got)
	}
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// Cross-file tracking (cgo only): re-exports through __all__ and a package
// __init__, relative and absolute project imports, wrapper functions called
// from other modules, and constants (JWT algorithm lists, key sizes) defined
// in another module. Every "# EXPECT" line is reported, nothing else is, and
// shadow.py (look-alike names) stays silent.
func TestPipelineCrossFileTracking(t *testing.T) {
	t.Parallel()
	if !treesitter.Available {
		t.Skip("cross-file tracking needs the tree-sitter layer (cgo)")
	}
	root := filepath.Join(fixturesRoot(t), "python", "xfile")
	fs, err := DirWithOptions(root, mustRules(t), Options{Languages: []string{"python"}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	by := map[string][]finding.Finding{}
	for _, f := range fs {
		k := fmt.Sprintf("%s:%d", f.File, f.Line)
		got[k] = true
		by[k] = append(by[k], f)
	}
	want := map[string]bool{}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".py") {
			return nil
		}
		b, _ := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		for i, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "# EXPECT") {
				want[fmt.Sprintf("%s:%d", filepath.ToSlash(rel), i+1)] = true
			}
		}
		return nil
	})
	for k := range got {
		if !want[k] {
			t.Errorf("unexpected finding at %s: %s", k, by[k][0].RuleID)
		}
	}
	for k := range want {
		if !got[k] {
			t.Errorf("EXPECT %s not reported", k)
		}
	}
	for key, frag := range map[string]string{
		"shop/service.py:13": "shop/__init__.py -> shop/keys.py",
		"shop/service.py:21": "defined in shop/helpers.py:6",
		"shop/service.py:37": "ALGS is defined in shop/settings.py:2",
		"shop/service.py:40": "Config.ALGORITHMS is defined in shop/settings.py",
	} {
		if len(by[key]) == 0 || !strings.Contains(by[key][0].Message, frag) {
			t.Errorf("%s: want %q in %v", key, frag, by[key])
		}
	}
	if f := by["shop/service.py:29"]; len(f) == 0 || f[0].Algorithm != "RSA-1024" {
		t.Errorf("imported key size not evaluated: %+v", f)
	}
	if n := len(by["shop/service.py:37"]); n != 2 { // RS256 and ES256; HS256 is not reported
		t.Errorf("ALGS imported list: %d findings, want 2", n)
	}
}
