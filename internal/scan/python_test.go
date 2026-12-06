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
		if !strings.HasPrefix(s, "treesitter/") && !strings.HasPrefix(s, "comments/") {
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
		"Pipfile.lock": "Pipfile.lock", "poetry.lock": "poetry.lock", "Pipfile": "", "pyproject.toml": "", "notes.txt": "",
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
