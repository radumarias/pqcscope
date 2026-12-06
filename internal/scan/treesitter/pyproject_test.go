// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readPyFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "..", "testdata", "fixtures", "python"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParsePyproject(t *testing.T) {
	t.Parallel()
	var got []string
	for _, d := range ParsePyproject(readPyFixture(t, "pyproject", "pyproject.toml")) {
		got = append(got, depLine(d))
	}
	want := []string{
		`5 pycryptodome "3.21.0"`, // PEP 621, environment marker dropped, single quotes
		`6 cryptography ""`,
		`10 python-jose "" dev`,        // optional extra "test"
		`13 types-cryptography "" dev`, // PEP 735 group
		`16 coincurve "" dev`,          // [tool.uv] dev-dependencies
		`20 paramiko "3.4.0"`,          // Poetry exact version
		`21 pycrypto ""`,               // Poetry table
		`22 pyjwt "" [crypto]`,
		`25 ecdsa "" dev`, // Poetry group dev
		`28 pyopenssl ""`, // Poetry group main is not dev
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// Inline-table forms, dotted keys and element lines in multi-line arrays.
func TestParsePyprojectInlineForms(t *testing.T) {
	t.Parallel()
	src := strings.Join([]string{
		`project.dependencies = ["rsa==4.9"]`, // 1
		`[project]`,                           // 2
		`optional-dependencies = { docs = ["ecdsa"], cli = [`, // 3
		`  "paramiko>=3",`, // 4
		`] }`,              // 5
		`[tool.poetry]`,    // 6
		`dependencies = { pynacl = "==1.5.0", python = "^3.9" }`, // 7
		`dev-dependencies = { m2crypto = "*" }`,                  // 8
	}, "\n")
	var got []string
	for _, d := range ParsePyproject([]byte(src)) {
		got = append(got, depLine(d))
	}
	want := []string{`1 rsa "4.9"`, `4 paramiko ""`, `3 ecdsa "" dev`, `7 pynacl "1.5.0"`, `8 m2crypto "" dev`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

func TestParseUvLockDevOnly(t *testing.T) {
	t.Parallel()
	var got []string
	for _, d := range ParseUvLock(readPyFixture(t, "uv", "uv.lock")) {
		s := depLine(d)
		if d.Dev != "" {
			s += " (" + d.Dev + ")"
		}
		got = append(got, s)
	}
	want := []string{
		`9 cffi "1.17.1"`,
		`17 cryptography "44.0.1"`,
		`25 paramiko "3.5.0"`, // optional extra: not dev
		`34 pyjwt "2.10.1"`,
		`44 pynacl "1.5.0"`, // runtime of the member and of paramiko
		`52 pytest "8.3.4" dev (uv.lock dependency group dev)`,
		`57 rsa "4.9" dev (uv.lock dependency group dev)`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// A dev-group package that a runtime dependency also needs is not dev-only;
// without workspace roots nothing is marked dev-only.
func TestParseUvLockSharedAndRootless(t *testing.T) {
	t.Parallel()
	lock := `
[[package]]
name = "app"
version = "1.0"
source = { virtual = "." }
dependencies = [{ name = "paramiko" }]

[package.dev-dependencies]
test = [{ name = "cryptography" }, { name = "ecdsa" }]

[[package]]
name = "paramiko"
version = "3.5.0"
dependencies = [{ name = "cryptography" }]

[[package]]
name = "cryptography"
version = "48.0.1"

[[package]]
name = "ecdsa"
version = "0.19.0"
`
	dev := map[string]bool{}
	for _, d := range ParseUvLock([]byte(lock)) {
		dev[d.Name] = d.Dev != ""
	}
	if dev["cryptography"] || dev["paramiko"] || !dev["ecdsa"] {
		t.Fatalf("dev flags: %v", dev)
	}
	if _, ok := dev["app"]; ok {
		t.Fatal("the project itself was listed")
	}
	rootless := "[[package]]\nname = \"rsa\"\nversion = \"4.9\"\n"
	for _, d := range ParseUvLock([]byte(rootless)) {
		if d.Dev != "" {
			t.Fatalf("rootless lock marked dev: %+v", d)
		}
	}
}

// Hostile input: deep nesting, unterminated arrays and huge flat files end
// parsing without a panic.
func TestPyprojectHostile(t *testing.T) {
	t.Parallel()
	inputs := []string{
		"[project]\ndependencies = " + strings.Repeat("[", 100000),
		"[project]\ndependencies = [" + strings.Repeat(`{a=`, 50000),
		"[[package]]\nname = \"x\"\ndependencies = [" + strings.Repeat("{ name = \"x\" },", 20000) + "]\n",
		"[dependency-groups]\ndev = [\"cryptography",
		"[tool.poetry.dependencies]\ncryptography = { version = ",
		strings.Repeat("[[package]]\nname = \"a\"\ndependencies = [{ name = \"a\" }]\nsource = { editable = \".\" }\n", 2000),
	}
	for _, in := range inputs {
		_ = ParsePyproject([]byte(in))
		_ = ParseUvLock([]byte(in))
	}
}

func FuzzParsePyproject(f *testing.F) {
	f.Add(`[project]` + "\n" + `dependencies = ["cryptography>=41"]`)
	f.Add("[[package]]\nname = \"rsa\"\nversion = \"4.9\"\nsource = { editable = \".\" }\n[package.dev-dependencies]\ndev = [{ name = \"rsa\" }]\n")
	f.Fuzz(func(t *testing.T, s string) {
		_ = ParsePyproject([]byte(s))
		_ = ParseUvLock([]byte(s))
	})
}
