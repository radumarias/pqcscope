// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"fmt"
	"strings"
	"testing"
)

func depLine(d PyDep) string {
	s := fmt.Sprintf("%d %s %q", d.Line, d.Name, d.Version)
	if len(d.Extras) > 0 {
		s += " [" + strings.Join(d.Extras, ",") + "]"
	}
	if d.Dev != "" {
		s += " dev"
	}
	return s
}

func TestParseRequirements(t *testing.T) {
	src := strings.Join([]string{
		"# comment line",                              // 1
		"-r base.txt",                                 // 2
		"--requirement=other.txt",                     // 3
		"-c constraints.txt",                          // 4
		"--index-url https://pypi.org/simple",         // 5
		"cryptography==41.0.7 \\",                     // 6
		"    --hash=sha256:aaaa \\",                   // 7
		"    --hash=sha256:bbbb",                      // 8
		"PyJWT[crypto, dev]>=2.8  # trailing comment", // 9
		"pycrypto==2.6.1 ; python_version < \"3.0\"",  // 10
		"ecdsa",          // 11
		"rsa===4.9",      // 12
		"django>=4.2,<5", // 13
		"paramiko==3.*",  // 14
		"-e git+https://github.com/x/pynacl.git#egg=PyNaCl",                              // 15
		"jwcrypto @ https://example.com/jwcrypto-1.5.tar.gz ; python_version >= \"3.8\"", // 16
		"https://example.com/pkgs/M2Crypto-0.40.tar.gz#egg=M2Crypto",                     // 17
		"not a requirement line!",                                                        // 18
		"coincurve (==20.0.0)",                                                           // 19
		"-rnested.txt",                                                                   // 20
	}, "\n")
	deps, incs := ParseRequirements([]byte(src))
	var got []string
	for _, d := range deps {
		got = append(got, depLine(d))
	}
	want := []string{
		`6 cryptography "41.0.7"`,
		`9 PyJWT "" [crypto,dev]`,
		`10 pycrypto "2.6.1"`,
		`11 ecdsa ""`,
		`12 rsa "4.9"`,
		`13 django ""`,
		`14 paramiko ""`,
		`15 PyNaCl ""`,
		`16 jwcrypto ""`,
		`17 M2Crypto ""`,
		`19 coincurve "20.0.0"`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("deps:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
	wantInc := []PyInclude{{"base.txt", 2, false}, {"other.txt", 3, false}, {"constraints.txt", 4, true}, {"nested.txt", 20, false}}
	if fmt.Sprint(incs) != fmt.Sprint(wantInc) {
		t.Fatalf("includes: %v, want %v", incs, wantInc)
	}
	// CRLF and a UTF-8 BOM give the same result.
	crlf := "\ufeff" + strings.ReplaceAll(src, "\n", "\r\n")
	deps2, incs2 := ParseRequirements([]byte(crlf))
	if fmt.Sprint(deps2) != fmt.Sprint(deps) || fmt.Sprint(incs2) != fmt.Sprint(incs) {
		t.Fatalf("CRLF/BOM parse differs:\n%v\n%v", deps2, deps)
	}
	for _, d := range deps2 {
		if strings.ContainsAny(d.Name+d.Version+d.Spec, "\r") {
			t.Errorf("carriage return leaked into %+v", d)
		}
	}
}

func TestParsePipfileLock(t *testing.T) {
	src := `{
  "_meta": {"hash": {"sha256": "x"}, "sources": [{"name": "pypi"}]},
  "default": {
    "cryptography": {"hashes": ["sha256:1"], "version": "==48.0.1"},
    "pyjwt": {"extras": ["crypto"], "version": "==2.10.1"},
    "localpkg": {"path": ".", "editable": true}
  },
  "develop": {
    "ecdsa": {"version": "==0.19.0"}
  }
}`
	deps := ParsePipfileLock([]byte(src))
	var got []string
	for _, d := range deps {
		got = append(got, depLine(d))
	}
	want := []string{`4 cryptography "48.0.1"`, `5 pyjwt "2.10.1"`, `6 localpkg ""`, `9 ecdsa "0.19.0" dev`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v, want %v", got, want)
	}
	crlf := ParsePipfileLock([]byte(strings.ReplaceAll(src, "\n", "\r\n")))
	if fmt.Sprint(crlf) != fmt.Sprint(deps) {
		t.Fatalf("CRLF differs: %v", crlf)
	}
	// Truncated or wrong-typed JSON keeps what was read before the error.
	cut := src[:strings.Index(src, `"localpkg"`)]
	if n := len(ParsePipfileLock([]byte(cut))); n != 2 {
		t.Errorf("truncated file: %d entries, want 2", n)
	}
	for _, bad := range []string{"", "[]", "{", `{"default": []}`, `{"default": {"x": `, `{"default": {"x": {"version": 3}}}`, "\x00\x01"} {
		ParsePipfileLock([]byte(bad))
	}
}

func TestParsePoetryLock(t *testing.T) {
	src := `[[package]]
name = "cryptography"
version = "46.0.3"
groups = ["main"]

[package.dependencies]
cffi = ">=1.14"

[[package]]
name = "rsa"
version = "4.9"
groups = ["dev", "test"]

[[package]]
name = "paramiko"
version = "2.12.0"
category = "dev"

[[package]]
name = "ecdsa"
version = "0.19.0"
groups = ["main", "dev"]

[metadata]
lock-version = "2.1"
`
	deps := ParsePoetryLock([]byte(src))
	var got []string
	for _, d := range deps {
		got = append(got, depLine(d))
	}
	want := []string{`2 cryptography "46.0.3"`, `10 rsa "4.9" dev`, `15 paramiko "2.12.0" dev`, `20 ecdsa "0.19.0"`}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v, want %v", got, want)
	}
	if crlf := ParsePoetryLock([]byte(strings.ReplaceAll(src, "\n", "\r\n"))); fmt.Sprint(crlf) != fmt.Sprint(deps) {
		t.Fatalf("CRLF differs: %v", crlf)
	}
	// Malformed: an unterminated array stops parsing; earlier packages stay.
	bad := "[[package]]\nname = \"rsa\"\nversion = \"4.9\"\n[[package]]\nname = \"ecdsa\"\nfiles = [\n"
	if got := ParsePoetryLock([]byte(bad)); len(got) != 2 || got[0].Name != "rsa" {
		t.Errorf("malformed: %v", got)
	}
}

func TestAnalyzePyDepsSeverity(t *testing.T) {
	src := "cryptography==41.0.7\ncryptography==41.0.7\npycrypto==2.6.1\nPyJWT==2.10.1\nrsa==4.9\nPyNaCl==1.5.0\nliboqs-python==0.12.0\noqs==0.10.2\nrequests==2.32.3\n"
	deps, _ := ParseRequirements([]byte(src))
	present := map[string]bool{}
	fs := AnalyzePyDeps("requirements.txt", []byte(src), deps, PyDepOptions{Format: "requirements.txt", Present: present})
	var got []string
	for _, f := range fs {
		got = append(got, fmt.Sprintf("%d %s %s", f.Line, f.Library, f.Severity))
		if f.OID == "" || f.Verdict == "" || f.Category == "" || f.Snippet == "" {
			t.Errorf("incomplete finding: %+v", f)
		}
		if f.Severity == "critical" {
			t.Errorf("lockfile-only finding must not be critical: %+v", f)
		}
	}
	// cryptography is deduplicated; pyjwt needs the crypto extra or
	// cryptography in the same tree (absent: Present is empty); oqs is an
	// unrelated PyPI project.
	want := []string{"1 cryptography low", "3 pycrypto high", "5 rsa medium", "6 pynacl medium", "7 liboqs-python info"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v, want %v", got, want)
	}
	// Dev-only files lower severity by one step; pyjwt is reported once
	// cryptography is present.
	present["cryptography"] = true
	fs = AnalyzePyDeps("requirements-dev.txt", []byte(src), deps, PyDepOptions{Format: "requirements-dev.txt", Present: present, DevFile: "file name requirements-dev.txt"})
	got = nil
	for _, f := range fs {
		got = append(got, fmt.Sprintf("%d %s %s", f.Line, f.Library, f.Severity))
	}
	want = []string{"1 cryptography info", "3 pycrypto medium", "4 pyjwt info", "5 rsa low", "6 pynacl low", "7 liboqs-python info"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("dev: got %v, want %v", got, want)
	}
	if !strings.Contains(fs[0].Message, "Dev-only") || !strings.Contains(fs[0].Message, "cryptography.io") {
		t.Errorf("dev note or source missing: %s", fs[0].Message)
	}
}

// FuzzPythonLockParsers checks that no input panics or hangs the
// requirements, Pipfile.lock and poetry.lock parsers or the matcher. `go
// test` runs the seeds; use `go test -fuzz FuzzPythonLockParsers` to explore.
func FuzzPythonLockParsers(f *testing.F) {
	f.Add("-r base.txt\ncryptography==41.0.7 \\\n  --hash=sha256:aa\nPyJWT[crypto]>=2 ; python_version>'3'\n-e git+https://x/y#egg=rsa\n")
	f.Add(`{"default": {"cryptography": {"version": "==48.0.1"}}, "develop": {"ecdsa": {"version": "==0.19"}}}`)
	f.Add("[[package]]\nname = \"rsa\"\nversion = \"4.9\"\ngroups = [\"dev\"]\n[package.dependencies]\nx = \"1\"\n")
	f.Add("\\\n\\\n#\\\n-r\n-c\n--requirement=\n[[package]\n{\"default\": {\"x\":")
	f.Fuzz(func(t *testing.T, s string) {
		b := []byte(s)
		d1, _ := ParseRequirements(b)
		d2 := ParsePipfileLock(b)
		d3 := ParsePoetryLock(b)
		for _, deps := range [][]PyDep{d1, d2, d3} {
			AnalyzePyDeps("f", b, deps, PyDepOptions{Format: "f", Present: map[string]bool{"cryptography": true}})
		}
	})
}
