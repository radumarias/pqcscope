// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// keygenSource is reported by the Go detector with and without cgo.
const keygenSource = `package sample

import (
	"crypto/rand"
	"crypto/rsa"
)

func Key() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}
`

// newRepo builds <root>/services/api/keys.go in a temp directory and marks
// <root> as a Git work tree. The marker is a directory in a clone and a file
// in a worktree or a submodule; the tests do not depend on the checkout they
// run in.
func newRepo(t *testing.T, gitIsFile bool) (root string) {
	t.Helper()
	root = t.TempDir()
	marker := filepath.Join(root, ".git")
	var err error
	if gitIsFile {
		err = os.WriteFile(marker, []byte("gitdir: elsewhere\n"), 0o644)
	} else {
		err = os.Mkdir(marker, 0o755)
	}
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "services", "api")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "keys.go"), []byte(keygenSource), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func scanOutput(t *testing.T, args ...string) string {
	t.Helper()
	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs(append([]string{"scan", "--lang", "go"}, args...))
	if err := cmd.Execute(); err != nil {
		t.Fatalf("scan %v: %v\n%s", args, err, buf.String())
	}
	return buf.String()
}

// sarifURIs returns the artifact URI of every result in a SARIF document.
func sarifURIs(t *testing.T, body string) []string {
	t.Helper()
	var doc struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("%v\n%s", err, body)
	}
	var uris []string
	for _, r := range doc.Runs {
		for _, res := range r.Results {
			for _, loc := range res.Locations {
				uris = append(uris, loc.PhysicalLocation.ArtifactLocation.URI)
			}
		}
	}
	return uris
}

// GitHub code scanning reads a relative SARIF path from the repository root, so
// the path of a finding must not depend on which part of the repository was
// scanned.
func TestScanSARIFPathsAreRepositoryRelative(t *testing.T) {
	t.Parallel()
	const want = "services/api/keys.go"
	for name, gitIsFile := range map[string]bool{"clone": false, "worktree": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := newRepo(t, gitIsFile)
			for _, target := range []string{
				root,
				filepath.Join(root, "services"),
				filepath.Join(root, "services", "api"),
				filepath.Join(root, "services", "api", "keys.go"),
			} {
				uris := sarifURIs(t, scanOutput(t, "--format", "sarif", target))
				if len(uris) == 0 {
					t.Fatalf("scan %s: no results", target)
				}
				for _, uri := range uris {
					if uri != want {
						t.Errorf("scan %s: uri %q, want %q", target, uri, want)
					}
				}
			}
		})
	}
}

// The text report and the CBOM keep paths relative to the scanned directory.
func TestScanTextAndCBOMPathsStayScanRelative(t *testing.T) {
	t.Parallel()
	root := newRepo(t, false)
	target := filepath.Join(root, "services")
	text := scanOutput(t, "--format", "text", target)
	if !strings.Contains(text, "   api/keys.go:") {
		t.Errorf("text output lacks the scan-relative path:\n%s", text)
	}
	// The CBOM names a location only for findings with a verdict, which the
	// build without cgo does not set here, so only the absence is checked.
	for format, out := range map[string]string{
		"text": text,
		"cbom": scanOutput(t, "--format", "cbom", target),
	} {
		if strings.Contains(out, "services/api/keys.go") {
			t.Errorf("%s output has a repository-relative path:\n%s", format, out)
		}
	}
}

// A scan path that goes through a symlinked directory still gets the path that
// Git stores the files under.
func TestScanSARIFPathsResolveSymlinkedDirectories(t *testing.T) {
	t.Parallel()
	root := newRepo(t, false)
	link := filepath.Join(root, "link")
	if err := os.Symlink("services", link); err != nil {
		t.Skipf("cannot create a symlink here: %v", err)
	}
	uris := sarifURIs(t, scanOutput(t, "--format", "sarif", filepath.Join(link, "api")))
	if len(uris) == 0 {
		t.Fatal("no results")
	}
	for _, uri := range uris {
		if uri != "services/api/keys.go" {
			t.Errorf("uri %q, want %q", uri, "services/api/keys.go")
		}
	}
}

func TestRepoRelativeDir(t *testing.T) {
	t.Parallel()
	root := newRepo(t, false)
	nested := filepath.Join(root, "services", "api")
	// A nested work tree is its own root.
	if err := os.Mkdir(filepath.Join(nested, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]string{
		root:                               "",
		filepath.Join(root, "services"):    "services",
		nested:                             "",
		filepath.Join(nested, "keys.go"):   "",
		filepath.Join(root, "no-such-dir"): "",
	} {
		if got := repoRelativeDir(target); got != want {
			t.Errorf("repoRelativeDir(%s) = %q, want %q", target, got, want)
		}
	}
}
