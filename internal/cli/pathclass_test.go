// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func pathtagsFixture(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", "pathtags")
}

func runScan(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs(append([]string{"scan"}, args...))
	err := cmd.Execute()
	return buf.String(), err
}

// classLines renders "<file> <class>" per SARIF result, sorted, as the golden form.
func classLines(t *testing.T, sarifBody string) string {
	t.Helper()
	var doc struct {
		Runs []struct {
			Results []struct {
				Properties map[string]any `json:"properties"`
				Locations  []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarifBody), &doc); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, r := range doc.Runs[0].Results {
		lines = append(lines, fmt.Sprintf("%s %v", r.Locations[0].PhysicalLocation.ArtifactLocation.URI, r.Properties["pathClass"]))
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n"
}

func TestScanPathClassGolden(t *testing.T) {
	t.Parallel()
	out, err := runScan(t, pathtagsFixture(t), "--format", "sarif")
	if err != nil {
		t.Fatal(err)
	}
	got := classLines(t, out)
	golden := filepath.Join("testdata", "pathtags_sarif.golden")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	// Git on Windows may check the golden file out with CRLF line endings.
	wantNorm := strings.ReplaceAll(string(want), "\r\n", "\n")
	if got != wantNorm {
		t.Fatalf("SARIF path classes differ from %s (UPDATE_GOLDEN=1 to regenerate)\n--- got\n%s--- want\n%s", golden, got, wantNorm)
	}
}

func TestScanPathClassTextAndCBOM(t *testing.T) {
	t.Parallel()
	text, err := runScan(t, pathtagsFixture(t), "--format", "text")
	if err != nil {
		t.Fatal(err)
	}
	// 8 non-product findings in the fixture carry a path class line; the 3
	// product findings (main.go, src/main/java, web/app.js) do not.
	if n := strings.Count(text, "path class:"); n != 8 {
		t.Fatalf("path class lines: %d\n%s", n, text)
	}
	cbomOut, err := runScan(t, pathtagsFixture(t), "--format", "cbom")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(cbomOut, `"pqcscope:path-class"`); n != 11 {
		t.Fatalf("cbom path-class properties: %d", n)
	}
	if !strings.Contains(cbomOut, `"value": "vendor"`) || !strings.Contains(cbomOut, `"value": "docs"`) {
		t.Fatal("cbom missing vendor or docs classes")
	}
}

func writeFile(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const rsaGo = "package x\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc G() { rsa.GenerateKey(rand.Reader, 2048) }\n"

func exitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	ee, ok := err.(*ExitError)
	if !ok {
		t.Fatalf("expected *ExitError, got %T: %v", err, err)
	}
	return ee.Code
}

func TestFailOnIgnoresNonProductPaths(t *testing.T) {
	t.Parallel()
	for _, rel := range []string{"x_test.go", "tests/x.go", "third_party/x.go", "docs/x.go", "examples/x.go"} {
		root := t.TempDir()
		writeFile(t, root, rel, rsaGo)

		out, err := runScan(t, root, "--fail-on", "low")
		if code := exitCode(t, err); code != 0 {
			t.Errorf("%s: default --fail-on exit %d, want 0\n%s", rel, code, out)
		}
		// Still reported, and tagged.
		if !strings.Contains(out, "path class:") {
			t.Errorf("%s: finding not reported or not tagged:\n%s", rel, out)
		}

		_, err = runScan(t, root, "--fail-on", "low", "--fail-on-include-nonproduct")
		if code := exitCode(t, err); code != 2 {
			t.Errorf("%s: --fail-on-include-nonproduct exit %d, want 2", rel, code)
		}
	}
}

func TestFailOnStillTripsOnProductPaths(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFile(t, root, "main.go", rsaGo)
	writeFile(t, root, "main_test.go", rsaGo)
	_, err := runScan(t, root, "--fail-on", "low")
	if code := exitCode(t, err); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

func TestPathClassOverrideFlag(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeFile(t, root, "integration/x.go", rsaGo)
	writeFile(t, root, "tests/legacy/y.go", rsaGo)

	// integration/ is product by default, so it trips the gate.
	if _, err := runScan(t, root, "--fail-on", "low", "--path-class", "tests/legacy/**=test"); exitCode(t, err) != 2 {
		t.Fatal("integration/x.go should be product and trip --fail-on")
	}
	out, err := runScan(t, root, "--fail-on", "low", "--path-class", "integration/**=test", "--path-class", "tests/legacy/**=docs")
	if code := exitCode(t, err); code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "path class: test") || !strings.Contains(out, "path class: docs") {
		t.Fatalf("override classes missing:\n%s", out)
	}
	// An override can also promote a test path to product.
	if _, err := runScan(t, root, "--fail-on", "low", "--path-class", "integration/**=test", "--path-class", "tests/legacy/**=product"); exitCode(t, err) != 2 {
		t.Fatal("tests/legacy promoted to product should trip --fail-on")
	}
	if _, err := runScan(t, root, "--path-class", "nonsense"); err == nil || !strings.Contains(err.Error(), "--path-class") {
		t.Fatalf("expected --path-class error, got %v", err)
	}
	if _, err := runScan(t, root, "--path-class", "x=bogus"); err == nil {
		t.Fatal("expected error for unknown class")
	}
}

// Node (TypeScript/JavaScript) findings from the Node detector are tagged
// like every other language: the tag is applied to all findings after the scan.
func TestNodeFindingsGetPathClass(t *testing.T) {
	t.Parallel()
	out, err := runScan(t, pathtagsFixture(t), "--lang", "node", "--format", "sarif")
	if err != nil {
		t.Fatal(err)
	}
	got := classLines(t, out)
	want := "testdata/pathtags/web/app.js product\ntestdata/pathtags/web/app.spec.ts test\ntestdata/pathtags/web/app.test.ts test\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// A package-lock.json finding from the npm dependency parser is tagged by its
// directory.
func TestNodeLockfileFindingsGetPathClass(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, n := range []string{"package-lock.json", "package.json"} {
		b, err := os.ReadFile(filepath.Join(filepath.Dir(pathtagsFixture(t)), "fixtures", "node", "deps", "npm-v3", n))
		if err == nil {
			writeFile(t, root, "e2e/"+n, string(b))
		}
	}
	out, err := runScan(t, root, "--format", "sarif")
	if err != nil {
		t.Fatal(err)
	}
	got := classLines(t, out)
	if !strings.Contains(got, "e2e/package-lock.json test") {
		t.Fatalf("lockfile finding not tagged test:\n%s", got)
	}
}
