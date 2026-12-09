// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

type idResult struct {
	uri  string
	line int
	id   string
}

// scanIDs scans target as SARIF and returns every result's URI, start line and
// partialFingerprints["pqcscopeFindingId/v1"], sorted by id.
func scanIDs(t *testing.T, target string) []idResult {
	t.Helper()
	return parseIDs(t, scanAll(t, "--format", "sarif", target))
}

// scanAll runs "scan" with args and no --lang filter, so every language runs.
func scanAll(t *testing.T, args ...string) string {
	t.Helper()
	out, err := runScan(t, args...)
	if err != nil {
		t.Fatalf("scan %v: %v\n%s", args, err, out)
	}
	return out
}

func parseIDs(t *testing.T, sarifBody string) []idResult {
	t.Helper()
	var doc struct {
		Runs []struct {
			Results []struct {
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Locations           []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarifBody), &doc); err != nil {
		t.Fatal(err)
	}
	var res []idResult
	for _, r := range doc.Runs[0].Results {
		id := r.PartialFingerprints[finding.SARIFFingerprintKey]
		if id == "" {
			t.Fatalf("result without %s: %+v", finding.SARIFFingerprintKey, r)
		}
		loc := r.Locations[0].PhysicalLocation
		res = append(res, idResult{loc.ArtifactLocation.URI, loc.Region.StartLine, id})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].id < res[j].id })
	return res
}

func ids(rs []idResult) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.id
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func fixturesDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "testdata", "fixtures")
}

// repoWith writes files (path -> body) into a new Git work tree.
func repoWith(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	for p, body := range files {
		writeFile(t, root, p, body)
	}
	return root
}

// Fixtures per language on main: Go, Java, Node, Python, Rust, config (nginx),
// and a Cargo.toml dependency finding. The value is the line-comment prefix
// used to insert unrelated lines above the findings.
var idFixtures = map[string]string{
	"go/rsa_keygen.go":            "//",
	"java/RsaKeygen.java":         "//",
	"node/rsa_jwt.js":             "//",
	"python/rsa_keygen.py":        "#",
	"rust/rsa_keygen.rs":          "//",
	"config/nginx-classical.conf": "#",
	"rust/week1/Cargo.toml":       "#",
}

func TestFindingIDsAreStableAcrossRunsAndInsertedLines(t *testing.T) {
	t.Parallel()
	for rel, comment := range idFixtures {
		rel, comment := rel, comment
		t.Run(rel, func(t *testing.T) {
			t.Parallel()
			body, err := os.ReadFile(filepath.Join(fixturesDir(t), filepath.FromSlash(rel)))
			if err != nil {
				t.Fatal(err)
			}
			name := "src/" + filepath.Base(rel)
			orig := repoWith(t, map[string]string{name: string(body)})
			first, second := scanIDs(t, orig), scanIDs(t, orig)
			if len(first) == 0 {
				t.Fatal("fixture produced no findings")
			}
			if !equalStrings(ids(first), ids(second)) {
				t.Fatalf("two runs differ:\n%v\n%v", ids(first), ids(second))
			}
			for i := 1; i < len(first); i++ {
				if first[i].id == first[i-1].id {
					t.Fatalf("two different findings share ID %s: %+v %+v", first[i].id, first[i-1], first[i])
				}
			}

			// Unrelated lines inserted above every finding.
			filler := strings.Repeat(comment+" unrelated change\n\n", 4)
			shifted := repoWith(t, map[string]string{name: filler + string(body)})
			after := scanIDs(t, shifted)
			if !equalStrings(ids(first), ids(after)) {
				t.Fatalf("IDs changed when lines were inserted above:\nbefore %v\nafter  %v", first, after)
			}
			lines := func(rs []idResult) map[string]int {
				m := map[string]int{}
				for _, r := range rs {
					m[r.id] = r.line
				}
				return m
			}
			b, a := lines(first), lines(after)
			for id, l := range b {
				if a[id] <= l {
					t.Fatalf("finding %s did not move down (line %d -> %d): the test would prove nothing", id, l, a[id])
				}
			}
		})
	}
}

func TestFindingIDsDifferForDifferentFindings(t *testing.T) {
	t.Parallel()
	root := repoWith(t, map[string]string{
		"a/keys.go":  rsaGo,
		"b/keys.go":  rsaGo, // same content, other path
		"a/other.go": strings.Replace(rsaGo, "2048", "4096", 1),
		"a/twice.go": rsaGo + "\nfunc H() { rsa.GenerateKey(rand.Reader, 2048) }\n" + "\nfunc I() { rsa.GenerateKey(rand.Reader, 2048) }\n",
	})
	res := scanIDs(t, root)
	seen := map[string]idResult{}
	for _, r := range res {
		if prev, ok := seen[r.id]; ok {
			t.Fatalf("different findings share ID %s: %+v and %+v", r.id, prev, r)
		}
		seen[r.id] = r
	}
	// keys.go x2, other.go, twice.go has three RSA keygen lines.
	if len(res) < 6 {
		t.Fatalf("expected at least 6 findings, got %d: %+v", len(res), res)
	}
}

func TestFindingIDsStableForDuplicateLinesAndEdits(t *testing.T) {
	t.Parallel()
	dup := rsaGo + "\nfunc H() { rsa.GenerateKey(rand.Reader, 2048) }\n"
	before := scanIDs(t, repoWith(t, map[string]string{"k.go": dup}))
	after := scanIDs(t, repoWith(t, map[string]string{"k.go": "// a\n// b\n// c\n\n" + dup}))
	if !equalStrings(ids(before), ids(after)) {
		t.Fatalf("IDs of duplicate findings changed under a line shift:\n%v\n%v", before, after)
	}
	edited := scanIDs(t, repoWith(t, map[string]string{"k.go": strings.Replace(dup, "2048", "3072", 1)}))
	if equalStrings(ids(before), ids(edited)) {
		t.Fatal("editing the matched code must change the ID")
	}
}

func TestFindingIDsDoNotDependOnScanRoot(t *testing.T) {
	t.Parallel()
	root := repoWith(t, map[string]string{"services/api/keys.go": rsaGo})
	fromRoot := scanIDs(t, root)
	fromSub := scanIDs(t, filepath.Join(root, "services", "api"))
	fromFile := scanIDs(t, filepath.Join(root, "services", "api", "keys.go"))
	if len(fromRoot) == 0 || !equalStrings(ids(fromRoot), ids(fromSub)) || !equalStrings(ids(fromRoot), ids(fromFile)) {
		t.Fatalf("IDs depend on where the scan starts:\nroot %v\nsub  %v\nfile %v", fromRoot, fromSub, fromFile)
	}
}

func TestFindingIDsDoNotDependOnPathClassOrGate(t *testing.T) {
	t.Parallel()
	root := repoWith(t, map[string]string{"integration/k.go": rsaGo})
	plain := scanIDs(t, root)
	out := scanAll(t, "--format", "sarif", "--path-class", "integration/**=test", root)
	if !equalStrings(ids(plain), ids(parseIDs(t, out))) {
		t.Fatal("--path-class changed the finding IDs")
	}
}

func TestFindingIDInTextAndCBOM(t *testing.T) {
	t.Parallel()
	root := repoWith(t, map[string]string{"k.go": rsaGo})
	id := scanIDs(t, root)[0].id
	if txt := scanAll(t, "--format", "text", root); !strings.Contains(txt, "id: "+id) {
		t.Fatalf("text report lacks the finding id %s:\n%s", id, txt)
	}
	if c := scanAll(t, "--format", "cbom", root); !strings.Contains(c, `"pqcscope:finding-id"`) || !strings.Contains(c, id) {
		t.Fatalf("CBOM lacks the finding id %s", id)
	}
}
