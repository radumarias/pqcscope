// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

func npmFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	p := filepath.Join(append([]string{"..", "..", "..", "testdata", "fixtures", "node", "deps"}, parts...)...)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParsePackageLockV3(t *testing.T) {
	t.Parallel()
	deps := ParsePackageLock(npmFixture(t, "npm-v3", "package-lock.json"))
	var directForge, nestedSame, nestedOld, md5, express int
	for _, d := range deps {
		switch {
		case d.Name == "workspace-a" || strings.Contains(d.Name, "workspace"):
			t.Errorf("workspace/link entry reported: %+v", d)
		case d.Name == "node-forge" && d.Version == "1.3.1" && d.Direct == 1:
			directForge++
		case d.Name == "node-forge" && d.Version == "1.3.1" && d.Direct == -1:
			nestedSame++
		case d.Name == "node-forge" && d.Version == "0.10.0" && d.Direct == -1:
			nestedOld++
		case d.Name == "md5" && d.Version == "2.3.0" && d.Dev != "" && d.Direct == 1:
			md5++
		case d.Name == "express" && d.Version == "4.19.2":
			express++
		}
	}
	if directForge != 1 || nestedSame != 1 || nestedOld != 1 || md5 != 1 || express != 1 {
		t.Errorf("counts directForge=%d nestedSame=%d nestedOld=%d md5=%d express=%d", directForge, nestedSame, nestedOld, md5, express)
	}
}

func TestParsePackageLockV1(t *testing.T) {
	t.Parallel()
	deps := ParsePackageLock(npmFixture(t, "npm-v1", "package-lock.json"))
	var crypto, elliptic, rsa *NpmDep
	for i, d := range deps {
		switch d.Name {
		case "crypto-js":
			crypto = &deps[i]
		case "elliptic":
			elliptic = &deps[i]
		case "node-rsa":
			rsa = &deps[i]
		}
	}
	if crypto == nil || crypto.Version != "4.1.1" || crypto.Line != 7 {
		t.Errorf("crypto-js: %+v", crypto)
	}
	if elliptic == nil || elliptic.Dev == "" {
		t.Errorf("elliptic should be dev: %+v", elliptic)
	}
	if rsa == nil || rsa.Version != "1.1.1" || rsa.Direct != -1 {
		t.Errorf("nested node-rsa: %+v", rsa)
	}
}

func TestParseYarnLockClassicAndBerry(t *testing.T) {
	t.Parallel()
	classic := ParseYarnLock(npmFixture(t, "yarn-classic", "yarn.lock"))
	got := map[string]NpmDep{}
	for _, d := range classic {
		got[d.Name] = d
	}
	if d := got["jose"]; d.Version != "5.2.3" || d.Line != 5 {
		t.Errorf("jose: %+v", d)
	}
	if d := got["jsrsasign"]; d.Version != "10.9.0" {
		t.Errorf("jsrsasign from a combined header: %+v", d)
	}
	if d := got["tweetnacl"]; d.Version != "1.0.3" {
		t.Errorf("tweetnacl: %+v", d)
	}

	berry := ParseYarnLock(npmFixture(t, "yarn-berry", "yarn.lock"))
	got = map[string]NpmDep{}
	for _, d := range berry {
		got[d.Name] = d
	}
	if d := got["@noble/secp256k1"]; d.Version != "2.1.0" {
		t.Errorf("@noble/secp256k1: %+v", d)
	}
	if d := got["crypto-js"]; d.Version != "4.2.0" {
		t.Errorf("crypto-js: %+v", d)
	}
	if d := got["node-rsa"]; d.Version != "1.1.1" {
		t.Errorf("alias my-rsa@npm:node-rsa: %+v", d)
	}
	if _, ok := got["berry-app"]; ok {
		t.Error("workspace entry should be skipped")
	}
	if _, ok := got["__metadata"]; ok {
		t.Error("__metadata should be skipped")
	}
}

func TestParsePackageJSON(t *testing.T) {
	t.Parallel()
	deps := ParsePackageJSON(npmFixture(t, "manifest-only", "package.json"))
	got := map[string]NpmDep{}
	for _, d := range deps {
		got[d.Name] = d
	}
	if d := got["jose"]; d.Spec != ">=4" || d.Version != "" || d.Direct != 1 {
		t.Errorf("unpinned peer jose: %+v", d)
	}
	if d := got["sha1"]; d.Version != "1.1.1" {
		t.Errorf("exact sha1: %+v", d)
	}
	if d := got["spark-md5"]; d.Dev == "" || d.Version != "" {
		t.Errorf("dev spark-md5 range: %+v", d)
	}
	if _, ok := got["left-pad"]; !ok {
		t.Error("left-pad should be parsed")
	}
}

func TestAnalyzeNpmDepsInventoryAndVariants(t *testing.T) {
	t.Parallel()
	src := npmFixture(t, "npm-v1", "package-lock.json")
	fs := AnalyzeNpmDeps("package-lock.json", src, ParsePackageLock(src), NpmDepOptions{Format: "package-lock.json"})
	byLib := map[string][]string{}
	for _, f := range fs {
		byLib[f.Library] = append(byLib[f.Library], f.Severity+" "+f.Category)
		if f.RuleID != ruleNodeLockfile || f.Language != "node" || f.Severity == "critical" {
			t.Errorf("bad finding %+v", f)
		}
	}
	if got := byLib["crypto-js"]; len(got) != 1 || !strings.HasPrefix(got[0], "high classical-weak") {
		t.Errorf("crypto-js 4.1.1 should be high (CVE-2023-46233): %v", got)
	}
	if got := byLib["elliptic"]; len(got) != 1 || !strings.HasPrefix(got[0], "low") {
		t.Errorf("dev elliptic lowered: %v", got)
	}
	var rsa *finding.Finding
	for i := range fs {
		if fs[i].Library == "node-rsa" {
			rsa = &fs[i]
		}
	}
	if rsa == nil || !strings.Contains(rsa.Message, "Transitive") {
		t.Errorf("transitive node-rsa: %+v", rsa)
	}
}

func FuzzNodeLockParsers(f *testing.F) {
	f.Add(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"jose":"1.0.0"}},"node_modules/jose":{"version":"1.0.0"},"node_modules/a/node_modules/jose":{"version":"0.1.0","dev":true}}}`)
	f.Add(`{"lockfileVersion":1,"dependencies":{"crypto-js":{"version":"4.1.1"},"x":{"dependencies":{"node-rsa":{"version":"1.0.0"}}}}}`)
	f.Add("jose@^5.2.0:\n  version \"5.2.3\"\n\n\"@scope/a@^1, @scope/a@^2\":\n  version \"1.2.3\"\n")
	f.Add("\"@noble/secp256k1@npm:^2.0.0\":\n  version: 2.1.0\n\n\"app@workspace:.\":\n  version: 0.0.0\n")
	f.Add(`{"dependencies":{"jose":"1.2.3","x":"^1"},"devDependencies":{"md5":"^2"}}`)
	f.Add("{\n\"packages\":")
	f.Fuzz(func(t *testing.T, s string) {
		b := []byte(s)
		for _, deps := range [][]NpmDep{ParsePackageLock(b), ParseYarnLock(b), ParsePackageJSON(b)} {
			AnalyzeNpmDeps("f", b, deps, NpmDepOptions{Format: "f"})
		}
	})
}
