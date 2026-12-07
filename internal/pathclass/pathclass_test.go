// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package pathclass

import (
	"testing"

	"github.com/radumarias/pqcscope/internal/finding"
)

func TestBuiltin(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		// product
		"main.go":                         Product,
		"internal/scan/scan.go":           Product,
		"src/main/java/com/acme/Foo.java": Product,
		"web/app.ts":                      Product,
		"latest.go":                       Product, // "test" inside a name is not a test file
		"contest/entry.go":                Product, // "test" inside a dir name is not a test dir
		"protest.py":                      Product,
		"app.testing.ts":                  Product,
		"pkg/specification.go":            Product,
		// test: files
		"internal/foo_test.go": Test,
		"a/b/test_keys.py":     Test,
		"a/keys_test.py":       Test,
		"conftest.py":          Test,
		"src/lib_test.rs":      Test,
		"web/app.test.ts":      Test,
		"web/app.spec.ts":      Test,
		"web/app.test.tsx":     Test,
		"web/app.spec.js":      Test,
		"web/app.test.mjs":     Test,
		"src/FooTest.java":     Test,
		"src/FooTests.java":    Test,
		"src/FooTestCase.java": Test,
		// test: directories
		"test/x.go":                       Test,
		"tests/x.py":                      Test,
		"pkg/__tests__/x.js":              Test,
		"pkg/__mocks__/x.js":              Test,
		"spec/x.rb":                       Test,
		"testdata/fixtures/x.go":          Test,
		"fixtures/x.json":                 Test,
		"src/test/java/com/acme/Foo.java": Test,
		"e2e/login.ts":                    Test,
		"Tests/Upper.go":                  Test,
		// vendor
		"vendor/github.com/x/y.go":      Vendor,
		"web/node_modules/pkg/index.js": Vendor,
		"third_party/lib/a.c":           Vendor,
		"third-party/lib/a.c":           Vendor,
		// docs
		"docs/guide.go":    Docs,
		"doc/x.py":         Docs,
		"examples/demo.go": Docs,
		"samples/a.java":   Docs,
		"README.md":        Docs,
		"notes/design.rst": Docs,
		// precedence: vendor > test > docs
		"vendor/x/test/a.go":      Vendor,
		"docs/tests/a.go":         Test,
		"examples/foo_test.go":    Test,
		"tests/node_modules/a.js": Vendor,
	}
	for path, want := range cases {
		if got := Builtin(path); got != want {
			t.Errorf("Builtin(%q) = %s, want %s", path, got, want)
		}
	}
}

func TestBuiltinNormalisesPaths(t *testing.T) {
	t.Parallel()
	if got := Builtin("./tests/a.go"); got != Test {
		t.Fatalf("got %s", got)
	}
}

func TestParseOverride(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "x", "=test", "x=", "x=nope", "[=test"} {
		if _, err := ParseOverride(bad); err == nil {
			t.Errorf("ParseOverride(%q): expected error", bad)
		}
	}
	o, err := ParseOverride(" integration/** = Test ")
	if err != nil {
		t.Fatal(err)
	}
	if o.Glob != "integration/**" || o.Class != Test {
		t.Fatalf("got %+v", o)
	}
}

func TestOverrides(t *testing.T) {
	t.Parallel()
	mk := func(specs ...string) Classifier {
		var c Classifier
		for _, s := range specs {
			o, err := ParseOverride(s)
			if err != nil {
				t.Fatal(err)
			}
			c.Overrides = append(c.Overrides, o)
		}
		return c
	}
	cases := []struct {
		specs []string
		path  string
		want  string
	}{
		{nil, "integration/a.go", Product},
		{[]string{"integration/**=test"}, "integration/a.go", Test},
		{[]string{"integration/**=test"}, "integration/deep/a.go", Test},
		{[]string{"integration/**=test"}, "x/integration/a.go", Product}, // anchored
		{[]string{"integration=test"}, "x/integration/a.go", Test},       // any depth
		{[]string{"integration/=test"}, "integration/a.go", Test},
		{[]string{"src/gen/**=vendor"}, "src/gen/a.go", Vendor},
		{[]string{"*.pb.go=vendor"}, "api/x.pb.go", Vendor},
		{[]string{"tests/legacy/**=product"}, "tests/legacy/a.go", Product}, // beats built-in
		{[]string{"tests/legacy/**=product"}, "tests/other/a.go", Test},
		{[]string{"a/**/c.go=docs"}, "a/b/x/c.go", Docs},
		{[]string{"a/**/c.go=docs"}, "a/c.go", Docs},
		{[]string{"a/*/c.go=docs"}, "a/b/x/c.go", Product},
		{[]string{"x=docs", "x=vendor"}, "x/a.go", Docs}, // first match wins
	}
	for _, tc := range cases {
		if got := mk(tc.specs...).Classify(tc.path); got != tc.want {
			t.Errorf("%v Classify(%q) = %s, want %s", tc.specs, tc.path, got, tc.want)
		}
	}
}

func TestTag(t *testing.T) {
	t.Parallel()
	fs := []finding.Finding{{File: "a.go"}, {File: "a_test.go"}}
	Classifier{}.Tag(fs)
	if fs[0].PathClass != Product || fs[1].PathClass != Test {
		t.Fatalf("got %+v", fs)
	}
	if !fs[0].IsProduct() || fs[1].IsProduct() || !(finding.Finding{}).IsProduct() {
		t.Fatal("IsProduct mismatch")
	}
}
