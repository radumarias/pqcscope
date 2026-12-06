// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"reflect"
	"testing"
)

func TestTOMLTablesKeysAndLines(t *testing.T) {
	src := `# comment
name = "root"

[dependencies]
a = "1" # trailing
b = { version = "2", features = ["x", "y"], default-features = false }
"quoted.key" = 'lit'

[target.'cfg(target_arch = "wasm32")'.dependencies]
c = { version = "3", features = [
    "z", # why
] }

[dependencies.d]
version = "4"
features = ["w"]

[[package]]
name = "p"
dependencies = [
 "q",
 "r 1.0.0 (registry+https://x)",
]
`
	ts := parseTOML(src)
	var names [][]string
	for _, tb := range ts {
		names = append(names, tb.Name)
	}
	want := [][]string{nil, {"dependencies"}, {"target", `cfg(target_arch = "wasm32")`, "dependencies"}, {"dependencies", "d"}, {"package"}}
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("tables %q, want %q", names, want)
	}
	if !ts[4].IsArray {
		t.Error("[[package]] is an array of tables")
	}
	dep := ts[1]
	if len(dep.Entries) != 3 || dep.Entries[1].Line != 6 || dep.Entries[2].Key[0] != "quoted.key" {
		t.Fatalf("dependencies entries: %+v", dep.Entries)
	}
	b := dep.Entries[1].Value.(map[string]any)
	if got := asStrings(b["features"]); !reflect.DeepEqual(got, []string{"x", "y"}) || b["default-features"] != false {
		t.Errorf("inline table: %+v", b)
	}
	c := ts[2].Entries[0]
	if c.Line != 10 || !reflect.DeepEqual(asStrings(c.Value.(map[string]any)["features"]), []string{"z"}) {
		t.Errorf("multi-line inline table: %+v", c)
	}
	if got := asStrings(ts[4].Entries[1].Value); !reflect.DeepEqual(got, []string{"q", "r 1.0.0 (registry+https://x)"}) {
		t.Errorf("multi-line array: %q", got)
	}
}

func TestTOMLMalformedInputIsSkipped(t *testing.T) {
	ts := parseTOML("[dependencies\nx = \nok = \"1\"\n[[package]]\nname = \"n\"\n")
	var found bool
	for _, tb := range ts {
		if tb.IsArray {
			found = len(tb.Entries) == 1
		}
	}
	if !found {
		t.Fatalf("parser must recover after bad lines: %+v", ts)
	}
}
