// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"strings"
)

// cargoDep is one dependency declaration in a Cargo.toml.
type cargoDep struct {
	Key        string // key in the dependency table (the rename, if any)
	Package    string // real crate name: the `package` field, else Key
	Line       int    // line of the declaration (the table header for [dependencies.x])
	Section    string // dependencies, dev-dependencies, build-dependencies
	Target     string // cfg(...) or triple from [target.<x>.dependencies], else ""
	Workspace  bool   // workspace = true (inherits from [workspace.dependencies])
	Version    string // version requirement, "" when path/git/workspace
	Features   []string
	DefaultOff bool // default-features = false
}

var depSections = map[string]bool{
	"dependencies": true, "dev-dependencies": true, "build-dependencies": true,
	// legacy spellings Cargo still accepts
	"dev_dependencies": true, "build_dependencies": true,
}

// cargoDeps extracts every dependency declaration: `name = "1"`,
// `name = { version = "1", features = [...] }`, dotted keys
// (`name.features = [...]`), `[dependencies.name]` tables, and the same under
// `[target.'cfg(...)'.dependencies]` and `[workspace.dependencies]`.
func cargoDeps(src string) []cargoDep {
	var out []cargoDep
	for _, t := range parseTOML(src) {
		n := len(t.Name)
		if n == 0 || t.IsArray {
			continue
		}
		section, target, ok := depSectionOf(t.Name)
		if ok {
			// [dependencies] and friends: entries are dependencies.
			byKey := map[string]*cargoDep{}
			var order []string
			for _, e := range t.Entries {
				k := e.Key[0]
				d, seen := byKey[k]
				if !seen {
					d = &cargoDep{Key: k, Package: k, Line: e.Line, Section: section, Target: target}
					byKey[k] = d
					order = append(order, k)
				}
				if len(e.Key) == 1 {
					applySpec(d, e.Value)
				} else {
					m := map[string]any{}
					setPath(m, e.Key[1:], e.Value)
					applySpec(d, m)
				}
			}
			for _, k := range order {
				out = append(out, *byKey[k])
			}
			continue
		}
		// [dependencies.name] / [target.x.dependencies.name] / [workspace.dependencies.name]
		if n >= 2 {
			section, target, ok := depSectionOf(t.Name[:n-1])
			if !ok {
				continue
			}
			d := cargoDep{Key: t.Name[n-1], Package: t.Name[n-1], Line: t.Line, Section: section, Target: target}
			m := map[string]any{}
			for _, e := range t.Entries {
				setPath(m, e.Key, e.Value)
			}
			applySpec(&d, m)
			out = append(out, d)
		}
	}
	return out
}

// depSectionOf recognises the header of a dependency table (without the
// crate name) and returns its kind and target.
func depSectionOf(name []string) (section, target string, ok bool) {
	n := len(name)
	if n == 0 {
		return "", "", false
	}
	last := name[n-1]
	switch {
	case n == 2 && name[0] == "workspace" && last == "dependencies":
		return "dependencies", "", true
	case depSections[last] && n == 1:
		return strings.ReplaceAll(last, "_", "-"), "", true
	case depSections[last] && n >= 3 && name[0] == "target":
		return strings.ReplaceAll(last, "_", "-"), strings.Join(name[1:n-1], "."), true
	}
	return "", "", false
}

func applySpec(d *cargoDep, v any) {
	switch x := v.(type) {
	case string:
		d.Version = x
	case map[string]any:
		if s, ok := x["version"].(string); ok {
			d.Version = s
		}
		if s, ok := x["package"].(string); ok && s != "" {
			d.Package = s
		}
		if b, ok := x["workspace"].(bool); ok && b {
			d.Workspace = true
		}
		if f := asStrings(x["features"]); f != nil {
			d.Features = append(d.Features, f...)
		}
		for _, k := range []string{"default-features", "default_features"} {
			if b, ok := x[k].(bool); ok && !b {
				d.DefaultOff = true
			}
		}
	}
}

func (d cargoDep) hasFeature(names ...string) bool {
	for _, f := range d.Features {
		for _, n := range names {
			if f == n {
				return true
			}
		}
	}
	return false
}
