// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package npm holds the curated npm crypto-package list
// (node-crypto-packages.yml) used for package-lock.json, npm-shrinkwrap.json
// and yarn.lock entries. The file is embedded in the binary. Entries use the
// same schema as the Python list; turning an entry into a finding is done by
// the Node lockfile detector.
package npm

import (
	_ "embed"
	"fmt"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope/internal/rules/pypi"
)

//go:embed node-crypto-packages.yml
var data []byte

// Package is one curated package (same fields as the Python list).
type Package = pypi.Package

var (
	once    sync.Once
	byName  map[string]*Package
	order   []string
	loadErr error
)

func load() {
	once.Do(func() {
		var f struct {
			Packages []Package `yaml:"packages"`
		}
		if err := yaml.Unmarshal(data, &f); err != nil {
			loadErr = fmt.Errorf("node-crypto-packages.yml: %w", err)
			return
		}
		byName = map[string]*Package{}
		for i := range f.Packages {
			p := &f.Packages[i]
			if Normalize(p.Name) != p.Name {
				loadErr = fmt.Errorf("node-crypto-packages.yml: %q is not a normalised name", p.Name)
				return
			}
			if _, dup := byName[p.Name]; dup {
				loadErr = fmt.Errorf("node-crypto-packages.yml: %q is listed twice", p.Name)
				return
			}
			byName[p.Name] = p
			order = append(order, p.Name)
		}
	})
}

// Validate reports an error when the embedded file cannot be parsed.
func Validate() error { load(); return loadErr }

// Names returns the curated package names in file order.
func Names() []string { load(); return append([]string(nil), order...) }

// Normalize lower-cases and trims an npm package name. npm names are
// case-insensitive for legacy packages and lower case for new ones.
func Normalize(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// Lookup returns the curated entry for a package name.
func Lookup(name string) (*Package, bool) {
	load()
	p, ok := byName[Normalize(name)]
	return p, ok
}
