// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package pypi holds the curated Python crypto-package list
// (python-crypto-packages.yml) used for requirements*.txt, Pipfile.lock,
// poetry.lock, uv.lock and pyproject.toml entries. The file is embedded in the binary. Turning an entry
// into a finding is done by the Python lockfile detector.
package pypi

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope/internal/rules/crates"
)

//go:embed python-crypto-packages.yml
var data []byte

// Verdicts used by the YAML file.
const (
	VerdictQuantumVulnerable = "quantum-vulnerable"
	VerdictClassicalBroken   = "classical-broken"
	VerdictClassicalWeak     = "classical-weak"
	VerdictAcceptable        = "acceptable"
)

// Package is one curated package. The first matching variant overrides the
// non-empty fields it sets.
type Package struct {
	Name           string    `yaml:"name"`
	Algorithm      string    `yaml:"algorithm"`
	Primitive      string    `yaml:"primitive"`
	OID            string    `yaml:"oid"`
	Verdict        string    `yaml:"verdict"`
	Inventory      bool      `yaml:"inventory"`
	Priority       string    `yaml:"priority"`
	Severity       string    `yaml:"severity"`
	Why            string    `yaml:"why"`
	Recommendation string    `yaml:"recommendation"`
	RequiresAny    []string  `yaml:"requires-any"`
	Extras         []string  `yaml:"extras"`
	Source         string    `yaml:"source"`
	Variants       []Variant `yaml:"variants"`
}

// Variant is a version gate.
type Variant struct {
	Versions string `yaml:"versions"`
	Verdict  string `yaml:"verdict"`
	Severity string `yaml:"severity"`
	Why      string `yaml:"why"`
}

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
			loadErr = fmt.Errorf("python-crypto-packages.yml: %w", err)
			return
		}
		byName = map[string]*Package{}
		for i := range f.Packages {
			p := &f.Packages[i]
			if Normalize(p.Name) != p.Name {
				loadErr = fmt.Errorf("python-crypto-packages.yml: %q is not a normalised name", p.Name)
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

var sepRe = regexp.MustCompile(`[-_.]+`)

// Normalize applies PEP 503 name normalisation.
func Normalize(name string) string {
	return sepRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// Lookup returns the curated entry for a (not necessarily normalised) name.
func Lookup(name string) (*Package, bool) {
	load()
	p, ok := byName[Normalize(name)]
	return p, ok
}

var releaseRe = regexp.MustCompile(`^(?:\d+!)?(\d+(?:\.\d+)*)`)

// Release returns the numeric release segment of a PEP 440 version
// ("2.0.0rc1" -> "2.0.0", "1!3.2" -> "3.2"), or "" when there is none.
func Release(v string) string {
	m := releaseRe.FindStringSubmatch(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "v")))
	if m == nil {
		return ""
	}
	return m[1]
}

// Resolve applies the first matching variant for an installed version ("" when
// unknown, which matches only ungated variants).
func (p *Package) Resolve(version string) Package {
	r := *p
	rel := Release(version)
	for _, v := range p.Variants {
		if strings.TrimSpace(v.Versions) != "" && (rel == "" || !crates.VersionMatches(v.Versions, rel)) {
			continue
		}
		if v.Verdict != "" {
			r.Verdict = v.Verdict
		}
		if v.Severity != "" {
			r.Severity = v.Severity
		}
		if v.Why != "" {
			r.Why = v.Why
		}
		break
	}
	return r
}
