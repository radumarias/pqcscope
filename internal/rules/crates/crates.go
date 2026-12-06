// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package crates holds the curated Rust crypto-crate data: which crates in a
// Cargo.lock or Cargo.toml carry quantum-vulnerable or weak cryptography
// (rust-crypto-crates.yml), and which crate features select the ring
// crypto backend (rust-tls-features.yml). Both files are embedded in the
// binary. The package only loads and queries the data; turning an entry into
// a finding is done by the Rust manifest detector.
package crates

import (
	"embed"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

//go:embed rust-crypto-crates.yml rust-tls-features.yml
var fsys embed.FS

// Verdicts used by the YAML files.
const (
	VerdictQuantumVulnerable = "quantum-vulnerable"
	VerdictClassicalBroken   = "classical-broken"
	VerdictClassicalWeak     = "classical-weak"
	VerdictHybridDisabled    = "hybrid-disabled"
	VerdictNone              = "none" // variant only: nothing to report
)

// Crate is one curated crate. Top-level fields are the defaults; the first
// matching variant overrides the non-empty fields it sets.
type Crate struct {
	Name           string    `yaml:"name"`
	Algorithm      string    `yaml:"algorithm"`
	Primitive      string    `yaml:"primitive"`
	OID            string    `yaml:"oid"`
	Verdict        string    `yaml:"verdict"`
	Priority       string    `yaml:"priority"`
	Quantum        string    `yaml:"quantum"`
	Severity       string    `yaml:"severity"`
	Why            string    `yaml:"why"`
	Recommendation string    `yaml:"recommendation"`
	ChromeP256     bool      `yaml:"chrome-p256"`
	Manifest       bool      `yaml:"manifest"`      // also report a direct Cargo.toml dependency
	ManifestOnly   bool      `yaml:"manifest-only"` // never report from Cargo.lock
	Providers      []string  `yaml:"provider-crates"`
	Variants       []Variant `yaml:"variants"`
}

// Variant is a version gate (and optionally a dependency condition read from
// the lockfile) that overrides parts of a Crate.
type Variant struct {
	Versions       string   `yaml:"versions"` // e.g. "<0.23.27", ">=0.23.27", ">=1.0.0 <2.0.0"
	WithDeps       []string `yaml:"with-deps"`
	WithoutDeps    []string `yaml:"without-deps"`
	Algorithm      string   `yaml:"algorithm"`
	Verdict        string   `yaml:"verdict"`
	Severity       string   `yaml:"severity"`
	Why            string   `yaml:"why"`
	Recommendation string   `yaml:"recommendation"`
}

// Feature maps a crate feature (or the crate's default feature set) to a
// crypto backend.
type Feature struct {
	Crate    string   `yaml:"crate"`
	Features []string `yaml:"features"` // any of these enables the backend
	// RequiresDefaultOff: only when default-features = false (the crate's
	// default backend is aws-lc-rs, so ring alone means ring only).
	RequiresDefaultOff bool `yaml:"requires-default-off"`
	// Unless: features that add an alternative backend and cancel the finding.
	Unless []string `yaml:"unless"`
	// ViaDefault: the crate's default features already include the backend.
	ViaDefault bool `yaml:"via-default"`
	// ViaDefaultMin is the first crate version for which ViaDefault was verified.
	ViaDefaultMin string `yaml:"via-default-min"`
	Backend       string `yaml:"backend"`
	Rule          string `yaml:"rule"`
	Why           string `yaml:"why"`
	Source        string `yaml:"source"`
}

// Resolved is a Crate with the matching variant applied.
type Resolved struct {
	Crate
	Matched bool // a variant matched
}

type crateFile struct {
	Crates []Crate `yaml:"crates"`
}

type featureFile struct {
	Features []Feature `yaml:"features"`
}

var (
	once     sync.Once
	byName   map[string]*Crate
	order    []string
	features []Feature
	loadErr  error
)

func load() {
	once.Do(func() {
		var cf crateFile
		b, err := fsys.ReadFile("rust-crypto-crates.yml")
		if err != nil {
			loadErr = err
			return
		}
		if err := yaml.Unmarshal(b, &cf); err != nil {
			loadErr = fmt.Errorf("rust-crypto-crates.yml: %w", err)
			return
		}
		byName = map[string]*Crate{}
		for i := range cf.Crates {
			c := &cf.Crates[i]
			byName[c.Name] = c
			order = append(order, c.Name)
		}
		var ff featureFile
		b, err = fsys.ReadFile("rust-tls-features.yml")
		if err != nil {
			loadErr = err
			return
		}
		if err := yaml.Unmarshal(b, &ff); err != nil {
			loadErr = fmt.Errorf("rust-tls-features.yml: %w", err)
			return
		}
		features = ff.Features
	})
}

// Validate reports an error when the embedded files cannot be parsed.
func Validate() error { load(); return loadErr }

// Names returns the curated crate names in file order.
func Names() []string { load(); return append([]string(nil), order...) }

// Lookup returns the curated entry for a crate name. Cargo treats - and _ as
// the same character in crate names, so both spellings match.
func Lookup(name string) (*Crate, bool) {
	load()
	if c, ok := byName[name]; ok {
		return c, true
	}
	if c, ok := byName[strings.ReplaceAll(name, "_", "-")]; ok {
		return c, true
	}
	return nil, false
}

// Features returns the feature-to-backend map.
func Features() []Feature { load(); return features }

// FeaturesFor returns the feature mappings for a crate.
func FeaturesFor(crate string) []Feature {
	load()
	crate = strings.ReplaceAll(crate, "_", "-")
	var out []Feature
	for _, f := range features {
		if f.Crate == crate {
			out = append(out, f)
		}
	}
	return out
}

// Resolve applies the first matching variant of c for a package version and
// the names of the package's dependencies (from Cargo.lock). An empty version
// matches only variants without a version gate. The result's Verdict is
// VerdictNone when the matching variant says nothing should be reported.
func (c *Crate) Resolve(version string, deps map[string]bool) Resolved {
	r := Resolved{Crate: *c}
	for _, v := range c.Variants {
		if !versionMatches(v.Versions, version) {
			continue
		}
		ok := true
		for _, d := range v.WithDeps {
			if !deps[d] {
				ok = false
			}
		}
		for _, d := range v.WithoutDeps {
			if deps[d] {
				ok = false
			}
		}
		if !ok {
			continue
		}
		r.Matched = true
		if v.Algorithm != "" {
			r.Algorithm = v.Algorithm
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
		if v.Recommendation != "" {
			r.Recommendation = v.Recommendation
		}
		break
	}
	return r
}

// Version is a parsed major.minor.patch.
type Version struct{ Major, Minor, Patch int }

// ParseVersion reads the leading major.minor.patch of s ("0.23.44",
// "1.2", "0.23.44-rc.1+build"). Missing parts are zero.
func ParseVersion(s string) (Version, bool) {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "v"))
	if i := strings.IndexAny(s, "-+ "); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return Version{}, false
	}
	parts := strings.Split(s, ".")
	var n [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		x, err := strconv.Atoi(parts[i])
		if err != nil {
			return Version{}, false
		}
		n[i] = x
	}
	return Version{n[0], n[1], n[2]}, true
}

// Compare returns -1, 0 or 1.
func (a Version) Compare(b Version) int {
	for _, p := range [][2]int{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if p[0] < p[1] {
			return -1
		}
		if p[0] > p[1] {
			return 1
		}
	}
	return 0
}

// versionMatches evaluates a space-separated list of comparators (<, <=, >,
// >=, =) against version. An empty gate always matches; a non-empty gate
// never matches an unparsable version.
func versionMatches(gate, version string) bool {
	gate = strings.TrimSpace(gate)
	if gate == "" {
		return true
	}
	v, ok := ParseVersion(version)
	if !ok {
		return false
	}
	for _, cmp := range strings.Fields(gate) {
		op := ""
		for _, o := range []string{">=", "<=", "<", ">", "="} {
			if strings.HasPrefix(cmp, o) {
				op = o
				break
			}
		}
		if op == "" {
			return false
		}
		w, ok := ParseVersion(strings.TrimPrefix(cmp, op))
		if !ok {
			return false
		}
		c := v.Compare(w)
		pass := false
		switch op {
		case ">=":
			pass = c >= 0
		case "<=":
			pass = c <= 0
		case "<":
			pass = c < 0
		case ">":
			pass = c > 0
		case "=":
			pass = c == 0
		}
		if !pass {
			return false
		}
	}
	return true
}

// VersionMatches is the exported form of the gate evaluator.
func VersionMatches(gate, version string) bool { return versionMatches(gate, version) }
