// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"fmt"
	"sort"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/rules/crates"
	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

// Cargo.lock and Cargo.toml analysis driven by the curated YAML in
// internal/rules/crates. Everything here is plain Go (no tree-sitter), so it
// works with and without cgo.

const (
	ruleCargoDependency = "rust-cargo-dependency"
	ruleCargoRustlsRing = "rust-cargo-rustls-ring"
	ruleCargoTLSBackend = "rust-cargo-tls-backend"
	ruleLockfileCrypto  = "rust-lockfile-crypto"
)

var recAliases = map[string]string{
	"$KEM": cat.RecKEM, "$SIG": cat.RecSig, "$CURVE": cat.RecCurve, "$AES": cat.RecAES, "$SHA": cat.RecSHA,
}

// classOf turns a resolved curated crate into the shared classification. ok
// is false when the matching variant says to report nothing.
func classOf(r crates.Resolved, version, backend string) (cat.Class, bool) {
	rec := r.Recommendation
	if a, ok := recAliases[rec]; ok {
		rec = a
	}
	why := strings.NewReplacer("{version}", version, "{backend}", backend).Replace(r.Why)
	oid := cat.OIDFor(r.OID)
	quantum := r.Quantum
	if quantum == "" {
		quantum = "classical"
	}
	var c cat.Class
	switch r.Verdict {
	case crates.VerdictQuantumVulnerable:
		c = cat.QuantumVulnerable(r.Algorithm, r.Primitive, oid, r.Priority, rec)
		if why != "" {
			c.Reason += " " + why
		}
		if r.ChromeP256 {
			c = cat.EscalateP256(c)
		}
	case crates.VerdictClassicalBroken:
		c = cat.ClassicalBroken(r.Algorithm, r.Primitive, oid, quantum, why, rec)
	case crates.VerdictClassicalWeak:
		c = cat.ClassicalWeak(r.Algorithm, r.Primitive, oid, quantum, why, rec)
	case crates.VerdictHybridDisabled:
		c = hybridOff(r.Algorithm, why)
		if rec != "" {
			c.Rec = rec
		}
	default:
		return cat.Class{}, false
	}
	if r.Severity != "" {
		c.Severity = r.Severity
	}
	return c, true
}

// cargoCrate classifies a direct Cargo.toml dependency by crate name. Only
// curated crates marked `manifest: true` are reported, and version gates do
// not apply (a manifest has a version requirement, not the resolved version).
func cargoCrate(name string) (cat.Class, bool) {
	e, ok := crates.Lookup(name)
	if !ok || !e.Manifest || len(e.Variants) > 0 {
		return cat.Class{}, false
	}
	return classOf(e.Resolve("", nil), "", "")
}

// ---- Cargo.toml features ---------------------------------------------------

const recAwsLc = "the aws-lc-rs backend: hybrid X25519MLKEM768 (enable the crate's aws-lc-rs / tls-aws-lc-rs feature instead of ring)"

// featureBackendFindings reports dependencies whose features select the ring
// backend (see rust-tls-features.yml).
func featureBackendFindings(path string, lines []string, d cargoDep) []finding.Finding {
	var out []finding.Finding
	for _, f := range crates.FeaturesFor(d.Package) {
		how, ok := featureEnabled(f, d)
		if !ok {
			continue
		}
		rule := f.Rule
		if rule == "" {
			rule = ruleCargoTLSBackend
		}
		title := "TLS backend feature selects ring (no hybrid PQ key exchange)"
		if rule == ruleCargoRustlsRing {
			title = "rustls with the ring provider only (no hybrid PQ key exchange)"
		}
		alg := fmt.Sprintf("%s TLS on the %s backend (X25519, P-256, P-384)", d.Package, f.Backend)
		if rule == ruleCargoRustlsRing {
			alg = "rustls ring provider (X25519, P-256, P-384)"
		}
		c := hybridOff(alg, f.Why+" ring has no post-quantum key exchange.")
		c.Rec = recAwsLc
		if rule == ruleCargoRustlsRing {
			c.Rec = "hybrid X25519MLKEM768 via the rustls aws-lc-rs provider (enable the aws_lc_rs feature)"
		}
		how = strings.ToUpper(how[:1]) + how[1:]
		note := how + "."
		if d.Target != "" {
			note = fmt.Sprintf("%s (declared under target %s).", how, d.Target)
		}
		fd := cat.BuildFinding(cat.FindingSpec{
			Path: path, Lines: lines, Language: "rust", Rule: rule, Title: title,
			API: "Cargo.toml features", Library: d.Package, Class: c,
			Line: d.Line, Col: colOf(lines, d.Line), Note: note,
		})
		out = append(out, fd)
	}
	return out
}

func colOf(lines []string, line int) int {
	if line-1 < 0 || line-1 >= len(lines) {
		return 1
	}
	return len(lines[line-1]) - len(strings.TrimLeft(lines[line-1], " \t")) + 1
}

// featureEnabled decides whether a dependency enables the mapped backend and
// says how.
func featureEnabled(f crates.Feature, d cargoDep) (string, bool) {
	if d.hasFeature(f.Unless...) {
		return "", false
	}
	if f.RequiresDefaultOff && !d.DefaultOff {
		return "", false
	}
	for _, name := range f.Features {
		if d.hasFeature(name) {
			return fmt.Sprintf("feature %q is enabled on the %s dependency", name, d.Package), true
		}
	}
	if f.ViaDefault && !d.DefaultOff && !d.Workspace {
		min, ok1 := crates.ParseVersion(f.ViaDefaultMin)
		got, ok2 := crates.ParseVersion(firstVersion(d.Version))
		if ok1 && ok2 && got.Compare(min) >= 0 {
			return fmt.Sprintf("the %s dependency uses default features, which include %q (checked for %s %s and later)", d.Package, f.Features[0], d.Package, f.ViaDefaultMin), true
		}
	}
	return "", false
}

// firstVersion extracts the first version number of a requirement such as
// "^1.1.0", ">=1.2, <2" or "~0.11".
func firstVersion(req string) string {
	req = strings.TrimSpace(req)
	i := strings.IndexAny(req, "0123456789")
	if i < 0 {
		return ""
	}
	req = req[i:]
	if j := strings.IndexAny(req, ", "); j >= 0 {
		req = req[:j]
	}
	return req
}

// NoteRingResolution appends, to every ring-backend feature finding, whether
// the Cargo.lock resolves a ring package. lock is the lockfile body, or nil
// when none was found.
func NoteRingResolution(fs []finding.Finding, lock []byte) []finding.Finding {
	var note string
	if lock == nil {
		note = "No Cargo.lock was found next to or above this manifest, so whether ring resolves was not checked."
	} else {
		var vers []string
		for _, p := range parseCargoLock(string(lock)) {
			if p.Name == "ring" {
				vers = append(vers, p.Version)
			}
		}
		if len(vers) > 0 {
			note = "Cargo.lock confirms that ring " + strings.Join(vers, ", ") + " resolves in this workspace."
		} else {
			note = "Cargo.lock has no ring package, so this feature is not active in the resolved dependency graph."
		}
	}
	out := make([]finding.Finding, len(fs))
	copy(out, fs)
	for i := range out {
		if out[i].RuleID == ruleCargoTLSBackend || out[i].RuleID == ruleCargoRustlsRing {
			out[i].Message += " " + note
		}
	}
	return out
}

// ---- Cargo.lock --------------------------------------------------------------

type lockPkg struct {
	Name, Version, Source string
	Deps                  []string
	Line                  int // line of the `name = ...` entry
}

func parseCargoLock(src string) []lockPkg {
	var out []lockPkg
	for _, t := range parseTOML(src) {
		if !t.IsArray || len(t.Name) != 1 || t.Name[0] != "package" {
			continue
		}
		p := lockPkg{Line: t.Line}
		for _, e := range t.Entries {
			if len(e.Key) != 1 {
				continue
			}
			switch e.Key[0] {
			case "name":
				p.Name, _ = asString(e.Value)
				p.Line = e.Line
			case "version":
				p.Version, _ = asString(e.Value)
			case "source":
				p.Source, _ = asString(e.Value)
			case "dependencies":
				p.Deps = asStrings(e.Value)
			}
		}
		if p.Name != "" {
			out = append(out, p)
		}
	}
	return out
}

// LockHit is a Cargo.lock finding with what the scan layer needs to merge it
// with the Cargo.toml findings.
type LockHit struct {
	Finding finding.Finding
	Crate   string
	Direct  bool // a workspace crate depends on it directly
}

// AnalyzeCargoLock matches the packages of a Cargo.lock against the curated
// crate list (rust-crypto-crates.yml), applies the version gates, and reports
// one finding per matched crate and version at the package's line, with the
// shortest dependency path from a workspace (source-less) crate.
func AnalyzeCargoLock(path string, src []byte) []LockHit {
	text := string(src)
	lines := strings.Split(text, "\n")
	pkgs := parseCargoLock(text)
	if len(pkgs) == 0 {
		return nil
	}
	adj, depNames := lockGraph(pkgs)
	dist := lockBFS(pkgs, adj)
	preds := lockPreds(adj)
	var out []LockHit
	for i, p := range pkgs {
		if p.Source == "" {
			continue // a workspace or path crate, not a dependency
		}
		e, ok := crates.Lookup(p.Name)
		if !ok || e.ManifestOnly {
			continue
		}
		backend := lockBackend(e, depNames[i])
		r := e.Resolve(p.Version, depNames[i])
		c, ok := classOf(r, p.Version, backend)
		if !ok {
			continue
		}
		var note string
		direct := false
		switch {
		case dist[i] < 0:
			note = fmt.Sprintf("Cargo.lock: %s %s, not reachable from a workspace crate.", p.Name, p.Version)
		default:
			chain := lockChain(pkgs, preds, dist, i)
			direct = len(chain) == 2
			if direct {
				note = fmt.Sprintf("Cargo.lock: %s %s, direct dependency of %s.", p.Name, p.Version, chain[0])
			} else {
				note = fmt.Sprintf("Cargo.lock: %s %s, transitive via %s.", p.Name, p.Version, strings.Join(chain, " → "))
			}
		}
		if backend != "" && !strings.Contains(r.Why, "{backend}") {
			note += " Backend: " + backend + "."
		}
		f := cat.BuildFinding(cat.FindingSpec{
			Path: path, Lines: lines, Language: "rust", Rule: ruleLockfileCrypto,
			Title: "Crypto crate in Cargo.lock (quantum-vulnerable, weak or no hybrid PQ)",
			API:   "Cargo.lock package", Library: p.Name, Class: c,
			Line: p.Line, Col: 1, Note: note,
		})
		out = append(out, LockHit{Finding: f, Crate: p.Name, Direct: direct})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Finding.Line < out[j].Finding.Line })
	return out
}

// lockBackend names the crypto provider a crate resolves to, when the curated
// entry lists provider crates and the package's dependencies reveal it.
func lockBackend(e *crates.Crate, deps map[string]bool) string {
	if len(e.Providers) == 0 {
		return ""
	}
	var have []string
	for _, p := range e.Providers {
		if deps[p] {
			have = append(have, p)
		}
	}
	if len(have) == 0 {
		return "unknown"
	}
	return strings.Join(have, " + ")
}

// lockGraph resolves every dependency string of every package to a package
// index. A dependency is "name", "name version" or "name version (source)".
func lockGraph(pkgs []lockPkg) (adj [][]int, depNames []map[string]bool) {
	byName := map[string][]int{}
	for i, p := range pkgs {
		byName[p.Name] = append(byName[p.Name], i)
	}
	adj = make([][]int, len(pkgs))
	depNames = make([]map[string]bool, len(pkgs))
	for i, p := range pkgs {
		depNames[i] = map[string]bool{}
		for _, d := range p.Deps {
			f := strings.Fields(d)
			if len(f) == 0 {
				continue
			}
			name := f[0]
			depNames[i][name] = true
			cands := byName[name]
			pick := -1
			for _, c := range cands {
				if len(f) >= 2 && pkgs[c].Version != f[1] {
					continue
				}
				if len(f) >= 3 && !strings.Contains(f[2], pkgs[c].Source) {
					continue
				}
				pick = c
				break
			}
			if pick < 0 && len(cands) == 1 {
				pick = cands[0]
			}
			if pick >= 0 {
				adj[i] = append(adj[i], pick)
			}
		}
	}
	return adj, depNames
}

// lockBFS returns the length of the shortest path from any source-less
// package to every package, or -1 when a package is unreachable.
func lockBFS(pkgs []lockPkg, adj [][]int) (dist []int) {
	dist = make([]int, len(pkgs))
	var queue []int
	for i := range pkgs {
		dist[i] = -1
		if pkgs[i].Source == "" {
			dist[i] = 0
			queue = append(queue, i)
		}
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		for _, v := range adj[u] {
			if dist[v] < 0 {
				dist[v] = dist[u] + 1
				queue = append(queue, v)
			}
		}
	}
	return dist
}

// lockPreds inverts the dependency graph: preds[v] lists the packages that
// depend on v.
func lockPreds(adj [][]int) [][]int {
	preds := make([][]int, len(adj))
	for u, vs := range adj {
		for _, v := range vs {
			preds[v] = append(preds[v], u)
		}
	}
	return preds
}

// lockChain renders the shortest path to package i, root first. Among equally
// short paths it prefers the one that runs through other curated crypto
// crates (iroh → rustls → ring over iroh → noq-proto → ring), which is the
// more informative explanation of why the crate is there.
func lockChain(pkgs []lockPkg, preds [][]int, dist []int, i int) []string {
	var rev []string
	for j := i; j >= 0; {
		rev = append(rev, pkgs[j].Name)
		if dist[j] == 0 {
			break
		}
		best := -1
		for _, u := range preds[j] {
			if dist[u] != dist[j]-1 {
				continue
			}
			if best < 0 {
				best = u
				continue
			}
			_, curBest := crates.Lookup(pkgs[best].Name)
			_, curU := crates.Lookup(pkgs[u].Name)
			if curU && !curBest {
				best = u
			}
		}
		j = best
	}
	for l, r := 0, len(rev)-1; l < r; l, r = l+1, r-1 {
		rev[l], rev[r] = rev[r], rev[l]
	}
	return rev
}
