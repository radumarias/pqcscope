// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	cat "github.com/radumarias/pqcscope/internal/scan/java"
)

// Manifest checks (go.mod and Cargo.toml) are line-based and do not need a
// parser, so they are available with and without cgo.

// AnalyzeGoMod flags a go directive below 1.24 and `godebug tlsmlkem=0`.
// The go directive of the main module sets the GODEBUG defaults, so a module
// that says `go 1.22` keeps X25519MLKEM768 off by default in crypto/tls even
// when it is built with a newer toolchain.
func AnalyzeGoMod(path string, src []byte) []finding.Finding {
	lines := strings.Split(string(src), "\n")
	var out []finding.Finding
	inGodebug := false
	for i, raw := range lines {
		line := raw
		if j := strings.Index(line, "//"); j >= 0 {
			line = line[:j]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch {
		case f[0] == "godebug" && len(f) > 1 && f[1] == "(":
			inGodebug = true
			continue
		case inGodebug && f[0] == ")":
			inGodebug = false
			continue
		}
		godebug := ""
		if inGodebug {
			godebug = strings.Join(f, "")
		} else if f[0] == "godebug" && len(f) > 1 {
			godebug = strings.Join(f[1:], "")
		}
		if godebug != "" {
			if strings.HasPrefix(godebug, "tlsmlkem=0") {
				c := hybridOff("GODEBUG tlsmlkem=0", "godebug tlsmlkem=0 in go.mod switches off crypto/tls's default hybrid X25519MLKEM768 key exchange.")
				out = append(out, manifestFinding(path, lines, "go", "go-toolchain-pin", "Go module setting that disables hybrid PQ TLS", "go.mod godebug", "crypto/tls", c, i+1))
			}
			continue
		}
		if f[0] != "go" || len(f) < 2 {
			continue
		}
		major, minor, ok := goVersion(f[1])
		if !ok || major != 1 || minor >= 24 {
			continue
		}
		v := f[1]
		c := hybridOff("Go "+v+" module (no default X25519MLKEM768)",
			fmt.Sprintf("the go directive %s predates Go 1.24, and GODEBUG defaults follow the main module's go line, so crypto/tls does not offer hybrid X25519MLKEM768 by default even when built with a newer toolchain (tlsmlkem=0). Raise the go directive to 1.24 or later.", v))
		out = append(out, manifestFinding(path, lines, "go", "go-toolchain-pin", "go.mod go directive below 1.24 (no default hybrid PQ TLS)", "go.mod go directive", "crypto/tls", c, i+1))
	}
	return out
}

func goVersion(s string) (int, int, bool) {
	p := strings.Split(s, ".")
	if len(p) < 2 {
		return 0, 0, false
	}
	ma, err1 := strconv.Atoi(p[0])
	mi, err2 := strconv.Atoi(strings.TrimRightFunc(p[1], func(r rune) bool { return r < '0' || r > '9' }))
	return ma, mi, err1 == nil && err2 == nil
}

func hybridOff(alg, why string) cat.Class {
	c := cat.QuantumVulnerable(alg, "key-agree", cat.OIDFor("X25519"), "key-exchange", cat.RecKEM)
	c.Reason = "hybrid PQ key exchange disabled/omitted: " + why + " The classical X25519/P-256 key exchange that remains is classically secure, quantum-vulnerable (Shor) and exposed to harvest-now-decrypt-later; NIST IR 8547 deprecates it after 2030."
	return c
}

func manifestFinding(path string, lines []string, lang, rule, title, api, lib string, c cat.Class, line int) finding.Finding {
	col := 1
	if line-1 < len(lines) {
		col = len(lines[line-1]) - len(strings.TrimLeft(lines[line-1], " \t")) + 1
	}
	return cat.BuildFinding(cat.FindingSpec{
		Path: path, Lines: lines, Language: lang, Rule: rule, Title: title,
		API: api, Library: lib, Class: c, Line: line, Col: col,
	})
}

// AnalyzeCargo flags crypto crate dependencies in Cargo.toml (the curated
// list in internal/rules/crates, version-independent) and dependencies whose
// features select the ring backend, which has no hybrid PQ key-exchange group
// (iroh tls-ring, rustls ring with default features off, quinn rustls-ring,
// ...). Features may sit in inline tables, multi-line arrays,
// [dependencies.x] tables and [target.'cfg(..)'.dependencies].
func AnalyzeCargo(path string, src []byte) []finding.Finding {
	lines := strings.Split(string(src), "\n")
	var out []finding.Finding
	for _, d := range cargoDeps(string(src)) {
		if c, ok := cargoCrate(d.Package); ok {
			out = append(out, manifestFinding(path, lines, "rust", ruleCargoDependency, "Quantum-vulnerable or weak crypto crate dependency", "Cargo.toml dependency", d.Package, c, d.Line))
		}
		out = append(out, featureBackendFindings(path, lines, d)...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}
