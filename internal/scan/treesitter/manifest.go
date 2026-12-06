// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package treesitter

import (
	"fmt"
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

// cargoCrates maps quantum-vulnerable or weak crates to a classification.
func cargoCrate(name string) (cat.Class, bool) {
	switch name {
	case "rsa":
		return cat.ClassifyAsymKey("RSA")
	case "p256":
		return cat.ClassifyCurve("P-256"), true
	case "p384":
		return cat.ClassifyCurve("P-384"), true
	case "p521":
		return cat.ClassifyCurve("P-521"), true
	case "k256":
		return cat.ClassifyCurve("secp256k1"), true
	case "ecdsa":
		return cat.ClassifySignature("ECDSA")
	case "ed25519-dalek", "ed25519":
		return cat.ClassifySignature("Ed25519")
	case "x25519-dalek":
		return cat.ClassifyCurve("X25519"), true
	case "dsa":
		return cat.ClassifyAsymKey("DSA")
	case "sha1", "sha-1", "sha1_smol":
		return cat.ClassifyDigest("SHA-1")
	case "md-5", "md5":
		return cat.ClassifyDigest("MD5")
	case "md4":
		return cat.ClassifyDigest("MD4")
	case "des":
		return cat.ClassifyCipher("DES")
	case "rc4":
		return cat.ClassifyCipher("RC4")
	}
	return cat.Class{}, false
}

// AnalyzeCargo flags crypto crate dependencies in Cargo.toml and a rustls
// dependency that selects the ring provider without aws-lc-rs (ring offers no
// hybrid PQ key-exchange group).
func AnalyzeCargo(path string, src []byte) []finding.Finding {
	lines := strings.Split(string(src), "\n")
	var out []finding.Finding
	inDeps := false
	tableCrate := "" // [dependencies.foo]
	tableLine := 0
	tableBody := ""
	flushTable := func() {
		if tableCrate == "rustls" {
			if c, ok := rustlsRing(tableBody); ok {
				out = append(out, manifestFinding(path, lines, "rust", "rust-cargo-rustls-ring", "rustls with the ring provider only (no hybrid PQ key exchange)", "Cargo.toml rustls features", "rustls", c, tableLine))
			}
		}
		tableCrate, tableBody = "", ""
	}
	for i, raw := range lines {
		line := raw
		if j := strings.Index(line, "#"); j >= 0 && !strings.Contains(line[:j], `"`) {
			line = line[:j]
		} else if j >= 0 {
			// keep quoted '#'; strip a trailing comment after the last quote
			if k := strings.LastIndex(line, `"`); k >= 0 {
				if h := strings.Index(line[k:], "#"); h >= 0 {
					line = line[:k+h]
				}
			}
		}
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "[") {
			flushTable()
			sec := strings.Trim(t, "[] ")
			inDeps = false
			switch {
			case sec == "dependencies" || sec == "dev-dependencies" || sec == "build-dependencies" ||
				strings.HasSuffix(sec, ".dependencies") || strings.HasSuffix(sec, ".dev-dependencies") ||
				sec == "workspace.dependencies":
				inDeps = true
			default:
				for _, p := range []string{"dependencies.", "dev-dependencies.", "workspace.dependencies.", "build-dependencies."} {
					if strings.HasPrefix(sec, p) || strings.Contains(sec, "."+p) {
						tableCrate = sec[strings.LastIndex(sec, ".")+1:]
						tableLine = i + 1
						if c, ok := cargoCrate(tableCrate); ok {
							out = append(out, manifestFinding(path, lines, "rust", "rust-cargo-dependency", "Quantum-vulnerable or weak crypto crate dependency", "Cargo.toml dependency", tableCrate, c, i+1))
						}
					}
				}
			}
			continue
		}
		if tableCrate != "" {
			tableBody += t + "\n"
			continue
		}
		if !inDeps {
			continue
		}
		eq := strings.Index(t, "=")
		if eq <= 0 {
			continue
		}
		name := strings.Trim(strings.TrimSpace(t[:eq]), `"`)
		val := strings.TrimSpace(t[eq+1:])
		if strings.Contains(val, "package") {
			if k := strings.Index(val, "package"); k >= 0 {
				rest := val[k+len("package"):]
				if q := strings.Index(rest, `"`); q >= 0 {
					if q2 := strings.Index(rest[q+1:], `"`); q2 >= 0 {
						name = rest[q+1 : q+1+q2]
					}
				}
			}
		}
		if name == "rustls" {
			if c, ok := rustlsRing(val); ok {
				out = append(out, manifestFinding(path, lines, "rust", "rust-cargo-rustls-ring", "rustls with the ring provider only (no hybrid PQ key exchange)", "Cargo.toml rustls features", "rustls", c, i+1))
			}
			continue
		}
		if c, ok := cargoCrate(name); ok {
			out = append(out, manifestFinding(path, lines, "rust", "rust-cargo-dependency", "Quantum-vulnerable or weak crypto crate dependency", "Cargo.toml dependency", name, c, i+1))
		}
	}
	flushTable()
	return out
}

// rustlsRing reports a rustls dependency that enables "ring" and turns the
// default features (aws-lc-rs) off without re-enabling aws-lc-rs.
func rustlsRing(spec string) (cat.Class, bool) {
	s := strings.ReplaceAll(spec, " ", "")
	if !strings.Contains(s, `"ring"`) {
		return cat.Class{}, false
	}
	if !strings.Contains(s, "default-features=false") && !strings.Contains(s, "default_features=false") {
		return cat.Class{}, false
	}
	for _, aws := range []string{`"aws_lc_rs"`, `"aws-lc-rs"`, `"prefer-post-quantum"`, `"fips"`} {
		if strings.Contains(s, aws) {
			return cat.Class{}, false
		}
	}
	c := hybridOff("rustls ring provider (X25519, P-256, P-384)", "rustls is built with only the ring crypto provider (default features off), which offers only classical key-exchange groups; hybrid X25519MLKEM768 needs the aws-lc-rs provider.")
	c.Rec = "hybrid X25519MLKEM768 via the rustls aws-lc-rs provider (enable the aws_lc_rs feature)"
	return c, true
}
