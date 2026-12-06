// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package java

import (
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
)

// This file exposes the Java detector's classification catalog so that other
// detectors (the tree-sitter layer for Java, Go and Rust) share one set of
// tables, OIDs, verdicts and categories instead of duplicating them.

// Class is the classification of one algorithm use.
type Class = class

// Shared recommendations and notes.
const (
	RecKEM         = recKEM
	RecSig         = recSig
	RecCurve       = recCurve
	RecAES         = recAES
	RecSHA         = recSHA
	NoteChromeP256 = noteChromeP256
)

// Class constructors.
func QuantumVulnerable(alg, prim, oid, prio, rec string) Class {
	return quantumVulnerable(alg, prim, oid, prio, rec)
}
func ClassicalBroken(alg, prim, oid, quantum, why, rec string) Class {
	return classicalBroken(alg, prim, oid, quantum, why, rec)
}
func ClassicalWeak(alg, prim, oid, quantum, why, rec string) Class {
	return classicalWeak(alg, prim, oid, quantum, why, rec)
}
func Acceptable(alg, prim, oid, why string) Class { return acceptable(alg, prim, oid, why) }
func EscalateP256(c Class) Class                  { return escalateP256(c) }
func OIDFor(name string, fallbacks ...string) string {
	return oidFor(name, fallbacks...)
}

// The eleven catalog classifiers.
func ClassifyDigest(alg string) (Class, bool)       { return classifyDigest(alg) }
func ClassifySignature(alg string) (Class, bool)    { return classifySignature(alg) }
func ClassifyCipher(alg string) (Class, bool)       { return classifyCipher(alg) }
func ClassifyKeyAgreement(alg string) (Class, bool) { return classifyKeyAgreement(alg) }
func ClassifyAsymKey(alg string) (Class, bool)      { return classifyAsymKey(alg) }
func ClassifyMac(alg string) (Class, bool)          { return classifyMac(alg) }
func ClassifyKDF(alg string) (Class, bool)          { return classifyKDF(alg) }
func ClassifySymmetricName(alg string) (Class, bool) {
	return classifySymmetricName(alg)
}
func KeySizeClass(base Class, kind string, bits int) Class { return keySizeClass(base, kind, bits) }
func NormalizeCurve(s string) (string, bool)               { return normalizeCurve(s) }
func ClassifyCurve(name string) Class                      { return classifyCurve(name) }
func ClassifyJWT(name string) (Class, bool)                { return classifyJWT(name) }

// ClassifyForKind classifies the algorithm argument of a JCA getInstance call
// for receiver kind (see ReceiverKind). hidden is true for results that only
// become reportable once a key size is known (KeyGenerator "AES").
func ClassifyForKind(kind, alg string) (c Class, ok, hidden bool) { return classifyForKind(kind, alg) }

// ReceiverKind maps a JCA factory class name (MessageDigest, Cipher, ...) to
// its kind, and RuleForKind / RuleTitle give the rule ID and title used in
// findings.
func ReceiverKind(recv string) (string, bool) { k, ok := receivers[recv]; return k, ok }
func RuleForKind(kind string) string          { return ruleForKind[kind] }
func RuleTitle(rule string) string            { return ruleTitles[rule] }

// DigestConstant resolves commons-codec MessageDigestAlgorithms.* names.
func DigestConstant(path string) (string, bool) { v, ok := knownDigestConstants[path]; return v, ok }

// HardcodedKeys returns one classification per PEM/DER key found in a string
// literal value (the pemHeaderRe-based sniffer shared with the lexer path).
func HardcodedKeys(v string) []Class {
	var out []Class
	for _, kb := range keysInLiteral(v) {
		out = append(out, keyClass(kb))
	}
	return out
}

func classifyForKind(kind, alg string) (c class, got, hidden bool) {
	switch kind {
	case "digest":
		c, got = classifyDigest(alg)
	case "cipher":
		c, got = classifyCipher(alg)
	case "signature":
		c, got = classifySignature(alg)
	case "keyagree", "kem":
		c, got = classifyKeyAgreement(alg)
	case "asym", "kpg":
		c, got = classifyAsymKey(alg)
	case "mac":
		c, got = classifyMac(alg)
	case "skf":
		if c, got = classifyKDF(alg); !got {
			c, got = classifySymmetricName(alg)
		}
	case "keygen":
		if c, got = classifyMac(alg); !got {
			if c, got = classifySymmetricName(alg); !got && strings.EqualFold(alg, "AES") {
				c, got, hidden = acceptable("AES", "block-cipher", oidFor("AES"), "key size set by initialize()."), true, true
			}
		}
	}
	return c, got, hidden
}

// FindingSpec is everything needed to turn a Class into a finding.Finding.
type FindingSpec struct {
	Path     string
	Lines    []string // source lines, for the snippet
	Language string
	Rule     string
	Title    string
	API      string
	Library  string
	Class    Class
	Line     int
	Col      int
	Note     string
}

// BuildFinding renders a classification the same way for every detector:
// verdict, category, severity, citations, remediation and a snippet in which
// key material is masked.
func BuildFinding(s FindingSpec) finding.Finding {
	c := s.Class
	msg := c.Reason
	if s.Note != "" {
		msg += " " + s.Note
	}
	var citations []string
	if c.Category == CatQuantumVulnerable || c.Category == CatHardcodedKey {
		citations = []string{"ir8547-deprecated-after-2030", "eu-high-risk-2030", "dnsc-inventory"}
	}
	redact := c.Category == CatHardcodedKey || strings.HasSuffix(s.Rule, "hardcoded-key")
	return finding.Finding{
		RuleID:      s.Rule,
		Title:       s.Title,
		Message:     msg,
		Language:    s.Language,
		Library:     s.Library,
		File:        s.Path,
		Line:        s.Line,
		Column:      s.Col,
		Snippet:     snippetOf(s.Lines, s.Line, redact),
		Severity:    severityOf(c),
		Primitive:   c.Primitive,
		Quantum:     c.Quantum,
		Priority:    c.Priority,
		Citations:   citations,
		Remediation: remediation(c),
		OID:         c.OID,
		Algorithm:   c.Algorithm,
		API:         s.API,
		Verdict:     Verdict(c.Category),
		Category:    c.Category,
	}
}

// snippetOf returns the trimmed source line. For hardcoded key findings long
// base64/hex runs (longBlobRe) are masked so key material never reaches a report.
func snippetOf(lines []string, line int, redact bool) string {
	if line < 1 || line > len(lines) {
		return ""
	}
	s := strings.TrimSpace(lines[line-1])
	if redact {
		s = longBlobRe.ReplaceAllString(s, "[redacted]")
	}
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}
