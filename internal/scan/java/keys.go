// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package java

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
)

var pemHeaderRe = regexp.MustCompile(`-----BEGIN ((?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?)(PRIVATE|PUBLIC) KEY-----`)

// DER fragments of the AlgorithmIdentifier OIDs we recognise.
var (
	derRSA     = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}
	derEC      = []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01}
	derDSA     = []byte{0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01}
	derEd25519 = []byte{0x06, 0x03, 0x2b, 0x65, 0x70}
	derX25519  = []byte{0x06, 0x03, 0x2b, 0x65, 0x6e}
)

// keyBlob is what we learned about a key literal.
type keyBlob struct {
	Algorithm string // RSA, EC, DSA, Ed25519, X25519, or "" if unknown
	Private   bool
}

// decodeBase64 accepts standard and URL-safe base64 with embedded whitespace
// and literal "\n" sequences.
func decodeBase64(s string) ([]byte, bool) {
	s = strings.ReplaceAll(s, `\n`, "")
	s = strings.Join(strings.Fields(s), "")
	if s == "" {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, true
		}
	}
	return nil, false
}

// sniffDER inspects a DER-encoded key (X.509 SubjectPublicKeyInfo, PKCS#8,
// PKCS#1 RSA private key, or SEC1 EC private key).
func sniffDER(b []byte) (keyBlob, bool) {
	if len(b) < 16 || b[0] != 0x30 {
		return keyBlob{}, false
	}
	hdr := 2
	if b[1] >= 0x80 {
		hdr = 2 + int(b[1]&0x7f)
	}
	if hdr+4 > len(b) {
		return keyBlob{}, false
	}
	var kb keyBlob
	switch {
	case b[hdr] == 0x30: // SubjectPublicKeyInfo: AlgorithmIdentifier first
		kb.Private = false
	case b[hdr] == 0x02 && b[hdr+1] == 0x01 && b[hdr+2] == 0x00 && b[hdr+3] == 0x30: // PKCS#8
		kb.Private = true
	case b[hdr] == 0x02 && b[hdr+1] == 0x01 && b[hdr+2] == 0x00 && b[hdr+3] == 0x02: // PKCS#1 RSA private
		return keyBlob{Algorithm: "RSA", Private: true}, true
	case b[hdr] == 0x02 && b[hdr+1] == 0x01 && b[hdr+2] == 0x01 && b[hdr+3] == 0x04: // SEC1 EC private
		return keyBlob{Algorithm: "EC", Private: true}, true
	default:
		return keyBlob{}, false
	}
	head := b
	if len(head) > 64 {
		head = head[:64]
	}
	switch {
	case bytes.Contains(head, derRSA):
		kb.Algorithm = "RSA"
	case bytes.Contains(head, derEC):
		kb.Algorithm = "EC"
	case bytes.Contains(head, derDSA):
		kb.Algorithm = "DSA"
	case bytes.Contains(head, derEd25519):
		kb.Algorithm = "Ed25519"
	case bytes.Contains(head, derX25519):
		kb.Algorithm = "X25519"
	default:
		return keyBlob{}, false
	}
	return kb, true
}

func isBase64Text(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case isAlnum(c), c == '+', c == '/', c == '=', c == '-', c == '_', c == '\n', c == '\r', c == ' ':
		default:
			return false
		}
	}
	return true
}

// keysInLiteral returns every hardcoded key found in one string literal value.
func keysInLiteral(v string) []keyBlob {
	var out []keyBlob
	locs := pemHeaderRe.FindAllStringSubmatchIndex(v, -1)
	for _, loc := range locs {
		prefix := strings.TrimSpace(v[loc[2]:loc[3]])
		private := v[loc[4]:loc[5]] == "PRIVATE"
		body := v[loc[1]:]
		if end := strings.Index(body, "-----END"); end >= 0 {
			body = body[:end]
		}
		kb := keyBlob{Private: private}
		switch prefix {
		case "RSA":
			kb.Algorithm = "RSA"
		case "EC":
			kb.Algorithm = "EC"
		case "DSA":
			kb.Algorithm = "DSA"
		default:
			if raw, ok := decodeBase64(body); ok {
				if d, ok := sniffDER(raw); ok {
					kb.Algorithm = d.Algorithm
				} else if bytes.Contains(raw, []byte("ssh-rsa")) {
					kb.Algorithm = "RSA"
				} else if bytes.Contains(raw, []byte("ecdsa-sha2")) {
					kb.Algorithm = "EC"
				} else if bytes.Contains(raw, []byte("ssh-ed25519")) {
					kb.Algorithm = "Ed25519"
				}
			}
		}
		out = append(out, kb)
	}
	if len(locs) > 0 {
		return out
	}
	trim := strings.TrimSpace(v)
	if len(trim) >= 100 && isBase64Text(trim) {
		if raw, ok := decodeBase64(trim); ok {
			if kb, ok := sniffDER(raw); ok && kb.Algorithm != "" {
				out = append(out, kb)
			}
		}
	}
	return out
}

// keyClass classifies a hardcoded key.
func keyClass(kb keyBlob) class {
	alg := kb.Algorithm
	resolved := alg != ""
	if !resolved {
		alg = "RSA/EC (algorithm not resolved)"
	}
	oid := oidFor(strings.ToUpper(alg), "RSA")
	if kb.Private {
		return class{
			Algorithm: alg, Primitive: "pke", OID: oid, Category: CatHardcodedKey,
			Quantum: "vulnerable", Priority: "hndl",
			Rec: "hybrid X25519MLKEM768 / ML-KEM-768 and ML-DSA-65",
			Reason: fmt.Sprintf("Hardcoded %s private key in source: the secret is exposed to everyone with repository access, and %s is classically secure but quantum-vulnerable (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035. Remove and rotate the key.",
				alg, alg),
		}
	}
	prim := "pke"
	prio := "signatures"
	if alg == "EC" || alg == "DSA" || alg == "Ed25519" {
		prim = "signature"
	}
	if alg == "X25519" {
		prim, prio = "key-agree", "key-exchange"
	}
	c := quantumVulnerable(alg, prim, oid, prio, recCurve)
	c.Reason = "Hardcoded " + alg + " public key: " + c.Reason
	return c
}

// estimateModulusBits estimates the bit length of a BigInteger string literal.
func estimateModulusBits(lit string, hex bool) int {
	lit = strings.TrimSpace(lit)
	if hex {
		lit = strings.TrimLeft(lit, "0")
		if lit == "" {
			return 0
		}
		first := lit[0]
		v := 0
		switch {
		case first >= '0' && first <= '9':
			v = int(first - '0')
		case first >= 'a' && first <= 'f':
			v = int(first-'a') + 10
		case first >= 'A' && first <= 'F':
			v = int(first-'A') + 10
		}
		top := 0
		for v > 0 {
			top++
			v >>= 1
		}
		return (len(lit)-1)*4 + top
	}
	return int(float64(len(lit)) * 3.3219) // approximate
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHexText(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
