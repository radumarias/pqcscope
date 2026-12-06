// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package java is pqcscope's rule-based Java crypto-risk detector. It
// tokenises source with a pure-Go, comment- and string-aware lexer (no cgo,
// no LLM) and recognises JCA/JCE usage, EC curves, and hardcoded key material.
//
// Calls are matched on tokens, not on lines, so multi-line calls, calls that
// are never assigned to a variable, and algorithm names held in constants of
// the same file are all handled.
//
// The test fixtures follow the IBM CBOMkit / sonar-cryptography Java sample
// patterns used in the week-1 scanner comparison.
package java

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
)

// Language is the language name used in findings.
const Language = "java"

// receivers maps a JCA factory class to its kind.
var receivers = map[string]string{
	"MessageDigest":               "digest",
	"Cipher":                      "cipher",
	"Signature":                   "signature",
	"KeyAgreement":                "keyagree",
	"KEM":                         "kem",
	"KeyFactory":                  "asym",
	"KeyPairGenerator":            "kpg",
	"AlgorithmParameterGenerator": "asym",
	"AlgorithmParameters":         "asym",
	"KeyGenerator":                "keygen",
	"Mac":                         "mac",
	"SecretKeyFactory":            "skf",
}

var ruleForKind = map[string]string{
	"digest": "java-jca-digest", "cipher": "java-jca-cipher", "signature": "java-jca-signature",
	"keyagree": "java-jca-key-agreement", "kem": "java-jca-kem", "asym": "java-jca-key-factory",
	"kpg": "java-jca-key-pair", "keygen": "java-jca-key-generator", "mac": "java-jca-mac", "skf": "java-jca-kdf",
}

var ruleTitles = map[string]string{
	"java-jca-digest":        "Java MessageDigest algorithm",
	"java-jca-cipher":        "Java Cipher transformation",
	"java-jca-signature":     "Java Signature algorithm",
	"java-jca-key-agreement": "Java KeyAgreement algorithm",
	"java-jca-kem":           "Java KEM algorithm",
	"java-jca-key-factory":   "Java KeyFactory / parameters algorithm",
	"java-jca-key-pair":      "Java KeyPairGenerator algorithm and key size",
	"java-jca-key-generator": "Java KeyGenerator algorithm and key size",
	"java-jca-mac":           "Java Mac algorithm",
	"java-jca-kdf":           "Java SecretKeyFactory / KDF algorithm",
	"java-ec-curve":          "Java named elliptic curve or XDH/EdDSA parameter set",
	"java-rsa-keysize":       "Java RSAKeyGenParameterSpec key size",
	"java-hardcoded-key":     "Hardcoded key material in Java source",
	"java-jwt-algorithm":     "JWT signing algorithm constant",
	"java-digest-helper":     "Hash helper (commons-codec / Guava)",
}

// knownDigestConstants resolves commons-codec MessageDigestAlgorithms names.
var knownDigestConstants = map[string]string{
	"MessageDigestAlgorithms.MD2": "MD2", "MessageDigestAlgorithms.MD5": "MD5",
	"MessageDigestAlgorithms.SHA_1": "SHA-1", "MessageDigestAlgorithms.SHA_224": "SHA-224",
	"MessageDigestAlgorithms.SHA_256": "SHA-256", "MessageDigestAlgorithms.SHA_384": "SHA-384",
	"MessageDigestAlgorithms.SHA_512": "SHA-512", "MessageDigestAlgorithms.SHA3_256": "SHA3-256",
	"MessageDigestAlgorithms.SHA3_384": "SHA3-384", "MessageDigestAlgorithms.SHA3_512": "SHA3-512",
}

var digestHelpers = map[string]string{
	"md5": "MD5", "md5Hex": "MD5", "md2": "MD2", "md2Hex": "MD2", "getMd5Digest": "MD5",
	"sha1": "SHA-1", "sha1Hex": "SHA-1", "sha": "SHA-1", "shaHex": "SHA-1",
	"getSha1Digest": "SHA-1", "getShaDigest": "SHA-1",
}

var keySpecCtors = map[string]struct {
	private bool
	encoded bool // true: base64 DER key; false: BigInteger literal parameters
	alg     string
}{
	"X509EncodedKeySpec":   {false, true, ""},
	"PKCS8EncodedKeySpec":  {true, true, ""},
	"RSAPublicKeySpec":     {false, false, "RSA"},
	"RSAPrivateKeySpec":    {true, false, "RSA"},
	"RSAPrivateCrtKeySpec": {true, false, "RSA"},
	"ECPrivateKeySpec":     {true, false, "EC"},
	"ECPublicKeySpec":      {false, false, "EC"},
}

type varInfo struct {
	kind string
	rec  int
}

type record struct {
	rule, api, library string
	cls                class
	line, col          int
	note               string
	hidden             bool
}

type analyzer struct {
	path      string
	lines     []string
	toks      []token
	strConsts map[string]string
	intConsts map[string]int
	vars      map[string]varInfo
	recs      []*record
	seen      map[string]int
}

// Analyze runs the detector over one Java source file. path is copied into
// Finding.File unchanged.
func Analyze(path string, src []byte) []finding.Finding {
	text := string(src)
	a := &analyzer{
		path:      path,
		lines:     strings.Split(text, "\n"),
		toks:      lex(text),
		strConsts: map[string]string{},
		intConsts: map[string]int{},
		vars:      map[string]varInfo{},
		seen:      map[string]int{},
	}
	a.collectConstants()
	a.scanLiterals()
	a.scanCalls()
	return a.findings()
}

// collectConstants records `NAME = "literal";` and `NAME = 123;` assignments,
// including declarations such as `static final String ALG = "RSA";`.
func (a *analyzer) collectConstants() {
	for i := 0; i+2 < len(a.toks); i++ {
		t := a.toks[i]
		if t.kind != tokIdent || a.toks[i+1].text != "=" || a.toks[i+1].kind != tokPunct {
			continue
		}
		if i+2 < len(a.toks) && a.toks[i+2].text == "=" { // ==
			continue
		}
		end := i + 2
		for end < len(a.toks) && a.toks[end].text != ";" {
			end++
		}
		if v, ok := a.evalString(i+2, end); ok {
			a.strConsts[t.text] = v
		} else if n, ok := a.evalInt(i+2, end); ok {
			a.intConsts[t.text] = n
		}
	}
}

// evalString folds string literals, constants of this file and "+" into one value.
func (a *analyzer) evalString(lo, hi int) (string, bool) {
	var b strings.Builder
	i := lo
	expectTerm := true
	for i < hi {
		t := a.toks[i]
		if expectTerm {
			switch {
			case t.kind == tokString:
				b.WriteString(t.text)
				i++
			case t.kind == tokIdent:
				j := i
				path := t.text
				for j+2 < hi && a.toks[j+1].text == "." && a.toks[j+2].kind == tokIdent {
					path += "." + a.toks[j+2].text
					j += 2
				}
				if v, ok := knownDigestConstants[path]; ok {
					b.WriteString(v)
				} else if v, ok := a.strConsts[a.toks[j].text]; ok {
					b.WriteString(v)
				} else {
					return "", false
				}
				i = j + 1
			default:
				return "", false
			}
			expectTerm = false
		} else {
			if t.text != "+" {
				return "", false
			}
			i++
			expectTerm = true
		}
	}
	if expectTerm {
		return "", false
	}
	return b.String(), true
}

func (a *analyzer) evalInt(lo, hi int) (int, bool) {
	if hi-lo == 1 {
		t := a.toks[lo]
		switch t.kind {
		case tokNumber:
			s := strings.ReplaceAll(strings.TrimRight(t.text, "lL"), "_", "")
			if n, err := strconv.ParseInt(s, 0, 32); err == nil {
				return int(n), true
			}
		case tokIdent:
			if n, ok := a.intConsts[t.text]; ok {
				return n, true
			}
		}
	}
	// Qualified constant such as Foo.KEY_SIZE.
	if hi-lo == 3 && a.toks[lo+1].text == "." && a.toks[lo+2].kind == tokIdent {
		if n, ok := a.intConsts[a.toks[lo+2].text]; ok {
			return n, true
		}
	}
	return 0, false
}

func (a *analyzer) matchParen(open int) int {
	depth := 0
	for i := open; i < len(a.toks); i++ {
		if a.toks[i].kind != tokPunct {
			continue
		}
		switch a.toks[i].text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(a.toks)
}

// splitArgs returns token ranges [lo,hi) for each top-level argument.
func (a *analyzer) splitArgs(open, close int) [][2]int {
	var out [][2]int
	if close <= open+1 {
		return out
	}
	depth, lo := 0, open+1
	for i := open + 1; i < close; i++ {
		if a.toks[i].kind != tokPunct {
			continue
		}
		switch a.toks[i].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case ",":
			if depth == 0 {
				out = append(out, [2]int{lo, i})
				lo = i + 1
			}
		}
	}
	return append(out, [2]int{lo, close})
}

func (a *analyzer) isPunct(i int, s string) bool {
	return i >= 0 && i < len(a.toks) && a.toks[i].kind == tokPunct && a.toks[i].text == s
}

func (a *analyzer) add(rule, api, library string, c class, at token) int {
	key := fmt.Sprintf("%d|%s|%s", at.line, rule, c.Algorithm)
	if idx, ok := a.seen[key]; ok {
		return idx
	}
	a.recs = append(a.recs, &record{rule: rule, api: api, library: library, cls: c, line: at.line, col: at.col})
	a.seen[key] = len(a.recs) - 1
	return len(a.recs) - 1
}

// scanLiterals looks for hardcoded PEM and DER key material in every string
// literal. Adjacent literals joined with "+" are folded into one value first so
// that split PEM bodies are still recognised.
func (a *analyzer) scanLiterals() {
	for i := 0; i < len(a.toks); i++ {
		t := a.toks[i]
		if t.kind != tokString {
			continue
		}
		v := t.text
		for i+2 < len(a.toks) && a.isPunct(i+1, "+") && a.toks[i+2].kind == tokString {
			v += a.toks[i+2].text
			i += 2
		}
		if len(v) < 20 {
			continue
		}
		for _, kb := range keysInLiteral(v) {
			a.add("java-hardcoded-key", "PEM/DER key literal", "source", keyClass(kb), t)
		}
	}
}

func (a *analyzer) scanCalls() {
	toks := a.toks
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.kind != tokIdent {
			continue
		}
		switch {
		case t.text == "getInstance" && a.isPunct(i-1, ".") && a.isPunct(i+1, "(") && i >= 2 && toks[i-2].kind == tokIdent:
			if kind, ok := receivers[toks[i-2].text]; ok {
				a.handleGetInstance(i, toks[i-2].text, kind)
			}
		case (t.text == "initialize" || t.text == "init") && a.isPunct(i-1, ".") && a.isPunct(i+1, "(") && i >= 2 && toks[i-2].kind == tokIdent:
			if v, ok := a.vars[toks[i-2].text]; ok {
				a.handleInit(i+1, v)
			}
		case (t.text == "ECGenParameterSpec" || t.text == "NamedParameterSpec") && a.isPunct(i+1, "(") && i >= 1 && toks[i-1].text == "new":
			a.handleCurveSpec(i)
		case t.text == "getParameterSpec" && a.isPunct(i-1, ".") && a.isPunct(i+1, "(") && i >= 2 && toks[i-2].text == "ECNamedCurveTable":
			a.handleCurveSpec(i)
		case t.text == "RSAKeyGenParameterSpec" && a.isPunct(i+1, "(") && i >= 1 && toks[i-1].text == "new":
			a.handleRSASpec(i)
		case keySpecCtors[t.text].alg != "" || keySpecCtors[t.text].encoded:
			if i >= 1 && toks[i-1].text == "new" && a.isPunct(i+1, "(") {
				a.handleKeySpec(i)
			}
		case jwtReceivers[t.text] && a.isPunct(i+1, ".") && i+2 < len(toks) && toks[i+2].kind == tokIdent:
			// Jwts.SIG.RS256, SignatureAlgorithm.RS256, Algorithm.RSA256(...), JWSAlgorithm.ES256
			a.handleJWT(i+2, t.text)
		case t.text == "setNamedGroups" && a.isPunct(i+1, "("):
			a.handleTLSGroups(i + 1)
		case t.text == "setProperty" && a.isPunct(i+1, "(") && i+4 < len(toks) && toks[i+2].kind == tokString && toks[i+2].text == "jdk.tls.namedGroups":
			a.handleTLSGroups(i + 1)
		case t.text == "DigestUtils" && a.isPunct(i+1, ".") && i+3 < len(toks) && a.isPunct(i+3, "("):
			if alg, ok := digestHelpers[toks[i+2].text]; ok {
				if c, ok := classifyDigest(alg); ok {
					a.add("java-digest-helper", "DigestUtils."+toks[i+2].text, "commons-codec", c, toks[i+2])
				}
			}
		case t.text == "Hashing" && a.isPunct(i+1, ".") && i+3 < len(toks) && a.isPunct(i+3, "("):
			alg := ""
			switch toks[i+2].text {
			case "md5":
				alg = "MD5"
			case "sha1":
				alg = "SHA-1"
			}
			if alg != "" {
				if c, ok := classifyDigest(alg); ok {
					a.add("java-digest-helper", "Hashing."+toks[i+2].text, "Guava", c, toks[i+2])
				}
			}
		}
	}
}

func (a *analyzer) handleGetInstance(i int, recv, kind string) {
	open := i + 1
	close := a.matchParen(open)
	args := a.splitArgs(open, close)
	if len(args) == 0 {
		return
	}
	alg, ok := a.evalString(args[0][0], args[0][1])
	if !ok {
		return
	}
	var (
		c   class
		got bool
	)
	hidden := false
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
	if !got {
		return
	}
	idx := a.add(ruleForKind[kind], recv+".getInstance", "JCA", c, a.toks[i])
	if hidden {
		a.recs[idx].hidden = true
	}

	// Variable tracking: `KeyPairGenerator kpg = KeyPairGenerator.getInstance(...)`.
	j := i - 2
	for j >= 2 && a.isPunct(j-1, ".") && a.toks[j-2].kind == tokIdent {
		j -= 2
	}
	if j >= 2 && a.isPunct(j-1, "=") && a.toks[j-2].kind == tokIdent && !a.isPunct(j-2, "=") {
		a.vars[a.toks[j-2].text] = varInfo{kind: kind, rec: idx}
	}
	// Chained: getInstance("RSA").initialize(1024) with no variable.
	if a.isPunct(close+1, ".") && close+3 < len(a.toks) && a.isPunct(close+3, "(") {
		if n := a.toks[close+2].text; n == "initialize" || n == "init" {
			a.handleInit(close+3, varInfo{kind: kind, rec: idx})
		}
	}
}

// handleInit applies kpg.initialize(bits) / keyGen.init(bits) to the record
// that created the generator.
func (a *analyzer) handleInit(open int, v varInfo) {
	if v.kind != "kpg" && v.kind != "keygen" {
		return
	}
	close := a.matchParen(open)
	args := a.splitArgs(open, close)
	if len(args) == 0 {
		return
	}
	bits, ok := a.evalInt(args[0][0], args[0][1])
	if !ok || bits <= 0 {
		return
	}
	r := a.recs[v.rec]
	kind := v.kind
	nc := keySizeClass(r.cls, kind, bits)
	if nc.Algorithm == r.cls.Algorithm && nc.Category == r.cls.Category && nc.Reason == r.cls.Reason {
		return
	}
	r.cls = nc
	r.hidden = false
	r.note = fmt.Sprintf("Key size %d bits is set at line %d.", bits, a.toks[open].line)
}

func (a *analyzer) handleCurveSpec(i int) {
	open := i + 1
	close := a.matchParen(open)
	args := a.splitArgs(open, close)
	if len(args) == 0 {
		return
	}
	name, ok := a.evalString(args[0][0], args[0][1])
	if !ok {
		return
	}
	cn, ok := normalizeCurve(name)
	if !ok {
		return
	}
	api := "new " + a.toks[i].text
	if a.toks[i].text == "getParameterSpec" {
		api = "ECNamedCurveTable.getParameterSpec"
	}
	idx := a.add("java-ec-curve", api, "JCA", classifyCurve(cn), a.toks[i])
	if name != cn {
		a.recs[idx].note = fmt.Sprintf("Source curve name: %q.", name)
	}
}

func (a *analyzer) handleRSASpec(i int) {
	open := i + 1
	close := a.matchParen(open)
	args := a.splitArgs(open, close)
	if len(args) == 0 {
		return
	}
	bits, ok := a.evalInt(args[0][0], args[0][1])
	if !ok {
		return
	}
	base, _ := classifyAsymKey("RSA")
	c := keySizeClass(base, "kpg", bits)
	a.add("java-rsa-keysize", "new RSAKeyGenParameterSpec", "JCA", c, a.toks[i])
}

// handleKeySpec flags key specs built from literal key material.
func (a *analyzer) handleKeySpec(i int) {
	spec := keySpecCtors[a.toks[i].text]
	open := i + 1
	close := a.matchParen(open)
	api := "new " + a.toks[i].text
	firstBig := true
	for k := open + 1; k < close; k++ {
		t := a.toks[k]
		if t.kind != tokString {
			continue
		}
		lineKey := fmt.Sprintf("%d|java-hardcoded-key", t.line)
		reported := false
		for key := range a.seen {
			if strings.HasPrefix(key, lineKey+"|") {
				reported = true
				break
			}
		}
		if spec.encoded {
			if reported || len(t.text) < 64 || !isBase64Text(strings.TrimSpace(t.text)) {
				continue
			}
			raw, ok := decodeBase64(t.text)
			if !ok {
				continue
			}
			kb, ok := sniffDER(raw)
			if !ok {
				kb = keyBlob{}
				if !spec.private {
					continue
				}
			}
			kb.Private = spec.private
			a.add("java-hardcoded-key", api, "JCA", keyClass(kb), t)
			continue
		}
		lit := strings.TrimSpace(t.text)
		hex := k+3 < close && a.isPunct(k+1, ",") && a.toks[k+2].text == "16"
		if len(lit) < 32 || !(isDigits(lit) || hex && isHexText(lit) || isHexText(lit) && strings.ContainsAny(lit, "abcdefABCDEF")) {
			continue
		}
		if !isDigits(lit) {
			hex = true
		}
		kb := keyBlob{Algorithm: spec.alg, Private: spec.private}
		c := keyClass(kb)
		if spec.alg == "RSA" && firstBig {
			if bits := estimateModulusBits(lit, hex); bits >= 256 && bits < 2048 {
				prefix := ""
				if spec.private {
					prefix = "Hardcoded private key: "
				}
				weak := classicalBroken(fmt.Sprintf("RSA-%d", bits), c.Primitive, c.OID, "vulnerable",
					fmt.Sprintf("%sthe hardcoded key's modulus is only about %d bits, below the 2048-bit minimum, and RSA is also quantum-vulnerable (Shor).", prefix, bits), recSig)
				weak.Priority = c.Priority
				c = weak
			}
		}
		firstBig = false
		if !reported {
			a.add("java-hardcoded-key", api, "JCA", c, t)
		}
	}
}

var longBlobRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)

// snippet returns the trimmed source line. For hardcoded key findings long
// base64/hex runs are masked so key material never reaches a report.
func (a *analyzer) snippet(line int, redact bool) string {
	if line < 1 || line > len(a.lines) {
		return ""
	}
	s := strings.TrimSpace(a.lines[line-1])
	if redact {
		s = longBlobRe.ReplaceAllString(s, "[redacted]")
	}
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func (a *analyzer) findings() []finding.Finding {
	recs := make([]*record, 0, len(a.recs))
	for _, r := range a.recs {
		if !r.hidden {
			recs = append(recs, r)
		}
	}
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].line != recs[j].line {
			return recs[i].line < recs[j].line
		}
		return recs[i].col < recs[j].col
	})
	out := make([]finding.Finding, 0, len(recs))
	for _, r := range recs {
		c := r.cls
		msg := c.Reason
		if r.note != "" {
			msg += " " + r.note
		}
		var citations []string
		if c.Category == CatQuantumVulnerable || c.Category == CatHardcodedKey {
			citations = []string{"ir8547-deprecated-after-2030", "eu-high-risk-2030", "dnsc-inventory"}
		}
		out = append(out, finding.Finding{
			RuleID:      r.rule,
			Title:       ruleTitles[r.rule],
			Message:     msg,
			Language:    Language,
			Library:     r.library,
			File:        a.path,
			Line:        r.line,
			Column:      r.col,
			Snippet:     a.snippet(r.line, r.rule == "java-hardcoded-key"),
			Severity:    severityOf(c),
			Primitive:   c.Primitive,
			Quantum:     c.Quantum,
			Priority:    c.Priority,
			Citations:   citations,
			Remediation: remediation(c),
			OID:         c.OID,
			Algorithm:   c.Algorithm,
			API:         r.api,
			Verdict:     Verdict(c.Category),
			Category:    c.Category,
		})
	}
	return out
}

func remediation(c class) string {
	switch c.Category {
	case CatAcceptable:
		return ""
	case CatQuantumVulnerable:
		return "Migrate to " + c.Rec + "."
	case CatHardcodedKey:
		return "Remove the key from source, rotate it, load keys from a secret store or HSM, then migrate to " + c.Rec + "."
	default:
		return "Replace with " + c.Rec + "."
	}
}

var jwtReceivers = map[string]bool{
	"SIG": true, "SignatureAlgorithm": true, "JWSAlgorithm": true, "JwsAlgorithm": true, "Algorithm": true,
}

// classifyJWT classifies JWS algorithm constants such as RS256 or ES384.
func classifyJWT(name string) (class, bool) {
	u := strings.ToUpper(name)
	hash := ""
	for _, h := range []string{"256", "384", "512"} {
		if strings.HasSuffix(u, h) || strings.HasSuffix(u, h+"K") {
			hash = h
		}
	}
	label := "JWT " + name
	switch {
	case hash != "" && (strings.HasPrefix(u, "RS") || strings.HasPrefix(u, "RSA")):
		c := quantumVulnerable(label, "signature", oidFor("SHA"+hash+"WITHRSA"), "signatures", recSig)
		return c, true
	case hash != "" && strings.HasPrefix(u, "PS"):
		return quantumVulnerable(label, "signature", oidFor("RSASSA-PSS"), "signatures", recSig), true
	case hash != "" && (strings.HasPrefix(u, "ES") || strings.HasPrefix(u, "ECDSA")):
		c := quantumVulnerable(label, "signature", oidFor("SHA"+hash+"WITHECDSA"), "signatures", recSig)
		if hash == "256" && !strings.HasSuffix(u, "K") {
			c = escalateP256(c) // ES256 is ECDSA over P-256 by definition
		}
		return c, true
	case u == "EDDSA":
		return quantumVulnerable(label, "signature", oidFor("ED25519"), "signatures", recSig), true
	}
	return class{}, false
}

func (a *analyzer) handleJWT(i int, recv string) {
	name := a.toks[i].text
	if recv == "Algorithm" && !a.isPunct(i+1, "(") {
		return // only auth0 Algorithm.RSA256(...) style factories
	}
	if c, ok := classifyJWT(name); ok {
		a.add("java-jwt-algorithm", recv+"."+name, "JWT", c, a.toks[i])
	}
}

// handleTLSGroups reads curve names passed to SSLParameters.setNamedGroups or
// the jdk.tls.namedGroups system property.
func (a *analyzer) handleTLSGroups(open int) {
	close := a.matchParen(open)
	for k := open + 1; k < close; k++ {
		t := a.toks[k]
		if t.kind != tokString || t.text == "jdk.tls.namedGroups" {
			continue
		}
		for _, g := range strings.Split(t.text, ",") {
			g = strings.TrimSpace(g)
			if g == "" {
				continue
			}
			if strings.Contains(strings.ToLower(g), "mlkem") {
				a.add("java-ec-curve", "TLS named group", "JSSE", acceptable(g, "kem", oidFor("ML-KEM-768"), "hybrid post-quantum TLS key exchange group."), t)
				continue
			}
			if cn, ok := normalizeCurve(g); ok {
				a.add("java-ec-curve", "TLS named group", "JSSE", classifyCurve(cn), t)
			}
		}
	}
}

func severityOf(c class) string {
	if c.Severity != "" {
		return c.Severity
	}
	return Severity(c.Category)
}
