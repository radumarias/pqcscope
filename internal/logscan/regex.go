// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package logscan

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/scan/java"
)

func init() {
	Register(Backend{
		Name:        "regex",
		Description: "deterministic regex + state machine for structured logs (default)",
		Factory:     func(o Options) (Classifier, error) { return &regexClassifier{opts: o}, nil },
	})
}

// Rule IDs of log findings.
const (
	RuleTLSCipher   = "log-tls-cipher-suite"
	RuleTLSGroup    = "log-tls-group"
	RuleTLSSigAlg   = "log-tls-signature"
	RuleSSHKex      = "log-ssh-kex"
	RuleSSHHostKey  = "log-ssh-hostkey"
	RuleSSHCipher   = "log-ssh-cipher"
	RuleSSHMAC      = "log-ssh-mac"
	RuleSSHUserKey  = "log-ssh-userkey"
	RuleSSHOffer    = "log-ssh-peer-offer"
	RuleJSSE        = "log-jsse-handshake"
	RuleOpenSSLErr  = "log-openssl-error"
	RuleGoTLSErr    = "log-go-tls-error"
	RuleDeprecation = "log-library-deprecation"
	RuleField       = "log-structured-field"
)

var ruleTitles = map[string]string{
	RuleTLSCipher:   "Quantum-vulnerable or weak TLS cipher suite negotiated (log)",
	RuleTLSGroup:    "Classical TLS key-exchange group negotiated (log)",
	RuleTLSSigAlg:   "Quantum-vulnerable or weak TLS signature algorithm (log)",
	RuleSSHKex:      "Classical SSH key exchange negotiated (sshd log)",
	RuleSSHHostKey:  "Quantum-vulnerable SSH host key algorithm (sshd log)",
	RuleSSHCipher:   "Weak SSH cipher negotiated (sshd log)",
	RuleSSHMAC:      "Weak SSH MAC negotiated (sshd log)",
	RuleSSHUserKey:  "Quantum-vulnerable SSH user key accepted (sshd log)",
	RuleSSHOffer:    "Peer offered only legacy SSH algorithms (sshd log)",
	RuleJSSE:        "Quantum-vulnerable or weak algorithm in Java JSSE handshake (log)",
	RuleOpenSSLErr:  "OpenSSL error reveals weak cryptography (log)",
	RuleGoTLSErr:    "Go crypto/tls or x509 error reveals weak cryptography (log)",
	RuleDeprecation: "Crypto library deprecation warning (log)",
	RuleField:       "Quantum-vulnerable or weak algorithm in structured log field",
}

// RuleTitle returns the title for a log rule ID.
func RuleTitle(rule string) string { return ruleTitles[rule] }

// Build turns a classification into a finding for a log line. Acceptable
// classes return ok=false: logs only report what needs migration.
func Build(line Line, rule, api string, c Class) (finding.Finding, bool) {
	if c.Category == java.CatAcceptable || c.Algorithm == "" {
		return finding.Finding{}, false
	}
	f := java.BuildFinding(java.FindingSpec{
		Path: line.Source, Lines: []string{line.Text}, Language: Language,
		Rule: rule, Title: ruleTitles[rule], API: api, Library: "logs", Class: c, Line: 1, Col: 1,
	})
	f.Line = line.Number
	return f, true
}

type regexClassifier struct {
	opts  Options
	jsse  jsseState
	found []finding.Finding
	seen  map[string]bool
}

func (r *regexClassifier) Name() string { return "regex" }

func (r *regexClassifier) Flush(context.Context) ([]finding.Finding, error) { return nil, nil }

func (r *regexClassifier) emit(line Line, rule, api, kind, tok string) {
	for _, c := range Classify(kind, tok) {
		f, ok := Build(line, rule, api, c)
		if !ok {
			continue
		}
		k := rule + "\x00" + f.Algorithm
		if r.seen[k] {
			continue
		}
		r.seen[k] = true
		r.found = append(r.found, f)
	}
}

func (r *regexClassifier) Classify(_ context.Context, line Line) ([]finding.Finding, error) {
	r.found, r.seen = nil, map[string]bool{}
	t := line.Text
	if strings.TrimSpace(t) == "" {
		return nil, nil
	}
	r.jsseLine(line)
	r.sshd(line)
	r.openssl(line)
	r.goTLS(line)
	r.deprecation(line)
	// Inside a JSSE debug record the state machine owns the line: the
	// ClientHello's offered suites must not be reported as negotiated.
	if r.jsse == jsseIdle && !strings.HasPrefix(t, "javax.net.ssl|") && !r.structured(line) {
		r.accessLog(line)
	}
	return r.found, nil
}

// ---- OpenSSH sshd (LogLevel VERBOSE / DEBUG) ----

var (
	sshKexRe     = regexp.MustCompile(`kex: algorithm: (\S+)`)
	sshHostKeyRe = regexp.MustCompile(`kex: host key algorithm: (\S+)`)
	sshCipherRe  = regexp.MustCompile(`kex: (?:client->server|server->client) cipher: (\S+) MAC: (\S+)`)
	sshAcceptRe  = regexp.MustCompile(`Accepted (?:publickey|hostbased) for \S+ from \S+ port \d+ ssh2: ([A-Z0-9-]+) `)
	sshOfferRe   = regexp.MustCompile(`no matching (key exchange method|host key type|cipher|MAC) found\. Their offer: (\S+)`)
)

func (r *regexClassifier) sshd(line Line) {
	t := line.Text
	if !strings.Contains(t, "kex: ") && !strings.Contains(t, "ssh2: ") && !strings.Contains(t, "Their offer") {
		return
	}
	if m := sshKexRe.FindStringSubmatch(t); m != nil {
		r.emit(line, RuleSSHKex, "sshd kex algorithm", KindSSHKex, m[1])
	}
	if m := sshHostKeyRe.FindStringSubmatch(t); m != nil {
		r.emit(line, RuleSSHHostKey, "sshd host key algorithm", KindSSHHostKey, m[1])
	}
	if m := sshCipherRe.FindStringSubmatch(t); m != nil {
		r.emit(line, RuleSSHCipher, "sshd cipher", KindSSHCipher, m[1])
		if m[2] != "<implicit>" {
			r.emit(line, RuleSSHMAC, "sshd MAC", KindSSHMAC, m[2])
		}
	}
	if m := sshAcceptRe.FindStringSubmatch(t); m != nil {
		r.emit(line, RuleSSHUserKey, "sshd accepted user key", KindSSHUserKey, strings.TrimSuffix(m[1], "-CERT"))
	}
	if m := sshOfferRe.FindStringSubmatch(t); m != nil {
		kind := map[string]string{"key exchange method": KindSSHKex, "host key type": KindSSHHostKey, "cipher": KindSSHCipher, "MAC": KindSSHMAC}[m[1]]
		start := len(r.found)
		for _, alg := range strings.Split(m[2], ",") {
			r.emit(line, RuleSSHOffer, "peer offer rejected by sshd ("+m[1]+")", kind, alg)
		}
		// The server refused these, so the risk is the legacy peer, not the server.
		for i := start; i < len(r.found); i++ {
			r.found[i].Severity = "low"
			r.found[i].Message = "A peer offered only legacy algorithms and the connection was refused. " + r.found[i].Message
		}
	}
}

// ---- Java JSSE handshake debug (javax.net.debug=ssl:handshake) ----

type jsseState int

const (
	jsseIdle jsseState = iota
	jsseClientHello
	jsseServerHello
	jsseKeyExchange
)

var (
	jsseCipherRe = regexp.MustCompile(`(?i)"?cipher suite"?\s*:\s*"?([A-Z0-9_]+)`)
	jsseGroupRe  = regexp.MustCompile(`(?i)"(?:named group|selected group)"\s*:\s*"?([A-Za-z0-9_]+)`)
	jsseSigRe    = regexp.MustCompile(`(?i)"signature (?:algorithm|scheme)"\s*:\s*"?([A-Za-z0-9_]+)`)
)

// jsseLine runs a small state machine: only algorithms inside a ServerHello,
// ServerKeyExchange or CertificateVerify block (what was negotiated) are
// reported; the ClientHello's offered lists are ignored.
func (r *regexClassifier) jsseLine(line Line) {
	t := line.Text
	switch {
	case strings.Contains(t, `"ClientHello": {`) || strings.HasPrefix(t, "*** ClientHello"):
		r.jsse = jsseClientHello
		return
	case strings.Contains(t, `"ServerHello": {`) || strings.HasPrefix(t, "*** ServerHello"):
		r.jsse = jsseServerHello
	case strings.Contains(t, `"ECDH ServerKeyExchange"`) || strings.Contains(t, `"DH ServerKeyExchange"`) ||
		strings.Contains(t, `"CertificateVerify": {`) || strings.HasPrefix(t, "*** ECDH ServerKeyExchange") ||
		strings.Contains(t, `"ServerKeyExchange"`):
		r.jsse = jsseKeyExchange
	case strings.HasPrefix(t, "javax.net.ssl|") || strings.HasPrefix(t, "*** "):
		// A new debug record that does not open a tracked block ends the current one.
		r.jsse = jsseIdle
		return
	}
	switch r.jsse {
	case jsseServerHello:
		if m := jsseCipherRe.FindStringSubmatch(t); m != nil {
			r.emit(line, RuleJSSE, "JSSE ServerHello cipher suite", KindCipherSuite, m[1])
		}
		if m := jsseGroupRe.FindStringSubmatch(t); m != nil {
			r.emit(line, RuleJSSE, "JSSE ServerHello key_share group", KindGroup, m[1])
		}
	case jsseKeyExchange:
		if m := jsseGroupRe.FindStringSubmatch(t); m != nil {
			r.emit(line, RuleJSSE, "JSSE ServerKeyExchange group", KindGroup, m[1])
		}
		if m := jsseSigRe.FindStringSubmatch(t); m != nil {
			r.emit(line, RuleJSSE, "JSSE handshake signature scheme", KindSigAlg, m[1])
		}
	}
}

// ---- OpenSSL errors and s_client/s_server output ----

var (
	opensslCipherIsRe = regexp.MustCompile(`Cipher(?: is|\s*:)\s+([A-Z0-9_-]{6,})`)
	opensslTempKeyRe  = regexp.MustCompile(`(?:Server Temp Key|Negotiated TLS1\.3 group|Shared group|Peer Temp Key): ([A-Za-z0-9_-]+)`)
	opensslSigTypeRe  = regexp.MustCompile(`(?:Peer|Signature) signature type: ([A-Za-z0-9_-]+)`)
)

func (r *regexClassifier) openssl(line Line) {
	t := line.Text
	l := strings.ToLower(t)
	if strings.Contains(l, "dh key too small") {
		r.emit(line, RuleOpenSSLErr, "OpenSSL: dh key too small", KindDHKey, "DH")
	}
	if strings.Contains(l, "ca md too weak") || strings.Contains(l, "md too weak") {
		r.emit(line, RuleOpenSSLErr, "OpenSSL: certificate signature digest too weak", KindSigAlg, "sha1WithRSA")
	}
	if strings.Contains(l, "ee key too small") || strings.Contains(l, "ca key too small") {
		c := java.ClassicalWeak("RSA (key below security level)", "pke", java.OIDFor("RSA"), "vulnerable", "OpenSSL rejected a certificate key below the configured security level (typically RSA < 2048 bits); RSA is also quantum-vulnerable (Shor).", java.RecSig)
		c.Priority = "signatures"
		if f, ok := Build(line, RuleOpenSSLErr, "OpenSSL: key too small", c); ok {
			r.found = append(r.found, f)
		}
	}
	if m := opensslCipherIsRe.FindStringSubmatch(t); m != nil && LooksLikeSuite(m[1]) {
		r.emit(line, RuleTLSCipher, "OpenSSL session cipher", KindCipherSuite, m[1])
	}
	if m := opensslTempKeyRe.FindStringSubmatch(t); m != nil {
		r.emit(line, RuleTLSGroup, "OpenSSL negotiated group", KindGroup, m[1])
	}
	if m := opensslSigTypeRe.FindStringSubmatch(t); m != nil {
		tok := m[1]
		if strings.EqualFold(tok, "RSA-PSS") {
			tok = "rsa_pss_rsae_sha256"
		}
		r.emit(line, RuleTLSSigAlg, "OpenSSL peer signature type", KindSigAlg, tok)
	}
}

// ---- Go crypto/tls and crypto/x509 errors ----

var goInsecureRe = regexp.MustCompile(`x509: .*insecure algorithm ([A-Za-z0-9-]+)`)

func (r *regexClassifier) goTLS(line Line) {
	if m := goInsecureRe.FindStringSubmatch(line.Text); m != nil {
		r.emit(line, RuleGoTLSErr, "Go x509: insecure signature algorithm", KindSigAlg, m[1])
	}
}

// ---- library deprecation warnings ----

var pyDeprecRe = regexp.MustCompile(`CryptographyDeprecationWarning: (TripleDES|Blowfish|CAST5|SEED|IDEA|ARC4)\b`)

func (r *regexClassifier) deprecation(line Line) {
	m := pyDeprecRe.FindStringSubmatch(line.Text)
	if m == nil {
		return
	}
	name := map[string]string{"TripleDES": "DESede", "ARC4": "RC4", "CAST5": "Blowfish", "SEED": "Blowfish", "IDEA": "Blowfish"}[m[1]]
	if name == "" {
		name = m[1]
	}
	if c, ok := java.ClassifyCipher(name); ok {
		if m[1] != name {
			c.Algorithm = m[1]
		}
		if f, ok := Build(line, RuleDeprecation, "python cryptography deprecation warning", c); ok {
			r.found = append(r.found, f)
		}
	}
}

// ---- nginx / Apache / HAProxy access logs and generic suite tokens ----

var (
	protoCipherRe = regexp.MustCompile(`(?:^|[\s"'\[|])(SSLv2|SSLv3|TLSv1(?:\.[0-3])?)["'\]|]?[\s|/,]+["'\[]?([A-Za-z0-9_-]{6,})`)
	cipherProtoRe = regexp.MustCompile(`([A-Za-z0-9_-]{6,})/(SSLv3|TLSv1(?:\.[0-3])?)\b`) // HAProxy %sslc/%sslv
	tokenRe       = regexp.MustCompile(`[A-Za-z0-9_-]{10,}`)
	explicitKxRe  = regexp.MustCompile(`^(?:TLS_|SSL_|ECDHE-|DHE-|EDH-|ECDH-|ADH-|AECDH-|EECDH-)`)
)

func (r *regexClassifier) accessLog(line Line) {
	t := line.Text
	matched := map[string]bool{}
	for _, m := range protoCipherRe.FindAllStringSubmatch(t, -1) {
		if LooksLikeSuite(m[2]) {
			matched[m[2]] = true
			r.emit(line, RuleTLSCipher, "access log "+m[1]+" cipher", KindCipherSuite, m[2])
		}
	}
	for _, m := range cipherProtoRe.FindAllStringSubmatch(t, -1) {
		if LooksLikeSuite(m[1]) && !matched[m[1]] {
			matched[m[1]] = true
			r.emit(line, RuleTLSCipher, "access log "+m[2]+" cipher", KindCipherSuite, m[1])
		}
	}
	// Anywhere else on the line, only suite names that cannot be ordinary
	// words (IANA TLS_* names or OpenSSL names with an explicit key exchange).
	for _, tok := range tokenRe.FindAllString(t, -1) {
		if matched[tok] || !explicitKxRe.MatchString(tok) || !LooksLikeSuite(tok) {
			continue
		}
		matched[tok] = true
		r.emit(line, RuleTLSCipher, "cipher suite in log line", KindCipherSuite, tok)
	}
}

// ---- JSON and logfmt fields ----

var logfmtRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.\-]*)=("(?:[^"\\]|\\.)*"|[^\s,]+)`)

// fieldKind maps a structured field name to a token kind, from its
// lower-cased alphanumeric form. It covers nginx ($ssl_cipher, $ssl_curve),
// HAProxy, Envoy, OpenTelemetry (tls.cipher, tls.curve), Cloudflare Logpush
// (ClientSSLCipher) and common application loggers.
func fieldKind(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(key) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	k := b.String()
	switch {
	case strings.HasSuffix(k, "ciphersuite") || strings.HasSuffix(k, "cipher") || strings.HasSuffix(k, "ciphername"):
		if strings.Contains(k, "ssh") {
			return KindSSHCipher
		}
		return KindCipherSuite
	case strings.HasSuffix(k, "curve") || strings.HasSuffix(k, "namedgroup") || strings.HasSuffix(k, "tlsgroup") ||
		strings.HasSuffix(k, "sslgroup") || strings.HasSuffix(k, "kexgroup") || strings.HasSuffix(k, "keysharegroup") ||
		strings.HasSuffix(k, "keyexchangegroup"):
		return KindGroup
	case strings.HasSuffix(k, "sigalg") || strings.HasSuffix(k, "signaturealgorithm") || strings.HasSuffix(k, "signaturescheme") || strings.HasSuffix(k, "sigscheme"):
		return KindSigAlg
	case strings.HasSuffix(k, "kexalgorithm") || k == "kex" || strings.HasSuffix(k, "sshkex"):
		return KindSSHKex
	case strings.HasSuffix(k, "hostkeyalgorithm") || strings.HasSuffix(k, "hostkey"):
		return KindSSHHostKey
	}
	return ""
}

// structured handles JSON objects and logfmt key=value lines. It returns
// true when the line was structured so the positional access-log matcher
// does not run on it too.
func (r *regexClassifier) structured(line Line) bool {
	t := strings.TrimSpace(line.Text)
	if strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}") {
		var obj map[string]any
		if json.Unmarshal([]byte(t), &obj) == nil {
			r.walkJSON(line, "", obj, 0)
			return true
		}
	}
	if !strings.Contains(t, "=") {
		return false
	}
	any := false
	for _, m := range logfmtRe.FindAllStringSubmatch(t, -1) {
		kind := fieldKind(m[1])
		if kind == "" {
			continue
		}
		any = true
		r.field(line, m[1], kind, strings.Trim(m[2], `"`))
	}
	return any
}

func (r *regexClassifier) walkJSON(line Line, prefix string, v any, depth int) {
	if depth > 8 {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			r.walkJSON(line, key, child, depth+1)
		}
	case string:
		if kind := fieldKind(prefix); kind != "" {
			r.field(line, prefix, kind, x)
		}
	}
}

func (r *regexClassifier) field(line Line, key, kind, val string) {
	val = strings.TrimSpace(val)
	if val == "" || val == "-" {
		return
	}
	// $ssl_curves-style lists are what the client offered; only a single
	// value is what was negotiated.
	if strings.ContainsAny(val, ":, ") && kind != KindCipherSuite {
		return
	}
	if kind == KindCipherSuite && !LooksLikeSuite(strings.ToUpper(val)) {
		return
	}
	r.emit(line, RuleField, "structured field "+key, kind, val)
}
