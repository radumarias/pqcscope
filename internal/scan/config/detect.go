// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package config detects server, client and runtime configuration that
// silently disables or omits hybrid post-quantum key exchange.
//
// Modern TLS stacks (OpenSSL 3.5+, Go 1.24+, recent JDKs, nginx/HAProxy/Apache
// on those libraries) and OpenSSH 9.0+ enable hybrid key exchange such as
// X25519MLKEM768 or mlkem768x25519-sha256 by default. An explicit group or kex
// list that does not name a hybrid group therefore turns it off. Each such list
// is reported as quantum-vulnerable (verdict "broken" in the quantum-risk
// sense, category "quantum-vulnerable"): the recorded key exchange is exposed
// to harvest-now-decrypt-later attacks. NIST IR 8547 deprecates classical key
// exchange after 2030 and disallows it after 2035.
//
// Covered settings:
//   - nginx ssl_ecdh_curve
//   - OpenSSL config Groups / Curves and -groups / -curves command-line flags
//   - HAProxy ssl-default-bind-curves, ssl-default-server-curves, bind/server curves
//   - Apache SSLOpenSSLConfCmd Curves|Groups
//   - Go tls.Config CurvePreferences (without tls.X25519MLKEM768) and GODEBUG tlsmlkem=0
//   - Java jdk.tls.namedGroups (property file, -D flag, or System.setProperty)
//   - OpenSSH KexAlgorithms
//
// Lists that contain a hybrid group, lists that only extend the defaults
// (OpenSSH "+" / "^" prefixes, OpenSSL DEFAULT), and nginx "auto" are not flagged.
package config

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/radumarias/pqcscope/internal/finding"
)

// Language is the language name used in findings for this detector.
const Language = "config"

const hybridTLS = "X25519MLKEM768"

type kind int

const (
	kindNone  kind = iota
	kindHash       // # comments: nginx, haproxy, apache, openssl, ssh, properties, shell, yaml
	kindSlash      // // and /* */ comments: Go, Java
)

var confExts = map[string]bool{
	".conf": true, ".cnf": true, ".cfg": true, ".properties": true, ".sh": true, ".bash": true,
	".yml": true, ".yaml": true, ".env": true, ".service": true, ".ini": true, ".toml": true,
	".tpl": true, ".j2": true, ".tmpl": true,
}

func classify(path string) (kind, string) {
	base := strings.ToLower(filepath.Base(path))
	ext := filepath.Ext(base)
	switch ext {
	case ".go", ".java":
		return kindSlash, ext
	}
	if confExts[ext] {
		return kindHash, ext
	}
	for _, p := range []string{"sshd_config", "ssh_config", "dockerfile", "nginx", "haproxy", "httpd", "openssl", "apache"} {
		if strings.HasPrefix(base, p) {
			return kindHash, ext
		}
	}
	return kindNone, ext
}

// Recognize reports whether Analyze understands this file name.
func Recognize(path string) bool {
	k, _ := classify(path)
	return k != kindNone
}

var (
	reNginx      = regexp.MustCompile(`(?i)\bssl_ecdh_curve\s+([^;\s]+)`)
	reOpenSSLCnf = regexp.MustCompile(`(?im)^\s*(Groups|Curves)\s*=\s*(\S[^\r\n]*?)\s*$`)
	reOpenSSLCLI = regexp.MustCompile(`(?:^|\s)-(?:groups|curves)(?:\s+|=)["']?([^\s"';]+)`)
	reHAProxyDef = regexp.MustCompile(`(?i)\bssl-default-(?:bind|server)-curves\s+["']?([^\s"']+)`)
	reHAProxyBnd = regexp.MustCompile(`(?i)\b(?:bind|server)\b[^\n]*?\scurves\s+["']?([^\s"']+)`)
	reApache     = regexp.MustCompile(`(?i)\bSSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+["']?([^\s"']+)`)
	reSSH        = regexp.MustCompile(`(?i)\bKexAlgorithms(?:\s+|=)["']?([^\s"']+)`)
	reJavaQuoted = regexp.MustCompile(`jdk\.tls\.namedGroups["']?\s*,\s*"([^"]*)"`)
	reJavaAssign = regexp.MustCompile(`jdk\.tls\.namedGroups\s*[=:]\s*(?:"([^"]*)"|'([^']*)'|([^\s"']+))`)
	reGoCurves   = regexp.MustCompile(`(?s)\bCurvePreferences\s*(?::|=)\s*\[\]tls\.CurveID\s*\{([^}]*)\}`)
	reGoDebug    = regexp.MustCompile(`\btls(?:mlkem|kyber)=0\b`)
	reGoDebugDir = regexp.MustCompile(`(?m)^\s*//go:debug\s+(.*)$`)
)

type analyzer struct {
	path    string
	lines   []string
	orig    string
	out     []finding.Finding
	seen    map[string]bool
	isCnf   bool // OpenSSL config file (Groups/Curves keys)
	isGo    bool
	isJava  bool
	cleaned string
}

// Analyze scans one configuration or source file. path is copied into
// Finding.File unchanged.
func Analyze(path string, src []byte) []finding.Finding {
	k, ext := classify(path)
	if k == kindNone {
		return nil
	}
	text := string(src)
	a := &analyzer{
		path:   path,
		orig:   text,
		lines:  strings.Split(text, "\n"),
		seen:   map[string]bool{},
		isGo:   ext == ".go",
		isJava: ext == ".java",
	}
	base := strings.ToLower(filepath.Base(path))
	a.isCnf = ext == ".cnf" || strings.Contains(base, "openssl")
	if k == kindSlash {
		a.cleaned = stripSlashComments(text)
	} else {
		a.cleaned = stripHashComments(text)
	}

	a.each(reNginx, "config-nginx-ssl-ecdh-curve", "nginx ssl_ecdh_curve", "TLS", 1, a.checkGroups)
	if a.isCnf {
		a.each(reOpenSSLCnf, "config-openssl-groups", "OpenSSL config Groups/Curves", "TLS", 2, a.checkGroups)
	}
	a.each(reOpenSSLCLI, "config-openssl-groups", "OpenSSL -groups/-curves", "TLS", 1, a.checkGroups)
	a.each(reHAProxyDef, "config-haproxy-curves", "HAProxy ssl-default-*-curves", "TLS", 1, a.checkGroups)
	a.each(reHAProxyBnd, "config-haproxy-curves", "HAProxy curves", "TLS", 1, a.checkGroups)
	a.each(reApache, "config-apache-openssl-conf-cmd", "Apache SSLOpenSSLConfCmd", "TLS", 1, a.checkGroups)
	a.each(reSSH, "config-openssh-kex-algorithms", "OpenSSH KexAlgorithms", "SSH", 1, a.checkKex)
	a.each(reJavaQuoted, "config-java-tls-named-groups", "jdk.tls.namedGroups", "TLS", 1, a.checkGroups)
	a.eachJavaAssign()
	if a.isGo {
		a.checkGoCurves()
	}
	a.checkGoDebug()
	return a.out
}

// each runs re over the comment-stripped text and calls fn for every match.
func (a *analyzer) each(re *regexp.Regexp, rule, api, proto string, group int, fn func(rule, api, proto, list string, line int)) {
	for _, m := range re.FindAllStringSubmatchIndex(a.cleaned, -1) {
		if m[2*group] < 0 {
			continue
		}
		list := a.cleaned[m[2*group]:m[2*group+1]]
		fn(rule, api, proto, list, lineOf(a.cleaned, m[0]))
	}
}

func (a *analyzer) eachJavaAssign() {
	for _, m := range reJavaAssign.FindAllStringSubmatchIndex(a.cleaned, -1) {
		for g := 1; g <= 3; g++ {
			if m[2*g] >= 0 {
				a.checkGroups("config-java-tls-named-groups", "jdk.tls.namedGroups", "TLS", a.cleaned[m[2*g]:m[2*g+1]], lineOf(a.cleaned, m[0]))
				break
			}
		}
	}
}

func lineOf(text string, offset int) int {
	return strings.Count(text[:offset], "\n") + 1
}

func (a *analyzer) snippet(line int) string {
	if line < 1 || line > len(a.lines) {
		return ""
	}
	s := strings.TrimSpace(strings.TrimRight(a.lines[line-1], "\r"))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func splitList(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ':' || r == ',' || r == ' ' })
}

// checkGroups handles TLS group lists (OpenSSL syntax: ':' separated, '-' removes,
// '?' optional, '*' key-share prefix; Java uses ',').
func (a *analyzer) checkGroups(rule, api, proto, list string, line int) {
	var removedHybrid, hasHybrid, hasDraft, hasClassical, defaults bool
	for _, raw := range splitList(list) {
		tok := strings.ToLower(raw)
		removed := strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "!")
		tok = strings.TrimLeft(tok, "-!?*")
		switch {
		case tok == "default" || tok == "auto" || tok == "all" || strings.HasPrefix(tok, "$"):
			defaults = true
		case strings.Contains(tok, "mlkem"):
			if removed {
				removedHybrid = true
			} else {
				hasHybrid = true
			}
		case strings.Contains(tok, "kyber"):
			if !removed {
				hasDraft = true
			}
		case !removed:
			hasClassical = true
		}
	}
	switch {
	case removedHybrid:
		a.report(rule, api, proto, list, line, fmt.Sprintf("hybrid PQ key exchange disabled: %s explicitly removes the hybrid group (%s); add %s back.", api, list, hybridTLS))
	case hasHybrid || defaults:
		return
	case hasDraft:
		a.report(rule, api, proto, list, line, fmt.Sprintf("hybrid PQ key exchange omitted: %s lists only the obsolete draft Kyber group (%s); replace it with %s.", api, list, hybridTLS))
	case hasClassical:
		a.report(rule, api, proto, list, line, fmt.Sprintf("hybrid PQ key exchange disabled/omitted: %s lists only classical groups (%s); add %s.", api, list, hybridTLS))
	}
}

// checkKex handles OpenSSH KexAlgorithms, with its +/-/^ prefixes.
func (a *analyzer) checkKex(rule, api, proto, list string, line int) {
	const want = "mlkem768x25519-sha256 (or sntrup761x25519-sha512)"
	if strings.HasPrefix(list, "+") || strings.HasPrefix(list, "^") {
		return // extends or reorders the defaults, hybrid stays enabled
	}
	hybrid := func(tok string) bool {
		t := strings.ToLower(tok)
		return strings.Contains(t, "mlkem") || strings.Contains(t, "sntrup")
	}
	if strings.HasPrefix(list, "-") {
		for _, tok := range strings.Split(strings.TrimPrefix(list, "-"), ",") {
			if hybrid(tok) {
				a.report(rule, api, proto, list, line, fmt.Sprintf("hybrid PQ key exchange disabled: %s removes %s from the OpenSSH defaults; keep %s enabled.", api, tok, want))
				return
			}
		}
		return
	}
	for _, tok := range strings.Split(list, ",") {
		if hybrid(tok) {
			return
		}
	}
	a.report(rule, api, proto, list, line, fmt.Sprintf("hybrid PQ key exchange disabled/omitted: %s lists only classical key exchange (%s); add %s.", api, list, want))
}

func (a *analyzer) checkGoCurves() {
	for _, m := range reGoCurves.FindAllStringSubmatchIndex(a.cleaned, -1) {
		body := a.cleaned[m[2]:m[3]]
		var items []string
		hybrid := false
		for _, it := range strings.Split(body, ",") {
			it = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(it), "tls."))
			if it == "" {
				continue
			}
			items = append(items, it)
			if strings.Contains(strings.ToLower(it), "mlkem") {
				hybrid = true
			}
		}
		if len(items) == 0 || hybrid {
			continue
		}
		list := strings.Join(items, ", ")
		a.report("config-go-curve-preferences", "tls.Config.CurvePreferences", "TLS", list, lineOf(a.cleaned, m[0]),
			fmt.Sprintf("hybrid PQ key exchange disabled/omitted: CurvePreferences lists only classical curves (%s), which switches off Go 1.24+'s default tls.%s; add tls.%s.", list, hybridTLS, hybridTLS))
	}
}

// checkGoDebug finds GODEBUG tlsmlkem=0 anywhere (env files, Dockerfiles, //go:debug).
func (a *analyzer) checkGoDebug() {
	text := a.orig
	if !strings.Contains(text, "tlsmlkem=0") && !strings.Contains(text, "tlskyber=0") {
		return
	}
	scan := a.cleaned
	if a.isGo { // //go:debug directives are comments
		var b strings.Builder
		for _, line := range a.lines {
			if m := reGoDebugDir.FindStringSubmatch(line); m != nil {
				b.WriteString(m[1])
			}
			b.WriteByte('\n')
		}
		scan = b.String()
	}
	for _, m := range reGoDebug.FindAllStringIndex(scan, -1) {
		line := lineOf(scan, m[0])
		a.report("config-go-godebug", "GODEBUG", "TLS", scan[m[0]:m[1]], line,
			fmt.Sprintf("hybrid PQ key exchange disabled: GODEBUG %s turns off Go's default %s key exchange; remove it.", scan[m[0]:m[1]], hybridTLS))
	}
}

// oidFor picks the OID of the first recognised classical group in a list.
func oidFor(list string) string {
	for _, tok := range splitList(strings.ToLower(list)) {
		tok = strings.TrimLeft(tok, "-!?*")
		tok = strings.TrimPrefix(tok, "tls.")
		switch {
		case strings.Contains(tok, "mlkem"), strings.Contains(tok, "sntrup"):
			continue
		case tok == "x25519" || tok == "curve25519-sha256" || tok == "curve25519-sha256@libssh.org" || tok == "curve25519":
			return "1.3.101.110"
		case tok == "x448":
			return "1.3.101.111"
		case strings.Contains(tok, "256") && (strings.Contains(tok, "p256") || strings.Contains(tok, "p-256") || strings.Contains(tok, "prime256") || strings.Contains(tok, "secp256r1") || strings.Contains(tok, "nistp256")):
			return "1.2.840.10045.3.1.7"
		case strings.Contains(tok, "384") && (strings.Contains(tok, "p384") || strings.Contains(tok, "p-384") || strings.Contains(tok, "secp384r1") || strings.Contains(tok, "nistp384")):
			return "1.3.132.0.34"
		case strings.Contains(tok, "521") && (strings.Contains(tok, "p521") || strings.Contains(tok, "p-521") || strings.Contains(tok, "secp521r1") || strings.Contains(tok, "nistp521")):
			return "1.3.132.0.35"
		}
	}
	return "1.3.101.110" // X25519 is the common default exchange
}

func (a *analyzer) report(rule, api, proto, list string, line int, msg string) {
	key := fmt.Sprintf("%d|%s|%s", line, rule, list)
	if a.seen[key] {
		return
	}
	a.seen[key] = true
	a.out = append(a.out, finding.Finding{
		RuleID:      rule,
		Title:       "Hybrid PQ key exchange disabled or omitted",
		Message:     msg + " Classical key exchange is exposed to harvest-now-decrypt-later attacks (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035.",
		Language:    Language,
		Library:     proto,
		File:        a.path,
		Line:        line,
		Column:      1,
		Snippet:     a.snippet(line),
		Severity:    "high",
		Primitive:   "key-agree",
		Quantum:     "vulnerable",
		Priority:    "key-exchange",
		Citations:   []string{"ir8547-deprecated-after-2030", "eu-high-risk-2030", "dnsc-inventory"},
		Remediation: remediation(rule),
		OID:         oidFor(list),
		Algorithm:   list,
		API:         api,
		Verdict:     "broken",
		Category:    "quantum-vulnerable",
	})
}

func remediation(rule string) string {
	switch rule {
	case "config-openssh-kex-algorithms":
		return "Add mlkem768x25519-sha256 (or sntrup761x25519-sha512@openssh.com) to KexAlgorithms, or drop the override to use the OpenSSH defaults."
	case "config-go-godebug":
		return "Remove the GODEBUG setting so Go negotiates X25519MLKEM768 by default."
	default:
		return "Add X25519MLKEM768 (hybrid with X25519) to the group list, or remove the override to use the library defaults."
	}
}
