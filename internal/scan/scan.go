// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/radumarias/pqcscope/internal/coverage"
	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/rules"
	configdetect "github.com/radumarias/pqcscope/internal/scan/config"
	javadetect "github.com/radumarias/pqcscope/internal/scan/java"
	ktdetect "github.com/radumarias/pqcscope/internal/scan/kotlin"
	phpdetect "github.com/radumarias/pqcscope/internal/scan/php"
	swiftdetect "github.com/radumarias/pqcscope/internal/scan/swift"
	"github.com/radumarias/pqcscope/internal/scan/treesitter"
)

const maxFileBytes = 2 << 20

var skipDirs = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"vendor":       {},
	"target":       {},
	"dist":         {},
	"build":        {},
	".idea":        {},
}

// Options narrows a scan.
type Options struct {
	// Languages limits the scan to these languages (java, python, go, node,
	// rust, config). Empty means every supported language. Use ParseLanguages to
	// normalise user input.
	Languages []string

	// Coverage, when set, records what the scan could not assess (see
	// internal/coverage). Nil records nothing.
	Coverage *coverage.Collector

	// pyIndex is the project symbol table for the Python detector, built
	// by DirWithOptions (cgo builds only).
	pyIndex *treesitter.PyIndex
	// helmCharts holds the directories (as walked) that contain a Chart.yaml.
	// The config detector skips Go template files (.tpl, .tmpl) below them.
	helmCharts map[string]bool
}

// ParseLanguages normalises a --lang value such as "java,ts" into canonical
// language names and rejects unknown ones.
func ParseLanguages(values []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p == "" {
				continue
			}
			switch p {
			case "js", "javascript", "ts", "typescript", "node":
				p = "node"
			case "conf", "configs", "configuration":
				p = "config"
			case "golang":
				p = "go"
			case "py":
				p = "python"
			case "rs":
				p = "rust"
			case "kt", "kts":
				p = "kotlin"
			}
			known := false
			for _, l := range Languages() {
				if l == p {
					known = true
				}
			}
			if !known {
				return nil, fmt.Errorf("unknown language %q (want %s)", part, strings.Join(Languages(), ", "))
			}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func (o Options) wants(lang string) bool {
	if len(o.Languages) == 0 {
		return true
	}
	for _, l := range o.Languages {
		if l == lang {
			return true
		}
	}
	return false
}

// Dir walks root and applies loaded rules to every supported language.
func Dir(root string, loaded []rules.Rule) ([]finding.Finding, error) {
	return DirWithOptions(root, loaded, Options{})
}

// DirWithOptions walks root and applies loaded rules. The current engine matches the
// rule Pattern substring and records a finding for every matching line.
// Rust, Go and Java files are additionally analysed by the tree-sitter layer
// (internal/scan/treesitter; Java also by the lexer fallback), and YAML
// substring hits on lines those detectors already reported are dropped.
func DirWithOptions(root string, loaded []rules.Rule, opts Options) ([]finding.Finding, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	var locks []lockFile
	var pyDeps, nodeDeps []string
	if !info.IsDir() {
		if nodeDepFormat(root) != "" {
			if !opts.wants("node") {
				opts.Coverage.Add(coverage.NotSelected, "node", filepath.Base(root), notSelectedDetail)
				return nil, nil
			}
			return nodeDepFindings(filepath.Dir(root), []string{root})
		}
		if pyDepFormat(root) != "" {
			if !opts.wants("python") {
				opts.Coverage.Add(coverage.NotSelected, "python", filepath.Base(root), notSelectedDetail)
				return nil, nil
			}
			return pyDepFindings(filepath.Dir(root), []string{root})
		}
		if isCargoLock(root) {
			if opts.wants("rust") {
				if lf, ok, err := readLock(root, filepath.Dir(root)); err != nil {
					return nil, err
				} else if ok {
					locks = append(locks, lf)
				}
			}
			return lockFindings(nil, locks), nil
		}
		f, err := scanFile(root, filepath.Dir(root), loaded, opts)
		if err != nil {
			return nil, err
		}
		return f, nil
	}

	if treesitter.Available && opts.wants("python") {
		opts.pyIndex = buildPyIndex(root)
	}
	var out []finding.Finding
	opts.helmCharts = map[string]bool{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := relPath(root, path)
		if d.IsDir() {
			if _, skip := skipDirs[d.Name()]; skip {
				if detail, report := skipDirDetail[d.Name()]; report {
					opts.Coverage.Add(coverage.SkippedDirectory, d.Name(), rel, detail)
				}
				return filepath.SkipDir
			}
			if fi, err := os.Lstat(filepath.Join(path, "Chart.yaml")); err == nil && fi.Mode().IsRegular() {
				opts.helmCharts[path] = true
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			opts.Coverage.Add(coverage.Symlink, "symlink", rel, "symbolic links are not followed")
			return nil
		}
		if isCargoLock(path) {
			if opts.wants("rust") {
				lf, ok, err := readLock(path, root)
				if err != nil {
					return err
				}
				if ok {
					locks = append(locks, lf)
				} else {
					noteUnreadable(opts.Coverage, path, rel, maxLockBytes)
				}
			} else {
				opts.Coverage.Add(coverage.NotSelected, "rust", rel, notSelectedDetail)
			}
			return nil
		}
		if pyDepFormat(path) != "" {
			if opts.wants("python") {
				if tooLarge(path, maxLockBytes) {
					opts.Coverage.File(coverage.TooLarge, rel, 0, sizeDetail(maxLockBytes))
				} else {
					pyDeps = append(pyDeps, path)
				}
			} else {
				opts.Coverage.Add(coverage.NotSelected, "python", rel, notSelectedDetail)
			}
			return nil
		}
		if nodeDepFormat(path) != "" {
			if opts.wants("node") {
				if tooLarge(path, maxLockBytes) {
					opts.Coverage.File(coverage.TooLarge, rel, 0, sizeDetail(maxLockBytes))
				} else {
					nodeDeps = append(nodeDeps, path)
				}
			} else {
				opts.Coverage.Add(coverage.NotSelected, "node", rel, notSelectedDetail)
			}
			return nil
		}
		hits, err := scanFile(path, root, loaded, opts)
		if err != nil {
			return err
		}
		out = append(out, hits...)
		return nil
	})
	if err != nil {
		return out, err
	}
	out = lockFindings(out, locks)
	if len(pyDeps) > 0 {
		py, err := pyDepFindings(root, pyDeps)
		if err != nil {
			return out, err
		}
		out = append(out, py...)
	}
	if len(nodeDeps) > 0 {
		nd, err := nodeDepFindings(root, nodeDeps)
		if err != nil {
			return out, err
		}
		out = append(out, nd...)
	}
	return out, nil
}

func scanFile(path, root string, loaded []rules.Rule, opts Options) ([]finding.Finding, error) {
	lang := languageFor(path)
	runLang := lang != "" && opts.wants(lang)
	// The config detector (hybrid PQ key exchange disabled or omitted) also
	// reads Go and Java sources, so it is selected by "config", not by the
	// file's own language.
	runConfig := opts.wants("config") && configdetect.Recognize(path)
	rel := filepath.ToSlash(path)
	if root != "" {
		rel = relPath(root, path)
	}
	if runConfig && lang == "" && opts.inHelmChart(path) && isGoTemplate(path) {
		// A Helm chart template (templates/_helpers.tpl and the like) is Go
		// template source rendered by Helm, not a TLS or SSH config. Its
		// rendered output is what pqcscope-infra checks.
		runConfig = false
		opts.Coverage.File(coverage.UnsupportedFile, rel, 0, "Helm chart template (.tpl/.tmpl inside a directory with Chart.yaml); the config detector does not read Go templates")
	}
	// A file of an unsupported language or format is listed even when the
	// config detector reads it (a shell script with openssl -groups, a YAML
	// lockfile): that detector only looks for TLS and SSH settings.
	unsupported := false
	if lang == "" && opts.Coverage != nil {
		if reason, subject, detail, ok := coverage.Unsupported(path); ok {
			opts.Coverage.Add(reason, subject, rel, detail)
			unsupported = true
		}
	}
	if !runLang && !runConfig {
		switch {
		case lang != "":
			opts.Coverage.Add(coverage.NotSelected, lang, rel, notSelectedDetail)
		case !unsupported && configdetect.Recognize(path):
			opts.Coverage.Add(coverage.NotSelected, "config", rel, notSelectedDetail)
		}
		return nil, nil
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(body) > maxFileBytes {
		opts.Coverage.File(coverage.TooLarge, rel, 0, sizeDetail(maxFileBytes))
		return nil, nil
	}
	if bytes.IndexByte(body, 0) >= 0 {
		opts.Coverage.File(coverage.Binary, rel, 0, "contains NUL bytes; not read as source")
		return nil, nil
	}
	if runLang && opts.Coverage != nil && !isManifest(path) {
		if !treesitter.Available && !pureGoLanguages[lang] {
			opts.Coverage.Add(coverage.DetectorDisabled, lang, rel, noCgoDetail(lang))
		} else if line := treesitter.SyntaxErrorLine(lang, path, body); line > 0 {
			opts.Coverage.File(coverage.ParseError, rel, line, "syntax error; code in the broken region may not be assessed")
		}
	}

	var out []finding.Finding
	if runConfig {
		out = append(out, configdetect.Analyze(rel, body)...)
	}
	if !runLang {
		return out, nil
	}
	// Language detectors. Rust, Go, Java, Python and Node go through the tree-sitter
	// layer (internal/scan/treesitter); Java keeps the lexer + regex detector
	// as a fallback and the two are merged by mergeJava. Python keeps the YAML
	// substring rules as its fallback: with cgo the tree-sitter detector
	// supersedes python-rsa-generate-private-key (same rule ID) and any other
	// YAML hit on a line it already reported is dropped below; without cgo the
	// YAML rules run alone. Node (TypeScript/JavaScript) works the same way
	// as Python, with the YAML rules matched over the jslex.go views.
	// go.mod and Cargo.toml are read by line-based
	// manifest checks.
	var lf []finding.Finding
	switch lang {
	case "java":
		lf = mergeJava(treesitter.AnalyzeJava(rel, body), javadetect.Analyze(rel, body))
	case "go":
		if filepath.Base(path) == "go.mod" {
			lf = treesitter.AnalyzeGoMod(rel, body)
		} else {
			lf = treesitter.AnalyzeGo(rel, body)
		}
	case "python":
		lf = treesitter.AnalyzePythonProject(rel, body, opts.pyIndex)
	case "node":
		lf = treesitter.AnalyzeNode(rel, body)
	case "rust":
		if filepath.Base(path) == "Cargo.toml" {
			lf = treesitter.AnalyzeCargo(rel, body)
			if hasRingFeatureFinding(lf) {
				lf = treesitter.NoteRingResolution(lf, findCargoLock(path, root))
			}
		} else {
			lf = treesitter.AnalyzeRust(rel, body)
		}
	case "php":
		lf = phpdetect.Analyze(rel, body)
	case "kotlin":
		lf = ktdetect.Analyze(rel, body)
	case "swift":
		lf = swiftdetect.Analyze(rel, body)
	}
	if runConfig && lang == "go" {
		lf = dropConfigDuplicates(lf, out)
	}
	covered := map[int]bool{}
	for _, f := range lf {
		covered[f.Line] = true
	}
	out = append(out, lf...)
	if isManifest(path) {
		return out, nil
	}
	lines := strings.Split(string(body), "\n")
	// Python lines are matched against a lexed view (pylex.go): comments and
	// docstrings never match, and a pattern without a quote character never
	// matches inside a string literal. Snippets come from the original lines.
	codeLines, textLines := lines, lines
	// Node lines use the same two views from jslex.go.
	switch lang {
	case "python":
		code, text := pyMask(body)
		codeLines = strings.Split(string(code), "\n")
		textLines = strings.Split(string(text), "\n")
	case "node":
		code, text := jsMask(body)
		codeLines = strings.Split(string(code), "\n")
		textLines = strings.Split(string(text), "\n")
	}
	for _, rule := range loaded {
		if !languageMatch(rule.Language, lang) {
			continue
		}
		if treesitter.Available && supersededRules[rule.ID] {
			continue // the tree-sitter detector reports this under the same rule ID
		}
		if rule.Pattern == "" {
			continue
		}
		view := codeLines
		if strings.ContainsAny(rule.Pattern, `"'`) {
			view = textLines
		}
		for i, line := range lines {
			col := strings.Index(view[i], rule.Pattern)
			if col < 0 {
				continue
			}
			if covered[i+1] {
				continue // a language detector already reported this line
			}
			out = append(out, finding.Finding{
				RuleID:      rule.ID,
				Title:       rule.Title,
				Message:     firstNonEmpty(rule.Description, rule.Title, rule.ID),
				Language:    lang,
				Library:     rule.Library,
				File:        rel,
				Line:        i + 1,
				Column:      col + 1,
				Snippet:     strings.TrimSpace(line),
				Severity:    rule.Severity,
				Primitive:   rule.Primitive,
				Quantum:     rule.Quantum,
				Priority:    rule.Priority,
				Citations:   append([]string(nil), rule.Citations...),
				Remediation: rule.Remediation,
				OID:         rule.OID,
			})
		}
	}
	return out, nil
}

const notSelectedDetail = "left out by --lang"

// skipDirDetail explains the skipped directories that are reported. .git and
// .idea are skipped without a report: they hold no project source.
var skipDirDetail = map[string]string{
	"node_modules": "not walked; Node dependencies are checked from lockfiles",
	"vendor":       "not walked; vendored code is not scanned",
	"target":       "not walked (build output)",
	"dist":         "not walked (build output)",
	"build":        "not walked (build output)",
}

func relPath(root, path string) string {
	if r, err := filepath.Rel(root, path); err == nil {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(path)
}

func sizeDetail(limit int) string {
	return fmt.Sprintf("larger than %d MiB; not read", limit>>20)
}

func tooLarge(path string, limit int) bool {
	st, err := os.Stat(path)
	return err == nil && st.Size() > int64(limit)
}

// noteUnreadable records why readLock skipped a file: over the size limit,
// or binary.
func noteUnreadable(c *coverage.Collector, path, rel string, limit int) {
	if tooLarge(path, limit) {
		c.File(coverage.TooLarge, rel, 0, sizeDetail(limit))
		return
	}
	c.File(coverage.Binary, rel, 0, "contains NUL bytes; not read")
}

func noCgoDetail(lang string) string {
	if lang == "java" {
		return "built without cgo: tree-sitter detector not compiled in; only the pure-Go Java lexer ran"
	}
	return "built without cgo: tree-sitter detector not compiled in; only the built-in YAML substring rules ran"
}

func languageFor(path string) string {
	switch filepath.Base(path) {
	case "go.mod":
		return "go"
	case "Cargo.toml", "Cargo.lock":
		return "rust"
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".java":
		return "java"
	case ".py":
		return "python"
	case ".go":
		return "go"
	case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		return "node"
	case ".rs":
		return "rust"
	case ".php":
		return "php"
	case ".kt", ".kts":
		return "kotlin"
	case ".swift":
		return "swift"
	default:
		return ""
	}
}

// supersededRules are built-in substring rules that the tree-sitter layer
// replaces (it emits the same rule IDs, or for the node-yaml-* fallbacks the
// detector's own node-* rule IDs, without matching comments, strings or
// look-alike local names). They still run in CGO_ENABLED=0 builds, where the
// tree-sitter layer is absent.
var supersededRules = map[string]bool{
	"go-rsa-generate-key":             true,
	"rust-rsa-private-key-new":        true,
	"python-rsa-generate-private-key": true,
	"node-rsa-generate-keypair":       true,
	"node-jwt-rs256":                  true,
	"node-yaml-rsa-keypair-async":     true,
	"node-yaml-ec-keypair":            true,
	"node-yaml-createecdh":            true,
	"node-yaml-md5":                   true,
	"node-yaml-sha1":                  true,
	"node-yaml-aes128-cipher":         true,
	"node-yaml-des-cipher":            true,
}

func isManifest(path string) bool {
	b := filepath.Base(path)
	return b == "go.mod" || b == "Cargo.toml" || b == "Cargo.lock"
}

// mergeJava combines the tree-sitter Java findings (primary) with the
// lexer/regex fallback (javadetect.Analyze). The key is (line, rule ID): a
// fallback finding is kept only when the tree-sitter layer reported nothing
// for the same rule on the same line. This keeps every tree-sitter result,
// fills in what only the fallback covers (hardcoded keys via pemHeaderRe /
// longBlobRe masking, JWT constants, TLS named groups, digest helpers, key
// specs) and anything the tree-sitter pass could not resolve, and never
// reports the same getInstance / key size / curve twice. Without cgo the
// tree-sitter side is empty and the fallback is used as is.
func mergeJava(ts, fallback []finding.Finding) []finding.Finding {
	type key struct {
		line int
		rule string
	}
	seen := map[key]bool{}
	out := make([]finding.Finding, 0, len(ts)+len(fallback))
	for _, f := range ts {
		seen[key{f.Line, f.RuleID}] = true
		out = append(out, f)
	}
	for _, f := range fallback {
		if !seen[key{f.Line, f.RuleID}] {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Column < out[j].Column
	})
	return out
}

// dropConfigDuplicates removes the Go detector's CurvePreferences finding
// when the config detector already reported the same line (both run in the
// default scan).
func dropConfigDuplicates(lf, config []finding.Finding) []finding.Finding {
	lines := map[int]bool{}
	for _, f := range config {
		lines[f.Line] = true
	}
	out := lf[:0]
	for _, f := range lf {
		if f.RuleID == "go-tls-curve-preferences" && lines[f.Line] {
			continue
		}
		out = append(out, f)
	}
	return out
}

func languageMatch(ruleLang, fileLang string) bool {
	a := strings.ToLower(strings.TrimSpace(ruleLang))
	b := strings.ToLower(fileLang)
	if a == b {
		return true
	}
	if a == "javascript" || a == "typescript" {
		return b == "node"
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			return v
		}
	}
	return ""
}

// Languages scanned ("config" is the TLS/SSH configuration detector). Used by tests and help text.
func Languages() []string {
	return []string{"java", "python", "go", "node", "rust", "php", "kotlin", "swift", "config"}
}

// pureGoLanguages are detected by the pure-Go lexer detectors
// (internal/scan/lexdetect), which run the same with and without cgo.
var pureGoLanguages = map[string]bool{"php": true, "kotlin": true, "swift": true}

// maxLockBytes is the size limit for a Cargo.lock; lockfiles of large
// workspaces are bigger than ordinary sources.
const maxLockBytes = 16 << 20

type lockFile struct {
	rel  string
	body []byte
}

func isCargoLock(path string) bool { return filepath.Base(path) == "Cargo.lock" }

func readLock(path, root string) (lockFile, bool, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return lockFile{}, false, err
	}
	if len(body) > maxLockBytes || bytes.IndexByte(body, 0) >= 0 {
		return lockFile{}, false, nil
	}
	rel := path
	if r, err := filepath.Rel(root, path); err == nil {
		rel = r
	}
	return lockFile{rel: filepath.ToSlash(rel), body: body}, true, nil
}

// lockFindings analyses the collected Cargo.lock files and appends their
// findings to out. A crate that a workspace crate depends on directly keeps
// the Cargo.toml finding: its lockfile finding is dropped when a Cargo.toml
// at or below the lockfile's directory already reported the same crate.
func lockFindings(out []finding.Finding, locks []lockFile) []finding.Finding {
	for _, lf := range locks {
		dir := pathpkg.Dir(lf.rel)
		for _, hit := range treesitter.AnalyzeCargoLock(lf.rel, lf.body) {
			if hit.Direct && reportedInManifest(out, dir, hit.Crate) {
				continue
			}
			out = append(out, hit.Finding)
		}
	}
	return out
}

func reportedInManifest(out []finding.Finding, dir, crate string) bool {
	norm := func(s string) string { return strings.ReplaceAll(s, "_", "-") }
	for _, f := range out {
		if f.RuleID != "rust-cargo-dependency" && f.RuleID != "rust-cargo-rustls-ring" {
			continue
		}
		if norm(f.Library) != norm(crate) {
			continue
		}
		if dir == "." || f.File == dir || strings.HasPrefix(f.File, dir+"/") {
			return true
		}
	}
	return false
}

func hasRingFeatureFinding(fs []finding.Finding) bool {
	for _, f := range fs {
		if f.RuleID == "rust-cargo-tls-backend" || f.RuleID == "rust-cargo-rustls-ring" {
			return true
		}
	}
	return false
}

// findCargoLock returns the Cargo.lock next to a manifest or in the nearest
// parent directory up to root, or nil.
func findCargoLock(manifest, root string) []byte {
	dir := filepath.Dir(manifest)
	for {
		if b, err := os.ReadFile(filepath.Join(dir, "Cargo.lock")); err == nil {
			return b
		}
		if dir == root || dir == filepath.Dir(dir) {
			return nil
		}
		dir = filepath.Dir(dir)
	}
}

// maxPyIndexFiles bounds how many Python files the project symbol table
// covers; a larger tree is analysed file by file without cross-file tracking.
const maxPyIndexFiles = 20000

// buildPyIndex reads the Python files under root (same filters as the scan)
// and builds the project symbol table in two passes: imports and constants,
// then wrapper functions.
func buildPyIndex(root string) *treesitter.PyIndex {
	type src struct {
		rel  string
		body []byte
	}
	var files []src
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if _, skip := skipDirs[d.Name()]; skip {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || languageFor(path) != "python" || filepath.Base(path) == "go.mod" {
			return nil
		}
		if len(files) >= maxPyIndexFiles {
			return filepath.SkipAll
		}
		body, err := os.ReadFile(path)
		if err != nil || len(body) > maxFileBytes || bytes.IndexByte(body, 0) >= 0 {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		files = append(files, src{filepath.ToSlash(rel), body})
		return nil
	})
	if len(files) < 2 {
		return nil
	}
	rels := make([]string, len(files))
	for i, f := range files {
		rels[i] = f.rel
	}
	rootName := filepath.Base(root)
	if abs, err := filepath.Abs(root); err == nil {
		rootName = filepath.Base(abs)
	}
	ix := treesitter.NewPyIndex(rootName, rels)
	for _, f := range files {
		ix.Add(f.rel, f.body)
	}
	for _, f := range files {
		ix.AddWrappers(f.rel, f.body)
	}
	return ix
}

// isGoTemplate reports whether path is a Go text/template file as Helm uses
// them (.tpl, .tmpl).
func isGoTemplate(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".tpl", ".tmpl":
		return true
	}
	return false
}

// inHelmChart reports whether path is below a directory holding Chart.yaml.
func (o Options) inHelmChart(path string) bool {
	if len(o.helmCharts) == 0 {
		return false
	}
	for dir := filepath.Dir(path); ; {
		if o.helmCharts[dir] {
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}
