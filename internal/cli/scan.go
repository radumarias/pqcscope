// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/radumarias/pqcscope/internal/baseline"
	"github.com/radumarias/pqcscope/internal/coverage"
	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/pathclass"
	"github.com/radumarias/pqcscope/internal/report/cbom"
	"github.com/radumarias/pqcscope/internal/report/sarif"
	"github.com/radumarias/pqcscope/internal/report/schema"
	"github.com/radumarias/pqcscope/internal/report/text"
	"github.com/radumarias/pqcscope/internal/rules"
	"github.com/radumarias/pqcscope/internal/scan"
	"github.com/radumarias/pqcscope/internal/severity"
	"github.com/radumarias/pqcscope/internal/version"
	"github.com/radumarias/pqcscope/internal/waiver"
)

func newScanCmd() *cobra.Command {
	var (
		format   string
		output   string
		failOn   string
		rulesDir string
		langs    []string
		validate bool
		basePath string
		waivers  string

		failOnIncludeNonProduct bool
		pathClasses             []string
	)
	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "Scan a path for quantum-vulnerable cryptography",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkScanTarget(args[0]); err != nil {
				return err
			}
			loaded, err := rules.Load(rulesDir)
			if err != nil {
				return err
			}
			selected, err := scan.ParseLanguages(langs)
			if err != nil {
				return fmt.Errorf("--lang: %w", err)
			}
			cov := &coverage.Collector{}
			result, err := scan.DirWithOptions(args[0], loaded, scan.Options{Languages: selected, Coverage: cov})
			if err != nil {
				return err
			}

			var overrides []pathclass.Override
			for _, pc := range pathClasses {
				o, err := pathclass.ParseOverride(pc)
				if err != nil {
					return fmt.Errorf("--path-class: %w", err)
				}
				overrides = append(overrides, o)
			}
			pathclass.Classifier{Overrides: overrides}.Tag(result)
			finding.AssignIDs(result, repoRelativeDir(args[0]))
			if basePath != "" {
				set, err := baseline.Load(basePath)
				if err != nil {
					return fmt.Errorf("--baseline: %w", err)
				}
				baseline.Apply(result, set)
			}
			if waivers != "" {
				ws, err := waiver.Load(waivers)
				if err != nil {
					return fmt.Errorf("--waivers: %w", err)
				}
				res := waiver.Apply(result, ws, now())
				for _, w := range res.Expired {
					fmt.Fprintf(cmd.ErrOrStderr(), "pqcscope: warning: waiver %s expired on %s; the finding counts again (%s)\n", w.ID, w.Expires, w.Reason)
				}
				for _, w := range res.Unused {
					fmt.Fprintf(cmd.ErrOrStderr(), "pqcscope: warning: waiver %s matches no finding; remove it if the finding was fixed\n", w.ID)
				}
			}

			body, err := render(format, args[0], result, cov.Entries())
			if err != nil {
				return err
			}
			if validate {
				if err := validateReport(format, body); err != nil {
					return err
				}
			}
			if err := writeOutput(cmd.OutOrStdout(), output, body); err != nil {
				return err
			}

			if failOn == "" {
				return nil
			}
			threshold, err := severity.Parse(failOn)
			if err != nil {
				return fmt.Errorf("--fail-on: %w", err)
			}
			// By default only product-path findings trip the gate; test, vendor
			// and docs findings are still reported and tagged.
			// Waived findings and, with --baseline, findings already in the
			// baseline never trip it: a pull request fails only on findings it
			// introduces.
			keep := func(f finding.Finding) bool {
				if f.Waived || f.InBaseline() {
					return false
				}
				return failOnIncludeNonProduct || f.IsProduct()
			}
			if finding.MaxSeverityWhere(result, keep) >= threshold && threshold > severity.Info {
				what := "findings"
				if basePath != "" {
					what = "new findings (not in the baseline)"
				}
				return &ExitError{Code: 2, Message: fmt.Sprintf("%s at or above %s", what, strings.ToLower(failOn))}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: cbom, sarif, or text")
	cmd.Flags().StringVar(&output, "output", "", "Write the report to this file (default: stdout)")
	cmd.Flags().StringVar(&failOn, "fail-on", "none", "Exit 2 if findings are at or above this severity (low, medium, high); none never exits 2")
	cmd.Flags().BoolVar(&failOnIncludeNonProduct, "fail-on-include-nonproduct", false, "Also let findings in test, vendor and docs paths trip --fail-on (default: only product paths do)")
	cmd.Flags().StringArrayVar(&pathClasses, "path-class", nil, "Override the path class: glob=class, class is product, test, vendor or docs (repeatable; first match wins), e.g. 'integration/**=test'")
	cmd.Flags().StringSliceVar(&langs, "lang", nil, "Only scan these languages (java, python, go, node, rust, php, kotlin, swift, config); comma-separated or repeated. Default: all")
	cmd.Flags().StringVar(&basePath, "baseline", "", "Pull-request ratchet: an earlier pqcscope report (SARIF, CBOM or text) of the base ref; findings whose ID is in it are marked unchanged and do not trip --fail-on")
	cmd.Flags().BoolVar(&validate, "validate", false, "Check a cbom or sarif report against the embedded CycloneDX 1.7 / SARIF 2.1.0 JSON schemas before writing it; exit 1 if it does not conform")
	cmd.Flags().StringVar(&waivers, "waivers", "", "YAML waiver file that accepts known findings by ID (id, reason, optional expires YYYY-MM-DD); waived findings are reported as waived and do not trip --fail-on")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "Load additional YAML rule packs from this directory")
	return cmd
}

// now is the clock used for waiver expiry; tests replace it.
var now = time.Now

var gitURLRe = regexp.MustCompile(`^(?:[a-zA-Z][a-zA-Z0-9+.-]*://|git@[^:/\s]+:)`)

// checkScanTarget rejects what scan cannot read, with a message: git URLs
// (scan takes a local path) and paths that do not exist.
func checkScanTarget(target string) error {
	if _, err := os.Stat(target); err == nil {
		return nil
	}
	if gitURLRe.MatchString(target) {
		return fmt.Errorf("%q is a URL: pqcscope scan takes a local path, not a git URL; clone the repository first (git clone %s) and scan the clone", target, target)
	}
	if _, err := os.Stat(target); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("path %q does not exist", target)
		}
		return fmt.Errorf("cannot read %q: %w", target, err)
	}
	return nil
}

func render(format, root string, findings []finding.Finding, notAssessed []coverage.Entry) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text", "txt", "md":
		return text.RenderReport(findings, notAssessed), nil
	case "cbom":
		return cbom.Render(cbom.Meta{ToolName: "pqcscope", ToolVersion: version.Version, Target: root, NotAssessed: notAssessed}, findings)
	case "sarif":
		return sarif.Render(sarif.Meta{
			ToolName:       "pqcscope",
			ToolVersion:    version.Version,
			InformationURI: "https://github.com/radumarias/pqcscope",
			BaseDir:        repoRelativeDir(root),
			NotAssessed:    notAssessed,
		}, findings)
	default:
		return nil, fmt.Errorf("unknown --format %q (want cbom, sarif, or text)", format)
	}
}

// repoRelativeDir returns the directory that finding paths are relative to
// (target, or its parent when target is a file) as a slash-separated path from
// the root of the Git work tree around it. It returns "" when that directory is
// the root of the work tree, or is in no work tree.
func repoRelativeDir(target string) string {
	dir, err := filepath.Abs(target)
	if err != nil {
		return ""
	}
	info, err := os.Stat(dir)
	if err != nil {
		return ""
	}
	if !info.IsDir() {
		dir = filepath.Dir(dir)
	}
	// Git stores a file under its real path, so a symlinked directory on the
	// way to the scanned path must not end up in the prefix.
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	for top := dir; ; top = filepath.Dir(top) {
		// .git is a directory in a clone, and a file in a worktree or a submodule.
		if _, err := os.Lstat(filepath.Join(top, ".git")); err == nil {
			rel, err := filepath.Rel(top, dir)
			if err != nil || rel == "." {
				return ""
			}
			return filepath.ToSlash(rel)
		}
		if top == filepath.Dir(top) {
			return ""
		}
	}
}

// validateReport checks a rendered cbom or sarif report against its vendored
// JSON schema. Text output has no schema and always passes.
func validateReport(format string, body []byte) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "cbom":
		return schema.ValidateCBOM(body)
	case "sarif":
		return schema.ValidateSARIF(body)
	}
	return nil
}

func writeOutput(w io.Writer, path string, body []byte) error {
	if path == "" {
		_, err := w.Write(body)
		if err != nil {
			return err
		}
		if len(body) > 0 && body[len(body)-1] != '\n' {
			_, err = w.Write([]byte("\n"))
		}
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, body, 0o644)
}
