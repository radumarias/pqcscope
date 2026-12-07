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

	"github.com/spf13/cobra"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/report/cbom"
	"github.com/radumarias/pqcscope/internal/report/sarif"
	"github.com/radumarias/pqcscope/internal/report/schema"
	"github.com/radumarias/pqcscope/internal/report/text"
	"github.com/radumarias/pqcscope/internal/rules"
	"github.com/radumarias/pqcscope/internal/scan"
	"github.com/radumarias/pqcscope/internal/severity"
	"github.com/radumarias/pqcscope/internal/version"
)

func newScanCmd() *cobra.Command {
	var (
		format   string
		output   string
		failOn   string
		rulesDir string
		langs    []string
		validate bool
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
			result, err := scan.DirWithOptions(args[0], loaded, scan.Options{Languages: selected})
			if err != nil {
				return err
			}

			body, err := render(format, args[0], result)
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
			if finding.MaxSeverity(result) >= threshold && threshold > severity.Info {
				return &ExitError{Code: 2, Message: fmt.Sprintf("findings at or above %s", strings.ToLower(failOn))}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: cbom, sarif, or text")
	cmd.Flags().StringVar(&output, "output", "", "Write the report to this file (default: stdout)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit 2 if findings are at or above this severity (low, medium, high)")
	cmd.Flags().StringSliceVar(&langs, "lang", nil, "Only scan these languages (java, python, go, node, rust); comma-separated or repeated. Default: all")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "Load additional YAML rule packs from this directory")
	cmd.Flags().BoolVar(&validate, "validate", false, "Validate cbom/sarif output against the embedded CycloneDX 1.7 / SARIF 2.1.0 JSON schemas before writing it")
	return cmd
}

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

func render(format, root string, findings []finding.Finding) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text", "txt", "md":
		return text.Render(findings), nil
	case "cbom":
		return cbom.Render(cbom.Meta{ToolName: "pqcscope", ToolVersion: version.Version, Target: root}, findings)
	case "sarif":
		return sarif.Render(sarif.Meta{ToolName: "pqcscope", ToolVersion: version.Version, InformationURI: "https://github.com/radumarias/pqcscope"}, findings)
	default:
		return nil, fmt.Errorf("unknown --format %q (want cbom, sarif, or text)", format)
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
