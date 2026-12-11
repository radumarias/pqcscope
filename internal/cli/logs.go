// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/logscan"
	"github.com/radumarias/pqcscope/internal/severity"
)

// scanLogs streams every input through a fresh deterministic classifier and
// returns the aggregated findings with stable IDs.
func scanLogs(ctx context.Context, cmd *cobra.Command, inputs []string, maxLineBytes int) ([]finding.Finding, error) {
	warn := func(msg string) { fmt.Fprintf(cmd.ErrOrStderr(), "pqcscope: warning: %s\n", msg) }
	opts := logscan.Options{MaxLineBytes: maxLineBytes, Warn: warn}
	agg := logscan.NewAggregator()
	for _, in := range inputs {
		c, err := logscan.New(logscan.DefaultClassifier, opts)
		if err != nil {
			return nil, err
		}
		rc, err := logscan.Open(in, cmd.InOrStdin())
		if err != nil {
			return nil, err
		}
		// Slash-separated, so SARIF artifact URIs are valid on Windows too.
		source := filepath.ToSlash(in)
		if in == "-" {
			source = "stdin"
		}
		err = logscan.Stream(ctx, rc, source, c, maxLineBytes, agg)
		rc.Close()
		if err != nil {
			return nil, err
		}
	}
	out := agg.Findings()
	finding.AssignIDs(out, "")
	return out, nil
}

func newLogsCmd() *cobra.Command {
	var (
		format, output, failOn string
		maxLineBytes           int
	)
	cmd := &cobra.Command{
		Use:   "logs <file|-> [file...]",
		Short: "Scan server or application logs for negotiated quantum-vulnerable or weak cryptography (opt-in)",
		Long: `Stream log files line by line (use - for stdin; gzip is detected automatically)
and report quantum-vulnerable or weak algorithms that were actually negotiated,
in the same text, SARIF and CycloneDX 1.7 CBOM formats as source scans.

Detection is deterministic (regular expressions and a small state machine):
nginx, Apache and HAProxy TLS fields, OpenSSH sshd kex, host key, cipher and
MAC lines, Java JSSE handshake debug, OpenSSL and Go crypto/tls errors, and
JSON or logfmt fields such as ssl_cipher, tls.cipher or curve. No model is
involved and nothing leaves the machine.

Log scanning is separate from "pqcscope scan" and never runs unless asked for.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, a := range args {
				if a != "-" {
					if _, err := os.Stat(a); err != nil {
						return fmt.Errorf("log input %q: %w", a, err)
					}
				}
			}
			var threshold severity.Level
			gate := failOn != "" && !strings.EqualFold(strings.TrimSpace(failOn), "none")
			if gate {
				t, err := severity.Parse(failOn)
				if err != nil {
					return fmt.Errorf("--fail-on: %w", err)
				}
				threshold = t
			}
			parent := cmd.Context()
			if parent == nil {
				parent = context.Background()
			}
			ctx, cancel := signal.NotifyContext(parent, os.Interrupt)
			defer cancel()
			result, err := scanLogs(ctx, cmd, args, maxLineBytes)
			if err != nil {
				return err
			}
			body, err := render(format, logsTarget(format, args), result, nil)
			if err != nil {
				return err
			}
			if err := writeOutput(cmd.OutOrStdout(), output, body); err != nil {
				return err
			}
			if gate && threshold > severity.Info && finding.MaxSeverity(result) >= threshold {
				return &ExitError{Code: 2, Message: fmt.Sprintf("log findings at or above %s", strings.ToLower(failOn))}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: cbom, sarif, or text")
	cmd.Flags().StringVar(&output, "output", "", "Write the report to this file (default: stdout)")
	cmd.Flags().StringVar(&failOn, "fail-on", "none", "Exit 2 if log findings are at or above this severity (low, medium, high); none never exits 2")
	cmd.Flags().IntVar(&maxLineBytes, "max-line-bytes", logscan.DefaultMaxLineBytes, "Truncate log lines longer than this many bytes")
	return cmd
}

// logsTarget is the report target for log inputs: the comma-joined inputs
// for CBOM and text. SARIF gets "" because its target becomes a base directory
// put in front of every artifact URI, and log paths are already complete.
func logsTarget(format string, inputs []string) string {
	if strings.EqualFold(strings.TrimSpace(format), "sarif") {
		return ""
	}
	return strings.Join(inputs, ",")
}
