// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/radumarias/pqcscope/internal/advisor"
	"github.com/radumarias/pqcscope/internal/finding"
	"github.com/radumarias/pqcscope/internal/logscan"
	"github.com/radumarias/pqcscope/internal/model"
	"github.com/radumarias/pqcscope/internal/severity"
)

// logFlags are the log-pipeline flags shared by `scan --logs` and `logs`.
type logFlags struct {
	classifier   string
	modelBackend string
	batchSize    int
	maxLineBytes int
	budgetTokens int
	failOnModel  bool
}

func (l *logFlags) register(fs *pflag.FlagSet) {
	var names []string
	for _, b := range logscan.Backends() {
		n := b.Name
		if b.Experimental {
			n += " (experimental, opt-in)"
		}
		names = append(names, n)
	}
	fs.StringVar(&l.classifier, "classifier", logscan.DefaultClassifier, "Log classifier backend: "+strings.Join(names, ", "))
	fs.StringVar(&l.modelBackend, "model-backend", "clairic", "EXPERIMENTAL: model provider for --classifier clairic and --advisor: clairic (Cloudflare Workers AI; needs CLOUDFLARE_ACCOUNT_ID, CLOUDFLARE_API_TOKEN) or openai (OpenAI-compatible/local; needs PQCSCOPE_LLM_BASE_URL, PQCSCOPE_LLM_MODEL). Sends snippets off the machine")
	fs.IntVar(&l.batchSize, "batch-size", 32, "EXPERIMENTAL: log lines per model request (--classifier clairic)")
	fs.IntVar(&l.maxLineBytes, "max-line-bytes", logscan.DefaultMaxLineBytes, "Truncate log lines longer than this many bytes")
	fs.IntVar(&l.budgetTokens, "model-budget-tokens", 0, "EXPERIMENTAL: stop calling the model after this many input tokens (0 = no limit; Clairic bills $0.10 per million input tokens, once per pass)")
	fs.BoolVar(&l.failOnModel, "fail-on-include-model", false, "EXPERIMENTAL: let model-extracted (source=clairic) findings count toward --fail-on (default: excluded)")
}

// advisorFlags configure the optional second pass.
type advisorFlags struct {
	backend   string
	threshold float64
	timeout   time.Duration
	cache     string
}

func (a *advisorFlags) register(fs *pflag.FlagSet) {
	fs.StringVar(&a.backend, "advisor", "", "EXPERIMENTAL, off by default: second-pass advisory on ambiguous findings using a model backend (clairic or openai). Annotation only: never changes findings, severity, CBOM components or the exit code")
	fs.Float64Var(&a.threshold, "advisor-threshold", advisor.DefaultThreshold, "EXPERIMENTAL: only findings with deterministic confidence below this are sent to --advisor")
	fs.DurationVar(&a.timeout, "advisor-timeout", 30*time.Second, "EXPERIMENTAL: time limit for the whole --advisor pass")
	fs.StringVar(&a.cache, "advisor-cache", "", "EXPERIMENTAL: JSON file caching advisories by model id + prompt version + fingerprint")
}

func newBackend(name string, budget int) (model.Backend, error) {
	b, err := model.FromName(name)
	if err != nil {
		return nil, err
	}
	return &model.Budgeted{Backend: b, MaxInputTokens: budget}, nil
}

func warnTo(cmd *cobra.Command) func(string) {
	return func(msg string) { fmt.Fprintf(cmd.ErrOrStderr(), "pqcscope: warning: %s\n", msg) }
}

// scanLogs streams every input through a fresh classifier instance.
func scanLogs(ctx context.Context, cmd *cobra.Command, inputs []string, lf logFlags) ([]finding.Finding, error) {
	opts := logscan.Options{MaxLineBytes: lf.maxLineBytes, Warn: warnTo(cmd)}
	if lf.classifier == "clairic" {
		b, err := newBackend(lf.modelBackend, lf.budgetTokens)
		if err != nil {
			return nil, err
		}
		opts.Model = logscan.ModelOptions{Backend: b, BatchSize: lf.batchSize}
		opts.Warn(fmt.Sprintf("EXPERIMENTAL --classifier clairic: unstructured log lines are sent to %s", b.ID()))
	}
	agg := logscan.NewAggregator()
	for _, in := range inputs {
		c, err := logscan.New(lf.classifier, opts)
		if err != nil {
			return nil, err
		}
		rc, err := logscan.Open(in, cmd.InOrStdin())
		if err != nil {
			return nil, err
		}
		source := in
		if in == "-" {
			source = "stdin"
		}
		err = logscan.Stream(ctx, rc, source, c, lf.maxLineBytes, agg)
		rc.Close()
		if err != nil {
			return nil, err
		}
	}
	out := agg.Findings()
	for i := range out {
		if out[i].Confidence == 0 {
			out[i].Confidence = finding.ScoreConfidence(out[i])
		}
	}
	return out, nil
}

// runAdvisor runs the optional second pass after results are final.
func runAdvisor(ctx context.Context, cmd *cobra.Command, findings []finding.Finding, af advisorFlags, budget int) (map[string]finding.Advisory, error) {
	if af.backend == "" {
		return nil, nil
	}
	b, err := newBackend(af.backend, budget)
	if err != nil {
		return nil, fmt.Errorf("--advisor: %w", err)
	}
	warn := warnTo(cmd)
	warn(fmt.Sprintf("EXPERIMENTAL --advisor: ambiguous finding snippets are sent to %s; advisories are annotations only", b.ID()))
	var cache advisor.Cache
	var fc *advisor.FileCache
	if af.cache != "" {
		if fc, err = advisor.OpenFileCache(af.cache); err != nil {
			return nil, fmt.Errorf("--advisor-cache: %w", err)
		}
		cache = fc
	}
	adv := advisor.Run(ctx, advisor.ModelAdvisor{Backend: b}, findings, advisor.Options{
		Threshold: af.threshold, Timeout: af.timeout, Cache: cache, Warn: warn,
	})
	if fc != nil {
		if err := fc.Save(); err != nil {
			warn(fmt.Sprintf("--advisor-cache: %v", err))
		}
	}
	return adv, nil
}

// gateFindings is what --fail-on looks at: deterministic findings, plus
// model-extracted ones only when explicitly included. Advisories are never
// consulted.
func gateFindings(fs []finding.Finding, includeModel bool) []finding.Finding {
	if includeModel {
		return fs
	}
	out := make([]finding.Finding, 0, len(fs))
	for _, f := range fs {
		if f.Source == "" {
			out = append(out, f)
		}
	}
	return out
}

func failOnError(failOn string, gate []finding.Finding) error {
	if failOn == "" {
		return nil
	}
	threshold, err := severity.Parse(failOn)
	if err != nil {
		return fmt.Errorf("--fail-on: %w", err)
	}
	if finding.MaxSeverity(gate) >= threshold && threshold > severity.Info {
		return &ExitError{Code: 2, Message: fmt.Sprintf("findings at or above %s", strings.ToLower(failOn))}
	}
	return nil
}

func signalContext(cmd *cobra.Command) (context.Context, context.CancelFunc) {
	parent := cmd.Context()
	if parent == nil {
		parent = context.Background()
	}
	return signal.NotifyContext(parent, os.Interrupt)
}

func newLogsCmd() *cobra.Command {
	var (
		format, output, failOn string
		validate               bool
		lf                     logFlags
		af                     advisorFlags
	)
	cmd := &cobra.Command{
		Use:   "logs <file|-> [file...]",
		Short: "Scan application or server logs for negotiated quantum-vulnerable or weak cryptography (opt-in)",
		Long: `Stream log files line by line (use - for stdin; gzip is detected automatically)
through a swappable classifier and report quantum-vulnerable or weak algorithms
in the same text, SARIF and CycloneDX 1.7 CBOM formats as source scans.

The default classifier ("regex") is deterministic: nginx/Apache/HAProxy TLS
fields, OpenSSH sshd kex/host key/cipher/MAC lines, Java JSSE handshake debug,
OpenSSL and Go crypto/tls errors, and JSON/logfmt fields such as
ssl_cipher, tls.cipher or curve. There is no model in the default path.

--classifier clairic and --advisor are EXPERIMENTAL and OFF by default: they
send log text to a model provider configured only through environment
variables, and their results never override deterministic ones.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			for _, a := range args {
				if a != "-" {
					if _, err := os.Stat(a); err != nil {
						return fmt.Errorf("log input %q: %w", a, err)
					}
				}
			}
			ctx, cancel := signalContext(cmd)
			defer cancel()
			result, err := scanLogs(ctx, cmd, args, lf)
			if err != nil {
				return err
			}
			return finish(ctx, cmd, strings.Join(args, ","), result, format, output, failOn, validate, lf, af)
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: cbom, sarif, or text")
	cmd.Flags().StringVar(&output, "output", "", "Write the report to this file (default: stdout)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit 2 if deterministic findings are at or above this severity (low, medium, high)")
	cmd.Flags().BoolVar(&validate, "validate", false, "Validate cbom/sarif output against the embedded CycloneDX 1.7 / SARIF 2.1.0 JSON schemas before writing it")
	lf.register(cmd.Flags())
	af.register(cmd.Flags())
	return cmd
}

// finish computes the --fail-on outcome from the final deterministic
// results first, then runs the optional advisor, renders and writes.
func finish(ctx context.Context, cmd *cobra.Command, target string, result []finding.Finding, format, output, failOn string, validate bool, lf logFlags, af advisorFlags) error {
	gateErr := failOnError(failOn, gateFindings(result, lf.failOnModel))
	var exitErr *ExitError
	if gateErr != nil && !errors.As(gateErr, &exitErr) {
		return gateErr // bad --fail-on value: fail before any work
	}
	advisories, err := runAdvisor(ctx, cmd, result, af, lf.budgetTokens)
	if err != nil {
		return err
	}
	body, err := renderWith(format, target, result, advisories)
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
	return gateErr
}
