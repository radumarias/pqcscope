// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/spf13/cobra"

	"github.com/radumarias/pqcscope/internal/version"
)

// NewRoot builds the pqcscope command tree.
func NewRoot() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "pqcscope",
		Short:         "Inventory quantum-vulnerable cryptography in a repository",
		Long:          "pqcscope is a SonarQube-free scanner for quantum-vulnerable cryptography. It emits a CycloneDX 1.7 CBOM with algorithm OIDs, SARIF, and a prioritized human report. Detection is rule-based; there is no LLM in the default scan path. Log scanning (pqcscope logs, scan --logs) is opt-in, and the model-backed --classifier clairic and --advisor options are experimental, off by default and never change deterministic results.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.AddCommand(newScanCmd(), newLogsCmd(), newRulesCmd(), newVersionCmd())
	return cmd
}

func newRulesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "Inspect built-in and extra rule packs",
	}
	cmd.AddCommand(newRulesListCmd())
	return cmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the pqcscope version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Printf("pqcscope %s\n", version.Version)
		},
	}
}
