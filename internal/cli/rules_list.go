// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/radumarias/pqcscope/internal/rules"
)

func newRulesListCmd() *cobra.Command {
	var rulesDir string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List loaded detection rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			loaded, err := rules.Load(rulesDir)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintf(w, "ID\tLANGUAGE\tSEVERITY\tPRIORITY\tLIBRARY\n")
			for _, r := range loaded {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Language, r.Severity, r.Priority, r.Library)
			}
			return w.Flush()
		},
	}
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "Load additional YAML rule packs from this directory")
	return cmd
}
