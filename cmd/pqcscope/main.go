// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/radumarias/pqcscope/internal/cli"
)

func main() {
	if err := cli.NewRoot().Execute(); err != nil {
		// The root command silences cobra's own error output, so print it here.
		if msg := err.Error(); msg != "" {
			fmt.Fprintln(os.Stderr, "pqcscope: "+msg)
		}
		var exitErr *cli.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.Code)
		}
		os.Exit(1)
	}
}
