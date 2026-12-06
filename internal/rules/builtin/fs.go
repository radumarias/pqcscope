// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package builtin

import "embed"

// FS holds the default YAML rule pack, embedded in the binary.
//
//go:embed *.yml
var FS embed.FS
