// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package logscan

import "github.com/radumarias/pqcscope/internal/model"

// ModelOptions configures model-backed classifiers (clairic). They are only
// used when such a backend is selected explicitly.
type ModelOptions struct {
	Backend    model.Backend // required for model-backed classifiers
	BatchSize  int           // lines per request (default 32)
	BatchBytes int           // max bytes of line text per request (default 16 KiB)
}
