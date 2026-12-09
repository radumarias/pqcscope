// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package finding

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"sort"
	"strconv"
	"strings"
)

// IDVersion names the stable-ID scheme. It is part of the hashed bytes and of
// the SARIF partialFingerprints key, so a change to what is hashed must bump it.
const IDVersion = "v1"

// SARIFFingerprintKey is the partialFingerprints key that carries Finding.ID.
// The "<name>/v<n>" form is the one GitHub code scanning expects for custom
// fingerprints.
const SARIFFingerprintKey = "pqcscopeFindingId/" + IDVersion

// idHexLen is the length of an ID in hex digits (64 bits of SHA-256).
const idHexLen = 16

// NormalizePath returns p as a clean, slash-separated, relative path: backslashes
// become slashes, "./" prefixes and doubled separators are removed, and "."
// segments are resolved. It never produces a leading slash for a relative path.
func NormalizePath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	p = path.Clean(p)
	if p == "." {
		return ""
	}
	return p
}

// idKey is what identifies a finding apart from its position in the file.
type idKey struct {
	rule, path, algorithm, api, library, snippet string
}

func keyOf(f Finding, repoPath string) idKey {
	return idKey{
		rule:      f.RuleID,
		path:      repoPath,
		algorithm: f.Algorithm,
		api:       f.API,
		library:   f.Library,
		snippet:   strings.Join(strings.Fields(f.Snippet), " "),
	}
}

func (k idKey) hash(occurrence int) string {
	var b strings.Builder
	b.WriteString("pqcscope-finding-id/" + IDVersion)
	for _, part := range []string{k.rule, k.path, k.algorithm, k.api, k.library, k.snippet} {
		b.WriteByte(0)
		b.WriteString(part)
	}
	b.WriteByte(0)
	b.WriteString(strconv.Itoa(occurrence))
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])[:idHexLen]
}

// AssignIDs sets Finding.ID on every finding, in place.
//
// An ID is the first 64 bits of SHA-256 over: the scheme version, the rule ID,
// the repository-relative path, the algorithm, the API, the library, the
// whitespace-collapsed matched line, and an occurrence index. Line and column
// are not hashed, so an ID survives code being added or removed elsewhere in
// the file, and moving the matched line without editing it.
//
// baseDir is the directory that Finding.File is relative to, as a path from
// the repository root ("" when it is the root). Joining it makes the ID the
// same whether the scan starts at the repository root or in a subdirectory.
//
// Findings that agree on everything hashed (the same line twice in one file)
// are told apart by the occurrence index: their order by line, then column, in
// the file. Inserting another identical finding above one of them renumbers
// the later ones; that is the one case where an ID can change without the
// finding changing.
//
// The result does not depend on the order of findings, on PathClass, Severity,
// Message or Confidence.
func AssignIDs(findings []Finding, baseDir string) {
	groups := make(map[idKey][]int, len(findings))
	for i, f := range findings {
		k := keyOf(f, NormalizePath(path.Join(NormalizePath(baseDir), NormalizePath(f.File))))
		groups[k] = append(groups[k], i)
	}
	for k, idx := range groups {
		sort.SliceStable(idx, func(a, b int) bool {
			fa, fb := findings[idx[a]], findings[idx[b]]
			if fa.Line != fb.Line {
				return fa.Line < fb.Line
			}
			if fa.Column != fb.Column {
				return fa.Column < fb.Column
			}
			return fa.Message < fb.Message
		})
		for n, i := range idx {
			findings[i].ID = k.hash(n)
		}
	}
}
