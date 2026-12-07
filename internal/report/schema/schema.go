// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package schema validates pqcscope reports against the official CycloneDX
// 1.7 and SARIF 2.1.0 JSON schemas, vendored under schemas/ (see
// schemas/README.md for their origin and licenses).
//
// Every detector shares this check: the CLI can run it on any report with
// --validate, the tests run it on the fixture scans, and the optional LLM log
// classifier runs it on each candidate finding before the finding is accepted.
package schema

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed schemas/*.json
var files embed.FS

const (
	cdxBase   = "http://cyclonedx.org/schema/"
	cdxRoot   = cdxBase + "bom-1.7.schema.json"
	sarifRoot = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)

var (
	once        sync.Once
	cdx         *jsonschema.Schema
	sarifSchema *jsonschema.Schema
	compiled    error
)

func load() {
	c := jsonschema.NewCompiler()
	for name, url := range map[string]string{
		"bom-1.7.schema.json":           cdxRoot,
		"spdx.schema.json":              cdxBase + "spdx.schema.json",
		"jsf-0.82.schema.json":          cdxBase + "jsf-0.82.schema.json",
		"cryptography-defs.schema.json": cdxBase + "cryptography-defs.schema.json",
		"sarif-schema-2.1.0.json":       sarifRoot,
	} {
		raw, err := files.ReadFile("schemas/" + name)
		if err != nil {
			compiled = err
			return
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			compiled = fmt.Errorf("schema %s: %w", name, err)
			return
		}
		if err := c.AddResource(url, doc); err != nil {
			compiled = fmt.Errorf("schema %s: %w", name, err)
			return
		}
	}
	if cdx, compiled = c.Compile(cdxRoot); compiled != nil {
		return
	}
	sarifSchema, compiled = c.Compile(sarifRoot)
}

// ValidateCBOM checks a rendered CycloneDX document against bom-1.7.schema.json.
func ValidateCBOM(doc []byte) error {
	once.Do(load)
	if compiled != nil {
		return fmt.Errorf("load CycloneDX schema: %w", compiled)
	}
	return validate(cdx, "CycloneDX 1.7", doc)
}

// ValidateSARIF checks a rendered SARIF log against sarif-schema-2.1.0.json.
func ValidateSARIF(doc []byte) error {
	once.Do(load)
	if compiled != nil {
		return fmt.Errorf("load SARIF schema: %w", compiled)
	}
	return validate(sarifSchema, "SARIF 2.1.0", doc)
}

func validate(s *jsonschema.Schema, name string, doc []byte) error {
	var v any
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("%s: not JSON: %w", name, err)
	}
	if err := s.Validate(v); err != nil {
		return fmt.Errorf("%s schema: %w", name, err)
	}
	return nil
}
