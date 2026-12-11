// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"time"

	"github.com/radumarias/pqcscope/internal/coverage"
	"github.com/radumarias/pqcscope/internal/finding"
)

// Meta is tool and target metadata included in the BOM header.
type Meta struct {
	ToolName    string
	ToolVersion string
	Target      string
	Timestamp   time.Time
	Serial      string
	// NotAssessed is what the scan could not cover. Each entry becomes a
	// metadata property "pqcscope:not-assessed" whose value is the entry as
	// JSON; "pqcscope:not-assessed-count" holds the number of entries.
	NotAssessed []coverage.Entry
}

// Render encodes findings as a CycloneDX 1.7 CBOM. Every algorithm component
// includes an OID so the document can pass a strict schema check.
func Render(meta Meta, findings []finding.Finding) ([]byte, error) {
	if meta.ToolName == "" {
		meta.ToolName = "pqcscope"
	}
	if meta.Timestamp.IsZero() {
		meta.Timestamp = time.Now().UTC()
	}
	if meta.Serial == "" {
		meta.Serial = newSerial()
	}
	doc := bom{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.7",
		SerialNumber: meta.Serial,
		Version:      1,
		Metadata: metadata{
			Timestamp: meta.Timestamp.Format(time.RFC3339),
			Tools: tools{
				Components: []component{{
					Type:    "application",
					BOMRef:  "pqcscope",
					Name:    meta.ToolName,
					Version: meta.ToolVersion,
				}},
			},
			Component: component{
				Type:   "application",
				BOMRef: "target",
				Name:   meta.Target,
			},
		},
	}
	if len(meta.NotAssessed) > 0 {
		doc.Metadata.Properties = append(doc.Metadata.Properties, property{Name: "pqcscope:not-assessed-count", Value: fmt.Sprint(len(meta.NotAssessed))})
		for _, e := range meta.NotAssessed {
			v, err := json.Marshal(e)
			if err != nil {
				return nil, err
			}
			doc.Metadata.Properties = append(doc.Metadata.Properties, property{Name: "pqcscope:not-assessed", Value: string(v)})
		}
	}
	for i, f := range findings {
		if f.OID == "" {
			return nil, fmt.Errorf("finding %s at %s:%d is missing an algorithm OID", f.RuleID, f.File, f.Line)
		}
		ref := fmt.Sprintf("crypto-%d-%s", i+1, f.RuleID)
		name := f.Library
		if f.Algorithm != "" {
			name = f.Algorithm
		}
		if name == "" {
			name = f.RuleID
		}
		var props []property
		if f.Verdict != "" {
			props = append(props,
				property{Name: "pqcscope:verdict", Value: f.Verdict},
				property{Name: "pqcscope:category", Value: f.Category},
				property{Name: "pqcscope:severity", Value: f.Severity},
				property{Name: "pqcscope:quantum", Value: f.Quantum},
				property{Name: "pqcscope:location", Value: fmt.Sprintf("%s:%d", f.File, f.Line)},
			)
			if f.API != "" {
				props = append(props, property{Name: "pqcscope:api", Value: f.API})
			}
		}
		if f.ID != "" {
			props = append(props, property{Name: "pqcscope:finding-id", Value: f.ID})
		}
		if f.PathClass != "" {
			props = append(props, property{Name: "pqcscope:path-class", Value: f.PathClass})
		}
		if f.BaselineState != "" {
			props = append(props, property{Name: "pqcscope:baseline-state", Value: f.BaselineState})
		}
		if f.Waived {
			props = append(props,
				property{Name: "pqcscope:waived", Value: "true"},
				property{Name: "pqcscope:waiver-reason", Value: f.WaiverReason},
			)
			if f.WaiverExpires != "" {
				props = append(props, property{Name: "pqcscope:waiver-expires", Value: f.WaiverExpires})
			}
		}
		doc.Components = append(doc.Components, component{
			Properties:  props,
			Type:        "cryptographic-asset",
			BOMRef:      ref,
			Name:        name,
			Description: f.Message,
			CryptoProperties: &cryptoProperties{
				AssetType: "algorithm",
				OID:       f.OID,
				AlgorithmProperties: &algorithmProperties{
					Primitive:              primitiveFor(f.Primitive),
					ParameterSetIdentifier: f.Title,
					ExecutionEnvironment:   "software-plain-ram",
				},
			},
		})
	}
	return json.MarshalIndent(doc, "", "  ")
}

// newSerial returns a random RFC 4122 version 4 UUID URN, the form the
// CycloneDX schema requires for serialNumber.
func newSerial() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func primitiveFor(p string) string {
	switch p {
	case "key-exchange", "keyexchange", "kem":
		return "key-agree"
	case "signature", "hash", "pke", "mac", "block-cipher", "stream-cipher", "kdf", "ae", "xof":
		return p
	default:
		if p == "" {
			return "other"
		}
		return p
	}
}

type bom struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     metadata    `json:"metadata"`
	Components   []component `json:"components,omitempty"`
}

type metadata struct {
	Timestamp string    `json:"timestamp"`
	Tools     tools     `json:"tools"`
	Component component `json:"component"`
	// Properties carries the "Not assessed" list (pqcscope:not-assessed).
	Properties []property `json:"properties,omitempty"`
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	CryptoProperties *cryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []property        `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cryptoProperties struct {
	AssetType           string               `json:"assetType"`
	OID                 string               `json:"oid"`
	AlgorithmProperties *algorithmProperties `json:"algorithmProperties,omitempty"`
}

type algorithmProperties struct {
	Primitive              string `json:"primitive"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
	ExecutionEnvironment   string `json:"executionEnvironment,omitempty"`
}
