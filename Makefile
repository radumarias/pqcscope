# Copyright 2026 Radu Marias
# SPDX-License-Identifier: Apache-2.0
#
# make build -> bin/pqcscope with the version, commit and date stamped in
# make test  -> go test with and without cgo
# VERSION defaults to git describe of the latest tag, without the leading v.

PKG     := github.com/radumarias/pqcscope/internal/version
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null | sed 's/^v//')
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)

.PHONY: build test
build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/pqcscope ./cmd/pqcscope

test:
	go test ./...
	CGO_ENABLED=0 go test ./...
