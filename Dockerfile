# Copyright 2026 Radu Marias
# SPDX-License-Identifier: Apache-2.0
#
# Container image for the pqcscope CLI, for running it as a batch worker.
#
#   docker build -t pqcscope-worker .
#   docker run --rm -v "$PWD:/work:ro" -v "$PWD/out:/out" pqcscope-worker
#
# See docs/deploy-worker.md.

# The Go toolchain for the build. go.mod needs 1.24 or later.
ARG GO_VERSION=1.24

FROM golang:${GO_VERSION}-bookworm AS build
# The tree-sitter grammars are C, so the scanner needs cgo and a C compiler.
# The golang image ships gcc. The grammars link statically into the binary.
ENV CGO_ENABLED=1 GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Stamped into "pqcscope version". docker.yml passes the tag (or the branch
# and short sha), the commit and the build time; a plain docker build keeps
# the 0.0.0-dev default.
ARG VERSION=0.0.0-dev
ARG COMMIT=
ARG DATE=
RUN go build -trimpath -ldflags="-s -w \
      -X github.com/radumarias/pqcscope/internal/version.Version=${VERSION} \
      -X github.com/radumarias/pqcscope/internal/version.Commit=${COMMIT} \
      -X github.com/radumarias/pqcscope/internal/version.Date=${DATE}" \
      -o /out/pqcscope ./cmd/pqcscope

FROM debian:bookworm-slim
# The binary links glibc only. ca-certificates is not needed: the scan path
# makes no network calls.
COPY --from=build /out/pqcscope /usr/local/bin/pqcscope
COPY deploy/worker.sh /usr/local/bin/pqcscope-worker
# A numeric user, so that Kubernetes can check runAsNonRoot without looking
# the name up. /work is where the job puts the code to scan, and /out is where
# the reports go.
RUN chmod 0755 /usr/local/bin/pqcscope-worker \
 && groupadd --gid 10001 pqcscope \
 && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin pqcscope \
 && mkdir /work /out \
 && chown 10001:10001 /work /out
USER 10001:10001
WORKDIR /work
ENV PQCSCOPE_PATH=/work PQCSCOPE_OUT_DIR=/out
# To run the plain CLI instead of the worker: docker run --entrypoint pqcscope ...
ENTRYPOINT ["/usr/local/bin/pqcscope-worker"]
