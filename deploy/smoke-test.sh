#!/bin/sh
# Copyright 2026 Radu Marias
# SPDX-License-Identifier: Apache-2.0
#
# Smoke test for the worker image: it runs as a non-root user, scans a
# fixture, and returns the right exit codes and report files.
#
#   deploy/smoke-test.sh [image]        (default image: pqcscope-worker)
#
# CONTAINER_CLI picks the container tool (default docker; podman works too).
# Run it from the repository root, which holds testdata/.

image=${1:-pqcscope-worker}
cli=${CONTAINER_CLI:-docker}
fixtures=$(pwd)/testdata/fixtures
out=$(mktemp -d)
# The container user is not the caller, so it needs a directory anyone can write.
chmod 0777 "$out"
trap 'rm -rf "$out"' EXIT

failed=0
check() { # check <name> <expected> <actual>
  if [ "$2" = "$3" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1: expected '$2', got '$3'"
    failed=1
  fi
}
has_file() { # has_file <name> <file>
  if [ -s "$2" ]; then echo "ok   $1"; else echo "FAIL $1: $2 is missing or empty"; failed=1; fi
}
# run <fixture dir under testdata/fixtures> [-e VAR=value]... : the exit code.
run() {
  fixture=$1; shift
  rm -f "$out"/*
  $cli run --rm --read-only -v "$fixtures/$fixture:/work:ro" -v "$out:/out" "$@" "$image" >/dev/null 2>&1
}

check "runs as uid 10001, not root" 10001 "$($cli run --rm --entrypoint id "$image" -u)"

run go; code=$?
check "findings at or above high exit 2" 2 "$code"
has_file "writes pqcscope.sarif" "$out/pqcscope.sarif"
has_file "writes cbom.json" "$out/cbom.json"
check "result.json carries the exit code" 2 "$(sed -n 's/.*"exit_code":\([0-9]*\).*/\1/p' "$out/result.json")"

run go -e PQCSCOPE_FAIL_ON=none; code=$?
check "fail-on none exits 0" 0 "$code"

run go/clean; code=$?
check "clean fixture exits 0" 0 "$code"

run go -e PQCSCOPE_PATH=/does-not-exist; code=$?
check "missing path exits 1" 1 "$code"

run go -e PQCSCOPE_FORMATS=text -e PQCSCOPE_FAIL_ON=none; code=$?
check "text format exits 0" 0 "$code"
has_file "writes pqcscope.txt" "$out/pqcscope.txt"

check "the plain CLI is reachable" 0 "$($cli run --rm --entrypoint pqcscope "$image" --help >/dev/null 2>&1; echo $?)"

exit $failed
