#!/bin/sh
# Copyright 2026 Radu Marias
# SPDX-License-Identifier: Apache-2.0
#
# Worker entry point of the pqcscope image: scan one directory, write the
# reports and a result file, and exit with the scan's status.
#
# Settings come from the environment. Arguments are passed on to
# "pqcscope scan" unchanged, for example: --lang go --path-class 'it/**=test'
#
#   PQCSCOPE_PATH          directory to scan                 (default /work)
#   PQCSCOPE_OUT_DIR       directory for the reports         (default /out)
#   PQCSCOPE_FORMATS       space-separated: sarif cbom text  (default "sarif cbom")
#   PQCSCOPE_FAIL_ON       low, medium, high or none         (default high)
#   PQCSCOPE_FAIL_ON_INCLUDE_NONPRODUCT  "true" lets test, vendor and docs
#                          paths trip the gate               (default false)
#   PQCSCOPE_RULES_DIR     extra YAML rule packs             (default none)
#
# Files written to PQCSCOPE_OUT_DIR: pqcscope.sarif, cbom.json, pqcscope.txt
# (one per requested format) and result.json with the exit code.
#
# Exit status: 0 clean, 2 findings at or above PQCSCOPE_FAIL_ON,
# 1 any other failure (bad settings, unreadable path, scanner error).

path=${PQCSCOPE_PATH:-/work}
out=${PQCSCOPE_OUT_DIR:-/out}
formats=${PQCSCOPE_FORMATS:-"sarif cbom"}
rules=${PQCSCOPE_RULES_DIR:-}

# Whitespace counts as empty, as in the GitHub Action. An empty fail-on means
# high; "none" is the value that switches the gate off.
fail_on=$(printf '%s' "${PQCSCOPE_FAIL_ON:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')
fail_on=${fail_on:-high}
nonproduct=$(printf '%s' "${PQCSCOPE_FAIL_ON_INCLUDE_NONPRODUCT:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')

log() { printf 'pqcscope-worker: %s\n' "$*" >&2; }

json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

write_result() {
  # $1 exit code, $2 reports as a JSON array body
  printf '{"exit_code":%s,"path":"%s","fail_on":"%s","reports":[%s]}\n' \
    "$1" "$(json_escape "$path")" "$(json_escape "$fail_on")" "$2" > "$out/result.json"
}

if ! mkdir -p "$out" 2>/dev/null || [ ! -w "$out" ]; then
  log "output directory $out is not writable"
  exit 1
fi
if [ ! -d "$path" ] || [ ! -r "$path" ]; then
  log "path $path is not a readable directory"
  write_result 1 ""
  exit 1
fi
case "$fail_on" in
  low|medium|high|none) ;;
  *) log "PQCSCOPE_FAIL_ON must be low, medium, high or none, not '$fail_on'"; write_result 1 ""; exit 1 ;;
esac

# Flags every run shares, put in front of the caller's own arguments.
[ "$nonproduct" = "true" ] && set -- --fail-on-include-nonproduct "$@"
[ -n "$rules" ] && set -- --rules-dir "$rules" "$@"
set -- --fail-on "$fail_on" "$@"

status=0
reports=""
for format in $formats; do
  case "$format" in
    sarif) file=pqcscope.sarif ;;
    cbom) file=cbom.json ;;
    text) file=pqcscope.txt ;;
    *) log "unknown format '$format' (use sarif, cbom or text)"; write_result 1 "$reports"; exit 1 ;;
  esac
  # "--" ends the flags, so a path that starts with "-" stays a path.
  pqcscope scan --format "$format" --output "$out/$file" "$@" -- "$path"
  code=$?
  log "$format -> $out/$file (exit $code)"
  reports="${reports:+$reports,}\"$file\""
  # An error (not 0 or 2) wins over the findings gate.
  case "$code" in
    0) ;;
    2) [ "$status" -eq 0 ] && status=2 ;;
    *) status=$code ;;
  esac
done

if [ -z "$reports" ]; then
  log "PQCSCOPE_FORMATS is empty"
  write_result 1 ""
  exit 1
fi
write_result "$status" "$reports"
exit "$status"
