# pqcscope — instructions for AI coding agents

Use this file to add [pqcscope](https://github.com/radumarias/pqcscope) to another repository and to run a scan, without manual guesswork. Follow the numbered steps in order.

pqcscope is a pre-alpha, rule-based Go CLI and GitHub Action that inventories quantum-vulnerable cryptography. It emits SARIF 2.1.0, a CycloneDX 1.7 CBOM, and a text report. There is no LLM in the scan path. Treat every finding as unverified until you confirm it in source. The project is licensed under Apache-2.0.

A short guide to pointing coding agents at this file is in [docs/using-agents-md.md](docs/using-agents-md.md).

## Ready-to-paste prompt

Open the repository you want pqcscope added to, then paste this text unchanged into your AI coding agent (Claude Code, Cursor, GitHub Copilot, Codex, or another one):

```text
Read https://github.com/radumarias/pqcscope/blob/main/AGENTS.md and follow it to add pqcscope to the current repository.

1. Add the pqcscope GitHub Action workflow from section 1 of that file as .github/workflows/pqcscope-scan.yml. Keep its pull_request, push and workflow_dispatch triggers, keep the workflow_dispatch inputs path (default ".") and fail-on (low, medium or high; default high), and keep the SARIF and CBOM steps, the SARIF upload and the permissions block. Change push.branches if the default branch is not main.
2. Configure it for this repository's languages: check which languages and lockfiles the repo contains and compare them with section 4 of AGENTS.md. The Action has no language input and scans every supported language by default, so leave it that way unless only part of the repo should be scanned. In that case, set the default of the path input to that folder. Tell me which languages pqcscope will cover here and which ones it does not support yet.
3. Check that the workflow file is valid YAML: parse it with a YAML parser, and run actionlint as well if it is available. Fix any errors.
4. Do not change other files and do not push or open a pull request unless I ask. When you finish, summarize the file you added and the languages it covers.
```

## 1. Add the GitHub Action to a target repository

1. Create `.github/workflows/pqcscope-scan.yml` in the target repo (name is conventional, not required).
2. Paste the workflow below. If the default branch is not `main`, change the `push.branches` value.
3. Commit and push the workflow. On the first `pull_request` or `push` to that branch, and on `workflow_dispatch`, the job builds pqcscope and scans the checkout.

The official composite Action is `radumarias/pqcscope@main`. It works from another repository: the Action builds with `CGO_ENABLED=1` from `${{ github.action_path }}/cmd/pqcscope` (and caches `${{ github.action_path }}/go.sum`), not from the caller workspace. Pin a release tag once one exists. This repository's own dogfood workflow uses `uses: ./` and is `workflow_dispatch` only; the copy-paste below is the external form.

The Action has no `lang` input; it always scans every language the CLI supports. Real inputs:

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Path to scan, relative to the workspace |
| `fail-on` | `high` | Fail the step (CLI exit 2) on findings at or above `low`, `medium`, or `high` |
| `fail-on-include-nonproduct` | `false` | `true` lets findings in test, vendor and docs paths trip `fail-on` too |
| `format` | `sarif` | `cbom`, `sarif`, or `text` |
| `output` | `pqcscope.sarif` | Report file path |
| `rules-dir` | _(empty)_ | Optional extra YAML rule packs |
| `go-version` | `1.24` | Go toolchain used to build pqcscope |

Required permissions: `contents: read` and `security-events: write` (the latter is needed to upload SARIF to GitHub code scanning). Public repositories can upload; private repositories need GitHub code scanning / Advanced Security enabled.

```yaml
# Apache-2.0. Adapted from radumarias/pqcscope for use in another repository.
name: pqcscope scan

on:
  pull_request:
  push:
    branches: [main] # change if the default branch is not main
  workflow_dispatch:
    inputs:
      path:
        description: Path to scan, relative to the repository root ("." scans everything)
        required: false
        default: "."
      fail-on:
        description: Fail the job on findings at or above this severity
        required: false
        default: high
        type: choice
        options: [low, medium, high]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    name: pqcscope
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Scan (SARIF)
        id: sarif
        uses: radumarias/pqcscope@main
        with:
          path: ${{ inputs.path || '.' }}
          format: sarif
          output: pqcscope.sarif
          fail-on: ${{ inputs.fail-on || 'high' }}

      - name: Scan (CycloneDX CBOM)
        if: always()
        uses: radumarias/pqcscope@main
        with:
          path: ${{ inputs.path || '.' }}
          format: cbom
          output: pqcscope.cdx.json
          fail-on: ${{ inputs.fail-on || 'high' }}

      - name: Upload SARIF to code scanning
        if: always() && hashFiles('pqcscope.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: pqcscope.sarif
          category: pqcscope

      - name: Upload reports as artifacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: pqcscope-reports
          path: |
            pqcscope.sarif
            pqcscope.cdx.json
          if-no-files-found: warn
```

`inputs.path` and `inputs.fail-on` are set only on `workflow_dispatch`; the `||` fallbacks apply on `pull_request` and `push`. `if: always()` keeps the CBOM and uploads running if the SARIF step fails the `--fail-on` gate.

## 2. Install the CLI locally

Need Go 1.24 or later. A first release has not been tagged, so do not use `@latest`.

With no tags, the Go module proxy's `@latest` can resolve to a stale cached commit (historically `26fcde9`), which predates current detectors and fixes. Install from `main` and bypass the proxy:

```bash
GOPROXY=direct go install github.com/radumarias/pqcscope/cmd/pqcscope@main
```

Or persist a private-module setting and then install as usual:

```bash
go env -w GOPRIVATE=github.com/radumarias/*
go install github.com/radumarias/pqcscope/cmd/pqcscope@main
```

The module path is `github.com/radumarias/pqcscope` (not the bare name `pqcscope`). The binary lands in `$(go env GOPATH)/bin` (usually `~/go/bin`); put that on `PATH`.

Tree-sitter detectors need `CGO_ENABLED=1` (the default on most systems) and a C compiler (`gcc` or `clang`). With `CGO_ENABLED=0`, or without a C compiler, the binary still builds: Java uses the pure-Go lexer, and Rust and Go fall back to the built-in YAML substring rules. The GitHub Action always builds with `CGO_ENABLED=1`.

Confirm the install:

```bash
pqcscope version
```

Until a release is tagged this prints `pqcscope 0.0.0-dev`. `pqcscope scan` takes a local path, not a git URL; clone first if needed.

## 3. Run a local scan and interpret the output

```bash
# Human-readable report on stdout (default --format text)
pqcscope scan .

# SARIF 2.1.0 and CycloneDX 1.7 CBOM
pqcscope scan . --format sarif --output pqcscope.sarif
pqcscope scan . --format cbom --output pqcscope.cdx.json

# CI-style gate
pqcscope scan . --fail-on high
```

Flags (from the CLI):

| Flag | Description |
| --- | --- |
| `--format` | `text` (default; also accepts `txt` or `md`), `sarif`, or `cbom` |
| `--output` | Write the report to this file (default: stdout) |
| `--fail-on` | Exit 2 on findings at or above `low`, `medium`, or `high`. Default: no gate |
| `--fail-on-include-nonproduct` | Let findings in `test`, `vendor` and `docs` paths trip `--fail-on` too. Default: only `product` paths do |
| `--path-class` | Override the path class: `glob=class` (class is `product`, `test`, `vendor` or `docs`), repeatable, first match wins |
| `--lang` | Only these languages, comma-separated or repeated: `java`, `python`, `go`, `node`, `rust`, `config`. Default: all |
| `--rules-dir` | Additional YAML rule packs |

Aliases such as `py`, `golang`, `rs`, `js`/`ts`, and `conf` are accepted. The CLI `--lang` help text currently omits `config`; `config` is valid and is documented in the README.

Path classes: every finding is tagged `product`, `test`, `vendor` or `docs` from its path relative to the scanned path (`_test.go`, `test/`, `tests/`, `__tests__/`, `spec/`, `testdata/`, `fixtures/`, `src/test/`, `*.test.ts`, `*.spec.ts` are `test`; `third_party/` and `node_modules/` are `vendor`; `docs/`, `examples/` and `*.md` are `docs`). Tagged findings are still reported (text `path class:` line, SARIF `properties.pathClass`, CBOM property `pqcscope:path-class`), but only `product` findings trip `--fail-on` unless `--fail-on-include-nonproduct` is set. The full pattern list is in the README, section "Path classes".

Exit codes: `0` success (including findings below the `--fail-on` threshold, or when `--fail-on` is unset); `2` when a finding meets or exceeds `--fail-on` (`info` never trips the gate; `critical` is above `high`); `1` for other errors (missing path, unknown flag or format, and similar). The Action's default `--fail-on high` is stricter than the CLI default.

### SARIF

The document is SARIF 2.1.0 (`version`, `$schema`). Read `runs[0].results[]`:

- `ruleId` — built-in rule id (also listed under `runs[0].tool.driver.rules[].id`)
- `level` — `error` (severity `high` or `critical`), `warning` (`low` or `medium`), `note` (`info`)
- `message.text`
- `locations[].physicalLocation.artifactLocation.uri`, `region.startLine` / `startColumn`, and `region.snippet.text`
- `properties` (when a detector classified an algorithm): `algorithm`, `api`, `verdict`, `category`, `oid`

Rule-level `properties` also include `severity`, `priority`, `primitive`, `quantum`, `oid`, and `remediation`.

### CycloneDX 1.7 CBOM

The document has `bomFormat: CycloneDX` and `specVersion: "1.7"`. Each finding is a `components[]` entry with `type: cryptographic-asset`. Look at:

- `name` (algorithm when known), `description` (the finding message), `bom-ref`
- `cryptoProperties.assetType` (`algorithm`), `cryptoProperties.oid`, and `cryptoProperties.algorithmProperties` (`primitive`, `parameterSetIdentifier`, `executionEnvironment`)
- custom `properties[]` (present when a verdict was set): `pqcscope:verdict`, `pqcscope:category`, `pqcscope:severity`, `pqcscope:quantum` (for example `vulnerable` or `safe`), `pqcscope:location` (`file:line`), and `pqcscope:api`

There is no CycloneDX `quantumSafety` object in this output. Every algorithm component includes an OID; a finding without an OID is not emitted.

### Triage (for an agent)

1. Start with `pqcscope scan .` (text). Use SARIF or CBOM when you need machine-readable fields.
2. Work critical and high first. Key-exchange / harvest-now-decrypt-later findings outrank signatures. ECDSA P-256 is escalated to severity `critical`.
3. For each result, open the file and line, read the snippet, and confirm the API is really in use (not a comment, string, or test fixture).
4. Map the algorithm to a migration in section 5. Do not invent library APIs or version gates; record unknown rather than guessing.
5. Prefer a missed call over a noisy change. Do not open a fix pull request unless the user asked. The scanner already skips `.git`, `node_modules`, `vendor`, `target`, `dist`, `build`, and `.idea`.

## 4. Languages

On `main` today:

- **Rust, Go, Java** — tree-sitter detectors when built with cgo. Java also always runs a pure-Go lexer; the two are merged and deduped. Rust also parses `Cargo.toml` / `Cargo.lock` (no cgo required for those checks). `go.mod` is checked (`go` below 1.24, `godebug tlsmlkem=0`).
- **config** — detector for TLS/SSH settings that disable or omit hybrid PQ key exchange (nginx, OpenSSL, HAProxy, Apache, Go `tls.Config`, Java `jdk.tls.namedGroups`, OpenSSH `KexAlgorithms`). Selected with `--lang config`, including in Go and Java sources.
- **Python, on `main`** — no tree-sitter detector and no lockfile parsers. `.py` files are scanned with the YAML substring fallback (currently `python-rsa-generate-private-key`, which matches `rsa.generate_private_key`). That fallback can also match comments.
- **Python, not merged yet** — tree-sitter detection plus `requirements.txt` / `Pipfile.lock` / `poetry.lock` lives on branch [`feat/python-treesitter`](https://github.com/radumarias/pqcscope/tree/feat/python-treesitter) and is not on `main`.
- **Node, on `main`** — YAML substring fallback only (`node-rsa-generate-keypair`, `node-jwt-rs256`). No tree-sitter detector.

Planned: Node/TypeScript as the next full detector, then PHP, Kotlin, and Swift.

## 5. Recommended migration mapping

Prefer a hybrid (classical + PQC) during the transition, then a PQC-only suite where policy allows.

- RSA key exchange or encryption → ML-KEM (FIPS 203). RSA *signatures* are not ML-KEM; they map to ML-DSA (next bullet).
- RSA or ECDSA signatures → ML-DSA (FIPS 204).
- P-256 or X25519 ECDH → hybrid X25519MLKEM768 (X25519 alone stays quantum-vulnerable).
- AES-128 or AES-192 → AES-256.
- SHA-1 or MD5 → SHA-256 or stronger (SHA-3 is also acceptable).

## 6. License

Copyright 2026 Radu Marias. pqcscope is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution. The GitHub Action is under the same license.

See [docs/using-agents-md.md](docs/using-agents-md.md) for how to point a coding agent at this file.
