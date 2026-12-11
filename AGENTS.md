# pqcscope — instructions for AI coding agents

Use this file to add [pqcscope](https://github.com/radumarias/pqcscope) to another repository and to run a scan, without manual guesswork. Follow the numbered steps in order.

pqcscope is a pre-alpha, rule-based Go CLI and GitHub Action that inventories quantum-vulnerable cryptography. It emits SARIF 2.1.0, a CycloneDX 1.7 CBOM, and a text report. There is no LLM in the scan path. Treat every finding as unverified until you confirm it in source. The project is licensed under Apache-2.0.

A short guide to pointing coding agents at this file is in [docs/using-agents-md.md](docs/using-agents-md.md).

## Ready-to-paste prompt

Open the repository you want pqcscope added to, then paste this text unchanged into your AI coding agent (Claude Code, Cursor, GitHub Copilot, Codex, or another one):

```text
Read https://github.com/radumarias/pqcscope/blob/main/AGENTS.md and follow it to add pqcscope to the current repository.

1. Add the pqcscope GitHub Action workflow from section 1 of that file as .github/workflows/pqcscope-scan.yml. Keep its pull_request, push and workflow_dispatch triggers, keep the workflow_dispatch inputs path (default ".") and fail-on (low, medium or high; default high), and keep the SARIF and CBOM steps, the SARIF upload and the permissions block. Change push.branches if the default branch is not main.
2. Configure it for this repository's languages: check which languages and lockfiles the repo contains and compare them with section 4 of AGENTS.md. The Action has no language input and scans every supported language by default, so leave it that way unless only part of the repo should be scanned. In that case, make that folder the default path as step 3 of section 1 describes. Tell me which languages pqcscope will cover here and which ones it does not support yet.
3. Check that the workflow file is valid YAML: parse it with a YAML parser, and run actionlint as well if it is available. Fix any errors.
4. Do not change other files and do not push or open a pull request unless I ask. When you finish, summarize the file you added and the languages it covers.
```

## 1. Add the GitHub Action to a target repository

1. Create `.github/workflows/pqcscope-scan.yml` in the target repo (name is conventional, not required).
2. Paste the workflow below. If the default branch is not `main`, change the `push.branches` value.
3. To scan one folder instead of the whole repository, replace `.` with that folder wherever the workflow uses it as a path: the `path` input default, the `inputs.path || '.'` fallback of both scan steps, and both `'.'` in the upload condition. Pull requests and pushes use the fallbacks, so changing only the input default is not enough.
4. Commit and push the workflow. On the first `pull_request` or `push` to that branch, and on `workflow_dispatch`, the job builds pqcscope and scans the checkout.

The official composite Action is `radumarias/pqcscope@main`. Pin a release tag once one exists. It works from another repository:

- It builds pqcscope with `CGO_ENABLED=1` inside its own directory (`go build -C`), so the caller needs no Go code and no `go.mod`.
- It keeps the build's Go module and build caches in `$RUNNER_TEMP/pqcscope-go` and saves them with `actions/cache`, apart from any Go cache of the caller.
- CI runs the Action from a workspace that is not the pqcscope module.

The Action installs Go with `actions/setup-go` and leaves that Go first on `PATH`, with `GOTOOLCHAIN=local`, for the rest of the job. Run the scan in its own job, as the workflow below does, if other steps need a different Go.

This repository's own dogfood workflow uses `uses: ./` and is `workflow_dispatch` only; the copy-paste below is the external form.

The Action has no `lang` input; it always scans every language the CLI supports. Real inputs:

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Path to scan, relative to the workspace. An empty value means `.` |
| `fail-on` | `high` | Fail the step (CLI exit 2) on findings at or above `low`, `medium`, or `high`. `none` never fails on findings. An empty value means `high` |
| `fail-on-include-nonproduct` | `false` | `true` lets findings in test, vendor and docs paths trip `fail-on` too |
| `format` | `sarif` | `cbom`, `sarif`, or `text` |
| `output` | `pqcscope.sarif` | Report file path |
| `baseline` | _(empty)_ | Pull-request ratchet: an earlier pqcscope report (SARIF, CBOM or text). Findings already in it do not trip `fail-on` |
| `baseline-ref` | _(empty)_ | Pull-request ratchet: a commit or ref to scan as the baseline, in a temporary git worktree. Do not combine with `baseline` |
| `waivers` | _(empty)_ | Optional YAML waiver file that accepts known findings by ID (see the README, section "Waivers"). Waived findings do not trip `fail-on` |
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
        description: Path to scan, relative to the repository root ("." scans everything; any other path skips the code scanning upload)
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

# A newer run for the same pull request or branch cancels the older one.
# Manual runs each get their own group, so nothing cancels them.
concurrency:
  group: ${{ github.workflow }}-${{ github.event_name == 'workflow_dispatch' && github.run_id || github.ref }}
  cancel-in-progress: true

jobs:
  scan:
    name: pqcscope
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
      security-events: write
    steps:
      # No later step needs git credentials, so the token is not left in
      # .git/config while a scanner built from another repository runs.
      - name: Checkout
        uses: actions/checkout@v5
        with:
          persist-credentials: false

      # Later steps take a report file as proof that this run's scan wrote it,
      # so delete any tracked copy, even after a checkout that failed part-way.
      - name: Remove checked-in reports
        if: ${{ !cancelled() }}
        run: rm -rf pqcscope.sarif pqcscope.cdx.json

      - name: Scan (SARIF)
        uses: radumarias/pqcscope@main
        with:
          path: ${{ inputs.path || '.' }}
          format: sarif
          output: pqcscope.sarif
          fail-on: ${{ inputs.fail-on || 'high' }}

      # Skipped when the SARIF scan wrote no report: this scan would repeat the
      # build or path failure, or inventory a checkout that failed.
      - name: Scan (CycloneDX CBOM)
        if: ${{ !cancelled() && hashFiles('pqcscope.sarif') != '' }}
        uses: radumarias/pqcscope@main
        with:
          path: ${{ inputs.path || '.' }}
          format: cbom
          output: pqcscope.cdx.json
          # Inventory only: the SARIF step is the gate, and "none" never fails
          # on findings.
          fail-on: none

      # Default-path scans only: a report for another path would replace the
      # full results that code scanning keeps under this category.
      - name: Upload SARIF to code scanning
        if: ${{ !cancelled() && (inputs.path || '.') == '.' && hashFiles('pqcscope.sarif') != '' }}
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: pqcscope.sarif
          category: pqcscope

      - name: Upload reports as artifacts
        if: ${{ !cancelled() }}
        uses: actions/upload-artifact@v6
        with:
          name: pqcscope-reports
          path: |
            pqcscope.sarif
            pqcscope.cdx.json
          if-no-files-found: warn
```

How the workflow behaves:

- **Inputs.** `inputs.path` and `inputs.fail-on` are set only on `workflow_dispatch`; the `||` fallbacks apply on `pull_request` and `push`.
- **Gate.** Only the SARIF step can fail the job on findings. The CBOM step is an inventory of the same scan, so it uses `fail-on: none`.
- **After a failed gate.** The CLI writes the report before it exits 2, and the later steps use `!cancelled()`, so the CBOM scan and both uploads still run. `!cancelled()` stops them when the run is cancelled, which `always()` does not. The condition is inside `${{ }}` because a YAML value cannot start with `!`.
- **Report guards.** `hashFiles('pqcscope.sarif') != ''` is true only when this run's SARIF scan wrote the file, because the cleanup step deletes any checked-in copy first. When the scan wrote nothing (a build failure, a path that does not exist), the CBOM scan and the code scanning upload are skipped.
- **Code scanning upload.** Only scans of the default path are uploaded. A manual run on another path would replace the full results that code scanning keeps under the `pqcscope` category; its reports are in the `pqcscope-reports` artifact.
- **Concurrency.** A new push to a pull request or branch cancels the scan that is still running for it. Manual runs are never cancelled this way.

### Pull-request ratchet

To fail a pull request only on findings it introduces, and not on findings that are already on the base branch, give the SARIF step a baseline. Two changes to the workflow above:

1. In the Checkout step, add `fetch-depth: 0` under `with:` so the base commit is in the clone (keep `persist-credentials: false`).
2. In the "Scan (SARIF)" step, add `baseline-ref: ${{ github.event.pull_request.base.sha }}` under `with:`. On `push` and `workflow_dispatch` the value is empty, so those runs gate on every finding as before.

```yaml
      - name: Scan (SARIF)
        uses: radumarias/pqcscope@main
        with:
          path: ${{ inputs.path || '.' }}
          format: sarif
          output: pqcscope.sarif
          fail-on: ${{ inputs.fail-on || 'high' }}
          baseline-ref: ${{ github.event.pull_request.base.sha }}
```

The Action scans that commit in a temporary git worktree with the same path and rule packs, then runs the real scan with `--baseline`. Findings already on the base are still in the report, with SARIF `baselineState: unchanged`; only `new` findings trip `fail-on`. If you already have a base report (for example an artifact from the last `main` run), pass it as `baseline: <file>` instead.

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

Tree-sitter detectors need `CGO_ENABLED=1` (the default on most systems) and a C compiler (`gcc` or `clang`). With `CGO_ENABLED=0`, or without a C compiler, the binary still builds: Java uses the pure-Go lexer, and Rust, Go, Python and Node fall back to the built-in YAML substring rules. The Rust, Python and Node manifest and lockfile parsers do not need cgo. The GitHub Action always builds with `CGO_ENABLED=1`.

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
| `--fail-on` | Exit 2 on findings at or above `low`, `medium`, or `high`. Default `none`: no gate |
| `--fail-on-include-nonproduct` | Let findings in `test`, `vendor` and `docs` paths trip `--fail-on` too. Default: only `product` paths do |
| `--path-class` | Override the path class: `glob=class` (class is `product`, `test`, `vendor` or `docs`), repeatable, first match wins |
| `--lang` | Only these languages, comma-separated or repeated: `java`, `python`, `go`, `node`, `rust`, `config`. Default: all |
| `--baseline` | Pull-request ratchet: an earlier pqcscope report (SARIF, CBOM or text) of the base ref; findings already in it are marked `unchanged` and do not trip `--fail-on` |
| `--validate` | Check a `cbom` or `sarif` report against the embedded CycloneDX 1.7 / SARIF 2.1.0 schemas before writing it (offline); exit `1` if it does not conform |
| `--waivers` | YAML waiver file (`waivers:` list of `id`, `reason`, optional `expires` YYYY-MM-DD). Waived findings are reported as waived and do not trip `--fail-on`; expired or unmatched waivers print a warning |
| `--rules-dir` | Additional YAML rule packs |

Aliases such as `py`, `golang`, `rs`, `js`/`ts`, and `conf` are accepted. The CLI `--lang` help text currently omits `config`; `config` is valid and is documented in the README.

Path classes: every finding is tagged `product`, `test`, `vendor` or `docs` from its path relative to the scanned path (`_test.go`, `test/`, `tests/`, `__tests__/`, `spec/`, `testdata/`, `fixtures/`, `src/test/`, `*.test.ts`, `*.spec.ts` are `test`; `third_party/` and `node_modules/` are `vendor`; `docs/`, `examples/` and `*.md` are `docs`). Tagged findings are still reported (text `path class:` line, SARIF `properties.pathClass`, CBOM property `pqcscope:path-class`), but only `product` findings trip `--fail-on` unless `--fail-on-include-nonproduct` is set. The full pattern list is in the README, section "Path classes".

Exit codes: `0` success (including findings below the `--fail-on` threshold, or when `--fail-on` is `none` or unset); `2` when a finding meets or exceeds `--fail-on` (`info` never trips the gate; `critical` is above `high`); `1` for other errors (missing path, unknown flag or format, and similar). The report is written before the gate is checked, so a scan that exits `2` still leaves its report. The Action's default `--fail-on high` is stricter than the CLI default.

### SARIF

The document is SARIF 2.1.0 (`version`, `$schema`). Read `runs[0].results[]`:

- `ruleId` — built-in rule id (also listed under `runs[0].tool.driver.rules[].id`)
- `level` — `error` (severity `high` or `critical`), `warning` (`low` or `medium`), `note` (`info`)
- `message.text`
- `locations[].physicalLocation.artifactLocation.uri`, `region.startLine` / `startColumn`, and `region.snippet.text`. The `uri` is relative to the root of the Git repository around the scanned path, which is how GitHub code scanning reads it: a scan of `services` reports `services/api/keys.go`. Outside a repository it is relative to the scanned path. The text report and the CBOM always use the scanned path.
- `baselineState` — `new` or `unchanged`, only when the scan ran with `--baseline`
- `suppressions` — present only for a finding accepted by `--waivers`: `kind: external`, `status: accepted`, `justification` (the waiver reason)
- `partialFingerprints["pqcscopeFindingId/v1"]` — the stable finding ID (16 hex digits). The same finding gets the same ID across runs and when unrelated code moves it to another line. See the README, section "Stable finding IDs"
- `properties` (when a detector classified an algorithm): `algorithm`, `api`, `verdict`, `category`, `oid`

Run-level: `runs[0].invocations[0].toolExecutionNotifications[]` lists what the scan could not assess (unsupported languages and lockfile formats, certificate and key files, skipped directories, files too large or binary, syntax errors, and tree-sitter detectors disabled in a build without cgo), and `runs[0].properties.notAssessed` has the same list as data. See the README, section "Not assessed".

Rule-level `properties` also include `severity`, `priority`, `primitive`, `quantum`, `oid`, and `remediation`.

### CycloneDX 1.7 CBOM

The document has `bomFormat: CycloneDX` and `specVersion: "1.7"`. Each finding is a `components[]` entry with `type: cryptographic-asset`. Look at:

- `name` (algorithm when known), `description` (the finding message), `bom-ref`
- `cryptoProperties.assetType` (`algorithm`), `cryptoProperties.oid`, and `cryptoProperties.algorithmProperties` (`primitive`, `parameterSetIdentifier`, `executionEnvironment`)
- custom `properties[]` (present when a verdict was set): `pqcscope:verdict`, `pqcscope:category`, `pqcscope:severity`, `pqcscope:quantum` (for example `vulnerable` or `safe`), `pqcscope:location` (`file:line`), and `pqcscope:api`

`metadata.properties` carries the "Not assessed" list: `pqcscope:not-assessed-count` and one `pqcscope:not-assessed` property per item, its value the item as JSON.

There is no CycloneDX `quantumSafety` object in this output. Every algorithm component includes an OID; a finding without an OID is not emitted.

### Logs (opt-in)

`pqcscope logs <file|-> [file...]` scans server or application logs for negotiated weak or quantum-vulnerable algorithms (nginx/Apache/HAProxy TLS fields, sshd kex/host key/cipher/MAC lines, JSSE debug, OpenSSL and Go TLS errors, JSON/logfmt TLS fields). It is deterministic, offline, never run by `pqcscope scan`, and takes `--format`, `--output`, `--fail-on` (default `none`) and `--max-line-bytes`. Only run it on logs the user pointed you at.

### Triage (for an agent)

1. Start with `pqcscope scan .` (text). Use SARIF or CBOM when you need machine-readable fields. Read the `Not assessed` section at the end before calling a repository clean: it lists languages, files and detectors the scan did not cover.
2. Work critical and high first. Key-exchange / harvest-now-decrypt-later findings outrank signatures. ECDSA P-256 is escalated to severity `critical`.
3. For each result, open the file and line, read the snippet, and confirm the API is really in use (not a comment, string, or test fixture).
4. Map the algorithm to a migration in section 5. Do not invent library APIs or version gates; record unknown rather than guessing.
5. To accept a finding that will not be fixed now, add its ID to a waiver file with a reason and an expiry date and pass `--waivers` (Action input `waivers`); do not delete or edit the code just to silence it.
6. Prefer a missed call over a noisy change. Do not open a fix pull request unless the user asked. The scanner already skips `.git`, `node_modules`, `vendor`, `target`, `dist`, `build`, and `.idea`.

## 4. Languages

On `main` today:

- **Rust, Go, Java** — tree-sitter detectors when built with cgo. Java also always runs a pure-Go lexer; the two are merged and deduped. Rust also parses `Cargo.toml` / `Cargo.lock` (no cgo required for those checks). `go.mod` is checked (`go` below 1.24, `godebug tlsmlkem=0`).
- **config** — detector for TLS/SSH settings that disable or omit hybrid PQ key exchange (nginx, OpenSSL, HAProxy, Apache, Go `tls.Config`, Java `jdk.tls.namedGroups`, OpenSSH `KexAlgorithms`). Selected with `--lang config`, including in Go and Java sources.
- **Python** — tree-sitter detector when built with cgo. It resolves import aliases and reports only calls that resolve to a known crypto API (PyCA cryptography, pycryptodome, `rsa`, `ecdsa`, PyNaCl, paramiko, PyJWT, python-jose, jwcrypto). `requirements*.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock` and `pyproject.toml` are matched against a curated package list (no cgo required). Without cgo, `.py` files fall back to the YAML rule `python-rsa-generate-private-key`, run over a view of the file without comments and docstrings.
- **Node / TypeScript** — tree-sitter detector when built with cgo, for `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.mjs` and `.cjs`. It covers `node:crypto`, WebCrypto and common libraries (node-forge, jsonwebtoken, jose, elliptic, node-rsa, crypto-js, tweetnacl, `@noble/curves`, jsrsasign), with no cross-file tracking yet. `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` and `package.json` are matched against a curated package list (no cgo required). Without cgo, the built-in Node YAML rules (`node-*`) run over a view of the file without comments.

- **PHP** — pure-Go lexer detector (no cgo needed) for `.php`: the OpenSSL extension, `md5`/`sha1`/`hash`, mcrypt constants, libsodium, phpseclib, firebase/php-jwt and lcobucci/jwt. Rule IDs `php-*`. Composer files are not read yet.

- **Kotlin** — pure-Go (no cgo needed) for `.kt`/`.kts`: the Java detector's JCA, Bouncy Castle and JWT rules (rule IDs `java-*`, language `kotlin`), plus constructor calls without `new` (`kotlin-key-spec`) and Android `KeyProperties` constants (`kotlin-android-keystore`).

- **Swift** — pure-Go (no cgo needed) for `.swift`: CryptoKit, Security framework `SecKey` types and algorithms, CommonCrypto, CryptoSwift and JWTKit/SwiftJWT (rule IDs `swift-*`). SwiftPM files are not read yet.

Not covered yet: other lockfile formats (for example `pnpm-lock.yaml`), certificate inventory, and languages outside this list. The README describes each detector in detail.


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
