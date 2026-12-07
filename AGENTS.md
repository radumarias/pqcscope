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
| `--lang` | Only these languages, comma-separated or repeated: `java`, `python`, `go`, `node`, `rust`, `config`. Default: all |
| `--rules-dir` | Additional YAML rule packs |

Aliases such as `py`, `golang`, `rs`, `js`/`ts`, and `conf` are accepted. The CLI `--lang` help text currently omits `config`; `config` is valid and is documented in the README.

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

## 7. Design note: log parsing and optional model backends (branch `feat/log-parsing`, Dec 7, 2026)

Status: in progress on branch [`feat/log-parsing`](https://github.com/radumarias/pqcscope/tree/feat/log-parsing), not on `main`. Log scanning is **opt-in**: `pqcscope scan <path>` behaves exactly as before unless `--logs` is given. pqcscope stays rule-based with **no LLM in the default path**; every model-backed option below is **experimental, off by default, and strictly opt-in**.

### Detection-layer boundary

- PQC detection uses deterministic regex + state machines. The core detectors (tree-sitter, Java lexer, config) handle source and config; the pure-Go log matcher handles log lines.
- Pure-Go log matcher: on this branch it has the per-line cap (`--max-line-bytes`, default 1 MiB) and RE2 regexes plus a JSSE state machine. Planned additions: hex/base64 fragment extraction (decode a token and match it again), Aho-Corasick keyword prefiltering, and Levenshtein distance ≤ 2 matching for mangled algorithm names.
- Classification is always done by pqcscope's own tables (`internal/logscan/algos.go`, which reuse the Java catalog's OIDs and verdicts). A backend or a model only finds tokens. It never decides whether an algorithm is weak or what its OID is.
- **Considered, not adopted: OWASP Coraza** (Go WAF engine, SecLang rules, Apache-2.0). Its rule format is built for attack signatures such as exploits and injection patterns. It is not built for crypto-risk logic such as algorithm weakness, key size or curve verdicts. There is no Coraza code or dependency in pqcscope. Reopen only if a future use case is neither log parsing nor crypto detection.

### Pipeline

```
input (file | dir entry | - | .gz)  ->  logscan.Open  ->  logscan.Lines (bufio, bounded line, ctx-cancellable)
  -> Classifier.Classify(line) ... Classifier.Flush()  ->  Aggregator (dedup by file+rule+algorithm, counts)
  -> []finding.Finding (Confidence set)  ->  --fail-on decided here, on deterministic findings only
  -> optional Advisor pass (annotations only)  ->  text | SARIF 2.1.0 | CycloneDX 1.7 CBOM  ->  --validate (vendored schemas)
```

### Classifier interface (`internal/logscan`)

```go
type Line struct{ Source string; Number int; Text string }

type Classifier interface {
    Name() string
    Classify(ctx context.Context, line Line) ([]finding.Finding, error)
    Flush(ctx context.Context) ([]finding.Finding, error) // end of stream: batching/stateful backends emit the rest
}

type Backend struct{ Name, Description string; Experimental bool; Factory func(Options) (Classifier, error) }
func Register(b Backend)                              // in init()
func New(name string, opts Options) (Classifier, error) // selected by --classifier
```

One classifier instance handles one stream on one goroutine, so it may keep state between lines.

Backends on this branch:

| `--classifier` | Status | What it does |
| --- | --- | --- |
| `regex` (default) | implemented | nginx/Apache/HAProxy TLS protocol+cipher, OpenSSH sshd (`kex: algorithm`, `host key algorithm`, cipher/MAC, `Accepted publickey ... ssh2: RSA`, rejected `Their offer:` lists at severity low), Java JSSE handshake debug (state machine: ServerHello / ServerKeyExchange only, never the ClientHello offer list), OpenSSL errors (`dh key too small`, `ca md too weak`, `ee key too small`) and `s_client` output, Go `x509: ... insecure algorithm`, python `CryptographyDeprecationWarning`, JSON/logfmt fields (`ssl_cipher`, `ssl_curve`, OTel `tls.cipher` / `tls.curve`, Cloudflare `ClientSSLCipher` / `ClientTLSKeyExchangeGroup`, `sigalg`, `kex`, `hostkey`). Hybrid groups (`X25519MLKEM768`, `mlkem768x25519-sha256`, `sntrup761x25519-sha512`) are never flagged. |
| `clairic` | implemented, **experimental, opt-in** | Runs `regex` first. Then it sends batches of only the unstructured lines that look crypto-related to a `model.Backend`. Each returned span is verified verbatim against the line, and the token is classified by the same tables. Each finding passes `schema.ValidateFindings` and is tagged `source=clairic`. These findings are excluded from `--fail-on` unless you pass `--fail-on-include-model`. *Open question: the latest plan direction keeps models advisory-only, so this backend may be reduced to the Advisor path.* |

### Ambiguous-pass Advisor (`internal/advisor`): experimental, off by default

Each finding gets a deterministic `Confidence` (`finding.ScoreConfidence`). Values: 0.9 for a literal match, 0.7 when the name is in a string literal, 0.55 when it is resolved through a variable or helper, 0.5 for a plain substring rule, and 0.4 for a classical name inside a hybrid group, e.g. X25519 in `X25519MLKEM768`. With `--advisor clairic|openai`, only findings below `--advisor-threshold` (default 0.6) go to the advisor. The advisor runs after the deterministic results and the `--fail-on` outcome are final, under `--advisor-timeout` (default 30s).

```go
type Span struct{ File string; StartLine, StartColumn, EndLine, EndColumn, StartByte, EndByte int }
type Request struct{ Fingerprint, RuleID string; Span Span; Confidence float64; Snippet, Algorithm, Category, Message string }
type Advice struct{ Verdict string /* likely-real | likely-false-positive | unsure */; Confidence float64; Rationale string; Evidence []finding.Evidence /* byte spans in Snippet */ }

type Advisor interface {
    ID() string            // model id, e.g. @cf/cloudflare/clairic
    PromptVersion() string // bump when the prompt changes
    Advise(ctx context.Context, req Request) (Advice, error)
}
```

- Output is an annotation only: the SARIF result property `pqcscope.advisory`, CBOM properties `pqcscope:advisory:*`, and an `advisory` line in text output. It never adds, removes or changes a finding, severity, fingerprint, CBOM component, exit code or `--fail-on` result.
- Evidence spans are checked against the snippet. A verdict outside the three allowed values, or a span that is not verbatim, is dropped with a warning. Each annotation then passes the same CycloneDX/SARIF schema gate.
- Advisories are cached by model id + prompt version + `finding.Fingerprint` (`--advisor-cache file.json`). Swapping models changes only the annotation namespace, never the result set.
- The core imports neither a provider nor `model` internals. `advisor.ModelAdvisor` adapts any `model.Backend`. A future local-model adapter is just another `model.Backend` (`--model-backend openai` already speaks the OpenAI-compatible chat API).

#### Optional LLM classifier layer (System One models)

An optional LLM classifier layer, using System One models, sits on top of the deterministic advisor architecture. Clef (Clef and Clef-flash) issues verdicts (likely-real, likely-false-positive, or unsure). Clairic does value extraction (key sizes, curve names, and algorithm names passed through variables or config), and exact spans are checked by the existing span validator. Jev remains an alternative verdict provider through the same `POST /v1/systemone` API. Decision models sit only in this layer; they are not detectors and they never sit in the detection layer.

The layer is off by default. It is turned on with the existing `--advisor` flag on `pqcscope scan` and `pqcscope logs` (empty means off; today's accepted values are `clairic` and `openai`). A System One value such as `--advisor clef` is planned and not built. A second, planned flag, `--advisor-tier flash|full`, and the matching GitHub Action input `advisor-tier`, is only meaningful when `--advisor` is on: `flash` selects Clef-flash (the 4-bit CPU build, which runs on a standard GitHub-hosted runner) and `full` selects Clef 27B (which requires a self-hosted GPU runner). The flag is ignored when `--advisor` is off. The hosted API fallback remains available regardless of tier: either tier can be served by the hosted API instead of local inference. Related flags already on the branch: `--advisor-threshold` (default 0.6), `--advisor-timeout`, `--advisor-cache`, and `--model-backend`.

When enabled, the layer runs on both log findings (`pqcscope logs`) and code findings (`pqcscope scan`: Java, Python, Go, Node, and Rust), but only on ambiguous or low-confidence cases. Clear deterministic findings are never sent. Examples on code: test, example or dead code; hybrid-group membership (X25519 inside X25519MLKEM768); a key size set through a wrapper or a config value; a string literal versus a real API call.

It produces opt-in notes only (the SARIF property `pqcscope.advisory`, CBOM `pqcscope:advisory:*` properties, and a line in the text report). It never changes findings, severity, `--fail-on` gates, fingerprints, CBOM or SARIF results, or the exit code. The advisor is off by default in the GitHub Action. Enabling it never changes CI pass or fail.

Clef and Clef-flash are the Cloudflare alternative to Jev, compatible with the Jev and System One API, so one provider can cover Jev, Clef and Clef-flash at `POST /v1/systemone`. Clef is 27B (~209 ms median, $0.24 per million input tokens). Clef-flash is 9B (~39 ms median, $0.09 per million at launch; one tracker lists $0.038 as of 10 Oct 2026). Both have a 64K context and open Apache-2.0 weights on Hugging Face (`Cloudflare/clef`, `Cloudflare/clef-flash`). Vendor benchmarks are self-reported. Jev (TypeSafe, https://typesafe.ai/blog/introducing-system-one-models-and-jev) is hosted only, early access or waitlist, US West Coast, $0.042 per million input tokens, output free, 70–500 ms, up to 255 options, no open weights announced. Sources: https://developers.cloudflare.com/changelog/post/2026-10-01-clef-workers-ai/, https://blog.cloudflare.com/clef-decision-models/.

1. **Option 1 (primary, no GPU):** a Clef-flash 4-bit CPU build (community GGUF, about 5 GB file, about 6–10 GB RAM) on llama.cpp `llama-server` (`/v1/systemone`) runs on a standard GitHub-hosted runner. No GPU is needed. Caveats: community builds, not from Cloudflare; about 95% the same answers as the original; CPU latency is unmeasured (estimate: seconds per request); cache the model file on the runner. Examples: `turintech/Clef-Flash-Artemis-GGUF` IQ4_XS is 4.94 GB and about 6–7 GiB peak RAM; ggml-org Q4_K_M is about 6.5 GB and about 10 GiB peak RAM. Sources: https://www.turintech.ai/blog/clef-flash-9b-compressed-with-artemis, https://huggingface.co/turintech/Clef-Flash-Artemis-GGUF/blob/main/RESULTS.md
2. **Option 2:** the larger 27B Clef on a self-hosted GPU runner. Serve the open Apache-2.0 weights with SGLang (Docker, documented on H200/B200/B300 on the Clef-flash model card). Nothing leaves the network. Clef 27B effectively needs a GPU. Full-precision weights (Clef-flash BF16 18.2 GB, and Clef 27B) also need a GPU and do not fit a standard hosted runner.
3. **Option 3 (fallback):** a hosted API (Workers AI, OpenRouter or DeepInfra) called with a repo secret (`CLOUDFLARE_ACCOUNT_ID` / `CLOUDFLARE_API_TOKEN`, or the equivalent). Fast, with per-token cost. Snippets of low-confidence findings leave the runner. Available for either tier, instead of local inference.

Before enabling this layer by default anywhere, evaluate it on a labeled set of about 150–200 ambiguous code and log findings, and promote a model only if its confident verdicts are right. No vendor code benchmarks exist.

Branch status as of 7 Dec 2026: the Advisor API, deterministic confidence scores, advisory annotations, the span validator, and Clairic plus OpenAI-compatible connectors are implemented, experimental, and off by default. A System One (`POST /v1/systemone`) provider is planned and not built. `--advisor-tier` and a `--advisor clef` (or equivalent) value are planned and not built. Wiring Clef or Clef-flash for verdicts and Clairic for extraction as one layer is planned.

#### GitHub Action pipeline design

Planned layout for when the optional System One classifier is wired into the Action. The classifier is off by default, including in the GitHub Action. Enabling it never changes CI pass or fail. The `--fail-on` gate and the exit code are computed from deterministic findings only. This split is planned and not built; today's Action is still a single job on the general runner.

- **Classifier off:** today's single job on the standard GitHub-hosted (general) runner.
- **Classifier on, Clef-flash tier (`--advisor-tier flash`):** runs entirely on the general runner. No GPU step. Scan, parse, classify and report all in one job. Cache the GGUF model file.
- **Classifier on, full Clef 27B tier (`--advisor-tier full`):** split jobs. Scan and parse run on the general runner and produce a findings artifact. Only the classification step runs on the self-hosted GPU runner (`runs-on` with the `self-hosted` and `gpu` labels). That job downloads only the ambiguous-findings snippets artifact, serves Clef 27B via SGLang, and writes a verdict-notes artifact. Report (CBOM, SARIF, text, the SARIF upload, and the `--fail-on` gate) runs back on the general runner. A GPU job failure or timeout must not fail the scan: the classify job uses `continue-on-error`, and the report job proceeds without notes.
- **Hosted API fallback:** the classify step runs on the general runner and calls the API with repo secrets. No GPU job.

### Clairic as a span-extraction helper (`internal/model`)

`model.Clairic` is a span-extraction helper, not the verdict model. It POSTs `{"model":"clairic","state":...,"fields":{...}}` to `https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID/ai/run/@cf/cloudflare/clairic` with `Authorization: Bearer $CLOUDFLARE_API_TOKEN`. Credentials come from the environment only and never appear in errors or output. Clairic is a preview model under AS-IS terms; the API reports its model as `clairic-27b`. Text answers carry character spans into `state`, which `model.VerifySpan` checks before any value is used.

**Tradeoffs**

- *Cost:* $0.10 per million input tokens, with no output-token charge. The full `state` is billed again on every pass, and each `text` field gets its own pass. Batching (`--batch-size`) and the regex-first prefilter limit what is sent. `--model-budget-tokens` stops model calls once a budget is reached; deterministic results are unaffected.
- *Data leaving the box:* log lines (for `--classifier clairic`) and finding snippets (for `--advisor`) are sent to Cloudflare. The model page states zero data retention, but the data is still processed outside your machine. This is why both options are opt-in and print an `EXPERIMENTAL ... sent to` warning. A local OpenAI-compatible server (`--model-backend openai`, `PQCSCOPE_LLM_BASE_URL`, `PQCSCOPE_LLM_MODEL`) keeps the data on the machine.
- *Non-determinism:* model output can vary between runs and model versions. It is therefore never in the default CI gate, every annotation records model + prompt version, and annotations are cacheable.

### Schema validation (shared by all detectors)

`internal/report/schema` embeds the upstream CycloneDX 1.7 (`bom-1.7`, `spdx`, `jsf-0.82`, `cryptography-defs`) and SARIF 2.1.0 JSON schemas; their origins and licenses are listed in `schemas/README.md`. `scan --validate` and `logs --validate` check the rendered report. `schema.ValidateFindings` is the gate for model-derived findings and advisories: it checks finding invariants (dotted OID, severity, line, confidence) and validates both rendered documents.

### How to add a new log classifier

1. Create `internal/logscan/<name>.go` with a type that implements `Classifier`. Keep per-stream state on the struct, and emit anything still buffered from `Flush`.
2. Find tokens only. Turn each token into findings with `Classify(kind, token)` and `Build(line, ruleID, api, class)`. Never hard-code verdicts, severities or OIDs in a backend. If a token kind is new, add it to `algos.go`, with tests.
3. Register the backend in `init()` with `Register(Backend{Name: "<name>", Description: "...", Factory: ...})`. Set `Experimental: true` if it uses the network or a model. `--classifier <name>` then works without any pipeline or CLI change.
4. Add fixtures under `testdata/fixtures/logs/` and tests next to `regex_test.go`: per-pattern expectations, false-positive lines, and `schema.ValidateFindings` on the output. Network tests must use `httptest`.
5. Run `gofmt`, `go vet ./...`, and `go test ./...` with and without `CGO_ENABLED=0`.

To add a model provider, implement `model.Backend` (`ID`, `Extract`) and add a name to `model.FromName`. The Classifier, Advisor and report code stay unchanged.

### Plan context (docs only; nothing here is built yet)

- **Library-first (Dec 7, 2026, replaces the earlier "core file parser is the baseline" wording):** the core becomes a Go library under public `pkg/...` packages. It contains the classifier and advisor interfaces, the detectors, the finding model and the CBOM/SARIF writers. Each input source becomes an adapter module: `adapters/files` (today's file handling), `adapters/otelreceiver` (built into a custom OpenTelemetry Collector via OCB), and an nginx adapter hosted in pqcscope-infra. `go install github.com/radumarias/pqcscope/cmd/pqcscope@<tag>` keeps working and bundles the files and nginx adapters. Nested modules get per-module tags. Local development uses `go.work`, never `replace`.
- **Planned extraction to pqcscope-common:** once stable, the interfaces, line reader, normalized record, finding model with confidence, algorithm/OID tables, writers with schema validation, and backends move to `pqcscope-common`. pqcscope keeps application/runtime logs, the code-finding advisor and `scan --logs`. pqcscope-infra takes server/edge logs and the observability plugins.
- **Observability plugin track (home: pqcscope-infra):** input adapters for log streams that are already aggregated. OpenTelemetry Collector comes first (log record attributes `tls.cipher`, `tls.curve`, `tls.protocol.version`), then Elasticsearch/OpenSearch, Grafana Loki, and Cloudflare Logpush (`ClientSSLCipher`, `ClientSSLProtocol`, `ClientTLSKeyExchangeGroup`). Adapters only produce normalized records and never classify. The same privacy rules apply as above.

### Documentation tasks (Dec 7, 2026)

AGENTS.md has no week-by-week roadmap. These tasks are tracked on the pqcscope MVP spec Page (the pqc-anything table and the log-parsing status table). None of them were previously on the week-by-week v0.1/v0.2 build plan.

- Planned implementation (added to the timeline; it was not there before): System One LLM classifier layer (Clef/Clairic, `--advisor`, planned `--advisor-tier flash|full`). `--advisor-tier flash` (Action input `advisor-tier`) = Clef-flash 4-bit CPU build, ~5 GB, ~6-10 GB RAM, standard GitHub-hosted runner, no GPU; `full` = Clef 27B on self-hosted GPU.
- Docs: optional LLM classifier layer (`--advisor`, `--advisor-tier flash|full`, ambiguous-only, notes-only, three deployment paths, eval gate) — immediately after that implementation item. `--advisor-tier flash` (Action input `advisor-tier`) = Clef-flash 4-bit CPU build, ~5 GB, ~6-10 GB RAM, standard GitHub-hosted runner, no GPU; `full` = Clef 27B on self-hosted GPU.
- Planned implementation (added to the timeline; it was not there before): GitHub Action pipeline split (general runner vs self-hosted GPU classify job). `--advisor-tier flash` (Action input `advisor-tier`) = Clef-flash 4-bit CPU build, ~5 GB, ~6-10 GB RAM, standard GitHub-hosted runner, no GPU; `full` = Clef 27B on self-hosted GPU.
- Docs: GitHub Action pipeline split (general runner vs self-hosted GPU classify job, continue-on-error, hosted fallback) — immediately after that implementation item. `--advisor-tier flash` (Action input `advisor-tier`) = Clef-flash 4-bit CPU build, ~5 GB, ~6-10 GB RAM, standard GitHub-hosted runner, no GPU; `full` = Clef 27B on self-hosted GPU.
- Conditional docs only, in the log-parsing phase (Coraza remains considered, not adopted; no implementation item unless that decision changes): Docs: Coraza optional build-tag backend for HTTP-shaped logs (only if the Coraza decision changes from considered-not-adopted).
