# pqcscope

pqcscope is a SonarQube-free command-line scanner that inventories quantum-vulnerable cryptography in a repository and prints a prioritized migration plan. It is a single Go binary and an official GitHub Action. Detection is rule-based static analysis with no LLM in the default scan path. Optional, experimental model-backed features (on branch `feat/log-parsing`) are strictly opt-in.

> [!TIP]
> ### 🤖 For AI agents: add pqcscope to any repo with one prompt
>
> Open the repository you want scanned, paste this into your AI coding agent, and it will add the pqcscope GitHub Action by following [AGENTS.md](AGENTS.md).
>
> ```text
> Read https://github.com/radumarias/pqcscope/blob/main/AGENTS.md and follow it to add pqcscope to the current repository.
>
> 1. Add the pqcscope GitHub Action workflow from section 1 of that file as .github/workflows/pqcscope-scan.yml. Keep its pull_request, push and workflow_dispatch triggers, keep the workflow_dispatch inputs path (default ".") and fail-on (low, medium or high; default high), and keep the SARIF and CBOM steps, the SARIF upload and the permissions block. Change push.branches if the default branch is not main.
> 2. Configure it for this repository's languages: check which languages and lockfiles the repo contains and compare them with section 4 of AGENTS.md. The Action has no language input and scans every supported language by default, so leave it that way unless only part of the repo should be scanned. In that case, set the default of the path input to that folder. Tell me which languages pqcscope will cover here and which ones it does not support yet.
> 3. Check that the workflow file is valid YAML: parse it with a YAML parser, and run actionlint as well if it is available. Fix any errors.
> 4. Do not change other files and do not push or open a pull request unless I ask. When you finish, summarize the file you added and the languages it covers.
> ```
>
> <sub>Works with:</sub> <img alt="Claude Code" src="https://img.shields.io/badge/Claude_Code-D97757?style=flat-square&logo=claude&logoColor=white"> <img alt="Claude.ai" src="https://img.shields.io/badge/Claude.ai-D97757?style=flat-square&logo=claude&logoColor=white"> <img alt="Cursor" src="https://img.shields.io/badge/Cursor-000000?style=flat-square&logo=cursor&logoColor=white"> <img alt="GitHub Copilot" src="https://img.shields.io/badge/GitHub_Copilot-24292F?style=flat-square&logo=githubcopilot&logoColor=white"> <img alt="Codex" src="https://img.shields.io/badge/Codex-10A37F?style=flat-square&logo=openai&logoColor=white">

**Status: pre-alpha.** The CLI compiles and tests pass. Rust, Go, Java and Python are scanned by a tree-sitter layer (plus the Java lexer fallback, the Python YAML fallback without cgo, and the config detector). Python `requirements*.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock` and `pyproject.toml` are matched against a curated package list, as `Cargo.lock` is for Rust. Node, other lockfile formats, and certificate inventory are not implemented yet. Do not use this in production CI and treat every finding as unverified.

A week-1 benchmark (6 December 2026) of existing tools on 35 labelled fixtures caught about 8–10 findings. None detected Rust source APIs, and most CycloneDX documents failed schema checks because algorithm OIDs were missing. pqcscope aims to close that gap.

## Why Go for the scanner

The scanner itself is written in Go, not Rust. Local runs use `go install`, GitHub-hosted runners already have Go, CI compiles are faster, binaries are smaller, and cross-compilation is simpler. Rust is a first-release *scanned* language, not the implementation language.

## Install

A first release has not been tagged yet. From a machine with Go 1.24 or later:

```bash
go install github.com/radumarias/pqcscope/cmd/pqcscope@main
```

The module path is `github.com/radumarias/pqcscope` (not the bare name `pqcscope`) so `go install` can resolve the repository.

Or build from a checkout:

```bash
git clone https://github.com/radumarias/pqcscope.git
cd pqcscope
go build -o pqcscope ./cmd/pqcscope
```

The tree-sitter detectors need a C compiler (`gcc` or `clang`) and cgo. Without one, or with `CGO_ENABLED=0`, the binary still builds: Java uses the pure-Go lexer, and Rust, Go and Python fall back to the YAML substring rules. Python and Rust lockfile parsers do not need cgo.

## For AI agents

[AGENTS.md](AGENTS.md) lets any AI coding agent add pqcscope to a repo step by step; see [docs/using-agents-md.md](docs/using-agents-md.md) for how to point an agent at it.

To add pqcscope to a repository, paste the [ready-to-paste prompt](AGENTS.md#ready-to-paste-prompt) into your AI coding agent while it is working in that repository.

## Usage

```bash
# Human-readable report on stdout
pqcscope scan .

# CycloneDX 1.7 CBOM with algorithm OIDs
pqcscope scan . --format cbom --output cbom.json

# SARIF 2.1.0 for GitHub code scanning
pqcscope scan . --format sarif --output pqcscope.sarif

# CI gate: exit 2 when there is a finding of high severity or above
pqcscope scan . --fail-on high

# List built-in rules
pqcscope rules list

pqcscope version
```

| Flag | Description |
| --- | --- |
| `--format` | `cbom`, `sarif`, or `text` (default `text`) |
| `--output` | Write the report to this file instead of stdout |
| `--fail-on` | Exit `2` on findings at or above `low`, `medium`, or `high` |
| `--rules-dir` | Load additional YAML rule packs from this directory |
| `--lang` | Only scan these languages (`java`, `python`, `go`, `node`, `rust`, `config`); comma-separated or repeated. Default: all |

### Tree-sitter layer (Rust, Go, Java, Python)

`pqcscope scan --lang rust|go|java|python <path>` (and the default scan) parses those languages with the official tree-sitter grammars. Findings use the same verdict, category, severity and OID scheme as the Java catalog, including the ECDSA P-256 escalation and the X25519 hybrid recommendation. `go.mod` (`go` below 1.24, `godebug tlsmlkem=0`) and `Cargo.toml` (quantum-vulnerable crates, rustls with only the ring provider) are checked as well.

Rust crypto crates are also matched against a curated, embedded list (`internal/rules/crates/rust-crypto-crates.yml`, with version gates such as rustls below 0.23.27). `Cargo.lock` is parsed, and each matched crate and version is reported at its lockfile line with the shortest dependency path from a workspace crate (`transitive via p2p-transfer → iroh → rustls → ring`); crates a workspace crate depends on directly keep their `Cargo.toml` finding. Cargo features that select the ring backend (iroh `tls-ring`, quinn `rustls-ring`, reqwest 0.12 `rustls-tls*`, and rustls, tokio-rustls and hyper-rustls with `ring` and default features off; mapping in `rust-tls-features.yml`) are reported as non-post-quantum TLS backends, with a note whether `Cargo.lock` resolves ring. MD5 is also detected through the `chksum_md5` crate and, at medium severity, through enum variants such as `HashKind::Md5` (verify if integrity-only). These manifest and lockfile checks do not need cgo.


Python source is parsed with `tree-sitter-python`. The detector resolves import aliases (`import hashlib as h`, `from cryptography.hazmat.primitives.asymmetric import rsa as r`) and reports only calls that resolve to a known crypto API, so comments, strings and look-alike local names are not matched. It covers PyCA cryptography, pycryptodome, the `rsa` and `ecdsa` packages, PyNaCl, paramiko, PyJWT, python-jose and jwcrypto: RSA, ECDSA/ECDH (including P-256), Ed25519/X25519, DH, DSA, SHA-1 and MD5, AES-128/192 when the key size is visible (same classical-weak/medium treatment as Java), JWT RS*/ES*/PS*/EdDSA (not HS*), and `ssl.SSLContext.set_ecdh_curve` pinning. X25519 used in the same file as ML-KEM is treated as the classical half of a hybrid and is not reported. The detector also follows names across files of the scanned tree (re-exports, `__init__.py`, relative imports, helper functions that return a crypto call, constants such as JWT algorithm lists defined in another module) and reads JWT algorithm lists held in variables; it does not build a full call graph, and tracking is one level for wrappers. Without cgo the built-in `python-rsa-generate-private-key` YAML rule still runs over a comment- and docstring-free view of the file (no cross-file tracking).

`requirements*.txt` (including `-r` includes), `Pipfile.lock`, `poetry.lock`, `uv.lock` and `pyproject.toml` (PEP 621, PEP 735, Poetry) are matched against a curated list (`internal/rules/pypi/python-crypto-packages.yml`). A lockfile-only hit is inventory (low or medium, never critical); dev-only entries are lowered one step. A package declared in `pyproject.toml` and resolved by a lockfile is reported once, on the lockfile line. Version gates are added only when official release notes were checked (cryptography 47.0.0 / 48.0.0 for ML-KEM and ML-DSA); otherwise the notes say "unknown".

This layer needs cgo and a C compiler. Builds with `CGO_ENABLED=0`, or without a C compiler, compile a stub instead: Java keeps the pure-Go lexer described below, and Rust, Go and Python fall back to the built-in YAML substring rules. The Python lockfile parsers do not need cgo.

### Java detector

`pqcscope scan --lang java <path>` runs the tree-sitter Java detector when cgo is available, and always the rule-based lexer (a pure-Go, comment- and string-aware lexer; no LLM) as a fallback. The two are merged and deduped by line and rule, so getInstance calls are not reported twice. The lexer also covers hardcoded keys, JWT constants and digest helpers.

It reads `MessageDigest`, `Cipher`, `Signature`, `KeyAgreement`, `KEM`, `KeyFactory`, `KeyPairGenerator`, `KeyGenerator`, `Mac` and `SecretKeyFactory` `getInstance(...)` calls (assigned or not, multi-line, algorithm names held in same-file constants), key sizes from `initialize`/`init`, named curves (`ECGenParameterSpec`, `NamedParameterSpec`, TLS named groups), JWT algorithm constants, and hardcoded PEM/DER/`BigInteger` key material. Key material is masked in reports.

Every finding has an algorithm, API, OID, a **verdict**, and a **category** that explains it:

| Verdict | Category | Examples | Severity |
| --- | --- | --- | --- |
| `broken` | `quantum-vulnerable` | RSA >= 2048, DH, DSA, ECDSA, ECDH, every EC curve (P-256/secp256r1/prime256v1, P-384, P-521, secp256k1, brainpool*), X25519/X448, Ed25519/Ed448 | high |
| `broken` | `classical-broken` | MD2/MD4/MD5, SHA-1 (also in signatures), DES, RC4, RC2, RSA/DH < 2048, PBEWithMD5 | critical |
| `broken` | `hardcoded-key` | PEM/DER private keys in source | critical |
| `weak` | `classical-weak` | bare `AES` (ECB default), AES-ECB, AES-128/192, 3DES, Blowfish, SHA-224, HmacSHA1/MD5 | medium |
| `acceptable` | `acceptable` | AES-256, SHA-256 and up, SHA-3, ML-KEM, ML-DSA, SLH-DSA | info |

`quantum-vulnerable` means *classically secure, quantum-vulnerable (Shor)*: NIST IR 8547 deprecates it after 2030 and disallows it after 2035 (NIST announced on 2026-12-03 that a stricter timeline is coming). The recommendation is to migrate to hybrid X25519MLKEM768 / ML-KEM-768 for key exchange and ML-DSA for signatures. ECDSA P-256 additionally carries a note that Chrome stops trusting CA keys using ECDSA P-256 from 2027-03-15 ([source](https://blog.google/security/keeping-https-connections-safe-in-chrome/)). The words "classically broken" are reserved for the `classical-broken` category.

ECDSA P-256 (`secp256r1`/`prime256v1`/`P-256`, `SHA256withECDSA`, JWT `ES256`) is escalated above every other quantum-vulnerable curve: severity `critical` and the `ecdsa-p256` priority, which the text report ranks first. X25519/XDH stay `quantum-vulnerable` with the recommendation to migrate to hybrid X25519MLKEM768; they are never `acceptable`.

The verdict, category and API are carried into the text report, SARIF result properties, and CBOM component properties. Severity feeds `--fail-on` as before.

### Config detector: hybrid PQ key exchange disabled or omitted

`pqcscope scan --lang config <path>` (also part of the default scan) looks for settings that switch off or leave out hybrid post-quantum key exchange. OpenSSL 3.5+, Go 1.24+, current JDKs and OpenSSH 9.0+ negotiate hybrids such as `X25519MLKEM768` or `mlkem768x25519-sha256` by default, so an explicit list without a hybrid group turns them off. Findings use verdict `broken`, category `quantum-vulnerable`, severity `high`, priority `key-exchange` (harvest-now-decrypt-later), and the message "hybrid PQ key exchange disabled/omitted: ... add X25519MLKEM768".

| Setting | Flagged when |
| --- | --- |
| nginx `ssl_ecdh_curve` | the list has no hybrid group (`auto` is not flagged) |
| OpenSSL config `Groups` / `Curves` (`openssl.cnf`), `-groups` / `-curves` flags | no hybrid group, or the hybrid is removed with `-X25519MLKEM768` |
| HAProxy `ssl-default-bind-curves`, `ssl-default-server-curves`, `bind ... curves` | no hybrid group |
| Apache `SSLOpenSSLConfCmd Curves\|Groups` | no hybrid group |
| Go `tls.Config{CurvePreferences: ...}` | no `tls.X25519MLKEM768`; also `GODEBUG=tlsmlkem=0` / `//go:debug tlsmlkem=0` |
| Java `jdk.tls.namedGroups` (properties, `-D`, `System.setProperty`) | no hybrid group |
| OpenSSH `KexAlgorithms` | no `mlkem768x25519-sha256` / `sntrup761x25519-sha512`, or the hybrid is removed with `-`; `+` / `^` prefixes keep the defaults and are not flagged |

Lists that contain a hybrid group, `DEFAULT`, and commented-out lines are not flagged. The config detector reads configuration file types (`*.conf`, `*.cnf`, `*.cfg`, `*.properties`, `*.sh`, `*.yml`, `sshd_config*`, `Dockerfile*`, ...) plus Go and Java sources for the settings above, and is selected by `--lang config`, not by the file's own language. Its findings carry the language `config`.

### Log scanning (opt-in, branch `feat/log-parsing`)

`pqcscope logs <file|-> [file...]` (or `pqcscope scan <path> --logs <file>`) streams application and server logs line by line and reports the cryptography they show was negotiated or rejected. It reads stdin with `-` and detects gzip automatically. Findings go into the same text, SARIF and CycloneDX 1.7 CBOM outputs. The default `--classifier regex` is deterministic and covers:

- nginx, Apache and HAProxy TLS protocol and cipher fields
- OpenSSH sshd kex, host key, cipher, MAC and accepted user key lines
- Java JSSE handshake debug
- OpenSSL errors and `s_client` output
- Go x509 insecure-algorithm errors
- python `CryptographyDeprecationWarning`
- JSON and logfmt fields (`ssl_cipher`, `tls.cipher`, `tls.curve`, `ClientSSLCipher`, ...)

Hybrid groups such as `X25519MLKEM768` are never flagged.

```sh
pqcscope logs /var/log/nginx/access.log /var/log/auth.log.1.gz --format sarif --validate
journalctl -u myapp -o cat | pqcscope logs - --fail-on high
```

**Experimental, off by default:** `--classifier clairic` (model-extracted spans from unstructured lines, verified and classified by pqcscope's own tables, tagged `source=clairic`, excluded from `--fail-on`) and `--advisor clairic|openai` (an advisory annotation on low-confidence findings that never changes results or the exit code). Both send text to a model provider configured only through environment variables (`CLOUDFLARE_ACCOUNT_ID`/`CLOUDFLARE_API_TOKEN`, or `PQCSCOPE_LLM_BASE_URL`/`PQCSCOPE_LLM_MODEL` for a local OpenAI-compatible server). See [AGENTS.md, section 7](AGENTS.md#7-design-note-log-parsing-and-optional-model-backends-branch-featlog-parsing-dec-7-2026) for the design, the interfaces and how to add a classifier.

## Output

One scan can emit:

- a **CycloneDX 1.7** cryptographic bill of materials (CBOM) in which every algorithm component carries an OID
- **SARIF 2.1.0** for GitHub code scanning annotations
- a **human-readable** report with a prioritized fix list

`--validate` checks CBOM and SARIF output against the official CycloneDX 1.7 and SARIF 2.1.0 JSON schemas, which are embedded in the binary.

Key exchange / harvest-now-decrypt-later (HNDL) findings are ranked above signatures. Citations map to NIST IR 8547 (deprecated after 2030, disallowed after 2035), the EU PQC roadmap (start by the end of 2026, high-risk use cases by the end of 2030), and the DNSC civil-infrastructure guide (inventory by the end of 2026, high-risk by 2030, complete by 2035). Those citations are informational. NIS2 and DORA do not name a dated PQC deadline in operative text, and this tool will not claim that they do.

Private-key material is never written into reports.

## Roadmap

**v0.1 (weeks 1–5, plan of record):** Java, Python, Go, Node/TypeScript, and Rust, including lockfiles, committed certificates and keys, TLS and JWT-in-code rules, CycloneDX 1.7 + SARIF + Markdown/text output, and a GitHub Action that can upload SARIF.

**v0.2 (weeks 6–9):** PHP, then Kotlin, then Swift.

Out of scope for v0.1 and v0.2: live network probes, automatic fix pull requests, and a hosted dashboard.

## GitHub Action

This repository also ships a composite Action (Apache-2.0), `radumarias/pqcscope@main`, that builds the CLI and scans the caller workspace. Inputs: `path`, `fail-on` (default `high`), `format`, `output`, `rules-dir`, `go-version`.

The full copy-paste workflow for another repository, with `pull_request`, `push` and `workflow_dispatch` triggers (inputs `path` and `fail-on`), SARIF and CBOM steps, the SARIF upload and the required permissions, is kept in one place: [AGENTS.md, section 1](AGENTS.md#1-add-the-github-action-to-a-target-repository).

The Action is pre-alpha, same as the CLI. Pin a tag once v0.1 exists.

## Contributing

- The project is licensed under Apache-2.0. By contributing, you license your work under the same terms. A CLA is not required for this pre-alpha.
- Detection must stay rule-based. Do not add an LLM to the default scan path. Model-backed options must stay experimental and opt-in, go through `model.Backend`, and never change deterministic findings or the exit code (see AGENTS.md section 7).
- Built-in rules live in `internal/rules/builtin/` as YAML. Rust, Go, Java and Python source is scanned by the tree-sitter layer in `internal/scan/treesitter/` (needs cgo); Java also keeps the lexer fallback. The YAML `pattern` field is the fallback when the tree-sitter layer is not compiled in. New rules need a golden fixture under `testdata/fixtures/` and a passing unit test.
- Prefer a missed call over a noisy match. Accuracy beats coverage.
- Run `gofmt`, `go vet ./...`, and `go test ./...` before opening a pull request.
- Do not invent library version gates or remediation APIs that have not been checked against current vendor documentation. Record unknown rather than guessing.

## License

Copyright 2026 Radu Marias.

pqcscope is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
