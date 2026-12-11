# pqcscope

pqcscope is a SonarQube-free command-line scanner that inventories quantum-vulnerable cryptography in a repository and prints a prioritized migration plan. It is a single Go binary and an official GitHub Action. Detection is rule-based static analysis with no LLM in the scan path.

> [!TIP]
> ### 🤖 For AI agents: add pqcscope to any repo with one prompt
>
> Open the repository you want scanned, paste this into your AI coding agent, and it will add the pqcscope GitHub Action by following [AGENTS.md](AGENTS.md).
>
> ```text
> Read https://github.com/radumarias/pqcscope/blob/main/AGENTS.md and follow it to add pqcscope to the current repository.
>
> 1. Add the pqcscope GitHub Action workflow from section 1 of that file as .github/workflows/pqcscope-scan.yml. Keep its pull_request, push and workflow_dispatch triggers, keep the workflow_dispatch inputs path (default ".") and fail-on (low, medium or high; default high), and keep the SARIF and CBOM steps, the SARIF upload and the permissions block. Change push.branches if the default branch is not main.
> 2. Configure it for this repository's languages: check which languages and lockfiles the repo contains and compare them with section 4 of AGENTS.md. The Action has no language input and scans every supported language by default, so leave it that way unless only part of the repo should be scanned. In that case, make that folder the default path as step 3 of section 1 describes. Tell me which languages pqcscope will cover here and which ones it does not support yet.
> 3. Check that the workflow file is valid YAML: parse it with a YAML parser, and run actionlint as well if it is available. Fix any errors.
> 4. Do not change other files and do not push or open a pull request unless I ask. When you finish, summarize the file you added and the languages it covers.
> ```
>
> <sub>Works with:</sub> <img alt="Claude Code" src="https://img.shields.io/badge/Claude_Code-D97757?style=flat-square&logo=claude&logoColor=white"> <img alt="Claude.ai" src="https://img.shields.io/badge/Claude.ai-D97757?style=flat-square&logo=claude&logoColor=white"> <img alt="Cursor" src="https://img.shields.io/badge/Cursor-000000?style=flat-square&logo=cursor&logoColor=white"> <img alt="GitHub Copilot" src="https://img.shields.io/badge/GitHub_Copilot-24292F?style=flat-square&logo=githubcopilot&logoColor=white"> <img alt="Codex" src="https://img.shields.io/badge/Codex-10A37F?style=flat-square&logo=openai&logoColor=white">

**Status: pre-alpha.** The CLI compiles and tests pass. Rust, Go, Java, Python and Node/TypeScript are scanned by a tree-sitter layer (plus the Java lexer fallback, the Python and Node YAML fallbacks without cgo, and the config detector). PHP, Kotlin and Swift are scanned by pure-Go lexer detectors. Python `requirements*.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock` and `pyproject.toml` are matched against a curated package list, as `Cargo.lock` is for Rust and `package-lock.json` / `yarn.lock` / `package.json` are for Node. Other lockfile formats and certificate inventory are not implemented yet. Do not use this in production CI and treat every finding as unverified.

A week-1 benchmark (6 December 2026) of existing tools on 35 labelled fixtures caught about 8–10 findings. None detected Rust source APIs, and most CycloneDX documents failed schema checks because algorithm OIDs were missing. pqcscope aims to close that gap.

## Why Go for the scanner

The scanner itself is written in Go, not Rust. Local runs use `go install`, GitHub-hosted runners already have Go, CI compiles are faster, binaries are smaller, and cross-compilation is simpler. Rust is a first-release *scanned* language, not the implementation language.

## Install

Release archives for Linux (amd64), macOS (arm64) and Windows (amd64) are attached to each [GitHub release](https://github.com/radumarias/pqcscope/releases), with SHA-256 checksums. With Go 1.24 or later:

```bash
go install github.com/radumarias/pqcscope/cmd/pqcscope@latest
```

The module path is `github.com/radumarias/pqcscope` (not the bare name `pqcscope`) so `go install` can resolve the repository.

Or build from a checkout:

```bash
git clone https://github.com/radumarias/pqcscope.git
cd pqcscope
go build -o pqcscope ./cmd/pqcscope   # or: make build, which stamps the version
```

`pqcscope version` prints the version, commit and build date, for example `pqcscope 0.2.0 (commit 0123456789ab, built 2026-12-11T00:00:00Z)`. Release archives, the container image (the `VERSION`, `COMMIT` and `DATE` build args) and the GitHub Action (the ref it is used at) are stamped with `-ldflags -X`; `go install ...@vX.Y.Z` reports the module version.

The tree-sitter detectors need a C compiler (`gcc` or `clang`) and cgo. Without one, or with `CGO_ENABLED=0`, the binary still builds: Java uses the pure-Go lexer, and Rust, Go, Python and Node fall back to the YAML substring rules. Python, Rust and Node lockfile parsers do not need cgo.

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
| `--fail-on` | Exit `2` on findings at or above `low`, `medium`, or `high`. Default `none`: never exit `2` |
| `--fail-on-include-nonproduct` | Let findings in `test`, `vendor` and `docs` paths trip `--fail-on` too. Default: only `product` paths do |
| `--path-class` | Override the path class: `glob=class`, class is `product`, `test`, `vendor` or `docs`; repeatable. See [Path classes](#path-classes-product-test-vendor-docs) |
| `--baseline` | Pull-request ratchet: an earlier pqcscope report (SARIF, CBOM or text); findings already in it do not trip `--fail-on`. See [Pull-request ratchet](#pull-request-ratchet---baseline) |
| `--validate` | Check a `cbom` or `sarif` report against the embedded CycloneDX 1.7 / SARIF 2.1.0 JSON schemas before writing it; exit `1` if it does not conform |
| `--waivers` | YAML waiver file: accept known findings by ID, with a reason and optional expiry; waived findings do not trip `--fail-on`. See [Waivers](#waivers---waivers) |
| `--rules-dir` | Load additional YAML rule packs from this directory |
| `--lang` | Only scan these languages (`java`, `python`, `go`, `node`, `rust`, `config`); comma-separated or repeated. Default: all |

### Path classes: product, test, vendor, docs

Every finding is tagged with the class of its file path: `product`, `test`, `vendor` or `docs`. Tagged findings are still reported in every format. By default only `product` findings can trip `--fail-on`, so a test key or a vendored library does not break the build. Pass `--fail-on-include-nonproduct` to gate on all classes.

The class comes from the path relative to the scanned path (so the checkout location never matters, and scanning `tests/` directly treats its contents as `product`; scan the repository root, or use `--path-class`). Matching is case-insensitive. When several classes apply the first of vendor, test, docs wins; everything else is `product`.

| Class | Directory names (any depth) | File names |
| --- | --- | --- |
| `vendor` | `vendor`, `node_modules`, `third_party`, `third-party`, `thirdparty`, `bower_components` | |
| `test` | `test`, `tests`, `__tests__`, `__mocks__`, `spec`, `specs`, `testdata`, `fixtures`, `__fixtures__`, `e2e` (so `src/test/java` is covered) | `*_test.go`, `*_test.py`, `test_*.py`, `conftest.py`, `*_test.rs`, `*Test.java`, `*Tests.java`, `*TestCase.java`, `*.test.{js,jsx,mjs,cjs,ts,tsx,mts,cts}`, `*.spec.{js,jsx,mjs,cjs,ts,tsx,mts,cts}` |
| `docs` | `docs`, `doc`, `documentation`, `examples`, `example`, `samples`, `sample` | `*.md`, `*.mdx`, `*.rst`, `*.adoc` |
| `product` | everything else | |

`vendor/` and `node_modules/` are still skipped by the scanner walk, as before, so they only appear if you scan inside one or a path such as `third_party/` that is not skipped.

Override or extend the built-in patterns with `--path-class glob=class` (repeatable, first match wins, evaluated before the built-ins). `*` matches within one path segment and `**` any number of segments. A glob without `/` matches a directory or file name at any depth; a glob with `/` is anchored at the scanned path; a trailing `/` means everything below.

```bash
# Treat integration/ as test code and generated code as vendor
pqcscope scan . --fail-on high \
  --path-class 'integration/**=test' --path-class '*.pb.go=vendor'

# Gate on test, vendor and docs paths too
pqcscope scan . --fail-on high --fail-on-include-nonproduct
```

Where the class is recorded: the text report adds a `path class:` line to every non-product finding; SARIF results carry `properties.pathClass`; CBOM components carry the property `pqcscope:path-class`. Severity, SARIF `level` and the finding itself are unchanged.

### Stable finding IDs

Every finding gets a deterministic ID that stays the same across runs and when unrelated code is added above it. The ID is what the [pull-request ratchet](#pull-request-ratchet---baseline) (gate only on new findings) and [waivers](#waivers---waivers) (accept a specific finding) are keyed on.

- **Where it appears:** SARIF `results[].partialFingerprints["pqcscopeFindingId/v1"]` (the key GitHub code scanning uses to match alerts across runs), an `id:` line in the text report, and the CBOM component property `pqcscope:finding-id`.
- **What is hashed** (SHA-256, first 16 hex digits): the scheme version, the rule ID, the repository-relative path, the algorithm, the API, the library, the matched line with whitespace collapsed, and an occurrence index.
- **What is not hashed:** line and column, severity, message, confidence, path class and the `--path-class` / `--fail-on` options. Moving code within a file, reformatting whitespace, or changing severity or the path class does not change the ID. Editing the matched line, changing its rule or algorithm, or moving the file does.
- **Paths:** forward slashes, relative to the Git work tree root (the same path as the SARIF `uri`), so scanning `.`, `services/api`, or one file in it yields the same ID. Outside a Git work tree the path is relative to the scanned path.
- **Duplicates:** findings that agree on everything above (the same line twice in a file) get occurrence indexes 0, 1, 2, ... in line order, so they have distinct IDs. Adding another identical finding above them renumbers the later ones; this is the one case where an ID changes without its finding changing.
- **Versioning:** the `/v1` suffix of the key is the scheme version. A change to what is hashed will use a new key (`/v2`) rather than silently reusing `/v1`.

### Pull-request ratchet (--baseline)

A repository that adopts pqcscope usually has findings already. The ratchet lets a pull request fail only on findings it introduces: scan the base ref once, then pass that report as `--baseline`. Findings whose [stable ID](#stable-finding-ids) is in the baseline are marked `unchanged` and do not trip `--fail-on`; every other finding is `new` and gates as usual.

```bash
# On the base ref (for example main)
pqcscope scan . --format sarif --output base.sarif

# On the pull request: exit 2 only for new findings at or above high
pqcscope scan . --fail-on high --baseline base.sarif
```

- **Baseline formats:** any pqcscope report: SARIF, CycloneDX CBOM or text. A report with no findings is an empty baseline (every finding is new). A report with findings but no IDs (from a build before stable IDs, or another ID version) is rejected rather than treated as empty.
- **Marking:** SARIF results get `baselineState` `new` or `unchanged` (the SARIF 2.1.0 property code scanning understands), CBOM components get the property `pqcscope:baseline-state`, and the text report adds `baseline: new` or `baseline: unchanged` per finding and a `(N new, M in the baseline)` count. Unchanged findings are still reported.
- **What counts as unchanged:** the same ID, so moving code within a file keeps a finding unchanged, while editing the matched line, renaming the file or changing the rule makes it new. The path-class rules still apply: a new finding in a test path trips the gate only with `--fail-on-include-nonproduct`.
- **Without `--baseline`** nothing is marked and the gate is unchanged.

The GitHub Action takes `baseline` (a report file) or `baseline-ref` (a commit to scan as the baseline in a temporary git worktree). See [AGENTS.md, section 1](AGENTS.md#pull-request-ratchet) for a workflow.
### Waivers (--waivers)

A waiver accepts one known finding by its [stable ID](#stable-finding-ids), with a reason and an optional expiry date. Waived findings are still reported, marked as waived, but never trip `--fail-on`.

```yaml
# .pqcscope-waivers.yml
waivers:
  - id: 3f9c2a41b7d05e88          # SARIF partialFingerprints["pqcscopeFindingId/v1"], text "id:", CBOM pqcscope:finding-id
    reason: Legacy RSA-2048 in the export tool; replacement tracked in PQC-12
    expires: 2027-06-30          # optional, YYYY-MM-DD; applies through that day (UTC)
  - id: 0a1b2c3d4e5f6a7b
    reason: Interop test vector, not used in production
```

```bash
pqcscope scan . --fail-on high --waivers .pqcscope-waivers.yml
```

- **Validation:** `id` must be 16 lowercase hex digits, `reason` is required, `expires` must be a date, an ID may appear once, and unknown keys are rejected (so a typo such as `expire:` cannot make a waiver permanent). An invalid file is an error (exit 1).
- **Expiry:** after its `expires` day the waiver no longer applies; the finding counts again and pqcscope prints a warning on stderr.
- **Stale waivers:** a waiver that matches no finding (the code was fixed, or the matched line changed and with it the ID) gets a warning on stderr, so the file can be cleaned up.
- **Marking:** SARIF results get `suppressions: [{"kind": "external", "status": "accepted", "justification": <reason>}]` plus `properties.waived` and `properties.waiverExpires`; CBOM components get `pqcscope:waived`, `pqcscope:waiver-reason` and `pqcscope:waiver-expires`; the text report adds a `waived: <reason>` line per finding and a `(N waived)` count.
- The waiver file is opt-in: without `--waivers` nothing is read or marked. The GitHub Action takes it as the `waivers` input.

### Tree-sitter layer (Rust, Go, Java, Python, Node)

`pqcscope scan --lang rust|go|java|python|node <path>` (and the default scan) parses those languages with the official tree-sitter grammars. Findings use the same verdict, category, severity and OID scheme as the Java catalog, including the ECDSA P-256 escalation and the X25519 hybrid recommendation. `go.mod` (`go` below 1.24, `godebug tlsmlkem=0`) and `Cargo.toml` (quantum-vulnerable crates, rustls with only the ring provider) are checked as well.

Rust crypto crates are also matched against a curated, embedded list (`internal/rules/crates/rust-crypto-crates.yml`, with version gates such as rustls below 0.23.27). `Cargo.lock` is parsed, and each matched crate and version is reported at its lockfile line with the shortest dependency path from a workspace crate (`transitive via p2p-transfer → iroh → rustls → ring`); crates a workspace crate depends on directly keep their `Cargo.toml` finding. Cargo features that select the ring backend (iroh `tls-ring`, quinn `rustls-ring`, reqwest 0.12 `rustls-tls*`, and rustls, tokio-rustls and hyper-rustls with `ring` and default features off; mapping in `rust-tls-features.yml`) are reported as non-post-quantum TLS backends, with a note whether `Cargo.lock` resolves ring. MD5 is also detected through the `chksum_md5` crate and, at medium severity, through enum variants such as `HashKind::Md5` (verify if integrity-only). These manifest and lockfile checks do not need cgo.


Python source is parsed with `tree-sitter-python`. The detector resolves import aliases (`import hashlib as h`, `from cryptography.hazmat.primitives.asymmetric import rsa as r`) and reports only calls that resolve to a known crypto API, so comments, strings and look-alike local names are not matched. It covers PyCA cryptography, pycryptodome, the `rsa` and `ecdsa` packages, PyNaCl, paramiko, PyJWT, python-jose and jwcrypto: RSA, ECDSA/ECDH (including P-256), Ed25519/X25519, DH, DSA, SHA-1 and MD5, AES-128/192 when the key size is visible (same classical-weak/medium treatment as Java), JWT RS*/ES*/PS*/EdDSA (not HS*), and `ssl.SSLContext.set_ecdh_curve` pinning. X25519 used in the same file as ML-KEM is treated as the classical half of a hybrid and is not reported. The detector also follows names across files of the scanned tree (re-exports, `__init__.py`, relative imports, helper functions that return a crypto call, constants such as JWT algorithm lists defined in another module) and reads JWT algorithm lists held in variables; it does not build a full call graph, and tracking is one level for wrappers. Without cgo the built-in `python-rsa-generate-private-key` YAML rule still runs over a comment- and docstring-free view of the file (no cross-file tracking).

`requirements*.txt` (including `-r` includes), `Pipfile.lock`, `poetry.lock`, `uv.lock` and `pyproject.toml` (PEP 621, PEP 735, Poetry) are matched against a curated list (`internal/rules/pypi/python-crypto-packages.yml`). A lockfile-only hit is inventory (low or medium, never critical); dev-only entries are lowered one step. A package declared in `pyproject.toml` and resolved by a lockfile is reported once, on the lockfile line. Version gates are added only when official release notes were checked (cryptography 47.0.0 / 48.0.0 for ML-KEM and ML-DSA); otherwise the notes say "unknown".

TypeScript and JavaScript source (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`) is parsed with `tree-sitter-typescript` / `tree-sitter-javascript`. The detector resolves ES imports, CommonJS `require` (including destructuring and `require('crypto').webcrypto`), TypeScript `import x = require(...)`, aliases and the global WebCrypto object, and reports only calls that resolve to a known crypto API, so comments, strings and look-alike local names are not matched. It covers `node:crypto` (RSA, ECDSA/ECDH including the P-256 escalation, Ed25519/X25519, DH, DSA, SHA-1/MD5, AES-128/192 at medium, DES/3DES/RC4/ECB), WebCrypto `subtle`, and common libraries (node-forge, jsonwebtoken/jose RS*/ES*/PS*/EdDSA and JWE RSA-OAEP/ECDH-ES, elliptic, node-rsa, crypto-js, tweetnacl, `@noble/curves`, jsrsasign). There is no cross-file tracking yet. Without cgo the built-in Node YAML rules still run over a comment-free view of the file (`jslex.go`).

`package-lock.json` and `npm-shrinkwrap.json` (lockfile v1 and v2/v3), `yarn.lock` (classic v1 and Berry) and `package.json` are matched against a curated list (`internal/rules/npm/node-crypto-packages.yml`). A lockfile-only hit is inventory (low or medium, never critical); dev-only entries are lowered one step. A package declared in `package.json` and resolved by a lockfile is reported once, on the direct lockfile entry. Version gates are added only when an official advisory was checked (crypto-js before 4.2.0, CVE-2023-46233); otherwise the notes say "unknown".

This layer needs cgo and a C compiler. Builds with `CGO_ENABLED=0`, or without a C compiler, compile a stub instead: Java keeps the pure-Go lexer described below, and Rust, Go, Python and Node fall back to the built-in YAML substring rules. The Python and Node lockfile parsers do not need cgo.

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

### PHP detector

`.php` files are tokenized by a pure-Go lexer (`internal/scan/lexdetect`: comments, strings and heredocs are never matched), so the detector runs the same with and without cgo. It covers:

| API | Reported as |
| --- | --- |
| `openssl_pkey_new` (key type from `private_key_type`, default RSA; `private_key_bits`; `curve_name`), `OPENSSL_KEYTYPE_*` constants | `php-asymmetric-key` (RSA, DSA, DH, EC curve, X25519, Ed25519; RSA below 2048 bits is broken) |
| `openssl_sign` / `openssl_verify` (default `OPENSSL_ALGO_SHA1`) | `php-signature` |
| `openssl_pkey_derive`, `openssl_dh_compute_key` | `php-key-agreement` |
| `md5`, `sha1`, `md5_file`, `sha1_file`, `hash*` / `hash_hmac*` with md5, md4, md2 or sha1 | `php-weak-hash` |
| `openssl_encrypt` / `openssl_decrypt` / `openssl_seal` with DES, 3DES, RC2, RC4, Blowfish or AES-ECB; `MCRYPT_*` cipher constants | `php-weak-cipher` |
| libsodium `sodium_crypto_box*` / `kx*` / `scalarmult*` (X25519), `sodium_crypto_sign*` (Ed25519) | `php-key-agreement` / `php-signature` |
| phpseclib `RSA::createKey`, `EC::createKey`, `DSA::createKey`, `DH::createKey` | `php-asymmetric-key` |
| firebase/php-jwt `JWT::encode` and `new Key` with RS*, PS*, ES* or EdDSA; lcobucci/jwt `Signer\Rsa\Sha256`, `Signer\Ecdsa\*`, `Signer\Eddsa` | `php-jwt-algorithm` |

Only string-literal and constant arguments are resolved; a variable algorithm name is not followed. Method calls that share a name with a global function (`$cache->hash('md5')`) are not reported. `composer.json` / `composer.lock` are not read yet.

### Kotlin detector

`.kt` and `.kts` files go through the pure-Go Java detector first: Kotlin calls the same JCA/JCE, Bouncy Castle and JWT APIs, so those findings keep their `java-*` rule IDs, with the language `kotlin`. The Kotlin detector then adds what Kotlin syntax hides from it: constructors without `new` (`ECGenParameterSpec("secp256r1")`, `RSAKeyGenParameterSpec(1024, ...)`, `NamedParameterSpec("X25519")`) as `kotlin-key-spec`, and Android Keystore `KeyProperties` constants (`KEY_ALGORITHM_RSA`/`EC`/`XDH`/`3DES`, `DIGEST_MD5`/`SHA1`, `BLOCK_MODE_ECB`) as `kotlin-android-keystore`. It runs with and without cgo. Gradle files are not read yet.

### Swift detector

`.swift` files are tokenized by the same pure-Go lexer (comments and string literals, including `"""` strings, never match), so the detector runs with and without cgo:

| API | Rule |
| --- | --- |
| CryptoKit `P256`/`P384`/`P521` `.Signing` (ECDSA) and `.KeyAgreement` (ECDH), `Curve25519.Signing` (Ed25519) and `.KeyAgreement` (X25519), `Insecure.MD5`, `Insecure.SHA1` | `swift-cryptokit` |
| Security framework `kSecAttrKeyTypeRSA`, `kSecAttrKeyTypeEC`/`ECSECPrimeRandom`, `SecKeyAlgorithm` RSA/ECDSA signature, RSA encryption, ECDH and ECIES members (`.rsaSignatureMessagePKCS1v15SHA1` and so on) | `swift-seckey` |
| CommonCrypto `CC_MD5`, `CC_MD4`, `CC_SHA1` | `swift-weak-hash` |
| CommonCrypto `kCCAlgorithmDES`/`3DES`/`RC4`/`RC2`/`Blowfish`, `kCCOptionECBMode` | `swift-weak-cipher` |
| CryptoSwift `.md5()`, `.sha1()`, `MD5()`, `SHA1()`, `Blowfish(...)` (only when the file imports CryptoSwift) | `swift-weak-hash` / `swift-weak-cipher` |
| JWTKit `.rs256`/`.ps256`/`.es256`/`.eddsa` signers, SwiftJWT `JWTSigner.rs256` and so on | `swift-jwt-algorithm` |

`Package.swift` / `Package.resolved` are not read yet.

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

Lists that contain a hybrid group, `DEFAULT`, and commented-out lines are not flagged. The config detector reads configuration file types (`*.conf`, `*.cnf`, `*.cfg`, `*.properties`, `*.sh`, `*.yml`, `sshd_config*`, `Dockerfile*`, ...) plus Go and Java sources for the settings above, and is selected by `--lang config`, not by the file's own language. Go template files (`.tpl`, `.tmpl`) inside a Helm chart (a directory tree with `Chart.yaml`) are not read, because they are template source and not configuration; they are listed under "Not assessed". YAML in the chart is still read. Its findings carry the language `config`.

### Log scanning (`pqcscope logs`)

`pqcscope logs` is a separate, opt-in command: `pqcscope scan` never reads logs. It streams one or more log files line by line (`-` reads stdin; gzip is detected automatically) and reports quantum-vulnerable or weak algorithms that were actually negotiated, in the same text, SARIF and CBOM formats.

```sh
pqcscope logs /var/log/nginx/access.log
zcat auth.log.1.gz | pqcscope logs - --format sarif --output logs.sarif
pqcscope logs app.log --fail-on high
```

Detection is deterministic (regular expressions and a small state machine): nginx, Apache and HAProxy TLS fields, OpenSSH sshd kex, host key, cipher and MAC lines, Java JSSE handshake debug, OpenSSL and Go crypto/tls errors, and JSON or logfmt fields such as `ssl_cipher`, `tls.cipher` or `curve`. Repeated lines collapse into one finding with a count. No model is involved and nothing leaves the machine. `--fail-on` defaults to `none` for logs; `--max-line-bytes` bounds a single line.

## Output

One scan can emit:

- a **CycloneDX 1.7** cryptographic bill of materials (CBOM) in which every algorithm component carries an OID
- **SARIF 2.1.0** for GitHub code scanning annotations, with paths relative to the root of the Git repository around the scanned path
- a **human-readable** report with a prioritized fix list

Key exchange / harvest-now-decrypt-later (HNDL) findings are ranked above signatures. Citations map to NIST IR 8547 (deprecated after 2030, disallowed after 2035), the EU PQC roadmap (start by the end of 2026, high-risk use cases by the end of 2030), and the DNSC civil-infrastructure guide (inventory by the end of 2026, high-risk by 2030, complete by 2035). Those citations are informational. NIS2 and DORA do not name a dated PQC deadline in operative text, and this tool will not claim that they do.

Private-key material is never written into reports.

The official CycloneDX 1.7 and SARIF 2.1.0 JSON schemas are embedded in the binary (`internal/report/schema/schemas/`, origin and licenses in its README). `pqcscope scan --format cbom|sarif --validate` checks the report against them before writing it, offline, and exits `1` if it does not conform. The test suite validates the fixture reports the same way. CBOM `serialNumber` is a random RFC 4122 version 4 UUID URN, as the schema requires.

### Not assessed

Every report ends with what the scan could **not** cover, so a short or empty finding list is not mistaken for a clean repository. Entries are grouped; per-file entries name the file.

| Reason | What it means |
| --- | --- |
| `detector-disabled` | Built without cgo: the tree-sitter detector for that language is not compiled in, and only the fallback ran (the pure-Go lexer for Java, the YAML substring rules for Rust, Go, Python and Node). One entry per language, with the file count |
| `parse-error` | The file has a syntax error (first error line given). The detectors still ran, but code in the broken region may be missed |
| `too-large` | A source file over 2 MiB, or a lockfile over 16 MiB, was not read |
| `binary` | A file with a supported extension contains NUL bytes and was not read as source |
| `unsupported-language` | Source in a language pqcscope does not scan yet (Ruby, C#, C/C++, Scala, shell and others), per language |
| `unsupported-file` | Dependency manifests and lockfiles of formats not read yet (`pnpm-lock.yaml`, Maven, Gradle, Composer, Bundler, SwiftPM, NuGet, ...) and certificate or key files (certificate inventory is not covered yet), per format |
| `language-not-selected` | Files of a supported language that `--lang` left out |
| `skipped-directory` | `node_modules`, `vendor`, `target`, `dist` and `build` directories, which the walk does not enter (`.git` and `.idea` are skipped silently) |
| `symlink` | Symbolic links, which the walk does not follow |

Files that are not code or a known format (images, Markdown, JSON data and so on) are not listed.

Where it appears: the text report ends with a `Not assessed (N)` section; SARIF has one `runs[0].invocations[0].toolExecutionNotifications[]` entry per item (`descriptor.id` `pqcscope/not-assessed/<reason>`, level `warning` for `detector-disabled` and `parse-error`, otherwise `note`, with the file as a location for per-file entries) and the same list as structured data in `runs[0].properties.notAssessed`; the CBOM has `metadata.properties` `pqcscope:not-assessed-count` and one `pqcscope:not-assessed` property per item whose value is the entry as JSON (`reason`, `subject`, `count`, `examples`, `detail`, `path`, `line`). Not-assessed items never affect `--fail-on`.

## Roadmap

**v0.1 (weeks 1–5, plan of record):** Java, Python, Go, Node/TypeScript, and Rust, including lockfiles, committed certificates and keys, TLS and JWT-in-code rules, CycloneDX 1.7 + SARIF + Markdown/text output, and a GitHub Action that can upload SARIF.

**v0.2 (done, v0.2.0):** PHP, Kotlin and Swift, as pure-Go lexer detectors. Composer, Gradle and SwiftPM manifests are still to come.

Out of scope for v0.1 and v0.2: live network probes, automatic fix pull requests, and a hosted dashboard.

## GitHub Action

This repository also ships a composite Action (Apache-2.0), `radumarias/pqcscope@main`, that builds the CLI and scans the caller workspace. Inputs: `path`, `fail-on` (default `high`; `none` never fails on findings), `format`, `output`, `rules-dir`, `go-version`, `fail-on-include-nonproduct` (default `false`), `waivers` (a waiver file), and the ratchet inputs `baseline` and `baseline-ref`. An empty `path` means `.` and an empty `fail-on` means `high`.

The Action builds inside its own directory, so the calling repository needs no Go code, and it caches that build apart from the caller's Go caches. It leaves the Go it installs first on `PATH` for the rest of the job, so run it in its own job if other steps need a different Go.

The full copy-paste workflow for another repository, with `pull_request`, `push` and `workflow_dispatch` triggers (inputs `path` and `fail-on`), SARIF and CBOM steps, the SARIF upload and the required permissions, is kept in one place: [AGENTS.md, section 1](AGENTS.md#1-add-the-github-action-to-a-target-repository).

The Action is pre-alpha, same as the CLI. Pin a tag once v0.1 exists.

## Container image and worker

A `Dockerfile` builds the CLI (with cgo) into a small non-root image whose entry point scans a mounted directory, writes SARIF and CBOM reports and exits 0, 2 (findings at or above `--fail-on`) or 1 (error). Images for linux/amd64 and linux/arm64 are published to `ghcr.io/radumarias/pqcscope` from `main` (`:main`) and from release tags (`:<version>`, `:latest`). There is also an example Kubernetes Job that exports the reports (S3-compatible upload or `kubectl exec`), and a generic agent-harness contract in `deploy/harness/`. See [docs/deploy-worker.md](docs/deploy-worker.md).

## Contributing

- The project is licensed under Apache-2.0. By contributing, you license your work under the same terms. A CLA is not required for this pre-alpha.
- Detection must stay rule-based. Do not add an LLM to the scan path.
- Built-in rules live in `internal/rules/builtin/` as YAML. Rust, Go, Java, Python and Node source is scanned by the tree-sitter layer in `internal/scan/treesitter/` (needs cgo); Java also keeps the lexer fallback. The YAML `pattern` field is the fallback when the tree-sitter layer is not compiled in. New rules need a golden fixture under `testdata/fixtures/` and a passing unit test.
- Prefer a missed call over a noisy match. Accuracy beats coverage.
- Run `gofmt`, `go vet ./...`, and `go test ./...` before opening a pull request.
- Do not invent library version gates or remediation APIs that have not been checked against current vendor documentation. Record unknown rather than guessing.

## License

Copyright 2026 Radu Marias.

pqcscope is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
