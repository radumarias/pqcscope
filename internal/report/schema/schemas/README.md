# Vendored JSON schemas

These files are embedded into the pqcscope binary by `internal/report/schema`
and are used to validate every CycloneDX and SARIF report, whichever detector
(source, config, logs, or the optional LLM log classifier) produced the
findings. They are unmodified copies of the upstream files.

| File | Upstream | License |
|------|----------|---------|
| `bom-1.7.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`, `cryptography-defs.schema.json` | https://github.com/CycloneDX/specification/tree/master/schema (fetched 2026-12-07) | Apache-2.0, Copyright OWASP Foundation / CycloneDX contributors |
| `sarif-schema-2.1.0.json` | https://github.com/oasis-tcs/sarif-spec/blob/main/sarif-2.1/schema/sarif-schema-2.1.0.json (fetched 2026-12-07) | Copyright OASIS Open; distributed under the OASIS IPR Policy (RF on RAND mode) as published by the OASIS SARIF TC |

To refresh, download the same files from the URLs above and run
`go test ./internal/report/...`.
