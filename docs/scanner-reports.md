# External scanner report contracts

**Milestone 2 · Contract stabilization** · [Roadmap](../ROADMAP.md#2--stabilize-contracts) · [Architecture](architecture.md#adapter-boundaries) · [Pure parsers](../packages/core/src/checks/scanner-reports.ts) · [Subprocess runner](../packages/core/src/checks/scanners.ts)

Luregate separates **pure report reading** from **subprocess execution** for all six supported external scanner integrations (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`).

## Separation boundary

| Layer | Module | Responsibilities | Side effects |
| --- | --- | --- | --- |
| Pure report reading | [`packages/core/src/checks/scanner-reports.ts`](../packages/core/src/checks/scanner-reports.ts) | Strict JSON/JSONL parsing, schema validation, severity normalization, threshold filtering, redaction, tool attribution, explicit `ScannerInvalidReportError` | **None** (no filesystem, `process.env`, subprocess, or network access; enforced by `scanner-reports.test.ts`) |
| Subprocess execution | [`packages/core/src/checks/scanners.ts`](../packages/core/src/checks/scanners.ts) | `--version` availability probe, environment lookup for Nuclei target URL, temp directory creation/cleanup, `spawnSync` (or injected `ScannerCommandRunner`), timeouts, signals, exit-code rules, stderr redaction | Filesystem (`mkdtempSync`, `readFileSync`, `rmSync`), `process.env` fallback, subprocess (`spawnSync`); no direct HTTP calls |

`packages/core/src/checks/scanners.ts` re-exports the pure parser functions (`parseGitleaksJson`, `parseBetterleaksJson`, `parseTrivyJson`, `parseOpengrepJson`, `parseSemgrepJson`, `parseNucleiJsonl`, `parseScannerReport`, `parseScannerReportSafe`), `ScannerInvalidReportError`, and `SCANNER_REPORT_SPECS` to preserve backwards compatibility.

## Provenance and verified scanner versions

All fixture files under [`packages/core/test-fixtures/scanners/`](../packages/core/test-fixtures/scanners/) are **synthetic, sanitized contract fixtures** authored to match Luregate's parser contracts and documented scanner JSON/JSONL field structures.

> [!IMPORTANT]
> **No live external scanner binary versions have been executed to generate or verify these fixtures yet.** Every row below records `None verified yet (synthetic fixture only)` until a pinned binary capture is actually run, sanitized, checked in, and recorded with its exact binary version and CLI flags.

| Tool | Format | Parser entry points | Live binary version verified | Uses `minSeverity` | Valid empty payload(s) |
| --- | --- | --- | --- | --- | --- |
| `gitleaks` | JSON array | `parseGitleaksJson(raw, "gitleaks")`, `parseScannerReport("gitleaks", raw)` | None verified yet (synthetic fixture only) | No (always `critical`) | `[]`, `null` (Go nil slice) |
| `betterleaks` | Gitleaks-compatible JSON array | `parseBetterleaksJson(raw)`, `parseGitleaksJson(raw, "betterleaks")`, `parseScannerReport("betterleaks", raw)` | None verified yet (synthetic fixture only) | No (always `critical`) | `[]`, `null` |
| `trivy` | JSON object (`trivy fs --format json`) | `parseTrivyJson(raw, minSeverity)`, `parseScannerReport("trivy", raw, opts)` | None verified yet (synthetic fixture only) | Yes (default `high`) | `{"Results":[]}`, `{"SchemaVersion":2}`, `{"SchemaVersion":2,"Results":null}` |
| `opengrep` | JSON object (`opengrep scan --json`) | `parseOpengrepJson(raw, "opengrep", minSeverity)`, `parseScannerReport("opengrep", raw, opts)` | None verified yet (synthetic fixture only) | Yes (default `high`) | `{"results":[]}` (optional `"errors":[]`) |
| `semgrep` | JSON object (`semgrep scan --json`) | `parseSemgrepJson(raw, minSeverity)`, `parseOpengrepJson(raw, "semgrep", minSeverity)`, `parseScannerReport("semgrep", raw, opts)` | None verified yet (synthetic fixture only) | Yes (default `high`) | `{"results":[]}` (optional `"errors":[]`) |
| `nuclei` | JSON Lines (`nuclei -jsonl`) | `parseNucleiJsonl(raw, minSeverity)`, `parseScannerReport("nuclei", raw, opts)` | None verified yet (synthetic fixture only) | Yes (default `high`) | Empty file (`""`) or whitespace-only lines |

## Explicit failure, severity, and redaction rules

### Fail-closed report validation

- **Empty file vs valid empty report**:
  - `gitleaks`, `betterleaks`, `trivy`, `opengrep`, and `semgrep` reject empty or whitespace-only files with `ScannerInvalidReportError` (`EXT-<TOOL>-INVALID-REPORT`, `status: "incomplete"`).
  - `nuclei` accepts an empty or whitespace-only file as zero matches when the process exits `0` and produces the output file. A missing output file still fails with `EXT-NUCLEI-INVALID-REPORT`.
- **Malformed JSON / wrong root or element types**:
  - Every parser rejects invalid JSON, wrong top-level JSON types, and non-object entries with `ScannerInvalidReportError`.
  - `parseScannerReportSafe` converts `ScannerInvalidReportError` into the canonical `EXT-<TOOL>-INVALID-REPORT` incomplete finding without throwing.
- **Subprocess rules (`runExternalScanners`)**:
  - Missing binary: `EXT-<TOOL>-MISSING` (`skipped` when `required: false`, `incomplete` when `required: true` or omitted).
  - Missing Nuclei target URL: `EXT-NUCLEI-NOURL` with `needsConfiguration: true` (`skipped` when optional, `incomplete` when required).
  - Timeout (`ETIMEDOUT`) during `--version` probe or scan execution: `EXT-<TOOL>-TIMEOUT` (`incomplete`), even if a partial or empty report file was written before termination.
  - Signal termination, spawn error, or fatal exit code: `EXT-<TOOL>-ERR` (`incomplete`).
  - Contradictory exit `1` with zero blocking findings: `EXT-<TOOL>-INVALID-REPORT` for `gitleaks`/`betterleaks`, `EXT-<TOOL>-ERR` for `trivy`/`opengrep`/`semgrep`/`nuclei`.
  - Only a clean execution with a verified report and zero findings at or above `minSeverity` emits `EXT-<TOOL>-OK` (`status: "pass"`).

### Severity normalization and thresholds

`normalizeScannerSeverity` maps tool severity strings case-insensitively:

| Raw scanner values | Normalized Luregate severity |
| --- | --- |
| `critical` | `critical` |
| `high`, `error` | `high` |
| `medium`, `warning`, `moderate` | `medium` |
| `low`, `info`, `unknown`, missing | `info` |

`minSeverity` accepts `"critical"`, `"high"` (default), or `"medium"`. Findings normalized to `"info"` never meet any threshold. `gitleaks` and `betterleaks` emit `"critical"` findings unconditionally and do not apply `minSeverity`.

### Sensitive data handling and redaction

- **Gitleaks / Betterleaks**: `Secret` is masked with `redactScannerSecret` (`***` for values up to 10 characters; `first8***last3` for longer values). `Match`, `Commit`, `Author`, `Email`, and `Message` are never copied into findings.
- **Trivy**: `CauseMetadata.Code.Lines` and `Results[].Secrets` are ignored and never copied into findings.
- **Opengrep / Semgrep**: `extra.lines` and `extra.metavars` are ignored and never copied into findings.
- **Nuclei**: `request`, `response`, `extracted-results`, and `curl-command` are ignored. `matched-at` URLs with embedded userinfo credentials or sensitive query parameters (`token`, `api_key`, `password`, etc.) are sanitized via `inspectUrlSafety`, while clean URLs remain unchanged.
- **Error messages and stderr**: JSON syntax errors pass through `sanitizeJsonParseError` so V8 raw input snippets never leak secrets. Text fields copied into findings and subprocess `stderr` summaries pass through `redactSecretText`.

## Minimal format examples

### Gitleaks / Betterleaks (`gitleaks-json`)

Valid empty:
```json
[]
```
*(or `null`)*

Minimal finding:
```json
[
  {
    "RuleID": "generic-api-key",
    "Description": "Synthetic generic API credential",
    "File": "config/deploy.env",
    "StartLine": 12,
    "Secret": "lgt-sentinel-gitleaks-secret-0123456789"
  }
]
```

### Trivy (`trivy-json`)

Valid empty:
```json
{ "SchemaVersion": 2, "Results": [] }
```
*(also accepts `{"SchemaVersion": 2}` and `{"SchemaVersion": 2, "Results": null}`)*

Minimal finding (vulnerability + IaC misconfiguration):
```json
{
  "SchemaVersion": 2,
  "Results": [
    {
      "Target": "package-lock.json",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "CVE-2026-0001",
          "PkgName": "example-framework",
          "InstalledVersion": "1.2.0",
          "FixedVersion": "1.2.5",
          "Severity": "CRITICAL",
          "Title": "Synthetic critical middleware bypass"
        }
      ]
    },
    {
      "Target": "Dockerfile",
      "Misconfigurations": [
        {
          "ID": "DS002",
          "Title": "Image user should not be 'root'",
          "Message": "Specify a non-root USER instruction",
          "Severity": "HIGH",
          "CauseMetadata": { "StartLine": 1 }
        }
      ]
    }
  ]
}
```

### Opengrep / Semgrep (`opengrep-json`)

Valid empty:
```json
{ "results": [], "errors": [] }
```

Minimal finding:
```json
{
  "results": [
    {
      "check_id": "synthetic.sql.raw-concat",
      "path": "src/db/invoices.ts",
      "start": { "line": 41 },
      "extra": {
        "severity": "ERROR",
        "message": "Unsanitized user input concatenated into SQL query."
      }
    }
  ],
  "errors": []
}
```

### Nuclei (`nuclei-jsonl`)

Valid empty: 0-byte file (or blank lines only).

Minimal finding (one JSON object per line):
```json
{"template-id":"exposed-env","matched-at":"https://staging.example.invalid/.env","info":{"name":"Exposed .env file","severity":"critical","description":"Environment configuration file is publicly readable on staging."}}
```

## Known limitations

1. **No live scanner version matrix yet**: The offline test suite validates pure parsers and injected-runner orchestration against synthetic fixtures only. Upgrading any row from `None verified yet` requires running that exact pinned scanner binary on a controlled target and committing a sanitized capture.
2. **Trivy `Misconfigurations[].Status` and `Results[].Secrets`**: `parseTrivyJson` treats every entry in `Misconfigurations[]` meeting `minSeverity` as a failing finding (it assumes default Trivy output without `--include-non-failures`) and ignores `Results[].Secrets`.
3. **Opengrep / Semgrep partial scan `errors[]`**: `parseOpengrepJson` validates that `errors`, when present, is an array, but does not convert non-empty `errors[]` entries into `incomplete` findings when the scanner exits `0`.
4. **Gitleaks / Betterleaks threshold**: Both secret scanners always map every entry to `severity: "critical"` regardless of `minSeverity`.
5. **Nuclei minimal line check**: `parseNucleiJsonl` requires each non-empty line to be a JSON object with a non-empty string `template-id` or an object `info`; it does not validate full Nuclei template metadata.
6. **External report import CLI and SARIF ingestion**: This milestone establishes the pure parsing layer inside `@luregate/core`. CLI commands for importing pre-generated reports and generic SARIF ingestion remain separate work items on the roadmap.

## Updating fixtures

Follow these steps whenever updating or replacing fixtures in `packages/core/test-fixtures/scanners/<tool>/`:

1. **Keep fixtures offline-safe and sanitized**:
   - Never commit real secrets, tokens, private keys, cookies, user emails, internal hostnames, or live URLs.
   - Replace sensitive fields with clearly synthetic `lgt-sentinel-<tool>-*` values (avoid real cloud provider key prefixes in static fixture files) and replace hosts with RFC 2606 `.example.invalid` domains.
   - Keep fixture files small and deterministic.
2. **Record real version provenance only with evidence**:
   - If you capture a real report from a pinned scanner binary, record the exact command, flags, and `--version` output in the table above.
   - Do not claim compatibility with versions that were not actually run and checked against the parser.
3. **Verify locally and offline**:
   ```sh
   npm run build
   npm run typecheck
   node --test packages/core/dist/scanner-reports.test.js packages/core/dist/scanner-runner.test.js packages/core/dist/verdicts.test.js packages/core/dist/modular.test.js
   npm test
   ```
   Remember that compiled tests run from `packages/core/dist/`, so test code must resolve fixture paths via `resolve(import.meta.dirname, "../test-fixtures/scanners")`.
