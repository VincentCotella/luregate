# External scanner report contracts

**Milestone 2 · Contract stabilization** · [Roadmap](../ROADMAP.md#2--stabilize-contracts) · [Architecture](architecture.md#adapter-boundaries) · [Pure parsers](../packages/core/src/checks/scanner-reports.ts) · [Subprocess runner](../packages/core/src/checks/scanners.ts)

Luregate separates **pure report reading** from **subprocess execution** for all six supported external scanner integrations (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`).

## Separation boundary

| Layer | Module | Responsibilities | Side effects |
| --- | --- | --- | --- |
| Pure report reading | [`packages/core/src/checks/scanner-reports.ts`](../packages/core/src/checks/scanner-reports.ts) | Strict JSON/JSONL parsing, schema validation, severity normalization, threshold filtering, redaction, tool attribution, explicit `ScannerInvalidReportError` | **None** (no filesystem, `process.env`, subprocess, or network access; enforced by `scanner-reports.test.ts`) |
| Subprocess execution | [`packages/core/src/checks/scanners.ts`](../packages/core/src/checks/scanners.ts) | Internal typed external scanner adapter registry (`kind: "external-scanner"`, `subprocess: true`), `--version` availability probe, capability-scoped preflight (`env` for Nuclei only, `targetDir` for the five local scanners only), temp directory creation/cleanup, `spawnSync` (or injected `ScannerCommandRunner`), timeouts, signals, exit-code and missing-report policies, stderr redaction | Filesystem (`mkdtempSync`, `readFileSync`, `rmSync`), `process.env` fallback (only when an adapter declares `env: true`), subprocess (`spawnSync`) with inherited environment and possible network access |

All six existing integrations are registered in the internal immutable external scanner registry inside `scanners.ts` (strictly separate from the `subprocess: false` native check registry in `packages/core/src/checks/registry.ts`). Configured scanners execute in their exact `scanners` array order; duplicate adapter IDs and cross-registry ID collisions are rejected, and unregistered scanner IDs fail closed as `incomplete`. `packages/core/src/checks/scanners.ts` keeps the public `runExternalScanners` signature unchanged and re-exports the pure parser functions (`parseGitleaksJson`, `parseBetterleaksJson`, `parseTrivyJson`, `parseOpengrepJson`, `parseSemgrepJson`, `parseNucleiJsonl`, `parseScannerReport`, `parseScannerReportSafe`), `buildInvalidScannerReportFinding`, `buildPartialScannerReportFinding`, `ScannerInvalidReportError`, and `SCANNER_REPORT_SPECS` to preserve backwards compatibility.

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
  - Partial/incomplete scan reports (non-benign Opengrep/Semgrep `errors[]`, non-empty Trivy `Results[].Secrets`): `EXT-<TOOL>-PARTIAL-REPORT` (`incomplete`, `severity: "high"`) emitted alongside any valid `fail` findings, never suppressed by `minSeverity` and never producing `EXT-<TOOL>-OK`.
  - Contradictory exit `1` with zero parsed findings: `EXT-<TOOL>-INVALID-REPORT` for `gitleaks`/`betterleaks`, `EXT-<TOOL>-ERR` for `trivy`/`opengrep`/`semgrep`/`nuclei`.
  - Only a clean execution with a verified, complete report and zero blocking or incomplete findings emits `EXT-<TOOL>-OK` (`status: "pass"`).

### Partial-report and status handling

#### Opengrep / Semgrep `errors[]`

- Every entry in `errors[]` must be a JSON object; non-object entries fail closed with `ScannerInvalidReportError` (`EXT-<TOOL>-INVALID-REPORT`) without echoing the raw value.
- Any non-benign entry preserves all valid `results[]` findings meeting `minSeverity` and appends one `EXT-<TOOL>-PARTIAL-REPORT` (`status: "incomplete"`, `severity: "high"`) finding regardless of `minSeverity`. When a report has both valid `fail` findings and `EXT-<TOOL>-PARTIAL-REPORT`, overall verdict precedence remains `fail` (`summary.incomplete >= 1`, SARIF `executionSuccessful: false`). When `results[]` has zero blocking findings, the verdict is `incomplete` (never a silent `pass`).
- Classification is strictly **fail-closed**:
  - Entries with `level: "error"` / `"fatal"` / `"critical"`, missing/unknown `level`, any non-zero or non-integer `code`, a non-empty target `path`, or non-empty `spans` are always treated as non-benign analysis errors.
  - Untyped `level: "warn"` / `"warning"` entries and generic types such as `SemgrepWarning`, `Syntax error`, `PartialParsing`, `Timeout`, or `Out of memory` are always treated as non-benign.
  - Only explicitly benign entries are ignored: `level: "warn"` / `"warning"` / `"info"` with no failure `code` (`undefined`, `null`, or `0`), no target `path`, no `spans`, and an allowlisted benign `type` (for example `DeprecationWarning`, `MetricsWarning`, `TelemetryWarning`, `VersionCheckWarning`, `UpdateNotice`, `Notice`, `Informational`), plus untyped `level: "info"` notices without `code`, `path`, `spans`, or `rule_id`.
- Raw error text (`message`, `short_msg`, `long_msg`, `type`, `path`, `rule_id`, `spans`) is **never** copied into `EXT-<TOOL>-PARTIAL-REPORT`; diagnostics report only aggregate counts, fixed level buckets, and positive integer error codes.

#### Trivy `Misconfigurations[].Status` and `Results[].Secrets`

- `Misconfigurations[].Status`:
  - `"PASS"` and `"EXCEPTION"` (case-insensitive) are treated as non-failures and skipped regardless of `Severity`.
  - `"FAIL"` and omitted (`undefined`) `Status` remain failing misconfigurations subject to `minSeverity`, preserving backwards compatibility with fixtures that omit `Status`.
  - Any other string (including `""` or unknown values such as `"UNKNOWN"` / `"SKIP"`) or any non-string value (`null`, numbers, booleans, objects) fails closed with `ScannerInvalidReportError` (`EXT-TRIVY-INVALID-REPORT`) before severity filtering, without echoing the raw value.
- `Results[].Secrets`:
  - Luregate invokes Trivy strictly with `--scanners vuln,misconfig` and does not evaluate Trivy's secret scanner section.
  - When `Results[].Secrets` is present in an offline or custom-arg report, it must be an array of objects (otherwise `EXT-TRIVY-INVALID-REPORT`). Empty (`[]`) or `null` arrays produce no incompleteness.
  - When one or more `Results[].Secrets` items are present, `parseTrivyJson` preserves all valid `Vulnerabilities` and failing `Misconfigurations` findings and appends one `EXT-TRIVY-PARTIAL-REPORT` (`status: "incomplete"`, `severity: "high"`) finding regardless of `minSeverity`, so unsupported secret entries are never silently masked as a passing check.
  - Raw fields from `Results[].Secrets` (`RuleID`, `Title`, `Match`, `Code`, `Target`, etc.) are **never** copied into diagnostics; only aggregate entry and result counts are reported.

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
- **Trivy**: `CauseMetadata.Code.Lines` is ignored and never copied into findings. Non-empty `Results[].Secrets` triggers `EXT-TRIVY-PARTIAL-REPORT` with aggregate counts only (no `Match`, `RuleID`, `Title`, or secret content). Invalid `Misconfigurations[].Status` errors omit the raw status string.
- **Opengrep / Semgrep**: `extra.lines` and `extra.metavars` are ignored and never copied into findings. Non-benign `errors[]` entries trigger `EXT-<TOOL>-PARTIAL-REPORT` with aggregate counts, canonical level buckets, and integer error codes only (no raw `message`, `path`, `type`, or credentials).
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

1. **No live scanner version matrix yet**: The offline test suite validates pure parsers and injected-runner orchestration against synthetic fixtures only (`None verified yet (synthetic fixture only)` in the table above). Upgrading any row requires running that exact pinned scanner binary on a controlled target and committing a sanitized capture.
2. **Trivy `Results[].Secrets` is not evaluated as secret findings**: Luregate keeps Trivy scoped to `--scanners vuln,misconfig`. Non-empty `Results[].Secrets` entries explicitly trigger `EXT-TRIVY-PARTIAL-REPORT` (`incomplete`) rather than being parsed into secret-leak findings; use Luregate's built-in secrets check, Gitleaks, or Betterleaks for secret scanning. Other optional Trivy result sections (such as `Licenses` or `CustomResources`) are not evaluated.
3. **Opengrep / Semgrep benign warning allowlist is conservative**: Only explicitly allowlisted benign `errors[]` warning/notice types (and untyped `level: "info"` notices without `code`/`path`/`spans`/`rule_id`) are ignored. Unrecognized warning types emitted by future Opengrep/Semgrep releases fail closed as `EXT-<TOOL>-PARTIAL-REPORT` (`incomplete`) until explicitly verified and documented.
4. **Opengrep / Semgrep non-0/1 process exit codes**: Subprocess exit codes other than `0` or `1` (such as fatal exit `2` or `--strict` exit `3`) are treated as `EXT-<TOOL>-ERR` (`incomplete`) without parsing any partial report file.
5. **Gitleaks / Betterleaks threshold**: Both secret scanners always map every entry to `severity: "critical"` regardless of `minSeverity`.
6. **Nuclei minimal line check**: `parseNucleiJsonl` requires each non-empty line to be a JSON object with a non-empty string `template-id` or an object `info`; it does not validate full Nuclei template metadata.
7. **External report import CLI and SARIF ingestion**: This milestone establishes the pure parsing layer inside `@luregate/core`. CLI commands for importing pre-generated reports and generic SARIF ingestion remain separate work items on the roadmap.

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
