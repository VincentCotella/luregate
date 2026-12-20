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

Synthetic contract fixtures remain under [`packages/core/test-fixtures/scanners/<tool>/`](../packages/core/test-fixtures/scanners/) and are tested by [`scanner-reports.test.ts`](../packages/core/src/scanner-reports.test.ts). Sanitized captures produced offline from pinned official binary releases live separately under [`packages/core/test-fixtures/scanners/captured/<tool>/`](../packages/core/test-fixtures/scanners/captured/) and are replayed deterministically (no binaries, no network) by [`scanner-report-compatibility.test.ts`](../packages/core/src/scanner-report-compatibility.test.ts).

All live captures ran inside `bwrap --unshare-net --clearenv` with an isolated temporary `HOME`, `XDG_*`, and `TMPDIR`, strictly on disposable synthetic text/JSON/JS/Python files with benign markers (no real secrets, no repositories, no vulnerability database downloads, no network targets, no vulnerability templates, and no outbound traffic or telemetry).

| Tool | Format | Parser entry points | Verified binary version | Compatibility status | Uses `minSeverity` | Valid empty payload(s) |
| --- | --- | --- | --- | --- | --- | --- |
| `gitleaks` | JSON array | `parseGitleaksJson(raw, "gitleaks")`, `parseScannerReport("gitleaks", raw)` | `v8.30.1` (`gitleaks --version`: `gitleaks version 8.30.1`, exit `0`) | Compatible (parser + default adapter CLI) | No (always `critical`) | `[]`, `null` (Go nil slice; `v8.30.1` emitted `[]`) |
| `betterleaks` | Legacy JSON array (`0.x`/`1.x`) or `schema_version: "1"` object envelope (`2.x`) | `parseBetterleaksJson(raw)`, `parseScannerReport("betterleaks", raw)` (plus internal `parseBetterleaksV2Json(raw)` and legacy `parseGitleaksJson(raw, "betterleaks")`) | `v2.0.3` (`betterleaks --version`: `2.0.3`, exit `0`) | Compatible with `v2.0.3` captures (version-aware CLI & parser; live re-execution untested) | No (always `critical`) | `[]`, `null` (legacy); `{"schema_version":"1","findings":[],"scan":{"state":"complete","num_findings":0}}` (`v2.x`) |
| `trivy` | JSON object (`trivy fs --format json`) | `parseTrivyJson(raw, minSeverity)`, `parseScannerReport("trivy", raw, opts)` | `v0.77.0` (`trivy --version`: `Version: 0.77.0`, exit `0`) | Parser compatible (offline `misconfig` only; see limits) | Yes (default `high`) | `{"Results":[]}`, `{"SchemaVersion":2}` (observed in `v0.77.0`), `{"SchemaVersion":2,"Results":null}` |
| `opengrep` | JSON object (`opengrep scan --json`) | `parseOpengrepJson(raw, "opengrep", minSeverity)`, `parseScannerReport("opengrep", raw, opts)` | `v2.2.0` (`opengrep --version`: `2.2.0`, exit `0`) | Parser compatible (requires `--config` offline; see limits) | Yes (default `high`) | `{"results":[]}` (optional `"errors":[]`) |
| `semgrep` | JSON object (`semgrep scan --json`) | `parseSemgrepJson(raw, minSeverity)`, `parseOpengrepJson(raw, "semgrep", minSeverity)`, `parseScannerReport("semgrep", raw, opts)` | `1.190.0` (`semgrep --version`: `1.190.0`, exit `0`) | Parser compatible (requires `--config` offline; see limits) | Yes (default `high`) | `{"results":[]}` (optional `"errors":[]`) |
| `nuclei` | JSON Lines (`nuclei -jsonl`) | `parseNucleiJsonl(raw, minSeverity)`, `parseScannerReport("nuclei", raw, opts)` | `v3.11.1` (`nuclei --version`: `[INF] Nuclei Engine Version: v3.11.1` on stderr, exit `0`) | Parser compatible (local `file` protocol only; HTTP untested) | Yes (default `high`) | Empty file (`""`) or whitespace-only lines (0-byte observed in `v3.11.1`) |

### Capture provenance, parameters, and exit statuses

Every archive/binary digest below was verified before execution using `sha256sum` against upstream checksum files and GitHub release asset digests (for Semgrep, via PyPI release metadata for `semgrep==1.190.0`).

| Tool & version | Official distribution & SHA-256 | Captured fixture(s) | Exact capture command (run offline in `bwrap --unshare-net`) | Exit code | Sanitization applied |
| --- | --- | --- | --- | --- | --- |
| `gitleaks` `v8.30.1` | GitHub `gitleaks/gitleaks` release `v8.30.1`: `gitleaks_8.30.1_linux_x64.tar.gz` (`551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`, matches `gitleaks_8.30.1_checksums.txt`); binary `88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509` | `captured/gitleaks/empty.json`, `captured/gitleaks/findings.json` | Empty: `gitleaks detect --source <empty_dir> --no-git --report-format json --report-path <out>` (default adapter args). Findings: same flags + `--config <gitleaks-compat.toml>` on 2-line benign marker file. | `0` (empty), `1` (findings) | Temp prefix replaced with `compat-sample` in `File` and `Fingerprint`. |
| `betterleaks` `v2.0.3` | GitHub `betterleaks/betterleaks` release `v2.0.3`: `betterleaks_2.0.3_linux_x64.tar.gz` (`08300905d9c526a19712779ba05084a734ed9fdcc633da72a8ec4a708a6ba2ac`, matches `checksums.txt`); binary `180e4c18aa5f556b4b8e25c900840370bced8b6775105de9b84b20ef7f96b171` | `captured/betterleaks/empty.json`, `captured/betterleaks/findings.json` | Empty: `betterleaks --output <out> <empty_dir>`. Findings: `betterleaks --config <betterleaks-v2-compat2.toml> --output <out> <gitleaks_dir>`. Previous legacy adapter args failed with exit `126` (`unknown flag --source`). | `0` (empty), `1` (findings), `126` (previous legacy adapter args) | Temp prefix replaced with `compat-sample`; `scan.started`/`scan.finished` set to `2026-01-01T00:00:00Z`. JSON formatted with standard indentation (raw output had a newline before `,` after `]`). |
| `trivy` `v0.77.0` | GitHub `aquasecurity/trivy` release `v0.77.0`: `trivy_0.77.0_Linux-64bit.tar.gz` (`c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6`, matches `trivy_0.77.0_checksums.txt`); binary `ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37` | `captured/trivy/empty.json`, `captured/trivy/findings.json` | Empty: `trivy fs --scanners misconfig --format json --output <out> --offline-scan --skip-check-update --cache-dir <cache> <empty_dir>`. Findings: same + `--include-non-failures --misconfig-scanners json --config-check <trivy_rego> --check-namespaces user <trivy_data>` (custom benign Rego markers: `HIGH`/`FAIL`, `MEDIUM`/`FAIL`, `CRITICAL`/`PASS`). | `0` (empty & findings), `1` (default `--scanners vuln,misconfig` offline without DB) | Temp prefix replaced with `compat-sample`; `ReportID` zeroed to `00000000-0000-0000-0000-000000000000`; `CreatedAt` set to `2026-01-01T00:00:00Z`. |
| `opengrep` `v2.2.0` | GitHub `opengrep/opengrep` release `v2.2.0`: `opengrep_linux_x86` (`c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74`, matches GitHub release asset digest) | `captured/opengrep/empty.json`, `captured/opengrep/findings.json`, `captured/opengrep/partial-errors.json` | Empty/Findings: `opengrep scan --json --output <out> --config <sast-compat-rules.yml> <dir>` (3 benign JS marker rules: `ERROR`, `WARNING`, `INFO`). Partial: `--config <sast-real-err-rules.yml>` on `<sast_real_err>` with valid JS marker + invalid JSON file (`code: 3`, `level: "warn"`, `type: "Syntax error"`). | `0` (empty, findings, partial), `2` (without `--config` offline, or with `--metrics=off`) | Temp prefix replaced with `compat-sample` in `path`, `paths.scanned`, and `errors[].message`/`path`. |
| `semgrep` `1.190.0` | PyPI `semgrep==1.190.0` (`semgrep-1.190.0-cp310.cp311.cp312.cp313.cp314.cp315.py310.py311.py312.py313.py314.py315-none-manylinux_2_34_x86_64.whl`, PyPI metadata SHA-256 `6a93bd55b979c9bbb9297bc30d6df287e38ddb77fc4102ea03247075d751cadb`; installed via `uv pip install semgrep==1.190.0` into isolated Python 3.14.10 venv; confirmed via `dist-info/METADATA`) | `captured/semgrep/empty.json`, `captured/semgrep/findings.json`, `captured/semgrep/partial-errors.json` | Empty/Findings: `semgrep scan --json --output <out> --config <sast-compat-rules.yml> --metrics=off --disable-version-check <dir>`. Partial: `--config <sast-real-err-rules.yml>` on `<sast_real_err>` (1 valid JS finding + `errors[]` `code: 3`, `level: "warn"`, `type: "Syntax error"`). | `0` (empty, findings, partial), `2` (without `--config` when `SEMGREP_SEND_METRICS=off`) | Temp prefix replaced with `compat-sample`; numeric profiling fields under `time` zeroed while keeping all keys/types intact. |
| `nuclei` `v3.11.1` | GitHub `projectdiscovery/nuclei` release `v3.11.1`: `nuclei_3.11.1_linux_amd64.zip` (`ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6`, matches `nuclei_3.11.1_checksums.txt`); binary `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251` | `captured/nuclei/empty.jsonl`, `captured/nuclei/findings.jsonl` | Empty: `nuclei -u <clean.txt> -file -t <compat-marker.yaml> -jsonl -o <out> -duc -ni`. Findings: `nuclei -u <sample.txt> -file -t <nuclei_multi> -jsonl -o <out> -duc -ni` (3 local inert `file`-protocol literal word matchers: `high`, `medium`, `info`). | `0` (empty 0-byte & findings), `1` (`-l <empty-targets> -t <empty-dir>`: no templates) | Temp prefix replaced with `compat-sample`; `timestamp` set to `2026-01-01T00:00:00Z`; lines sorted by `template-id` for determinism. |

> [!NOTE]
> **Betterleaks version-aware compatibility**: The `betterleaks` adapter inspects the existing `--version` probe output once without spawning a second probe or retrying after errors. When the probed major version is `2` (for example `v2.0.3`), it runs `betterleaks --output <out> [extraArgs...] <targetDir>` and strictly expects a `schema_version: "1"` JSON object envelope (`findings[]`, `scan.state`, `scan.num_findings`). When the probed major version is `0` or `1`, it keeps the legacy Gitleaks-compatible `detect --source <targetDir> --no-git --report-format json --report-path <out> [extraArgs...]` CLI and strictly expects a JSON array (`[]`, `null`, or finding objects). Unsupported major versions or unrecognized version strings fail closed as `EXT-BETTERLEAKS-ERR` (`incomplete`) without running a scan. Standalone `parseBetterleaksJson` accepts both formats while `parseGitleaksJson` continues to accept arrays/`null` only. Compatibility with `v2.0.3` was verified offline against the historical captures above using runner doubles; Betterleaks `v2.0.3` was not re-executed live after this change, and `v1.10.1` remains untested.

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
  - Partial/incomplete scan reports (non-benign Opengrep/Semgrep `errors[]`, non-empty Trivy `Results[].Secrets`, Betterleaks `schema_version: "1"` with `scan.state !== "complete"`): `EXT-<TOOL>-PARTIAL-REPORT` (`incomplete`, `severity: "high"`) emitted alongside any valid `fail` findings, never suppressed by `minSeverity` and never producing `EXT-<TOOL>-OK`.
  - Betterleaks `schema_version: "1"` inconsistency or unknown format (unsupported `schema_version`, missing/invalid `scan` or `scan.state`, `scan.num_findings !== findings.length`, or payload contradicting the probed major version): `EXT-BETTERLEAKS-INVALID-REPORT` (`incomplete`). Unsupported or unrecognized `--version` output: `EXT-BETTERLEAKS-ERR` (`incomplete`) without executing a scan.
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

- **Gitleaks / Betterleaks (legacy JSON array)**: `Secret` is masked with `redactScannerSecret` (`***` for values up to 10 characters; `first8***last3` for longer values). `Match`, `Commit`, `Author`, `Email`, and `Message` are never copied into findings.
- **Betterleaks (`schema_version: "1"` envelope)**: `match` (`full`, `value`, `entropy`, `fingerprint`), `rule_hash`, `confidence`, `attributes`, `scan.config_hash`, and `scan.source` are never copied into findings; evidence records only the redacted file path, line number, and `redacted ***`. Non-`"complete"` `scan.state` values and invalid `schema_version` / `--version` outputs are omitted from diagnostics. `rule_id`, `description`, and `location.path` pass through redaction (`redactSecretText` / `sanitizeScannerLocation`).
- **Trivy**: `CauseMetadata.Code.Lines` is ignored and never copied into findings. Non-empty `Results[].Secrets` triggers `EXT-TRIVY-PARTIAL-REPORT` with aggregate counts only (no `Match`, `RuleID`, `Title`, or secret content). Invalid `Misconfigurations[].Status` errors omit the raw status string.
- **Opengrep / Semgrep**: `extra.lines` and `extra.metavars` are ignored and never copied into findings. Non-benign `errors[]` entries trigger `EXT-<TOOL>-PARTIAL-REPORT` with aggregate counts, canonical level buckets, and integer error codes only (no raw `message`, `path`, `type`, or credentials).
- **Nuclei**: `request`, `response`, `extracted-results`, and `curl-command` are ignored. `matched-at` URLs with embedded userinfo credentials or sensitive query parameters (`token`, `api_key`, `password`, etc.) are sanitized via `inspectUrlSafety`, while clean URLs remain unchanged.
- **Error messages and stderr**: JSON syntax errors pass through `sanitizeJsonParseError` so V8 raw input snippets never leak secrets. Text fields copied into findings and subprocess `stderr` summaries pass through `redactSecretText`.

## Minimal format examples

### Gitleaks / Betterleaks legacy (`gitleaks-json`)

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

### Betterleaks v2 (`schema_version: "1"` envelope)

Valid empty:
```json
{
  "schema_version": "1",
  "findings": [],
  "scan": { "state": "complete", "num_findings": 0 }
}
```

Minimal finding:
```json
{
  "schema_version": "1",
  "findings": [
    {
      "rule_id": "lgt-compat-marker",
      "description": "Synthetic inert marker",
      "match": {
        "full": "MARKER_LONG=lgt-compat-marker-0123456789",
        "value": "MARKER_LONG=lgt-compat-marker-0123456789",
        "fingerprint": "0000000000000000000000000000000000000000000000000000000000000000"
      },
      "location": { "path": "compat-sample/sample.txt", "start_line": 1 }
    }
  ],
  "scan": { "state": "complete", "betterleaks_version": "2.0.3", "num_findings": 1 }
}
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

1. **Divergences between default adapter flags and offline captures**:
   - **Betterleaks `v2.0.3`**: The version-aware adapter and parser support the captured `v2.0.3` CLI (`--output <out> [extraArgs...] <targetDir>`) and `schema_version: "1"` envelope while preserving the legacy JSON array contract for `0.x`/`1.x` without retry or fallback. Verification used the historical offline captures and runner doubles only; live re-execution of `v2.0.3` with the updated adapter args, git-repository scans, built-in ruleset detections, non-`complete` `scan.state` outputs from a real binary, and `v1.10.1` execution were not run. Betterleaks `v2.0.3` also rejects `rules.secretGroup` / `rules.secret_group` in strict custom TOML configs.
   - **Trivy `v0.77.0`**: Default adapter arguments (`--scanners vuln,misconfig`) fail offline without a pre-seeded vulnerability DB (attempting to pull `mirror.gcr.io/aquasec/trivy-db:2`, or exiting `1` with `--skip-db-update cannot be specified on the first run`). Captured fixtures cover `--scanners misconfig` with custom inert Rego checks (`FAIL` and `PASS`); `Vulnerabilities[]`, `Results[].Secrets[]`, `EXCEPTION` status, and `CauseMetadata.StartLine` were not captured offline.
   - **Opengrep `v2.2.0` / Semgrep `1.190.0`**: Default adapter arguments omit `--config`; offline execution fails with exit `2` unless a local `--config` is passed via `extraArgs`. Opengrep `v2.2.0` rejects `--metrics=off` (`unknown option '--metrics'`), while Semgrep `1.190.0` accepts `--metrics=off --disable-version-check` and emits `"requires login"` for `extra.fingerprint` and `extra.lines` when unauthenticated. Both tools exit `0` on findings by default (not `1`).
   - **Gitleaks `v8.30.1`**: Empty capture used the exact default adapter flags; finding capture added `--config` for benign literal marker rules under `--no-git`. Git-history output and built-in ruleset detections were not exercised.
   - **Nuclei `v3.11.1`**: Only local `file`-protocol JSONL output on inert text markers (with `-file -t <local> -duc -ni`) and empty 0-byte output were captured offline. HTTP/network target fields (`host`, `request`, `response`, `curl-command`, `extracted-results`) and default staging adapter flags (`-u <targetUrl> -jsonl -o <outPath> -rl 10 -etags dos,fuzz,intrusive`) were not run live.
   - **Untested version matrix**: Only the single pinned version listed per tool above was executed. Do not infer compatibility with other versions (including Betterleaks `v1.10.1`).
2. **Trivy `Results[].Secrets` is not evaluated as secret findings**: Luregate keeps Trivy scoped to `--scanners vuln,misconfig`. Non-empty `Results[].Secrets` entries explicitly trigger `EXT-TRIVY-PARTIAL-REPORT` (`incomplete`) rather than being parsed into secret-leak findings; use Luregate's built-in secrets check, Gitleaks, or Betterleaks for secret scanning. Other optional Trivy result sections (such as `Licenses` or `CustomResources`) are not evaluated.
3. **Opengrep / Semgrep benign warning allowlist is conservative**: Only explicitly allowlisted benign `errors[]` warning/notice types (and untyped `level: "info"` notices without `code`/`path`/`spans`/`rule_id`) are ignored. Unrecognized warning types emitted by future Opengrep/Semgrep releases fail closed as `EXT-<TOOL>-PARTIAL-REPORT` (`incomplete`) until explicitly verified and documented.
4. **Opengrep / Semgrep non-0/1 process exit codes**: Subprocess exit codes other than `0` or `1` (such as fatal exit `2` or `--strict` exit `3`) are treated as `EXT-<TOOL>-ERR` (`incomplete`) without parsing any partial report file.
5. **Gitleaks / Betterleaks threshold**: Both secret scanners always map every entry to `severity: "critical"` regardless of `minSeverity`.
6. **Nuclei minimal line check**: `parseNucleiJsonl` requires each non-empty line to be a JSON object with a non-empty string `template-id` or an object `info`; it does not validate full Nuclei template metadata.
7. **External report import CLI and SARIF ingestion**: This milestone establishes the pure parsing layer inside `@luregate/core`. CLI commands for importing pre-generated reports and generic SARIF ingestion remain separate work items on the roadmap.

## Updating fixtures

Follow these steps whenever updating or replacing fixtures in `packages/core/test-fixtures/scanners/<tool>/` (synthetic) or `packages/core/test-fixtures/scanners/captured/<tool>/` (captured):

1. **Keep fixtures offline-safe and sanitized**:
   - Keep synthetic contract fixtures separate from captured binary outputs (`captured/<tool>/`).
   - Never commit real secrets, tokens, private keys, cookies, user emails, internal hostnames, local temp/home paths, or live URLs.
   - Replace sensitive fields with clearly synthetic `lgt-sentinel-<tool>-*` or `lgt-compat-*` values (avoid real cloud provider key prefixes in static fixture files) and replace hosts with RFC 2606 `.example.invalid` domains.
   - Keep fixture files small and deterministic.
2. **Record real version provenance only with evidence**:
   - If you capture a real report from a pinned scanner binary, record the distribution source/checksum, exact command, flags, exit code, and `--version` output in the tables above.
   - Do not claim compatibility with versions that were not actually run and checked against the parser.
3. **Verify locally and offline**:
   ```sh
   npm run build
   npm run typecheck
   node --test packages/core/dist/scanner-reports.test.js packages/core/dist/scanner-report-compatibility.test.js packages/core/dist/scanner-runner.test.js packages/core/dist/verdicts.test.js packages/core/dist/modular.test.js
   npm test
   ```
   Remember that compiled tests run from `packages/core/dist/`, so test code must resolve fixture paths via `resolve(import.meta.dirname, "../test-fixtures/scanners")`.
