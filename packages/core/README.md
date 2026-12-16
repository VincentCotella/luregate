# `@luregate/core` · Verdicts, Statuses, and Reporting Contracts

This document describes the execution status model, verdict precedence, scanner reliability guarantees, and report formats implemented by `@luregate/core`.

## Status Model and Backwards Compatibility

`@luregate/core` separates the **overall report verdict** from **per-check finding statuses**:

- `CheckStatus = "pass" | "fail" | "incomplete"` is preserved for `CheckReport.overallStatus` and `computeOverallStatus()`. This keeps the 3-way CLI exit-code contract intact (`0 = pass`, `1 = fail`, `2 = incomplete`).
- `FindingStatus = CheckStatus | "skipped"` is used on each `Finding.status`. Optional unavailable checks emit `"skipped"` instead of `"pass"`, so they are never counted as successful executions.
- `CheckReport.summary` adds `skipped: number` alongside `totalChecks`, `passed`, `failed`, and `incomplete`, preserving `totalChecks === passed + failed + incomplete + skipped`.

## Verdict Precedence

`computeOverallStatus(findings)` enforces strict fail-safe ordering:

1. **`fail` (highest priority):** If any finding has `status: "fail"`, `overallStatus` is `"fail"`, even when other checks are `"incomplete"`, `"skipped"`, or `"pass"`. Confirmed policy violations are never hidden by coverage gaps.
2. **`incomplete`:** If there are no failures and any finding has `status: "incomplete"`, `overallStatus` is `"incomplete"`.
3. **Empty or all-skipped runs cannot pass:** If there are no failures and no explicit `"incomplete"` entries, `overallStatus` is `"incomplete"` unless at least one finding has `status: "pass"`.
4. **`pass`:** Returned only when at least one check completed with `status: "pass"` and zero checks are `"fail"` or `"incomplete"`. Optional `"skipped"` checks may accompany verified passes and are recorded separately in `summary.skipped` and `coverageLimits`.

In addition, `runChecks()` and `runChecksAsync()` emit an explicit `CFG-02` (`status: "incomplete"`) finding when a valid configuration produces an empty execution plan or when every configured check is skipped. Sync `runChecks()` also emits `CFG-02` whenever `apiAuth` is configured (since `apiAuth` requires `runChecksAsync()`).

## Missing Tools, Timeouts, and Invalid Reports

Missing or invalid outputs never produce a passing check:

- **Unavailable scanner binary or missing Nuclei staging URL:**
  - `required: false` -> `status: "skipped"` (`EXT-<TOOL>-MISSING` / `EXT-NUCLEI-NOURL`).
  - `required: true` (default) -> `status: "incomplete"`.
- **Subprocess and HTTP timeouts:**
  - Scanner `--version` probe timeout or scan execution timeout (`ETIMEDOUT`) -> `EXT-<TOOL>-TIMEOUT` (`status: "incomplete"`), even if a partial output file exists on disk or `required: false`.
  - `apiAuth` HTTP probe timeout -> `AUTH-00` (`status: "incomplete"`).
  - External scanners support an optional per-scanner `timeoutMs` configuration field (validated as a positive finite number).
- **Missing or malformed scanner reports:**
  - Every external scanner adapter (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`) requires its expected report file to exist and parse cleanly according to the tool's schema; otherwise it emits `EXT-<TOOL>-INVALID-REPORT` (`status: "incomplete"`).
  - Non-zero exits that do not correspond to confirmed findings (for example exit code `2`, signal termination, or Gitleaks exit code `1` with 0 parsed findings) emit `EXT-<TOOL>-ERR` or `EXT-<TOOL>-INVALID-REPORT` (`status: "incomplete"`).
  - For compatibility with Gitleaks v8 Go JSON marshaling, `parseGitleaksJson()` accepts both `[]` and `"null"` as zero-finding payloads while rejecting empty strings, non-array JSON, and non-object entries.
  - `parseTrivyJson()` accepts objects containing a `Results` array, or a numeric `SchemaVersion` when `Results` is omitted/null on an empty target, while rejecting empty strings and arbitrary JSON objects.
  - `parseNucleiJsonl()` accepts an empty file only when Nuclei exited cleanly (`0`) and produced the output file, and validates every non-empty JSONL line as an object with `template-id` or `info`.
- **Native check guards:**
  - Missing explicit `secrets.scanPaths` emits `SEC-00` (`status: "incomplete"`) instead of `SEC-OK`.
  - Direct calls to `runRlsChecks()` with an empty `privateTables` list or a non-directory `migrationsDir` emit `RLS-00` (`status: "incomplete"`).
  - Direct calls to `runApiAuthChecks()` with an empty `routes` list or an invalid HTTP status emit `AUTH-00` (`status: "incomplete"`).

## Report Rendering Guarantees

- **JSON (`CheckReport`):** Exposes `overallStatus`, `summary` (including `skipped`), `findings` (each with `FindingStatus`), and `coverageLimits` (including explicit notes when optional checks were skipped or no check completed).
- **Markdown (`formatMarkdownReport`) & Terminal (`formatTerminalReport`):** Render skipped checks with a distinct `○ [SKIPPED]` badge (muted tone in ANSI output) and show `skipped` counts in the summary line.
- **SARIF 2.1.0 (`formatSarifReport`):**
  - `runs[0].results` includes only actionable findings (`fail` as `error`/`warning`, `incomplete` as `warning`), keeping clean runs free of false alerts.
  - `skipped` checks are recorded in `runs[0].invocations[0].toolExecutionNotifications` at level `note` with `properties.status: "skipped"`.
  - `runs[0].invocations[0].executionSuccessful` is `false` whenever `overallStatus === "incomplete"` or `summary.incomplete > 0`.

## Offline Testing Dependency Injection

`runExternalScanners()`, `isScannerBinaryAvailable()`, `runChecks()`, and `runChecksAsync()` accept an optional `scannerCommandRunner` (and `env`) alongside `fetchFn`, allowing full offline verification with fixtures and test doubles without invoking real scanner binaries or network endpoints.
