# CI Ingestion & Stable Fingerprints

**Milestone 3 · Ship portable CI** · [Roadmap](../ROADMAP.md#3--ship-portable-ci) · [Published JSON Schemas](json-schemas.md) · [Scanner Operations](scanner-operations.md)

This document specifies Luregate's deterministic `luregate/v1` finding fingerprint formula, portable artifact path normalization, and ingestion contracts for **GitHub Code Scanning (SARIF 2.1.0)**, **GitLab Security / SAST (`v15.1.4`)**, and **DefectDojo reimport**.

Implementation lives in [`packages/core/src/ci-ingestion.ts`](../packages/core/src/ci-ingestion.ts) and [`packages/core/src/sarif.ts`](../packages/core/src/sarif.ts). Both modules are pure, offline, and zero-dependency (using Node.js built-in `node:crypto`).

## Stable Fingerprint Formula (`luregate/v1`)

`computeFindingFingerprint(finding)` produces a 64-character lowercase SHA-256 hex digest from a canonical JSON array of stable, non-sensitive structural fields:

```ts
SHA256(
  JSON.stringify([
    "luregate/v1",
    ruleId.trim(),
    category,
    sourceTool?.trim() || "luregate",
    evidenceKind ?? defaultEvidenceKindFor(category),
    normalizeArtifactPath(file) ?? "",
    normalizeLineNumber(line) ?? null,
  ])
)
```

### Design Rules

1. **Injective serialization:** Fields are serialized with `JSON.stringify([...])` rather than a plain string delimiter so values containing `:` or `|` cannot collide across tuple boundaries.
2. **Versioned prefix:** `"luregate/v1"` is hashed into the payload so any future `luregate/v2` formula lives in a disjoint namespace.
3. **Excluded unstable or sensitive fields:** The fingerprint **never** hashes raw `evidence` prose, matched secret material, `title`, `summary`, `assistantPrompt`, `generatedAt` timestamps, `targetDir` absolute checkout paths, or `projectName`.
4. **Canonical `evidenceKind` fallback:** When a historical or manually constructed `Finding` omits `evidenceKind`, Luregate derives it deterministically from `category` (`rls -> static-sql`, `api-auth -> http-status`, `secrets -> secret-scan`, `scanner -> external-scanner`, `config -> configuration`).
5. **Valid positive line numbers only:** `normalizeLineNumber` accepts integers `>= 1` and treats `undefined`, `0`, negative numbers, or non-integers as `null`.

### Artifact Path Normalization (`normalizeArtifactPath`)

Both SARIF `artifactLocation.uri` and GitLab `location.file` reuse `normalizeArtifactPath(filePath)`:

- Converts Windows backslashes (`\`) to POSIX forward slashes (`/`).
- Strips redundant `./` prefixes, duplicate `/`, and internal `.` segments.
- Collapses safe in-tree `..` segments (for example, `src/sub/../a.ts` -> `src/a.ts`).
- Rejects empty strings, `.`-only paths, ASCII control characters, URI schemes (`file:/`, `https://`, ...), POSIX/UNC absolute paths (`/etc/passwd`, `\\server\share\file`), Windows drive letters (`C:\repo\a.ts`), and parent-directory escapes (`../outside.ts`) by returning `undefined`.

When a path is absent or rejected as unsafe, Luregate omits the file location (`locations: []` in SARIF, `location: {}` in GitLab SAST) instead of inventing a synthetic path or leaking host checkout directories.

### Known Scope Limitation for File-Less Findings

Findings without a source file (for example, multiple `api-auth` HTTP routes triggering the same `AUTH-02` rule) currently normalize `file` to `""` and `line` to `null`, so two file-less findings with identical `(ruleId, category, sourceTool, evidenceKind)` share the same `luregate/v1` fingerprint. In GitLab SAST output, `vulnerabilities[].id` adds a deterministic occurrence suffix (`<fingerprint>:2`) only when a duplicate occurs within the same report, keeping `id` unique while `cve` remains the pure `luregate/v1` hash.

## Target Ingestion Contracts

### 1. GitHub Code Scanning (SARIF 2.1.0)

Emitted by `formatSarifReport(report)` in [`packages/core/src/sarif.ts`](../packages/core/src/sarif.ts) and verified locally by `validateGitHubSarifDocument(sarif)`:

| Contract Requirement | Luregate Behavior |
| --- | --- |
| Schema & version | `$schema: "https://json.schemastore.org/sarif-2.1.0.json"`, `version: "2.1.0"`. |
| Rule declarations | `runs[0].tool.driver.rules` declares a unique rule entry for every `ruleId` present in `runs[0].results`. |
| Levels | Valid SARIF levels only: `error` (`critical`/`high` failures), `warning` (`medium`/`info` failures and `incomplete` checks), `note` (skipped notifications). |
| Fingerprints | Every entry in `runs[0].results` sets `partialFingerprints["luregate/v1"]` to the 64-char SHA-256 hex digest. |
| Artifact URIs | `locations[].physicalLocation.artifactLocation.uri` is normalized with `normalizeArtifactPath`; unsafe or missing paths yield `locations: []`. `region.startLine` is emitted only for integers `>= 1`. |
| Fail-closed execution | `runs[0].invocations[0].executionSuccessful` is `false` whenever `overallStatus === "incomplete"`, `summary.incomplete > 0`, or any finding has `status === "incomplete"`. |
| Skipped check isolation | `skipped` checks never appear in `runs[0].results`; they are recorded in `runs[0].invocations[0].toolExecutionNotifications` at `level: "note"` with `properties.status: "skipped"` and `properties.evidenceKind`. |
| Redaction & evidence | Free-text fields (`name`, `shortDescription.text`, `help.text`, `message.text`) pass through `redactSecretText`. `properties.evidenceKind` is preserved on all results and notifications. |

### 2. GitLab Security / SAST (`v15.1.4`)

Emitted by `formatGitLabSecurityReport(report)` / `buildGitLabSecurityReport(report)` in [`packages/core/src/ci-ingestion.ts`](../packages/core/src/ci-ingestion.ts), exposed via the pure `gitlab-sast` reporter in [`packages/core/src/reporter.ts`](../packages/core/src/reporter.ts), wired to `luregate check --gitlab-sast-out <path>` in [`packages/cli/src/check.ts`](../packages/cli/src/check.ts) (file output only; no `--gitlab-sast` stdout flag), and verified locally by `validateGitLabSecurityReport(doc)`:

| Contract Requirement | Luregate Behavior |
| --- | --- |
| Schema metadata | `version: "15.1.4"`, logical `schema` URI pointing to GitLab's `v15.1.4` `sast-report-format.json` (metadata only; never fetched at runtime). |
| Scan envelope | `scan.type: "sast"`, `scan.analyzer` and `scan.scanner` populated (`id: "luregate"`, `vendor.name: "Luregate"`, `version: report.toolVersion`), `start_time` / `end_time` formatted in UTC as `YYYY-MM-DDTHH:MM:SS`. |
| Fail-closed `scan.status` | `"failure"` whenever `overallStatus === "incomplete"`, `summary.incomplete > 0`, any finding is `"incomplete"`, or zero checks completed (`passed === 0 && failed === 0`, including skipped-only runs). `"success"` only when checks completed without incomplete items. |
| Vulnerabilities | Only confirmed `status === "fail"` findings become entries in `vulnerabilities[]`. `skipped` and `incomplete` checks are never converted into vulnerabilities. |
| Severities | Mapped strictly to GitLab's enum: `critical -> Critical`, `high -> High`, `medium -> Medium`, `info -> Info`. |
| Identifiers & fingerprints | Non-empty `identifiers[]` containing `luregate_rule_id`, `luregate_fingerprint` (`luregate/v1`), and an extracted `cve` identifier when `ruleId` includes `CVE-YYYY-NNNN+`. Both `cve` and `id` carry the stable `luregate/v1` SHA-256 hex digest. |
| Locations | `location.file` uses `normalizeArtifactPath`; `location.start_line` is emitted only when both `location.file` and a positive integer line exist. Absent/unsafe paths emit `location: {}`. |
| Visibility of `skipped` & `incomplete` | `incomplete` checks are recorded in `scan.messages` with `level: "fatal"`. `skipped` checks are recorded in `scan.messages` (`level: "info"` when other checks completed, `"warn"` when the run is incomplete). |
| Redaction | `name`, `description`, `solution`, and `scan.messages[].value` are redacted via `redactSecretText`. |

> [!NOTE]
> `luregate check --gitlab-sast-out <path>` can be combined with `--json-out`, `--markdown-out` / `--md-out`, and `--sarif-out` in a single check execution. Conflicting formats targeting the same resolved path fail before checks run with exit code `2` (`CLI_USAGE_ERROR` under `--json`). Luregate renders the report before creating directories. Rendering and write failures produce `CLI_EXPORT_ERROR` under the existing error contract (exit code `2` on passing runs, preserving exit code `1` on failing runs and `2` on incomplete runs).

> [!NOTE]
> `vulnerabilities[].cve` is included alongside `id` and `identifiers` because DefectDojo's GitLab SAST importer and legacy GitLab consumers rely on it for stable deduplication. If you validate reports against a strict GitLab v15 schema revision that disallows the deprecated `cve` property, verify compatibility on your target GitLab version before enabling strict schema enforcement.

### 3. DefectDojo Reimport

DefectDojo deduplicates repeated imports of SARIF (`partialFingerprints`) and GitLab SAST (`cve` / `id`) reports using stable tool-provided fingerprints. Because Luregate computes the identical `luregate/v1` SHA-256 digest across both formats:

- Re-running on unchanged code yields identical fingerprints across SARIF and GitLab SAST.
- Changing `generatedAt`, checkout directory (`targetDir`), OS path separators (`./src\a.ts` vs `src/a.ts`), or evidence/summary wording preserves the fingerprint.
- Changing `ruleId`, normalized `file`, `line`, `category`, `sourceTool`, or `evidenceKind` produces a distinct fingerprint (non-collision).
- Synthetic secrets in finding text are redacted and never influence the fingerprint.

Use `extractIngestionFingerprints(doc)` and `compareDefectDojoReimport(baseline, candidate)` in [`packages/core/src/ci-ingestion.ts`](../packages/core/src/ci-ingestion.ts) to test reimport stability in CI fixtures.

## What Is Verified Locally vs. Not Verified Live

### Verified Locally (Offline Automated Tests)

Run the acceptance suite offline:

```bash
npm run build
npm run typecheck
node --test scripts/json-schemas.test.mjs scripts/verify-ci-exports.test.mjs packages/core/dist/**/*.test.js packages/cli/dist/check.test.js
```

Use [`scripts/verify-ci-exports.mjs`](../scripts/verify-ci-exports.mjs) to verify single-execution offline CLI exports (`--sarif-out`, `--gitlab-sast-out`, and optional `--markdown-out` / `--json-out`) and simulate DefectDojo-style reimport deduplication:

```bash
node scripts/verify-ci-exports.mjs \
  --sarif luregate.sarif \
  --gitlab gl-sast-report.json \
  --previous-sarif baseline.sarif \
  --previous-gitlab baseline-gitlab.json \
  --markdown report.md \
  --report-json report.json \
  --json
```

Optional `--expect-stable` fails with exit code `1` if baseline and current fingerprints differ. The verifier runs strictly offline with zero network calls, refuses symlinks and malformed JSON (exit `2`), and fails closed (exit `1`) without echoing matched secret values on schema failures, cross-format or JSON-report fingerprint mismatches, unredacted secret patterns, or unexpected fingerprint drift.

[`scripts/verify-ci-exports.test.mjs`](../scripts/verify-ci-exports.test.mjs) runs the built CLI (`luregate check --offline`) against temporary synthetic fixtures to verify single-execution multi-format export, cross-checkout fingerprint stability, DefectDojo reimport transitions (`deduplicated`, `opened`, `closed`), and fail-closed rejection of tampered fingerprints, secret leaks, symlinks, and invalid JSON.

[`packages/core/src/ci-ingestion.test.ts`](../packages/core/src/ci-ingestion.test.ts) verifies:

- `normalizeArtifactPath` on POSIX/Windows/relative/in-tree-`..` variants and rejection of traversal escapes, absolute paths, Windows drives, URI schemes, and control characters.
- GitHub SARIF 2.1.0 structural validity on synthetic reports and checked-in `examples/demo-invoices` revisions, including rule coverage, `partialFingerprints["luregate/v1"]`, normalized URIs, `executionSuccessful` fail-closed behavior, `skipped` notification isolation, and negative mutation tests.
- GitLab SAST structural validity, severity enum mapping, identifiers, normalized locations, fail-closed `scan.status: "failure"` on `incomplete` and skipped-only runs, and `skipped` exclusion from `vulnerabilities`.
- DefectDojo reimport stability across repeated runs, timestamps, checkout directories, path separator variants, evidence wording updates, cross-format SARIF/GitLab parity, non-collision on structural changes, and zero leakage of synthetic secrets.
- Full backwards compatibility with `scripts/json-schemas.test.mjs`, `evidence-wording.test.ts`, and `report-coverage.test.ts`.
- The [generated GitLab job](../kits/gitlab-ci/.gitlab-ci.luregate.yml) declares `gl-sast-report.json` under `artifacts.reports.sast` and exports all formats from one check.
- CLI file-only export via `luregate check --gitlab-sast-out <path>` in [`packages/cli/src/check.test.ts`](../packages/cli/src/check.test.ts), covering single-execution multi-format generation (pass, fail, incomplete), SARIF/GitLab fingerprint parity, duplicate path deduplication, usage/path-conflict rejection, `--gitlab-sast` stdout rejection, and `CLI_EXPORT_ERROR` handling on refused rendering (with secret redaction and no orphan directory/file) and write failures.

### Not Yet Verified Against Live External Services

The following end-to-end integrations have **not** been executed against live hosted instances in this repository:

- **Live GitHub Code Scanning upload:** Uploading a generated `.sarif` file through `github/codeql-action/upload-sarif` or GitHub's Code Scanning REST API and confirming PR alert matching across commits.
- **Live GitLab Security Dashboard ingestion:** Ingesting `formatGitLabSecurityReport` output via GitLab CI `artifacts:reports:sast` on a live GitLab server (including checking GitLab's runtime JSON schema validator for the target GitLab release).
- **Live DefectDojo API reimport:** Calling a live DefectDojo `/api/v2/reimport-scan/` endpoint with both SARIF and GitLab SAST parsers and confirming deduplication behavior under DefectDojo's configured `DEDUPLICATION_ALGORITHM_PER_PARSER` setting.
