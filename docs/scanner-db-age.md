# Scanner Database Max-Age Enforcement

**Milestone 3 · Portable CI & offline operations** · [Scanner Operations](scanner-operations.md) · [Roadmap](../ROADMAP.md#3--ship-portable-ci) · [JSON Schemas](json-schemas.md)

Pure, zero-dependency evaluation helpers for enforcing freshness limits on external scanner databases, templates, and rulesets in disconnected or air-gapped CI pipelines.

Implemented in [`packages/core/src/checks/scanner-db-age.ts`](../packages/core/src/checks/scanner-db-age.ts) with unit tests in [`packages/core/src/checks/scanner-db-age.test.ts`](../packages/core/src/checks/scanner-db-age.test.ts).

> [!NOTE]
> **Integration status:** Re-exported from `packages/core/src/index.ts` and wired into Core scanner orchestration (`executeExternalScanners`, `runExternalScanners`, `runChecks`, and `runChecksAsync`) via caller-supplied `scannerDbAge` and optional `now` options. Project configuration (`luregate.config.json`) and CLI flags are not wired yet. See [Core orchestration contract](#core-orchestration-contract) and [Remaining wiring](#remaining-wiring).

## Default max-age thresholds

Defaults are aligned with the operational cadences documented in [`docs/scanner-operations.md`](scanner-operations.md#database-ruleset-and-template-age) and exported as frozen constants (`DEFAULT_SCANNER_DB_MAX_AGE_MS` and `DEFAULT_SCANNER_DB_POLICIES`):

| Scanner | Default artifact label | Default `maxAgeMs` | Default JSON timestamp fields (priority order) | Rationale |
| --- | --- | --- | --- | --- |
| `trivy` | `trivy-db` | `7d` (`604,800,000` ms) | `UpdatedAt`, `updatedAt`, `updated_at`, `DownloadedAt`, `downloadedAt` | Vulnerability DBs age rapidly; tighten to `24h`–`48h` for frequent CI builds. `UpdatedAt` takes precedence over `DownloadedAt` so copying an old DB does not look fresh. |
| `nuclei` | `nuclei-templates` | `30d` (`2,592,000,000` ms) | `updatedAt`, `UpdatedAt`, `updated_at`, `fetchedAt`, `fetched_at`, `committedAt`, `committed_at` | Pinned `nuclei-templates` release tag or commit timestamp. |
| `opengrep` | `opengrep-rules` | `30d` (`2,592,000,000` ms) | `updatedAt`, `UpdatedAt`, `updated_at`, `fetchedAt`, `fetched_at`, `committedAt`, `committed_at` | Local YAML ruleset archive or commit timestamp. |
| `semgrep` | `semgrep-rules` | `30d` (`2,592,000,000` ms) | `updatedAt`, `UpdatedAt`, `updated_at`, `fetchedAt`, `fetched_at`, `committedAt`, `committed_at` | Local YAML ruleset archive or commit timestamp. |
| `gitleaks` | `gitleaks-rules` | `90d` (`7,776,000,000` ms) | `updatedAt`, `UpdatedAt`, `updated_at`, `fetchedAt`, `fetched_at`, `committedAt`, `committed_at` | Custom TOML ruleset or bundled rule review timestamp. |
| `betterleaks` | `betterleaks-rules` | `90d` (`7,776,000,000` ms) | `updatedAt`, `UpdatedAt`, `updated_at`, `fetchedAt`, `fetched_at`, `committedAt`, `committed_at` | Custom TOML ruleset or bundled rule review timestamp. |

Override any threshold explicitly via `options.maxAgeMs` (finite number `>= 0`). Unknown tool IDs have no default policy and fail closed (`unknown`, `reason: "unknown-policy"`) unless `maxAgeMs` is provided.

## Fail-closed evaluation contract

`evaluateScannerDatabaseAge(metadata, options)` is pure and deterministic:

- **Injected clock (`options.now`) is required.** The module never reads `Date.now()` implicitly. Invalid or missing `now` fails closed as `invalid` (`reason: "invalid-clock"`).
- **Strict timestamp parsing.** Accepted timestamp forms are:
  - Strict RFC 3339 / ISO 8601 strings with explicit timezone designator (`Z` or `±HH:MM`) and valid calendar dates (rolled-over dates such as `2026-02-30T00:00:00Z` are rejected).
  - Finite non-negative Unix epoch **milliseconds** (`number`). Seconds are never guessed.
  - Valid `Date` instances with non-negative epoch time.
- **Exact boundary semantics:**
  - `ageMs <= maxAgeMs` → `fresh` (`decision: "allow"`, `blocking: false`).
  - `ageMs > maxAgeMs` → `stale` (`decision: "block"` when `enforceMaxAge` is `true`).
- **Future timestamps:**
  - `maxFutureSkewMs` defaults to `0` (strict fail-closed).
  - Timestamps ahead of `now + maxFutureSkewMs` return `invalid` (`reason: "future-timestamp"`).
  - Timestamps within `(now, now + maxFutureSkewMs]` are recorded with `ageMs: 0` and exact `futureSkewMs`.

### Statuses and decisions

| Status | Trigger | `enforceMaxAge: true` (default) | `enforceMaxAge: false` (advisory) |
| --- | --- | --- | --- |
| `fresh` | Valid timestamp within `maxAgeMs` | `blocking: false`, `decision: "allow"` | `blocking: false`, `decision: "allow"` |
| `stale` | Valid timestamp strictly older than `maxAgeMs` | `blocking: true`, `decision: "block"` | `blocking: false`, `decision: "warn"` |
| `unknown` | Missing metadata, missing `updatedAt`, missing local file, or unknown tool without `maxAgeMs` | `blocking: true`, `decision: "block"` | `blocking: false`, `decision: "warn"` |
| `invalid` | Malformed timestamp, future timestamp beyond skew, invalid clock/options, malformed/oversized JSON, symlink, non-regular file, or path traversal | `blocking: true`, `decision: "block"` | `blocking: false`, `decision: "warn"` |

Advisory mode (`enforceMaxAge: false`) never coerces `stale`, `unknown`, or `invalid` to `fresh`.

### Diagnostic redaction

Every `evaluation.diagnostic` and formatted finding passes through `redactDatabaseAgeDiagnostic(...)`:

- Control characters are collapsed to spaces.
- Credentials, bearer tokens, private keys, and sensitive `key=value` snippets are masked using `redactSecretText`.
- Unix absolute paths, Windows drive paths, UNC paths, and `file://` URIs are replaced with `[path-redacted]`.
- Tool IDs, artifact labels, and revision strings are sanitized so untrusted values cannot leak secrets or paths into `ruleId`, `sourceTool`, or summaries.

## Local offline inspection

`inspectLocalDatabaseFileAge(filePath, options)` inspects only local filesystem metadata with zero network calls and zero subprocess invocations:

- **Mode `"auto"` (default):** treats `.json` files as `"metadata-json"` and all other files as `"file-mtime"`. Override explicitly with `mode: "json-metadata"` or `mode: "mtime"`.
- **No silent `mtime` fallback for JSON:** if a JSON metadata file parses cleanly but omits a freshness timestamp field, the helper returns `unknown` (`reason: "missing-timestamp"`). If the first present timestamp field is malformed (for example `UpdatedAt: ""`), it returns `invalid` without falling back to a later field such as `DownloadedAt`.
- **Path traversal protection:** when `baseDir` is provided, lexical escapes (`../...` or absolute paths outside `baseDir`) and resolved `realpath` escapes are rejected with `reason: "path-traversal-rejected"`.
- **Symlink rejection:** `rejectSymlinks` defaults to `true`. Intermediate path segments under `baseDir` are checked with `lstatSync`, targets are opened with `O_RDONLY | O_NOFOLLOW` where supported, and `fstatSync` confirms a regular file. Even when `rejectSymlinks: false`, symlinks resolving outside `baseDir` remain blocked.
- **Bounded reads:** JSON metadata reads are capped by `maxMetadataBytes` (default `64 KiB`), checked before reading from the open file descriptor.
- **Missing files:** `ENOENT` returns `unknown` (`reason: "missing-metadata"`), never `fresh`.

## `CheckReport` 0.1.0 finding mapping

`formatDatabaseAgeFinding(evaluation, options)` produces a `Finding` compatible with [`schemas/luregate.check-report.0.1.0.schema.json`](../schemas/luregate.check-report.0.1.0.schema.json):

- `category`: `"scanner"`
- `evidenceKind`: `"external-scanner"` (exact match with `packages/core/src/report.ts`)
- `sourceTool`: sanitized scanner ID

| Evaluation status | `ruleId` | Default `Finding.status` | Notes |
| --- | --- | --- | --- |
| `fresh` | `EXT-<TOOL>-DB-OK` | `"pass"` (`severity: "info"`) | Only status allowed to emit `"pass"`. |
| `stale` | `EXT-<TOOL>-DB-STALE` | `"incomplete"` (`severity: "high"`) | Pass `staleFindingStatus: "fail"` for exit code `1`. Only emits `"skipped"` when both `enforceMaxAge: false` and `required: false`. |
| `unknown` | `EXT-<TOOL>-DB-UNKNOWN` | `"incomplete"` (`severity: "high"`) | Only emits `"skipped"` when both `enforceMaxAge: false` and `required: false`. Never emits `"pass"`. |
| `invalid` | `EXT-<TOOL>-DB-INVALID` | `"incomplete"` (`severity: "high"`) | Always `"incomplete"` (never `"pass"` or `"skipped"`). |

If `options.file` is provided, only safe workspace-relative POSIX paths are kept; absolute paths and `..` traversals are dropped.

## Recommended disconnected CI integration

1. **Online staging / cache build job:**
   - Download pinned scanner DBs, templates, or rulesets.
   - Preserve Trivy's native `db/metadata.json` (`UpdatedAt`).
   - For tools without a native metadata file (`nuclei-templates`, `opengrep-rules`, `semgrep-rules`, custom `gitleaks`/`betterleaks` TOML), write a small JSON sidecar containing RFC 3339 `updatedAt` and non-secret `revision` (release tag or commit SHA) alongside the staged artifact:
     ```json
     {
       "updatedAt": "2026-12-20T12:00:00Z",
       "revision": "v10.0.0"
     }
     ```
2. **Air-gapped verification job:**
   - Mount the cache/artifact directory read-only inside the isolated runner.
   - Call `inspectLocalDatabaseFileAge(relativePath, { tool, baseDir, now, maxAgeMs, enforceMaxAge: true })`.
   - Convert results with `formatDatabaseAgeFinding(evaluation)` and fail the job on `blocking: true` (or `incomplete` / `fail` in `CheckReport`).
   - Keep `required: true` on mandatory scanners so missing or expired metadata surfaces as `incomplete` (`exit 2`) rather than a silent pass.

## Core orchestration contract

Callers of `runExternalScanners`, `runChecks`, `runChecksAsync` (and internal `executeExternalScanners`) can opt into pre-flight freshness checks without changing project config:

```ts
export interface ScannerDbAgeConfig {
  /** Workspace-relative POSIX path to a JSON metadata file under targetDir. */
  metadataPath: string;
  /** Optional override for maximum allowed age in milliseconds (finite, >= 0). */
  maxAgeMs?: number;
}

export type ScannerDbAgeMap = Partial<Record<ExternalScannerTool, ScannerDbAgeConfig>>;
```

Pass `scannerDbAge?: ScannerDbAgeMap` and optional `now?: Date | number | string` in `ExternalScannerDeps` / `RunChecksOptions`:

- **No effect by default or offline:** when `scannerDbAge` is omitted (or has no entry for a tool), no metadata file is read and the clock is not consulted. When `offline: true` or `disableExternalScanners: true`, external scanner orchestration is short-circuited before any metadata read, version probe, or subprocess.
- **Strict relative JSON contract:** `metadataPath` must be a safe POSIX path relative to `targetDir` (rejects absolute paths, backslashes, NUL bytes, `.`, and `..` traversal) and is always inspected with `mode: "json-metadata"`, `rejectSymlinks: true`, and `enforceMaxAge: true`. Non-`.json` files are still parsed strictly as JSON and never fall back to `mtime`.
- **Fail-closed blocking:** stale, missing, or invalid metadata (including malformed entries, invalid `maxAgeMs`, invalid `now`, symlinks, traversal, oversized JSON, missing timestamp, or future timestamp) emits `EXT-<TOOL>-DB-STALE`, `EXT-<TOOL>-DB-UNKNOWN`, or `EXT-<TOOL>-DB-INVALID` with `status: "incomplete"` and skips both the binary `--version` probe and scanner execution—even when the scanner is marked `required: false`.
- **Fresh does not count as a pass:** a `fresh` evaluation simply allows the scanner to proceed to probing and execution without emitting a standalone `EXT-<TOOL>-DB-OK` finding. The final verdict reflects the scanner's own outcome (for example, a missing optional scanner with fresh metadata still reports `skipped`, not `pass`).
- **Injectable clock:** `now` is forwarded directly to `inspectLocalDatabaseFileAge` for deterministic testing. It defaults to `Date.now()` in the orchestration layer only when a configured `scannerDbAge` entry is actually evaluated and `now` is `undefined`.

## Remaining wiring

Core helper evaluation and caller-driven scanner orchestration are implemented. Follow-up work outside this scope still needs to:

1. Expose optional CLI flags in `packages/cli` and forward `scannerDbAge` to `runChecks` / `runChecksAsync`.
2. Decide whether to add optional max-age configuration fields (e.g. metadata path, `maxAgeMs`, `enforceMaxAge`) to `luregate.config.json` schemas (`0.1.0` / `1.0`) and `config-validate.ts`.
3. Update `docs/scanner-operations.md` and `ROADMAP.md` once the CLI/config integration lands.

## Running the tests

```sh
npm run build && npm run typecheck && node --test packages/core/dist/checks/scanner-db-age.test.js packages/core/dist/scanner-db-age-wiring.test.js
```
