# Adapter Guide and Compatibility Matrix

**Milestone 6 · Extension ecosystem** · [Roadmap](../ROADMAP.md#6--open-the-extension-ecosystem) · [Architecture](architecture.md#adapter-boundaries) · [Support levels](support-levels.md) · [Governance](governance.md) · [Scanner report contracts](scanner-reports.md)

Luregate integrates other tools through small, explicit contracts rather than a plugin system. This guide describes the contracts that exist in the repository today, what a contribution must include, and which integrations were actually verified against which versions. The companion [support levels](support-levels.md) document explains what `official`, `verified`, `community` and `experimental` mean for each row of the matrix.

## What "adapter" means today

| Surface | Status | Where | Selected by project configuration? |
| --- | --- | --- | --- |
| Native check registry (`rls`, `secrets`, `api-auth`) | Implemented · internal to `@luregate/core` | [`packages/core/src/checks/registry.ts`](../packages/core/src/checks/registry.ts) | Modules are enabled through `luregate.config.json`; the registry itself is fixed at build time |
| External scanner registry (six tools) | Implemented · internal to `@luregate/core` | [`packages/core/src/checks/scanners.ts`](../packages/core/src/checks/scanners.ts) | Each `scanners[]` entry selects a registered adapter by `tool`; unregistered IDs fail closed |
| Pure scanner report parsing | Implemented · internal module; `parseGitleaksJson`, `parseTrivyJson`, `parseOpengrepJson` and `parseNucleiJsonl` are exported from `@luregate/core` | [`packages/core/src/checks/scanner-reports.ts`](../packages/core/src/checks/scanner-reports.ts) | No |
| `ReporterAdapter` registry | Implemented · exported from `@luregate/core` | [`packages/core/src/reporter.ts`](../packages/core/src/reporter.ts) | Formats are chosen by CLI flags, not by project configuration |
| Offline report import | Implemented · exported from `@luregate/core`, exposed as `luregate import` | [`packages/core/src/import-report.ts`](../packages/core/src/import-report.ts), [`packages/cli/src/import.ts`](../packages/cli/src/import.ts) | No |
| Versioned external adapter protocol and public SDK | **Planned · not yet implemented** | Design sketch in [architecture.md](architecture.md#adapter-boundaries) | — |

Two consequences follow from this table and are worth stating plainly:

- Both check registries are **internal TypeScript hooks**. `defineSyncNativeCheck`, `defineAsyncNativeCheck`, `defineExternalScannerAdapter`, `createNativeCheckRegistry`, `createExternalScannerRegistry` and `executeExternalScanners` are not exported from the `@luregate/core` entry point ([`packages/core/src/index.ts`](../packages/core/src/index.ts)). Adding a check or a scanner is a change to this repository, not a file dropped into a user project. No project plugins are loaded.
- The only adapter contract a downstream package can implement today without forking Core is the pure `ReporterAdapter`, together with the parsing and import functions exported from the entry point. Everything that spawns a process or reads the workspace stays inside Core.

## Contract 1 · Native check registry

Native checks run inside the Node process with no subprocess. [`registry.ts`](../packages/core/src/checks/registry.ts) defines a synchronous and an asynchronous shape and validates both at registry creation time.

| Field | Rule enforced by `createNativeCheckRegistry` |
| --- | --- |
| `id` | Lowercase slug matching `^[a-z][a-z0-9-]*$`; duplicates rejected |
| `mode` | `"sync"` or `"async"`; a sync check that returns a Promise throws |
| `capabilities.filesystem` | `"none"` or `"read"`; `"read"` is the only way to receive `targetDir` |
| `capabilities.network` | Boolean; forbidden on sync checks |
| `capabilities.subprocess` | Must be `false`; external tools belong in the scanner registry |
| `capabilities.env` | Boolean; forbidden on sync checks |
| `select(config)` | Returns a selection object, or `null` to skip the check |
| `run(selection, context)` | Returns `Finding[]` (`Promise<Finding[]>` for async checks) |

The context is built from the declared capabilities and frozen. A check that declares `filesystem: "read"` receives `targetDir`; one that declares `network: true` receives `fetchFn`; one that declares `env: true` receives a frozen snapshot of the environment. Checks never receive anything they did not declare. When the caller enforces `offline: true`, a check that declares `network` or `env` is not run at all and produces an `incomplete` finding instead (`AUTH-00` for `api-auth`, `CFG-OFFLINE` for any other such check).

The three built-in checks:

| id | Mode | Capabilities | Selected when | What it does |
| --- | --- | --- | --- | --- |
| `rls` | sync | `filesystem: "read"` | `privateTables` is non-empty and `migrationsDir` is set | Static analysis of migration SQL for row-level security on reads ([`checks/rls.ts`](../packages/core/src/checks/rls.ts)) |
| `secrets` | sync | `filesystem: "read"` | `secrets.enabled` is not `false` (enabled by default) | Offline scan of supported files for known secret patterns ([`checks/secrets.ts`](../packages/core/src/checks/secrets.ts)) |
| `api-auth` | async | `network: true`, `env: true` | `apiAuth` is configured | HTTP status-code comparison for `GET`/`HEAD` routes with fixture identities ([`checks/api-auth.ts`](../packages/core/src/checks/api-auth.ts)) |

`executeChecks` runs the sync checks, then the external scanners, and reports configured async checks as not executed. `executeChecksAsync` additionally runs the async checks once the scanners have finished. `runChecks` and `runChecksAsync` in [`packages/core/src/index.ts`](../packages/core/src/index.ts) are the public wrappers. Duplicate IDs across the native and scanner registries are rejected, and an empty or all-skipped plan never produces a pass (`CFG-02`).

### Adding a native check

This is a Core change and follows the [core-versus-extension rules](governance.md#core-versus-extension):

1. Confirm the check meets the [native decision rule](coverage-map.md#decision-rule); otherwise prefer an external scanner or report import.
2. Define it with `defineSyncNativeCheck` or `defineAsyncNativeCheck`, declare the narrowest capabilities, and add it to `BUILTIN_NATIVE_CHECKS`.
3. Extend the `0.1.0` reader in [`config.ts`](../packages/core/src/config.ts), the generated schemas in [`config-schema.ts`](../packages/core/src/config-schema.ts) and `luregate config explain`, so the module can be enabled and validated. Configuration schemas are strict (`additionalProperties: false`); an undocumented key is rejected.
4. Add tests beside the code (see [`check-registry.test.ts`](../packages/core/src/check-registry.test.ts) and [`offline.test.ts`](../packages/core/src/offline.test.ts)) and labeled cases in [`scripts/accuracy/cases.mjs`](../scripts/accuracy/cases.mjs) when the check produces findings.
5. Update the [coverage map](coverage-map.md), the [module table](configuration.md#supported-modules-and-settings) and the [support-level classification](support-levels.md#current-classification).

## Contract 2 · External scanner registry

External scanners are executables on `PATH`. An adapter does not run them itself: it describes the command, and the runner in `executeExternalScanners` performs every side effect. `createExternalScannerRegistry` validates and freezes each definition.

| Field | Meaning |
| --- | --- |
| `id` | Lowercase slug; also the `tool` value used in `scanners[]` and the `sourceTool` attribution |
| `kind`, `mode` | Always `"external-scanner"` and `"sync"` |
| `command` | Executable name (defaults to `id`); must be a safe basename, never a path |
| `capabilities` | `filesystem: "none" \| "read"`, `network: boolean`, `subprocess: true`, `env: boolean` |
| `defaultTimeoutMs` | Scan timeout unless the configuration entry sets `timeoutMs` |
| `reportFileName` | File the adapter asks the tool to write inside a private temporary directory |
| `allowedExitCodes` | Exit codes that are not treated as execution errors |
| `usesMinSeverity` | Whether `minSeverity` is passed to the parser |
| `missingReportPolicy` | `"invalid-report"` always yields `EXT-<TOOL>-INVALID-REPORT`; `"execution-error-on-nonzero"` yields an execution error when the exit code is non-zero and an invalid report when it is `0` |
| `emptyExitOnePolicy` | Required when `1` is allowed: `"invalid-report"` or `"execution-error"` when the process exits `1` with zero parsed findings |
| `prepare?(config, context, versionOutput)` | Optional synchronous hook that receives the probed `--version` output and returns `{ ok: true, value }` or `{ ok: false, findings }` |
| `buildArgs(context)` | Returns the argument array; receives `config`, `prepared`, `outPath` and, for `filesystem: "read"`, `targetDir` |
| `parseReport(rawReport, context)` | Returns `Finding[]`; must stay pure (no I/O) |

Execution order for each `scanners[]` entry, preserving the configured order (repeated entries with different arguments are allowed):

1. Look up the adapter. An unregistered `tool` yields `EXT-<TOOL>-ERR` (`incomplete`); nothing is executed.
2. Probe `<command> --version` with a 10 s timeout. Missing binary: `EXT-<TOOL>-MISSING` (`skipped` when `required: false`, otherwise `incomplete`). Probe timeout: `EXT-<TOOL>-TIMEOUT`.
3. Run `prepare` when defined. `{ ok: false, findings }` ends the entry with those findings; this is how Nuclei reports a missing target URL as `EXT-NUCLEI-NOURL`.
4. Create a private temporary directory, call `buildArgs`, run the process synchronously with `timeoutMs` (default from the adapter), then delete the directory.
5. Apply the process rules: a timeout produces `EXT-<TOOL>-TIMEOUT`; a signal, a spawn error or an exit code outside `allowedExitCodes` produces `EXT-<TOOL>-ERR`. Both are `incomplete`, even if a partial report file was written.
6. Read the report file and apply `missingReportPolicy`.
7. Call `parseReport`; a thrown `ScannerInvalidReportError` becomes `EXT-<TOOL>-INVALID-REPORT`. Apply `emptyExitOnePolicy` when the exit code was `1` and nothing was parsed.
8. Zero findings produce `EXT-<TOOL>-OK` (`pass`); otherwise the parsed findings are kept, possibly alongside `EXT-<TOOL>-PARTIAL-REPORT` (`incomplete`).

Tests inject a `ScannerCommandRunner` so none of this needs a real binary. The runner is the only place that touches the filesystem, the environment or the network, and `network: true` is **metadata, not a sandbox**: external processes inherit the host environment. Only `luregate check --offline` (Core `offline: true`) refuses to probe or spawn them at all, and only an OS-level boundary such as the one described in [`offline-isolation.md`](offline-isolation.md) prevents a spawned tool from reaching the network.

### Built-in adapters

| Adapter | Command | Capabilities (`filesystem` / `network` / `env`) | Default timeout | Report file | Allowed exit codes | `usesMinSeverity` | Missing report | Empty exit `1` | `prepare` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `gitleaks` | `gitleaks` | `read` / `true` / `false` | 120 000 ms | `report.json` | `0`, `1` | no | `invalid-report` | `invalid-report` | — |
| `betterleaks` | `betterleaks` | `read` / `true` / `false` | 120 000 ms | `report.json` | `0`, `1` | no | `invalid-report` | `invalid-report` | Parses the probed major version (`0`, `1` or `2`) to select the command and reader; unrecognized output is `EXT-BETTERLEAKS-ERR` without a scan |
| `trivy` | `trivy` | `read` / `true` / `false` | 180 000 ms | `trivy.json` | `0`, `1` | yes | `execution-error-on-nonzero` | `execution-error` | — |
| `opengrep` | `opengrep` | `read` / `true` / `false` | 180 000 ms | `sast.json` | `0`, `1` | yes | `execution-error-on-nonzero` | `execution-error` | — |
| `semgrep` | `semgrep` | `read` / `true` / `false` | 180 000 ms | `sast.json` | `0`, `1` | yes | `execution-error-on-nonzero` | `execution-error` | — |
| `nuclei` | `nuclei` | `none` / `true` / `true` | 180 000 ms | `nuclei.jsonl` | `0` | yes | `invalid-report` | — | Resolves `targetUrl`, or `targetUrlEnv` from the environment snapshot; missing → `EXT-NUCLEI-NOURL` |

Default arguments, the pure parsers (`parseGitleaksJson`, `parseBetterleaksJson`, `parseTrivyJson`, `parseOpengrepJson`, `parseSemgrepJson`, `parseNucleiJsonl`, `parseScannerReport`, `parseScannerReportSafe`), the failure taxonomy and the redaction rules are specified in [`scanner-reports.md`](scanner-reports.md#explicit-failure-severity-and-redaction-rules). Configuration keys (`required`, `minSeverity`, `targetUrl`, `targetUrlEnv`, `extraArgs`, `timeoutMs`) are documented in [`configuration.md`](configuration.md#supported-modules-and-settings).

The real `trivy` definition, reformatted, shows the shape:

```ts
export const trivyScannerAdapter = defineExternalScannerAdapter({
  id: "trivy",
  kind: "external-scanner",
  mode: "sync",
  capabilities: { filesystem: "read", network: true, subprocess: true, env: false },
  defaultTimeoutMs: DEFAULT_SCANNER_TIMEOUT_MS,
  reportFileName: "trivy.json",
  allowedExitCodes: [0, 1],
  usesMinSeverity: true,
  missingReportPolicy: "execution-error-on-nonzero",
  emptyExitOnePolicy: "execution-error",
  emptyExitOneMessage: "trivy exited with code 1 without any blocking findings.",
  buildArgs({ config, outPath, targetDir }) {
    return ["fs", "--scanners", "vuln,misconfig", "--format", "json", "--output", outPath,
            ...(config.extraArgs ?? []), targetDir];
  },
  parseReport(rawReport, context) {
    return parseScannerReport("trivy", rawReport, { minSeverity: context.minSeverity });
  },
});
```

## Contract 3 · `ReporterAdapter` (public, pure)

[`packages/core/src/reporter.ts`](../packages/core/src/reporter.ts) is the one adapter contract exported from `@luregate/core` that a downstream package can implement without forking Core.

| Field | Rule |
| --- | --- |
| `id`, `format` | Lowercase slugs; duplicate IDs and duplicate formats are rejected by `createReporterRegistry` |
| `version` | Non-empty string owned by the adapter author (the built-ins use `"1.0.0"`) |
| `apiVersion` | Must be `1` |
| `kind` | Must be `"reporter"` |
| `contentType` | Non-empty string |
| `capabilities` | Must be exactly `filesystem: "none"`, `network: false`, `subprocess: false`; anything else throws |
| `render(report)` | Returns a string from a `Readonly<CheckReport>`; never touches the filesystem, the network, subprocesses or notification delivery |

`renderReport(report, format, registry = BUILTIN_REPORTER_REGISTRY)` looks a format up and throws for unknown formats. The built-in registry holds `json`, `markdown`, `sarif` and `terminal`. Writing a file, posting a webhook or commenting on a pull request belongs to the caller; the CLI is the only component that writes `--json-out`, `--markdown-out` and `--sarif-out` artifacts.

## Contract 4 · Offline report import (public, pure)

Importing a saved report is the lowest-trust integration path: no binary is probed, no process is spawned, no network is touched.

| Entry point | What it does |
| --- | --- |
| `importExternalReports({ projectName, targetDir, reports, coverageLimits? })` in [`import-report.ts`](../packages/core/src/import-report.ts) | Parses each `ExternalReportInput` (`tool`, `content`, `sourcePath?`, `minSeverity?`) with the pure parsers and aggregates the findings into one `CheckReport` |
| `importExternalReport(input)` | Convenience wrapper for a single report |
| `EXTERNAL_SCANNER_TOOLS`, `isExternalScannerTool` | The accepted `tool` values, derived from `SCANNER_REPORT_SPECS` |
| `luregate import` in [`packages/cli/src/import.ts`](../packages/cli/src/import.ts) | Reads files, renders and writes; see the help line below |

```sh
luregate import (--tool <tool> --input <file> | --from <tool>:<file>...) \
  [--min-severity critical|high|medium] [--project <name>] \
  [--json | --markdown | --sarif] [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>]
```

Rules that matter for integrators:

- An empty or whitespace-only file is **always** `EXT-<TOOL>-INVALID-REPORT` (`incomplete`), including for Nuclei, because an import has no exit code to confirm a clean empty scan. A clean report produces `EXT-<TOOL>-IMPORT-OK` (`pass`).
- Every finding and coverage limit states that the result was imported, not executed, and that scanner versions, flags, rule sets, scope and freshness were not verified.
- The CLI refuses symbolic links and non-regular files, caps input at 16 MiB (`MAX_IMPORT_REPORT_BYTES`), and exits `0`, `1` or `2` like `luregate check`. `luregate import --json` prints a pure `CheckReport` `0.1.0`; it does **not** carry the Agent JSON Contract `1.0` header that `luregate check --json` adds.
- Import accepts the six supported tools only. A generic SARIF importer is not implemented.

## Planned · Versioned external adapter protocol (not yet implemented)

The roadmap's exit test for this milestone is that *an independent adapter passes a published compatibility suite*, and the milestone calls for piloting a versioned protocol before committing to a public SDK. None of that exists yet. What exists is the design sketch in [adapter boundaries](architecture.md#adapter-boundaries) and [extension trust](architecture.md#extension-trust):

- An `AdapterManifest` with `id`, `version`, `apiVersion: 1`, a `kind` of `"check" | "scenario" | "reporter" | "notifier"` and a capability declaration.
- `CheckAdapter`, `ScenarioAdapter` and `NotifierAdapter` interfaces. Only the `ReporterAdapter` shape has been implemented, and the implemented version is stricter than the sketch: its capabilities are fixed to pure.
- Operator-installed executables talking over a versioned JSON protocol with bounded input, output, runtime and environment, validated against local schemas. Community code stays out of the production Decoy process; audited declarative scenarios are preferred.

Until a protocol and a compatibility suite are published, do not build against these names. The stable integration points are the ones described above and the [published JSON Schemas](json-schemas.md). Proposals for the protocol follow the [governance process](governance.md#proposals).

## Contribution requirements for an integration

The [roadmap's contribution expectations](../ROADMAP.md#contribution-expectations) apply to every integration, whether it is a native check, an external scanner adapter or a kit:

> Each integration should include a small fixture, expected success and failure results, required permissions, network behavior, supported versions and removal instructions. Keep default Core and Decoy runtime dependencies minimal. Isolate optional SDKs and storage drivers. Never require a hosted Luregate account for local checks or runtime operation.

| Requirement | What the contribution must contain | Where it goes in this repository |
| --- | --- | --- |
| Minimal fixture | Small, deterministic, offline-safe synthetic input and, for scanners, the matching report. Never real secrets, private hostnames, temp or home paths, or live URLs; use `lgt-sentinel-<tool>-*` / `lgt-compat-*` markers and RFC 2606 `.example.invalid` hosts | Synthetic scanner reports under [`packages/core/test-fixtures/scanners/<tool>/`](../packages/core/test-fixtures/scanners/); captures from pinned binaries under [`captured/<tool>/`](../packages/core/test-fixtures/scanners/captured/); repository-level fixtures under [`fixtures/`](../fixtures/) |
| Expected success and failure results | Tests for a clean run, a finding, and each failure mode the adapter can produce (missing binary, timeout, invalid report, partial report, empty exit `1`), asserting rule IDs and statuses, not only verdicts | [`scanner-reports.test.ts`](../packages/core/src/scanner-reports.test.ts) for parsers; [`scanner-runner.test.ts`](../packages/core/src/scanner-runner.test.ts) with an injected `ScannerCommandRunner`; [`scanner-report-compatibility.test.ts`](../packages/core/src/scanner-report-compatibility.test.ts) for captured output; [`check-registry.test.ts`](../packages/core/src/check-registry.test.ts) for native checks |
| Required permissions | An explicit capability declaration and a justification for each capability; `env: true` and `network: true` only when the tool cannot work without them; neither registry offers write access | `capabilities` in the adapter or check definition; the [module table](configuration.md#supported-modules-and-settings) |
| Network behavior | Which steps may use the network (probe, scan, update checks, telemetry, database downloads), how to suppress it with `extraArgs` or environment variables, and what happens under `luregate check --offline` | The `network` capability flag; the per-tool table in [scanner operations](scanner-operations.md#disconnected-and-air-gapped-operation); the [offline isolation](offline-isolation.md) suite |
| Supported versions | The exact version that was executed, its distribution and SHA-256, the capture command and exit codes. Compatibility with other versions must not be claimed | [Provenance and verified scanner versions](scanner-reports.md#provenance-and-verified-scanner-versions) and [capture provenance](scanner-reports.md#capture-provenance-parameters-and-exit-statuses); the [compatibility matrix](#compatibility-matrix) below |
| Removal instructions | How a user disables the integration in configuration, uninstalls managed files and verifies nothing is left behind | The kit's `README.md` (see [Clean Removal](../kits/bitbucket-pipelines/README.md#clean-removal) for the expected shape), [`kits/vibe-coding/UNINSTALL.md`](../kits/vibe-coding/UNINSTALL.md), and [clean removal](agent-guide.md#5-clean-removal-preserving-user-edits) |

Two additional rules come from the repository rather than from the roadmap text:

- **Fail closed.** A missing, timed-out, malformed or partial result is `skipped` (optional) or `incomplete` (required), never `pass`. The [verdict tests](../packages/core/src/verdicts.test.ts) and the [evidence wording tests](../packages/core/src/evidence-wording.test.ts) enforce that a static or imported result cannot claim a live read.
- **No new runtime dependency in Core, CLI or Decoy.** The workspace packages have zero runtime dependencies except the CLI's and the catalog's pinned `@luregate/*` workspace packages; `ajv`, `esbuild` and `typescript` are root devDependencies. An integration that needs an SDK belongs in an isolated optional package or behind a subprocess (see the [dependency policy](governance.md#dependency-policy)).

## Adding or bumping an external scanner

1. **One tool per change.** Bump or add a single adapter so a regression is attributable.
2. **Capture offline from a pinned release.** Download the official artifact, verify its SHA-256 against upstream checksums or package metadata, and run it inside `bwrap --unshare-net --clearenv` with an isolated `HOME`, `XDG_*` and `TMPDIR` on disposable synthetic files. Record the command, flags, `--version` output and exit codes.
3. **Sanitize.** Replace temp prefixes, zero identifiers and timestamps, keep the structure intact. Commit the captures under `captured/<tool>/`. Never commit a real repository or a secret.
4. **Implement or adjust the adapter and parser.** Keep parsing pure in [`scanner-reports.ts`](../packages/core/src/checks/scanner-reports.ts); keep argument selection in `prepare`/`buildArgs`. Never retry a scan with different arguments.
5. **Document.** Update the version, provenance and limitation tables in [`scanner-reports.md`](scanner-reports.md), the pinned-version table in [`scanner-operations.md`](scanner-operations.md#pinned-versions-and-verification-status), the [compatibility matrix](#external-scanners) and the [support level](support-levels.md#current-classification).
6. **Verify offline.**
   ```sh
   npm run build
   npm run typecheck
   node --test packages/core/dist/scanner-reports.test.js packages/core/dist/scanner-report-compatibility.test.js packages/core/dist/scanner-runner.test.js
   npm test
   ```
   Follow [Updating fixtures](scanner-reports.md#updating-fixtures) for the full checklist. Compiled tests resolve fixture paths through `import.meta.dirname` relative to `packages/core/dist/`.

## Compatibility matrix

Every row states what was verified, by whom and with which limits. "Not verified" means the maintainers have not exercised it in this repository; it does not mean the integration is known to fail. Only the versions listed were executed. Do not infer compatibility with other releases.

### Native checks and built-in surfaces

| Component | Level | Verified by | Limits |
| --- | --- | --- | --- |
| `secrets` native scan | Official | [24 labeled cases](accuracy.md#results-on-24-cases); [offline onboarding benchmark](onboarding-benchmark.md) (35 runs across five fixtures); agent E2E [fix-and-recheck](agent-guide.md#verified-workflow-coverage) | Pattern-based; can miss unfamiliar formats or files outside its scope; compiled bundles are not inspected |
| `rls` static SQL analysis | Official | 24 labeled cases; [invoice example](invoice-evidence.md) across three revisions; agent E2E `RLS-02` flow | Reads only (`SELECT`); a passing static check does not establish what a deployed database allows |
| `api-auth` HTTP status checks | Official | 24 labeled cases on a local HTTP example; blocked under `--offline` (`AUTH-00`) | `GET`/`HEAD` only; needs configured routes and fixture tokens; not run by the maintainers against a hosted staging |
| `generatePgTapSql` | Official | [Invoice evidence example](invoice-evidence.md) run on local PostgreSQL | Generates tests; Gate does not execute live database tests |
| Reporters `json`, `markdown`, `sarif`, `terminal` | Official | [Schema compatibility suite](json-schemas.md#running-compatibility-tests-offline) (`scripts/json-schemas.test.mjs`); CLI export tests | SARIF 2.1.0; upload to GitHub Code Scanning not validated |
| `luregate import`, `importExternalReport(s)` | Official | [`import-report.test.ts`](../packages/core/src/import-report.test.ts), [`import.test.ts`](../packages/cli/src/import.test.ts) | Six tools only; no generic SARIF import; `--json` is a pure `CheckReport` without the Agent JSON header |
| CLI exit codes `0`/`1`/`2`, Agent JSON Contract `1.0` | Official | [`agent-json.test.ts`](../packages/cli/src/agent-json.test.ts), [`agent-workflow.test.ts`](../packages/cli/src/agent-workflow.test.ts) on five fixtures | `doctor` and `config schema` have no `--json`; `import` is outside the contract |
| Configuration `0.1.0` and schemas `0.1.0` | Official | [`config.test.ts`](../packages/core/src/config.test.ts); schema suite | Configuration `1.0` supports inspection only (`validate`, `explain`, `migrate`, `schema`, `check --staged`); `luregate check` returns `CFG-01` on `1.0` |
| Git hooks (native, pre-commit, Husky, Lefthook) and assistant guidance | Official | [`hooks.test.ts`](../packages/cli/src/hooks.test.ts); agent E2E; [practical benchmark](practical-benchmark.md) for the native hook | See [Known limits](hooks.md#known-limits); the hook managers themselves are not executed by the suite |
| `luregate init` capability detection | Official | [`fixtures.test.mjs`](../fixtures/fixtures.test.mjs) over five fixtures; [`detection.test.ts`](../packages/core/src/detection.test.ts) | Local manifests only; ambiguous detections are reported, not enabled |
| Decoy engine, scenario catalog, `self-test`, `exercise`, canary minter | Official (single replica, in-memory state) | [`decoy.test.ts`](../packages/decoy/src/decoy.test.ts), [`reliability.test.ts`](../packages/decoy/src/reliability.test.ts), [`network.test.ts`](../packages/decoy/src/network.test.ts) | Multi-replica and shared storage not validated; notification retries, metrics, OpenTelemetry and Syslog pending |

### External scanners

All captures were produced offline from pinned official releases (14 sanitized captures from six releases) and are replayed deterministically by [`scanner-report-compatibility.test.ts`](../packages/core/src/scanner-report-compatibility.test.ts). Full provenance, SHA-256 digests and exact commands are in [scanner-reports.md](scanner-reports.md#capture-provenance-parameters-and-exit-statuses).

| Tool | Level | Verified version | Report format | What was verified | Not verified |
| --- | --- | --- | --- | --- | --- |
| `gitleaks` | Verified | `v8.30.1` | JSON array | Parser plus the **default** adapter arguments on an empty directory (`EXT-GITLEAKS-OK`); findings capture with `--config` on a benign marker file under `--no-git` | Git history, built-in ruleset detections, other versions |
| `betterleaks` (v2 path) | Verified | `v2.0.3` | `schema_version: "1"` envelope | Adapter `prepare` selecting the v2 command from the real `--version` output; `EXT-BETTERLEAKS-OK` on a clean file; redacted `fail` finding on a marker file | Git history, built-in rules, real partial scans, other versions |
| `betterleaks` (legacy `0.x`/`1.x` path) | Community | none executed | JSON array | Synthetic fixtures only (`v1.10.1` was **not** run) | Any real `0.x`/`1.x` binary |
| `trivy` | Verified (parser) | `v0.77.0` | JSON object | Parser on `--scanners misconfig` captures with custom Rego checks (`FAIL`, `PASS`); default arguments fail offline with exit `1` without a pre-seeded database | Default `--scanners vuln,misconfig` end to end; `Vulnerabilities[]`; `Results[].Secrets[]`; `EXCEPTION` status; other versions |
| `opengrep` | Verified (parser) | `v2.2.0` | JSON object | Parser on empty, findings and partial-error captures produced with an explicit `--config`; default arguments exit `2` offline | Default adapter run without `--config`; other versions |
| `semgrep` | Verified (parser) | `1.190.0` | JSON object | Parser on empty, findings and partial-error captures produced with `--config`, `--metrics=off`, `--disable-version-check`; default arguments exit `2` offline | Default adapter run without `--config`; authenticated features; other versions |
| `nuclei` | Verified (parser) | `v3.11.1` | JSON Lines | Parser on local `file`-protocol output and a 0-byte report | **The adapter's default HTTP staging mode was never run in this repository**; network result fields; default `-u <url> ... -etags dos,fuzz,intrusive` flags; other versions |

### Runtime, formats and CI kits

| Component | Level | Verified | Limits |
| --- | --- | --- | --- |
| Node.js `22` and `24` | Official | [CI matrix](../.github/workflows/ci.yml) on both; benchmarks recorded on `22.24.0` | `engines.node >= 22.0.0`; other majors untested |
| `@luregate/core`, `@luregate/cli`, `@luregate/decoy`, `@luregate/catalog` `0.1.0` | Official | Workspace build; kits pin `0.1.0` and reject other versions | Not published to public npm yet; kits require a provisioned binary |
| `CheckReport` `0.1.0`, `DecoyAlertPayload` `0.1.0`, configuration schemas | Official | Schema suite compiles them under strict Ajv offline | Additive fields allowed within a version; see the [compatibility policy](json-schemas.md#compatibility-policy) |
| GitHub Actions kit ([`kits/github-actions/`](../kits/github-actions/)) | Community | Generated from shared templates; `luregate-pr.yml` byte-identical to the `luregate init --apply` output, checked by `npm run check:workflows` | SARIF upload not validated; not used by this repository's own CI |
| GitLab CI kit ([`kits/gitlab-ci/`](../kits/gitlab-ci/)) | Community | Generated from shared templates, checked by `npm run check:workflows` | Security report ingestion not validated |
| Bitbucket Pipelines kit ([`kits/bitbucket-pipelines/`](../kits/bitbucket-pipelines/)) | Community | Static parity, `sh -n`, standalone [`node --test`](../kits/bitbucket-pipelines/bitbucket-kit.test.mjs) | Never executed on Bitbucket Cloud; not generated from the shared templates |
| Deployment kits: Caddy, systemd, Kubernetes, Helm ([`kits/`](../kits/)) | Community | Structural parity tests in [`kits/deploy-kits.test.mjs`](../kits/deploy-kits.test.mjs) (standalone, not in `npm test`); `systemd-analyze verify` | No live `caddy`, `kubectl` or `helm` validation; no deploy-and-remove run |
| Staging Docker kit ([`kits/staging-docker/`](../kits/staging-docker/)) | Community | Nginx and Traefik configurations parsed and replayed through a config-driven proxy in [`proxy-security.test.ts`](../packages/decoy/src/proxy-security.test.ts) (in `npm test`) | Real Nginx, Traefik and the Compose stack were not run by the maintainers |

## Removing or deprecating an adapter

Users can disable any scanner without a release: set `required: false` to tolerate a missing binary, remove the entry from `scanners[]`, or run `luregate check --offline`. Removing an adapter from a registry is a breaking change and follows the [deprecation policy](governance.md#deprecation-policy) and the removal conditions of its [support level](support-levels.md#level-definitions). User-facing removal steps for the kits live in each kit's `README.md`.
