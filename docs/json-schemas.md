# Published JSON Schemas (Draft 2020-12)

**Milestone 2 · Versioned contracts** · [Configuration](configuration.md) · [Agent JSON Contract](agent-json.md) · [Architecture](architecture.md)

Luregate publishes local, versioned Draft 2020-12 JSON Schemas under [`schemas/`](../schemas/) for configuration files, read-only `AccessRule` contracts, Core check reports, Decoy runtime alert events, and release evidence manifests. All schemas are designed for strictly offline validation without remote `$id` resolution or runtime dependencies.

## Published Files

| File | Logical `$id` | Draft | Scope & Version |
| --- | --- | --- | --- |
| [`schemas/luregate.config.schema.json`](../schemas/luregate.config.schema.json) | `https://luregate.dev/schemas/luregate.config.schema.json` | 2020-12 | Combined configuration schema accepting `0.1.0` or progressive `1.0` (`luregate config schema --version all`) |
| [`schemas/luregate.config.0.1.0.schema.json`](../schemas/luregate.config.0.1.0.schema.json) | `https://luregate.dev/schemas/luregate.config.0.1.0.schema.json` | 2020-12 | Configuration files with `schemaVersion: "0.1.0"` (`luregate config schema --version 0.1.0`) |
| [`schemas/luregate.config.1.0.schema.json`](../schemas/luregate.config.1.0.schema.json) | `https://luregate.dev/schemas/luregate.config.1.0.schema.json` | 2020-12 | Progressive configuration files with `schemaVersion: "1.0"` (`luregate config schema --version 1.0`) |
| [`schemas/luregate.access-rule.0.1.0.schema.json`](../schemas/luregate.access-rule.0.1.0.schema.json) | `https://luregate.dev/schemas/luregate.access-rule.0.1.0.schema.json` | 2020-12 | Read-only `AccessRule` `0.1.0` documents (`draft` previews and explicitly human-`approved` rules) aligned with `packages/core/src/access-rule.ts` |
| [`schemas/luregate.check-report.0.1.0.schema.json`](../schemas/luregate.check-report.0.1.0.schema.json) | `https://luregate.dev/schemas/luregate.check-report.0.1.0.schema.json` | 2020-12 | Core `CheckReport` `0.1.0`, `StagedCheckReport` extensions, and successful CLI `check --json` / `hooks run --json` / `--json-out` outputs with Agent JSON Contract `1.0` headers |
| [`schemas/luregate.decoy-alert.0.1.0.schema.json`](../schemas/luregate.decoy-alert.0.1.0.schema.json) | `https://luregate.dev/schemas/luregate.decoy-alert.0.1.0.schema.json` | 2020-12 | Runtime `DecoyAlertPayload` `0.1.0` events emitted by `@luregate/decoy` (`to_qualify`, `self_test`, `exercise`) |
| [`schemas/luregate.release-evidence.0.1.0.schema.json`](../schemas/luregate.release-evidence.0.1.0.schema.json) | `https://luregate.dev/schemas/luregate.release-evidence.0.1.0.schema.json` | 2020-12 | Release Evidence Manifest `0.1.0` emitted by `buildReleaseEvidenceManifest` and `luregate release attest` (`--out` and `--json`) |

The `$id` values are stable logical identifiers only. Consumers must load schema files from disk and never perform network lookups against `luregate.dev`.

## Version Fields and Disambiguation

Luregate artifacts carry distinct version fields with separate lifecycles. Do not conflate them:

| Artifact | Field | Meaning | Current Value(s) |
| --- | --- | --- | --- |
| Configuration | `schemaVersion` | Configuration format version | `"0.1.0"` or `"1.0"` |
| Access rule | `schemaVersion` | `AccessRule` domain schema version (`draft` and `approved`) | `"0.1.0"` |
| Check report | `schemaVersion` | `CheckReport` domain schema version | `"0.1.0"` |
| Check report | `toolVersion` | Luregate release that emitted the report (independent of `schemaVersion`) | Non-empty string (currently `"0.1.0"`) |
| CLI `--json` check output | `contractVersion` | Agent JSON CLI envelope header version (coexists with `schemaVersion: "0.1.0"`) | `"1.0"` |
| Decoy alert event | `schemaVersion` | `DecoyAlertPayload` event schema version | `"0.1.0"` |
| Decoy alert event | `releaseVersion` | Deployed application/decoy release identifier (independent of `schemaVersion`) | Non-empty string (e.g. `"1.4.2"`) |
| Decoy scenario template (separate) | `schemaVersion` | Scenario catalog template version (not an alert payload) | `"0.2.0"` |
| Release evidence manifest | `schemaVersion` | Release Evidence Manifest domain schema version | `"0.1.0"` |
| Release evidence manifest | `toolVersion` | Luregate release that emitted the manifest | Non-empty string (currently `"0.1.0"`) |
| Release evidence manifest | `releaseVersion` | Target application release bound to the evidence | Non-empty string (e.g. `"1.4.2"`) |

## Offline Usage

### Editor and IDE Configuration Validation

Reference the local schema path in `luregate.config.json`:

```json
{
  "$schema": "./schemas/luregate.config.schema.json",
  "schemaVersion": "0.1.0",
  "projectName": "my-app"
}
```

You can also print the configuration schemas offline from the CLI:

```bash
luregate config schema --version all
luregate config schema --version 0.1.0
luregate config schema --version 1.0
```

### Programmatic Validation with Ajv (Draft 2020-12, Offline)

In this repository, `ajv` (`8.20.0`) is installed strictly as a root `devDependency` for schema validation tests; all workspace runtime packages remain zero-dependency.

```js
import { readFileSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020.js";

// Report, AccessRule, and event schemas compile under full Ajv strict mode:
const strictAjv = new Ajv2020({ strict: true, allErrors: true });
const validateAccessRuleSchema = strictAjv.compile(
  JSON.parse(readFileSync("schemas/luregate.access-rule.0.1.0.schema.json", "utf8")),
);
const validateReport = strictAjv.compile(
  JSON.parse(readFileSync("schemas/luregate.check-report.0.1.0.schema.json", "utf8")),
);
const validateAlert = strictAjv.compile(
  JSON.parse(readFileSync("schemas/luregate.decoy-alert.0.1.0.schema.json", "utf8")),
);
const validateReleaseEvidence = strictAjv.compile(
  JSON.parse(readFileSync("schemas/luregate.release-evidence.0.1.0.schema.json", "utf8")),
);

// Config schemas use Draft 2020-12 `then: { required: ["migrationsDir"] }` referencing
// a sibling property in ConfigV010; disable Ajv's non-standard `strictRequired` check:
const configAjv = new Ajv2020({ strict: true, strictRequired: false, allErrors: true });
const validateConfig = configAjv.compile(
  JSON.parse(readFileSync("schemas/luregate.config.schema.json", "utf8")),
);
```

### Running Compatibility Tests Offline

```bash
npm run build
node --test scripts/json-schemas.test.mjs
# Or as part of the full offline test suite:
npm test
```

The compatibility suite (`scripts/json-schemas.test.mjs`) validates positive and negative synthetic payloads, historical `0.1.0` exemplars, version mismatches, missing/mistyped fields, and live offline outputs from `@luregate/core`, `@luregate/decoy`, and `@luregate/cli` without network calls, external scanners, or background services.

## Compatibility Policy

### Configuration (`0.1.0` and `1.0`)

- **Strict allowlist (`additionalProperties: false`)**: Configuration schemas reject unknown keys so misspelled or unsupported user settings fail fast.
- **Explicit `schemaVersion` in schemas vs. legacy reader compatibility**:
  - `schemas/luregate.config*.schema.json` and `validateConfigObject` / `luregate config validate` require an explicit `schemaVersion` (`"0.1.0"` or `"1.0"`).
  - For backwards compatibility with pre-version `0.1.0` files, the legacy `0.1.0` runtime readers (`loadConfig`, `runChecks`, `runChecksAsync`, and `runStagedChecks`) still accept an omitted `schemaVersion` and normalize it to `"0.1.0"` in memory. The normalized configuration conforms to `luregate.config.0.1.0.schema.json`.
- **Inline credentials**: `apiAuth.aliceToken` and `apiAuth.bobToken` remain accepted (deprecated) in `0.1.0` and are rejected by `1.0`.
- **Lockstep with Core**: The checked-in configuration schemas match `formatConfigJsonSchema("all" | "0.1.0" | "1.0")` byte for byte.

### AccessRule (`0.1.0`)

- **Strict allowlist (`additionalProperties: false`, no `$schema`)**: Every object level enforces an exact allowlist matching `packages/core/src/access-rule.ts`. Do **not** add a `$schema` property to an `AccessRule` file, because `validateAccessRule` rejects unknown top-level keys (and flags sensitive names with `ACCESS-RULE-SECRET-FORBIDDEN`).
- **Two mutually exclusive states (`oneOf`)**:
  - `draft`: Allows `null` for `resource.*`, `api.method`, `api.path`, and `api.collectionKey`, and allows empty arrays for `api.allowedFields`, `identities`, `records`, and `expectations` (matching partial and full outputs from `previewAccessRule`). Requires `approval: null` and between 1 and 6 unique `pendingConfirmations` sections.
  - `approved`: Requires non-null `resource.*`, `api.method: "GET"`, `api.path`, `api.collectionKey`, non-empty `api.allowedFields`, `identities` containing at least one `authenticated` identity, non-empty `records`, `expectations` containing at least one HTTP `200` entry with non-empty `database.expectedRowIds` and `api.expectedRowIds`, `pendingConfirmations: []`, and `approval` with `status: "approved"`, `confirmationSource: "explicit-human"`, a non-blank `confirmedBy`, an RFC 3339 `confirmedAt` timestamp, and all 6 unique `confirmedSections`.
- **Read-only and non-derived invariants**: Enforces `operation: "read"`, `api.method` restricted to `"GET"` (or `null` on `draft`), `source.derivedFromPolicyOrResponse: false`, and empty `expectedRowIds` in both `database` and `api` whenever `api.expectedStatus` is `401`, `403`, or `404`.
- **Reference fixture**: `examples/demo-invoices/access-rule.json` validates against both the schema and `validateApprovedAccessRule`. See [Access Rule Contract](access-rule.md) for the contract overview.

### CheckReport (`0.1.0`)

- **Additive compatibility**: Report, summary, finding, coverage, staged, and diagnostic objects omit `additionalProperties: false`, allowing backward-compatible additive fields within `0.1.0` while strictly enforcing all known property types, enums, and required fields.
- **Historical `0.1.0` exemplars**: `coverage` on `CheckReport` and `evidenceKind` / `needsConfiguration` / `sourceTool` / `file` / `line` / `assistantPrompt` on `Finding` remain optional so saved `0.1.0` reports emitted before coverage tracking continue to validate.
- **Staged extension**: `StagedCheckReport` payloads emitted by `runStagedChecks`, `luregate check --staged`, and `luregate hooks run` include the `staged` block (`repoRoot: string | null`, `offline: true`, `projectCodeExecuted: false`, `stats`).
- **CLI Agent JSON Contract `1.0`**: Successful `luregate check --json`, `luregate check --staged --json`, `luregate hooks run --json`, and `--json-out` payloads merge the five contract fields (`contractVersion: "1.0"`, `command`, `outcome`, `exitCode`, `diagnostics`) into the `CheckReport` root. The schema enforces all-or-nothing presence via `dependentRequired` and validates `(outcome, exitCode, overallStatus)` consistency (including `outcome: "error"` with `exitCode: 2` and `overallStatus: "pass"` when a side-car export write fails after a passing check).
- **CLI errors excluded**: CLI usage or runtime error envelopes (`AgentJsonErrorEnvelope`, e.g. `CLI_USAGE_ERROR` from `luregate check --json --unknown-flag`) and non-report CLI payloads (`luregate init --json`, `luregate config validate --json`) are not `CheckReport` documents and are intentionally rejected by `luregate.check-report.0.1.0.schema.json`.

### DecoyAlertPayload (`0.1.0`)

- **Additive compatibility**: Root alert objects and `timeline[]` entries allow additive fields. `timeline[].stage` enumerates all 14 built-in `DecoyStage` values while accepting custom non-empty stage identifiers (`DecoyStage = ... | (string & {})`).
- **Three alert statuses**: Explicitly supports `"to_qualify"` (operational), `"self_test"` (CI verification), and `"exercise"` (manual operational drill).
- **Historical/minimal payloads**: Optional enrichment fields (`pack`, `engine`, `intentSignal`, `actorHint`, `artifactId`) may be omitted, and `actionChecklist` may be empty (`[]`).
- **Webhook payloads**: Validates raw `DecoyAlertPayload` JSON (including `formatWebhookBody(..., "json")`). Slack Block Kit and Discord embed wrappers are transport-specific formats and do not conform to this schema.

### ReleaseEvidenceManifest (`0.1.0`)

- **Additive compatibility**: Root, coverage, decoy, and signature objects allow additive properties within `0.1.0` while strictly enforcing required fields, digest formats (`sha256:<64-lowercase-hex>`), commit SHA format, timestamps, enums, and `status: "verified"` requiring a non-null `checkedAt`.
- **CLI outputs**: `luregate release attest --json` merges Agent JSON Contract `1.0` fields (`contractVersion: "1.0"`, `command: "release attest"`, `outcome`, `exitCode`, `diagnostics`) with the manifest root and validates against this schema. When `--out <path>` is explicitly provided, it writes the raw `ReleaseEvidenceManifest` JSON (without envelope fields) for direct verification with `luregate release verify --manifest <out>` (including local HMAC-SHA256 verification).
- **Excluded CLI payloads**: `luregate release verify --json` verification results and CLI error envelopes (`AgentJsonErrorEnvelope`) are not manifests and are intentionally rejected by `luregate.release-evidence.0.1.0.schema.json`.
- **Local HMAC-SHA256 trust boundary**: The optional `signature` object strictly requires `algorithm: "hmac-sha256"` and `scope: "local-shared-key"` to distinguish local shared-key integrity checks from asymmetric/keyless attestations such as Sigstore/Cosign. See [Release Verification](release-verification.md) for full details.

## Limitations

- **Semantic invariants beyond JSON Schema**: Draft 2020-12 structural validation does not enforce arithmetic sums (`summary.totalChecks === passed + failed + incomplete + skipped`), monotonic chronological order of `timeline[].timestamp`, or cross-layer progressive configuration rules (such as duplicate normalized root paths or offline profile network conflicts). Use `luregate config validate` (`validateConfigFile` / `validateConfigObject`) for full semantic configuration validation.
- **`AccessRule` runtime-only invariants**: The following constraints from `packages/core/src/access-rule.ts` are **not** fully expressible in standard Draft 2020-12 JSON Schema and remain enforced exclusively by `validateAccessRule` / `validateApprovedAccessRule`:
  - `resource.ownerColumn` must differ from `resource.idColumn` (case-insensitive).
  - `api.allowedFields` and `api.protectedFields` must be disjoint.
  - Uniqueness of `identities[].id` and `expectations[].identityId` across array entries.
  - Case-insensitive uniqueness of UUIDs in `identities[].userId`, `records[].id`, `database.expectedRowIds`, and `api.expectedRowIds` (`uniqueItems: true` is case-sensitive).
  - Cross-collection referential integrity: `records[].ownerIdentityId` must reference an existing `authenticated` identity; `expectations[].identityId` must reference a declared identity; on `approved` rules, every declared identity must have an expectation; every UUID in `expectedRowIds` must match a declared `records[].id` (case-insensitive).
  - Cross-layer set equality: for HTTP `200`, `database.expectedRowIds` and `api.expectedRowIds` must contain the same set of UUIDs (case-insensitive).
  - Owner positive read control ownership: the schema enforces via `contains` that an `approved` rule includes at least one HTTP `200` expectation with non-empty `database.expectedRowIds` and `api.expectedRowIds`, but only the runtime validator verifies that this expectation belongs to an `authenticated` identity and includes a record owned by that same identity.
  - Calendar date validity for `approval.confirmedAt` (impossible dates such as `2026-02-30T00:00:00Z` pass the regex).
  - Semantic error classification and redaction: the schema rejects all unknown keys generically, whereas `validateAccessRule` classifies sensitive field names with `ACCESS-RULE-SECRET-FORBIDDEN`, emits specific codes (`ACCESS-RULE-WRITE-NOT-ALLOWED`, `ACCESS-RULE-AUTO-APPROVAL-FORBIDDEN`, `ACCESS-RULE-DERIVED-EXPECTATION-FORBIDDEN`, `ACCESS-RULE-NOT-APPROVED`, etc.), and redacts diagnostic messages.
- **Timestamp validation**: `generatedAt`, `approval.confirmedAt`, and `timeline[].timestamp` are validated offline using RFC 3339 / ISO 8601 regex patterns (avoiding external format plugins). Non-existent calendar dates matching the syntax (for example `2026-02-30T00:00:00Z`) are not rejected by the regex alone.
- **Ajv `strictRequired` note for config schemas**: `luregate.config*.schema.json` uses a valid Draft 2020-12 conditional (`then: { required: ["migrationsDir"] }`) whose property is declared in the parent `ConfigV010` schema. Ajv's non-standard `strictRequired: true` option flags this unless `strictRequired: false` is set.
- **Line numbers**: `Finding.line` and `AgentDiagnostic.line` require positive 1-based integers (`>= 1`).
- **Out-of-scope payloads**: Other CLI JSON envelopes (`init --json`, `hooks status|install|uninstall --json`, `config validate|explain|migrate --json`, `AgentJsonErrorEnvelope`), Decoy catalog templates (`0.2.0`), and SARIF `2.1.0` reports are outside this `0.1.0` schema set.
