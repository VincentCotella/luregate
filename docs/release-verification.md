# Release Evidence Manifest & Verification (`0.1.0`)

**Milestone 5 · Verify each release** · [Roadmap](../ROADMAP.md) · [Published JSON Schemas](json-schemas.md) · [Architecture](architecture.md)

This document describes the versioned `0.1.0` Release Evidence Manifest contract implemented in [`packages/core/src/release-evidence.ts`](../packages/core/src/release-evidence.ts) and published as a Draft 2020-12 JSON Schema in [`schemas/luregate.release-evidence.0.1.0.schema.json`](../schemas/luregate.release-evidence.0.1.0.schema.json).

The goal is to bind a specific application release, the redacted Luregate policy digest, the Gate `CheckReport` (`0.1.0`) digest, timestamped per-domain coverage, and optional Decoy runtime verification evidence into a deterministic artifact that can be verified **fail-closed** before or after release promotion.

## Manifest Format (`0.1.0`)

| Field | Required | Meaning |
| --- | --- | --- |
| `schemaVersion` | Yes | Manifest schema version (`"0.1.0"`). Distinct from `toolVersion` and `releaseVersion`. |
| `toolVersion` | Yes | Luregate version that generated the manifest (currently `"0.1.0"`). |
| `releaseVersion` | Yes | Target application release identifier bound to this evidence (for example `"1.4.2"`). |
| `commitSha` | No | Optional Git commit SHA (7 to 64 lowercase hexadecimal characters). |
| `projectName` | Yes | Project name copied from the build input or `CheckReport`. |
| `generatedAt` | Yes | RFC 3339 / ISO 8601 timestamp when the manifest was generated. |
| `reportGeneratedAt` | Yes | RFC 3339 / ISO 8601 timestamp copied from the bound Gate `CheckReport`. |
| `policyDigest` | Yes | Canonical `sha256:<64-hex>` digest of the redacted configuration/policy (`computePolicyDigest`). |
| `reportDigest` | Yes | Canonical `sha256:<64-hex>` digest of the bound `CheckReport` (`computeReportDigest`). |
| `overallStatus` | Yes | Gate verdict (`"pass"`, `"fail"`, or `"incomplete"`). |
| `summary` | Yes | Check counters copied from `CheckReport.summary` (`totalChecks`, `passed`, `failed`, `incomplete`, `skipped`). |
| `coverage` | Yes | Timestamped per-domain coverage across all six security domains. |
| `decoy` | No | Optional Decoy deployment, scenario, and notification verification evidence. |
| `signature` | No | Optional local shared-key HMAC-SHA256 integrity signature (`scope: "local-shared-key"`). |

### Example Manifest

```json
{
  "$schema": "https://luregate.dev/schemas/luregate.release-evidence.0.1.0.schema.json",
  "schemaVersion": "0.1.0",
  "toolVersion": "0.1.0",
  "releaseVersion": "1.4.2",
  "commitSha": "f38ef9d",
  "projectName": "billing-app",
  "generatedAt": "2026-12-20T12:00:00.000Z",
  "reportGeneratedAt": "2026-12-20T12:00:00.000Z",
  "policyDigest": "sha256:...",
  "reportDigest": "sha256:...",
  "overallStatus": "pass",
  "summary": {
    "totalChecks": 4,
    "passed": 4,
    "failed": 0,
    "incomplete": 0,
    "skipped": 0
  },
  "coverage": [
    { "domain": "secret-scan", "status": "verified", "checkedAt": "2026-12-20T12:00:00.000Z" },
    { "domain": "static-sql", "status": "verified", "checkedAt": "2026-12-20T12:00:00.000Z" },
    {
      "domain": "live-database",
      "status": "not-run",
      "checkedAt": null,
      "detail": "Static SQL analysis does not execute live database tests."
    },
    { "domain": "http-status", "status": "verified", "checkedAt": "2026-12-20T12:00:00.000Z" },
    {
      "domain": "external-scanner",
      "status": "verified",
      "checkedAt": "2026-12-20T12:00:00.000Z",
      "tools": ["trivy"]
    },
    {
      "domain": "decoy-runtime",
      "status": "verified",
      "checkedAt": "2026-12-20T12:00:00.000Z",
      "detail": "Verified 2 deployed scenario(s) and operational notification receipt."
    }
  ],
  "decoy": {
    "enabled": true,
    "environment": "staging",
    "deployedReleaseVersion": "1.4.2",
    "deployedScenarios": ["archived-export", "mcp-ghost-tool"],
    "requiredScenarios": ["archived-export", "mcp-ghost-tool"],
    "notificationChannelVerified": true,
    "notificationDestinationReachable": true,
    "notificationChannelType": "operational",
    "selfTestExecuted": true,
    "notificationDestinationLabel": "ops-slack-primary",
    "verifiedAt": "2026-12-20T12:00:00.000Z"
  }
}
```

**Policy digest compatibility.** The policy digest now includes the secret scanner's `enabled`, `scanPaths` and `ignorePaths` settings. Earlier builds masked the entire `secrets` module. For configurations with that module, review the intended settings, recompute the expected digest from the trusted configuration, rerun Gate and regenerate the manifest. Avoid copying a digest from an unverified manifest.

## Release, Policy, and Report Digest Binding

- **Canonical JSON (`canonicalizeJson`)**: Object keys are recursively sorted by UTF-16 code point order (`compareCodePoint`), `undefined` object properties are omitted, and insignificant whitespace is removed. Two equivalent policies or reports serialized with different key orders always produce the same SHA-256 digest.
- **Redacted Policy Digest (`computePolicyDigest`)**: Before hashing, sensitive fields (`aliceToken`, `bobToken`, `password`, `secret`, `token`, `apiKey`, `privateKey`, webhook URLs, embedded URL userinfo, and sensitive query parameters) are replaced with `[REDACTED]` / `[REDACTED_WEBHOOK_URL]` while environment variable *names* (`*Env`, `*_env`) remain intact. Rotating an inline credential does not leak raw secret material into the hash, whereas any real policy change (tables, owner columns, scanner severity thresholds, required scenarios) changes `policyDigest`.
- **Report Digest (`computeReportDigest`)**: Computes the canonical SHA-256 over a `CheckReport` `0.1.0` payload. Any modification to findings, statuses, counts, or coverage invalidates `reportDigest`.
- **Zero Secret & Webhook URL Leakage**: Neither the manifest nor verification diagnostics may contain plaintext secrets, credentials, or webhook URLs. `decoy.notificationDestinationLabel` only accepts symbolic identifiers (such as `"ops-slack-primary"`) and rejects HTTP(S) URLs. If an untrusted manifest contains a secret pattern or webhook URL, `verifyReleaseEvidence` fails closed with `MANIFEST_SECRET_LEAK` without echoing the leaked value.

## Timestamped Coverage per Domain

Every manifest publishes an explicit entry for all six security domains in deterministic order:

| Domain | Source | Notes |
| --- | --- | --- |
| `secret-scan` | Gate native secret check | `checkedAt` comes from `report.generatedAt` when executed. |
| `static-sql` | Gate static SQL / RLS migration check | Inspects SQL migration text only; never implies live database queries. |
| `live-database` | Explicit override (e.g., pgTAP runner) | Remains `"not-run"` with `checkedAt: null` unless external live-DB evidence is explicitly attached. |
| `http-status` | Gate HTTP API authorization checks | Reflects executed status-code probes (`verified`, `failed`, `incomplete`, or `not-run`). |
| `external-scanner` | Gate external scanner adapters | Records `tools` (sorted) alongside the aggregated status and timestamp. |
| `decoy-runtime` | `decoy` runtime verification block | `"not-run"` when Decoy is absent/disabled; `"verified"` only when release, scenarios, reachability, and operational receipt all pass. |

A domain with `status: "verified"` must carry a valid RFC 3339 `checkedAt` timestamp (both the JSON Schema and `verifyReleaseEvidence` reject `status: "verified"` with `checkedAt: null`).

## Decoy Deployment & Notification Comparison

Decoy remains optional for Gate-only deployments. When `expectations.requireDecoy` is `true` or `manifest.decoy.enabled` is `true`, `verifyReleaseEvidence` enforces all of the following fail-closed checks:

1. **Strict release parity**: `decoy.deployedReleaseVersion` must equal both `expectations.expectedReleaseVersion` and `manifest.releaseVersion` (`DECOY_RELEASE_MISMATCH`).
2. **Complete required scenario coverage**: Every scenario declared in `manifest.decoy.requiredScenarios` and `expectations.requiredDecoyScenarios` must be present in `decoy.deployedScenarios` (`DECOY_SCENARIO_MISSING`). An enabled Decoy deployment with zero deployed scenarios fails closed (`DECOY_NO_SCENARIOS_DEPLOYED`).
3. **Notification destination reachability**: `decoy.notificationDestinationReachable` must be `true` (`DECOY_NOTIFICATION_UNREACHABLE`).
4. **Independent notification receipt vs. `self_test`**. The [test webhook verifier](test-receipt.md) checks two separately captured records. Its result applies only to the test channel.
   - Creating a decoy alert event does not prove delivery. `decoy.notificationChannelVerified` must be `true` (`DECOY_NOTIFICATION_UNVERIFIED`).
   - When operational channel verification is required (default), `notificationChannelType: "self_test"` never satisfies the operational channel check (`DECOY_SELF_TEST_ONLY`).
5. **Freshness**: `decoy.verifiedAt` must be within `maxAgeMs` of the injected clock `now` and not in the future (`DECOY_VERIFICATION_STALE`, `DECOY_TIMESTAMP_IN_FUTURE`).

## Fail-Closed Verification Rules

`verifyReleaseEvidence(manifest, expectations)` returns `{ verdict, verified, checks, diagnostics, ageMs, evaluatedAt }`, where `verified` is `true` **if and only if** `verdict === "verified"` and there are zero error diagnostics:

- `overallStatus === "incomplete"` never returns `verified` (`verdict: "incomplete"`, `GATE_STATUS_INCOMPLETE`).
- `overallStatus === "fail"` returns `verdict: "failed"` (`GATE_STATUS_FAILED`).
- **Stale release detection (`maxAgeMs` + injected `now`)**: `ageMs = now - timestamp`. Ages strictly greater than `maxAgeMs` (`ageMs > maxAgeMs`) fail closed as stale across `generatedAt`, `reportGeneratedAt`, `decoy.verifiedAt`, and every domain listed in `requiredCoverageDomains`. Timestamps in the future beyond `maxFutureSkewMs` (default `0`) also fail closed.
- Missing policy expectation (`expectedPolicyDigest` / `expectedPolicyConfig`) fails closed (`POLICY_DIGEST_EXPECTATION_MISSING`).

## Optional Local HMAC-SHA256 Signature (Trust Boundary)

`signReleaseEvidenceManifest`, `createReleaseEvidenceSignature`, and `verifyReleaseEvidenceSignature` provide an optional **local** HMAC-SHA256 integrity primitive (embedded in `manifest.signature` or passed as `expectations.hmac.detachedSignature`) verified with `crypto.timingSafeEqual` over the canonical unsigned payload using a versioned domain separator (`luregate-release-evidence:v0.1.0\n`).

> [!IMPORTANT]
> **Local primitive only — not a substitute for Sigstore/Cosign.**
> HMAC-SHA256 relies on a shared secret key (`scope: "local-shared-key"`). Any party holding the verification key can also forge a manifest. It does not provide asymmetric non-repudiation, OIDC workload identity, hardware-backed KMS signing, or a public transparency log (Rekor).

## Local CI Verification & Summary Helper

[`scripts/release-evidence-ci.mjs`](../scripts/release-evidence-ci.mjs) is an offline, zero-network helper wrapping `verifyReleaseEvidence` from `packages/core/dist/release-evidence.js` for CI step summaries and fail-closed release checks:

```bash
# Render a Markdown summary (header, timestamped 6-domain coverage table, optional Decoy parity)
node scripts/release-evidence-ci.mjs summary \
  --manifest artifacts/release-evidence.json \
  --out-md artifacts/release-summary.md \
  --step-summary "$GITHUB_STEP_SUMMARY"

# Verify freshness, release match, Decoy scenarios, notification destination/receipt, and secret hygiene
node scripts/release-evidence-ci.mjs verify \
  --manifest artifacts/release-evidence.json \
  --expected-release 1.4.2 \
  --required-scenario archived-export \
  --require-decoy \
  --max-age-seconds 3600 \
  --now 2026-12-20T12:15:00.000Z \
  --summary-out artifacts/release-verify.md \
  --json
```

Behavior and limits:

- **Exit codes**: `0` on valid summary or verified release, `1` on verification failure / secret leak / invalid manifest shape, `2` on CLI usage error, symlink/non-regular file, oversized file (>10 MiB), I/O error, or invalid JSON.
- **Policy digest pinning**: Optional `--expected-policy-digest <sha256:...>` pins the policy digest; when omitted in `verify`, the helper marks the binding as `unpinned (manifest self-reported)` in both JSON and Markdown outputs.
- **Safe handling**: Rejects symlinks and non-regular files for both input and output paths (`O_NOFOLLOW` + `fstat`), escapes Markdown table cells (`|`, backticks, newlines, `<`, `>`), and never echoes secrets, webhook URLs, or raw JSON parser errors.
- **Scope**: Local verification helper only. Live CI attestation/publication, immutable artifact storage, and external asymmetric signing (Sigstore/Cosign/SLSA) remain pending.

## Remaining CI/CD Integration Work

The pure core library and `0.1.0` schema are ready for offline unit and pipeline integration, while the following real-world CI/CD pieces remain to be wired in future work:

1. **CLI and workflow wiring**: Expose manifest emission and verification commands in `@luregate/cli` and wire them into the GitHub Actions, GitLab CI, and Bitbucket Pipelines templates (`kits/`).
2. **Trusted artifact storage & immutability**: Store release manifests alongside built container digests or release artifacts in an immutable artifact store or OCI registry (for example as OCI referrers).
3. **Asymmetric / keyless attestations (Sigstore / Cosign / SLSA)**: Wrap or sign the canonical `0.1.0` manifest inside an in-toto / SLSA provenance statement signed with keyless Sigstore/Cosign (OIDC + Fulcio + Rekor) or organization KMS keys, rather than relying on shared-key HMAC in production pipelines.
4. **Independent Decoy receipt verification probe**: Connect the `decoy` manifest block to an out-of-band verification mechanism that confirms receipt on the operational notification destination independently of Decoy event creation.
5. **Live database & human-review linkage**: Attach real pgTAP execution outputs to the `live-database` domain entry and link qualified Decoy incidents to regression tests as tracked in Milestone 5 of [`ROADMAP.md`](../ROADMAP.md).
