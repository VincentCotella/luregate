# Access-trials offline aggregator (Milestone 1b preparation)

**[Roadmap](../ROADMAP.md#validate-on-real-repositories-without-external-participants)** · [Comparative benchmark](comparison-benchmark.md) · [Field pilot](field-pilot.md)

> **Status & honest disclosure:** This document specifies the offline aggregator for **Milestone 1b read-access trial preparation only** (`scripts/access-trials.mjs`). **No real repository trial data is published, bundled, or implied here.** All tests in `scripts/access-trials.test.mjs` are strictly synthetic. Self-run results measure technical feasibility only—never external developer adoption.

## Purpose

The aggregator validates and summarizes read-only trial results for the [Validate on real repositories without external participants](../ROADMAP.md#validate-on-real-repositories-without-external-participants) plan. It performs **no network calls**, **no subprocess execution**, and **no downloads**, and it reuses existing repository helpers:

- `summarizeNumeric` and `sanitizeComparisonReport` from [`scripts/benchmark-comparison.mjs`](../scripts/benchmark-comparison.mjs)
- `TARGET_MAX_ELAPSED_SECONDS` (`300`), `TARGET_REQUIRED_MET` (`4`), and `TARGET_REQUIRED_SAMPLE` (`5`) from [`scripts/field-pilot-summary.mjs`](../scripts/field-pilot-summary.mjs)
- `parseStrictTimestamp` from [`scripts/verify-test-receipt.mjs`](../scripts/verify-test-receipt.mjs)

## Two separate JSON inputs

Runs cannot define or alter their own expected outcomes. The aggregator requires two separate files:

1. **Expected corpus (`--corpus <path>`)** — fixed beforehand, containing only anonymized labels and independent expected outcomes (`schemaVersion: "1.0.0"`, `corpusId`, `apps[]` with `appLabel`, `ownershipModel`, and `tasks[]` with `taskLabel`, `caseKind`, `layer`, `expectedVerdict`).
   - `caseKind: "clean"` requires `expectedVerdict: "pass"`.
   - `caseKind: "seeded-regression"` requires `expectedVerdict: "fail"`.
   - Duplicate `appLabel`, duplicate `taskLabel`, and unknown fields are rejected.
2. **Trial runs (`--runs <path>`)** — anonymized observations bound to the pinned corpus by both `corpusId` and canonical `corpusSha256` (`schemaVersion: "1.0.0"`, `recordedAt` RFC 3339 with timezone, `selfRunOnly: true`, `cohort: "scripted" | "agent"`, `agentMeta`, `environment`, `toolArms`, `appSetups[]`, `trials[]`).
   - `cohort: "scripted"` requires `agentMeta: null`.
   - `cohort: "agent"` requires `agentMeta: { modelLabel, promptHash }` (64-hex SHA-256; no raw prompts).
   - Ground-truth fields (`caseKind`, `expectedVerdict`) and unknown fields are rejected inside run records; unexpected field names are never echoed in error output.
   - Contradictory records are rejected: an `observed` trial cannot set both `staticOnly: true` and `verifiedAccessLayer: true`, cannot be recorded as `observed` when its `(appLabel, arm)` `appSetup` is `incomplete`, `unsupported`, or `error`, and timing sums must be finite.
   - All identifier fields must match `^[a-z0-9][a-z0-9._-]{0,63}$` and pass `sanitizeComparisonReport` unchanged.

## Status taxonomy

For every expected `(appLabel, arm)` setup and `(taskLabel, arm)` task across `["luregate", "direct", "combined"]`, the aggregator distinguishes:

| Status | Meaning |
| --- | --- |
| `observed` / `verified` | Completed observation with a verified read-access layer (`staticOnly: false`). |
| `incomplete` | Run started but did not produce a usable access verdict. Static-only or unverified access-layer observations are **downgraded to `incomplete`** and excluded from verified accuracy, fix-time, and setup metrics. |
| `unsupported` | Arm does not support the task or app stack. Kept separate from false passes and missed regressions. |
| `missing` | Expected app or task from the corpus has no corresponding record for that arm (synthesized by the aggregator). |
| `error` | Execution or harness failure before a verdict could be observed. |

## Metrics reported

- **App setup target (`arms.<arm>.setup`)** — separates `prerequisiteSeconds` from the in-scope sum `installSeconds + ruleReviewSeconds + fixtureSetupSeconds + executionSeconds`. Status is `"incomplete-sample"` if the corpus has fewer than 5 apps or if any app is `missing`, `incomplete`, or `error`; `"met"` if at least 4 apps are `verified` strictly under 300 seconds (evaluated on the unrounded sum before 2-decimal display rounding); otherwise `"not-met"`.
- **Task accuracy and effort (`arms.<arm>.tasks`)** — counts `cleanPassed`, `falsePositives`, `detectedRegressions`, `missedRegressions`, `downgradedStaticOrUnverified`, `verifiedFixes`, `unverifiedSeededRegressions`, plus `summarizeNumeric` distributions for `expectationSeconds`, `fixtureSeconds`, `taskSetupSeconds`, `timeToVerifiedFixSeconds` (verified regression fixes only), `commands`, and `retries`.
- **Paired comparisons (`paired`)** — evaluates `luregateVsDirect`, `luregateVsCombined`, and `directVsCombined` task by task against the same fixed corpus:
  - Reports `"incomplete"` if any pair is `missing`, `incomplete`, or `error`; headline timing deltas are `null`.
  - Reports `"partial-unsupported"` if no pair has a gap (`missing`/`incomplete`/`error`) and at least one arm marked a task `unsupported`.
  - Reports `"complete"` only when every task in the corpus is `both-observed`.
  - `deltaMedianVerifiedFixSeconds` (`left - right`, negative favors `left`) is emitted only when every seeded regression in the corpus is paired and verified on both arms (`fixTimeCoverageEquivalent: true`).
  - `deltaMedianTaskSetupSeconds` (`left - right`) is emitted only when every task in the corpus has paired setup timings on both arms (`setupCoverageEquivalent: true`).
  - Tracks `leftCaughtWhereRightMissedOrUnsupported` separately. Unsupported cases never count as observed misses or equivalent timing coverage.

## Milestone gate (`milestoneGate`)

Prevents declaring success when samples are missing or incomplete:

- `incomplete` — fewer than 5 apps, any corpus app lacking either a `clean` control or a `seeded-regression` task, unconfirmed environment isolation, any `missing`/`incomplete`/`error` app setup on `luregate`, `direct`, or `combined`, any `missing`/`incomplete`/`error` `luregate` task, or an `incomplete` `luregateVsDirect` or `luregateVsCombined` comparison.
- `not-met` — complete sample, but `luregate` failed the setup target, had `unsupported` tasks, missed a seeded regression, raised a false positive, or showed neither a regression actually missed by the combined tools nor a shorter median verified fix time at equivalent coverage versus `combined`.
- `criteria-met` — all Milestone 1b read-comparison criteria satisfied. Always accompanied by `adoptionClaim: false` and `selfRunOnly: true`.

## CLI usage

```bash
node scripts/access-trials.mjs --corpus <corpus.json> --runs <runs.json>
```

Exit codes:

- `0` — inputs valid and `milestoneGate.status` is `"criteria-met"`
- `1` — inputs valid, but `milestoneGate.status` is `"incomplete"` or `"not-met"`
- `2` — CLI usage error, file I/O error, JSON parse error, or strict schema validation error

## Known limits

- Self-run read-only feasibility aggregation only; it does not measure external developer adoption or write-path security.
- Label validation checks syntax and known sensitive patterns; it cannot verify that anonymized labels conceal real repository identities.
- Accepts at most one trial record per `(taskLabel, arm)` pair; multi-replicate variance and confidence intervals are not modeled.
- Static-only or unverified access-layer observations are downgraded to `incomplete` and excluded from verified accuracy, fix-time, and setup metrics.
- No real repository trial data is bundled or implied; inputs must come from independent runs on disposable local environments.
- Corpus SHA-256 verification binds runs to one pinned file snapshot, not to the semantic correctness of its expected outcomes.
