# Read-comparison baseline tools

Reference metadata for the three open-source projects named in the [roadmap](../ROADMAP.md#how-we-will-compare-with-existing-tools), pinned on 2026-12-21 from public GitHub metadata, license files, and official READMEs only. No third-party tool was installed or executed, no deployment was contacted, and no performance or capability ranking is made.

## Pinned revisions

| Project | Pinned revision (`main` HEAD) | Commit date | Latest tag / release | License |
| --- | --- | --- | --- | --- |
| `pgrls` (`pgrls/pgrls`) | [`0b8a4b383446d3952f0e7bd37b6986f0a82764a8`](https://github.com/pgrls/pgrls/tree/0b8a4b383446d3952f0e7bd37b6986f0a82764a8) | 2026-11-05 | [`v0.57.1`](https://github.com/pgrls/pgrls/releases/tag/v0.57.1) (`89f735b5…`, 2026-10-19) | [MIT](https://github.com/pgrls/pgrls/blob/0b8a4b383446d3952f0e7bd37b6986f0a82764a8/LICENSE) |
| `rlsautotest` (`unitautogen/rlsautotest`) | [`f02033178eef5483c17785d2e4bd58fda54eaee7`](https://github.com/unitautogen/rlsautotest/tree/f02033178eef5483c17785d2e4bd58fda54eaee7) | 2026-10-08 | [`v0.7.1`](https://github.com/unitautogen/rlsautotest/tree/v0.7.1) (same SHA, no release object) | [Apache-2.0](https://github.com/unitautogen/rlsautotest/blob/f02033178eef5483c17785d2e4bd58fda54eaee7/LICENSE) |
| `TenantCheck` (`AvivShpak/tenantcheck`) | [`fcb93dd33eb605cd9f65d71f524dc395fa1939ab`](https://github.com/AvivShpak/tenantcheck/tree/fcb93dd33eb605cd9f65d71f524dc395fa1939ab) | 2026-09-20 | None (README labels version `0.1`, not on PyPI) | [MIT](https://github.com/AvivShpak/tenantcheck/blob/fcb93dd33eb605cd9f65d71f524dc395fa1939ab/LICENSE) |

## What to compare

The table describes what each pinned README documents. An undocumented check is an open question. Record an unsupported case in the [trial results](access-trials.md) only after confirming the limitation for that version.

| Tool | Documented capabilities | What remains to establish for the invoice trial |
| --- | --- | --- |
| [pgrls](https://github.com/pgrls/pgrls/blob/0b8a4b383446d3952f0e7bd37b6986f0a82764a8/README.md) | Static SQL and catalog checks, policy snapshot diffs, and optional database checks of selected results. | Which observed read results can be matched against independently approved rows? The README does not describe an HTTP comparison. |
| [rlsautotest](https://github.com/unitautogen/rlsautotest/blob/f02033178eef5483c17785d2e4bd58fda54eaee7/README.md) | Seed generation, per-identity database checks, column grants and generated pgTAP tests. | How much work is required to specify independent expectations instead of using the current policy as the source of truth? The README does not describe HTTP assertions. |
| [TenantCheck](https://github.com/AvivShpak/tenantcheck/blob/fcb93dd33eb605cd9f65d71f524dc395fa1939ab/README.md) | Explicit HTTP access matrix, status codes and equality checks at JSON pointers. | Can the same assertions check exact row sets regardless of order and the absence of forbidden fields? The README does not describe a PostgreSQL comparison. |

Pair a database workflow with the HTTP workflow when measuring combined coverage. Use the same synthetic identities, row IDs and expected results across tools. Include time spent reconciling reports. A tool that checks only one layer can still detect failures on that layer. Keep setup failures, unsupported cases and incorrect verdicts separate.

## Offline normalization adapters

> **Status:** [`scripts/read-baseline-adapters.mjs`](../scripts/read-baseline-adapters.mjs) and its test suite [`scripts/read-baseline-adapters.test.mjs`](../scripts/read-baseline-adapters.test.mjs) are **preparation helpers only**. All tests are strictly synthetic (`synthetic: true`). **No comparative trials against installed third-party tools have run yet.**

The module is pure, offline, performs zero network calls or subprocesses, and exports:

- `PINNED_TOOL_REVISIONS` — exact SHAs and supported/unsupported layers matching the table above.
- `adaptPgrlsResult(input)` — normalizes database-layer policy/result observations; marks the HTTP/API layer explicitly as `unsupported` (`LAYER_NOT_SUPPORTED_BY_TOOL`), and downgrades `staticOnly: true` or `databaseResultChecked: false` runs to `incomplete`.
- `adaptRlsAutoTestResult(input)` — normalizes database-layer pgTAP / per-identity observations; marks the HTTP/API layer explicitly as `unsupported`, and downgrades `sourceOfTruth: "current-policy"` runs to `incomplete` (`POLICY_AS_ORACLE`) and `pgTapExecuted: false` runs to `incomplete`.
- `adaptTenantCheckResult(input)` — normalizes HTTP/API-layer matrix observations; marks the database layer explicitly as `unsupported`, and downgrades `exactRowSetVerified: false` (`EXACT_ROW_SET_NOT_VERIFIED`) or `forbiddenFieldsChecked: false` (`FORBIDDEN_FIELDS_NOT_CHECKED`) runs to `incomplete` rather than treating status-code-only checks as verified row isolation.
- `combineLayerAdapters({ database, api })` — combines one database-layer result and one API-layer result into a unified paired verdict with per-layer provenance; fails closed as `incomplete` on missing layers or mismatched `fixtureId`, `ruleId`, `taskLabel`, or `synthetic` flags.
- `toAccessTrialRecord(result, options)` — converts single-layer or combined adapter output into a record matching the [`scripts/access-trials.mjs`](../scripts/access-trials.mjs) trial schema while keeping unsupported layers separate from false passes and missed regressions.

All inputs undergo strict allow-listed key validation, safe identifier checks, pinned SHA verification, and secret/path redaction without echoing unknown field names or secret-like payloads in error messages.
