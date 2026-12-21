# Agent Workflow Matrix & Regression Budgets

**Milestone 5 · Agent compatibility & practical benchmarks** · [Roadmap](../ROADMAP.md#agent-compatibility-across-milestones) · [Agent Guide](agent-guide.md) · [Agent JSON Contract](agent-json.md) · [Practical Benchmark](practical-benchmark.md)

[`scripts/benchmark-agent-matrix.mjs`](../scripts/benchmark-agent-matrix.mjs) gates releases against the full local CLI workflow matrix with **stdin closed**, tracks **elapsed time** (`median` and `p95`) and **output size** (`stdout` and `stderr` in bytes), and flags regressions against absolute budgets and a pinned JSON baseline.

The script uses Node.js built-in modules only (`node:*`), runs the compiled CLI (`packages/cli/dist/bin.js`) in disposable temporary directories without modifying fixtures or the repository checkout, and writes a sanitized JSON report containing zero raw local user or workspace paths.

## Execution Contract & Isolation

Every measured invocation runs under strict non-interactive conditions:

- **Closed stdin / no TTY**: spawned with `stdio: ["ignore", "pipe", "pipe"]` so any command that attempts to prompt interactively receives immediate EOF or fails its strict timeout.
- **Deterministic environment**: `CI=1`, `NO_COLOR=1`, `LANG=C.UTF-8`, fresh empty temporary `HOME`, isolated Git config (`GIT_CONFIG_NOSYSTEM=1`, empty `GIT_CONFIG_GLOBAL`), minimal `PATH` (`node` + `git`), and unreachable proxy variables (`HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:1`).
- **Strict timeout**: each CLI invocation is killed (`SIGKILL`) if it exceeds `--timeout-ms` (default `15000` ms).
- **Per-sample workspace isolation**: every sample (`1..N`) runs in a fresh disposable copy of a pre-initialized template directory so mutating commands (`init --apply`, `hooks install --apply`, `hooks uninstall --apply`) measure identical work on every sample rather than idempotent no-ops.
- **Zero-write verification**: all read-only and dry-run workflows snapshot the workspace tree before and after execution and fail if any file is added, modified, or removed.
- **Redaction verification**: all finding workflows inject synthetic secrets constructed at runtime and fail if the raw secret value appears anywhere in `stdout` or `stderr`.

## Covered Workflow Matrix

The matrix covers **43** local JSON workflows implemented in [`packages/cli/src/bin.ts`](../packages/cli/src/bin.ts), spanning eight local command families (`init`, `hooks`, `config`, `check`, `import`, `release`, `rule`, `compare`), all five Agent JSON Contract 1.0 states (`ok`, `ok-with-skips`, `finding`, `incomplete`, `error`), and all three process exit codes (`0`, `1`, `2`). The pinned [`docs/agent-matrix-baseline.json`](agent-matrix-baseline.json) still measures the original 36 workflows until refreshed on the CI runner with at least 7 samples; the 7 added `rule-compare-*` and `compare-error-*` workflows appear in `baselineComparison.addedWorkflows` without failing baseline comparisons.

> **Note on CLI subcommands:** Discovery is implemented through `luregate init --json` (dry-run); there is no separate `detect` subcommand. `luregate doctor` (text-only), `luregate config schema` (raw Draft 2020-12 JSON Schema without `--json`), `luregate ui` (interactive local server), and network/decoy commands (`self-test`, `exercise`, `catalog`, `canary`, `demo`) are outside the local JSON workflow matrix.

| Group | Workflow ID | Command | Fixture / Input | Contract | Exit | Outcome | Zero writes |
| --- | --- | --- | --- | --- | :---: | --- | :---: |
| `discovery` | `init-dry-run` | `init --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | yes |
| `init` | `init-apply` | `init --apply --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | no |
| `hooks` | `hooks-status-initial` | `hooks status --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | yes |
| `hooks` | `hooks-install-dry-run` | `hooks install --native --claude --cursor --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | yes |
| `hooks` | `hooks-install-apply` | `hooks install --native --claude --cursor --apply --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | no |
| `hooks` | `hooks-status-installed` | `hooks status --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | yes |
| `config` | `config-validate` | `config validate --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | yes |
| `config` | `config-validate-invalid` | `config validate --config invalid.config.json --json` | `nextjs-supabase` | `agent-json-1.0` | `1` | `finding` | yes |
| `config` | `config-explain` | `config explain --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | yes |
| `config` | `config-migrate` | `config migrate --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | yes |
| `check` | `check-offline-clean` | `check --offline --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | yes |
| `check` | `check-offline-with-skips` | `check --offline --json` | `go-service` | `agent-json-1.0` | `0` | `ok-with-skips` | yes |
| `check` | `check-offline-finding` | `check --offline --json` | `nextjs-supabase` + synthetic leak | `agent-json-1.0` | `1` | `finding` | yes |
| `check` | `check-ci-exports` | `check --offline --json --sarif-out report.sarif --gitlab-sast-out gl-sast-report.json` | synthetic finding, matching fingerprints | `agent-json-1.0` | `1` | `finding` | no |
| `release` | `release-attest` | `release attest --report report.json --release 1.0.0 --json` | passing offline report | `agent-json-1.0` | `0` | `ok` | yes |
| `release` | `release-verify` | `release verify --manifest manifest.json --expect-release 1.0.0 --expect-policy-digest <digest> --json` | unsigned fixture manifest, independent policy digest | `agent-json-1.0` | `0` | `ok` | yes |
| `release` | `release-verify-missing-policy` | `release verify --manifest manifest.json --expect-release 1.0.0 --json` | same manifest, missing expected digest | `agent-json-1.0` | `1` | `finding` | yes |
| `release` | `release-attest-decoy` | `release attest --report report.json --release 1.0.0 --decoy-file decoy.json --json` | passing report + synthetic Decoy evidence | `agent-json-1.0` | `0` | `ok` | yes |
| `release` | `release-verify-decoy-ok` | `release verify --manifest manifest.json --expect-release 1.0.0 --expect-policy-digest <digest> --require-decoy --expect-decoy-scenario archived-export --expect-decoy-scenario mcp-ghost-tool --json` | valid synthetic Decoy manifest | `agent-json-1.0` | `0` | `ok` | yes |
| `release` | `release-verify-decoy-version-mismatch` | `release verify --manifest manifest.json --expect-release 1.0.0 --expect-policy-digest <digest> --require-decoy --expect-decoy-scenario archived-export --expect-decoy-scenario mcp-ghost-tool --json` | deployed Decoy version `0.9.9` (`DECOY_RELEASE_MISMATCH`) | `agent-json-1.0` | `1` | `finding` | yes |
| `release` | `release-verify-decoy-scenario-missing` | `release verify --manifest manifest.json --expect-release 1.0.0 --expect-policy-digest <digest> --require-decoy --expect-decoy-scenario archived-export --expect-decoy-scenario mcp-ghost-tool --json` | missing `mcp-ghost-tool` (`DECOY_SCENARIO_MISSING`) | `agent-json-1.0` | `1` | `finding` | yes |
| `release` | `release-verify-decoy-channel-unverified` | `release verify --manifest manifest.json --expect-release 1.0.0 --expect-policy-digest <digest> --require-decoy --expect-decoy-scenario archived-export --expect-decoy-scenario mcp-ghost-tool --json` | reachable operational channel, unverified receipt (`DECOY_NOTIFICATION_UNVERIFIED`) | `agent-json-1.0` | `1` | `incomplete` | yes |
| `rule` | `rule-preview` | `rule preview --table documents --route /api/documents --json` | `nextjs-supabase` | `rule-preview-1.0` | `0` | `ok` | yes |
| `rule` | `rule-review-dry-run` | `rule review --file draft.json --json` | synthetic draft + `examples/demo-invoices/access-rule.json` expectations | `agent-json-1.0` | `0` | `ok` | yes |
| `rule` | `rule-review-confirm-save` | `rule review --file draft.json --confirm --reviewer agent-matrix-reviewer --save approved.json --json` | disposable copy with `draft.json` | `agent-json-1.0` | `0` | `ok` | no |
| `rule` | `rule-review-refuse-overwrite` | `rule review --file draft.json --confirm --reviewer agent-matrix-reviewer --save approved.json --json` | disposable copy with existing `approved.json` (`FILE_ALREADY_EXISTS`) | `agent-json-1.0` | `2` | `error` | yes |
| `rule` | `rule-compare-pass` | `rule compare --rule approved.json --base base-clean.json --head head-clean.json --json` | synthetic approved rule + passing observations (`imported-observations`) | `rule-compare-1.0` | `0` | `ok` | yes |
| `rule` | `rule-compare-finding` | `rule compare --rule approved.json --base base-clean.json --head head-leak.json --json` | synthetic cross-user leak + added `owner_id` field (redacted JSON) | `rule-compare-1.0` | `1` | `finding` | yes |
| `rule` | `rule-compare-incomplete-missing-layer` | `rule compare --rule approved.json --base base-clean.json --head head-missing-layer.json --json` | missing required `api` layer for `bob` | `rule-compare-1.0` | `2` | `incomplete` | yes |
| `rule` | `rule-compare-error-draft-rule` | `rule compare --rule draft.json --base base-clean.json --head head-clean.json --json` | draft/unapproved rule (`RULE_NOT_APPROVED`) | `rule-compare-1.0` | `2` | `error` | yes |
| `error-handling` | `compare-error-invalid-args` | `compare --demo invoices --base-scenario correct --json` | missing `--head-scenario` (`INVALID_ARGUMENTS`, no replay) | `compare-1.0` | `2` | `error` | yes |
| `error-handling` | `compare-error-mixed-modes` | `compare --demo invoices --base HEAD --head HEAD --base-scenario correct --head-scenario api-leak --json` | mixed git/scenario flags (`INVALID_ARGUMENTS`, no replay) | `compare-1.0` | `2` | `error` | yes |
| `error-handling` | `compare-error-conflicting-formats` | `compare --demo invoices --json --markdown` | conflicting output flags (`INVALID_ARGUMENTS`, no replay) | `compare-1.0` | `2` | `error` | yes |
| `check` | `check-staged-clean` | `check --staged --json` | `nextjs-supabase` (staged clean) | `agent-json-1.0` | `0` | `ok` | yes |
| `check` | `check-staged-finding` | `check --staged --json` | `nextjs-supabase` (staged secret) | `agent-json-1.0` | `1` | `finding` | yes |
| `hooks` | `hooks-run-clean` | `hooks run --json` | `nextjs-supabase` (staged clean) | `agent-json-1.0` | `0` | `ok` | yes |
| `check` | `check-stale-scanner-data` | `check --json --scanner-db-age trivy:86400000:db.json` | expired local metadata, no binary invocation | `agent-json-1.0` | `2` | `incomplete` | yes |
| `check` | `check-offline-incomplete` | `check --offline --json` | `nextjs-supabase` (no config) | `agent-json-1.0` | `2` | `incomplete` | yes |
| `error-handling` | `cli-error-envelope` | `init --table documents --json` | `nextjs-supabase` | `agent-json-1.0` | `2` | `error` | yes |
| `import` | `import-gitleaks-clean` | `import --tool gitleaks --input gitleaks-clean.json --json` | synthetic report | `check-report-0.1.0` | `0` | `pass` | yes |
| `import` | `import-gitleaks-finding` | `import --tool gitleaks --input gitleaks-finding.json --json` | synthetic report | `check-report-0.1.0` | `1` | `fail` | yes |
| `removal` | `hooks-uninstall-dry-run` | `hooks uninstall --all --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | yes |
| `removal` | `hooks-uninstall-apply` | `hooks uninstall --all --apply --json` | `nextjs-supabase` | `agent-json-1.0` | `0` | `ok` | no |

### Local Synthetic Decoy Checks vs. Real Delivery Proof

The five `release-*-decoy*` workflows exercise the real compiled CLI (`release attest --decoy-file` and `release verify --require-decoy --expect-decoy-scenario`) under closed stdin using temporary synthetic JSON fixtures and independent expectations for `verdict`, `verified`, `checks`, and exact diagnostic codes/metadata (`kind`, `severity`, `path`, and message). Fixtures use neutral labels (`synthetic-local`, `synthetic-ops-sink`) with no URLs, tokens, or secrets; no notifications are sent, and newly added workflow IDs appear under `baselineComparison.addedWorkflows` when compared against older baselines without failing regression checks.

These local runs verify **CLI contract and fail-closed policy enforcement only**. They are **not** proof of real production delivery:

- No live Decoy deployment is queried, and `deployedReleaseVersion` / `deployedScenarios` come from temporary synthetic JSON generated during the run rather than a deployed runtime.
- No real alert notification is triggered, routed, or confirmed by an external operational channel (Slack, Discord, PagerDuty, email, or webhook receiver); `notificationChannelVerified: true` in `release-verify-decoy-ok` is a synthetic fixture input, not an external receipt.
- Manifests are unsigned fixtures without Sigstore/Cosign attestations, HSM-backed keys, or verified CI provenance.
- `DECOY_SELF_TEST_ONLY` and `DECOY_NOTIFICATION_UNREACHABLE` remain covered by the unit and CLI test suites (`packages/core/src/release-evidence.test.ts` and `packages/cli/src/release.test.ts`) rather than duplicated in this matrix.

### Local Synthetic Read Rule Workflows (Milestone A)

The four `rule-*` workflows exercise `luregate rule preview` and `luregate rule review` with **closed stdin**, synthetic data only, and zero writes to the repository checkout or user projects:

- `rule-preview` runs on a disposable copy of `fixtures/nextjs-supabase` with `zeroWrites: true` and checks the draft status, `owner_id` proposal, empty `expectations[]`, and six `pendingConfirmations` / `confirmationChecklist` entries. Because `rule preview --json` emits `contractVersion`, `command`, `outcome`, and `exitCode` without `diagnostics[]`, it is checked under `rule-preview-1.0` rather than relaxing `agent-json-1.0` for the other workflows.
- `rule-review-dry-run` runs on a disposable temp directory containing only a synthetic `draft.json` (preview output enriched with synthetic `records`, `identities`, and `expectations` from `examples/demo-invoices/access-rule.json`, plus `allowedFields: ["id", "title"]` and `protectedFields: ["owner_id"]`), enforcing `zeroWrites: true` and `saved: false`.
- `rule-review-confirm-save` runs in a fresh disposable copy per sample (`zeroWrites: false`), verifies `approved.json` is written with explicit human confirmation metadata (`agent-matrix-reviewer`, all six sections, `derivedFromPolicyOrResponse: false`), verifies only `approved.json` and `draft.json` exist, and checks `draft.json` remains an unapproved draft.
- `rule-review-refuse-overwrite` runs against a disposable copy where `approved.json` already exists, enforcing `zeroWrites: true` (both `draft.json` and `approved.json` unchanged, no leftover files), exit code `2`, `outcome: "error"`, and `FILE_ALREADY_EXISTS`.

These local checks do **not** run live PostgreSQL/API checks, authenticate a real reviewer, or cover incomplete-draft / malformed-rule error paths (which remain covered by `packages/cli/src/rule.test.ts`, `packages/cli/src/access-discovery.test.ts`, and `packages/cli/src/access-review.test.ts`).

The four `rule-compare-*` workflows run `luregate rule compare` against synthetic approved/draft rules and imported observation bundles in a disposable temp directory with `source: "imported-observations"`, zero writes, and no live proof claims (checked under `rule-compare-1.0`, since `rule compare --json` omits `diagnostics[]`). The three `compare-error-*` workflows exercise `luregate compare --demo invoices` argument validation (checked under `compare-1.0`, since `compare --json` omits `diagnostics[]`) and return `INVALID_ARGUMENTS` before any Git snapshot lookup or PostgreSQL replay.

## Recommended Initial Budgets

To keep coding-agent feedback fast and context-window friendly, each workflow is gated on both **tail latency (`elapsedMs.p95`)** and **maximum total output size (`stdout + stderr` bytes)**.

### Historical observations for the original 22 workflows (`v0.1.0`, Node v26.13.1, `linux/x64`, `samples=3`)

- **Elapsed time (`p95`)**: `151 ms – 404 ms` across all 22 workflows.
- **Output size (`stdout`)**: `666 B – 10,913 B` (`init --json` is the largest payload at ~10.9 KiB; all `check`, `config`, `hooks`, and `import` responses stay below 3.7 KiB).
- **Output size (`stderr`)**: `0 B` across all 22 workflows.

### Default & Recommended Thresholds

| Profile | `--budget-ms` (per-workflow p95) | `--budget-bytes` (per-workflow max `stdout + stderr`) | When to use |
| --- | :---: | :---: | --- |
| **Default (shared CI runners)** | `3000` ms | `32768` B (32 KiB) | Built-in script defaults; tolerates shared runner jitter while catching accidental hangs or payload bloat. |
| **Dedicated release runner** | `1500` ms | `16384` B (16 KiB) | Stricter ceiling for consistent hardware or self-hosted release runners. |

### Baseline Regression Margins

When `--baseline <path>` is provided, every workflow present in the baseline is checked for:

1. **Coverage regression**: a workflow present in the pinned baseline disappeared from the current run (unless excluded intentionally via `--only`).
2. **Status regression**: a workflow that passed in the baseline now fails.
3. **Timing regression** (evaluated on both `elapsedMs.median` and `elapsedMs.p95`):
   ```text
   allowedMs = max(baselineMs * (1 + maxTimeRegressionPct / 100), baselineMs + maxTimeRegressionMs)
   ```
   Defaults: `--max-time-regression-pct 25` (+25%) and `--max-time-regression-ms 50` (50 ms noise floor).
4. **Output-size regression** (evaluated on `outputBytes.total.max`):
   ```text
   allowedBytes = max(ceil(baselineBytes * (1 + maxBytesRegressionPct / 100)), baselineBytes + maxBytesRegressionBytes)
   ```
   Defaults: `--max-bytes-regression-pct 15` (+15%) and `--max-bytes-regression-bytes 128` (128 B floor).

### Baseline Validation Requirements

Before executing workflows, `--baseline <path>` is strictly validated and rejected with exit code `2` if any of the following fail:

- The `--baseline` path is empty/whitespace, missing, not a regular file, empty on disk, or contains malformed JSON.
- The root value is not a JSON object, `schemaVersion` (when present) is not `"1.0"`, or optional metadata fields (`generatedAt`, `versions`, `budgets`, `baselineComparison`, `coverage`) are malformed or inconsistent with `workflows.length`.
- The report records a failing status (top-level `ok: false`, non-zero `exitCode`, `budgets.ok: false`, `baselineComparison.ok: false`, `coverage.failedWorkflows > 0`, workflow `ok: false`, non-empty `failures`, or `passedSamples !== samplesCount`).
- `workflows` is missing, empty, contains non-object entries, has empty/untrimmed IDs, or contains duplicate workflow IDs.
- Any baseline workflow lacks boolean `ok: true` or usable non-negative measurements (`elapsedMs.median` and `elapsedMs.p95` as finite non-negative numbers with `p95 >= median`, and `outputBytes.total.max` as a non-negative integer; any provided `samplesCount`, `passedSamples`, `elapsedMs.count`, or `outputBytes.total.count` must be positive integers).
- When `--only` is specified, zero selected workflow IDs exist in the baseline.

Valid minimal synthetic baselines (containing `workflows[]` with `id`, `ok: true`, `elapsedMs.median`/`p95`, and `outputBytes.total.max`) and full generated reports continue to be accepted. In `compareBaseline()`, comparisons with zero common workflows never return `ok: true`, missing current metrics fail as regressions, unknown baseline workflow IDs remain valid so deletions are still detected as coverage regressions, and new workflows appear in `addedWorkflows` without failing the run.

## Statistical Method (Median & p95)

`computePercentile(values, percentile)` uses **R-7 linear interpolation** (the standard definition in NumPy, R, and PostgreSQL `PERCENTILE_CONT`):

1. Filter finite numeric values and sort them in ascending order `x[0] <= x[1] <= ... <= x[n-1]`.
2. Compute the continuous 0-based rank: `rank = (percentile / 100) * (n - 1)`.
3. Let `lo = floor(rank)` and `hi = ceil(rank)`.
4. Return `x[lo] + (x[hi] - x[lo]) * (rank - lo)`.

Properties:
- At `percentile = 50` (`median`), this produces the exact standard median for both odd and even sample counts.
- At `percentile = 95` (`p95`), it smoothly interpolates between order statistics and never falls outside `[min, max]`.
- Timings are rounded to 0.1 ms; byte counts are reported as exact integers.

**Sample counts:**
- `--samples 1`: fast smoke check (used in automated unit/integration tests, ~5–7 s).
- `--samples 3` (default): balanced local/PR check (~15 s).
- `--samples 7` or `--samples 11`: recommended when generating or checking a pinned release baseline so `p95` captures tail variance cleanly.

## Usage

Build the workspace first so `packages/cli/dist/bin.js` is up to date:

```bash
npm run build
```

### Run the full matrix locally

```bash
# Default run (3 samples per workflow, human-readable summary table)
node scripts/benchmark-agent-matrix.mjs

# Write a sanitized JSON report for archiving or use as a pinned baseline
node scripts/benchmark-agent-matrix.mjs --samples 7 --out agent-matrix-baseline.json

# Compare the current build against a pinned baseline with custom budgets
node scripts/benchmark-agent-matrix.mjs \
  --samples 7 \
  --baseline agent-matrix-baseline.json \
  --budget-ms 2500 \
  --budget-bytes 24576 \
  --out agent-matrix-current.json

# Run a targeted subset and print JSON directly to stdout
node scripts/benchmark-agent-matrix.mjs --samples 1 --only init-dry-run,check-offline-clean --json
```

### Exit Codes

| Exit code | Meaning |
| :---: | --- |
| `0` | All workflows passed assertions, all budgets passed, and (if `--baseline` was set) zero regressions were detected. |
| `1` | One or more workflow assertions failed, timed out, violated an absolute budget, or regressed against the pinned baseline. |
| `2` | Invalid CLI options, missing compiled CLI (`npm run build` not run), missing/empty/invalid/failing/duplicate baseline file, or zero overlap between `--baseline` and `--only`. |

## Sanitized JSON Report Format

Every report written via `--out` or `--json` passes through `sanitizePaths(...)`, which replaces repository, home, temporary workspace, and OS-specific absolute paths (`/home/...`, `/Users/...`, `/tmp/...`, `C:\...`) with neutral placeholders (`<repo>`, `<home>`, `<work>`, `<tmp>`, `<redacted-path>`).

Top-level fields:
- `schemaVersion`: `"1.0"`
- `generatedAt`: ISO-8601 UTC timestamp
- `ok`, `exitCode`: overall gate verdict (`true`/`0` or `false`/`1`)
- `source`: `{ commit, dirty }`
- `versions`: `{ cli, core, node, platform, release, arch }`
- `environment`: `{ ci, noColor, stdin, cpuCount, cpuModel, totalMemoryMb, fileSystem }` (no hostname or username)
- `config`: `{ samples, timeoutMs, budgetMs, budgetBytes, only, baselineFile, regressionMargins }`
- `coverage`: `{ totalWorkflows, passedWorkflows, failedWorkflows, coveragePct, commandFamilies, agentStatesCovered, exitCodesCovered }`
- `summary`: `{ totalRuns, passedRuns, failedRuns, overallElapsedMs, maxStdoutBytes, maxStderrBytes, maxTotalOutputBytes }`
- `workflows[]`: per-workflow metadata, `elapsedMs` (`count`, `min`, `median`, `p95`, `max`, `mean`), `outputBytes` (`stdout`, `stderr`, `total`), `samples[]`, and `failures[]`
- `budgets`: `{ ok, budgetMs, budgetBytes, violations[] }`
- `baselineComparison`: `null` or `{ ok, baselineGeneratedAt, baselineCliVersion, comparedWorkflows, missingWorkflows, addedWorkflows, regressions[], deltas[] }`

## CI & Release Image Gate Integration

The matrix gate is wired into both repository workflows as a dedicated read-only `agent-matrix` job using only the already-pinned `actions/checkout` and `actions/setup-node` commit SHAs, zero secrets, and no extra external actions:

- [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (`agent-matrix` on `ubuntu-26.04`, Node `22.24.0`): runs `npm ci --ignore-scripts && npm run build`, executes `scripts/agent-matrix-ci.test.mjs`, runs `scripts/benchmark-agent-matrix.mjs` with closed stdin (`< /dev/null`) and the built-in default budgets (`--samples 3 --budget-ms 3000 --budget-bytes 32768`), writes the sanitized JSON report to `$RUNNER_TEMP/agent-matrix-report.json`, and appends a Markdown table (including any budget violations or workflow failures) to `$GITHUB_STEP_SUMMARY` even when the matrix step fails.
- [`.github/workflows/luregate-release-images.yml`](../.github/workflows/luregate-release-images.yml) (`agent-matrix` on `ubuntu-24.04`, Node `22.24.0`): runs the same closed-stdin matrix and budget gate plus summary step under `permissions: contents: read`. The `publish-sign` job depends on `needs: [validate, agent-matrix]`, so any workflow failure, interactive prompt/timeout, or budget violation blocks release image builds, SBOM generation, signing, and registry pushes. No publishing logic or external action SHA pinning was altered.

### Measured CI baseline

The [pinned summary](agent-matrix-baseline.json) comes from [CI run 50784822070](https://github.com/VincentCotella/luregate/actions/runs/50784822070/job/156720146221) at commit `7db11e0`. It measures the original 36 workflows (three samples each on GitHub Actions Ubuntu 26.04 x64 and Node.js 22.24.0); the 7 subsequently added `rule-compare-*` and `compare-error-*` workflows are reported in `baselineComparison.addedWorkflows` until the baseline is refreshed on the CI runner with at least 7 samples. The job logged median and p95 to 0.1 ms, maximum stdout bytes and zero stderr bytes for every workflow. The stored JSON contains those aggregates only. With three samples, p95 reflects the slowest sample. [A second run](https://github.com/VincentCotella/luregate/actions/runs/50784910705) passed the same comparison margins.

Use `node scripts/benchmark-agent-matrix.mjs --samples 3 --baseline docs/agent-matrix-baseline.json` on a comparable runner. Both workflows enforce absolute budgets. CI additionally compares against the pinned summary with the default regression margins. The OCI release job uses Ubuntu 24.04 and still needs its own measurements before enabling relative comparisons there. Record at least seven samples when refreshing a baseline and review the change separately.

## Adding New Local Workflows

Whenever a new local CLI command, subcommand, or Agent JSON state is added to `packages/cli/src/bin.ts`:

1. Add a corresponding entry to `buildWorkflowMatrix()` in [`scripts/benchmark-agent-matrix.mjs`](../scripts/benchmark-agent-matrix.mjs) with its expected exit code, contract assertions, zero-write flag, and redaction check (if findings can be emitted).
2. Update the coverage table in this document and verify `npm run build && node --test scripts/benchmark-agent-matrix.test.mjs` passes with 100% matrix coverage.
3. Update any pinned release baseline intentionally when new workflows are added (note that newly added workflows appear under `baselineComparison.addedWorkflows` and do not fail baseline comparison, whereas removing a workflow fails as a coverage regression).
