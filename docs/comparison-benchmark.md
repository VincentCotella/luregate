# Comparative benchmark: Luregate vs. direct scanners

**Practical benchmarks, Milestone 2** · [Roadmap](../ROADMAP.md#practical-benchmarks) · [Practical benchmark](practical-benchmark.md) · [Agent JSON contract](agent-json.md) · [Field pilot](field-pilot.md)

> **Status & honest disclosure:** This repository ships the **reproducible benchmark harness**, trial schema validator, and blank recording template. **No real comparative human developer or LLM agent trial data is claimed or published here.** Automated `--mode run-local` runs measure only deterministic offline CLI checks on disposable copies of local fixtures; they do not substitute for controlled developer or agent fix-and-recheck trials.

## Purpose

The Milestone 2 comparative benchmark answers a practical question without conflating humans and AI agents:

> On the exact same offline fix-and-recheck tasks, how do **completion rate**, **time to a verified fix**, **command count**, **retries**, **human interventions**, and (for agents) **token use** compare between **Luregate** (`luregate check --offline --json`) and running **direct OSS scanners** (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`)?

## Experimental protocol

1. **Matched disposable starting state:** Each trial begins from a fresh temporary copy of the task fixture outside the repository checkout. Original fixtures and manifests are never mutated.
2. **Task classes (built-in offline suite):**
   - `demo-invoices-secret-and-rls` (`examples/demo-invoices/revisions/01-broken-rls` -> `03-fixed-rls`): exposed browser secret (`SEC-01`) combined with an overly permissive `USING (true)` RLS policy (`RLS-02`). Direct secret scanners target the leaked key only; they do not evaluate SQL RLS policies.
   - `demo-invoices-deny-all-rls` (`examples/demo-invoices/revisions/02-deny-all-rls` -> `03-fixed-rls`): RLS enabled without an owner `SELECT` policy (`RLS-03`). Verifies that fixing isolation does not break legitimate owner reads. Secret scanners have no secret defect to detect in this task.
   - `nextjs-supabase-exposed-secret` (`fixtures/nextjs-supabase` plus a runtime-synthesized `sb_secret_*` key removed after fix): detects a hardcoded server secret (`SEC-02`) while keeping the existing owner-scoped RLS policy passing (`RLS-OK`).
3. **Counterbalanced ordering:** When running real comparative sessions, alternate or randomize workflow order (`luregate` first vs. `direct-scanners` first) to limit learning effects.
4. **Offline isolation:** Both local automated checks and recorded offline trials run with stdin closed, `NO_COLOR=1`, an isolated temporary `HOME`, and no network access. External scanners that are absent on `PATH` (or inapplicable offline, such as `nuclei`) are recorded explicitly as `unavailable`—never as a failure or a fake pass.
5. **Verification criterion:** A fix is only counted as fully verified when both forbidden access is blocked and legitimate owner access is preserved (`verifiedLegitimateAndForbiddenAccess: true`).

## Strict developer vs. agent separation

Developer trials and agent trials are **never pooled** into a blended average or combined headline metric:

- `trialType: "developer"` — Human-run trials. Agent-only fields (`model`, `prompt`, `promptHash`, `tokensIn`, `tokensOut`) are rejected if populated.
- `trialType: "agent"` — LLM agent-run trials. Must include:
  - `model` (non-empty string)
  - `prompt` or `promptHash` (non-empty string; prefer `promptHash` when publishing to keep raw prompts private)
  - `tokensIn` (non-negative integer)
  - `tokensOut` (non-negative integer)
- `summarizeTrialCohort(trials, trialType)` strictly filters to a single cohort and throws on any invalid `trialType`.
- `compareCohorts(trials)` reports `cohorts.developer` and `cohorts.agent` independently with `cohortSeparation: "strict"`. Within each cohort, `luregate` is compared against `direct-scanners` only when both workflows have trials covering the exact same task set with matching task-share distributions—and, for `agent` cohorts, the exact same joint `(taskId, model)` distribution (`status: "comparable"`). Otherwise `status` is `"no-trials"`, `"partial"`, or `"non-comparable"`, and `deltaLuregateMinusDirect` is `null`.

## Trial record schema

Each record in a JSON trial file (`{ "trials": [...] }` or bare array `[...]`) must conform to the following fields:

| Field | Type | Applies to | Notes |
| --- | --- | --- | --- |
| `trialId` | non-empty string | all | Unique identifier across the file. |
| `taskId` | non-empty string | all | Public task label such as `demo-invoices-secret-and-rls`. Labels appear as report keys. Keep them free of private data. Recognized sensitive values are rejected. |
| `trialType` | `"developer" \| "agent"` | all | Strictly separates human and agent cohorts. |
| `workflow` | `"luregate" \| "direct-scanners"` | all | Workflow arm being evaluated. |
| `completed` | boolean | all | Whether the task reached its completion state. |
| `completionRate` | number `[0, 1]` | all | Recorded completion ratio for the trial. |
| `timeToVerifiedFixMs` | number `>= 0` (or `null` when incomplete or unverified) | all | Wall-clock time in milliseconds to a verified fix. Required and finite non-negative when `completed: true` and `verifiedLegitimateAndForbiddenAccess: true`; may be `null` (or a recorded non-negative duration for legacy compatibility) when incomplete or unverified, and is excluded from `timeToVerifiedFixMs` statistics in those cases. |
| `commandCount` | integer `>= 0` | all | Total CLI commands executed during the trial. |
| `retryCount` | integer `>= 0` | all | Number of retries after an error or failed verification. |
| `humanInterventions` | integer `>= 0` | all | Count of manual interventions/unblocks during the trial. |
| `verifiedLegitimateAndForbiddenAccess` | boolean | all | `true` only when both legitimate and forbidden access were verified. |
| `model` | non-empty string | `agent` only | Exact model identifier used by the agent. |
| `prompt` or `promptHash` | non-empty string | `agent` only | Prompt text or SHA-256 hash (`sha256:...`). |
| `tokensIn` | integer `>= 0` | `agent` only | Input tokens reported by the provider/harness. |
| `tokensOut` | integer `>= 0` | `agent` only | Output tokens reported by the provider/harness. |

### Metrics reported per cohort and workflow

- **Denominators retain unfinished attempts:** `count` includes every trial in the workflow arm (completed, incomplete, verified, and unverified).
- **Completion rate:** `completedCount / count` (plus `incompleteCount = count - completedCount` and summary stats for per-trial `completionRate`).
- **Verified access rate:** `verifiedAccessCount / count`.
- **Verified fix rate:** `verifiedFixCount / count`, counting only trials where both `completed: true` and `verifiedLegitimateAndForbiddenAccess: true`.
- **Time to verified fix (`timeToVerifiedFixMs`):** Summary stats (`min`, `median`, `p95`, `max`, `mean`, `count`) include **only** concluded and verified trials (`completed: true` and `verifiedLegitimateAndForbiddenAccess: true`). Incomplete or unverified attempts are never counted in this timing distribution, even if a numeric duration is present, and `timeToVerifiedFixMs` is `null` when no trial is concluded and verified.
- **Effort and token distribution stats (`min`, `median`, `p95`, `max`, `mean`):** `commandCount`, `retryCount`, and `humanInterventions` (plus `tokensIn`, `tokensOut`, and `totalTokens` for `agent` cohorts) are reported across all attempted trials so abandoned effort remains visible.
- **Task composition:** `taskIds` and `taskCounts` list every task included in the cohort summary.
- **Comparability and workflow deltas (`deltaLuregateMinusDirect`):** Computed within each cohort only when `status === "comparable"` (`comparable: true`), meaning both workflows cover the exact same `taskId` set with identical per-task proportions (checked via exact integer cross-multiplication, `luregateCount * directTotal === directCount * luregateTotal`). Disjoint tasks (`"disjoint-tasks"`), partial task overlap (`"unmatched-tasks"`), or incompatible task proportions (`"task-distribution-mismatch"`) yield `status: "non-comparable"` and `deltaLuregateMinusDirect: null`, with full details in `taskComparison` and `comparabilityReasons`.
  - For `agent` cohorts, comparability also requires matching the joint `(taskId, model)` distribution (not just marginal task or marginal model shares) via the same exact integer cross-multiplication check. Marginal and joint breakdowns are reported in `modelComparison` and `taskModelComparison`. Model or joint mismatches add explicit reasons (`"disjoint-models"`, `"unmatched-models"`, `"model-distribution-mismatch"`, `"disjoint-task-model-pairs"`, `"unmatched-task-model-pairs"`, `"task-model-distribution-mismatch"`), set `status: "non-comparable"`, and leave `deltaLuregateMinusDirect: null`—including when overall task and model marginals match individually but tasks are permuted across models. When both arms share a single identical model, `(taskId, model)` is isomorphic to `taskId`, so `comparabilityReasons` keeps the task-level reasons only.
  - When overall tasks (and, for `agent` cohorts, joint `(taskId, model)` pairs) are comparable, `timeToVerifiedFixMedianMs` and `timeToVerifiedFixP95Ms` are computed only when `timeToVerifiedFixComparability.comparable === true`—i.e., both workflows have concluded and verified trials covering the same task set (and, for `agent` cohorts, the same joint `(taskId, model)` pairs) with matching proportions. Otherwise those two timing deltas are `null` to prevent survivorship, task-mix, or model-mix bias (for example, `"insufficient-verified-trials"`, `"disjoint-tasks"`, `"unmatched-tasks"`, `"task-distribution-mismatch"`, `"disjoint-models"`, `"unmatched-models"`, `"model-distribution-mismatch"`, `"disjoint-task-model-pairs"`, `"unmatched-task-model-pairs"`, or `"task-model-distribution-mismatch"`).
  - For `agent` cohorts, `timeToVerifiedFixComparability` also includes `modelComparison` and `taskModelComparison` for the concluded-and-verified subset. Developer cohorts keep their task-only structure unchanged.
  - Negative time/command/retry/intervention/token deltas favor Luregate; positive completion/verified-access/verified-fix deltas favor Luregate.

## Script usage (`scripts/benchmark-comparison.mjs`)

Build the CLI first so `--mode run-local` can invoke `packages/cli/dist/bin.js`:

```bash
npm run build
```

The harness uses Node.js built-ins only (zero extra dependencies) and provides three modes:

### 1. Emit a blank recording template (`--mode template`)

Generates a JSON file with `null` placeholders for real developer and agent sessions—no fabricated human, model, or token data is included:

```bash
node scripts/benchmark-comparison.mjs --mode template --out comparison-trials.json
```

### 2. Validate and summarize recorded trials (`--mode validate-trials`)

Validates every record, enforces strict developer vs. agent separation, computes cohort summaries and within-cohort deltas, strips local absolute paths, and redacts secret-like strings:

```bash
node scripts/benchmark-comparison.mjs --mode validate-trials --trials comparison-trials.json --json
```

Exit codes: `0` valid, `1` validation errors detected, `2` usage or JSON/I/O error.

### 3. Run the local offline comparison suite (`--mode run-local`)

Runs `luregate check --offline --json` on disposable temporary copies of each task's `before` and `after` states, verifies the expected exit codes, outcomes, and rule IDs, and checks optional direct OSS scanners on `PATH` (marking missing or offline-inapplicable tools as `unavailable`):

```bash
node scripts/benchmark-comparison.mjs --mode run-local --repeats 3 --json --out local-comparison.json
```

Useful flags:

| Flag | Default | Description |
| --- | --- | --- |
| `--only <id,id>` | all tasks | Run or emit templates only for the listed task IDs. |
| `--repeats <n>` | `1` | Measured passes per task phase (`before` and `after`). |
| `--timeout-ms <ms>` | `30000` | Hard kill timeout per subprocess invocation. |
| `--cli <path>` | `packages/cli/dist/bin.js` | Path to the compiled Luregate CLI entrypoint. |
| `--work-dir <dir>` | `os.tmpdir()` | Parent directory for disposable copies (must be outside the repo). |
| `--out <path>` | none | Write sanitized JSON output to disk. |
| `--json` | off | Print sanitized JSON to stdout instead of the text summary. |
| `--keep` | off | Retain the disposable workspace after `run-local`. |

## Privacy & redaction

Every JSON report and error emitted by the script passes through `sanitizeComparisonReport`:

- Replaces repository, home, and temporary workspace roots with `<repo>`, `<home>`, and `<work>`.
- Masks any remaining POSIX or Windows absolute paths with `<abs-path>`.
- Redacts recognized secret prefixes (`sb_secret_*`, `sk_live_*`, `sk_test_*`, `ghp_*`, `github_pat_*`, `AKIA*`, `xox*`, `AIza*`), `Bearer` tokens, URL credentials (`https://user:pass@...`), and email addresses.
- Raw trial fields such as `prompt`, `participantCode`, and `notes` are never copied into validation summaries or formatted reports.
- `validateTrialsDocument` sanitizes its returned validation report directly, in addition to CLI output sanitization (including `--trials` path redaction on error).

## Synthetic offline comparison runner (`scripts/run-comparison-benchmark.mjs`)

For a quick, reproducible, zero-network smoke benchmark feeding `scripts/benchmark-comparison.mjs`, run:

```bash
npm run build && node scripts/run-comparison-benchmark.mjs --samples 1 --json --out synthetic-comparison.json
```

It runs the built-in synthetic fix-and-recheck tasks in fresh temporary directories across two explicitly labeled arms:

- **`luregate` (`armKind: "real-cli-offline"`):** executes `packages/cli/dist/bin.js check --offline --json` on the seeded fixture, applies the deterministic fix, and rechecks until exit `0`.
- **`direct` (`armKind: "synthetic-direct-baseline"`):** executes a synthetic in-process native file check baseline on the exact same fixture and applies the exact same fix until clean. **No external scanners are executed** and no real-scanner parity is claimed.

Every report records `elapsedSeconds`, `attemptSeconds`, `timeToVerifiedFixSeconds`, `commands`, `retries`, `interventions`, `verified`, and `incomplete`, aggregates results through `validateTrialsDocument` from `scripts/benchmark-comparison.mjs`, passes output through `sanitizeComparisonReport`, and sets explicit disclosures (`syntheticOnly: true`, `externalScannersExecuted: false`, `humanAdoptionClaim: false`). Writing `--out` uses safe-write checks that reject symlinks and non-regular files (exit `2`).

Flags: `--samples <n>` (default `1`), `--only <id,id>`, `--timeout-ms <ms>`, `--cli <path>`, `--work-dir <dir>`, `--out <path>`, `--json`, `--help`.

> **Pending work:** Controlled **cold-start agent trials** and **live installed-scanner comparisons** (against real `gitleaks`, `betterleaks`, `trivy`, `opengrep`, or `semgrep` binaries) remain pending and are not covered by this synthetic runner.

## Tests

Run the unit and integration test suites with:

```bash
npm run build && node --test scripts/benchmark-comparison.test.mjs scripts/run-comparison-benchmark.test.mjs
```

The suite covers pure helpers (`percentile`, `summarizeNumeric`, `validateTrialRecord`, `summarizeTrialCohort`, `compareCohorts`, `sanitizeComparisonReport`), strict refusal of invalid or mixed trial records, exclusion of incomplete or unverified trials from `timeToVerifiedFixMs` while preserving them in denominators, comparability guards against disjoint/unmatched/incompatible task distributions, agent model-mix and joint `task × model` confounding (including permuted tasks with identical margins, equivalent scaled proportions, and skew confined to verified fixes), developer non-regression, blank `--mode template` output, `--mode validate-trials` success/failure and privacy-redaction paths, explicit `unavailable` handling for missing external scanners, and a real end-to-end `runLocalComparison` run over disposable temporary copies.
