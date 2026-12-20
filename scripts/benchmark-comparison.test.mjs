import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_TASKS,
  REPO_ROOT,
  buildTrialTemplate,
  compareCohorts,
  detectExternalScanners,
  formatComparisonReport,
  parseArgs,
  percentile,
  runLocalComparison,
  sanitizeComparisonReport,
  summarizeNumeric,
  summarizeTrialCohort,
  validateTrialRecord,
  validateTrialsDocument,
} from "./benchmark-comparison.mjs";

const SCRIPT_PATH = join(REPO_ROOT, "scripts", "benchmark-comparison.mjs");
const TEST_DIR = dirname(fileURLToPath(import.meta.url));

// Assembled at runtime so secret-like literals do not sit verbatim in test source.
const FAKE_SECRET = ["sb_secret_", "unitTestFakeValueDoNotLeak1234"].join("");

function makeTempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "luregate-comparison-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function makeDeveloperTrial(overrides = {}) {
  return {
    trialId: "dev-luregate-1",
    taskId: "demo-invoices-secret-and-rls",
    trialType: "developer",
    workflow: "luregate",
    completed: true,
    completionRate: 1,
    timeToVerifiedFixMs: 120_000,
    commandCount: 3,
    retryCount: 0,
    humanInterventions: 0,
    verifiedLegitimateAndForbiddenAccess: true,
    ...overrides,
  };
}

function makeAgentTrial(overrides = {}) {
  return {
    trialId: "agent-luregate-1",
    taskId: "demo-invoices-secret-and-rls",
    trialType: "agent",
    workflow: "luregate",
    model: "test-model-alpha",
    promptHash: "sha256:0123456789abcdef",
    tokensIn: 1_200,
    tokensOut: 350,
    completed: true,
    completionRate: 1,
    timeToVerifiedFixMs: 45_000,
    commandCount: 4,
    retryCount: 1,
    humanInterventions: 0,
    verifiedLegitimateAndForbiddenAccess: true,
    ...overrides,
  };
}

function runCli(args, env = process.env) {
  return spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    cwd: REPO_ROOT,
    env,
    encoding: "utf8",
    timeout: 60_000,
  });
}

function assertNoAbsolutePaths(value, pathLabel = "$") {
  if (typeof value === "string") {
    assert.equal(value.includes(REPO_ROOT), false, `${pathLabel} leaked REPO_ROOT: ${value}`);
    assert.equal(value.includes(homedir()), false, `${pathLabel} leaked homedir: ${value}`);
    assert.equal(
      /(^|[\s"'`(=:,])(\/(?:home|Users|tmp|var|opt|root|srv|mnt|media|private|etc|usr|nix)\/[^\s"'`),;]+)/.test(value),
      false,
      `${pathLabel} leaked POSIX absolute path: ${value}`,
    );
    assert.equal(
      /(^|[\s"'`(=:,])([A-Za-z]:[\\/][^\s"'`),;]+)/.test(value),
      false,
      `${pathLabel} leaked Windows absolute path: ${value}`,
    );
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertNoAbsolutePaths(item, `${pathLabel}[${index}]`));
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, val] of Object.entries(value)) {
      assertNoAbsolutePaths(val, `${pathLabel}.${key}`);
    }
  }
}

test("percentile and summarizeNumeric compute median and p95 accurately", () => {
  assert.equal(percentile([], 95), null);
  assert.equal(percentile([10], 95), 10);
  assert.equal(percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 50), 5);
  assert.equal(percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 95), 10);

  assert.equal(summarizeNumeric([]), null);
  const summary = summarizeNumeric([40, 10, 30, 20]);
  assert.deepEqual(summary, {
    count: 4,
    min: 10,
    median: 25,
    p95: 40,
    max: 40,
    mean: 25,
  });
});

test("validateTrialRecord enforces strict developer vs agent separation and required fields", () => {
  assert.equal(validateTrialRecord(makeDeveloperTrial()).ok, true);
  assert.equal(validateTrialRecord(makeAgentTrial()).ok, true);
  assert.equal(validateTrialRecord(makeAgentTrial({ promptHash: undefined, prompt: "Fix RLS" })).ok, true);

  // Reject invalid or mixed trialType
  assert.equal(validateTrialRecord(makeDeveloperTrial({ trialType: "human" })).ok, false);
  assert.equal(validateTrialRecord(makeDeveloperTrial({ trialType: "mixed" })).ok, false);
  assert.equal(validateTrialRecord(makeDeveloperTrial({ workflow: "other" })).ok, false);

  // Reject developer trial carrying agent-only fields
  const devWithModel = validateTrialRecord(makeDeveloperTrial({ model: "gpt-test" }));
  assert.equal(devWithModel.ok, false);
  assert.match(devWithModel.errors.join("\n"), /agent-only field "model"/);

  const devWithTokens = validateTrialRecord(makeDeveloperTrial({ tokensIn: 100 }));
  assert.equal(devWithTokens.ok, false);
  assert.match(devWithTokens.errors.join("\n"), /agent-only field "tokensIn"/);

  // Reject agent trials missing model, prompt/promptHash, tokensIn, or tokensOut
  const missingModel = validateTrialRecord(makeAgentTrial({ model: "" }));
  assert.equal(missingModel.ok, false);
  assert.match(missingModel.errors.join("\n"), /"model"/);

  const missingPrompt = validateTrialRecord(makeAgentTrial({ promptHash: "", prompt: undefined }));
  assert.equal(missingPrompt.ok, false);
  assert.match(missingPrompt.errors.join("\n"), /"prompt" or "promptHash"/);

  const missingTokensIn = validateTrialRecord(makeAgentTrial({ tokensIn: undefined }));
  assert.equal(missingTokensIn.ok, false);
  assert.match(missingTokensIn.errors.join("\n"), /"tokensIn"/);

  const missingTokensOut = validateTrialRecord(makeAgentTrial({ tokensOut: -5 }));
  assert.equal(missingTokensOut.ok, false);
  assert.match(missingTokensOut.errors.join("\n"), /"tokensOut"/);

  // Unfinished or unverified trials may omit timeToVerifiedFixMs (null) or keep a legacy numeric value.
  assert.equal(
    validateTrialRecord(
      makeDeveloperTrial({ completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    ).ok,
    true,
  );
  assert.equal(
    validateTrialRecord(
      makeDeveloperTrial({ completed: true, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    ).ok,
    true,
  );
  assert.equal(
    validateTrialRecord(
      makeDeveloperTrial({ completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: null }),
    ).ok,
    true,
  );
  assert.equal(
    validateTrialRecord(
      makeDeveloperTrial({ completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: 300 }),
    ).ok,
    true,
  );
  // Concluded and verified trials must provide a finite non-negative timeToVerifiedFixMs.
  const verifiedNullTime = validateTrialRecord(
    makeDeveloperTrial({ completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: null }),
  );
  assert.equal(verifiedNullTime.ok, false);
  assert.match(verifiedNullTime.errors.join("\n"), /completed and verified trials/);

  // Reject missing/out-of-range common metrics
  const badMetrics = validateTrialRecord(
    makeDeveloperTrial({
      completionRate: 1.5,
      timeToVerifiedFixMs: -1,
      commandCount: 1.5,
      retryCount: -1,
      humanInterventions: null,
      verifiedLegitimateAndForbiddenAccess: "yes",
    }),
  );
  assert.equal(badMetrics.ok, false);
  assert.ok(badMetrics.errors.length >= 6);
});

test("summarizeTrialCohort separates developer and agent cohorts strictly", () => {
  const trials = [
    makeDeveloperTrial({ trialId: "d1", timeToVerifiedFixMs: 100, commandCount: 2, completed: true }),
    makeDeveloperTrial({ trialId: "d2", timeToVerifiedFixMs: 300, commandCount: 6, completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false }),
    makeAgentTrial({ trialId: "a1", timeToVerifiedFixMs: 50, commandCount: 3, tokensIn: 1000, tokensOut: 200, model: "model-a" }),
    makeAgentTrial({ trialId: "a2", timeToVerifiedFixMs: 150, commandCount: 5, tokensIn: 2000, tokensOut: 400, model: "model-b" }),
  ];

  const dev = summarizeTrialCohort(trials, "developer");
  assert.equal(dev.trialType, "developer");
  assert.equal(dev.count, 2);
  assert.equal(dev.completedCount, 1);
  assert.equal(dev.incompleteCount, 1);
  assert.equal(dev.completionRate, 0.5);
  assert.equal(dev.verifiedAccessRate, 0.5);
  assert.equal(dev.verifiedFixCount, 1);
  assert.equal(dev.verifiedFixRate, 0.5);
  // Incomplete/unverified attempt d2 (300ms) is excluded from timeToVerifiedFixMs, kept in count/commandCount.
  assert.equal(dev.timeToVerifiedFixMs.count, 1);
  assert.equal(dev.timeToVerifiedFixMs.median, 100);
  assert.equal(dev.timeToVerifiedFixMs.p95, 100);
  assert.equal(dev.commandCount.median, 4);
  assert.deepEqual(dev.taskIds, ["demo-invoices-secret-and-rls"]);
  assert.deepEqual(dev.taskCounts, { "demo-invoices-secret-and-rls": 2 });
  assert.equal("tokensIn" in dev, false);
  assert.equal("models" in dev, false);

  const agent = summarizeTrialCohort(trials, "agent");
  assert.equal(agent.trialType, "agent");
  assert.equal(agent.count, 2);
  assert.equal(agent.incompleteCount, 0);
  assert.equal(agent.completionRate, 1);
  assert.equal(agent.verifiedFixCount, 2);
  assert.equal(agent.verifiedFixRate, 1);
  assert.equal(agent.timeToVerifiedFixMs.count, 2);
  assert.equal(agent.timeToVerifiedFixMs.median, 100);
  assert.equal(agent.timeToVerifiedFixMs.p95, 150);
  assert.deepEqual(agent.models, ["model-a", "model-b"]);
  assert.equal(agent.tokensIn.median, 1500);
  assert.equal(agent.tokensOut.median, 300);
  assert.equal(agent.totalTokens.median, 1800);

  const empty = summarizeTrialCohort([], "agent");
  assert.equal(empty.count, 0);
  assert.equal(empty.incompleteCount, 0);
  assert.equal(empty.verifiedFixCount, 0);
  assert.equal(empty.verifiedFixRate, null);
  assert.equal(empty.completionRate, null);
  assert.deepEqual(empty.taskIds, []);
  assert.deepEqual(empty.taskCounts, {});
  assert.deepEqual(empty.models, []);
  assert.throws(() => summarizeTrialCohort(trials, "blended"), /strictly "developer" or "agent"/);
});

test("summarizeTrialCohort excludes completed-unverified and incomplete-verified trials from timeToVerifiedFixMs", () => {
  const trials = [
    makeDeveloperTrial({ trialId: "ok-1", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 200, commandCount: 4 }),
    makeDeveloperTrial({ trialId: "fast-unverified", completed: true, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: 10, commandCount: 2 }),
    makeDeveloperTrial({ trialId: "incomplete-verified", completed: false, completionRate: 0.75, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 20, commandCount: 3 }),
    makeDeveloperTrial({ trialId: "incomplete-null", completed: false, completionRate: 0, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null, commandCount: 5 }),
    makeDeveloperTrial({ trialId: "ok-2", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 400, commandCount: 6 }),
  ];

  const dev = summarizeTrialCohort(trials, "developer");
  assert.equal(dev.count, 5);
  assert.equal(dev.completedCount, 3);
  assert.equal(dev.incompleteCount, 2);
  assert.equal(dev.completionRate, 0.6);
  assert.equal(dev.verifiedAccessCount, 3);
  assert.equal(dev.verifiedAccessRate, 0.6);
  assert.equal(dev.verifiedFixCount, 2);
  assert.equal(dev.verifiedFixRate, 0.4);
  assert.equal(dev.reportedCompletionRate.count, 5);
  assert.equal(dev.timeToVerifiedFixMs.count, 2);
  assert.equal(dev.timeToVerifiedFixMs.min, 200);
  assert.equal(dev.timeToVerifiedFixMs.median, 300);
  assert.equal(dev.timeToVerifiedFixMs.max, 400);
  assert.equal(dev.commandCount.count, 5);
  assert.equal(dev.commandCount.median, 4);

  const onlyIncomplete = summarizeTrialCohort(
    [
      makeAgentTrial({ trialId: "a-inc-1", completed: false, completionRate: 0.25, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
      makeAgentTrial({ trialId: "a-inc-2", completed: true, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: 500 }),
    ],
    "agent",
  );
  assert.equal(onlyIncomplete.count, 2);
  assert.equal(onlyIncomplete.completionRate, 0.5);
  assert.equal(onlyIncomplete.verifiedFixCount, 0);
  assert.equal(onlyIncomplete.verifiedFixRate, 0);
  assert.equal(onlyIncomplete.timeToVerifiedFixMs, null);
});

test("compareCohorts computes per-cohort deltas without pooling developer and agent trials", () => {
  const trials = [
    makeDeveloperTrial({ trialId: "d-lg", workflow: "luregate", timeToVerifiedFixMs: 90, commandCount: 2, retryCount: 0, humanInterventions: 0 }),
    makeDeveloperTrial({ trialId: "d-ds", workflow: "direct-scanners", timeToVerifiedFixMs: 180, commandCount: 5, retryCount: 2, humanInterventions: 1, completed: false, completionRate: 0, verifiedLegitimateAndForbiddenAccess: false }),
    makeAgentTrial({ trialId: "a-lg", workflow: "luregate", timeToVerifiedFixMs: 40, commandCount: 3, retryCount: 0, tokensIn: 800, tokensOut: 200 }),
    makeAgentTrial({ trialId: "a-ds", workflow: "direct-scanners", timeToVerifiedFixMs: 100, commandCount: 7, retryCount: 3, tokensIn: 1600, tokensOut: 600 }),
  ];

  const comparison = compareCohorts(trials);
  assert.equal(comparison.cohortSeparation, "strict");
  assert.equal(comparison.cohorts.developer.status, "comparable");
  assert.equal(comparison.cohorts.developer.comparable, true);
  assert.equal(comparison.cohorts.agent.status, "comparable");
  assert.equal(comparison.cohorts.agent.comparable, true);
  // Developer direct-scanners trial is incomplete/unverified, so verified-fix timing delta must be omitted.
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, null);
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.timeToVerifiedFixP95Ms, null);
  assert.equal(comparison.cohorts.developer.timeToVerifiedFixComparability.status, "insufficient-verified-trials");
  assert.equal(comparison.cohorts.developer.timeToVerifiedFixComparability.comparable, false);
  assert.deepEqual(comparison.cohorts.developer.timeToVerifiedFixComparability.reasons, ["missing-verified-direct-scanners-trials"]);
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.commandCountMedian, -3);
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.humanInterventionsMedian, -1);
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.completionRate, 1);
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.verifiedFixRate, 1);
  assert.equal("totalTokensMedian" in comparison.cohorts.developer.deltaLuregateMinusDirect, false);

  assert.equal(comparison.cohorts.agent.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, -60);
  assert.equal(comparison.cohorts.agent.deltaLuregateMinusDirect.totalTokensMedian, -1200);
  assert.equal(comparison.cohorts.agent.deltaLuregateMinusDirect.retryCountMedian, -3);

  const partial = compareCohorts([makeAgentTrial({ trialId: "only-agent-lg", workflow: "luregate" })]);
  assert.equal(partial.cohorts.developer.status, "no-trials");
  assert.equal(partial.cohorts.developer.comparable, false);
  assert.equal(partial.cohorts.developer.deltaLuregateMinusDirect, null);
  assert.equal(partial.cohorts.agent.status, "partial");
  assert.equal(partial.cohorts.agent.comparable, false);
  assert.equal(partial.cohorts.agent.deltaLuregateMinusDirect, null);
});

test("compareCohorts blocks misleading deltas for disjoint, unmatched, and incompatible task distributions", () => {
  // 1. Disjoint tasks
  const disjoint = compareCohorts([
    makeDeveloperTrial({ trialId: "d-lg", workflow: "luregate", taskId: "demo-invoices-secret-and-rls", timeToVerifiedFixMs: 50 }),
    makeDeveloperTrial({ trialId: "d-ds", workflow: "direct-scanners", taskId: "demo-invoices-deny-all-rls", timeToVerifiedFixMs: 500 }),
  ]);
  assert.equal(disjoint.cohorts.developer.status, "non-comparable");
  assert.equal(disjoint.cohorts.developer.comparable, false);
  assert.deepEqual(disjoint.cohorts.developer.comparabilityReasons, ["disjoint-tasks"]);
  assert.equal(disjoint.cohorts.developer.taskComparison.status, "disjoint-tasks");
  assert.equal(disjoint.cohorts.developer.deltaLuregateMinusDirect, null);

  // 2. Partial overlap / unmatched tasks
  const unmatched = compareCohorts([
    makeAgentTrial({ trialId: "a-lg-1", workflow: "luregate", taskId: "task-a", timeToVerifiedFixMs: 40 }),
    makeAgentTrial({ trialId: "a-lg-2", workflow: "luregate", taskId: "task-b", timeToVerifiedFixMs: 200 }),
    makeAgentTrial({ trialId: "a-ds-1", workflow: "direct-scanners", taskId: "task-a", timeToVerifiedFixMs: 80 }),
  ]);
  assert.equal(unmatched.cohorts.agent.status, "non-comparable");
  assert.equal(unmatched.cohorts.agent.comparable, false);
  assert.deepEqual(unmatched.cohorts.agent.comparabilityReasons, ["unmatched-tasks", "task-distribution-mismatch"]);
  assert.deepEqual(unmatched.cohorts.agent.taskComparison.sharedTaskIds, ["task-a"]);
  assert.deepEqual(unmatched.cohorts.agent.taskComparison.luregateOnlyTaskIds, ["task-b"]);
  assert.deepEqual(unmatched.cohorts.agent.taskComparison.directScannersOnlyTaskIds, []);
  assert.equal(unmatched.cohorts.agent.deltaLuregateMinusDirect, null);

  // 3. Same task set, incompatible task proportions (2/3 vs 1/3)
  const skewed = compareCohorts([
    makeDeveloperTrial({ trialId: "s-lg-1", workflow: "luregate", taskId: "task-easy", timeToVerifiedFixMs: 10 }),
    makeDeveloperTrial({ trialId: "s-lg-2", workflow: "luregate", taskId: "task-easy", timeToVerifiedFixMs: 12 }),
    makeDeveloperTrial({ trialId: "s-lg-3", workflow: "luregate", taskId: "task-hard", timeToVerifiedFixMs: 300 }),
    makeDeveloperTrial({ trialId: "s-ds-1", workflow: "direct-scanners", taskId: "task-easy", timeToVerifiedFixMs: 11 }),
    makeDeveloperTrial({ trialId: "s-ds-2", workflow: "direct-scanners", taskId: "task-hard", timeToVerifiedFixMs: 310 }),
    makeDeveloperTrial({ trialId: "s-ds-3", workflow: "direct-scanners", taskId: "task-hard", timeToVerifiedFixMs: 320 }),
  ]);
  assert.equal(skewed.cohorts.developer.status, "non-comparable");
  assert.equal(skewed.cohorts.developer.comparable, false);
  assert.deepEqual(skewed.cohorts.developer.comparabilityReasons, ["task-distribution-mismatch"]);
  assert.equal(skewed.cohorts.developer.taskComparison.distributionsMatch, false);
  assert.equal(skewed.cohorts.developer.taskComparison.mismatchedTasks.length, 2);
  assert.equal(skewed.cohorts.developer.deltaLuregateMinusDirect, null);

  // 4. Matching proportions with different sample sizes (50/50 vs 50/50) remains comparable
  const scaled = compareCohorts([
    makeDeveloperTrial({ trialId: "p-lg-1", workflow: "luregate", taskId: "task-a", timeToVerifiedFixMs: 100 }),
    makeDeveloperTrial({ trialId: "p-lg-2", workflow: "luregate", taskId: "task-b", timeToVerifiedFixMs: 200 }),
    makeDeveloperTrial({ trialId: "p-ds-1", workflow: "direct-scanners", taskId: "task-a", timeToVerifiedFixMs: 150 }),
    makeDeveloperTrial({ trialId: "p-ds-2", workflow: "direct-scanners", taskId: "task-a", timeToVerifiedFixMs: 150 }),
    makeDeveloperTrial({ trialId: "p-ds-3", workflow: "direct-scanners", taskId: "task-b", timeToVerifiedFixMs: 250 }),
    makeDeveloperTrial({ trialId: "p-ds-4", workflow: "direct-scanners", taskId: "task-b", timeToVerifiedFixMs: 250 }),
  ]);
  assert.equal(scaled.cohorts.developer.status, "comparable");
  assert.equal(scaled.cohorts.developer.taskComparison.exactCountsMatch, false);
  assert.equal(scaled.cohorts.developer.taskComparison.distributionsMatch, true);
  assert.equal(scaled.cohorts.developer.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, -50);

  // 5. Same overall task mix, but disjoint concluded+verified subsets (survivorship/task-mix skew)
  const verifiedSkew = compareCohorts([
    makeAgentTrial({ trialId: "v-lg-a", workflow: "luregate", taskId: "task-a", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 10 }),
    makeAgentTrial({ trialId: "v-lg-b", workflow: "luregate", taskId: "task-b", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    makeAgentTrial({ trialId: "v-ds-a", workflow: "direct-scanners", taskId: "task-a", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    makeAgentTrial({ trialId: "v-ds-b", workflow: "direct-scanners", taskId: "task-b", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 500 }),
  ]);
  assert.equal(verifiedSkew.cohorts.agent.status, "comparable");
  assert.equal(verifiedSkew.cohorts.agent.timeToVerifiedFixComparability.status, "disjoint-tasks");
  assert.equal(verifiedSkew.cohorts.agent.timeToVerifiedFixComparability.comparable, false);
  assert.equal(verifiedSkew.cohorts.agent.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, null);
  assert.equal(verifiedSkew.cohorts.agent.deltaLuregateMinusDirect.timeToVerifiedFixP95Ms, null);
  assert.equal(verifiedSkew.cohorts.agent.deltaLuregateMinusDirect.completionRate, 0);
  assert.equal(verifiedSkew.cohorts.agent.deltaLuregateMinusDirect.verifiedFixRate, 0);
});

test("compareCohorts handles mixed developer/agent non-comparability independently and reports cleanly", () => {
  const mixed = validateTrialsDocument({
    trials: [
      // Developer cohort is comparable
      makeDeveloperTrial({ trialId: "d-lg", workflow: "luregate", taskId: "task-a", timeToVerifiedFixMs: 100 }),
      makeDeveloperTrial({ trialId: "d-ds", workflow: "direct-scanners", taskId: "task-a", timeToVerifiedFixMs: 140 }),
      // Agent cohort is disjoint (non-comparable)
      makeAgentTrial({ trialId: "a-lg", workflow: "luregate", taskId: "task-a", timeToVerifiedFixMs: 30 }),
      makeAgentTrial({ trialId: "a-ds", workflow: "direct-scanners", taskId: "task-b", timeToVerifiedFixMs: 90 }),
    ],
  });
  assert.equal(mixed.ok, true);
  assert.equal(mixed.developerCount, 2);
  assert.equal(mixed.agentCount, 2);
  assert.equal(mixed.comparison.cohorts.developer.status, "comparable");
  assert.equal(mixed.comparison.cohorts.developer.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, -40);
  assert.equal(mixed.comparison.cohorts.agent.status, "non-comparable");
  assert.equal(mixed.comparison.cohorts.agent.deltaLuregateMinusDirect, null);
  assert.equal("modelComparison" in mixed.comparison.cohorts.developer, false);
  assert.equal("taskModelComparison" in mixed.comparison.cohorts.developer, false);
  assert.equal("modelComparison" in mixed.comparison.cohorts.developer.timeToVerifiedFixComparability, false);
  assert.equal("taskModelComparison" in mixed.comparison.cohorts.developer.timeToVerifiedFixComparability, false);

  const formatted = formatComparisonReport(mixed);
  assert.match(formatted, /cohort=developer status=comparable/);
  assert.match(formatted, /cohort=agent status=non-comparable.*reasons=disjoint-tasks/);
});

test("compareCohorts blocks agent deltas when models differ on the same tasks", () => {
  // 1. Disjoint models on identical tasks
  const disjointModels = validateTrialsDocument([
    makeAgentTrial({ trialId: "dm-lg", workflow: "luregate", taskId: "task-a", model: "model-alpha", timeToVerifiedFixMs: 40, tokensIn: 500, tokensOut: 100 }),
    makeAgentTrial({ trialId: "dm-ds", workflow: "direct-scanners", taskId: "task-a", model: "model-beta", timeToVerifiedFixMs: 200, tokensIn: 2000, tokensOut: 500 }),
  ]);
  assert.equal(disjointModels.ok, true);
  const dmAgent = disjointModels.comparison.cohorts.agent;
  assert.equal(dmAgent.status, "non-comparable");
  assert.equal(dmAgent.comparable, false);
  assert.equal(dmAgent.taskComparison.comparable, true);
  assert.equal(dmAgent.modelComparison.status, "disjoint-models");
  assert.equal(dmAgent.modelComparison.comparable, false);
  assert.equal(dmAgent.taskModelComparison.status, "disjoint-task-model-pairs");
  assert.equal(dmAgent.taskModelComparison.comparable, false);
  assert.deepEqual(dmAgent.comparabilityReasons, ["disjoint-models", "disjoint-task-model-pairs"]);
  assert.equal(dmAgent.deltaLuregateMinusDirect, null);
  assert.equal(dmAgent.timeToVerifiedFixComparability.comparable, false);
  assert.deepEqual(dmAgent.timeToVerifiedFixComparability.reasons, ["disjoint-models", "disjoint-task-model-pairs"]);
  // Denominators and per-arm summaries stay intact.
  assert.equal(dmAgent.luregate.count, 1);
  assert.equal(dmAgent.directScanners.count, 1);
  assert.deepEqual(dmAgent.luregate.models, ["model-alpha"]);
  assert.deepEqual(dmAgent.directScanners.models, ["model-beta"]);
  assert.match(formatComparisonReport(disjointModels), /cohort=agent status=non-comparable.*reasons=disjoint-models,disjoint-task-model-pairs/);

  // 2. Partial model overlap on identical tasks
  const partialModels = compareCohorts([
    makeAgentTrial({ trialId: "pm-lg-1", workflow: "luregate", taskId: "task-a", model: "model-alpha" }),
    makeAgentTrial({ trialId: "pm-lg-2", workflow: "luregate", taskId: "task-a", model: "model-beta" }),
    makeAgentTrial({ trialId: "pm-ds-1", workflow: "direct-scanners", taskId: "task-a", model: "model-alpha" }),
  ]);
  assert.equal(partialModels.cohorts.agent.status, "non-comparable");
  assert.equal(partialModels.cohorts.agent.taskComparison.comparable, true);
  assert.deepEqual(partialModels.cohorts.agent.modelComparison.sharedModels, ["model-alpha"]);
  assert.deepEqual(partialModels.cohorts.agent.modelComparison.luregateOnlyModels, ["model-beta"]);
  assert.deepEqual(partialModels.cohorts.agent.comparabilityReasons, [
    "unmatched-models",
    "model-distribution-mismatch",
    "unmatched-task-model-pairs",
    "task-model-distribution-mismatch",
  ]);
  assert.equal(partialModels.cohorts.agent.deltaLuregateMinusDirect, null);

  // 3. Same models on same task, skewed model proportions (2/3 vs 1/3)
  const skewedModels = compareCohorts([
    makeAgentTrial({ trialId: "sm-lg-1", workflow: "luregate", taskId: "task-a", model: "model-alpha" }),
    makeAgentTrial({ trialId: "sm-lg-2", workflow: "luregate", taskId: "task-a", model: "model-alpha" }),
    makeAgentTrial({ trialId: "sm-lg-3", workflow: "luregate", taskId: "task-a", model: "model-beta" }),
    makeAgentTrial({ trialId: "sm-ds-1", workflow: "direct-scanners", taskId: "task-a", model: "model-alpha" }),
    makeAgentTrial({ trialId: "sm-ds-2", workflow: "direct-scanners", taskId: "task-a", model: "model-beta" }),
    makeAgentTrial({ trialId: "sm-ds-3", workflow: "direct-scanners", taskId: "task-a", model: "model-beta" }),
  ]);
  assert.equal(skewedModels.cohorts.agent.status, "non-comparable");
  assert.equal(skewedModels.cohorts.agent.taskComparison.comparable, true);
  assert.equal(skewedModels.cohorts.agent.modelComparison.status, "model-distribution-mismatch");
  assert.equal(skewedModels.cohorts.agent.taskModelComparison.status, "task-model-distribution-mismatch");
  assert.deepEqual(skewedModels.cohorts.agent.comparabilityReasons, [
    "model-distribution-mismatch",
    "task-model-distribution-mismatch",
  ]);
  assert.equal(skewedModels.cohorts.agent.deltaLuregateMinusDirect, null);
});

test("compareCohorts catches permuted task×model pairs with identical margins and allows equivalent scaled proportions", () => {
  // 1. Disjoint joint pairs with identical task AND model marginals
  const permutedDisjoint = compareCohorts([
    makeAgentTrial({ trialId: "pd-lg-1", workflow: "luregate", taskId: "task-a", model: "model-alpha", timeToVerifiedFixMs: 30 }),
    makeAgentTrial({ trialId: "pd-lg-2", workflow: "luregate", taskId: "task-b", model: "model-beta", timeToVerifiedFixMs: 60 }),
    makeAgentTrial({ trialId: "pd-ds-1", workflow: "direct-scanners", taskId: "task-a", model: "model-beta", timeToVerifiedFixMs: 90 }),
    makeAgentTrial({ trialId: "pd-ds-2", workflow: "direct-scanners", taskId: "task-b", model: "model-alpha", timeToVerifiedFixMs: 120 }),
  ]);
  const pd = permutedDisjoint.cohorts.agent;
  assert.equal(pd.taskComparison.comparable, true);
  assert.equal(pd.modelComparison.comparable, true);
  assert.equal(pd.taskModelComparison.comparable, false);
  assert.equal(pd.taskModelComparison.status, "disjoint-task-model-pairs");
  assert.equal(pd.status, "non-comparable");
  assert.equal(pd.comparable, false);
  assert.deepEqual(pd.comparabilityReasons, ["disjoint-task-model-pairs"]);
  assert.equal(pd.deltaLuregateMinusDirect, null);
  assert.equal(pd.timeToVerifiedFixComparability.comparable, false);
  assert.deepEqual(pd.timeToVerifiedFixComparability.reasons, ["disjoint-task-model-pairs"]);
  assert.deepEqual(pd.taskModelComparison.sharedPairs, []);
  assert.equal(pd.taskModelComparison.luregateOnlyPairs.length, 2);
  assert.equal(pd.taskModelComparison.directScannersOnlyPairs.length, 2);

  // 2. Shared joint pairs with identical task AND model marginals but permuted proportions (2:1 vs 1:2)
  const permutedSkew = compareCohorts([
    makeAgentTrial({ trialId: "ps-lg-1", workflow: "luregate", taskId: "task-a", model: "model-alpha" }),
    makeAgentTrial({ trialId: "ps-lg-2", workflow: "luregate", taskId: "task-a", model: "model-alpha" }),
    makeAgentTrial({ trialId: "ps-lg-3", workflow: "luregate", taskId: "task-a", model: "model-beta" }),
    makeAgentTrial({ trialId: "ps-lg-4", workflow: "luregate", taskId: "task-b", model: "model-alpha" }),
    makeAgentTrial({ trialId: "ps-lg-5", workflow: "luregate", taskId: "task-b", model: "model-beta" }),
    makeAgentTrial({ trialId: "ps-lg-6", workflow: "luregate", taskId: "task-b", model: "model-beta" }),
    makeAgentTrial({ trialId: "ps-ds-1", workflow: "direct-scanners", taskId: "task-a", model: "model-alpha" }),
    makeAgentTrial({ trialId: "ps-ds-2", workflow: "direct-scanners", taskId: "task-a", model: "model-beta" }),
    makeAgentTrial({ trialId: "ps-ds-3", workflow: "direct-scanners", taskId: "task-a", model: "model-beta" }),
    makeAgentTrial({ trialId: "ps-ds-4", workflow: "direct-scanners", taskId: "task-b", model: "model-alpha" }),
    makeAgentTrial({ trialId: "ps-ds-5", workflow: "direct-scanners", taskId: "task-b", model: "model-alpha" }),
    makeAgentTrial({ trialId: "ps-ds-6", workflow: "direct-scanners", taskId: "task-b", model: "model-beta" }),
  ]);
  const ps = permutedSkew.cohorts.agent;
  assert.equal(ps.taskComparison.comparable, true);
  assert.equal(ps.modelComparison.comparable, true);
  assert.equal(ps.taskModelComparison.status, "task-model-distribution-mismatch");
  assert.equal(ps.taskModelComparison.mismatchedPairs.length, 4);
  assert.equal(ps.status, "non-comparable");
  assert.deepEqual(ps.comparabilityReasons, ["task-model-distribution-mismatch"]);
  assert.equal(ps.deltaLuregateMinusDirect, null);

  // 3. Equivalent joint proportions with different sample sizes (1:1 vs 2:2) remain comparable
  const scaled = compareCohorts([
    makeAgentTrial({ trialId: "sc-lg-1", workflow: "luregate", taskId: "task-a", model: "model-alpha", timeToVerifiedFixMs: 100, tokensIn: 800, tokensOut: 200 }),
    makeAgentTrial({ trialId: "sc-lg-2", workflow: "luregate", taskId: "task-b", model: "model-beta", timeToVerifiedFixMs: 200, tokensIn: 1600, tokensOut: 400 }),
    makeAgentTrial({ trialId: "sc-ds-1", workflow: "direct-scanners", taskId: "task-a", model: "model-alpha", timeToVerifiedFixMs: 150, tokensIn: 1100, tokensOut: 300 }),
    makeAgentTrial({ trialId: "sc-ds-2", workflow: "direct-scanners", taskId: "task-a", model: "model-alpha", timeToVerifiedFixMs: 150, tokensIn: 1100, tokensOut: 300 }),
    makeAgentTrial({ trialId: "sc-ds-3", workflow: "direct-scanners", taskId: "task-b", model: "model-beta", timeToVerifiedFixMs: 250, tokensIn: 1900, tokensOut: 500 }),
    makeAgentTrial({ trialId: "sc-ds-4", workflow: "direct-scanners", taskId: "task-b", model: "model-beta", timeToVerifiedFixMs: 250, tokensIn: 1900, tokensOut: 500 }),
  ]);
  const sc = scaled.cohorts.agent;
  assert.equal(sc.status, "comparable");
  assert.equal(sc.comparable, true);
  assert.deepEqual(sc.comparabilityReasons, []);
  assert.equal(sc.taskModelComparison.exactCountsMatch, false);
  assert.equal(sc.taskModelComparison.distributionsMatch, true);
  assert.equal(sc.taskModelComparison.comparable, true);
  assert.equal(sc.timeToVerifiedFixComparability.comparable, true);
  assert.equal(sc.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, -50);
  assert.equal(sc.deltaLuregateMinusDirect.timeToVerifiedFixP95Ms, -50);
  assert.equal(sc.deltaLuregateMinusDirect.totalTokensMedian, -400);
});

test("compareCohorts omits only verified-time deltas when agent model-mix skew is confined to verified fixes", () => {
  // 1. Overall joint distribution matches, verified subset has same task but disjoint models
  const verifiedModelSkew = validateTrialsDocument([
    makeAgentTrial({ trialId: "vm-lg-1", workflow: "luregate", taskId: "task-a", model: "model-alpha", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 10, commandCount: 2 }),
    makeAgentTrial({ trialId: "vm-lg-2", workflow: "luregate", taskId: "task-a", model: "model-beta", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null, commandCount: 4 }),
    makeAgentTrial({ trialId: "vm-ds-1", workflow: "direct-scanners", taskId: "task-a", model: "model-alpha", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null, commandCount: 6 }),
    makeAgentTrial({ trialId: "vm-ds-2", workflow: "direct-scanners", taskId: "task-a", model: "model-beta", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 500, commandCount: 8 }),
  ]);
  const vm = verifiedModelSkew.comparison.cohorts.agent;
  assert.equal(vm.status, "comparable");
  assert.equal(vm.taskModelComparison.comparable, true);
  assert.equal(vm.deltaLuregateMinusDirect.completionRate, 0);
  assert.equal(vm.deltaLuregateMinusDirect.verifiedFixRate, 0);
  assert.equal(vm.deltaLuregateMinusDirect.commandCountMedian, -4);
  assert.equal(vm.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, null);
  assert.equal(vm.deltaLuregateMinusDirect.timeToVerifiedFixP95Ms, null);
  assert.equal(vm.timeToVerifiedFixComparability.comparable, false);
  assert.equal(vm.timeToVerifiedFixComparability.status, "disjoint-models");
  assert.deepEqual(vm.timeToVerifiedFixComparability.reasons, ["disjoint-models", "disjoint-task-model-pairs"]);
  assert.equal(vm.timeToVerifiedFixComparability.modelComparison.status, "disjoint-models");
  assert.equal(vm.timeToVerifiedFixComparability.taskModelComparison.status, "disjoint-task-model-pairs");
  assert.match(
    formatComparisonReport(verifiedModelSkew),
    /timeToVerifiedFixDelta: omitted \(disjoint-models,disjoint-task-model-pairs\)/,
  );

  // 2. Overall joint matches, verified subset has identical task AND model margins but permuted pairs
  const verifiedPermuted = compareCohorts([
    makeAgentTrial({ trialId: "vp-lg-1", workflow: "luregate", taskId: "task-a", model: "model-alpha", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 20 }),
    makeAgentTrial({ trialId: "vp-lg-2", workflow: "luregate", taskId: "task-b", model: "model-beta", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 40 }),
    makeAgentTrial({ trialId: "vp-lg-3", workflow: "luregate", taskId: "task-a", model: "model-beta", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    makeAgentTrial({ trialId: "vp-lg-4", workflow: "luregate", taskId: "task-b", model: "model-alpha", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    makeAgentTrial({ trialId: "vp-ds-1", workflow: "direct-scanners", taskId: "task-a", model: "model-alpha", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    makeAgentTrial({ trialId: "vp-ds-2", workflow: "direct-scanners", taskId: "task-b", model: "model-beta", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    makeAgentTrial({ trialId: "vp-ds-3", workflow: "direct-scanners", taskId: "task-a", model: "model-beta", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 300 }),
    makeAgentTrial({ trialId: "vp-ds-4", workflow: "direct-scanners", taskId: "task-b", model: "model-alpha", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 500 }),
  ]);
  const vp = verifiedPermuted.cohorts.agent;
  assert.equal(vp.status, "comparable");
  assert.equal(vp.deltaLuregateMinusDirect.verifiedFixRate, 0);
  assert.equal(vp.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, null);
  assert.equal(vp.deltaLuregateMinusDirect.timeToVerifiedFixP95Ms, null);
  assert.equal(vp.timeToVerifiedFixComparability.comparable, false);
  assert.equal(vp.timeToVerifiedFixComparability.status, "disjoint-task-model-pairs");
  assert.deepEqual(vp.timeToVerifiedFixComparability.reasons, ["disjoint-task-model-pairs"]);
  assert.equal(vp.timeToVerifiedFixComparability.modelComparison.comparable, true);
  assert.equal(vp.timeToVerifiedFixComparability.taskModelComparison.comparable, false);

  // 3. Overall joint matches, verified subset shares all pairs but with skewed proportions (2:1 vs 1:2)
  const verifiedRatioSkew = compareCohorts([
    makeAgentTrial({ trialId: "vr-lg-1", workflow: "luregate", taskId: "task-a", model: "model-alpha", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 10 }),
    makeAgentTrial({ trialId: "vr-lg-2", workflow: "luregate", taskId: "task-a", model: "model-alpha", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 20 }),
    makeAgentTrial({ trialId: "vr-lg-3", workflow: "luregate", taskId: "task-a", model: "model-beta", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 30 }),
    makeAgentTrial({ trialId: "vr-lg-4", workflow: "luregate", taskId: "task-a", model: "model-beta", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    makeAgentTrial({ trialId: "vr-ds-1", workflow: "direct-scanners", taskId: "task-a", model: "model-alpha", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 100 }),
    makeAgentTrial({ trialId: "vr-ds-2", workflow: "direct-scanners", taskId: "task-a", model: "model-alpha", completed: false, completionRate: 0.5, verifiedLegitimateAndForbiddenAccess: false, timeToVerifiedFixMs: null }),
    makeAgentTrial({ trialId: "vr-ds-3", workflow: "direct-scanners", taskId: "task-a", model: "model-beta", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 200 }),
    makeAgentTrial({ trialId: "vr-ds-4", workflow: "direct-scanners", taskId: "task-a", model: "model-beta", completed: true, verifiedLegitimateAndForbiddenAccess: true, timeToVerifiedFixMs: 300 }),
  ]);
  const vr = verifiedRatioSkew.cohorts.agent;
  assert.equal(vr.status, "comparable");
  assert.equal(vr.deltaLuregateMinusDirect.verifiedFixRate, 0);
  assert.equal(vr.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, null);
  assert.equal(vr.deltaLuregateMinusDirect.timeToVerifiedFixP95Ms, null);
  assert.equal(vr.timeToVerifiedFixComparability.status, "model-distribution-mismatch");
  assert.deepEqual(vr.timeToVerifiedFixComparability.reasons, [
    "model-distribution-mismatch",
    "task-model-distribution-mismatch",
  ]);
});

test("compareCohorts preserves developer cohort behavior alongside non-comparable agent model mix", () => {
  const res = compareCohorts([
    // Developer cohort stays strictly task-based and comparable
    makeDeveloperTrial({ trialId: "dev-nr-lg-1", workflow: "luregate", taskId: "task-a", timeToVerifiedFixMs: 100, commandCount: 2 }),
    makeDeveloperTrial({ trialId: "dev-nr-lg-2", workflow: "luregate", taskId: "task-b", timeToVerifiedFixMs: 200, commandCount: 4 }),
    makeDeveloperTrial({ trialId: "dev-nr-ds-1", workflow: "direct-scanners", taskId: "task-a", timeToVerifiedFixMs: 150, commandCount: 5 }),
    makeDeveloperTrial({ trialId: "dev-nr-ds-2", workflow: "direct-scanners", taskId: "task-b", timeToVerifiedFixMs: 250, commandCount: 7 }),
    // Agent cohort has permuted task×model pairs and must be blocked
    makeAgentTrial({ trialId: "ag-nr-lg-1", workflow: "luregate", taskId: "task-a", model: "model-alpha", timeToVerifiedFixMs: 20 }),
    makeAgentTrial({ trialId: "ag-nr-lg-2", workflow: "luregate", taskId: "task-b", model: "model-beta", timeToVerifiedFixMs: 40 }),
    makeAgentTrial({ trialId: "ag-nr-ds-1", workflow: "direct-scanners", taskId: "task-a", model: "model-beta", timeToVerifiedFixMs: 80 }),
    makeAgentTrial({ trialId: "ag-nr-ds-2", workflow: "direct-scanners", taskId: "task-b", model: "model-alpha", timeToVerifiedFixMs: 100 }),
  ]);

  const dev = res.cohorts.developer;
  assert.equal(dev.status, "comparable");
  assert.equal(dev.comparable, true);
  assert.deepEqual(dev.comparabilityReasons, []);
  assert.equal(dev.luregate.count, 2);
  assert.equal(dev.directScanners.count, 2);
  assert.equal(dev.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, -50);
  assert.equal(dev.deltaLuregateMinusDirect.commandCountMedian, -3);
  assert.equal("modelComparison" in dev, false);
  assert.equal("taskModelComparison" in dev, false);
  assert.equal("modelComparison" in dev.timeToVerifiedFixComparability, false);
  assert.equal("taskModelComparison" in dev.timeToVerifiedFixComparability, false);

  const agent = res.cohorts.agent;
  assert.equal(agent.status, "non-comparable");
  assert.deepEqual(agent.comparabilityReasons, ["disjoint-task-model-pairs"]);
  assert.equal(agent.deltaLuregateMinusDirect, null);
  assert.equal(agent.luregate.count, 2);
  assert.equal(agent.directScanners.count, 2);
});

test("compareCohorts handles delimiter-sensitive, whitespace-padded, and prototype-sensitive model names safely", () => {
  const delimiterCollision = compareCohorts([
    makeAgentTrial({ trialId: "dc-lg", workflow: "luregate", taskId: "task::a", model: "m1" }),
    makeAgentTrial({ trialId: "dc-ds", workflow: "direct-scanners", taskId: "task", model: "a::m1" }),
  ]);
  assert.equal(delimiterCollision.cohorts.agent.status, "non-comparable");
  assert.equal(delimiterCollision.cohorts.agent.taskModelComparison.status, "disjoint-task-model-pairs");

  const trimmedAndProto = compareCohorts([
    makeAgentTrial({ trialId: "tp-lg", workflow: "luregate", taskId: " __proto__ ", model: " constructor " }),
    makeAgentTrial({ trialId: "tp-ds", workflow: "direct-scanners", taskId: "__proto__", model: "constructor" }),
  ]);
  assert.equal(trimmedAndProto.cohorts.agent.status, "comparable");
  assert.deepEqual(trimmedAndProto.cohorts.agent.modelComparison.sharedModels, ["constructor"]);
  assert.equal(Object.hasOwn(trimmedAndProto.cohorts.agent.modelComparison.luregateModelCounts, "constructor"), true);
  assert.equal(Object.hasOwn(trimmedAndProto.cohorts.agent.taskComparison.luregateTaskCounts, "__proto__"), true);
});

test("validateTrialsDocument and sanitizeComparisonReport protect private fields and redact sensitive values", () => {
  const secretToken = FAKE_SECRET;
  const privatePrompt = "INTERNAL_RAW_PROMPT_SHOULD_NOT_APPEAR";
  const privateParticipant = "alice.internal@example.com";
  const privateNote = "confidential session note";

  const validDoc = validateTrialsDocument({
    trials: [
      makeDeveloperTrial({
        trialId: "priv-d-1",
        taskId: "task-a",
        participantCode: privateParticipant,
        notes: privateNote,
      }),
      makeAgentTrial({
        trialId: "priv-a-1",
        taskId: "task-a",
        model: `custom-model-${secretToken}`,
        prompt: privatePrompt,
        promptHash: undefined,
        notes: privateNote,
      }),
    ],
  });
  assert.equal(validDoc.ok, true);
  const serializedValid = JSON.stringify(validDoc);
  assert.equal(serializedValid.includes(secretToken), false);
  assert.equal(serializedValid.includes(privatePrompt), false);
  assert.equal(serializedValid.includes(privateParticipant), false);
  assert.equal(serializedValid.includes(privateNote), false);
  assert.match(serializedValid, /\[REDACTED_SECRET\]/);
  assert.equal(
    validDoc.comparison.cohorts.agent.modelComparison.luregateModels[0],
    "custom-model-[REDACTED_SECRET]",
  );
  assert.equal(
    validDoc.comparison.cohorts.agent.taskModelComparison.luregatePairs[0].model,
    "custom-model-[REDACTED_SECRET]",
  );
  const formatted = formatComparisonReport(validDoc);
  assert.equal(formatted.includes(privatePrompt), false);
  assert.equal(formatted.includes(privateParticipant), false);
  assert.equal(formatted.includes(privateNote), false);

  const dupDoc = validateTrialsDocument({
    trials: [
      makeDeveloperTrial({ trialId: `dup-${privateParticipant}-${secretToken}` }),
      makeDeveloperTrial({ trialId: `dup-${privateParticipant}-${secretToken}` }),
    ],
  });
  assert.equal(dupDoc.ok, false);
  const serializedDup = JSON.stringify(dupDoc);
  assert.equal(serializedDup.includes(privateParticipant), false);
  assert.equal(serializedDup.includes(secretToken), false);
  assert.match(serializedDup, /duplicate trialId/);
  const privateTask = validateTrialsDocument([makeDeveloperTrial({ taskId: privateParticipant })]);
  assert.equal(privateTask.ok, false);
  assert.equal(JSON.stringify(privateTask).includes(privateParticipant), false);
  const special = validateTrialsDocument([makeDeveloperTrial({ taskId: "__proto__" })]);
  assert.equal(special.comparison.cohorts.developer.luregate.taskCounts["__proto__"], 1);

  const extraDirty = sanitizeComparisonReport({
    url: "https://alice:s3cr3tpass@git.example.com/org/repo.git",
    email: "bob@company.example",
    key: ["AKIA", "0123456789ABCDEF"].join(""),
  });
  assert.equal(extraDirty.url.includes("s3cr3tpass"), false);
  assert.match(extraDirty.url, /\[REDACTED_CREDENTIALS\]@/);
  assert.equal(extraDirty.email, "[REDACTED_EMAIL]");
  assert.equal(extraDirty.key, "[REDACTED_SECRET]");
});

test("compareCohorts handles whitespace-padded taskId and prototype-sensitive taskId safely", () => {
  const res = compareCohorts([
    makeDeveloperTrial({ trialId: "p1", workflow: "luregate", taskId: " constructor " }),
    makeDeveloperTrial({ trialId: "p2", workflow: "direct-scanners", taskId: "constructor" }),
  ]);
  assert.equal(res.cohorts.developer.status, "comparable");
  assert.deepEqual(res.cohorts.developer.taskComparison.sharedTaskIds, ["constructor"]);
  assert.equal(Object.hasOwn(res.cohorts.developer.luregate.taskCounts, "constructor"), true);
  assert.equal(res.cohorts.developer.luregate.taskCounts.constructor, 1);
});

test("sanitizeComparisonReport removes local absolute paths and redacts secrets", () => {
  const dirty = {
    repo: REPO_ROOT,
    file: `${REPO_ROOT}/packages/cli/dist/bin.js`,
    home: `${homedir()}/.config/tool`,
    work: "/tmp/luregate-comparison-xyz/demo/before",
    win: "C:\\Users\\alice\\project\\secret.env",
    message: `Token leak ${FAKE_SECRET} and Bearer abcdefgh12345678`,
    relativeOk: "examples/demo-invoices/revisions/01-broken-rls",
    nested: [{ p: "/var/folders/ab/cd/tmp.json" }],
  };

  const clean = sanitizeComparisonReport(dirty, {
    extraRoots: [["/tmp/luregate-comparison-xyz", "<work>"]],
  });
  assert.equal(clean.repo, "<repo>");
  assert.equal(clean.file, "<repo>/packages/cli/dist/bin.js");
  assert.equal(clean.home, "<home>/.config/tool");
  assert.equal(clean.work, "<work>/demo/before");
  assert.equal(clean.relativeOk, "examples/demo-invoices/revisions/01-broken-rls");
  assert.equal(clean.message.includes(FAKE_SECRET), false);
  assert.match(clean.message, /\[REDACTED_SECRET\]/);
  assert.match(clean.message, /Bearer \[REDACTED_TOKEN\]/);
  assertNoAbsolutePaths(clean);
  // Input must not be mutated.
  assert.equal(dirty.repo, REPO_ROOT);
});

test("parseArgs validates required mode and option values", () => {
  assert.throws(() => parseArgs([]), /--mode is required/);
  assert.throws(() => parseArgs(["--mode", "nope"]), /Invalid --mode/);
  assert.throws(() => parseArgs(["--mode", "validate-trials"]), /--trials <path> is required/);
  assert.throws(() => parseArgs(["--mode", "run-local", "--repeats", "0"]), /positive integer/);

  const parsed = parseArgs(["--mode", "run-local", "--only", "demo-invoices-deny-all-rls", "--repeats", "2", "--json"]);
  assert.equal(parsed.mode, "run-local");
  assert.deepEqual(parsed.only, ["demo-invoices-deny-all-rls"]);
  assert.equal(parsed.repeats, 2);
  assert.equal(parsed.json, true);
});

test("CLI --mode template emits blank template with zero fabricated human or token values", (t) => {
  const dir = makeTempDir(t);
  const outPath = join(dir, "template.json");
  const res = runCli(["--mode", "template", "--out", outPath]);
  assert.equal(res.status, 0, res.stderr);

  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.template, true);
  assert.equal(parsed.tasks.length, DEFAULT_TASKS.length);
  assert.equal(parsed.trials.length, DEFAULT_TASKS.length * 4);
  for (const trial of parsed.trials) {
    assert.equal(trial.completed, null);
    assert.equal(trial.completionRate, null);
    assert.equal(trial.timeToVerifiedFixMs, null);
    assert.equal(trial.commandCount, null);
    assert.equal(trial.retryCount, null);
    assert.equal(trial.humanInterventions, null);
    assert.equal(trial.verifiedLegitimateAndForbiddenAccess, null);
    if (trial.trialType === "agent") {
      assert.equal(trial.model, null);
      assert.equal(trial.promptHash, null);
      assert.equal(trial.tokensIn, null);
      assert.equal(trial.tokensOut, null);
    }
  }
  assert.deepEqual(JSON.parse(readFileSync(outPath, "utf8")), parsed);
  assertNoAbsolutePaths(parsed);
  assert.deepEqual(buildTrialTemplate(["demo-invoices-deny-all-rls"]).trials.length, 4);
});

test("CLI --mode validate-trials accepts valid records and rejects invalid or incomplete agent trials", (t) => {
  const dir = makeTempDir(t);

  const validFile = join(dir, "valid.json");
  writeFileSync(
    validFile,
    JSON.stringify({
      trials: [
        makeDeveloperTrial({ trialId: "d1", workflow: "luregate" }),
        makeDeveloperTrial({ trialId: "d2", workflow: "direct-scanners", timeToVerifiedFixMs: 240_000 }),
        makeAgentTrial({ trialId: "a1", workflow: "luregate" }),
        makeAgentTrial({ trialId: "a2", workflow: "direct-scanners", tokensIn: 2400, tokensOut: 600 }),
      ],
    }),
  );
  const okRes = runCli(["--mode", "validate-trials", "--trials", validFile, "--json"]);
  assert.equal(okRes.status, 0, okRes.stderr);
  const okJson = JSON.parse(okRes.stdout);
  assert.equal(okJson.ok, true);
  assert.equal(okJson.developerCount, 2);
  assert.equal(okJson.agentCount, 2);
  assert.equal(okJson.comparison.cohortSeparation, "strict");
  assertNoAbsolutePaths(okJson);
  assert.match(formatComparisonReport(okJson), /cohort=developer status=comparable/);

  const nonComparableFile = join(dir, "non-comparable.json");
  writeFileSync(
    nonComparableFile,
    JSON.stringify({
      trials: [
        makeDeveloperTrial({ trialId: "nc-1", workflow: "luregate", taskId: "task-a" }),
        makeDeveloperTrial({ trialId: "nc-2", workflow: "direct-scanners", taskId: "task-b" }),
      ],
    }),
  );
  const ncRes = runCli(["--mode", "validate-trials", "--trials", nonComparableFile, "--json"]);
  assert.equal(ncRes.status, 0, ncRes.stderr);
  const ncJson = JSON.parse(ncRes.stdout);
  assert.equal(ncJson.ok, true);
  assert.equal(ncJson.comparison.cohorts.developer.status, "non-comparable");
  assert.equal(ncJson.comparison.cohorts.developer.deltaLuregateMinusDirect, null);
  assertNoAbsolutePaths(ncJson);
  assert.match(formatComparisonReport(ncJson), /status=non-comparable.*reasons=disjoint-tasks/);

  const brokenJsonFile = join(dir, "broken.json");
  writeFileSync(brokenJsonFile, "{not-json");
  const brokenRes = runCli(["--mode", "validate-trials", "--trials", brokenJsonFile]);
  assert.equal(brokenRes.status, 2);
  assert.equal(brokenRes.stderr.includes(brokenJsonFile), false);

  const invalidFile = join(dir, "invalid.json");
  writeFileSync(
    invalidFile,
    JSON.stringify({
      trials: [
        makeAgentTrial({ trialId: "a-bad", model: "", tokensIn: undefined, promptHash: "" }),
      ],
    }),
  );
  const badRes = runCli(["--mode", "validate-trials", "--trials", invalidFile, "--json"]);
  assert.equal(badRes.status, 1);
  const badJson = JSON.parse(badRes.stdout);
  assert.equal(badJson.ok, false);
  assert.ok(badJson.errors.length >= 3);
  assertNoAbsolutePaths(badJson);

  assert.equal(validateTrialsDocument({ nope: true }).ok, false);
  assert.equal(
    validateTrialsDocument([
      makeDeveloperTrial({ trialId: "dup" }),
      makeDeveloperTrial({ trialId: "dup" }),
    ]).ok,
    false,
  );
});

test("detectExternalScanners marks missing scanners unavailable rather than failed", () => {
  const scanners = detectExternalScanners("/nonexistent-luregate-test-dir");
  assert.ok(scanners.length >= 5);
  for (const s of scanners) {
    assert.equal(s.status, "unavailable");
    assert.equal(s.reason, "not-installed");
  }
});

test("runLocalComparison executes real offline before/after tasks on disposable copies without leaking paths", (t) => {
  const workDir = makeTempDir(t);
  const fixtureFile = join(REPO_ROOT, "examples", "demo-invoices", "revisions", "01-broken-rls", "supabase", "migrations", "001_invoices.sql");
  const beforeDigest = createHash("sha256").update(readFileSync(fixtureFile)).digest("hex");

  const report = runLocalComparison({
    repeats: 1,
    workDir,
  });

  assert.equal(report.ok, true, JSON.stringify(report.failures, null, 2));
  assert.equal(report.tasks.length, DEFAULT_TASKS.length);
  for (const task of report.tasks) {
    assert.equal(task.before.luregate.allPassedExpectation, true);
    assert.equal(task.after.luregate.allPassedExpectation, true);
    assert.equal(task.before.luregate.samples[0].report.outcome, "finding");
    assert.equal(task.after.luregate.samples[0].report.outcome, "ok");
    for (const scanner of [...task.before.directScanners, ...task.after.directScanners]) {
      assert.ok(["unavailable", "finding", "clean", "error"].includes(scanner.status));
    }
  }
  assert.match(report.disclaimer, /No human developer or LLM agent comparative trial is claimed/i);
  assertNoAbsolutePaths(report);

  const afterDigest = createHash("sha256").update(readFileSync(fixtureFile)).digest("hex");
  assert.equal(afterDigest, beforeDigest);
  assert.equal(existsSync(resolve(TEST_DIR, "benchmark-comparison.mjs")), true);

  const formatted = formatComparisonReport(report);
  assert.match(formatted, /Luregate local comparison benchmark · PASS/);
  assertNoAbsolutePaths(formatted);
});
