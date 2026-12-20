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
  assert.equal(dev.completionRate, 0.5);
  assert.equal(dev.verifiedAccessRate, 0.5);
  assert.equal(dev.timeToVerifiedFixMs.median, 200);
  assert.equal(dev.timeToVerifiedFixMs.p95, 300);
  assert.equal(dev.commandCount.median, 4);
  assert.equal("tokensIn" in dev, false);
  assert.equal("models" in dev, false);

  const agent = summarizeTrialCohort(trials, "agent");
  assert.equal(agent.trialType, "agent");
  assert.equal(agent.count, 2);
  assert.equal(agent.completionRate, 1);
  assert.equal(agent.timeToVerifiedFixMs.median, 100);
  assert.equal(agent.timeToVerifiedFixMs.p95, 150);
  assert.deepEqual(agent.models, ["model-a", "model-b"]);
  assert.equal(agent.tokensIn.median, 1500);
  assert.equal(agent.tokensOut.median, 300);
  assert.equal(agent.totalTokens.median, 1800);

  const empty = summarizeTrialCohort([], "agent");
  assert.equal(empty.count, 0);
  assert.equal(empty.completionRate, null);
  assert.deepEqual(empty.models, []);
  assert.throws(() => summarizeTrialCohort(trials, "blended"), /strictly "developer" or "agent"/);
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
  assert.equal(comparison.cohorts.agent.status, "comparable");
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, -90);
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.commandCountMedian, -3);
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.humanInterventionsMedian, -1);
  assert.equal(comparison.cohorts.developer.deltaLuregateMinusDirect.completionRate, 1);
  assert.equal("totalTokensMedian" in comparison.cohorts.developer.deltaLuregateMinusDirect, false);

  assert.equal(comparison.cohorts.agent.deltaLuregateMinusDirect.timeToVerifiedFixMedianMs, -60);
  assert.equal(comparison.cohorts.agent.deltaLuregateMinusDirect.totalTokensMedian, -1200);
  assert.equal(comparison.cohorts.agent.deltaLuregateMinusDirect.retryCountMedian, -3);

  const partial = compareCohorts([makeAgentTrial({ trialId: "only-agent-lg", workflow: "luregate" })]);
  assert.equal(partial.cohorts.developer.status, "no-trials");
  assert.equal(partial.cohorts.developer.deltaLuregateMinusDirect, null);
  assert.equal(partial.cohorts.agent.status, "partial");
  assert.equal(partial.cohorts.agent.deltaLuregateMinusDirect, null);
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
