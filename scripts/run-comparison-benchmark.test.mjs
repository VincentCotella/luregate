import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  DEFAULT_CLI_PATH,
  DEFAULT_TASKS,
  REPO_ROOT,
  SCHEMA_VERSION,
  validateTrialsDocument,
} from "./benchmark-comparison.mjs";
import {
  ARMS,
  parseArgs,
  writeFileSafe,
} from "./run-comparison-benchmark.mjs";

const SCRIPT_PATH = join(REPO_ROOT, "scripts", "run-comparison-benchmark.mjs");
const SYNTHETIC_SECRET_FRAGMENT = ["sb_secret_", "comparisonRunnerSynthetic0001"].join("");
const DEMO_SECRET_FRAGMENT = ["sb_secret_", "DEMO_FAKE_KEY_DO_NOT_EXPOSE_987654"].join("");

function makeTempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "luregate-run-comparison-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runRunner(args) {
  return spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
}

function assertNoPathOrSecretLeaks(value, pathLabel = "$") {
  if (typeof value === "string") {
    assert.equal(value.includes(REPO_ROOT), false, `${pathLabel} leaked REPO_ROOT: ${value}`);
    assert.equal(value.includes(homedir()), false, `${pathLabel} leaked homedir: ${value}`);
    assert.equal(value.includes(SYNTHETIC_SECRET_FRAGMENT), false, `${pathLabel} leaked synthetic secret`);
    assert.equal(value.includes(DEMO_SECRET_FRAGMENT), false, `${pathLabel} leaked demo fixture secret`);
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
    value.forEach((item, index) => assertNoPathOrSecretLeaks(item, `${pathLabel}[${index}]`));
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, val] of Object.entries(value)) {
      assertNoPathOrSecretLeaks(key, `${pathLabel}.<key>`);
      assertNoPathOrSecretLeaks(val, `${pathLabel}.${key}`);
    }
  }
}

test("CLI runs --samples 1 --json end-to-end against real built CLI and synthetic direct baseline", (t) => {
  assert.equal(existsSync(DEFAULT_CLI_PATH), true, "Run npm run build before running this test.");
  const outDir = makeTempDir(t);
  const outPath = join(outDir, "synthetic-comparison.json");
  const fixturePath = join(
    REPO_ROOT,
    "examples",
    "demo-invoices",
    "revisions",
    "01-broken-rls",
    "supabase",
    "migrations",
    "001_invoices.sql",
  );
  const fixtureDigestBefore = createHash("sha256").update(readFileSync(fixturePath)).digest("hex");

  const res = runRunner(["--samples", "1", "--json", "--out", outPath]);
  assert.equal(res.status, 0, res.stderr);

  const report = JSON.parse(res.stdout);
  assert.deepEqual(JSON.parse(readFileSync(outPath, "utf8")), report);

  // Explicit disclosure flags and schema version
  assert.equal(report.schemaVersion, SCHEMA_VERSION);
  assert.equal(report.mode, "synthetic-comparison");
  assert.equal(report.ok, true);
  assert.equal(report.syntheticOnly, true);
  assert.equal(report.externalScannersExecuted, false);
  assert.equal(report.humanAdoptionClaim, false);
  assert.deepEqual(report.pending, [
    "cold-start-agent-trials",
    "live-installed-scanner-comparisons",
  ]);
  assert.match(report.disclaimer, /synthetic/i);
  assert.match(report.disclaimer, /no external scanners/i);

  // Explicit arm labeling (never fakes external scanner execution)
  assert.equal(report.arms.luregate.armKind, ARMS.luregate.armKind);
  assert.equal(report.arms.luregate.armKind, "real-cli-offline");
  assert.equal(report.arms.direct.armKind, ARMS.direct.armKind);
  assert.equal(report.arms.direct.armKind, "synthetic-direct-baseline");

  // Every task ran for both arms (default 3 tasks * 2 arms * 1 sample = 6 runs)
  assert.equal(report.runs.length, DEFAULT_TASKS.length * 2);
  assert.equal(report.failures.length, 0);

  for (const run of report.runs) {
    assert.equal(run.beforeDetected, true, `${run.runId} must detect seeded finding(s) before fix`);
    assert.ok(run.beforeFailedRules.length >= 1, `${run.runId} must report failed rule(s) before fix`);
    assert.equal(run.afterPassed, true, `${run.runId} must pass after fix`);
    assert.deepEqual(run.afterFailedRules, [], `${run.runId} must have zero failed rules after fix`);
    assert.equal(run.verified, true);
    assert.equal(run.incomplete, false);
    assert.equal(typeof run.elapsedSeconds, "number");
    assert.ok(run.elapsedSeconds >= 0);
    assert.equal(typeof run.attemptSeconds, "number");
    assert.ok(run.attemptSeconds >= 0);
    assert.equal(typeof run.timeToVerifiedFixSeconds, "number");
    assert.ok(run.timeToVerifiedFixSeconds >= 0);
    assert.equal(run.commands, 2);
    assert.equal(run.retries, 0);
    assert.equal(run.interventions, 0);
    if (run.arm === "direct") {
      assert.equal(run.armKind, "synthetic-direct-baseline");
      assert.equal(run.workflow, "direct-scanners");
    } else {
      assert.equal(run.armKind, "real-cli-offline");
      assert.equal(run.workflow, "luregate");
    }
  }

  // Per-arm summaries reuse summarizeNumeric shape
  for (const armKey of ["luregate", "direct"]) {
    const summary = report.armSummaries[armKey];
    assert.equal(summary.totalRuns, DEFAULT_TASKS.length);
    assert.equal(summary.verifiedRuns, DEFAULT_TASKS.length);
    assert.equal(summary.incompleteRuns, 0);
    assert.equal(summary.beforeDetectedRuns, DEFAULT_TASKS.length);
    assert.equal(summary.afterPassedRuns, DEFAULT_TASKS.length);
    for (const metric of [
      "elapsedSeconds",
      "attemptSeconds",
      "timeToVerifiedFixSeconds",
      "commands",
      "retries",
      "interventions",
    ]) {
      assert.equal(summary[metric].count, DEFAULT_TASKS.length);
      assert.equal(typeof summary[metric].median, "number");
      assert.equal(typeof summary[metric].p95, "number");
    }
  }

  // Aggregator output matches benchmark-comparison.mjs expectations verbatim
  const agg = report.benchmarkComparison;
  assert.equal(agg.schemaVersion, SCHEMA_VERSION);
  assert.equal(agg.mode, "validate-trials");
  assert.equal(agg.ok, true);
  assert.equal(agg.trialCount, DEFAULT_TASKS.length * 2);
  assert.equal(agg.developerCount, DEFAULT_TASKS.length * 2);
  assert.equal(agg.agentCount, 0);
  assert.deepEqual(agg.errors, []);
  assert.equal(agg.comparison.cohortSeparation, "strict");
  assert.equal(agg.comparison.cohorts.developer.status, "comparable");
  assert.equal(agg.comparison.cohorts.developer.comparable, true);
  assert.equal(agg.comparison.cohorts.developer.luregate.verifiedFixRate, 1);
  assert.equal(agg.comparison.cohorts.developer.directScanners.verifiedFixRate, 1);
  assert.equal(agg.comparison.cohorts.agent.status, "no-trials");
  assert.equal(agg.comparison.cohorts.agent.deltaLuregateMinusDirect, null);

  // Sanity-check re-validating synthetic trial records directly via validateTrialsDocument
  const recheck = validateTrialsDocument({
    trials: report.runs.map((run) => ({
      trialId: run.runId,
      taskId: run.taskId,
      trialType: "developer",
      workflow: run.workflow,
      completed: !run.incomplete,
      completionRate: run.verified && !run.incomplete ? 1 : 0,
      timeToVerifiedFixMs: Math.round(run.timeToVerifiedFixSeconds * 1000),
      commandCount: run.commands,
      retryCount: run.retries,
      humanInterventions: run.interventions,
      verifiedLegitimateAndForbiddenAccess: run.verified,
    })),
  });
  assert.equal(recheck.ok, true);
  assert.equal(recheck.comparison.cohorts.developer.status, "comparable");

  // Zero secret or absolute path leaks
  assertNoPathOrSecretLeaks(report);
  assertNoPathOrSecretLeaks(res.stderr);

  // Fixture file unchanged
  const fixtureDigestAfter = createHash("sha256").update(readFileSync(fixturePath)).digest("hex");
  assert.equal(fixtureDigestAfter, fixtureDigestBefore);
});

test("CLI text output includes disclosure flags and supports --only subset", () => {
  const res = runRunner(["--only", "demo-invoices-deny-all-rls", "--samples", "1"]);
  assert.equal(res.status, 0, res.stderr);
  assert.match(res.stdout, /syntheticOnly=true/);
  assert.match(res.stdout, /externalScannersExecuted=false/);
  assert.match(res.stdout, /humanAdoptionClaim=false/);
  assert.match(res.stdout, /synthetic-direct-baseline/);
  assert.match(res.stdout, /demo-invoices-deny-all-rls__luregate__01/);
  assert.match(res.stdout, /demo-invoices-deny-all-rls__direct__01/);
  assertNoPathOrSecretLeaks(res.stdout);
});

test("parseArgs and CLI fail closed (exit 2) on invalid flags and symlink --out", (t) => {
  assert.throws(() => parseArgs(["--unknown-flag"]), /Unknown option/);
  assert.throws(() => parseArgs(["--samples", "0"]), /positive integer/);
  assert.throws(() => parseArgs(["--samples", "1.5"]), /positive integer/);
  assert.throws(() => parseArgs(["--samples", "abc"]), /positive integer/);
  assert.throws(() => parseArgs(["--timeout-ms", "-5"]), /positive integer/);
  assert.throws(() => parseArgs(["--only"]), /Missing value/);
  assert.throws(() => parseArgs(["--out", ""]), /valid non-empty/);

  for (const args of [
    ["--bogus"],
    ["--samples", "0"],
    ["--samples", "not-a-number"],
    ["--timeout-ms", "0"],
    ["--only", "does-not-exist"],
    ["--work-dir", REPO_ROOT],
  ]) {
    const res = runRunner(args);
    assert.equal(res.status, 2, `expected exit 2 for ${JSON.stringify(args)}, got ${res.status}`);
    assertNoPathOrSecretLeaks(res.stderr);
  }

  // Symlink to existing file must fail closed with exit 2 and not overwrite target
  const dir = makeTempDir(t);
  const targetFile = join(dir, "target.json");
  writeFileSync(targetFile, "ORIGINAL");
  const symlinkOut = join(dir, "out-link.json");
  symlinkSync(targetFile, symlinkOut);
  const linkRes = runRunner(["--samples", "1", "--json", "--out", symlinkOut]);
  assert.equal(linkRes.status, 2);
  assert.match(linkRes.stderr, /symlink/i);
  assert.equal(readFileSync(targetFile, "utf8"), "ORIGINAL");
  assertNoPathOrSecretLeaks(linkRes.stderr);

  // Dangling symlink must also fail closed with exit 2
  const danglingTarget = join(dir, "missing-target.json");
  const danglingLink = join(dir, "dangling-link.json");
  symlinkSync(danglingTarget, danglingLink);
  const danglingRes = runRunner(["--samples", "1", "--json", "--out", danglingLink]);
  assert.equal(danglingRes.status, 2);
  assert.match(danglingRes.stderr, /symlink/i);
  assert.equal(existsSync(danglingTarget), false);
  assertNoPathOrSecretLeaks(danglingRes.stderr);

  // Directory target must also be rejected
  assert.throws(() => writeFileSafe(dir, "{}"), /regular file/i);
});
