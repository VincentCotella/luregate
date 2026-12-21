import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildWorkflowMatrix,
  compareBaseline,
  computeMedian,
  computeP95,
  computePercentile,
  computeStats,
  DEFAULT_BUDGETS,
  DEFAULT_REGRESSION_MARGINS,
  evaluateBudgets,
  formatSummaryTable,
  parseArgs,
  REPO_ROOT,
  runAgentMatrixBenchmark,
  runCli,
  sanitizePaths,
  validateBaselineReport,
} from "./benchmark-agent-matrix.mjs";

const SCRIPT_PATH = join(dirname(fileURLToPath(import.meta.url)), "benchmark-agent-matrix.mjs");
const FIXTURES_DIR = join(REPO_ROOT, "fixtures");

function makeTempDir(t, prefix = "luregate-agent-matrix-test-") {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function digestTree(root) {
  const hash = createHash("sha256");
  const walk = (dir, rel) => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const abs = join(dir, entry.name);
      const relPath = rel === "" ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) {
        walk(abs, relPath);
      } else if (entry.isFile()) {
        hash.update(relPath).update("\0").update(readFileSync(abs)).update("\0");
      }
    }
  };
  walk(root, "");
  return hash.digest("hex");
}

// ---------------------------------------------------------------------------
// Pure helper tests
// ---------------------------------------------------------------------------

test("computePercentile, computeMedian, computeP95, and computeStats calculate R-7 statistics", () => {
  assert.equal(computePercentile([], 50), null);
  assert.equal(computeMedian([]), null);
  assert.equal(computeP95([]), null);
  assert.equal(computeStats([]), null);

  assert.equal(computeMedian([42]), 42);
  assert.equal(computeP95([42]), 42);
  assert.deepEqual(computeStats([42]), {
    count: 1,
    min: 42,
    median: 42,
    p95: 42,
    max: 42,
    mean: 42,
  });

  // Odd sample count: [10, 20, 30] -> median = 20, p95 rank = 0.95 * 2 = 1.9 -> 29
  assert.equal(computeMedian([30, 10, 20]), 20);
  assert.equal(computeP95([30, 10, 20]), 29);

  // Even sample count: [10, 20, 30, 40] -> median = 25, p95 rank = 0.95 * 3 = 2.85 -> 38.5
  assert.equal(computeMedian([40, 10, 30, 20]), 25);
  assert.equal(computeP95([40, 10, 30, 20]), 38.5);

  // 20-sample sequence 1..20 -> median = 10.5, p95 rank = 0.95 * 19 = 18.05 -> 19.05 -> 19.1 (1 decimal)
  const twenty = Array.from({ length: 20 }, (_, i) => i + 1);
  assert.deepEqual(computeStats(twenty, { decimals: 1 }), {
    count: 20,
    min: 1,
    median: 10.5,
    p95: 19.1,
    max: 20,
    mean: 10.5,
  });

  // Non-finite inputs are ignored.
  assert.deepEqual(computeStats([10, Number.NaN, null, Number.POSITIVE_INFINITY, 30, 20]), {
    count: 3,
    min: 10,
    median: 20,
    p95: 29,
    max: 30,
    mean: 20,
  });

  assert.throws(() => computePercentile([1, 2], -1), /\[0, 100\]/);
  assert.throws(() => computePercentile([1, 2], 101), /\[0, 100\]/);
  assert.throws(() => computePercentile([1, 2], Number.NaN), /\[0, 100\]/);
});

test("evaluateBudgets passes within limits and flags time and byte violations", () => {
  const workflows = [
    { id: "fast-small", elapsedMs: { median: 120, p95: 150 }, outputBytes: { total: { max: 2048 } } },
    { id: "slow-big", elapsedMs: { median: 450, p95: 620 }, outputBytes: { total: { max: 12000 } } },
  ];

  const pass = evaluateBudgets(workflows, { budgetMs: 1000, budgetBytes: 16384 });
  assert.equal(pass.ok, true);
  assert.deepEqual(pass.violations, []);

  const fail = evaluateBudgets(workflows, { budgetMs: 500, budgetBytes: 8192 });
  assert.equal(fail.ok, false);
  assert.equal(fail.violations.length, 2);
  assert.equal(fail.violations[0].workflowId, "slow-big");
  assert.equal(fail.violations[0].metric, "elapsedMs.p95");
  assert.equal(fail.violations[1].workflowId, "slow-big");
  assert.equal(fail.violations[1].metric, "outputBytes.total.max");
});

test("compareBaseline detects timing, output size, status, and coverage regressions", () => {
  const baseline = {
    generatedAt: "2026-12-01T00:00:00.000Z",
    versions: { cli: "0.1.0" },
    workflows: [
      { id: "wf-a", ok: true, elapsedMs: { median: 200, p95: 220 }, outputBytes: { total: { max: 2000 } } },
      { id: "wf-b", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 1000 } } },
    ],
  };

  // Within margins (wf-a +20 ms within 50 ms floor, wf-b +100 B within 128 B floor) + new workflow added.
  const within = compareBaseline(
    [
      { id: "wf-a", ok: true, elapsedMs: { median: 220, p95: 250 }, outputBytes: { total: { max: 2100 } } },
      { id: "wf-b", ok: true, elapsedMs: { median: 140, p95: 155 }, outputBytes: { total: { max: 1100 } } },
      { id: "wf-c", ok: true, elapsedMs: { median: 180, p95: 190 }, outputBytes: { total: { max: 1500 } } },
    ],
    baseline,
  );
  assert.equal(within.ok, true);
  assert.deepEqual(within.regressions, []);
  assert.deepEqual(within.missingWorkflows, []);
  assert.deepEqual(within.addedWorkflows, ["wf-c"]);
  assert.equal(within.comparedWorkflows, 2);

  // Regressions across timing, size, status, and missing workflow.
  const regressed = compareBaseline(
    [
      { id: "wf-a", ok: false, elapsedMs: { median: 400, p95: 500 }, outputBytes: { total: { max: 4000 } } },
    ],
    baseline,
    { maxTimeRegressionPct: 20, maxTimeRegressionMs: 30, maxBytesRegressionPct: 10, maxBytesRegressionBytes: 64 },
  );
  assert.equal(regressed.ok, false);
  assert.deepEqual(regressed.missingWorkflows, ["wf-b"]);
  const metrics = new Set(regressed.regressions.map((r) => `${r.workflowId}:${r.metric}`));
  assert.ok(metrics.has("wf-b:coverage"));
  assert.ok(metrics.has("wf-a:status"));
  assert.ok(metrics.has("wf-a:elapsedMs.median"));
  assert.ok(metrics.has("wf-a:elapsedMs.p95"));
  assert.ok(metrics.has("wf-a:outputBytes.total.max"));

  // Filtered subset does not flag unselected baseline workflows as missing.
  const filtered = compareBaseline(
    [{ id: "wf-a", ok: true, elapsedMs: { median: 205, p95: 225 }, outputBytes: { total: { max: 2010 } } }],
    baseline,
    { onlyFilter: ["wf-a"] },
  );
  assert.equal(filtered.ok, true);
  assert.deepEqual(filtered.missingWorkflows, []);

  assert.throws(() => compareBaseline([], { invalid: true }), /Invalid baseline report/);
});

test("validateBaselineReport rejects empty, incomplete, unusable, duplicate, and failing baselines", () => {
  const validMinimal = {
    generatedAt: "2026-12-01T00:00:00.000Z",
    versions: { cli: "0.1.0" },
    workflows: [
      {
        id: "wf-a",
        ok: true,
        elapsedMs: { median: 120, p95: 135 },
        outputBytes: { total: { max: 1024 } },
      },
    ],
  };
  assert.doesNotThrow(() => validateBaselineReport(validMinimal));

  const validFull = {
    schemaVersion: "1.0",
    generatedAt: "2026-12-01T00:00:00.000Z",
    ok: true,
    exitCode: 0,
    versions: { cli: "0.1.0" },
    coverage: { totalWorkflows: 1, passedWorkflows: 1, failedWorkflows: 0 },
    budgets: { ok: true, budgetMs: 3000, budgetBytes: 32768, violations: [] },
    baselineComparison: null,
    workflows: [
      {
        id: "wf-a",
        ok: true,
        samplesCount: 3,
        passedSamples: 3,
        elapsedMs: { count: 3, median: 120, p95: 135 },
        outputBytes: { total: { count: 3, max: 1024 } },
        failures: [],
      },
    ],
  };
  assert.doesNotThrow(() => validateBaselineReport(validFull));

  const sample = { ok: true, elapsedMs: 120, totalOutputBytes: 1024, failures: [] };
  const fullWith = (samples) => ({ workflows: [{ ...validFull.workflows[0], samples }] });
  assert.throws(() => validateBaselineReport(fullWith([sample])), /inconsistent sample counts/);
  assert.throws(() => validateBaselineReport(fullWith([sample, sample, { ...sample, ok: false }])), /invalid samples/);

  const cases = [
    ["null root", null, /expected a JSON object/],
    ["array root", [], /expected a JSON object/],
    ["empty object", {}, /workflows array/],
    ["non-array workflows", { workflows: {} }, /workflows array/],
    ["empty workflows array", { workflows: [] }, /must not be empty/],
    ["unsupported schemaVersion", { ...validMinimal, schemaVersion: "2.0" }, /schemaVersion/],
    ["empty generatedAt", { ...validMinimal, generatedAt: "   " }, /generatedAt/],
    ["non-object versions", { ...validMinimal, versions: "0.1.0" }, /versions/],
    ["top-level ok false", { ...validMinimal, ok: false }, /ok: false/],
    ["top-level ok non-boolean", { ...validMinimal, ok: "true" }, /ok must be a boolean/],
    ["top-level exitCode 1", { ...validMinimal, exitCode: 1 }, /exitCode: 1/],
    ["top-level exitCode float", { ...validMinimal, exitCode: 0.5 }, /exitCode/],
    ["budgets failed", { ...validMinimal, budgets: { ok: false } }, /budgets\.ok: false/],
    ["budgets invalid", { ...validMinimal, budgets: "pass" }, /budgets must be an object/],
    [
      "baselineComparison failed",
      { ...validMinimal, baselineComparison: { ok: false } },
      /baselineComparison\.ok: false/,
    ],
    [
      "coverage failedWorkflows > 0",
      { ...validMinimal, coverage: { totalWorkflows: 1, passedWorkflows: 0, failedWorkflows: 1 } },
      /coverage\.failedWorkflows: 1/,
    ],
    [
      "coverage totalWorkflows mismatch",
      { ...validMinimal, coverage: { totalWorkflows: 2, passedWorkflows: 1, failedWorkflows: 0 } },
      /coverage\.totalWorkflows/,
    ],
    [
      "coverage passedWorkflows mismatch",
      { ...validMinimal, coverage: { totalWorkflows: 1, passedWorkflows: 2, failedWorkflows: 0 } },
      /coverage\.passedWorkflows/,
    ],
    ["non-object workflow entry", { workflows: ["wf-a"] }, /workflows\[0\] must be an object/],
    ["empty workflow id", { workflows: [{ ...validMinimal.workflows[0], id: "  " }] }, /id must be a non-empty/],
    [
      "untrimmed workflow id",
      { workflows: [{ ...validMinimal.workflows[0], id: " wf-a " }] },
      /id must be a non-empty trimmed/,
    ],
    [
      "duplicate workflow id",
      { workflows: [validMinimal.workflows[0], { ...validMinimal.workflows[0] }] },
      /duplicate workflow ID "wf-a"/,
    ],
    [
      "missing workflow ok",
      {
        workflows: [
          { id: "wf-a", elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 512 } } },
        ],
      },
      /missing boolean ok/,
    ],
    [
      "failing workflow ok false",
      { workflows: [{ ...validMinimal.workflows[0], ok: false }] },
      /failed in baseline/,
    ],
    [
      "workflow with recorded failure",
      { workflows: [{ ...validMinimal.workflows[0], failures: ["sample 1 failed"] }] },
      /recorded 1 failure/,
    ],
    [
      "workflow non-array failures",
      { workflows: [{ ...validMinimal.workflows[0], failures: "boom" }] },
      /failures must be an array/,
    ],
    [
      "workflow zero samplesCount",
      { workflows: [{ ...validMinimal.workflows[0], samplesCount: 0 }] },
      /samplesCount/,
    ],
    [
      "workflow incomplete passedSamples",
      { workflows: [{ ...validMinimal.workflows[0], samplesCount: 3, passedSamples: 2 }] },
      /did not pass all samples/,
    ],
    [
      "missing elapsedMs",
      { workflows: [{ id: "wf-a", ok: true, outputBytes: { total: { max: 512 } } }] },
      /missing elapsedMs/,
    ],
    [
      "elapsedMs count 0",
      { workflows: [{ ...validMinimal.workflows[0], elapsedMs: { count: 0, median: 100, p95: 110 } }] },
      /elapsedMs\.count/,
    ],
    [
      "elapsedMs.median null",
      { workflows: [{ ...validMinimal.workflows[0], elapsedMs: { median: null, p95: 110 } }] },
      /elapsedMs\.median/,
    ],
    [
      "elapsedMs.median negative",
      { workflows: [{ ...validMinimal.workflows[0], elapsedMs: { median: -1, p95: 110 } }] },
      /elapsedMs\.median/,
    ],
    [
      "elapsedMs.median string",
      { workflows: [{ ...validMinimal.workflows[0], elapsedMs: { median: "100", p95: 110 } }] },
      /elapsedMs\.median/,
    ],
    [
      "elapsedMs.p95 NaN",
      { workflows: [{ ...validMinimal.workflows[0], elapsedMs: { median: 100, p95: Number.NaN } }] },
      /elapsedMs\.p95/,
    ],
    [
      "elapsedMs.p95 Infinity",
      { workflows: [{ ...validMinimal.workflows[0], elapsedMs: { median: 100, p95: Number.POSITIVE_INFINITY } }] },
      /elapsedMs\.p95/,
    ],
    [
      "elapsedMs.p95 < median",
      { workflows: [{ ...validMinimal.workflows[0], elapsedMs: { median: 200, p95: 150 } }] },
      /is less than elapsedMs\.median/,
    ],
    [
      "missing outputBytes",
      { workflows: [{ id: "wf-a", ok: true, elapsedMs: { median: 100, p95: 110 } }] },
      /missing outputBytes\.total/,
    ],
    [
      "outputBytes.total.count 0",
      { workflows: [{ ...validMinimal.workflows[0], outputBytes: { total: { count: 0, max: 512 } } }] },
      /outputBytes\.total\.count/,
    ],
    [
      "outputBytes.total.max float",
      { workflows: [{ ...validMinimal.workflows[0], outputBytes: { total: { max: 512.5 } } }] },
      /outputBytes\.total\.max/,
    ],
    [
      "outputBytes.total.max negative",
      { workflows: [{ ...validMinimal.workflows[0], outputBytes: { total: { max: -10 } } }] },
      /outputBytes\.total\.max/,
    ],
    [
      "outputBytes.total.max null",
      { workflows: [{ ...validMinimal.workflows[0], outputBytes: { total: { max: null } } }] },
      /outputBytes\.total\.max/,
    ],
  ];

  for (const [label, candidate, pattern] of cases) {
    assert.throws(() => validateBaselineReport(candidate), pattern, `Expected rejection for: ${label}`);
  }
});

test("compareBaseline refuses passing without common workflows, handles partial --only, missing/added workflows, and missing current metrics", () => {
  const baseline = {
    generatedAt: "2026-12-01T00:00:00.000Z",
    versions: { cli: "0.1.0" },
    workflows: [
      { id: "wf-a", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 1000 } } },
      { id: "wf-b", ok: true, elapsedMs: { median: 150, p95: 160 }, outputBytes: { total: { max: 1200 } } },
    ],
  };

  // Filtered subset with zero overlap must NEVER report ok: true.
  const noOverlapFiltered = compareBaseline(
    [{ id: "wf-c", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 1000 } } }],
    baseline,
    { onlyFilter: ["wf-c"] },
  );
  assert.equal(noOverlapFiltered.ok, false);
  assert.equal(noOverlapFiltered.comparedWorkflows, 0);
  assert.deepEqual(noOverlapFiltered.missingWorkflows, []);
  assert.deepEqual(noOverlapFiltered.addedWorkflows, ["wf-c"]);
  assert.equal(noOverlapFiltered.regressions.length, 1);
  assert.match(noOverlapFiltered.regressions[0].reason, /No common workflows/);

  // Unfiltered disjoint run detects missing and added workflows and fails.
  const noOverlapUnfiltered = compareBaseline(
    [{ id: "wf-c", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 1000 } } }],
    baseline,
  );
  assert.equal(noOverlapUnfiltered.ok, false);
  assert.equal(noOverlapUnfiltered.comparedWorkflows, 0);
  assert.deepEqual(noOverlapUnfiltered.missingWorkflows, ["wf-a", "wf-b"]);
  assert.deepEqual(noOverlapUnfiltered.addedWorkflows, ["wf-c"]);

  // Partial overlap with --only compares common workflow and tracks added workflow without failing.
  const partialOnly = compareBaseline(
    [
      { id: "wf-a", ok: true, elapsedMs: { median: 105, p95: 115 }, outputBytes: { total: { max: 1020 } } },
      { id: "wf-c", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 1000 } } },
    ],
    baseline,
    { onlyFilter: ["wf-a", "wf-c"] },
  );
  assert.equal(partialOnly.ok, true);
  assert.equal(partialOnly.comparedWorkflows, 1);
  assert.deepEqual(partialOnly.missingWorkflows, []);
  assert.deepEqual(partialOnly.addedWorkflows, ["wf-c"]);

  // Missing current metrics on a matched workflow must fail as a regression.
  const missingCurrMetrics = compareBaseline(
    [
      { id: "wf-a", ok: true, elapsedMs: { median: null, p95: null }, outputBytes: { total: { max: null } } },
      { id: "wf-b", ok: true, elapsedMs: { median: 150, p95: 160 }, outputBytes: { total: { max: 1200 } } },
    ],
    baseline,
  );
  assert.equal(missingCurrMetrics.ok, false);
  const missingMetrics = new Set(missingCurrMetrics.regressions.map((r) => `${r.workflowId}:${r.metric}`));
  assert.ok(missingMetrics.has("wf-a:elapsedMs.median"));
  assert.ok(missingMetrics.has("wf-a:elapsedMs.p95"));
  assert.ok(missingMetrics.has("wf-a:outputBytes.total.max"));

  // Duplicate workflow IDs in currentWorkflows are rejected.
  assert.throws(
    () =>
      compareBaseline(
        [
          { id: "wf-a", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 1000 } } },
          { id: "wf-a", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 1000 } } },
        ],
        baseline,
      ),
    /duplicate workflow ID "wf-a"/,
  );
});

test("sanitizePaths redacts absolute user, temp, repo, and Windows paths while preserving relative paths and URLs", () => {
  const input = {
    repo: `${REPO_ROOT}/packages/cli/dist/bin.js`,
    home: "/home/alice/projects/luregate",
    mac: "/Users/bob/Code/secret-app/file.ts",
    tmp: "/tmp/luregate-agent-matrix-abc123/runs/init",
    winBackslash: "Failed reading C:\\Users\\alice\\repo\\luregate.config.json",
    winForward: "Failed reading D:/work/luregate/config.json",
    relative: "fixtures/nextjs-supabase/package.json",
    url: "https://example.com/home/docs/agent-matrix",
    nested: [{ msg: `Workspace at /custom/work/run-1/sample-1 failed` }],
  };

  const sanitized = sanitizePaths(input, {
    extraRoots: [{ path: "/custom/work/run-1", token: "<work>" }],
    repoRoot: REPO_ROOT,
    homeDir: "/home/alice",
    tmpDir: "/tmp",
  });

  // Original input is never mutated.
  assert.equal(input.home, "/home/alice/projects/luregate");

  assert.equal(sanitized.repo, "<repo>/packages/cli/dist/bin.js");
  assert.equal(sanitized.home, "<home>/projects/luregate");
  assert.equal(sanitized.mac, "<redacted-path>");
  assert.equal(sanitized.tmp, "<tmp>/luregate-agent-matrix-abc123/runs/init");
  assert.equal(sanitized.winBackslash, "Failed reading <redacted-path>");
  assert.equal(sanitized.winForward, "Failed reading <redacted-path>");
  assert.equal(sanitized.relative, "fixtures/nextjs-supabase/package.json");
  assert.equal(sanitized.url, "https://example.com/home/docs/agent-matrix");
  assert.equal(sanitized.nested[0].msg, "Workspace at <work>/sample-1 failed");
});

test("parseArgs applies defaults and validates CLI options", () => {
  const defaults = parseArgs([]);
  assert.equal(defaults.samples, 3);
  assert.equal(defaults.timeoutMs, 15_000);
  assert.equal(defaults.budgetMs, DEFAULT_BUDGETS.budgetMs);
  assert.equal(defaults.budgetBytes, DEFAULT_BUDGETS.budgetBytes);
  assert.equal(defaults.maxTimeRegressionPct, DEFAULT_REGRESSION_MARGINS.maxTimeRegressionPct);
  assert.equal(defaults.maxBytesRegressionBytes, DEFAULT_REGRESSION_MARGINS.maxBytesRegressionBytes);
  assert.equal(defaults.baseline, null);
  assert.equal(defaults.out, null);
  assert.equal(defaults.only, null);
  assert.equal(defaults.json, false);

  const parsed = parseArgs([
    "--samples", "5",
    "--timeout-ms", "8000",
    "--budget-ms", "1500",
    "--budget-bytes", "16384",
    "--baseline", "baseline.json",
    "--max-time-regression-pct", "10",
    "--max-time-regression-ms", "20",
    "--max-bytes-regression-pct", "5",
    "--max-bytes-regression-bytes", "64",
    "--out", "out.json",
    "--only", "init-dry-run, check-offline-clean, init-dry-run",
    "--json",
    "--keep",
  ]);
  assert.equal(parsed.samples, 5);
  assert.equal(parsed.timeoutMs, 8000);
  assert.equal(parsed.budgetMs, 1500);
  assert.equal(parsed.budgetBytes, 16384);
  assert.equal(parsed.baseline, resolve("baseline.json"));
  assert.equal(parsed.out, resolve("out.json"));
  assert.deepEqual(parsed.only, ["init-dry-run", "check-offline-clean"]);
  assert.equal(parsed.maxTimeRegressionPct, 10);
  assert.equal(parsed.maxTimeRegressionMs, 20);
  assert.equal(parsed.maxBytesRegressionPct, 5);
  assert.equal(parsed.maxBytesRegressionBytes, 64);
  assert.equal(parsed.json, true);
  assert.equal(parsed.keep, true);

  for (const bad of [
    ["--samples", "0"],
    ["--samples", "1.5"],
    ["--timeout-ms", "-1"],
    ["--budget-ms", "0"],
    ["--budget-bytes", "0"],
    ["--max-time-regression-pct", "-5"],
    ["--max-bytes-regression-bytes", "1.2"],
    ["--only", " , "],
    ["--baseline", ""],
    ["--baseline", "   "],
    ["--out"],
    ["--unknown-flag"],
  ]) {
    assert.throws(() => parseArgs(bad), /must be|Missing value|Unknown option|needs at least one|must not be empty/);
  }
});

// ---------------------------------------------------------------------------
// Subprocess closed-stdin and timeout guarantees
// ---------------------------------------------------------------------------

test("runCli closes stdin immediately and enforces strict timeout on hanging processes", (t) => {
  const dir = makeTempDir(t);

  // Script that tries to read stdin synchronously; with stdin ignored it receives immediate EOF.
  const stdinReader = join(dir, "read-stdin.mjs");
  writeFileSync(
    stdinReader,
    'import { readFileSync } from "node:fs"; const data = readFileSync(0, "utf8"); console.log(JSON.stringify({ bytes: data.length, isTTY: Boolean(process.stdin.isTTY) }));\n',
    "utf8",
  );
  const stdinRes = runCli(stdinReader, [], { cwd: dir, env: { CI: "1", NO_COLOR: "1" }, timeoutMs: 5_000 });
  assert.equal(stdinRes.timedOut, false);
  assert.equal(stdinRes.status, 0);
  assert.deepEqual(JSON.parse(stdinRes.stdout), { bytes: 0, isTTY: false });

  // Script that hangs indefinitely is terminated by the strict timeout.
  const hanger = join(dir, "hang.mjs");
  writeFileSync(hanger, "setInterval(() => {}, 1000);\n", "utf8");
  const hangRes = runCli(hanger, [], { cwd: dir, env: { CI: "1", NO_COLOR: "1" }, timeoutMs: 250 });
  assert.equal(hangRes.timedOut, true);
});

// ---------------------------------------------------------------------------
// End-to-end matrix benchmark integration tests (--samples 1)
// ---------------------------------------------------------------------------

test("runAgentMatrixBenchmark executes the full workflow matrix (--samples 1) with closed stdin and writes a sanitized report", (t) => {
  const workDir = makeTempDir(t);
  const outPath = join(workDir, "matrix-report.json");
  const fixturesBefore = digestTree(FIXTURES_DIR);

  const expectedTotal = buildWorkflowMatrix().length;
  const report = runAgentMatrixBenchmark({
    samples: 1,
    workDir,
    out: outPath,
  });

  // Source fixtures must never be modified.
  assert.equal(digestTree(FIXTURES_DIR), fixturesBefore);

  assert.equal(report.schemaVersion, "1.0");
  assert.equal(report.ok, true, formatSummaryTable(report));
  assert.equal(report.exitCode, 0);
  assert.equal(report.environment.stdin, "closed");
  assert.equal(report.environment.ci, true);
  assert.equal(report.environment.noColor, true);
  assert.equal(report.config.samples, 1);
  assert.equal(typeof report.versions.cli, "string");
  assert.equal(report.versions.node, process.version);

  // Coverage assertions across commands, states, and exit codes.
  assert.equal(expectedTotal, 43);
  assert.equal(report.coverage.totalWorkflows, expectedTotal);
  assert.equal(report.coverage.passedWorkflows, expectedTotal);
  assert.equal(report.coverage.failedWorkflows, 0);
  assert.equal(report.coverage.coveragePct, 100);
  assert.deepEqual(report.coverage.commandFamilies, ["check", "compare", "config", "hooks", "import", "init", "release", "rule"]);
  assert.deepEqual(report.coverage.agentStatesCovered, ["error", "finding", "incomplete", "ok", "ok-with-skips"]);
  assert.deepEqual(report.coverage.exitCodesCovered, [0, 1, 2]);
  assert.equal(report.budgets.ok, true);
  assert.equal(report.baselineComparison, null);

  // Confirm Milestone A read-rule workflows cover preview, dry-run review, disposable confirm-save, and overwrite refusal.
  const ruleExpected = [
    ["rule-preview", 0, "ok", true],
    ["rule-review-dry-run", 0, "ok", true],
    ["rule-review-confirm-save", 0, "ok", false],
    ["rule-review-refuse-overwrite", 2, "error", true],
  ];
  for (const [id, exitCode, outcome, zeroWrites] of ruleExpected) {
    const wf = report.workflows.find((entry) => entry.id === id);
    assert.ok(wf, `Expected workflow ${id} in matrix report`);
    assert.equal(wf.ok, true, `${id}: ${wf.failures.join("; ")}`);
    assert.equal(wf.expected.exitCode, exitCode);
    assert.equal(wf.expected.outcome, outcome);
    assert.equal(wf.expected.zeroWrites, zeroWrites);
    assert.equal(wf.samples[0].exitCode, exitCode);
    assert.equal(wf.samples[0].outcome, outcome);
    assert.equal(wf.samples[0].stderrBytes, 0);
  }

  // Confirm hermetic rule compare and compare argument-error workflows require no PostgreSQL or writes.
  const compareMatrixExpected = [
    ["rule-compare-pass", 0, "ok", true],
    ["rule-compare-finding", 1, "finding", true],
    ["rule-compare-incomplete-missing-layer", 2, "incomplete", true],
    ["rule-compare-error-draft-rule", 2, "error", true],
    ["compare-error-invalid-args", 2, "error", true],
    ["compare-error-mixed-modes", 2, "error", true],
    ["compare-error-conflicting-formats", 2, "error", true],
  ];
  for (const [id, exitCode, outcome, zeroWrites] of compareMatrixExpected) {
    const wf = report.workflows.find((entry) => entry.id === id);
    assert.ok(wf, `Expected workflow ${id} in matrix report`);
    assert.equal(wf.ok, true, `${id}: ${wf.failures.join("; ")}`);
    assert.equal(wf.expected.exitCode, exitCode);
    assert.equal(wf.expected.outcome, outcome);
    assert.equal(wf.expected.zeroWrites, zeroWrites);
    assert.equal(wf.samples[0].exitCode, exitCode);
    assert.equal(wf.samples[0].outcome, outcome);
    assert.equal(wf.samples[0].stderrBytes, 0);
  }

  // Confirm all Decoy-required release workflows are present with expected codes and outcomes.
  const decoyReleaseExpected = [
    ["release-attest-decoy", 0, "ok"],
    ["release-verify-decoy-ok", 0, "ok"],
    ["release-verify-decoy-version-mismatch", 1, "finding"],
    ["release-verify-decoy-scenario-missing", 1, "finding"],
    ["release-verify-decoy-channel-unverified", 1, "incomplete"],
  ];
  for (const [id, exitCode, outcome] of decoyReleaseExpected) {
    const wf = report.workflows.find((entry) => entry.id === id);
    assert.ok(wf, `Expected workflow ${id} in matrix report`);
    assert.equal(wf.ok, true, `${id}: ${wf.failures.join("; ")}`);
    assert.equal(wf.expected.exitCode, exitCode);
    assert.equal(wf.expected.outcome, outcome);
    assert.equal(wf.samples[0].exitCode, exitCode);
    assert.equal(wf.samples[0].outcome, outcome);
    assert.equal(wf.samples[0].stderrBytes, 0);
  }

  // Older baselines without Decoy release, rule, or compare workflows remain comparable without failing.
  const addedIds = [
    ...decoyReleaseExpected.map(([id]) => id),
    ...ruleExpected.map(([id]) => id),
    ...compareMatrixExpected.map(([id]) => id),
  ];
  const legacyBaseline = {
    schemaVersion: "1.0",
    generatedAt: "2026-12-01T00:00:00.000Z",
    ok: true,
    exitCode: 0,
    versions: { cli: "0.1.0" },
    workflows: report.workflows
      .filter((wf) => !addedIds.includes(wf.id))
      .map((wf) => ({
        id: wf.id,
        ok: true,
        samplesCount: wf.samplesCount,
        passedSamples: wf.passedSamples,
        elapsedMs: wf.elapsedMs,
        outputBytes: wf.outputBytes,
        failures: [],
      })),
  };
  const legacyCmp = compareBaseline(report.workflows, legacyBaseline);
  assert.equal(legacyCmp.ok, true);
  assert.deepEqual(legacyCmp.missingWorkflows, []);
  assert.deepEqual(legacyCmp.addedWorkflows, addedIds);

  for (const wf of report.workflows) {
    assert.equal(wf.ok, true, `${wf.id}: ${wf.failures.join("; ")}`);
    assert.equal(wf.samplesCount, 1);
    assert.equal(wf.passedSamples, 1);
    assert.equal(typeof wf.elapsedMs.median, "number");
    assert.equal(typeof wf.elapsedMs.p95, "number");
    assert.equal(typeof wf.outputBytes.stdout.max, "number");
    assert.equal(typeof wf.outputBytes.stderr.max, "number");
    assert.ok(wf.outputBytes.stdout.max > 0, `${wf.id} should emit non-empty JSON stdout`);
  }

  // Verify the written --out file is valid JSON and contains no raw absolute paths.
  assert.equal(existsSync(outPath), true);
  const rawJson = readFileSync(outPath, "utf8");
  assert.deepEqual(JSON.parse(rawJson), report);
  assert.equal(rawJson.includes(REPO_ROOT), false, "Sanitized report must not contain raw REPO_ROOT");
  assert.equal(rawJson.includes(homedir()), false, "Sanitized report must not contain raw home directory");
  assert.equal(rawJson.includes(workDir), false, "Sanitized report must not contain raw workDir");
});

test("CLI entrypoint supports --out, --baseline, and exits non-zero on budget violation or baseline regression", (t) => {
  const dir = makeTempDir(t);
  const baselinePath = join(dir, "baseline.json");
  const subset = "init-dry-run,config-validate,check-offline-clean,check-offline-finding";

  // 1. Generate a pinned baseline on a fast subset.
  const gen = spawnSync(
    process.execPath,
    [SCRIPT_PATH, "--samples", "1", "--only", subset, "--work-dir", dir, "--out", baselinePath, "--json"],
    { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(gen.status, 0, gen.stderr || gen.stdout);
  const generated = JSON.parse(gen.stdout);
  assert.equal(generated.ok, true);
  assert.equal(generated.workflows.length, 4);
  assert.deepEqual(JSON.parse(readFileSync(baselinePath, "utf8")), generated);

  // 2. Compare against the same baseline with generous margins -> exit 0.
  const sameBaseline = spawnSync(
    process.execPath,
    [
      SCRIPT_PATH,
      "--samples", "1",
      "--only", subset,
      "--work-dir", dir,
      "--baseline", baselinePath,
      "--max-time-regression-pct", "200",
      "--max-time-regression-ms", "1000",
      "--json",
    ],
    { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(sameBaseline.status, 0, sameBaseline.stderr || sameBaseline.stdout);
  const compared = JSON.parse(sameBaseline.stdout);
  assert.equal(compared.ok, true);
  assert.equal(compared.baselineComparison.ok, true);
  assert.equal(compared.baselineComparison.comparedWorkflows, 4);

  // 3. Enforce an impossibly tight time budget -> exit 1.
  const budgetFail = spawnSync(
    process.execPath,
    [SCRIPT_PATH, "--samples", "1", "--only", "config-validate", "--work-dir", dir, "--budget-ms", "0.01", "--json"],
    { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(budgetFail.status, 1);
  const budgetReport = JSON.parse(budgetFail.stdout);
  assert.equal(budgetReport.ok, false);
  assert.equal(budgetReport.budgets.ok, false);
  assert.equal(budgetReport.budgets.violations[0].metric, "elapsedMs.p95");

  // 4. Compare against a synthetic strict baseline -> exit 1 (regression flagged).
  const strictBaselinePath = join(dir, "strict-baseline.json");
  writeFileSync(
    strictBaselinePath,
    JSON.stringify({
      generatedAt: "2026-12-01T00:00:00.000Z",
      versions: { cli: "0.1.0" },
      workflows: [
        {
          id: "config-validate",
          ok: true,
          elapsedMs: { median: 1, p95: 1 },
          outputBytes: { total: { max: 10 } },
        },
      ],
    }),
    "utf8",
  );
  const regFail = spawnSync(
    process.execPath,
    [
      SCRIPT_PATH,
      "--samples", "1",
      "--only", "config-validate",
      "--work-dir", dir,
      "--baseline", strictBaselinePath,
      "--max-time-regression-pct", "10",
      "--max-time-regression-ms", "5",
      "--max-bytes-regression-pct", "10",
      "--max-bytes-regression-bytes", "10",
      "--json",
    ],
    { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(regFail.status, 1);
  const regReport = JSON.parse(regFail.stdout);
  assert.equal(regReport.ok, false);
  assert.equal(regReport.baselineComparison.ok, false);
  assert.ok(regReport.baselineComparison.regressions.length >= 2);
});

test("CLI rejects invalid, empty, duplicate, failing, and non-overlapping --baseline inputs with clear errors", (t) => {
  const dir = makeTempDir(t);
  const runWithBaseline = (baselineArg, extraArgs = []) =>
    spawnSync(
      process.execPath,
      [SCRIPT_PATH, "--samples", "1", "--work-dir", dir, "--baseline", baselineArg, ...extraArgs],
      { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 15_000 },
    );

  // Empty --baseline argument
  const emptyArg = runWithBaseline("   ");
  assert.equal(emptyArg.status, 2);
  assert.match(emptyArg.stderr, /--baseline path must not be empty/);

  // Directory instead of regular file
  const dirRes = runWithBaseline(dir);
  assert.equal(dirRes.status, 2);
  assert.match(dirRes.stderr, /not a regular file/);

  // File-backed invalid baselines
  const invalidFiles = [
    ["empty.json", "", /is empty/],
    ["whitespace.json", "  \n\t ", /is empty/],
    ["malformed.json", "{not-json", /failed to parse JSON/],
    ["empty-workflows.json", JSON.stringify({ workflows: [] }), /must not be empty/],
    [
      "missing-metrics.json",
      JSON.stringify({ workflows: [{ id: "config-validate", ok: true, elapsedMs: {}, outputBytes: {} }] }),
      /elapsedMs\.median/,
    ],
    [
      "duplicate.json",
      JSON.stringify({
        workflows: [
          { id: "config-validate", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 500 } } },
          { id: "config-validate", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 500 } } },
        ],
      }),
      /duplicate workflow ID "config-validate"/,
    ],
    [
      "failing.json",
      JSON.stringify({
        ok: false,
        exitCode: 1,
        workflows: [
          { id: "config-validate", ok: false, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 500 } } },
        ],
      }),
      /ok: false/,
    ],
  ];

  for (const [filename, content, pattern] of invalidFiles) {
    const filePath = join(dir, filename);
    writeFileSync(filePath, content, "utf8");
    const res = runWithBaseline(filePath, ["--only", "config-validate"]);
    assert.equal(res.status, 2, `${filename}: expected exit 2, got ${res.status} (${res.stderr})`);
    assert.match(res.stderr, pattern, `${filename}: unexpected stderr ${res.stderr}`);
  }

  // Valid baseline whose workflows do not intersect --only filter must fail fast with exit 2.
  const disjointPath = join(dir, "disjoint.json");
  writeFileSync(
    disjointPath,
    JSON.stringify({
      generatedAt: "2026-12-01T00:00:00.000Z",
      versions: { cli: "0.1.0" },
      workflows: [
        { id: "init-dry-run", ok: true, elapsedMs: { median: 100, p95: 110 }, outputBytes: { total: { max: 500 } } },
      ],
    }),
    "utf8",
  );
  const disjointRes = runWithBaseline(disjointPath, ["--only", "config-validate"]);
  assert.equal(disjointRes.status, 2);
  assert.match(disjointRes.stderr, /no common workflows/i);
});
