import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { delimiter, dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { snapshotTree } from "./benchmark-onboarding.mjs";
import {
  findOnPath,
  formatCount,
  formatReport,
  parseArgs,
  parseCountList,
  parseFindingLocations,
  parseHooksInstallOutput,
  parseStagedCheckOutput,
  runBenchmark,
  summarizeMetric,
} from "./benchmark-practical.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES_DIR = join(REPO_ROOT, "fixtures");
const GENERIC_SKIPPED = ["EXT-GITLEAKS-MISSING", "EXT-TRIVY-MISSING"];
const SYNTHETIC_FINDING = "SEC-02@benchmark-synthetic-finding.ts:1";

const CLEAN_STAGED_OUTPUT = `LUREGATE · 1k-staged-3-clean :: ✓ [OK] ALL CHECKS PASSED
Checks: 1 ok | 0 failed | 0 incomplete | 0 skipped

✓ [OK] SEC-OK · No exposed server secrets found in staged content
    Scanned 3 staged file(s) from the Git index offline: no recognized server secret or sensitive browser variable detected.
    Evidence: Git index entries inspected: 3 (working tree untouched; publishable client keys allowed).
`;

const SEEDED_STAGED_OUTPUT = `LUREGATE · 1k-staged-3-finding :: ✕ [FAIL] DELIVERY BLOCKED
Checks: 0 ok | 1 failed | 0 incomplete | 0 skipped

✕ [FAIL] SEC-02 · Hardcoded Supabase secret key (sb_secret_*) detected (src/f2/m2.ts:1)
    A value matching "Supabase secret key (sb_secret_*)" appears in plain text in the repository.
    Evidence: src/f2/m2.ts:1 -> redacted sb_secre***001
`;

function treeDigest(root) {
  const hash = createHash("sha256");
  for (const [relPath, meta] of snapshotTree(root)) hash.update(relPath).update(meta.sha256);
  return hash.digest("hex");
}

function fileDigest(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function makeWorkDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "luregate-practical-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeLeakyFixtures() {
  const dir = mkdtempSync(join(tmpdir(), "luregate-practical-leaky-"));
  const project = join(dir, "fixtures", "leaky-app");
  mkdirSync(project, { recursive: true });
  writeFileSync(join(project, ".env"), "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=sb_secret_abcdefghijklmnopqrstuvwxyz\n");
  writeFileSync(join(dir, "fixtures", "expectations.json"), JSON.stringify({ fixtures: [{ id: "leaky-app", path: "leaky-app" }] }));
  return dir;
}

test("parseCountList and parseArgs apply defaults and reject invalid values", () => {
  assert.deepEqual(parseCountList("--tracked", " 100, 2000 ,5"), [100, 2000, 5]);
  for (const raw of ["", "0", "1,x", "1,1"]) {
    assert.throws(() => parseCountList("--tracked", raw), /positive integers|must not repeat/);
  }

  const defaults = parseArgs([]);
  assert.equal(defaults.repeats, 5);
  assert.equal(defaults.timeoutMs, 60_000);
  assert.equal(defaults.fixturesDir, FIXTURES_DIR);
  assert.deepEqual(defaults.tracked, [1_000, 10_000, 50_000]);
  assert.deepEqual(defaults.staged, [1, 10, 100]);
  assert.equal(defaults.build, true);
  assert.deepEqual(parseArgs(["--repeats", "3", "--only", "a,b", "--tracked", "10,20", "--staged", "5", "--skip-build", "--keep"]), {
    ...defaults,
    repeats: 3,
    only: ["a", "b"],
    tracked: [10, 20],
    staged: [5],
    keep: true,
    build: false,
  });
  for (const argv of [["--repeats", "0"], ["--timeout-ms", "-1"], ["--tracked", "0,5"], ["--staged"], ["--only"], ["--nope"]]) {
    assert.throws(() => parseArgs(argv), /must be|Missing value|Unknown option|positive integers/);
  }
});

test("formatCount, findOnPath and summarizeMetric", () => {
  assert.equal(formatCount(1_000), "1k");
  assert.equal(formatCount(50_000), "50k");
  assert.equal(formatCount(100), "100");
  assert.equal(formatCount(7), "7");

  assert.ok(findOnPath("git")?.endsWith("git"));
  assert.equal(findOnPath("luregate-definitely-missing-binary", `/nowhere${delimiter}`), null);

  const samples = [{ m: 3 }, { m: 1 }, { m: 2 }];
  assert.deepEqual(summarizeMetric(samples, "m"), {
    firstPass: 3,
    subsequent: { count: 2, median: 1.5, min: 1, max: 2, mean: 1.5 },
    all: { count: 3, median: 2, min: 1, max: 3, mean: 2 },
  });
  assert.deepEqual(summarizeMetric([], "m"), { firstPass: null, subsequent: null, all: null });
});

test("parseStagedCheckOutput reads the clean and the seeded staged reports", () => {
  const clean = parseStagedCheckOutput(CLEAN_STAGED_OUTPUT);
  assert.equal(clean.verdict, "pass");
  assert.deepEqual([clean.passed, clean.failed, clean.incomplete, clean.skipped], [1, 0, 0, 0]);
  assert.equal(clean.stagedScannedFiles, 3);
  assert.equal(clean.indexEntries, 3);
  assert.equal(clean.scannedFiles, null);
  assert.deepEqual(clean.findingLocations, []);

  const seeded = parseStagedCheckOutput(SEEDED_STAGED_OUTPUT);
  assert.equal(seeded.verdict, "fail");
  assert.equal(seeded.failed, 1);
  assert.equal(seeded.stagedScannedFiles, null);
  assert.equal(seeded.indexEntries, null);
  assert.deepEqual(seeded.findingLocations, [{ ruleId: "SEC-02", file: "src/f2/m2.ts", line: 1 }]);
  assert.equal(parseStagedCheckOutput("").verdict, null);
});

test("parseFindingLocations ignores lines without a file location", () => {
  const text = [
    "✕ [FAIL] SEC-01 · Server secret exposed to browser (NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY) (.env:1)",
    "✓ [OK] SEC-OK · No exposed server secrets found",
    "○ [SKIPPED] EXT-GITLEAKS-MISSING · Optional scanner \"gitleaks\" skipped (not installed)",
    "\x1b[31m✕ [FAIL]\x1b[0m SEC-02 · Hardcoded GitHub personal access token detected (src/a b/c.ts:12)",
    "[main 1a2b3c4] benchmark",
  ].join("\n");
  assert.deepEqual(parseFindingLocations(text), [
    { ruleId: "SEC-01", file: ".env", line: 1 },
    { ruleId: "SEC-02", file: "src/a b/c.ts", line: 12 },
  ]);
});

test("parseHooksInstallOutput distinguishes applied, dry-run and foreign output", () => {
  const applied = parseHooksInstallOutput("LUREGATE hooks install · /tmp/x/proj :: APPLIED\n\nApplied 1 change(s). Run \"luregate check --staged\" to test staged checks.\n");
  assert.deepEqual(applied, { targetDir: "/tmp/x/proj", mode: "applied", applied: 1 });
  assert.equal(parseHooksInstallOutput("LUREGATE hooks install · /tmp/x/proj :: DRY-RUN\n\nPlanned 1 change(s).\n").mode, "dry-run");
  assert.deepEqual(parseHooksInstallOutput("luregate hooks install: boom"), { targetDir: null, mode: null, applied: null });
});

test("runBenchmark reuses the installed CLI to measure repeat checks and hook latency", (t) => {
  const workDir = makeWorkDir(t);
  const fixturesBefore = treeDigest(FIXTURES_DIR);
  const manifestsBefore = ["package.json", "package-lock.json"].map((name) => fileDigest(join(REPO_ROOT, name))).join("");

  const result = runBenchmark({ repeats: 2, workDir, only: ["go-service"], tracked: [12], staged: [1, 3] });

  assert.equal(result.ok, true, JSON.stringify(result.failures, null, 2));
  assert.deepEqual(result.failures, []);
  assert.equal(result.benchmark, "practical");
  assert.equal(result.installCheck.installedOutsideCheckout, true);
  assert.equal(result.installCheck.offline, true);
  assert.deepEqual(result.installCheck.installedVersions, { catalog: "0.1.0", cli: "0.1.0", core: "0.1.0", decoy: "0.1.0" });
  assert.match(result.environment.npm, /^\d+\.\d+\.\d+/);
  assert.match(result.environment.git, /^\d+\.\d+\.\d+/);
  assert.deepEqual(result.config.hookLatency.trackedFiles, [12]);
  assert.deepEqual(result.config.hookLatency.stagedFiles, [1, 3]);
  assert.ok(result.config.caches.osPageCache.match(/not dropped/));

  assert.deepEqual(result.repeatChecks.projects.map((p) => p.id), ["go-service", "synthetic-finding"]);
  const [clean, seeded] = result.repeatChecks.projects;
  assert.equal(clean.basis, "fixture");
  assert.equal(clean.expectedVerdict, "pass");
  assert.equal(clean.syntheticFinding, null);
  assert.equal(seeded.fixture, "go-service");
  assert.deepEqual(seeded.syntheticFinding, { file: "benchmark-synthetic-finding.ts", line: 1, ruleId: "SEC-02" });
  for (const project of result.repeatChecks.projects) {
    assert.equal(project.samples.length, 2);
    assert.ok(project.initApplyMs > 0 && project.files > 0 && project.bytes > 0);
    for (const sample of project.samples) {
      assert.equal(sample.verdict, project.expectedVerdict);
      assert.equal(sample.exitCode, project.expectedExitCode);
      assert.deepEqual(sample.skippedScanners, GENERIC_SKIPPED);
      assert.ok(sample.checkMs > 0);
    }
    assert.equal(project.summary.checkMs.firstPass, project.samples[0].checkMs);
    assert.equal(project.summary.checkMs.subsequent.count, 1);
    assert.equal(project.summary.checkMs.all.count, 2);
  }
  assert.ok(clean.samples.every((s) => s.scannedFiles > 0 && s.findings.length === 0));
  assert.ok(seeded.samples.every((s) => s.scannedFiles === null && s.findings.length === 1 && s.findings[0] === SYNTHETIC_FINDING));

  assert.deepEqual(result.hookLatency.scenarios.map((s) => s.id), [
    "12-staged-1-clean",
    "12-staged-1-finding",
    "12-staged-3-clean",
    "12-staged-3-finding",
  ]);
  for (const scenario of result.hookLatency.scenarios) {
    const finding = scenario.case === "finding";
    assert.equal(scenario.trackedFiles, 12);
    assert.ok(scenario.indexBytes > 0);
    assert.equal(scenario.setup.hookPath, ".git/hooks/pre-commit");
    assert.ok(scenario.setup.createMs >= 0 && scenario.setup.commitMs > 0 && scenario.setup.hookInstallMs > 0 && scenario.setup.stageMs >= 0);
    assert.equal(scenario.samples.length, 2);
    for (const sample of scenario.samples) {
      assert.equal(sample.verdict, finding ? "fail" : "pass");
      assert.equal(sample.hookVerdict, finding ? "fail" : "pass");
      assert.equal(sample.headUnchanged, finding);
      assert.equal(sample.scannedStagedFiles, finding ? null : scenario.stagedFiles);
      assert.ok(sample.stagedCheckMs > 0 && sample.commitWithHookMs > 0 && sample.commitWithoutHookMs > 0);
      assert.equal(sample.commitOverheadMs, Number((sample.commitWithHookMs - sample.commitWithoutHookMs).toFixed(1)));
    }
    assert.equal(scenario.summary.stagedCheckMs.firstPass, scenario.samples[0].stagedCheckMs);
    assert.equal(scenario.summary.commitWithHookMs.subsequent.count, 1);
    assert.equal(scenario.summary.commitWithoutHookMs.all.count, 2);
  }

  assert.equal(treeDigest(FIXTURES_DIR), fixturesBefore, "benchmark must not mutate the fixtures");
  assert.equal(["package.json", "package-lock.json"].map((name) => fileDigest(join(REPO_ROOT, name))).join(""), manifestsBefore);
  assert.deepEqual(readdirSync(workDir), [], "temporary workspace must be removed");
  assert.equal(result.workDir, undefined);
  assert.doesNotMatch(JSON.stringify(result), /\/home\/|\/tmp\//);

  const report = formatReport(result);
  assert.match(report, /Luregate practical benchmark · PASS/);
  assert.match(report, /synthetic-finding\s+fail/);
  assert.match(report, /12-staged-3-finding/);
});

test("runBenchmark records a verdict mismatch instead of counting a wrong run", (t) => {
  const workDir = makeWorkDir(t);
  const leaky = writeLeakyFixtures();
  t.after(() => rmSync(leaky, { recursive: true, force: true }));

  const result = runBenchmark({ repeats: 1, workDir, fixturesDir: join(leaky, "fixtures"), tracked: [10], staged: [1] });

  assert.equal(result.ok, false);
  assert.deepEqual(result.repeatChecks.projects.map((p) => p.id), ["leaky-app", "synthetic-finding"]);
  const codes = result.failures.map((f) => `${f.target} ${f.step}:${f.code}`);
  assert.ok(codes.includes("leaky-app check:verdict-mismatch"), codes.join(", "));
  assert.ok(codes.includes("leaky-app check:exit-code"), codes.join(", "));
  assert.ok(codes.includes("synthetic-finding check:finding-mismatch"), codes.join(", "));
  assert.match(result.failures.find((f) => f.code === "verdict-mismatch").message, /got "fail"/);
  const seeded = result.repeatChecks.projects[1];
  assert.equal(seeded.samples[0].verdict, "fail");
  assert.deepEqual(seeded.samples[0].findings, ["SEC-01@.env:1", SYNTHETIC_FINDING]);
  assert.ok(result.failures.every((f) => f.section === "repeat-checks" && f.repeat === 1 && f.step === "check"));
  assert.deepEqual(readdirSync(workDir), []);
});

test("runBenchmark records timeouts and skips what could not be prepared", (t) => {
  const workDir = makeWorkDir(t);

  const result = runBenchmark({ repeats: 1, workDir, only: ["go-service"], tracked: [10], staged: [1], timeoutMs: 1 });

  assert.equal(result.ok, false);
  const codes = result.failures.map((f) => `${f.step}:${f.code}`);
  assert.ok(codes.includes("init:timeout"), codes.join(", "));
  assert.ok(codes.includes("hooks-install:timeout"), codes.join(", "));
  assert.ok(result.failures.filter((f) => f.code === "timeout").every((f) => /1 ms budget/.test(f.message)));
  assert.ok(result.repeatChecks.projects.every((p) => p.samples.length === 0 && p.summary.checkMs.firstPass === null));
  assert.equal(result.hookLatency.scenarios.length, 2);
  assert.ok(result.hookLatency.scenarios.every((s) => s.samples.length === 0 && s.summary === null && s.setup.hookPath === null));
  assert.deepEqual(readdirSync(workDir), []);
});

test("runBenchmark refuses a work directory inside the checkout, oversized staged counts and unknown fixture ids", (t) => {
  const workDir = makeWorkDir(t);
  assert.throws(() => runBenchmark({ repeats: 1, workDir: join(REPO_ROOT, "tmp-bench") }), /outside the checkout/);
  assert.throws(() => runBenchmark({ repeats: 1, workDir, tracked: [10], staged: [11] }), /must not exceed the smallest/);
  assert.throws(() => runBenchmark({ repeats: 1, workDir, only: ["not-a-fixture"] }), /Unknown fixture id "not-a-fixture"/);
  assert.deepEqual(readdirSync(workDir), []);
});

test("the CLI entry point exits 2 on usage errors and 1 on benchmark failures", (t) => {
  const workDir = makeWorkDir(t);
  const script = join(REPO_ROOT, "scripts", "benchmark-practical.mjs");
  const usage = spawnSync(process.execPath, [script, "--repeats", "0"], { encoding: "utf8" });
  assert.equal(usage.status, 2);
  assert.match(usage.stderr, /--repeats must be a positive integer/);
  assert.match(usage.stderr, /Usage: node scripts\/benchmark-practical\.mjs/);

  const leaky = writeLeakyFixtures();
  t.after(() => rmSync(leaky, { recursive: true, force: true }));
  const failing = spawnSync(
    process.execPath,
    [script, "--repeats", "1", "--fixtures-dir", join(leaky, "fixtures"), "--work-dir", workDir, "--tracked", "10", "--staged", "1"],
    { encoding: "utf8" },
  );
  assert.equal(failing.status, 1);
  assert.match(failing.stdout, /FAIL/);
  assert.match(failing.stdout, /verdict-mismatch/);
});
