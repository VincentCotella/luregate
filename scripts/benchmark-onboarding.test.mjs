import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  ONBOARDING_CREATED_FILES,
  diffTrees,
  fileSystemForPath,
  parseArgs,
  parseCheckOutput,
  parseInitOutput,
  runBenchmark,
  snapshotTree,
  summarizeSamples,
} from "./benchmark-onboarding.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURES_DIR = join(REPO_ROOT, "fixtures");
// Manifest order, which is also the measurement order.
const EXPECTED_FIXTURES = JSON.parse(readFileSync(join(FIXTURES_DIR, "expectations.json"), "utf8")).fixtures.map((f) => f.id);
const GENERIC_SKIPPED = ["EXT-GITLEAKS-MISSING", "EXT-TRIVY-MISSING"];

const PASSING_CHECK_OUTPUT = `LUREGATE · go-service :: ✓ [OK] EXECUTED CHECKS PASSED
Checks: 1 ok | 0 failed | 0 incomplete | 2 skipped

✓ [OK] SEC-OK · No exposed server secrets found
    Scanned 7 file(s) offline (source, env, MCP configs): no recognized server secret or sensitive browser variable detected.
    Evidence: Publishable client keys (such as Supabase anon/publishable keys) are allowed in browser code.

○ [SKIPPED] EXT-GITLEAKS-MISSING · Optional scanner "gitleaks" skipped (not installed)
    Scanner "gitleaks" is not available on PATH and is marked optional (skipped, not counted as passed).
    Evidence: Command "gitleaks --version" unavailable on PATH.
`;

const FAILING_CHECK_OUTPUT = `LUREGATE · leaky-app :: ✕ [FAIL] DELIVERY BLOCKED
Checks: 0 ok | 1 failed | 0 incomplete | 2 skipped

✕ [FAIL] SEC-01 · Server secret exposed to browser (NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY)
    Variable "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY" will be bundled into client-side code.
    Evidence: .env:1 -> NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=sb_secre***xyz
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
  const dir = mkdtempSync(join(tmpdir(), "luregate-benchmark-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeLeakyFixtures() {
  const dir = mkdtempSync(join(tmpdir(), "luregate-benchmark-leaky-"));
  const project = join(dir, "fixtures", "leaky-app");
  mkdirSync(project, { recursive: true });
  writeFileSync(join(project, ".env"), "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=sb_secret_abcdefghijklmnopqrstuvwxyz\n");
  writeFileSync(join(dir, "fixtures", "expectations.json"), JSON.stringify({ fixtures: [{ id: "leaky-app", path: "leaky-app" }] }));
  return dir;
}

test("parseCheckOutput reads the verdict, counts, executed control and skipped scanners", () => {
  const parsed = parseCheckOutput(PASSING_CHECK_OUTPUT);
  assert.equal(parsed.projectName, "go-service");
  assert.equal(parsed.verdict, "pass");
  assert.deepEqual([parsed.passed, parsed.failed, parsed.incomplete, parsed.skipped], [1, 0, 0, 2]);
  assert.equal(parsed.scannedFiles, 7);
  assert.deepEqual(parsed.findings, [
    { status: "pass", ruleId: "SEC-OK" },
    { status: "skipped", ruleId: "EXT-GITLEAKS-MISSING" },
  ]);
  assert.equal(parseCheckOutput("").verdict, null);
});

test("parseCheckOutput reports a failing verdict and keeps the executed control visible", () => {
  const parsed = parseCheckOutput(FAILING_CHECK_OUTPUT);
  assert.equal(parsed.verdict, "fail");
  assert.equal(parsed.failed, 1);
  assert.equal(parsed.scannedFiles, null);
  assert.deepEqual(parsed.findings, [{ status: "fail", ruleId: "SEC-01" }]);
});

test("parseInitOutput distinguishes the dry-run preview from --apply", () => {
  const preview = parseInitOutput("LUREGATE init · /tmp/x/go-service :: DRY-RUN (pass --apply to write files)\n\n3 file(s) planned. Re-run with \"--apply\" to confirm.\n");
  assert.deepEqual(preview, { targetDir: "/tmp/x/go-service", mode: "dry-run", planned: 3, wrote: null, stack: null });
  assert.equal(parseInitOutput("[CREATE] luregate.config.json\n    Creates Supabase config (migrationsDir: \"supabase/migrations\")\n").stack, "supabase");
  assert.equal(parseInitOutput("Creates stack-agnostic config (secrets + optional gitleaks/trivy adapters)\n").stack, "generic");
  const applied = parseInitOutput("\x1b[1mLUREGATE init · /tmp/x/go-service :: APPLIED\n\nWrote 3 file(s). Run \"luregate doctor\" then \"luregate check\".\n");
  assert.equal(applied.mode, "applied");
  assert.equal(applied.wrote, 3);
  assert.equal(parseInitOutput("luregate init: boom").mode, null);
});

test("summarizeSamples computes median, min, max and mean, and rejects empty input", () => {
  assert.deepEqual(summarizeSamples([3, 1, 2, 10]), { count: 4, median: 2.5, min: 1, max: 10, mean: 4 });
  assert.deepEqual(summarizeSamples([7]), { count: 1, median: 7, min: 7, max: 7, mean: 7 });
  assert.equal(summarizeSamples([]), null);
  assert.equal(summarizeSamples([null, undefined]), null);
});

test("snapshotTree and diffTrees detect added, removed and modified files", (t) => {
  const dir = makeWorkDir(t);
  mkdirSync(join(dir, "nested"));
  writeFileSync(join(dir, "a.txt"), "a\n");
  writeFileSync(join(dir, "nested", "b.json"), "{}\n");
  const before = snapshotTree(dir);
  assert.deepEqual([...before.keys()], ["a.txt", "nested/b.json"]);

  writeFileSync(join(dir, "a.txt"), "changed\n");
  writeFileSync(join(dir, "c.md"), "new\n");
  rmSync(join(dir, "nested", "b.json"));
  assert.deepEqual(diffTrees(before, snapshotTree(dir)), { added: ["c.md"], removed: ["nested/b.json"], modified: ["a.txt"] });
  assert.deepEqual(diffTrees(before, before), { added: [], removed: [], modified: [] });
});

test("fileSystemForPath resolves the longest matching mount, including the mount point itself", () => {
  const mounts = "/dev/mapper/root / btrfs rw,noatime 0 0\ntmpfs /tmp tmpfs rw,nosuid 0 0\n/dev/mapper/root /home btrfs rw,compress 0 0\n/dev/sdb1 /mnt/data\\040disk ext4 rw 0 0\n";
  assert.equal(fileSystemForPath("/tmp", mounts), "tmpfs");
  assert.equal(fileSystemForPath("/tmp/luregate-onboarding-benchmark-abc/install", mounts), "tmpfs");
  assert.equal(fileSystemForPath("/tmpfs-other", mounts), "btrfs");
  assert.equal(fileSystemForPath("/home/user/bench", mounts), "btrfs");
  assert.equal(fileSystemForPath("/mnt/data disk/run", mounts), "ext4");
  assert.equal(fileSystemForPath("/", mounts), "btrfs");
  assert.equal(fileSystemForPath("/nowhere", ""), null);
});

test("parseArgs applies defaults and rejects invalid values", () => {
  const defaults = parseArgs([]);
  assert.equal(defaults.repeats, 5);
  assert.equal(defaults.timeoutMs, 60_000);
  assert.equal(defaults.fixturesDir, FIXTURES_DIR);
  assert.equal(defaults.build, true);
  assert.deepEqual(parseArgs(["--repeats", "3", "--only", "a,b", "--skip-build", "--keep"]), {
    ...defaults,
    repeats: 3,
    only: ["a", "b"],
    keep: true,
    build: false,
  });
  for (const argv of [["--repeats", "0"], ["--repeats", "x"], ["--timeout-ms", "-1"], ["--only"], ["--nope"]]) {
    assert.throws(() => parseArgs(argv), /must be|Missing value|Unknown option/);
  }
});

test("runBenchmark installs the CLI offline outside the checkout and measures the five fixtures", (t) => {
  const workDir = makeWorkDir(t);
  const fixturesBefore = treeDigest(FIXTURES_DIR);
  const manifestsBefore = ["package.json", "package-lock.json"].map((name) => fileDigest(join(REPO_ROOT, name))).join("");

  const result = runBenchmark({ repeats: 2, workDir });

  assert.equal(result.ok, true, JSON.stringify(result.failures, null, 2));
  assert.deepEqual(result.failures, []);
  assert.equal(result.installCheck.installedOutsideCheckout, true);
  assert.equal(result.installCheck.offline, true);
  assert.deepEqual(result.installCheck.installedVersions, { catalog: "0.1.0", cli: "0.1.0", core: "0.1.0", decoy: "0.1.0" });
  assert.deepEqual(result.preparation.packages.map((p) => p.name).sort(), [
    "@luregate/catalog",
    "@luregate/cli",
    "@luregate/core",
    "@luregate/decoy",
  ]);
  for (const packed of result.preparation.packages) {
    const local = JSON.parse(readFileSync(join(REPO_ROOT, "packages", packed.name.replace("@luregate/", ""), "package.json"), "utf8"));
    assert.equal(packed.version, local.version, `${packed.name} must be packed from the local checkout`);
    assert.ok(packed.tarballBytes > 0 && packed.files > 0);
  }
  assert.ok(result.preparation.tarballBytes > 0 && result.installCheck.installedBytes > 0);
  assert.match(result.environment.npm, /^\d+\.\d+\.\d+/);
  assert.ok(Array.isArray(result.config.scannersOnBenchmarkHostPath));

  assert.deepEqual(result.fixtures.map((f) => f.id), EXPECTED_FIXTURES);
  for (const fixture of result.fixtures) {
    assert.equal(fixture.samples.length, 2);
    assert.ok(fixture.files > 0 && fixture.bytes > 0);
    for (const sample of fixture.samples) {
      assert.equal(sample.verdict, "pass");
      assert.equal(sample.stack, fixture.id === "nextjs-supabase" ? "supabase" : "generic");
      assert.equal(sample.withinBound, true);
      assert.ok(sample.initPreviewMs > 0 && sample.initApplyMs > 0 && sample.checkMs > 0);
      assert.equal(sample.totalMs, Number((sample.initPreviewMs + sample.initApplyMs + sample.checkMs).toFixed(1)));
      assert.ok(sample.totalMs <= result.config.timeoutMsPerProject);
      assert.deepEqual([...sample.createdFiles].sort(), ONBOARDING_CREATED_FILES);
      assert.ok(sample.scannedFiles > 0);
      assert.deepEqual(
        sample.skippedScanners,
        fixture.id === "nextjs-supabase" ? [] : GENERIC_SKIPPED,
        `${fixture.id}: the Supabase stack configures no optional scanner`,
      );
    }
    assert.equal(fixture.summary.totalMs.firstPass, fixture.samples[0].totalMs);
    assert.equal(fixture.summary.totalMs.subsequent.count, 1);
    assert.equal(fixture.summary.checkMs.all.count, 2);
  }

  assert.equal(treeDigest(FIXTURES_DIR), fixturesBefore, "benchmark must not mutate the fixtures");
  assert.equal(["package.json", "package-lock.json"].map((name) => fileDigest(join(REPO_ROOT, name))).join(""), manifestsBefore);
  assert.deepEqual(readdirSync(workDir), [], "temporary workspace must be removed");
  assert.equal(result.workDir, undefined, "no work dir path leaks into results unless --keep");
  assert.doesNotMatch(JSON.stringify(result), /\/home\/|\/tmp\//);
});

test("runBenchmark fails when the installed CLI reports a failing check instead of a pass", (t) => {
  const workDir = makeWorkDir(t);
  const leaky = writeLeakyFixtures();
  t.after(() => rmSync(leaky, { recursive: true, force: true }));

  const result = runBenchmark({ repeats: 1, workDir, fixturesDir: join(leaky, "fixtures") });

  assert.equal(result.ok, false);
  assert.deepEqual(result.fixtures.map((f) => f.id), ["leaky-app"]);
  const sample = result.fixtures[0].samples[0];
  assert.equal(sample.verdict, "fail");
  assert.deepEqual([...sample.createdFiles].sort(), ONBOARDING_CREATED_FILES);
  const codes = result.failures.map((f) => `${f.step}:${f.code}`);
  assert.ok(codes.includes("check:verdict-mismatch"), codes.join(", "));
  assert.ok(codes.includes("check:exit-code"), codes.join(", "));
  assert.ok(result.failures.every((f) => f.fixture === "leaky-app" && f.repeat === 1 && f.step === "check"));
  assert.match(result.failures.find((f) => f.code === "verdict-mismatch").message, /got "fail"/);
  assert.deepEqual(readdirSync(workDir), []);
});

test("runBenchmark fails when a project exceeds its per-project time bound", (t) => {
  const workDir = makeWorkDir(t);

  const result = runBenchmark({ repeats: 1, workDir, only: ["go-service"], timeoutMs: 1 });

  assert.equal(result.ok, false);
  assert.deepEqual(result.fixtures.map((f) => f.id), ["go-service"]);
  const sample = result.fixtures[0].samples[0];
  assert.equal(sample.initApplyMs, null);
  assert.equal(sample.checkMs, null);
  assert.equal(sample.totalMs, null);
  assert.equal(sample.withinBound, null);
  assert.deepEqual(result.failures.map((f) => f.code), ["timeout"]);
  assert.match(result.failures[0].message, /per-project bound 1 ms/);
  assert.deepEqual(readdirSync(workDir), []);
});

test("runBenchmark refuses a work directory inside the checkout and unknown fixture ids", (t) => {
  const workDir = makeWorkDir(t);
  assert.throws(() => runBenchmark({ repeats: 1, workDir: join(REPO_ROOT, "tmp-bench") }), /outside the checkout/);
  assert.throws(() => runBenchmark({ repeats: 1, workDir, only: ["not-a-fixture"] }), /Unknown fixture id "not-a-fixture"/);
  assert.deepEqual(readdirSync(workDir), []);
});

test("the CLI entry point exits 2 on usage errors and 1 on benchmark failures", (t) => {
  const workDir = makeWorkDir(t);
  const script = join(REPO_ROOT, "scripts", "benchmark-onboarding.mjs");
  const usage = spawnSync(process.execPath, [script, "--repeats", "0"], { encoding: "utf8" });
  assert.equal(usage.status, 2);
  assert.match(usage.stderr, /--repeats must be a positive integer/);
  assert.match(usage.stderr, /Usage: node scripts\/benchmark-onboarding\.mjs/);

  const leaky = writeLeakyFixtures();
  t.after(() => rmSync(leaky, { recursive: true, force: true }));
  const failing = spawnSync(process.execPath, [script, "--repeats", "1", "--fixtures-dir", join(leaky, "fixtures"), "--work-dir", workDir], {
    encoding: "utf8",
  });
  assert.equal(failing.status, 1);
  assert.match(failing.stdout, /FAIL/);
  assert.match(failing.stdout, /verdict-mismatch/);
});
