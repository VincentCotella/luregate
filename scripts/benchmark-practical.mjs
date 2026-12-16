#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { arch, cpus, platform, release, tmpdir, totalmem } from "node:os";
import { delimiter, dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  NPM_ENV,
  ONBOARDING_CREATED_FILES,
  REPO_ROOT,
  buildRepo,
  controlledEnvironment,
  describeExit,
  describeFileSystem,
  describeSource,
  diffTrees,
  installCli,
  loadFixtures,
  measureTree,
  packPackages,
  parseCheckOutput,
  parseInitOutput,
  run,
  scannersOnHostPath,
  snapshotTree,
  stripAnsi,
  summarizeSamples,
} from "./benchmark-onboarding.mjs";

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const NPM = process.platform === "win32" ? "npm.cmd" : "npm";
const INIT_APPLY_COMMAND = ["init", "--apply"];
const CHECK_COMMAND = ["check"];
const STAGED_COMMAND = ["check", "--staged"];
const HOOK_INSTALL_COMMAND = ["hooks", "install", "--native", "--apply"];
const HOOK_STATUS_COMMAND = ["hooks", "status", "--json"];
const DEFAULT_TRACKED = [1_000, 10_000, 50_000];
const DEFAULT_STAGED = [1, 10, 100];
const HOOK_CASES = ["clean", "finding"];
const TRACKED_DIRS = 100;
const SETUP_TIMEOUT_MS = 300_000;
const SYNTHETIC_PROJECT_ID = "synthetic-finding";
const SYNTHETIC_FINDING_FILE = "benchmark-synthetic-finding.ts";
const SYNTHETIC_FINDING_RULE = "SEC-02";
// Fake value shaped like a Supabase secret key so the built-in secrets control reports SEC-02.
const SYNTHETIC_SECRET = "sb_secret_luregate_benchmark_synthetic_0001";
const GIT_ENV = {
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_NAME: "Luregate benchmark",
  GIT_AUTHOR_EMAIL: "benchmark@example.invalid",
  GIT_COMMITTER_NAME: "Luregate benchmark",
  GIT_COMMITTER_EMAIL: "benchmark@example.invalid",
};
const HOOK_METRICS = ["stagedCheckMs", "commitWithHookMs", "commitWithoutHookMs", "commitOverheadMs"];
const CACHE_STATE = {
  npmCache: "fresh empty directory for the offline install (--offline); any registry need aborts the install",
  osPageCache: "not dropped between preparation and measurements (that needs root); everything written during setup stays in the page cache",
  nodeCompileCache: "not enabled by the CLI and NODE_COMPILE_CACHE is not passed, so every run compiles the CLI in-process again",
  gitIndex: "written by git add before the first pass of each scenario and left in place between passes; only the documented commit and reset cycle touches it",
  firstPass: "first measured run of a command in its project or scenario, right after preparing that copy or index; it is not a cold-disk measurement",
};

const USAGE = `Usage: node scripts/benchmark-practical.mjs [--repeats <n>] [--timeout-ms <ms>] [--fixtures-dir <dir>] [--only <id,id>] [--tracked <n,n>] [--staged <n,n>] [--out <file>] [--work-dir <dir>] [--keep] [--skip-build]`;

export function parseCountList(flag, raw) {
  const values = String(raw)
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean)
    .map(Number);
  if (values.length === 0 || values.some((value) => !Number.isInteger(value) || value < 1)) {
    throw new Error(`${flag} needs a comma-separated list of positive integers.`);
  }
  if (new Set(values).size !== values.length) {
    throw new Error(`${flag} must not repeat a value.`);
  }
  return values;
}

export function parseArgs(argv) {
  const options = {
    repeats: 5,
    timeoutMs: 60_000,
    fixturesDir: join(REPO_ROOT, "fixtures"),
    only: null,
    tracked: [...DEFAULT_TRACKED],
    staged: [...DEFAULT_STAGED],
    out: null,
    workDir: tmpdir(),
    keep: false,
    build: true,
  };

  let i = 0;
  const readValue = (flag) => {
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`Missing value after ${flag}.`);
    }
    i += 1;
    return value;
  };

  for (; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--repeats") {
      const value = Number(readValue(arg));
      if (!Number.isInteger(value) || value < 1) throw new Error("--repeats must be a positive integer.");
      options.repeats = value;
    } else if (arg === "--timeout-ms") {
      const value = Number(readValue(arg));
      if (!Number.isInteger(value) || value < 1) throw new Error("--timeout-ms must be a positive integer.");
      options.timeoutMs = value;
    } else if (arg === "--fixtures-dir") {
      options.fixturesDir = resolve(readValue(arg));
    } else if (arg === "--only") {
      const ids = readValue(arg).split(",").map((id) => id.trim()).filter(Boolean);
      if (ids.length === 0) throw new Error("--only needs at least one fixture id.");
      options.only = ids;
    } else if (arg === "--tracked") {
      options.tracked = parseCountList("--tracked", readValue(arg));
    } else if (arg === "--staged") {
      options.staged = parseCountList("--staged", readValue(arg));
    } else if (arg === "--out") {
      options.out = resolve(readValue(arg));
    } else if (arg === "--work-dir") {
      options.workDir = resolve(readValue(arg));
    } else if (arg === "--keep") {
      options.keep = true;
    } else if (arg === "--skip-build") {
      options.build = false;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return options;
}

export function formatCount(value) {
  return value % 1000 === 0 ? `${value / 1000}k` : String(value);
}

export function findOnPath(name, pathValue = process.env.PATH ?? "") {
  for (const dir of pathValue.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, name);
    if (!existsSync(candidate)) continue;
    if (lstatSync(candidate).mode & 0o111) return candidate;
  }
  return null;
}

const FINDING_LOCATION = /^(?:✓ \[OK\]|✕ \[FAIL\]|○ \[SKIPPED\]|! \[INCOMPLETE]) ([A-Z0-9-]+) · .* \((.+):(\d+)\)$/;

export function parseFindingLocations(text) {
  const locations = [];
  for (const line of stripAnsi(text).split(/\r?\n/)) {
    const match = FINDING_LOCATION.exec(line);
    if (match) locations.push({ ruleId: match[1], file: match[2], line: Number(match[3]) });
  }
  return locations;
}

export function parseStagedCheckOutput(stdout) {
  const text = stripAnsi(stdout);
  const scanned = /Scanned (\d+) staged file\(s\) from the Git index offline/.exec(text);
  const entries = /Git index entries inspected: (\d+)/.exec(text);
  return {
    ...parseCheckOutput(text),
    stagedScannedFiles: scanned ? Number(scanned[1]) : null,
    indexEntries: entries ? Number(entries[1]) : null,
    findingLocations: parseFindingLocations(text),
  };
}

export function parseHooksInstallOutput(stdout) {
  const text = stripAnsi(stdout);
  const header = /^LUREGATE hooks install · (.+) :: (DRY-RUN|APPLIED)\b/m.exec(text);
  const applied = /Applied (\d+) change\(s\)\./.exec(text);
  return {
    targetDir: header?.[1] ?? null,
    mode: header ? (header[2] === "APPLIED" ? "applied" : "dry-run") : null,
    applied: applied ? Number(applied[1]) : null,
  };
}

export function summarizeMetric(samples, key) {
  return {
    firstPass: samples[0]?.[key] ?? null,
    subsequent: summarizeSamples(samples.slice(1).map((sample) => sample[key])),
    all: summarizeSamples(samples.map((sample) => sample[key])),
  };
}

function round1(value) {
  return typeof value === "number" ? Number(value.toFixed(1)) : null;
}

function describeVerdict(value) {
  return value === null ? "no verdict line" : `"${value}"`;
}

function describeFailure(res, command, timeoutMs) {
  if (res.timedOut) return `"${command}" was killed after exceeding its ${timeoutMs} ms budget.`;
  if (res.spawnError) return `"${command}" could not be executed: ${res.spawnError}`;
  return describeExit(res);
}

function describeLocations(locations) {
  return locations.length === 0 ? "none" : locations.map((l) => `${l.ruleId}@${l.file}:${l.line}`).join(", ");
}

function trackedFilePath(index) {
  return join("src", `f${index % TRACKED_DIRS}`, `m${index}.ts`);
}

function stagedContent(index) {
  return `export const v${index} = ${index} + 1;\n`;
}

function syntheticContent() {
  return `export const benchmarkSyntheticToken = "${SYNTHETIC_SECRET}";\n`;
}

function scenarioId(trackedFiles, stagedFiles, scenarioCase) {
  return `${formatCount(trackedFiles)}-staged-${stagedFiles}-${scenarioCase}`;
}

function git(env, args, cwd, timeoutMs = SETUP_TIMEOUT_MS) {
  return run("git", args, { cwd, env, timeoutMs });
}

function gitText(env, args, cwd) {
  const res = git(env, args, cwd);
  if (res.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${describeExit(res)}`);
  return res.stdout.trim();
}

function countStaged(repoDir, env) {
  const res = git(env, ["diff", "--cached", "--name-only", "-z"], repoDir);
  return res.status === 0 ? res.stdout.split("\0").filter(Boolean).length : null;
}

function createRepository({ repoDir, trackedFiles, env }) {
  mkdirSync(repoDir, { recursive: true });
  gitText(env, ["init", "-q", "-b", "main"], repoDir);
  const started = process.hrtime.bigint();
  for (let index = 0; index < trackedFiles; index += 1) {
    const filePath = join(repoDir, trackedFilePath(index));
    if (index < TRACKED_DIRS) mkdirSync(dirname(filePath), { recursive: true });
    writeFileSync(filePath, `export const v${index} = ${index};\n`);
  }
  const createMs = Number(process.hrtime.bigint() - started) / 1e6;
  const commitStarted = process.hrtime.bigint();
  gitText(env, ["add", "-A"], repoDir);
  gitText(env, ["-c", "gc.auto=0", "commit", "-q", "-m", "base"], repoDir);
  const commitMs = Number(process.hrtime.bigint() - commitStarted) / 1e6;
  return {
    createMs: Number(createMs.toFixed(0)),
    commitMs: Number(commitMs.toFixed(0)),
    indexBytes: lstatSync(join(repoDir, ".git", "index")).size,
    head: gitText(env, ["rev-parse", "HEAD"], repoDir),
  };
}

function installHook({ repoDir, bin, env, timeoutMs, fail }) {
  const res = run(bin, HOOK_INSTALL_COMMAND, { cwd: repoDir, env, timeoutMs });
  const parsed = parseHooksInstallOutput(res.stdout);
  if (res.timedOut || res.spawnError) {
    fail("hooks-install", res.timedOut ? "timeout" : "spawn-error", describeFailure(res, "luregate hooks install --native --apply", timeoutMs));
    return { hookInstallMs: round1(res.ms), hookPath: null, installed: false };
  }
  if (res.status !== 0) fail("hooks-install", "exit-code", describeExit(res));
  if (parsed.mode !== "applied") {
    fail("hooks-install", "unexpected-mode", `Expected an APPLIED install, got ${parsed.mode ?? "no hooks install header"}.`);
  }
  if (parsed.applied !== 1) fail("hooks-install", "applied-count", `Expected exactly 1 applied change, got ${parsed.applied ?? "unknown"}.`);

  const status = run(bin, HOOK_STATUS_COMMAND, { cwd: repoDir, env, timeoutMs });
  const native = status.status === 0 ? JSON.parse(status.stdout).hooks.find((hook) => hook.integration === "native") : null;
  if (status.status !== 0 || !native) fail("hooks-status", "exit-code", describeExit(status));
  else if (native.status !== "managed") {
    fail("hooks-status", "hook-not-managed", `Expected the native hook to be "managed", got "${native.status}".`);
  }

  const hooksDir = gitText(env, ["rev-parse", "--git-path", "hooks"], repoDir);
  const hookPath = join(repoDir, hooksDir, "pre-commit");
  if (!existsSync(hookPath)) {
    fail("hooks-install", "hook-file-missing", `The hook file ${relative(repoDir, hookPath)} does not exist after --apply.`);
    return { hookInstallMs: round1(res.ms), hookPath: relative(repoDir, hookPath), installed: false };
  }
  const content = readFileSync(hookPath, "utf8");
  const executable = (lstatSync(hookPath).mode & 0o111) !== 0;
  if (!executable) fail("hooks-install", "hook-not-executable", `The hook file ${relative(repoDir, hookPath)} is not executable.`);
  for (const needle of ["# luregate:hook:start", "# luregate:hook:end", "luregate check --staged"]) {
    if (!content.includes(needle)) fail("hooks-install", "hook-content", `The hook file does not contain "${needle}".`);
  }
  return {
    hookInstallMs: round1(res.ms),
    hookPath: relative(repoDir, hookPath),
    installed: executable && content.includes("luregate check --staged"),
  };
}

function stageChanges({ repoDir, stagedFiles, scenarioCase, env, fail }) {
  const started = process.hrtime.bigint();
  for (let index = 0; index < stagedFiles; index += 1) {
    const finding = scenarioCase === "finding" && index === stagedFiles - 1;
    writeFileSync(join(repoDir, trackedFilePath(index)), finding ? syntheticContent() : stagedContent(index));
  }
  const res = git(env, ["add", "-u"], repoDir);
  const stageMs = Number(process.hrtime.bigint() - started) / 1e6;
  if (res.status !== 0) fail("stage", "exit-code", describeExit(res));
  const staged = countStaged(repoDir, env);
  if (staged !== stagedFiles) {
    fail("stage", "staged-count", `Expected ${stagedFiles} staged file(s), git reports ${staged ?? "an error"}.`);
  }
  return { stageMs: Number(stageMs.toFixed(0)), staged };
}

function verifyStagedCheck({ parsed, res, expected, stagedFiles, expectedFindingPath, step, fail }) {
  if (res.status !== expected.exitCode) fail(step, "exit-code", describeExit(res));
  if (parsed.verdict !== expected.verdict) {
    fail(step, "verdict-mismatch", `Expected verdict "${expected.verdict}", got ${describeVerdict(parsed.verdict)}.`);
  }
  if (expected.verdict === "pass") {
    if (parsed.indexEntries !== stagedFiles) {
      fail(step, "index-entries", `Expected ${stagedFiles} staged index entr${stagedFiles === 1 ? "y" : "ies"}, the report lists ${parsed.indexEntries ?? "none"}.`);
    }
    if (parsed.stagedScannedFiles !== stagedFiles || !(parsed.findings.some((f) => f.ruleId === "SEC-OK" && f.status === "pass"))) {
      fail(step, "control-not-verified", `Expected SEC-OK over ${stagedFiles} staged file(s), got ${parsed.stagedScannedFiles ?? "no"} file(s) scanned.`);
    }
    if ((parsed.failed ?? 0) !== 0) fail(step, "unexpected-finding", `Expected no failing finding in the clean case, got ${parsed.failed}.`);
  } else {
    const matches = parsed.findingLocations.filter(
      (location) => location.ruleId === SYNTHETIC_FINDING_RULE && location.file === expectedFindingPath && location.line === 1,
    );
    if (matches.length !== 1 || parsed.findingLocations.length !== 1) {
      fail(step, "finding-mismatch", `Expected exactly one ${SYNTHETIC_FINDING_RULE} finding in ${expectedFindingPath}:1, got ${describeLocations(parsed.findingLocations)}.`);
    }
    if (parsed.failed !== 1 || (parsed.passed ?? 0) !== 0) {
      fail(step, "finding-count", `Expected 1 failed and 0 passed checks, got ${parsed.failed ?? "unknown"} failed and ${parsed.passed ?? "unknown"} passed.`);
    }
    if (parsed.stagedScannedFiles !== null) fail(step, "unexpected-pass", "The staged report contains a pass line although a finding was expected.");
  }
}

function measureHookScenario({ repoDir, trackedFiles, stagedFiles, scenarioCase, bin, env, timeoutMs, repeats, failures }) {
  const id = scenarioId(trackedFiles, stagedFiles, scenarioCase);
  const fail = (step, code, message) => failures.push({ section: "hook-latency", target: id, repeat: null, step, code, message });
  const expected = scenarioCase === "clean" ? { verdict: "pass", exitCode: 0 } : { verdict: "fail", exitCode: 1 };
  const expectedFindingPath = trackedFilePath(stagedFiles - 1);
  const entry = {
    id,
    trackedFiles,
    stagedFiles,
    case: scenarioCase,
    expectedVerdict: expected.verdict,
    expectedExitCode: expected.exitCode,
    indexBytes: null,
    setup: null,
    samples: [],
    summary: null,
  };

  const setup = createRepository({ repoDir, trackedFiles, env });
  entry.indexBytes = setup.indexBytes;
  const hook = installHook({ repoDir, bin, env, timeoutMs, fail });
  const staged = hook.installed
    ? stageChanges({ repoDir, stagedFiles, scenarioCase, env, fail })
    : { stageMs: null, staged: 0 };
  entry.setup = {
    createMs: setup.createMs,
    commitMs: setup.commitMs,
    hookInstallMs: hook.hookInstallMs,
    hookPath: hook.hookPath,
    stageMs: staged.stageMs,
  };
  if (!hook.installed || staged.staged !== stagedFiles) return entry;

  for (let repeat = 1; repeat <= repeats; repeat += 1) {
    const failRun = (step, code, message) => failures.push({ section: "hook-latency", target: id, repeat, step, code, message });
    const sample = {
      repeat,
      stagedCheckMs: null,
      commitWithHookMs: null,
      commitWithoutHookMs: null,
      commitOverheadMs: null,
      verdict: null,
      hookVerdict: null,
      headUnchanged: null,
      scannedStagedFiles: null,
    };
    const stagedNow = countStaged(repoDir, env);
    if (stagedNow !== stagedFiles) {
      failRun("staged-state", "staged-state-drift", `Expected ${stagedFiles} staged file(s) before the run, git reports ${stagedNow ?? "an error"}.`);
      entry.samples.push(sample);
      break;
    }

    const direct = run(bin, STAGED_COMMAND, { cwd: repoDir, env, timeoutMs });
    sample.stagedCheckMs = round1(direct.ms);
    if (direct.timedOut || direct.spawnError) {
      failRun("staged-check", direct.timedOut ? "timeout" : "spawn-error", describeFailure(direct, "luregate check --staged", timeoutMs));
      entry.samples.push(sample);
      break;
    }
    const parsed = parseStagedCheckOutput(direct.stdout);
    sample.verdict = parsed.verdict;
    sample.scannedStagedFiles = parsed.stagedScannedFiles;
    verifyStagedCheck({ parsed, res: direct, expected, stagedFiles, expectedFindingPath, step: "staged-check", fail: failRun });

    const hooked = git(env, ["-c", "gc.auto=0", "commit", "-m", `benchmark ${id} ${repeat}`], repoDir, timeoutMs);
    sample.commitWithHookMs = round1(hooked.ms);
    if (hooked.timedOut || hooked.spawnError) {
      failRun("commit-with-hook", hooked.timedOut ? "timeout" : "spawn-error", describeFailure(hooked, "git commit", timeoutMs));
      entry.samples.push(sample);
      break;
    }
    const hookParsed = parseCheckOutput(`${hooked.stdout}\n${hooked.stderr}`);
    sample.hookVerdict = hookParsed.verdict;
    if (hookParsed.verdict === null) {
      failRun("commit-with-hook", "hook-output-missing", `The commit output carries no LUREGATE verdict line: ${describeExit(hooked)}`);
    } else if (hookParsed.verdict !== expected.verdict) {
      failRun("commit-with-hook", "verdict-mismatch", `Expected verdict "${expected.verdict}" from the hook, got ${describeVerdict(hookParsed.verdict)}.`);
    }
    if (hooked.status !== expected.exitCode) failRun("commit-with-hook", "exit-code", describeExit(hooked));
    const headAfterHook = gitText(env, ["rev-parse", "HEAD"], repoDir);
    sample.headUnchanged = headAfterHook === setup.head;
    if (scenarioCase === "clean" && sample.headUnchanged) {
      failRun("commit-with-hook", "commit-missing", "The hook passed but the commit was not created.");
    }
    if (scenarioCase === "finding" && !sample.headUnchanged) {
      failRun("commit-with-hook", "finding-committed", "The commit was created although the hook was expected to block it.");
    }
    if (!sample.headUnchanged) {
      gitText(env, ["reset", "-q", "--soft", setup.head], repoDir);
      if (scenarioCase === "clean" && countStaged(repoDir, env) !== stagedFiles) {
        failRun("reset", "staged-state-drift", `Expected ${stagedFiles} staged file(s) after moving HEAD back to the base commit.`);
      }
    }

    const plain = git(env, ["-c", "gc.auto=0", "commit", "-q", "--no-verify", "-m", `benchmark ${id} ${repeat} no-hook`], repoDir, timeoutMs);
    sample.commitWithoutHookMs = round1(plain.ms);
    if (plain.timedOut || plain.spawnError) {
      failRun("commit-without-hook", plain.timedOut ? "timeout" : "spawn-error", describeFailure(plain, "git commit --no-verify", timeoutMs));
      entry.samples.push(sample);
      break;
    }
    if (plain.status !== 0) failRun("commit-without-hook", "exit-code", describeExit(plain));
    if (gitText(env, ["rev-parse", "HEAD"], repoDir) === setup.head) {
      failRun("commit-without-hook", "commit-missing", "--no-verify did not create a commit.");
    }

    gitText(env, ["reset", "-q", "--soft", setup.head], repoDir);
    const stagedAfter = countStaged(repoDir, env);
    if (stagedAfter !== stagedFiles || gitText(env, ["rev-parse", "HEAD"], repoDir) !== setup.head) {
      failRun("reset", "staged-state-drift", `After the --no-verify commit and reset, expected HEAD back at the base commit with ${stagedFiles} staged file(s), got ${stagedAfter ?? "an error"} staged file(s).`);
    }
    if (sample.commitWithHookMs !== null && sample.commitWithoutHookMs !== null) {
      sample.commitOverheadMs = round1(sample.commitWithHookMs - sample.commitWithoutHookMs);
    }
    entry.samples.push(sample);
  }

  entry.summary = Object.fromEntries(HOOK_METRICS.map((metric) => [metric, summarizeMetric(entry.samples, metric)]));
  return entry;
}

function verifyFullCheck({ parsed, res, expected, sample, fail }) {
  if (res.status !== expected.exitCode) fail("check", "exit-code", describeExit(res));
  if (parsed.verdict !== expected.verdict) {
    fail("check", "verdict-mismatch", `Expected verdict "${expected.verdict}", got ${describeVerdict(parsed.verdict)}.`);
  }
  if (!((parsed.passed ?? 0) + (parsed.failed ?? 0) >= 1)) {
    fail("check", "no-executed-check", `Expected at least one executed check, got ${parsed.passed ?? "unknown"} passed and ${parsed.failed ?? "unknown"} failed.`);
  }
  for (const ruleId of sample.skippedScanners) {
    if (!/^EXT-[A-Z]+-MISSING$/.test(ruleId)) fail("check", "unexpected-skipped", `Unexpected skipped check ${ruleId}.`);
  }
  if (expected.verdict === "pass") {
    if (!parsed.findings.some((f) => f.ruleId === "SEC-OK" && f.status === "pass") || !(parsed.scannedFiles > 0)) {
      fail("check", "control-not-verified", `The built-in secrets control did not verify a pass over scanned files (${parsed.scannedFiles ?? "unknown"} file(s) scanned).`);
    }
    if ((parsed.failed ?? 0) !== 0) fail("check", "unexpected-finding", `Expected no failing finding in the clean project, got ${parsed.failed}.`);
    return;
  }
  const matches = parsed.findingLocations.filter(
    (location) => location.ruleId === SYNTHETIC_FINDING_RULE && location.file === SYNTHETIC_FINDING_FILE && location.line === 1,
  );
  if (matches.length !== 1 || parsed.findingLocations.length !== 1) {
    fail("check", "finding-mismatch", `Expected exactly one ${SYNTHETIC_FINDING_RULE} finding in ${SYNTHETIC_FINDING_FILE}:1, got ${describeLocations(parsed.findingLocations)}.`);
  }
  if (parsed.failed !== 1 || (parsed.passed ?? 0) !== 0) {
    fail("check", "finding-count", `Expected 1 failed and 0 passed checks, got ${parsed.failed ?? "unknown"} failed and ${parsed.passed ?? "unknown"} passed.`);
  }
}

function measureRepeatProject({ project, copyDir, bin, env, timeoutMs, repeats, failures }) {
  const section = "repeat-checks";
  const fail = (repeat, step, code, message) => failures.push({ section, target: project.id, repeat, step, code, message });
  const expected = project.synthetic ? { verdict: "fail", exitCode: 1 } : { verdict: "pass", exitCode: 0 };
  cpSync(project.sourceDir, copyDir, { recursive: true });
  const original = snapshotTree(copyDir);
  const entry = {
    id: project.id,
    basis: project.synthetic ? "first selected fixture plus one synthetic finding" : "fixture",
    fixture: project.fixture,
    expectedVerdict: expected.verdict,
    expectedExitCode: expected.exitCode,
    syntheticFinding: null,
    initApplyMs: null,
    files: null,
    bytes: null,
    samples: [],
    summary: null,
  };

  const init = run(bin, INIT_APPLY_COMMAND, { cwd: copyDir, env, timeoutMs });
  entry.initApplyMs = round1(init.ms);
  if (init.timedOut || init.spawnError) {
    fail(null, "init", init.timedOut ? "timeout" : "spawn-error", describeFailure(init, "luregate init --apply", timeoutMs));
    entry.summary = { checkMs: summarizeMetric([], "checkMs") };
    return entry;
  }
  const parsedInit = parseInitOutput(init.stdout);
  const diff = diffTrees(original, snapshotTree(copyDir));
  if (init.status !== 0) fail(null, "init", "exit-code", describeExit(init));
  if (parsedInit.mode !== "applied") fail(null, "init", "unexpected-mode", `Expected an APPLIED run, got "${init.stdout.split("\n")[0]}".`);
  if (parsedInit.wrote !== diff.added.length) {
    fail(null, "init", "written-count", `Output claims ${parsedInit.wrote} file(s) written but ${diff.added.length} file(s) appeared.`);
  }
  if (diff.added.slice().sort().join("\n") !== ONBOARDING_CREATED_FILES.join("\n")) {
    fail(null, "init", "created-files", `Expected exactly ${ONBOARDING_CREATED_FILES.join(", ")}; got ${diff.added.join(", ") || "nothing"}.`);
  }
  if (diff.removed.length + diff.modified.length > 0) {
    fail(null, "init", "apply-modified-existing-files", `init --apply changed existing files: ${[...diff.removed, ...diff.modified].join(", ")}.`);
  }
  if (project.synthetic) {
    writeFileSync(join(copyDir, SYNTHETIC_FINDING_FILE), syntheticContent());
    entry.syntheticFinding = { file: SYNTHETIC_FINDING_FILE, line: 1, ruleId: SYNTHETIC_FINDING_RULE };
  }
  const size = measureTree(copyDir);
  entry.files = size.files;
  entry.bytes = size.bytes;

  for (let repeat = 1; repeat <= repeats; repeat += 1) {
    const res = run(bin, CHECK_COMMAND, { cwd: copyDir, env, timeoutMs });
    const parsed = { ...parseCheckOutput(res.stdout), findingLocations: parseFindingLocations(res.stdout) };
    const sample = {
      repeat,
      checkMs: round1(res.ms),
      verdict: parsed.verdict,
      exitCode: res.status,
      scannedFiles: parsed.scannedFiles,
      skippedScanners: parsed.findings.filter((f) => f.status === "skipped").map((f) => f.ruleId),
      findings: parsed.findingLocations.map((location) => `${location.ruleId}@${location.file}:${location.line}`),
    };
    entry.samples.push(sample);
    if (res.timedOut || res.spawnError) {
      fail(repeat, "check", res.timedOut ? "timeout" : "spawn-error", describeFailure(res, "luregate check", timeoutMs));
      break;
    }
    verifyFullCheck({ parsed, res, expected, sample, fail: (step, code, message) => fail(repeat, step, code, message) });
  }

  entry.summary = { checkMs: summarizeMetric(entry.samples, "checkMs") };
  return entry;
}

export function runBenchmark(options = {}) {
  const config = { ...parseArgs([]), ...options };
  if (!Number.isInteger(config.repeats) || config.repeats < 1) throw new Error("repeats must be a positive integer.");
  if (!Number.isInteger(config.timeoutMs) || config.timeoutMs < 1) throw new Error("timeoutMs must be a positive integer.");
  const tracked = parseCountList("tracked", config.tracked.join(","));
  const staged = parseCountList("staged", config.staged.join(","));
  if (staged.some((count) => count > Math.min(...tracked))) {
    throw new Error("Every --staged count must not exceed the smallest --tracked count.");
  }
  if (config.workDir === REPO_ROOT || config.workDir.startsWith(`${REPO_ROOT}${sep}`)) {
    throw new Error("workDir must be outside the checkout: the CLI is installed and the temporary repositories are created there.");
  }
  const gitPath = findOnPath("git");
  if (!gitPath) throw new Error("git was not found on PATH; the hook latency section needs a Git binary.");

  const fixtures = loadFixtures(config.fixturesDir, config.only);
  const projects = [
    ...fixtures.map((fixture) => ({ id: fixture.id, fixture: fixture.id, sourceDir: fixture.dir, synthetic: false })),
    { id: SYNTHETIC_PROJECT_ID, fixture: fixtures[0].id, sourceDir: fixtures[0].dir, synthetic: true },
  ];
  const failures = [];
  const fail = (section, step, code, message) => failures.push({ section, target: null, repeat: null, step, code, message });
  const result = {
    schemaVersion: "1.0.0",
    benchmark: "practical",
    generatedAt: new Date().toISOString(),
    ok: false,
    config: {
      repeats: config.repeats,
      timeoutMsPerCommand: config.timeoutMs,
      repeatChecks: {
        projects: projects.map((project) => project.id),
        preparation: "luregate init --apply (untimed, verified)",
        command: "luregate check",
        environmentVariablesPassedToCli: ["PATH", "HOME", "NO_COLOR", "LANG"],
        pathEntriesVisibleToCli: ["<install>/node_modules/.bin", "<node bin dir>"],
      },
      hookLatency: {
        trackedFiles: tracked,
        stagedFiles: staged,
        cases: HOOK_CASES,
        preparation: "git init, tracked files committed, luregate hooks install --native --apply, git add -u (untimed, verified)",
        commands: {
          stagedCheck: "luregate check --staged",
          commitWithHook: "git -c gc.auto=0 commit -m <message>",
          commitWithoutHook: "git -c gc.auto=0 commit --no-verify -m <message>",
        },
        environmentVariablesPassedToCli: ["PATH", "HOME", "NO_COLOR", "LANG", ...Object.keys(GIT_ENV)],
        pathEntriesVisibleToCli: ["<install>/node_modules/.bin", "<node bin dir>", "<git bin dir>"],
      },
      caches: CACHE_STATE,
      scannersOnBenchmarkHostPath: scannersOnHostPath(),
    },
    source: describeSource(),
    environment: {
      node: process.version,
      npm: spawnSync(NPM, ["--version"], { encoding: "utf8", env: { ...process.env, ...NPM_ENV } }).stdout.trim(),
      git: spawnSync(gitPath, ["--version"], { encoding: "utf8" }).stdout.trim().replace(/^git version\s+/, ""),
      platform: platform(),
      arch: arch(),
      kernel: release(),
      cpu: cpus()[0]?.model ?? null,
      logicalCpus: cpus().length,
      totalMemoryBytes: totalmem(),
      workDirFileSystem: describeFileSystem(config.workDir),
    },
    preparation: {},
    installCheck: {},
    repeatChecks: { projects: [] },
    hookLatency: { scenarios: [] },
    failures,
  };

  mkdirSync(config.workDir, { recursive: true });
  const workDir = mkdtempSync(join(config.workDir, "luregate-practical-benchmark-"));
  const scrub = (text) => String(text).replaceAll(workDir, "<work>").replaceAll(REPO_ROOT, "<checkout>");
  try {
    const env = { ...process.env, ...NPM_ENV };
    const packsDir = join(workDir, "packs");
    const installDir = join(workDir, "install");
    const cacheDir = join(workDir, "npm-cache");
    const homeDir = join(workDir, "home");
    for (const dir of [packsDir, installDir, cacheDir, homeDir]) mkdirSync(dir, { recursive: true });

    if (config.build) result.preparation.buildMs = Number(buildRepo(env).toFixed(0));
    else if (!existsSync(join(REPO_ROOT, "packages", "cli", "dist", "bin.js"))) {
      throw new Error('packages/cli/dist/bin.js is missing. Run "npm run build" or drop --skip-build.');
    }
    const pack = packPackages(packsDir, env);
    const install = installCli(packsDir, installDir, cacheDir, env);
    result.preparation.packMs = Number(pack.ms.toFixed(0));
    result.preparation.tarballBytes = pack.tarballBytes;
    result.preparation.packages = pack.packages;
    result.preparation.installMs = Number(install.ms.toFixed(0));
    result.installCheck = {
      installedOutsideCheckout: !install.bin.startsWith(`${REPO_ROOT}/`),
      offline: true,
      npmCache: CACHE_STATE.npmCache,
      installedFiles: install.files,
      installedBytes: install.bytes,
      installedVersions: install.versions,
    };
    if (!result.installCheck.installedOutsideCheckout) {
      fail("setup", "install", "install-inside-checkout", "The CLI was installed inside the checkout instead of a temporary prefix.");
    }

    const cliEnv = controlledEnvironment(installDir, homeDir);
    const hookEnv = { ...cliEnv, ...GIT_ENV, PATH: `${cliEnv.PATH}${delimiter}${dirname(gitPath)}` };

    const checksDir = join(workDir, "repeat-checks");
    for (const project of projects) {
      const copyDir = join(checksDir, project.id);
      mkdirSync(copyDir, { recursive: true });
      result.repeatChecks.projects.push(
        measureRepeatProject({ project, copyDir, bin: install.bin, env: cliEnv, timeoutMs: config.timeoutMs, repeats: config.repeats, failures }),
      );
      if (!config.keep) rmSync(copyDir, { recursive: true, force: true });
    }

    const reposDir = join(workDir, "hook-repos");
    for (const trackedFiles of tracked) {
      for (const stagedFiles of staged) {
        for (const scenarioCase of HOOK_CASES) {
          const repoDir = join(reposDir, scenarioId(trackedFiles, stagedFiles, scenarioCase));
          result.hookLatency.scenarios.push(
            measureHookScenario({ repoDir, trackedFiles, stagedFiles, scenarioCase, bin: install.bin, env: hookEnv, timeoutMs: config.timeoutMs, repeats: config.repeats, failures }),
          );
          if (!config.keep) rmSync(repoDir, { recursive: true, force: true });
        }
      }
    }

    for (const failure of failures) failure.message = scrub(failure.message);
    result.ok = failures.length === 0;
    return config.keep ? { ...result, workDir } : result;
  } finally {
    if (!config.keep) rmSync(workDir, { recursive: true, force: true });
  }
}

function ms(value) {
  return typeof value === "number" ? `${value.toFixed(0)}` : "-";
}

function statsText(stats) {
  return stats ? `${stats.median} / ${stats.min} / ${stats.max} (n=${stats.count})` : "-";
}

function medianText(stats) {
  return stats ? `${stats.median}` : "-";
}

export function formatReport(result) {
  const lines = [];
  const prep = result.preparation;
  const check = result.installCheck;
  const repeatProjects = result.repeatChecks.projects.length;
  const scenarios = result.hookLatency.scenarios.length;
  lines.push(
    `Luregate practical benchmark · ${result.ok ? "PASS" : "FAIL"} · repeat checks: ${repeatProjects} project(s) × ${result.config.repeats} · hook latency: ${scenarios} scenario(s) × ${result.config.repeats} · kill bound ${result.config.timeoutMsPerCommand} ms per command`,
  );
  lines.push("");
  lines.push("Preparation (excluded from all timings)");
  lines.push(`  build   ${prep.buildMs === undefined ? "skipped (--skip-build)" : `${prep.buildMs} ms (npm run build)`}`);
  lines.push(`  pack    ${prep.packMs} ms   ${prep.packages.length} local tarballs, ${prep.tarballBytes} bytes`);
  lines.push(`  install ${prep.installMs} ms   npm install --offline with a fresh empty cache, ${check.installedFiles} files, ${check.installedBytes} bytes`);
  lines.push("");
  lines.push("Repeat checks: wall-clock ms per whole `luregate check` process, same project copy");
  lines.push("");
  lines.push("project                       expected | first pass | subsequent: median / min / max | all: median");
  for (const project of result.repeatChecks.projects) {
    const s = project.summary.checkMs;
    lines.push(
      `${project.id.padEnd(28)} ${project.expectedVerdict.padEnd(8)} | ${ms(s.firstPass).padStart(10)} | ${statsText(s.subsequent).padEnd(28)} | ${medianText(s.all)}`,
    );
  }
  lines.push("");
  lines.push("Hook latency: wall-clock ms, temporary Git repositories with the native pre-commit hook");
  lines.push("");
  lines.push("scenario                      index KB staged | case    | check --staged: first / subsequent median | commit + hook: first / subsequent median | commit no hook: median");
  for (const scenario of result.hookLatency.scenarios) {
    const s = scenario.summary;
    if (!s) {
      lines.push(`${scenario.id.padEnd(29)} ${String(Math.round(scenario.indexBytes / 1024)).padStart(6)} ${String(scenario.stagedFiles).padStart(6)} | ${scenario.case.padEnd(7)} | setup failed, no sample`);
      continue;
    }
    const direct = `${ms(s.stagedCheckMs.firstPass)} / ${medianText(s.stagedCheckMs.subsequent)}`;
    const hooked = `${ms(s.commitWithHookMs.firstPass)} / ${medianText(s.commitWithHookMs.subsequent)}`;
    lines.push(
      `${scenario.id.padEnd(29)} ${String(Math.round(scenario.indexBytes / 1024)).padStart(6)} ${String(scenario.stagedFiles).padStart(6)} | ${scenario.case.padEnd(7)} | ${direct.padEnd(20)} | ${hooked.padEnd(21)} | ${medianText(s.commitWithoutHookMs.all)}`,
    );
  }
  lines.push("");
  if (result.failures.length === 0) {
    lines.push("Repeat checks: every run returned its expected verdict (pass on fixtures, fail on the synthetic finding) with the built-in secrets control verified.");
    lines.push("Hook latency: every clean commit passed through the installed hook, every synthetic finding was blocked, and every --no-verify commit succeeded after the staged state was verified.");
  } else {
    lines.push("Failures:");
    for (const failure of result.failures) {
      lines.push(`  - ${failure.section} ${failure.target ?? "setup"} #${failure.repeat ?? "-"} ${failure.step} [${failure.code}]: ${failure.message}`);
    }
  }
  return lines.join("\n");
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    console.error(USAGE);
    process.exit(2);
  }

  let result;
  try {
    result = runBenchmark(options);
  } catch (error) {
    console.error(`Benchmark aborted: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(2);
  }

  process.stdout.write(`${formatReport(result)}\n`);
  if (options.keep) process.stdout.write(`Work directory kept: ${result.workDir}\n`);
  if (options.out) {
    mkdirSync(dirname(options.out), { recursive: true });
    const { workDir, ...serializable } = result;
    writeFileSync(options.out, `${JSON.stringify(serializable, null, 2)}\n`);
    process.stdout.write(`Results written to ${relative(REPO_ROOT, options.out)}\n`);
  }
  process.exit(result.ok ? 0 : 1);
}

if (process.argv[1] && resolve(process.argv[1]) === SCRIPT_PATH) {
  main();
}
