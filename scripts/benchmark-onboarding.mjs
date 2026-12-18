#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { arch, cpus, platform, release, tmpdir, totalmem } from "node:os";
import { delimiter, dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_PATH = fileURLToPath(import.meta.url);
export const REPO_ROOT = resolve(dirname(SCRIPT_PATH), "..");
const NPM = process.platform === "win32" ? "npm.cmd" : "npm";
const PACKAGES = ["decoy", "core", "catalog", "cli"];
const STEPS = ["initPreview", "initApply", "check"];
const STEP_COMMANDS = {
  initPreview: ["init"],
  initApply: ["init", "--apply"],
  check: ["check"],
};
// Clean fixtures own no Luregate files, so the first minute must add exactly these three.
export const ONBOARDING_CREATED_FILES = [".github/workflows/luregate.yml", "AGENTS.md", "luregate.config.json"];
const OPTIONAL_SCANNERS = ["gitleaks", "betterleaks", "trivy", "opengrep", "semgrep", "nuclei"];
export const NPM_ENV = {
  npm_config_update_notifier: "false",
  npm_config_color: "false",
  npm_config_fund: "false",
  npm_config_audit: "false",
};

const USAGE = `Usage: node scripts/benchmark-onboarding.mjs [--repeats <n>] [--timeout-ms <ms>] [--fixtures-dir <dir>] [--only <id,id>] [--out <file>] [--work-dir <dir>] [--keep] [--skip-build]`;

export function parseArgs(argv) {
  const options = {
    repeats: 5,
    timeoutMs: 60_000,
    fixturesDir: join(REPO_ROOT, "fixtures"),
    only: null,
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

function elapsedMs(started) {
  return Number(process.hrtime.bigint() - started) / 1e6;
}

export function run(command, args, { cwd, env, timeoutMs }) {
  const started = process.hrtime.bigint();
  const res = spawnSync(command, args, {
    cwd,
    env,
    encoding: "utf8",
    timeout: timeoutMs,
    killSignal: "SIGKILL",
    maxBuffer: 16 * 1024 * 1024,
  });
  return {
    ms: elapsedMs(started),
    status: res.status,
    signal: res.signal,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
    timedOut: res.error?.code === "ETIMEDOUT",
    spawnError: res.error && res.error.code !== "ETIMEDOUT" ? res.error.message : undefined,
  };
}

export function snapshotTree(root) {
  const files = new Map();
  const walk = (dir, rel) => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const abs = join(dir, entry.name);
      const relPath = rel === "" ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) {
        walk(abs, relPath);
      } else if (entry.isFile()) {
        const content = readFileSync(abs);
        files.set(relPath, { bytes: content.length, sha256: createHash("sha256").update(content).digest("hex") });
      }
    }
  };
  if (existsSync(root)) walk(root, "");
  return files;
}

export function diffTrees(before, after) {
  const added = [...after.keys()].filter((rel) => !before.has(rel));
  const removed = [...before.keys()].filter((rel) => !after.has(rel));
  const modified = [...before.keys()].filter(
    (rel) => after.has(rel) && after.get(rel).sha256 !== before.get(rel).sha256,
  );
  return { added, removed, modified };
}

export function measureTree(root) {
  let files = 0;
  let bytes = 0;
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(abs);
      } else if (entry.isFile()) {
        files += 1;
        bytes += lstatSync(abs).size;
      }
    }
  };
  if (existsSync(root)) walk(root);
  return { files, bytes };
}

export function stripAnsi(text) {
  return text.replace(/\x1b\[[0-9;]*m/g, "");
}

export function parseInitOutput(stdout) {
  const text = stripAnsi(stdout);
  const header = /^LUREGATE init · (.+) :: (DRY-RUN|APPLIED)\b/m.exec(text);
  const planned = /(\d+) file\(s\) planned\./.exec(text);
  const wrote = /Wrote (\d+) file\(s\)\./.exec(text);
  const stack = /Creates (Supabase|stack-agnostic) config/.exec(text);
  return {
    targetDir: header?.[1] ?? null,
    mode: header ? (header[2] === "APPLIED" ? "applied" : "dry-run") : null,
    planned: planned ? Number(planned[1]) : null,
    wrote: wrote ? Number(wrote[1]) : null,
    stack: stack ? (stack[1] === "Supabase" ? "supabase" : "generic") : null,
  };
}

const FINDING_LINE = /^(✓ \[OK\]|✕ \[FAIL\]|○ \[SKIPPED\]|! \[INCOMPLETE]) ([A-Z0-9-]+) · /;

export function parseCheckOutput(stdout) {
  const text = stripAnsi(stdout);
  const header = /^LUREGATE · (.+) :: (?:✓ \[OK\]|✕ \[FAIL\]|! \[INCOMPLETE]) ((?:ALL|EXECUTED) CHECKS PASSED|DELIVERY BLOCKED|INCOMPLETE CHECK)$/m.exec(text);
  const summary = /^Checks: (\d+) ok \| (\d+) failed \| (\d+) incomplete \| (\d+) skipped$/m.exec(text);
  const findings = [];
  for (const line of text.split(/\r?\n/)) {
    const match = FINDING_LINE.exec(line);
    if (!match) continue;
    findings.push({
      status: match[1].includes("OK") ? "pass" : match[1].includes("FAIL") ? "fail" : match[1].includes("SKIPPED") ? "skipped" : "incomplete",
      ruleId: match[2],
    });
  }
  const scanned = /Scanned (\d+) file\(s\) offline/.exec(text);
  return {
    projectName: header?.[1] ?? null,
    verdict: header ? ({ "ALL CHECKS PASSED": "pass", "EXECUTED CHECKS PASSED": "pass", "DELIVERY BLOCKED": "fail", "INCOMPLETE CHECK": "incomplete" })[header[2]] : null,
    passed: summary ? Number(summary[1]) : null,
    failed: summary ? Number(summary[2]) : null,
    incomplete: summary ? Number(summary[3]) : null,
    skipped: summary ? Number(summary[4]) : null,
    findings,
    scannedFiles: scanned ? Number(scanned[1]) : null,
  };
}

export function summarizeSamples(values) {
  const sorted = values.filter((v) => typeof v === "number").sort((a, b) => a - b);
  if (sorted.length === 0) return null;
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  return {
    count: sorted.length,
    median: Number(median.toFixed(1)),
    min: sorted[0],
    max: sorted[sorted.length - 1],
    mean: Number((sorted.reduce((sum, v) => sum + v, 0) / sorted.length).toFixed(1)),
  };
}

export function fileSystemForPath(path, mountsText) {
  const target = resolve(path);
  let best = null;
  for (const line of mountsText.split("\n")) {
    const [, rawMount, fstype] = line.split(" ");
    if (!rawMount) continue;
    const mount = rawMount.replace(/\\040/g, " ");
    const prefix = mount === "/" ? "/" : `${mount}/`;
    if (target !== mount && !target.startsWith(prefix)) continue;
    if (!best || mount.length > best.mount.length) best = { mount, fstype };
  }
  return best?.fstype ?? null;
}

export function describeFileSystem(path) {
  if (platform() !== "linux") return null;
  try {
    return fileSystemForPath(path, readFileSync("/proc/mounts", "utf8"));
  } catch {
    return null;
  }
}

export function loadFixtures(fixturesDir, only) {
  const manifestPath = join(fixturesDir, "expectations.json");
  if (!existsSync(manifestPath)) {
    throw new Error(`Fixture manifest not found: ${relative(process.cwd(), manifestPath)}`);
  }
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  const fixtures = manifest.fixtures.map((fixture) => {
    const dir = resolve(fixturesDir, fixture.path ?? fixture.id);
    if (dir !== resolve(fixturesDir) && !dir.startsWith(`${resolve(fixturesDir)}${sep}`)) {
      throw new Error(`Fixture path escapes the fixtures directory: ${fixture.path}`);
    }
    if (!existsSync(dir) || !statSync(dir).isDirectory()) {
      throw new Error(`Fixture directory not found: ${fixture.id}`);
    }
    return { id: fixture.id, dir };
  });

  if (only) {
    const known = new Set(fixtures.map((f) => f.id));
    for (const id of only) {
      if (!known.has(id)) throw new Error(`Unknown fixture id "${id}". Known: ${[...known].join(", ")}.`);
    }
    return fixtures.filter((f) => only.includes(f.id));
  }
  return fixtures;
}

export function scannersOnHostPath() {
  return OPTIONAL_SCANNERS.filter((tool) => spawnSync(tool, ["--version"], { encoding: "utf8", timeout: 10_000 }).status === 0);
}

export function describeSource() {
  const git = (args) => spawnSync("git", args, { cwd: REPO_ROOT, encoding: "utf8" });
  const commit = git(["rev-parse", "HEAD"]);
  if (commit.status !== 0) return { commit: null, packageSourcesClean: null };
  const status = git(["status", "--porcelain", "--", "packages", "package.json", "package-lock.json"]);
  return { commit: commit.stdout.trim(), packageSourcesClean: status.status === 0 && status.stdout.trim() === "" };
}

export function buildRepo(env) {
  if (!existsSync(join(REPO_ROOT, "node_modules", "typescript", "package.json"))) {
    throw new Error('TypeScript is not installed in the checkout. Run "npm ci --ignore-scripts" first (preparation only, never part of the measured flow).');
  }
  const res = run(NPM, ["run", "build"], { cwd: REPO_ROOT, env, timeoutMs: 600_000 });
  if (res.status !== 0) {
    throw new Error(`"npm run build" failed:\n${res.stderr.trim()}`);
  }
  return res.ms;
}

export function packPackages(packsDir, env) {
  for (const name of PACKAGES) {
    if (!existsSync(join(REPO_ROOT, "packages", name, "dist"))) {
      throw new Error(`"${name}" has no dist/ output. Build first or drop --skip-build.`);
    }
  }
  // The literal "./" prefix is required: npm reads "packages/<name>" as a hosted git shorthand
  // (and --offline does not stop that remote lookup), while "./packages/<name>" is a local folder.
  const specs = PACKAGES.map((name) => `./packages/${name}`);
  const res = run(NPM, ["pack", "--offline", "--ignore-scripts", "--json", "--pack-destination", packsDir, ...specs], {
    cwd: REPO_ROOT,
    env,
    timeoutMs: 120_000,
  });
  if (res.status !== 0) {
    throw new Error(`"npm pack" failed:\n${res.stderr.trim()}`);
  }
  const entries = JSON.parse(res.stdout);
  const packages = entries.map((entry) => ({
    name: entry.name,
    version: entry.version,
    tarball: entry.filename,
    tarballBytes: entry.size,
    unpackedBytes: entry.unpackedSize,
    files: entry.entryCount,
  }));
  return { ms: res.ms, packages, tarballBytes: packages.reduce((sum, p) => sum + p.tarballBytes, 0) };
}

export function installCli(packsDir, installDir, cacheDir, env) {
  writeFileSync(
    join(installDir, "package.json"),
    `${JSON.stringify({ name: "luregate-onboarding-benchmark", private: true }, null, 2)}\n`,
  );
  const tarballs = readdirSync(packsDir).filter((f) => f.endsWith(".tgz")).sort().map((f) => join(packsDir, f));
  const res = run(
    NPM,
    [
      "install",
      "--offline",
      "--no-audit",
      "--no-fund",
      "--ignore-scripts",
      "--no-package-lock",
      "--no-save",
      "--cache",
      cacheDir,
      ...tarballs,
    ],
    { cwd: installDir, env, timeoutMs: 300_000 },
  );
  if (res.status !== 0) {
    throw new Error(`Offline "npm install" of the local tarballs failed (registry access is not allowed):\n${res.stderr.trim()}`);
  }
  const bin = join(installDir, "node_modules", ".bin", "luregate");
  if (!existsSync(bin)) {
    throw new Error("The installed CLI binary is missing after npm install.");
  }
  const binTarget = lstatSync(bin).isSymbolicLink() ? resolve(dirname(bin), readlinkSync(bin)) : bin;
  if (!existsSync(binTarget)) {
    throw new Error(`The installed CLI binary link is broken (target ${relative(installDir, binTarget)} not found).`);
  }
  const scopes = join(installDir, "node_modules", "@luregate");
  const versions = Object.fromEntries(
    readdirSync(scopes)
      .sort()
      .map((name) => [name, JSON.parse(readFileSync(join(scopes, name, "package.json"), "utf8")).version]),
  );
  return { ms: res.ms, bin, versions, ...measureTree(join(installDir, "node_modules")) };
}

export function controlledEnvironment(installDir, homeDir) {
  return {
    PATH: `${join(installDir, "node_modules", ".bin")}${delimiter}${dirname(process.execPath)}`,
    HOME: homeDir,
    NO_COLOR: "1",
    LANG: "C.UTF-8",
  };
}

function summarizeFixture(samples) {
  const summary = {};
  for (const metric of ["initPreviewMs", "initApplyMs", "checkMs", "totalMs"]) {
    summary[metric] = {
      firstPass: samples[0][metric],
      subsequent: summarizeSamples(samples.slice(1).map((s) => s[metric])),
      all: summarizeSamples(samples.map((s) => s[metric])),
    };
  }
  return summary;
}

export function describeExit(res) {
  const lastLine = (res.stderr.trim() || res.stdout.trim()).split("\n").at(-1) ?? "";
  return `Exited with ${res.status ?? "no status"}${res.signal ? ` (${res.signal})` : ""}: ${lastLine}`;
}

function measureProject({ fixture, copyDir, bin, env, timeoutMs, repeat, failures }) {
  const fail = (step, code, message) => failures.push({ fixture: fixture.id, repeat, step, code, message });

  const started = process.hrtime.bigint();
  cpSync(fixture.dir, copyDir, { recursive: true });
  const prepareMs = elapsedMs(started);

  const sample = {
    repeat,
    prepareMs: Number(prepareMs.toFixed(1)),
    initPreviewMs: null,
    initApplyMs: null,
    checkMs: null,
    totalMs: null,
    withinBound: null,
    stack: null,
    createdFiles: [],
    scannedFiles: null,
    skippedScanners: [],
    verdict: null,
  };
  const original = snapshotTree(copyDir);
  let remaining = timeoutMs;

  for (const step of STEPS) {
    if (remaining <= 0) {
      sample[`${step}Ms`] = null;
      fail(step, "budget-exhausted", `Skipped: the ${timeoutMs} ms per-project budget was already consumed.`);
      continue;
    }
    const budget = Math.max(1, Math.ceil(remaining));
    const res = run(bin, STEP_COMMANDS[step], { cwd: copyDir, env, timeoutMs: budget });
    sample[`${step}Ms`] = Number(res.ms.toFixed(1));
    remaining -= res.ms;

    if (res.timedOut) {
      fail(step, "timeout", `"luregate ${STEP_COMMANDS[step].join(" ")}" was killed after exceeding its ${budget} ms budget (per-project bound ${timeoutMs} ms).`);
      break;
    }
    if (res.spawnError) {
      fail(step, "spawn-error", `"luregate ${STEP_COMMANDS[step].join(" ")}" could not be executed: ${res.spawnError}`);
      break;
    }

    if (step === "initPreview" || step === "initApply") {
      const parsed = parseInitOutput(res.stdout);
      const diff = diffTrees(original, snapshotTree(copyDir));
      if (parsed.stack) sample.stack = parsed.stack;
      if (res.status !== 0) fail(step, "exit-code", describeExit(res));
      if (step === "initPreview") {
        if (parsed.mode !== "dry-run") fail(step, "unexpected-mode", `Expected a DRY-RUN preview, got "${res.stdout.split("\n")[0]}".`);
        if (!(parsed.planned > 0)) fail(step, "empty-plan", "The preview planned no file change.");
        if (diff.added.length + diff.removed.length + diff.modified.length > 0) {
          fail(step, "dry-run-mutated-files", `Preview wrote or changed files: ${[...diff.added, ...diff.removed, ...diff.modified].join(", ")}.`);
        }
      } else {
        if (parsed.mode !== "applied") fail(step, "unexpected-mode", `Expected an APPLIED run, got "${res.stdout.split("\n")[0]}".`);
        if (parsed.wrote !== diff.added.length) fail(step, "written-count", `Output claims ${parsed.wrote} file(s) written but ${diff.added.length} file(s) appeared.`);
        sample.createdFiles = diff.added;
        if (diff.added.slice().sort().join("\n") !== ONBOARDING_CREATED_FILES.join("\n")) {
          fail(step, "created-files", `Expected exactly ${ONBOARDING_CREATED_FILES.join(", ")}; got ${diff.added.join(", ") || "nothing"}.`);
        }
        if (diff.removed.length + diff.modified.length > 0) {
          fail(step, "apply-modified-existing-files", `init --apply changed existing files: ${[...diff.removed, ...diff.modified].join(", ")}.`);
        }
      }
      continue;
    }

    const parsed = parseCheckOutput(res.stdout);
    sample.verdict = parsed.verdict;
    sample.scannedFiles = parsed.scannedFiles;
    sample.skippedScanners = parsed.findings.filter((f) => f.status === "skipped").map((f) => f.ruleId);
    if (res.status !== 0) fail(step, "exit-code", describeExit(res));
    if (parsed.verdict !== "pass") fail(step, "verdict-mismatch", `Expected verdict "pass", got ${parsed.verdict === null ? "no verdict line" : `"${parsed.verdict}"`}.`);
    if (!((parsed.passed ?? 0) + (parsed.failed ?? 0) >= 1)) fail(step, "no-executed-check", `Expected at least one executed check, got ${parsed.passed ?? "unknown"} passed and ${parsed.failed ?? "unknown"} failed.`);
    if (!parsed.findings.some((f) => f.ruleId.startsWith("SEC-"))) {
      fail(step, "control-not-executed", "The built-in secrets control produced no finding, so the check ran without executing it.");
    } else if (!parsed.findings.some((f) => f.ruleId === "SEC-OK" && f.status === "pass") || !(parsed.scannedFiles > 0)) {
      fail(step, "control-not-verified", `The built-in secrets control ran but did not verify a pass over scanned files (${parsed.scannedFiles ?? "unknown"} file(s) scanned).`);
    }
    for (const ruleId of sample.skippedScanners) {
      if (!/^EXT-[A-Z]+-MISSING$/.test(ruleId)) fail(step, "unexpected-skipped", `Unexpected skipped check ${ruleId}.`);
    }
  }

  if (sample.initPreviewMs !== null && sample.initApplyMs !== null && sample.checkMs !== null) {
    sample.totalMs = Number((sample.initPreviewMs + sample.initApplyMs + sample.checkMs).toFixed(1));
    sample.withinBound = sample.totalMs <= timeoutMs;
    if (!sample.withinBound) fail("total", "bound-exceeded", `${sample.totalMs} ms exceeds the ${timeoutMs} ms per-project bound.`);
  }
  return sample;
}

export function runBenchmark(options = {}) {
  const config = { ...parseArgs([]), ...options };
  if (!Number.isInteger(config.repeats) || config.repeats < 1) throw new Error("repeats must be a positive integer.");
  if (!Number.isInteger(config.timeoutMs) || config.timeoutMs < 1) throw new Error("timeoutMs must be a positive integer.");
  if (config.workDir === REPO_ROOT || config.workDir.startsWith(`${REPO_ROOT}${sep}`)) {
    throw new Error("workDir must be outside the checkout: the CLI is installed and the fixtures are copied there.");
  }

  const fixtures = loadFixtures(config.fixturesDir, config.only);
  const failures = [];
  const fail = (step, code, message) => failures.push({ fixture: null, repeat: null, step, code, message });
  const result = {
    schemaVersion: "1.0.0",
    generatedAt: new Date().toISOString(),
    ok: false,
    config: {
      repeats: config.repeats,
      timeoutMsPerProject: config.timeoutMs,
      measuredSteps: STEPS.map((step) => `luregate ${STEP_COMMANDS[step].join(" ")}`),
      environmentVariablesPassedToCli: ["PATH", "HOME", "NO_COLOR", "LANG"],
      pathEntriesVisibleToCli: ["<install>/node_modules/.bin", "<node bin dir>"],
      scannersOnBenchmarkHostPath: scannersOnHostPath(),
    },
    source: describeSource(),
    environment: {
      node: process.version,
      npm: spawnSync(NPM, ["--version"], { encoding: "utf8", env: { ...process.env, ...NPM_ENV } }).stdout.trim(),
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
    fixtures: [],
    failures,
  };

  mkdirSync(config.workDir, { recursive: true });
  const workDir = mkdtempSync(join(config.workDir, "luregate-onboarding-benchmark-"));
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
      npmCache: "fresh empty directory (--offline); any registry need aborts the install",
      installedFiles: install.files,
      installedBytes: install.bytes,
      installedVersions: install.versions,
    };
    if (!result.installCheck.installedOutsideCheckout) {
      fail("install", "install-inside-checkout", "The CLI was installed inside the checkout instead of a temporary prefix.");
    }

    const cliEnv = controlledEnvironment(installDir, homeDir);
    const runsDir = join(workDir, "runs");
    for (let repeat = 1; repeat <= config.repeats; repeat += 1) {
      const repeatDir = join(runsDir, `repeat-${repeat}`);
      for (const fixture of fixtures) {
        const copyDir = join(repeatDir, fixture.id);
        mkdirSync(copyDir, { recursive: true });
        const sample = measureProject({ fixture, copyDir, bin: install.bin, env: cliEnv, timeoutMs: config.timeoutMs, repeat, failures });
        const entry = result.fixtures.find((f) => f.id === fixture.id);
        if (entry) entry.samples.push(sample);
        else {
          const size = measureTree(fixture.dir);
          result.fixtures.push({ id: fixture.id, files: size.files, bytes: size.bytes, samples: [sample] });
        }
      }
      if (!config.keep) rmSync(repeatDir, { recursive: true, force: true });
    }

    for (const fixture of result.fixtures) fixture.summary = summarizeFixture(fixture.samples);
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

export function formatReport(result) {
  const lines = [];
  const prep = result.preparation;
  const check = result.installCheck;
  lines.push(`Luregate onboarding benchmark · ${result.ok ? "PASS" : "FAIL"} · ${result.fixtures.length} fixture(s) × ${result.config.repeats} repeat(s) · bound ${result.config.timeoutMsPerProject} ms per project`);
  lines.push("");
  lines.push("Preparation (excluded from the first-minute timings)");
  lines.push(`  build   ${prep.buildMs === undefined ? "skipped (--skip-build)" : `${prep.buildMs} ms (npm run build)`}`);
  lines.push(`  pack    ${prep.packMs} ms   ${prep.packages.length} local tarballs, ${prep.tarballBytes} bytes`);
  lines.push(`  install ${prep.installMs} ms   npm install --offline with a fresh empty cache, ${check.installedFiles} files, ${check.installedBytes} bytes`);
  lines.push("");
  lines.push("First minute, wall-clock ms per whole process");
  lines.push("");
  lines.push("fixture             files  bytes | first pass: init / --apply / check / total | subsequent total: median / min / max");
  for (const fixture of result.fixtures) {
    const s = fixture.summary;
    const first = `${ms(s.initPreviewMs.firstPass)} / ${ms(s.initApplyMs.firstPass)} / ${ms(s.checkMs.firstPass)} / ${ms(s.totalMs.firstPass)}`;
    lines.push(
      `${fixture.id.padEnd(20)} ${String(fixture.files).padStart(3)} ${String(fixture.bytes).padStart(6)} | ${first.padEnd(30)} | ${statsText(s.totalMs.subsequent)}`,
    );
  }
  lines.push("");
  if (result.failures.length === 0) {
    lines.push("Every project: the dry-run left the tree untouched, --apply created exactly the three onboarding files, check exited 0 with a verified executed control, under the bound.");
  } else {
    lines.push("Failures:");
    for (const failure of result.failures) {
      lines.push(`  - ${failure.fixture ?? "setup"} #${failure.repeat ?? "-"} ${failure.step} [${failure.code}]: ${failure.message}`);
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
