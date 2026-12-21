#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import {
  closeSync,
  constants as fsConstants,
  cpSync,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
  writeSync,
  openSync,
} from "node:fs";
import { arch, cpus, homedir, platform, release, tmpdir, totalmem } from "node:os";
import { dirname, extname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_CLI_PATH,
  REPO_ROOT,
  SCHEMA_VERSION,
  sanitizeComparisonReport,
  selectTasks,
  summarizeNumeric,
  validateTrialsDocument,
} from "./benchmark-comparison.mjs";

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const OPEN_NOFOLLOW = typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0;

const DEFAULT_SAMPLES = 1;
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_FIX_RETRIES = 1;

// Assembled at runtime so secret-like literals do not sit verbatim in source.
const SYNTHETIC_SUPABASE_SECRET = ["sb_secret_", "comparisonRunnerSynthetic0001"].join("");
const SECRET_PREFIX_PATTERN = /(?:sb_secret_|sk_(?:live|test)_|gh[pousr]_|github_pat_|AKIA|xox[baprs]-|AIza)[A-Za-z0-9_-]{8,}/;
const ENV_EXPOSED_SECRET_LINE = /^\s*(?:NEXT_PUBLIC_|VITE_|PUBLIC_)[A-Z0-9_]*(?:SERVICE_ROLE|SECRET)[A-Z0-9_]*\s*=\s*(.+?)\s*$/i;
const SOURCE_EXTENSIONS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]);

export const ARMS = Object.freeze({
  luregate: Object.freeze({
    arm: "luregate",
    workflow: "luregate",
    armKind: "real-cli-offline",
    description: "Executes the real built CLI (packages/cli/dist/bin.js check --offline --json) before and after the deterministic fix.",
  }),
  direct: Object.freeze({
    arm: "direct",
    workflow: "direct-scanners",
    armKind: "synthetic-direct-baseline",
    description: "Executes a synthetic in-process native file check baseline before and after the exact same deterministic fix. Does NOT run external scanners.",
  }),
});

export const USAGE = `Usage: node scripts/run-comparison-benchmark.mjs [options]

Offline, zero-network scripted comparison runner executing synthetic local
fix-and-recheck tasks comparing the real built Luregate CLI against a
synthetic direct native baseline (no external scanners executed).

Options:
  --samples <n>      Number of measured runs per task per arm (default: ${DEFAULT_SAMPLES})
  --only <id,id>     Comma-separated task IDs to execute
  --timeout-ms <ms>  Hard timeout per subprocess in ms (default: ${DEFAULT_TIMEOUT_MS})
  --cli <path>       Path to compiled Luregate CLI entrypoint (default: packages/cli/dist/bin.js)
  --work-dir <dir>   Parent directory for disposable temp copies (default: os.tmpdir())
  --out <path>       Write sanitized JSON report to file (refuses symlinks)
  --json             Print raw sanitized JSON report to stdout
  --help, -h         Show this help text`;

function round(value, decimals = 4) {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  const factor = 10 ** decimals;
  return Number((Math.round(value * factor) / factor).toFixed(decimals));
}

function controlledEnv(homeDir) {
  return {
    PATH: process.env.PATH ?? "",
    HOME: homeDir,
    NO_COLOR: "1",
    LANG: "C.UTF-8",
  };
}

function sanitizeMessage(text, extraRoots = []) {
  return sanitizeComparisonReport(String(text), { extraRoots });
}

function assertOutputTargetAllowed(rawPath, label = "Output") {
  if (typeof rawPath !== "string" || rawPath.trim().length === 0) {
    throw new Error(`${label} path must be a non-empty string.`);
  }
  if (rawPath.includes("\0")) {
    throw new Error(`${label} path contains an invalid NUL byte.`);
  }

  const absPath = resolve(rawPath);
  try {
    const existing = lstatSync(absPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      throw new Error(`${label} path must be a regular file (symlinks are rejected).`);
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes("symlinks are rejected")) {
      throw err;
    }
    if (err?.code === "ELOOP") {
      throw new Error(`${label} path must be a regular file (symlinks are rejected).`);
    }
    if (err?.code !== "ENOENT") {
      throw new Error(`Failed to inspect ${label.toLowerCase()} path.`);
    }
  }
  return absPath;
}

/**
 * Safely write UTF-8 text to a regular file, rejecting symlinks and non-regular files.
 */
export function writeFileSafe(rawPath, content, { label = "Output" } = {}) {
  const absPath = assertOutputTargetAllowed(rawPath, label);

  mkdirSync(dirname(absPath), { recursive: true });

  let fd;
  try {
    const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | OPEN_NOFOLLOW;
    fd = openSync(absPath, flags, 0o644);
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`${label} path must be a regular file (symlinks are rejected).`);
    }
    const buf = Buffer.from(content, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      offset += writeSync(fd, buf, offset, buf.length - offset);
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes("symlinks are rejected")) {
      throw err;
    }
    if (err?.code === "ELOOP") {
      throw new Error(`${label} path must be a regular file (symlinks are rejected).`);
    }
    throw new Error(`Failed to write ${label.toLowerCase()} file.`);
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }
}

export function parseArgs(argv) {
  const options = {
    samples: DEFAULT_SAMPLES,
    only: null,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    cliPath: DEFAULT_CLI_PATH,
    workDir: tmpdir(),
    out: null,
    json: false,
    help: false,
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
    if (arg === "--help" || arg === "-h") {
      options.help = true;
    } else if (arg === "--samples") {
      const raw = readValue(arg);
      const value = Number(raw);
      if (!/^\d+$/.test(raw) || !Number.isInteger(value) || value < 1) {
        throw new Error("--samples must be a positive integer.");
      }
      options.samples = value;
    } else if (arg === "--only") {
      const ids = readValue(arg).split(",").map((id) => id.trim()).filter(Boolean);
      if (ids.length === 0) throw new Error("--only needs at least one task id.");
      options.only = ids;
    } else if (arg === "--timeout-ms") {
      const raw = readValue(arg);
      const value = Number(raw);
      if (!/^\d+$/.test(raw) || !Number.isInteger(value) || value < 1) {
        throw new Error("--timeout-ms must be a positive integer.");
      }
      options.timeoutMs = value;
    } else if (arg === "--cli") {
      options.cliPath = resolve(readValue(arg));
    } else if (arg === "--work-dir") {
      options.workDir = resolve(readValue(arg));
    } else if (arg === "--out") {
      const raw = readValue(arg);
      if (raw.trim().length === 0 || raw.includes("\0")) {
        throw new Error("--out must be a valid non-empty file path.");
      }
      options.out = resolve(raw);
    } else if (arg === "--json") {
      options.json = true;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return options;
}

function seedTaskBefore(task, targetDir) {
  const sourceDir = join(REPO_ROOT, task.beforeRelPath);
  if (!existsSync(sourceDir)) {
    throw new Error(`Missing task fixture directory: ${task.beforeRelPath}`);
  }
  cpSync(sourceDir, targetDir, { recursive: true });

  if (task.syntheticMutation === "inject-supabase-secret") {
    const configPath = join(targetDir, "luregate.config.json");
    writeFileSync(
      configPath,
      `${JSON.stringify(
        {
          schemaVersion: "0.1.0",
          projectName: "nextjs-supabase-comparison",
          migrationsDir: "supabase/migrations",
          privateTables: [
            {
              table: "documents",
              schema: "public",
              ownerColumn: "owner_id",
              label: "documents",
            },
          ],
        },
        null,
        2,
      )}\n`,
    );
    const secretFile = join(targetDir, "src", "benchmark-secret.ts");
    mkdirSync(dirname(secretFile), { recursive: true });
    writeFileSync(secretFile, `export const leakedSecret = "${SYNTHETIC_SUPABASE_SECRET}";\n`);
  }
}

function applyDeterministicFix(task, targetDir) {
  if (task.syntheticMutation === "inject-supabase-secret") {
    const secretFile = join(targetDir, "src", "benchmark-secret.ts");
    if (existsSync(secretFile)) unlinkSync(secretFile);
    return;
  }

  const afterDir = join(REPO_ROOT, task.afterRelPath);
  if (!existsSync(afterDir)) {
    throw new Error(`Missing fixed task fixture directory: ${task.afterRelPath}`);
  }
  cpSync(afterDir, targetDir, { recursive: true, force: true });
}

function runLuregateCliCheck(cliPath, taskDir, env, timeoutMs) {
  const res = spawnSync(process.execPath, [cliPath, "check", "--offline", "--json"], {
    cwd: taskDir,
    env,
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: timeoutMs,
    killSignal: "SIGKILL",
    maxBuffer: 16 * 1024 * 1024,
  });

  if (res.error?.code === "ETIMEDOUT") {
    return { ok: false, exitCode: null, outcome: null, overallStatus: null, failedRules: [], passedRules: [], errors: ["timed-out"] };
  }
  if (res.error) {
    return { ok: false, exitCode: null, outcome: null, overallStatus: null, failedRules: [], passedRules: [], errors: [`spawn-error:${res.error.code ?? "unknown"}`] };
  }

  let parsed;
  try {
    parsed = JSON.parse(res.stdout ?? "");
  } catch {
    return { ok: false, exitCode: res.status, outcome: null, overallStatus: null, failedRules: [], passedRules: [], errors: ["invalid-json-output"] };
  }

  const findings = Array.isArray(parsed.findings) ? parsed.findings : [];
  const failedRules = findings.filter((f) => f.status === "fail").map((f) => f.ruleId).sort();
  const passedRules = findings.filter((f) => f.status === "pass").map((f) => f.ruleId).sort();

  return {
    ok: true,
    exitCode: res.status,
    outcome: parsed.outcome ?? null,
    overallStatus: parsed.overallStatus ?? null,
    failedRules,
    passedRules,
    errors: [],
  };
}

function verifyCheckAgainstExpected(result, expected) {
  const errors = [...result.errors];
  if (!result.ok) return { ok: false, errors };

  if (result.exitCode !== expected.exitCode) {
    errors.push(`expected exitCode ${expected.exitCode}, got ${result.exitCode}`);
  }
  if (result.outcome !== expected.outcome) {
    errors.push(`expected outcome "${expected.outcome}", got "${result.outcome}"`);
  }
  if (result.overallStatus !== expected.overallStatus) {
    errors.push(`expected overallStatus "${expected.overallStatus}", got "${result.overallStatus}"`);
  }

  const expectedFailed = [...expected.failedRules].sort();
  const expectedPassed = [...expected.passedRules].sort();
  for (const rule of expectedFailed) {
    if (!result.failedRules.includes(rule)) errors.push(`missing expected failed rule "${rule}"`);
  }
  for (const rule of expectedPassed) {
    if (!result.passedRules.includes(rule)) errors.push(`missing expected passed rule "${rule}"`);
  }
  if (result.failedRules.length !== expectedFailed.length) {
    errors.push(`unexpected failed rule set [${result.failedRules.join(", ")}]`);
  }

  return { ok: errors.length === 0, errors };
}

function collectFilesRecursive(dir) {
  const out = [];
  const stack = [dir];
  while (stack.length > 0) {
    const current = stack.pop();
    const entries = readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git") continue;
      const abs = join(current, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) stack.push(abs);
      else if (entry.isFile()) out.push(abs);
    }
  }
  return out.sort();
}

/**
 * Synthetic in-process native file check baseline.
 * Deliberately inspects the actual fixture files in taskDir without executing
 * any external scanner binary and without hardcoding task IDs.
 */
function runSyntheticDirectBaselineCheck(taskDir) {
  const failedRules = new Set();
  const passedRules = new Set();
  let secretDefect = false;
  let rlsDefect = false;
  let sawRlsTable = false;

  const files = collectFilesRecursive(taskDir);
  for (const file of files) {
    const name = file.slice(taskDir.length + 1);
    const base = name.split(/[\\/]/).pop() ?? name;
    const ext = extname(base);

    if (base === ".env" || base.startsWith(".env.")) {
      const text = readFileSync(file, "utf8");
      for (const line of text.split(/\r?\n/)) {
        const m = ENV_EXPOSED_SECRET_LINE.exec(line);
        if (m && m[1] && !/^(?:""|''|replace_me|changeme)$/i.test(m[1])) {
          failedRules.add("SEC-01");
          secretDefect = true;
        }
      }
      continue;
    }

    if (SOURCE_EXTENSIONS.has(ext)) {
      const text = readFileSync(file, "utf8");
      if (SECRET_PREFIX_PATTERN.test(text)) {
        failedRules.add("SEC-02");
        secretDefect = true;
      }
      continue;
    }

    if (ext === ".sql" && name.includes("migrations")) {
      const sql = readFileSync(file, "utf8");
      const rlsEnabled = /ALTER\s+TABLE\s+[\w."]+\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\s*;/i.test(sql);
      if (!rlsEnabled) continue;
      sawRlsTable = true;

      const policyMatches = [...sql.matchAll(/CREATE\s+POLICY\s+[\s\S]*?;/gi)];
      const selectPolicies = policyMatches
        .map((m) => m[0])
        .filter((stmt) => /FOR\s+SELECT\b/i.test(stmt));

      if (selectPolicies.length === 0) {
        failedRules.add("RLS-03");
        rlsDefect = true;
      } else {
        const hasPermissive = selectPolicies.some((stmt) => /USING\s*\(\s*true\s*\)/i.test(stmt));
        const hasOwnerScope = selectPolicies.some((stmt) => /auth\.uid\s*\(\s*\)/i.test(stmt));
        if (hasPermissive) {
          failedRules.add("RLS-02");
          rlsDefect = true;
        } else if (!hasOwnerScope) {
          failedRules.add("RLS-03");
          rlsDefect = true;
        }
      }
    }
  }

  if (!secretDefect) passedRules.add("SEC-OK");
  if (sawRlsTable && !rlsDefect) passedRules.add("RLS-OK");

  const sortedFailed = [...failedRules].sort();
  const sortedPassed = [...passedRules].sort();
  const hasFindings = sortedFailed.length > 0;

  return {
    ok: true,
    exitCode: hasFindings ? 1 : 0,
    outcome: hasFindings ? "finding" : "ok",
    overallStatus: hasFindings ? "fail" : "pass",
    failedRules: sortedFailed,
    passedRules: sortedPassed,
    errors: [],
  };
}

function executeArmRun({ task, sample, armInfo, taskDir, env, cliPath, timeoutMs }) {
  seedTaskBefore(task, taskDir);

  let commands = 0;
  let retries = 0;
  const interventions = 0;
  const errors = [];

  const checkFn = armInfo.arm === "luregate"
    ? () => runLuregateCliCheck(cliPath, taskDir, env, timeoutMs)
    : () => runSyntheticDirectBaselineCheck(taskDir);

  const runStarted = process.hrtime.bigint();
  const attemptStarted = process.hrtime.bigint();

  // Phase 1: Initial check must detect the seeded finding(s).
  commands += 1;
  const beforeResult = checkFn();
  const beforeVerify = verifyCheckAgainstExpected(beforeResult, task.expectedBefore);
  const beforeDetected = beforeVerify.ok;
  if (!beforeDetected) {
    errors.push(...beforeVerify.errors.map((e) => `before: ${e}`));
  }

  // Phase 2: Apply the exact same deterministic fix and recheck until clean (exit 0).
  let afterResult = { exitCode: null, failedRules: [], passedRules: [], errors: [] };
  let afterPassed = false;
  if (beforeDetected) {
    applyDeterministicFix(task, taskDir);

    commands += 1;
    afterResult = checkFn();
    let afterVerify = verifyCheckAgainstExpected(afterResult, task.expectedAfter);
    afterPassed = afterVerify.ok;

    while (!afterPassed && retries < MAX_FIX_RETRIES) {
      retries += 1;
      commands += 1;
      afterResult = checkFn();
      afterVerify = verifyCheckAgainstExpected(afterResult, task.expectedAfter);
      afterPassed = afterVerify.ok;
    }

    if (!afterPassed) {
      errors.push(...afterVerify.errors.map((e) => `after: ${e}`));
    }
  }

  const attemptEnded = process.hrtime.bigint();
  const runEnded = process.hrtime.bigint();

  const attemptSeconds = round(Number(attemptEnded - attemptStarted) / 1e9, 4);
  const elapsedSeconds = round(Number(runEnded - runStarted) / 1e9, 4);
  const verified = beforeDetected && afterPassed;
  const incomplete = !verified;
  const timeToVerifiedFixSeconds = verified ? elapsedSeconds : null;

  return {
    runId: `${task.id}__${armInfo.arm}__${String(sample).padStart(2, "0")}`,
    taskId: task.id,
    sample,
    arm: armInfo.arm,
    workflow: armInfo.workflow,
    armKind: armInfo.armKind,
    beforeDetected,
    beforeFailedRules: beforeResult.failedRules,
    afterPassed,
    afterFailedRules: afterResult.failedRules,
    elapsedSeconds,
    attemptSeconds,
    timeToVerifiedFixSeconds,
    commands,
    retries,
    interventions,
    verified,
    incomplete,
    errors,
  };
}

function summarizeArm(runs, armInfo) {
  const armRuns = runs.filter((run) => run.arm === armInfo.arm);
  const verifiedRuns = armRuns.filter((run) => run.verified && !run.incomplete);
  return {
    arm: armInfo.arm,
    workflow: armInfo.workflow,
    armKind: armInfo.armKind,
    totalRuns: armRuns.length,
    verifiedRuns: verifiedRuns.length,
    incompleteRuns: armRuns.filter((run) => run.incomplete).length,
    beforeDetectedRuns: armRuns.filter((run) => run.beforeDetected).length,
    afterPassedRuns: armRuns.filter((run) => run.afterPassed).length,
    elapsedSeconds: summarizeNumeric(armRuns.map((run) => run.elapsedSeconds), 4),
    attemptSeconds: summarizeNumeric(armRuns.map((run) => run.attemptSeconds), 4),
    timeToVerifiedFixSeconds: summarizeNumeric(
      verifiedRuns.map((run) => run.timeToVerifiedFixSeconds),
      4,
    ),
    commands: summarizeNumeric(armRuns.map((run) => run.commands), 1),
    retries: summarizeNumeric(armRuns.map((run) => run.retries), 1),
    interventions: summarizeNumeric(armRuns.map((run) => run.interventions), 1),
  };
}

function toComparisonTrialRecord(run) {
  return {
    trialId: run.runId,
    taskId: run.taskId,
    // Mapped strictly to exercise benchmark-comparison.mjs aggregation logic on synthetic runs.
    // This does NOT represent human developer data (see top-level syntheticOnly: true).
    trialType: "developer",
    workflow: run.workflow,
    completed: !run.incomplete,
    completionRate: run.verified && !run.incomplete ? 1 : 0,
    timeToVerifiedFixMs: run.verified && !run.incomplete
      ? round(run.timeToVerifiedFixSeconds * 1000, 1)
      : null,
    commandCount: run.commands,
    retryCount: run.retries,
    humanInterventions: run.interventions,
    verifiedLegitimateAndForbiddenAccess: run.verified,
  };
}

export function runComparisonBenchmark(options = {}) {
  const samples = options.samples ?? DEFAULT_SAMPLES;
  const onlyIds = options.only ?? null;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const cliPath = resolve(options.cliPath ?? DEFAULT_CLI_PATH);
  const workDirParent = resolve(options.workDir ?? tmpdir());

  if (!Number.isInteger(samples) || samples < 1) {
    throw new Error("--samples must be a positive integer.");
  }
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1) {
    throw new Error("--timeout-ms must be a positive integer.");
  }
  if (!existsSync(cliPath)) {
    throw new Error(`Compiled CLI not found at ${cliPath}. Run "npm run build" first.`);
  }
  if (workDirParent === REPO_ROOT || workDirParent.startsWith(`${REPO_ROOT}${sep}`)) {
    throw new Error("--work-dir must be outside the repository checkout.");
  }

  const tasks = selectTasks(onlyIds);
  mkdirSync(workDirParent, { recursive: true });
  const workDir = mkdtempSync(join(workDirParent, "luregate-run-comparison-"));
  const homeDir = join(workDir, "home");
  mkdirSync(homeDir, { recursive: true });
  const env = controlledEnv(homeDir);

  const runs = [];
  const failures = [];

  try {
    for (let sample = 1; sample <= samples; sample += 1) {
      for (const task of tasks) {
        for (const armInfo of [ARMS.luregate, ARMS.direct]) {
          const taskDir = join(workDir, `s${sample}`, task.id, armInfo.arm);
          mkdirSync(taskDir, { recursive: true });
          const run = executeArmRun({
            task,
            sample,
            armInfo,
            taskDir,
            env,
            cliPath,
            timeoutMs,
          });
          runs.push(run);
          if (!run.verified || run.incomplete) {
            failures.push({
              runId: run.runId,
              taskId: run.taskId,
              arm: run.arm,
              armKind: run.armKind,
              errors: run.errors,
            });
          }
        }
      }
    }

    const trialRecords = runs.map(toComparisonTrialRecord);
    const benchmarkComparison = validateTrialsDocument({ trials: trialRecords });
    const allRunsVerified = failures.length === 0;
    const ok = allRunsVerified && benchmarkComparison.ok;

    return sanitizeComparisonReport(
      {
        schemaVersion: SCHEMA_VERSION,
        mode: "synthetic-comparison",
        generatedAt: new Date().toISOString(),
        ok,
        syntheticOnly: true,
        externalScannersExecuted: false,
        humanAdoptionClaim: false,
        disclaimer: "Synthetic scripted offline benchmark only. Compares the real built Luregate CLI against a synthetic in-process direct native baseline (armKind: \"synthetic-direct-baseline\"). No external scanners were executed, no human developer or LLM agent trials were run, and no real-scanner parity or human adoption claim is made. Cold-start agent trials and live installed-scanner comparisons remain pending.",
        comparisonNotice: "benchmarkComparison feeds these synthetic scripted runs into scripts/benchmark-comparison.mjs (developer cohort schema slot) strictly for mechanical schema validation and task-mix delta aggregation; it does NOT represent human developer trials.",
        pending: [
          "cold-start-agent-trials",
          "live-installed-scanner-comparisons",
        ],
        config: {
          samples,
          timeoutMs,
          offline: true,
          taskCount: tasks.length,
          taskIds: tasks.map((task) => task.id),
        },
        environment: {
          node: process.version,
          platform: platform(),
          arch: arch(),
          kernel: release(),
          cpu: cpus()[0]?.model ?? null,
          logicalCpus: cpus().length,
          totalMemoryBytes: totalmem(),
        },
        arms: {
          luregate: { ...ARMS.luregate },
          direct: { ...ARMS.direct },
        },
        runs,
        armSummaries: {
          luregate: summarizeArm(runs, ARMS.luregate),
          direct: summarizeArm(runs, ARMS.direct),
        },
        benchmarkComparison,
        failures,
      },
      { extraRoots: [[workDir, "<work>"]] },
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

export function formatRunComparisonReport(report) {
  if (!report || typeof report !== "object") return "";
  const lines = [
    `Luregate synthetic offline comparison · ${report.ok ? "PASS" : "FAIL"} · ${report.config.taskCount} task(s) × ${report.config.samples} sample(s)`,
    `Disclosure: syntheticOnly=${report.syntheticOnly} externalScannersExecuted=${report.externalScannersExecuted} humanAdoptionClaim=${report.humanAdoptionClaim}`,
    `Arms: luregate (${report.arms.luregate.armKind}) vs direct (${report.arms.direct.armKind})`,
    "",
  ];
  for (const run of report.runs) {
    lines.push(
      `  - ${run.runId} [${run.armKind}]: before=${run.beforeDetected ? "DETECTED" : "MISS"} after=${run.afterPassed ? "PASS" : "FAIL"} elapsed=${run.elapsedSeconds}s commands=${run.commands} retries=${run.retries} verified=${run.verified}`,
    );
  }
  const agg = report.benchmarkComparison;
  const devCohort = agg?.comparison?.cohorts?.developer;
  if (devCohort) {
    lines.push(
      "",
      `Aggregator check (benchmark-comparison.mjs, synthetic-only): valid=${agg.ok} status=${devCohort.status} comparable=${devCohort.comparable}`,
    );
  }
  if (report.failures.length > 0) {
    lines.push("", "Failures:");
    for (const f of report.failures) {
      lines.push(`  - ${f.runId}: ${f.errors.join("; ")}`);
    }
  }
  return lines.join("\n");
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${sanitizeMessage(error instanceof Error ? error.message : String(error))}\n${USAGE}\n`);
    process.exitCode = 2;
    return;
  }

  if (options.help) {
    process.stdout.write(`${USAGE}\n`);
    return;
  }

  try {
    if (options.out) {
      assertOutputTargetAllowed(options.out, "Output");
    }
    const report = runComparisonBenchmark({
      samples: options.samples,
      only: options.only,
      timeoutMs: options.timeoutMs,
      cliPath: options.cliPath,
      workDir: options.workDir,
    });
    const serialized = `${JSON.stringify(report, null, 2)}\n`;
    if (options.out) {
      writeFileSafe(options.out, serialized, { label: "Output" });
    }
    if (options.json) {
      process.stdout.write(serialized);
    } else {
      process.stdout.write(`${formatRunComparisonReport(report)}\n`);
    }
    process.exitCode = report.ok ? 0 : 1;
  } catch (error) {
    const extraRoots = [];
    if (options?.out) extraRoots.push([options.out, "<out>"]);
    if (options?.cliPath) extraRoots.push([options.cliPath, "<cli>"]);
    if (options?.workDir) extraRoots.push([options.workDir, "<work-dir>"]);
    process.stderr.write(
      `Synthetic comparison runner aborted: ${sanitizeMessage(error instanceof Error ? error.message : String(error), extraRoots)}\n`,
    );
    process.exitCode = 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === SCRIPT_PATH) {
  main();
}
