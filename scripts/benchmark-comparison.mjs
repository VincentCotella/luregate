#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { arch, cpus, homedir, platform, release, tmpdir, totalmem } from "node:os";
import { delimiter, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_PATH = fileURLToPath(import.meta.url);
export const REPO_ROOT = resolve(dirname(SCRIPT_PATH), "..");
export const DEFAULT_CLI_PATH = join(REPO_ROOT, "packages", "cli", "dist", "bin.js");

export const VALID_TRIAL_TYPES = Object.freeze(["developer", "agent"]);
export const VALID_WORKFLOWS = Object.freeze(["luregate", "direct-scanners"]);
export const VALID_MODES = Object.freeze(["run-local", "validate-trials", "template"]);
export const OPTIONAL_SCANNERS = Object.freeze([
  "gitleaks",
  "betterleaks",
  "trivy",
  "opengrep",
  "semgrep",
  "nuclei",
]);
export const SCHEMA_VERSION = "1.0.0";

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_REPEATS = 1;
const SECRET_PATTERN = /\b(?:sb_secret_[A-Za-z0-9_-]+|sk_(?:live|test)_[A-Za-z0-9_-]+|gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,})\b/g;
const BEARER_PATTERN = /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi;
const URL_CREDS_PATTERN = /\b(https?:\/\/)([^@\s/]+):([^@\s/]+)@/gi;
const EMAIL_PATTERN = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const POSIX_ABS_PATH_PATTERN = /(^|[\s"'`(=:,])(\/(?:home|Users|tmp|var|opt|root|srv|mnt|media|private|etc|usr|nix)\/[^\s"'`),;]+)/g;
const WINDOWS_ABS_PATH_PATTERN = /(^|[\s"'`(=:,])([A-Za-z]:[\\/][^\s"'`),;]+)/g;

// Assembled at runtime so raw secret-like literals never appear directly in source files.
const SYNTHETIC_SUPABASE_SECRET = ["sb_secret_", "comparisonBenchmarkSynthetic0001"].join("");

export const USAGE = `Usage: node scripts/benchmark-comparison.mjs --mode <run-local|validate-trials|template> [options]

Modes:
  --mode run-local        Run reproducible offline fix-and-recheck tasks locally on disposable copies
  --mode validate-trials  Validate and summarize a JSON file of recorded developer/agent trials
  --mode template         Emit a blank JSON trial-session template (no synthetic human or token data)

Options:
  --trials <path>         Path to JSON trial file (required for --mode validate-trials)
  --only <id,id>          Comma-separated task IDs to include in run-local or template
  --repeats <n>           Measured passes per task phase in run-local (default: ${DEFAULT_REPEATS})
  --timeout-ms <ms>       Hard timeout per subprocess in ms (default: ${DEFAULT_TIMEOUT_MS})
  --cli <path>            Path to compiled CLI entrypoint (default: packages/cli/dist/bin.js)
  --work-dir <dir>        Parent directory for disposable temp copies (default: os.tmpdir())
  --out <path>            Write sanitized JSON output to file
  --json                  Print raw sanitized JSON output to stdout
  --keep                  Keep disposable temp workspace after run-local
  --help, -h              Show this help text`;

export const DEFAULT_TASKS = Object.freeze([
  Object.freeze({
    id: "demo-invoices-secret-and-rls",
    title: "Fix exposed server secret and overly permissive RLS SELECT policy",
    sourceKind: "examples/demo-invoices",
    beforeRelPath: "examples/demo-invoices/revisions/01-broken-rls",
    afterRelPath: "examples/demo-invoices/revisions/03-fixed-rls",
    defectClasses: Object.freeze(["exposed-secret", "permissive-rls"]),
    directScannerExpectation: Object.freeze({
      secretScanners: "expected-to-detect-env-secret",
      rlsPolicyCheck: "not-covered-by-secret-scanners",
    }),
    expectedBefore: Object.freeze({
      exitCode: 1,
      outcome: "finding",
      overallStatus: "fail",
      failedRules: Object.freeze(["RLS-02", "SEC-01"]),
      passedRules: Object.freeze([]),
    }),
    expectedAfter: Object.freeze({
      exitCode: 0,
      outcome: "ok",
      overallStatus: "pass",
      failedRules: Object.freeze([]),
      passedRules: Object.freeze(["RLS-OK", "SEC-OK"]),
    }),
  }),
  Object.freeze({
    id: "demo-invoices-deny-all-rls",
    title: "Fix deny-all RLS policy while preserving owner SELECT access",
    sourceKind: "examples/demo-invoices",
    beforeRelPath: "examples/demo-invoices/revisions/02-deny-all-rls",
    afterRelPath: "examples/demo-invoices/revisions/03-fixed-rls",
    defectClasses: Object.freeze(["deny-all-rls"]),
    directScannerExpectation: Object.freeze({
      secretScanners: "no-secret-defect-in-task",
      rlsPolicyCheck: "not-covered-by-secret-scanners",
    }),
    expectedBefore: Object.freeze({
      exitCode: 1,
      outcome: "finding",
      overallStatus: "fail",
      failedRules: Object.freeze(["RLS-03"]),
      passedRules: Object.freeze(["SEC-OK"]),
    }),
    expectedAfter: Object.freeze({
      exitCode: 0,
      outcome: "ok",
      overallStatus: "pass",
      failedRules: Object.freeze([]),
      passedRules: Object.freeze(["RLS-OK", "SEC-OK"]),
    }),
  }),
  Object.freeze({
    id: "nextjs-supabase-exposed-secret",
    title: "Remove hardcoded Supabase secret key while keeping owner-scoped RLS",
    sourceKind: "fixtures/nextjs-supabase",
    beforeRelPath: "fixtures/nextjs-supabase",
    afterRelPath: "fixtures/nextjs-supabase",
    syntheticMutation: "inject-supabase-secret",
    defectClasses: Object.freeze(["exposed-secret"]),
    directScannerExpectation: Object.freeze({
      secretScanners: "expected-to-detect-synthetic-secret",
      rlsPolicyCheck: "not-covered-by-secret-scanners",
    }),
    expectedBefore: Object.freeze({
      exitCode: 1,
      outcome: "finding",
      overallStatus: "fail",
      failedRules: Object.freeze(["SEC-02"]),
      passedRules: Object.freeze(["RLS-OK"]),
    }),
    expectedAfter: Object.freeze({
      exitCode: 0,
      outcome: "ok",
      overallStatus: "pass",
      failedRules: Object.freeze([]),
      passedRules: Object.freeze(["RLS-OK", "SEC-OK"]),
    }),
  }),
]);

// ---------------------------------------------------------------------------
// Pure numeric & string helpers
// ---------------------------------------------------------------------------

function round(value, decimals = 2) {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  const factor = 10 ** decimals;
  return Number((Math.round(value * factor) / factor).toFixed(decimals));
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function isFiniteNonNegative(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function isNonNegativeInteger(value) {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

/**
 * Nearest-rank percentile over a sorted ascending array of finite numbers.
 */
export function percentile(sortedValues, p) {
  if (!Array.isArray(sortedValues) || sortedValues.length === 0) return null;
  const clamped = Math.min(100, Math.max(0, p));
  if (clamped === 0) return sortedValues[0];
  const rank = Math.ceil((clamped / 100) * sortedValues.length);
  const index = Math.min(sortedValues.length - 1, Math.max(0, rank - 1));
  return sortedValues[index];
}

export function summarizeNumeric(values, decimals = 1) {
  const sorted = (Array.isArray(values) ? values : [])
    .filter((value) => typeof value === "number" && Number.isFinite(value))
    .sort((a, b) => a - b);
  if (sorted.length === 0) return null;
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  const sum = sorted.reduce((acc, value) => acc + value, 0);
  return {
    count: sorted.length,
    min: round(sorted[0], decimals),
    median: round(median, decimals),
    p95: round(percentile(sorted, 95), decimals),
    max: round(sorted[sorted.length - 1], decimals),
    mean: round(sum / sorted.length, decimals),
  };
}

function sanitizeString(input, roots) {
  let out = String(input);
  for (const [raw, placeholder] of roots) {
    if (!raw) continue;
    out = out.replaceAll(raw, placeholder);
  }
  out = out.replace(SECRET_PATTERN, "[REDACTED_SECRET]");
  out = out.replace(BEARER_PATTERN, "$1[REDACTED_TOKEN]");
  out = out.replace(URL_CREDS_PATTERN, "$1[REDACTED_CREDENTIALS]@");
  out = out.replace(EMAIL_PATTERN, "[REDACTED_EMAIL]");
  out = out.replace(POSIX_ABS_PATH_PATTERN, (_match, prefix) => `${prefix}<abs-path>`);
  out = out.replace(WINDOWS_ABS_PATH_PATTERN, (_match, prefix) => `${prefix}<abs-path>`);
  return out;
}

/**
 * Recursively redact secrets and replace local absolute paths in a report object.
 */
export function sanitizeComparisonReport(value, options = {}) {
  const extraRoots = Array.isArray(options.extraRoots) ? options.extraRoots : [];
  const roots = [
    ...extraRoots.map((entry) => (Array.isArray(entry) ? entry : [entry, "<work>"])),
    [REPO_ROOT, "<repo>"],
    [homedir(), "<home>"],
  ]
    .filter(([raw]) => typeof raw === "string" && raw.length > 0)
    .sort((a, b) => b[0].length - a[0].length);

  const visit = (node) => {
    if (node === null || node === undefined) return node;
    if (typeof node === "string") return sanitizeString(node, roots);
    if (typeof node === "number" || typeof node === "boolean") return node;
    if (Array.isArray(node)) return node.map((item) => visit(item));
    if (typeof node === "object") {
      return Object.fromEntries(Object.entries(node).map(([key, val]) => [
        sanitizeString(key, roots), visit(val),
      ]));
    }
    return sanitizeString(node, roots);
  };

  return visit(value);
}

// ---------------------------------------------------------------------------
// Trial schema validation, cohort summarization, and comparison
// ---------------------------------------------------------------------------

function isConcludedAndVerified(trial) {
  return trial.completed === true && trial.verifiedLegitimateAndForbiddenAccess === true;
}

function compareStringsLex(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function buildDistributionCounts(trials, getEntry, compareMeta) {
  const counts = new Map();
  const metaByKey = new Map();
  for (const trial of trials) {
    const { key, meta } = getEntry(trial);
    counts.set(key, (counts.get(key) ?? 0) + 1);
    if (!metaByKey.has(key)) metaByKey.set(key, meta);
  }
  const sortedKeys = [...counts.keys()].sort((a, b) => compareMeta(metaByKey.get(a), metaByKey.get(b)));
  return {
    total: trials.length,
    map: counts,
    metaByKey,
    sortedKeys,
  };
}

function buildTaskCounts(trials) {
  const dist = buildDistributionCounts(
    trials,
    (trial) => {
      const taskId = trial.taskId.trim();
      return { key: taskId, meta: taskId };
    },
    compareStringsLex,
  );
  const countsObject = Object.fromEntries(dist.sortedKeys.map((id) => [id, dist.map.get(id)]));
  return {
    total: dist.total,
    map: dist.map,
    sortedIds: dist.sortedKeys,
    countsObject,
  };
}

function compareDistribution({
  luregateTrials,
  directTrials,
  getEntry,
  compareMeta,
  labels,
  insufficientLabel = null,
}) {
  const lg = buildDistributionCounts(luregateTrials, getEntry, compareMeta);
  const ds = buildDistributionCounts(directTrials, getEntry, compareMeta);

  if (lg.total === 0 && ds.total === 0) {
    return {
      status: insufficientLabel ?? "no-trials",
      comparable: false,
      exactCountsMatch: false,
      distributionsMatch: false,
      reasons: [insufficientLabel ? "no-verified-trials" : "no-trials"],
      lg,
      ds,
      sharedKeys: [],
      luregateOnlyKeys: [],
      directScannersOnlyKeys: [],
      mismatchedEntries: [],
      metaByKey: new Map(),
    };
  }

  if (lg.total === 0 || ds.total === 0) {
    const missingReason = insufficientLabel
      ? (lg.total === 0 ? "missing-verified-luregate-trials" : "missing-verified-direct-scanners-trials")
      : (lg.total === 0 ? "missing-luregate-trials" : "missing-direct-scanners-trials");
    const metaByKey = new Map([...lg.metaByKey, ...ds.metaByKey]);
    return {
      status: insufficientLabel ?? "partial",
      comparable: false,
      exactCountsMatch: false,
      distributionsMatch: false,
      reasons: [missingReason],
      lg,
      ds,
      sharedKeys: [],
      luregateOnlyKeys: lg.sortedKeys,
      directScannersOnlyKeys: ds.sortedKeys,
      mismatchedEntries: [],
      metaByKey,
    };
  }

  const metaByKey = new Map([...lg.metaByKey, ...ds.metaByKey]);
  const allKeys = [...new Set([...lg.sortedKeys, ...ds.sortedKeys])]
    .sort((a, b) => compareMeta(metaByKey.get(a), metaByKey.get(b)));
  const sharedKeys = allKeys.filter((key) => lg.map.has(key) && ds.map.has(key));
  const luregateOnlyKeys = allKeys.filter((key) => lg.map.has(key) && !ds.map.has(key));
  const directScannersOnlyKeys = allKeys.filter((key) => !lg.map.has(key) && ds.map.has(key));

  const mismatchedEntries = [];
  let exactCountsMatch = true;
  let sharedShareMismatch = false;
  for (const key of allKeys) {
    const lgCount = lg.map.get(key) ?? 0;
    const dsCount = ds.map.get(key) ?? 0;
    if (lgCount !== dsCount) exactCountsMatch = false;
    // Exact integer cross-multiplication avoids floating-point rounding drift.
    if (lgCount * ds.total !== dsCount * lg.total) {
      if (lgCount > 0 && dsCount > 0) sharedShareMismatch = true;
      mismatchedEntries.push({
        meta: metaByKey.get(key),
        luregateCount: lgCount,
        directScannersCount: dsCount,
        luregateShare: round(lgCount / lg.total, 4),
        directScannersShare: round(dsCount / ds.total, 4),
      });
    }
  }

  const hasUnmatched = luregateOnlyKeys.length > 0 || directScannersOnlyKeys.length > 0;
  const distributionsMatch = mismatchedEntries.length === 0;
  const reasons = [];
  let status;
  if (sharedKeys.length === 0) {
    status = labels.disjoint;
    reasons.push(labels.disjoint);
  } else if (hasUnmatched) {
    status = labels.unmatched;
    reasons.push(labels.unmatched);
    if (sharedShareMismatch) reasons.push(labels.mismatch);
  } else if (!distributionsMatch) {
    status = labels.mismatch;
    reasons.push(labels.mismatch);
  } else {
    status = "comparable";
  }

  return {
    status,
    comparable: status === "comparable",
    exactCountsMatch,
    distributionsMatch,
    reasons,
    lg,
    ds,
    sharedKeys,
    luregateOnlyKeys,
    directScannersOnlyKeys,
    mismatchedEntries,
    metaByKey,
  };
}

function compareTaskDistributions(luregateTrials, directTrials, options = {}) {
  const result = compareDistribution({
    luregateTrials,
    directTrials,
    getEntry: (trial) => {
      const taskId = trial.taskId.trim();
      return { key: taskId, meta: taskId };
    },
    compareMeta: compareStringsLex,
    labels: {
      disjoint: "disjoint-tasks",
      unmatched: "unmatched-tasks",
      mismatch: "task-distribution-mismatch",
    },
    insufficientLabel: options.insufficientLabel ?? null,
  });

  return {
    status: result.status,
    comparable: result.comparable,
    exactCountsMatch: result.exactCountsMatch,
    distributionsMatch: result.distributionsMatch,
    reasons: result.reasons,
    luregateTaskIds: result.lg.sortedKeys,
    directScannersTaskIds: result.ds.sortedKeys,
    sharedTaskIds: result.sharedKeys,
    luregateOnlyTaskIds: result.luregateOnlyKeys,
    directScannersOnlyTaskIds: result.directScannersOnlyKeys,
    luregateTaskCounts: Object.fromEntries(result.lg.sortedKeys.map((id) => [id, result.lg.map.get(id)])),
    directScannersTaskCounts: Object.fromEntries(result.ds.sortedKeys.map((id) => [id, result.ds.map.get(id)])),
    mismatchedTasks: result.mismatchedEntries.map(({ meta, ...rest }) => ({
      taskId: meta,
      ...rest,
    })),
  };
}

function compareModelDistributions(luregateTrials, directTrials, options = {}) {
  const result = compareDistribution({
    luregateTrials,
    directTrials,
    getEntry: (trial) => {
      const model = trial.model.trim();
      return { key: model, meta: model };
    },
    compareMeta: compareStringsLex,
    labels: {
      disjoint: "disjoint-models",
      unmatched: "unmatched-models",
      mismatch: "model-distribution-mismatch",
    },
    insufficientLabel: options.insufficientLabel ?? null,
  });

  return {
    status: result.status,
    comparable: result.comparable,
    exactCountsMatch: result.exactCountsMatch,
    distributionsMatch: result.distributionsMatch,
    reasons: result.reasons,
    luregateModels: result.lg.sortedKeys,
    directScannersModels: result.ds.sortedKeys,
    sharedModels: result.sharedKeys,
    luregateOnlyModels: result.luregateOnlyKeys,
    directScannersOnlyModels: result.directScannersOnlyKeys,
    luregateModelCounts: Object.fromEntries(result.lg.sortedKeys.map((m) => [m, result.lg.map.get(m)])),
    directScannersModelCounts: Object.fromEntries(result.ds.sortedKeys.map((m) => [m, result.ds.map.get(m)])),
    mismatchedModels: result.mismatchedEntries.map(({ meta, ...rest }) => ({
      model: meta,
      ...rest,
    })),
  };
}

function compareTaskModelDistributions(luregateTrials, directTrials, options = {}) {
  const result = compareDistribution({
    luregateTrials,
    directTrials,
    getEntry: (trial) => {
      const taskId = trial.taskId.trim();
      const model = trial.model.trim();
      return {
        key: JSON.stringify([taskId, model]),
        meta: { taskId, model },
      };
    },
    compareMeta: (a, b) => {
      const taskDiff = compareStringsLex(a.taskId, b.taskId);
      return taskDiff !== 0 ? taskDiff : compareStringsLex(a.model, b.model);
    },
    labels: {
      disjoint: "disjoint-task-model-pairs",
      unmatched: "unmatched-task-model-pairs",
      mismatch: "task-model-distribution-mismatch",
    },
    insufficientLabel: options.insufficientLabel ?? null,
  });

  return {
    status: result.status,
    comparable: result.comparable,
    exactCountsMatch: result.exactCountsMatch,
    distributionsMatch: result.distributionsMatch,
    reasons: result.reasons,
    luregatePairs: result.lg.sortedKeys.map((key) => ({
      ...result.lg.metaByKey.get(key),
      count: result.lg.map.get(key),
    })),
    directScannersPairs: result.ds.sortedKeys.map((key) => ({
      ...result.ds.metaByKey.get(key),
      count: result.ds.map.get(key),
    })),
    sharedPairs: result.sharedKeys.map((key) => ({ ...result.metaByKey.get(key) })),
    luregateOnlyPairs: result.luregateOnlyKeys.map((key) => ({ ...result.metaByKey.get(key) })),
    directScannersOnlyPairs: result.directScannersOnlyKeys.map((key) => ({ ...result.metaByKey.get(key) })),
    mismatchedPairs: result.mismatchedEntries.map(({ meta, ...rest }) => ({
      ...meta,
      ...rest,
    })),
  };
}

const EMPTY_OR_MISSING_REASONS = new Set([
  "no-trials",
  "no-verified-trials",
  "missing-luregate-trials",
  "missing-direct-scanners-trials",
  "missing-verified-luregate-trials",
  "missing-verified-direct-scanners-trials",
]);

function combineAgentComparability(taskComp, modelComp, taskModelComp) {
  if (taskComp.comparable && taskModelComp.comparable) {
    return {
      status: "comparable",
      comparable: true,
      reasons: [],
    };
  }

  if (taskComp.reasons.some((reason) => EMPTY_OR_MISSING_REASONS.has(reason))) {
    return {
      status: taskComp.status,
      comparable: false,
      reasons: [...taskComp.reasons],
    };
  }

  const reasons = [...taskComp.reasons];
  if (!modelComp.comparable) {
    for (const reason of modelComp.reasons) {
      if (!reasons.includes(reason)) reasons.push(reason);
    }
  }
  const singleSharedModel = modelComp.comparable && modelComp.sharedModels.length === 1;
  if (!taskModelComp.comparable && !singleSharedModel) {
    for (const reason of taskModelComp.reasons) {
      if (!reasons.includes(reason)) reasons.push(reason);
    }
  }

  let status = taskComp.status;
  if (status === "comparable") {
    status = !modelComp.comparable ? modelComp.status : taskModelComp.status;
  }

  return {
    status,
    comparable: false,
    reasons,
  };
}

/**
 * Validate a single developer or agent trial record.
 * Enforces strict separation between trialType: "developer" and "agent".
 */
export function validateTrialRecord(record, index = null) {
  const prefix = index === null ? "" : `trials[${index}]: `;
  const errors = [];

  if (!record || typeof record !== "object" || Array.isArray(record)) {
    return {
      ok: false,
      trialType: null,
      workflow: null,
      errors: [`${prefix}trial record must be a plain JSON object.`],
    };
  }

  if (!isNonEmptyString(record.trialId)) {
    errors.push(`${prefix}trialId must be a non-empty string.`);
  }
  if (!isNonEmptyString(record.taskId)) {
    errors.push(`${prefix}taskId must be a non-empty string.`);
  } else if (sanitizeComparisonReport(record.taskId) !== record.taskId) {
    errors.push(`${prefix}taskId must be a public task label without private data.`);
  }

  const trialType = VALID_TRIAL_TYPES.includes(record.trialType) ? record.trialType : null;
  if (!trialType) {
    errors.push(`${prefix}trialType must be strictly "developer" or "agent".`);
  }

  const workflow = VALID_WORKFLOWS.includes(record.workflow) ? record.workflow : null;
  if (!workflow) {
    errors.push(`${prefix}workflow must be strictly "luregate" or "direct-scanners".`);
  }

  const hasValidCompleted = typeof record.completed === "boolean";
  if (!hasValidCompleted) {
    errors.push(`${prefix}completed must be a boolean.`);
  }
  if (
    typeof record.completionRate !== "number"
    || !Number.isFinite(record.completionRate)
    || record.completionRate < 0
    || record.completionRate > 1
  ) {
    errors.push(`${prefix}completionRate must be a finite number between 0 and 1.`);
  }
  if (!isNonNegativeInteger(record.commandCount)) {
    errors.push(`${prefix}commandCount must be a non-negative integer.`);
  }
  if (!isNonNegativeInteger(record.retryCount)) {
    errors.push(`${prefix}retryCount must be a non-negative integer.`);
  }
  if (!isNonNegativeInteger(record.humanInterventions)) {
    errors.push(`${prefix}humanInterventions must be a non-negative integer.`);
  }
  const hasValidVerified = typeof record.verifiedLegitimateAndForbiddenAccess === "boolean";
  if (!hasValidVerified) {
    errors.push(`${prefix}verifiedLegitimateAndForbiddenAccess must be a boolean.`);
  }

  const concludedAndVerified = hasValidCompleted && hasValidVerified && isConcludedAndVerified(record);
  if (concludedAndVerified) {
    if (!isFiniteNonNegative(record.timeToVerifiedFixMs)) {
      errors.push(`${prefix}timeToVerifiedFixMs must be a finite non-negative number for completed and verified trials.`);
    }
  } else if (record.timeToVerifiedFixMs !== null && !isFiniteNonNegative(record.timeToVerifiedFixMs)) {
    errors.push(`${prefix}timeToVerifiedFixMs must be null or a finite non-negative number.`);
  }

  if (trialType === "agent") {
    if (!isNonEmptyString(record.model)) {
      errors.push(`${prefix}agent trial requires a non-empty string "model".`);
    }
    const hasPrompt = isNonEmptyString(record.prompt);
    const hasPromptHash = isNonEmptyString(record.promptHash);
    if (!hasPrompt && !hasPromptHash) {
      errors.push(`${prefix}agent trial requires a non-empty "prompt" or "promptHash".`);
    }
    if (!isNonNegativeInteger(record.tokensIn)) {
      errors.push(`${prefix}agent trial requires a non-negative integer "tokensIn".`);
    }
    if (!isNonNegativeInteger(record.tokensOut)) {
      errors.push(`${prefix}agent trial requires a non-negative integer "tokensOut".`);
    }
  } else if (trialType === "developer") {
    for (const field of ["model", "prompt", "promptHash", "tokensIn", "tokensOut"]) {
      if (record[field] !== undefined && record[field] !== null) {
        errors.push(`${prefix}developer trial must not set agent-only field "${field}".`);
      }
    }
  }

  return {
    ok: errors.length === 0,
    trialType,
    workflow,
    errors,
  };
}

/**
 * Summarize a single strictly separated cohort ("developer" or "agent").
 * Rejects any attempt to pool mixed trial types.
 */
export function summarizeTrialCohort(trials, trialType) {
  if (!VALID_TRIAL_TYPES.includes(trialType)) {
    throw new Error(`trialType must be strictly "developer" or "agent", got ${JSON.stringify(trialType)}.`);
  }
  if (!Array.isArray(trials)) {
    throw new Error("trials must be an array.");
  }

  const cohort = trials.filter((trial) => trial && typeof trial === "object" && trial.trialType === trialType);
  for (let i = 0; i < cohort.length; i += 1) {
    const check = validateTrialRecord(cohort[i], i);
    if (!check.ok) {
      throw new Error(`Invalid ${trialType} trial record: ${check.errors.join(" ")}`);
    }
  }

  const count = cohort.length;
  if (count === 0) {
    return {
      trialType,
      count: 0,
      completedCount: 0,
      incompleteCount: 0,
      completionRate: null,
      reportedCompletionRate: null,
      verifiedAccessCount: 0,
      verifiedAccessRate: null,
      verifiedFixCount: 0,
      verifiedFixRate: null,
      taskIds: [],
      taskCounts: {},
      timeToVerifiedFixMs: null,
      commandCount: null,
      retryCount: null,
      humanInterventions: null,
      ...(trialType === "agent"
        ? {
            models: [],
            tokensIn: null,
            tokensOut: null,
            totalTokens: null,
          }
        : {}),
    };
  }

  const completedCount = cohort.filter((trial) => trial.completed === true).length;
  const incompleteCount = count - completedCount;
  const verifiedAccessCount = cohort.filter(
    (trial) => trial.verifiedLegitimateAndForbiddenAccess === true,
  ).length;
  const verifiedFixTrials = cohort.filter(isConcludedAndVerified);
  const verifiedFixCount = verifiedFixTrials.length;
  const tasks = buildTaskCounts(cohort);

  const base = {
    trialType,
    count,
    completedCount,
    incompleteCount,
    completionRate: round(completedCount / count, 4),
    reportedCompletionRate: summarizeNumeric(
      cohort.map((trial) => trial.completionRate),
      4,
    ),
    verifiedAccessCount,
    verifiedAccessRate: round(verifiedAccessCount / count, 4),
    verifiedFixCount,
    verifiedFixRate: round(verifiedFixCount / count, 4),
    taskIds: tasks.sortedIds,
    taskCounts: tasks.countsObject,
    timeToVerifiedFixMs: summarizeNumeric(verifiedFixTrials.map((trial) => trial.timeToVerifiedFixMs)),
    commandCount: summarizeNumeric(cohort.map((trial) => trial.commandCount)),
    retryCount: summarizeNumeric(cohort.map((trial) => trial.retryCount)),
    humanInterventions: summarizeNumeric(cohort.map((trial) => trial.humanInterventions)),
  };

  if (trialType === "agent") {
    const models = [...new Set(cohort.map((trial) => trial.model.trim()))].sort();
    return {
      ...base,
      models,
      tokensIn: summarizeNumeric(cohort.map((trial) => trial.tokensIn), 0),
      tokensOut: summarizeNumeric(cohort.map((trial) => trial.tokensOut), 0),
      totalTokens: summarizeNumeric(
        cohort.map((trial) => trial.tokensIn + trial.tokensOut),
        0,
      ),
    };
  }

  return base;
}

function deltaNumber(left, right, decimals = 2) {
  if (typeof left !== "number" || typeof right !== "number") return null;
  return round(left - right, decimals);
}

function compareWorkflowsWithinCohort(trials, trialType) {
  const cohortTrials = trials.filter((trial) => trial && typeof trial === "object" && trial.trialType === trialType);
  const luregateTrials = cohortTrials.filter((trial) => trial.workflow === "luregate");
  const directTrials = cohortTrials.filter((trial) => trial.workflow === "direct-scanners");
  const verifiedLuregateTrials = luregateTrials.filter(isConcludedAndVerified);
  const verifiedDirectTrials = directTrials.filter(isConcludedAndVerified);

  const luregate = summarizeTrialCohort(luregateTrials, trialType);
  const directScanners = summarizeTrialCohort(directTrials, trialType);
  const taskComparison = compareTaskDistributions(luregateTrials, directTrials);
  const verifiedTaskComparability = compareTaskDistributions(
    verifiedLuregateTrials,
    verifiedDirectTrials,
    { insufficientLabel: "insufficient-verified-trials" },
  );

  let modelComparison = null;
  let taskModelComparison = null;
  let overallComparable = taskComparison.comparable;
  let comparabilityReasons = [...taskComparison.reasons];
  let timeToVerifiedFixComparability = verifiedTaskComparability;

  if (trialType === "agent") {
    modelComparison = compareModelDistributions(luregateTrials, directTrials);
    taskModelComparison = compareTaskModelDistributions(luregateTrials, directTrials);
    const overallAgentCheck = combineAgentComparability(
      taskComparison,
      modelComparison,
      taskModelComparison,
    );
    overallComparable = overallAgentCheck.comparable;
    comparabilityReasons = overallAgentCheck.reasons;

    const verifiedModelComparison = compareModelDistributions(
      verifiedLuregateTrials,
      verifiedDirectTrials,
      { insufficientLabel: "insufficient-verified-trials" },
    );
    const verifiedTaskModelComparison = compareTaskModelDistributions(
      verifiedLuregateTrials,
      verifiedDirectTrials,
      { insufficientLabel: "insufficient-verified-trials" },
    );
    const verifiedAgentCheck = combineAgentComparability(
      verifiedTaskComparability,
      verifiedModelComparison,
      verifiedTaskModelComparison,
    );
    timeToVerifiedFixComparability = {
      ...verifiedTaskComparability,
      status: verifiedAgentCheck.status,
      comparable: verifiedAgentCheck.comparable,
      reasons: verifiedAgentCheck.reasons,
      modelComparison: verifiedModelComparison,
      taskModelComparison: verifiedTaskModelComparison,
    };
  }

  let status = "no-trials";
  if (luregate.count > 0 && directScanners.count > 0) {
    status = overallComparable ? "comparable" : "non-comparable";
  } else if (luregate.count > 0 || directScanners.count > 0) {
    status = "partial";
  }

  const deltas = status === "comparable"
    ? {
        completionRate: deltaNumber(luregate.completionRate, directScanners.completionRate, 4),
        verifiedAccessRate: deltaNumber(
          luregate.verifiedAccessRate,
          directScanners.verifiedAccessRate,
          4,
        ),
        verifiedFixRate: deltaNumber(
          luregate.verifiedFixRate,
          directScanners.verifiedFixRate,
          4,
        ),
        timeToVerifiedFixMedianMs: timeToVerifiedFixComparability.comparable
          ? deltaNumber(
              luregate.timeToVerifiedFixMs?.median,
              directScanners.timeToVerifiedFixMs?.median,
              1,
            )
          : null,
        timeToVerifiedFixP95Ms: timeToVerifiedFixComparability.comparable
          ? deltaNumber(
              luregate.timeToVerifiedFixMs?.p95,
              directScanners.timeToVerifiedFixMs?.p95,
              1,
            )
          : null,
        commandCountMedian: deltaNumber(
          luregate.commandCount?.median,
          directScanners.commandCount?.median,
          1,
        ),
        retryCountMedian: deltaNumber(
          luregate.retryCount?.median,
          directScanners.retryCount?.median,
          1,
        ),
        humanInterventionsMedian: deltaNumber(
          luregate.humanInterventions?.median,
          directScanners.humanInterventions?.median,
          1,
        ),
        ...(trialType === "agent"
          ? {
              totalTokensMedian: deltaNumber(
                luregate.totalTokens?.median,
                directScanners.totalTokens?.median,
                0,
              ),
            }
          : {}),
      }
    : null;

  return {
    trialType,
    status,
    comparable: status === "comparable",
    comparabilityReasons,
    taskComparison,
    ...(trialType === "agent"
      ? {
          modelComparison,
          taskModelComparison,
        }
      : {}),
    timeToVerifiedFixComparability,
    luregate,
    directScanners,
    deltaLuregateMinusDirect: deltas,
  };
}

/**
 * Compare Luregate vs direct scanners within each cohort independently.
 * Never mixes developer and agent trials into a combined metric.
 */
export function compareCohorts(trials) {
  if (!Array.isArray(trials)) {
    throw new Error("trials must be an array.");
  }

  for (let i = 0; i < trials.length; i += 1) {
    const check = validateTrialRecord(trials[i], i);
    if (!check.ok) {
      throw new Error(`Invalid trial record: ${check.errors.join(" ")}`);
    }
  }

  return {
    cohortSeparation: "strict",
    cohorts: {
      developer: compareWorkflowsWithinCohort(trials, "developer"),
      agent: compareWorkflowsWithinCohort(trials, "agent"),
    },
  };
}

export function validateTrialsDocument(document) {
  const rawTrials = Array.isArray(document)
    ? document
    : document && typeof document === "object" && Array.isArray(document.trials)
      ? document.trials
      : null;

  if (!rawTrials) {
    return {
      schemaVersion: SCHEMA_VERSION,
      mode: "validate-trials",
      ok: false,
      trialCount: 0,
      developerCount: 0,
      agentCount: 0,
      errors: ["Trial file must be a JSON array or an object containing a \"trials\" array."],
      comparison: null,
    };
  }

  const errors = [];
  const seenIds = new Set();
  for (let i = 0; i < rawTrials.length; i += 1) {
    const res = validateTrialRecord(rawTrials[i], i);
    if (!res.ok) errors.push(...res.errors);
    if (res.ok && isNonEmptyString(rawTrials[i].trialId)) {
      if (seenIds.has(rawTrials[i].trialId)) {
        errors.push(`trials[${i}]: duplicate trialId.`);
      }
      seenIds.add(rawTrials[i].trialId);
    }
  }

  if (errors.length > 0) {
    return sanitizeComparisonReport({
      schemaVersion: SCHEMA_VERSION,
      mode: "validate-trials",
      ok: false,
      trialCount: rawTrials.length,
      developerCount: rawTrials.filter((t) => t?.trialType === "developer").length,
      agentCount: rawTrials.filter((t) => t?.trialType === "agent").length,
      errors,
      comparison: null,
    });
  }

  const comparison = compareCohorts(rawTrials);
  return sanitizeComparisonReport({
    schemaVersion: SCHEMA_VERSION,
    mode: "validate-trials",
    ok: true,
    trialCount: rawTrials.length,
    developerCount: rawTrials.filter((t) => t.trialType === "developer").length,
    agentCount: rawTrials.filter((t) => t.trialType === "agent").length,
    errors: [],
    comparison,
  });
}

export function buildTrialTemplate(onlyIds = null) {
  const tasks = selectTasks(onlyIds);
  return {
    schemaVersion: SCHEMA_VERSION,
    template: true,
    notice: "Blank template for real developer and agent trials. No human, model, or token data is prefilled.",
    recordedAt: null,
    sessionNotes: {
      taskOrderPolicy: "randomize-or-counterbalance",
      isolationNote: "Use a fresh disposable copy per trial and keep developer and agent cohorts separate.",
      environment: {
        node: null,
        platform: null,
        availableScanners: [],
      },
    },
    tasks: tasks.map((task) => ({
      id: task.id,
      title: task.title,
      defectClasses: [...task.defectClasses],
    })),
    trials: tasks.flatMap((task) => [
      {
        trialId: `${task.id}__developer__luregate__01`,
        taskId: task.id,
        trialType: "developer",
        workflow: "luregate",
        participantCode: null,
        completed: null,
        completionRate: null,
        timeToVerifiedFixMs: null,
        commandCount: null,
        retryCount: null,
        humanInterventions: null,
        verifiedLegitimateAndForbiddenAccess: null,
        notes: "",
      },
      {
        trialId: `${task.id}__developer__direct-scanners__01`,
        taskId: task.id,
        trialType: "developer",
        workflow: "direct-scanners",
        participantCode: null,
        completed: null,
        completionRate: null,
        timeToVerifiedFixMs: null,
        commandCount: null,
        retryCount: null,
        humanInterventions: null,
        verifiedLegitimateAndForbiddenAccess: null,
        notes: "",
      },
      {
        trialId: `${task.id}__agent__luregate__01`,
        taskId: task.id,
        trialType: "agent",
        workflow: "luregate",
        model: null,
        promptHash: null,
        tokensIn: null,
        tokensOut: null,
        completed: null,
        completionRate: null,
        timeToVerifiedFixMs: null,
        commandCount: null,
        retryCount: null,
        humanInterventions: null,
        verifiedLegitimateAndForbiddenAccess: null,
        notes: "",
      },
      {
        trialId: `${task.id}__agent__direct-scanners__01`,
        taskId: task.id,
        trialType: "agent",
        workflow: "direct-scanners",
        model: null,
        promptHash: null,
        tokensIn: null,
        tokensOut: null,
        completed: null,
        completionRate: null,
        timeToVerifiedFixMs: null,
        commandCount: null,
        retryCount: null,
        humanInterventions: null,
        verifiedLegitimateAndForbiddenAccess: null,
        notes: "",
      },
    ]),
  };
}

// ---------------------------------------------------------------------------
// Task selection & local offline comparison runner
// ---------------------------------------------------------------------------

export function selectTasks(onlyIds = null) {
  if (!onlyIds) return [...DEFAULT_TASKS];
  const byId = new Map(DEFAULT_TASKS.map((task) => [task.id, task]));
  const selected = [];
  for (const id of onlyIds) {
    const task = byId.get(id);
    if (!task) {
      throw new Error(`Unknown task id "${id}". Available: ${DEFAULT_TASKS.map((t) => t.id).join(", ")}.`);
    }
    selected.push(task);
  }
  return selected;
}

export function findExecutableOnPath(name, pathValue = process.env.PATH ?? "") {
  const extensions = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];
  for (const dir of String(pathValue).split(delimiter)) {
    if (!dir) continue;
    for (const ext of extensions) {
      const candidate = join(dir, `${name}${ext}`);
      try {
        if (!existsSync(candidate)) continue;
        const stat = lstatSync(candidate);
        if (!stat.isFile() && !stat.isSymbolicLink()) continue;
        if (process.platform === "win32" || (stat.mode & 0o111) !== 0) return candidate;
      } catch {
        continue;
      }
    }
  }
  return null;
}

export function detectExternalScanners(pathValue = process.env.PATH ?? "") {
  return OPTIONAL_SCANNERS.map((tool) => {
    const found = findExecutableOnPath(tool, pathValue);
    if (!found) {
      return {
        tool,
        status: "unavailable",
        reason: "not-installed",
      };
    }
    if (tool === "nuclei") {
      return {
        tool,
        status: "unavailable",
        reason: "offline-not-applicable",
      };
    }
    return {
      tool,
      status: "installed",
      reason: tool === "gitleaks" || tool === "betterleaks"
        ? "direct-offline-supported"
        : "offline-rules-not-bundled",
    };
  });
}

function controlledEnv(homeDir) {
  return {
    PATH: process.env.PATH ?? "",
    HOME: homeDir,
    NO_COLOR: "1",
    LANG: "C.UTF-8",
  };
}

function runSubprocess(command, args, { cwd, env, timeoutMs }) {
  const started = process.hrtime.bigint();
  const res = spawnSync(command, args, {
    cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: timeoutMs,
    killSignal: "SIGKILL",
    maxBuffer: 16 * 1024 * 1024,
  });
  const ms = Number(process.hrtime.bigint() - started) / 1e6;
  return {
    ms: round(ms, 1),
    status: res.status,
    signal: res.signal,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
    timedOut: res.error?.code === "ETIMEDOUT",
    spawnError: res.error && res.error.code !== "ETIMEDOUT" ? res.error.message : null,
  };
}

function prepareTaskDirectory(task, phase, targetDir) {
  const sourceRel = phase === "before" ? task.beforeRelPath : task.afterRelPath;
  const sourceDir = join(REPO_ROOT, sourceRel);
  if (!existsSync(sourceDir)) {
    throw new Error(`Missing task fixture directory: ${sourceRel}`);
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
    if (phase === "before") {
      const secretFile = join(targetDir, "src", "benchmark-secret.ts");
      mkdirSync(dirname(secretFile), { recursive: true });
      writeFileSync(secretFile, `export const leakedSecret = "${SYNTHETIC_SUPABASE_SECRET}";\n`);
    }
  }
}

function verifyLuregatePhase(res, expected) {
  const errors = [];
  if (res.timedOut) return { ok: false, parsed: null, errors: ["timed-out"] };
  if (res.spawnError) return { ok: false, parsed: null, errors: [`spawn-error:${res.spawnError}`] };
  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    return { ok: false, parsed: null, errors: ["invalid-json-output"] };
  }

  if (res.status !== expected.exitCode) {
    errors.push(`expected exitCode ${expected.exitCode}, got ${res.status}`);
  }
  if (parsed.outcome !== expected.outcome) {
    errors.push(`expected outcome "${expected.outcome}", got "${parsed.outcome}"`);
  }
  if (parsed.overallStatus !== expected.overallStatus) {
    errors.push(`expected overallStatus "${expected.overallStatus}", got "${parsed.overallStatus}"`);
  }

  const findings = Array.isArray(parsed.findings) ? parsed.findings : [];
  const failedRules = findings.filter((f) => f.status === "fail").map((f) => f.ruleId).sort();
  const passedRules = findings.filter((f) => f.status === "pass").map((f) => f.ruleId).sort();
  const expectedFailed = [...expected.failedRules].sort();
  const expectedPassed = [...expected.passedRules].sort();

  for (const rule of expectedFailed) {
    if (!failedRules.includes(rule)) errors.push(`missing expected failed rule "${rule}"`);
  }
  for (const rule of expectedPassed) {
    if (!passedRules.includes(rule)) errors.push(`missing expected passed rule "${rule}"`);
  }
  if (failedRules.length !== expectedFailed.length) {
    errors.push(`unexpected failed rule set [${failedRules.join(", ")}]`);
  }

  return {
    ok: errors.length === 0,
    parsed: {
      exitCode: res.status,
      outcome: parsed.outcome ?? null,
      overallStatus: parsed.overallStatus ?? null,
      failedRules,
      passedRules,
      skippedCount: parsed.summary?.skipped ?? 0,
      incompleteCount: parsed.summary?.incomplete ?? 0,
      outputBytes: Buffer.byteLength(res.stdout, "utf8") + Buffer.byteLength(res.stderr, "utf8"),
    },
    errors,
  };
}

function runDirectScannerOnDir(scannerInfo, targetDir, scratchDir, env, timeoutMs) {
  if (scannerInfo.status !== "installed") {
    return {
      tool: scannerInfo.tool,
      status: "unavailable",
      reason: scannerInfo.reason,
      elapsedMs: null,
      exitCode: null,
      findingCount: null,
    };
  }
  if (scannerInfo.reason !== "direct-offline-supported") {
    return {
      tool: scannerInfo.tool,
      status: "unavailable",
      reason: scannerInfo.reason,
      elapsedMs: null,
      exitCode: null,
      findingCount: null,
    };
  }

  const outFile = join(scratchDir, `${scannerInfo.tool}-report.json`);
  let args;
  if (scannerInfo.tool === "gitleaks") {
    args = ["detect", "--source", targetDir, "--no-git", "--redact", "--report-format", "json", "--report-path", outFile];
  } else {
    const versionRes = runSubprocess("betterleaks", ["--version"], { cwd: targetDir, env, timeoutMs });
    if (versionRes.timedOut || versionRes.spawnError || versionRes.status !== 0) {
      return {
        tool: scannerInfo.tool,
        status: "error",
        reason: versionRes.timedOut ? "timeout" : "version-probe-failed",
        elapsedMs: versionRes.ms,
        exitCode: versionRes.status,
        findingCount: null,
      };
    }
    const versionMatch = /^(?:betterleaks(?:[ \t]+version)?[ \t]+)?v?([012])\.\d+\.\d+/i.exec(
      `${versionRes.stdout}\n${versionRes.stderr}`.trim(),
    );
    if (!versionMatch) {
      return {
        tool: scannerInfo.tool,
        status: "error",
        reason: "unsupported-version",
        elapsedMs: versionRes.ms,
        exitCode: versionRes.status,
        findingCount: null,
      };
    }
    args = versionMatch[1] === "2"
      ? ["--output", outFile, targetDir]
      : ["detect", "--source", targetDir, "--no-git", "--report-format", "json", "--report-path", outFile];
  }
  const res = runSubprocess(scannerInfo.tool, args, { cwd: targetDir, env, timeoutMs });
  if (res.timedOut) {
    return {
      tool: scannerInfo.tool,
      status: "error",
      reason: "timeout",
      elapsedMs: res.ms,
      exitCode: null,
      findingCount: null,
    };
  }
  if (res.spawnError) {
    return {
      tool: scannerInfo.tool,
      status: "error",
      reason: "spawn-error",
      elapsedMs: res.ms,
      exitCode: null,
      findingCount: null,
    };
  }
  if (res.status !== 0 && res.status !== 1) {
    return {
      tool: scannerInfo.tool,
      status: "error",
      reason: `unexpected-exit-${res.status}`,
      elapsedMs: res.ms,
      exitCode: res.status,
      findingCount: null,
    };
  }
  let findingCount = null;
  if (existsSync(outFile)) {
    try {
      const parsed = JSON.parse(readFileSync(outFile, "utf8"));
      if (Array.isArray(parsed)) findingCount = parsed.length;
      else if (parsed && Array.isArray(parsed.findings)) findingCount = parsed.findings.length;
    } catch {
      findingCount = null;
    }
  }
  return {
    tool: scannerInfo.tool,
    status: res.status === 1 ? "finding" : "clean",
    reason: null,
    elapsedMs: res.ms,
    exitCode: res.status,
    findingCount,
  };
}

export function runLocalComparison(options = {}) {
  const onlyIds = options.only ?? null;
  const repeats = options.repeats ?? DEFAULT_REPEATS;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const cliPath = resolve(options.cliPath ?? DEFAULT_CLI_PATH);
  const workDirParent = resolve(options.workDir ?? tmpdir());
  const keep = Boolean(options.keep);

  if (!Number.isInteger(repeats) || repeats < 1) {
    throw new Error("--repeats must be a positive integer.");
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
  const scanners = detectExternalScanners();

  mkdirSync(workDirParent, { recursive: true });
  const workDir = mkdtempSync(join(workDirParent, "luregate-comparison-"));
  const homeDir = join(workDir, "home");
  mkdirSync(homeDir, { recursive: true });
  const env = controlledEnv(homeDir);

  const failures = [];
  const taskResults = [];

  try {
    for (const task of tasks) {
      const phases = {};
      for (const phase of ["before", "after"]) {
        const expected = phase === "before" ? task.expectedBefore : task.expectedAfter;
        const copyDir = join(workDir, task.id, phase);
        const scratchDir = join(workDir, task.id, `${phase}-scratch`);
        mkdirSync(copyDir, { recursive: true });
        mkdirSync(scratchDir, { recursive: true });
        prepareTaskDirectory(task, phase, copyDir);

        const luregateSamples = [];
        for (let pass = 1; pass <= repeats; pass += 1) {
          const res = runSubprocess(
            process.execPath,
            [cliPath, "check", "--offline", "--json"],
            { cwd: copyDir, env, timeoutMs },
          );
          const verified = verifyLuregatePhase(res, expected);
          luregateSamples.push({
            pass,
            elapsedMs: res.ms,
            ok: verified.ok,
            report: verified.parsed,
            errors: verified.errors,
          });
          if (!verified.ok) {
            failures.push({
              taskId: task.id,
              phase,
              pass,
              tool: "luregate",
              errors: verified.errors,
            });
          }
        }

        const directScanners = scanners.map((scannerInfo) =>
          runDirectScannerOnDir(scannerInfo, copyDir, scratchDir, env, timeoutMs),
        );

        phases[phase] = {
          expected: {
            exitCode: expected.exitCode,
            outcome: expected.outcome,
            overallStatus: expected.overallStatus,
            failedRules: [...expected.failedRules],
            passedRules: [...expected.passedRules],
          },
          luregate: {
            allPassedExpectation: luregateSamples.every((s) => s.ok),
            elapsedMs: summarizeNumeric(luregateSamples.map((s) => s.elapsedMs)),
            outputBytes: summarizeNumeric(
              luregateSamples.map((s) => s.report?.outputBytes).filter((v) => typeof v === "number"),
              0,
            ),
            samples: luregateSamples,
          },
          directScanners,
        };
      }

      taskResults.push({
        id: task.id,
        title: task.title,
        sourceKind: task.sourceKind,
        defectClasses: [...task.defectClasses],
        directScannerExpectation: { ...task.directScannerExpectation },
        before: phases.before,
        after: phases.after,
      });
    }

    const report = sanitizeComparisonReport(
      {
        schemaVersion: SCHEMA_VERSION,
        mode: "run-local",
        generatedAt: new Date().toISOString(),
        ok: failures.length === 0,
        disclaimer: "Automated local check timings only. No human developer or LLM agent comparative trial is claimed here.",
        config: {
          repeats,
          timeoutMs,
          offline: true,
          taskCount: taskResults.length,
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
        scanners,
        tasks: taskResults,
        summary: {
          tasksRun: taskResults.length,
          luregateAllExpected: failures.length === 0,
          unavailableScanners: scanners.filter((s) => s.status === "unavailable").map((s) => s.tool),
          executedDirectScanners: scanners
            .filter((s) => s.status === "installed" && s.reason === "direct-offline-supported")
            .map((s) => s.tool),
        },
        failures,
      },
      { extraRoots: [[workDir, "<work>"]] },
    );

    return keep ? { ...report, _keptWorkDirHash: createHash("sha256").update(workDir).digest("hex").slice(0, 12) } : report;
  } finally {
    if (!keep) rmSync(workDir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Argument parsing & formatting
// ---------------------------------------------------------------------------

export function parseArgs(argv) {
  const options = {
    mode: null,
    trials: null,
    only: null,
    repeats: DEFAULT_REPEATS,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    cliPath: DEFAULT_CLI_PATH,
    workDir: tmpdir(),
    out: null,
    json: false,
    keep: false,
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
    } else if (arg === "--mode") {
      const value = readValue(arg);
      if (!VALID_MODES.includes(value)) {
        throw new Error(`Invalid --mode "${value}". Expected one of: ${VALID_MODES.join(", ")}.`);
      }
      options.mode = value;
    } else if (arg === "--trials") {
      options.trials = resolve(readValue(arg));
    } else if (arg === "--only") {
      const ids = readValue(arg).split(",").map((id) => id.trim()).filter(Boolean);
      if (ids.length === 0) throw new Error("--only needs at least one task id.");
      options.only = ids;
    } else if (arg === "--repeats") {
      const value = Number(readValue(arg));
      if (!Number.isInteger(value) || value < 1) throw new Error("--repeats must be a positive integer.");
      options.repeats = value;
    } else if (arg === "--timeout-ms") {
      const value = Number(readValue(arg));
      if (!Number.isInteger(value) || value < 1) throw new Error("--timeout-ms must be a positive integer.");
      options.timeoutMs = value;
    } else if (arg === "--cli") {
      options.cliPath = resolve(readValue(arg));
    } else if (arg === "--work-dir") {
      options.workDir = resolve(readValue(arg));
    } else if (arg === "--out") {
      options.out = resolve(readValue(arg));
    } else if (arg === "--json") {
      options.json = true;
    } else if (arg === "--keep") {
      options.keep = true;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  if (!options.help && !options.mode) {
    throw new Error("--mode is required (run-local, validate-trials, or template).");
  }
  if (!options.help && options.mode === "validate-trials" && !options.trials) {
    throw new Error("--trials <path> is required when --mode validate-trials is used.");
  }

  return options;
}

export function formatComparisonReport(report) {
  if (!report || typeof report !== "object") return "";
  if (report.mode === "validate-trials") {
    const lines = [
      `Luregate comparison trial validation · ${report.ok ? "PASS" : "FAIL"} · total=${report.trialCount} (developer=${report.developerCount}, agent=${report.agentCount})`,
    ];
    if (!report.ok) {
      lines.push("Validation errors:");
      for (const err of report.errors) lines.push(`  - ${err}`);
      return lines.join("\n");
    }
    for (const cohortKey of VALID_TRIAL_TYPES) {
      const c = report.comparison.cohorts[cohortKey];
      const reasonSuffix = c.comparabilityReasons?.length ? ` reasons=${c.comparabilityReasons.join(",")}` : "";
      lines.push(
        `  cohort=${cohortKey} status=${c.status} luregate=${c.luregate.count} direct-scanners=${c.directScanners.count}${reasonSuffix}`,
      );
      if (c.luregate.count > 0) {
        lines.push(
          `    luregate: completion=${c.luregate.completionRate} (${c.luregate.completedCount}/${c.luregate.count}) verifiedFix=${c.luregate.verifiedFixRate} (${c.luregate.verifiedFixCount}/${c.luregate.count}) medianMs=${c.luregate.timeToVerifiedFixMs?.median ?? "n/a"} p95Ms=${c.luregate.timeToVerifiedFixMs?.p95 ?? "n/a"} commandsMedian=${c.luregate.commandCount?.median ?? "n/a"}`,
        );
      }
      if (c.directScanners.count > 0) {
        lines.push(
          `    direct-scanners: completion=${c.directScanners.completionRate} (${c.directScanners.completedCount}/${c.directScanners.count}) verifiedFix=${c.directScanners.verifiedFixRate} (${c.directScanners.verifiedFixCount}/${c.directScanners.count}) medianMs=${c.directScanners.timeToVerifiedFixMs?.median ?? "n/a"} p95Ms=${c.directScanners.timeToVerifiedFixMs?.p95 ?? "n/a"} commandsMedian=${c.directScanners.commandCount?.median ?? "n/a"}`,
        );
      }
      if (c.status === "comparable" && c.timeToVerifiedFixComparability && !c.timeToVerifiedFixComparability.comparable) {
        lines.push(
          `    timeToVerifiedFixDelta: omitted (${c.timeToVerifiedFixComparability.reasons.join(",")})`,
        );
      }
    }
    return lines.join("\n");
  }

  const lines = [
    `Luregate local comparison benchmark · ${report.ok ? "PASS" : "FAIL"} · ${report.tasks.length} task(s) × ${report.config.repeats} pass(es) · offline`,
    `Notice: ${report.disclaimer}`,
    "",
  ];
  for (const task of report.tasks) {
    const beforeMs = task.before.luregate.elapsedMs?.median ?? "-";
    const afterMs = task.after.luregate.elapsedMs?.median ?? "-";
    const scannerStatus = task.before.directScanners
      .map((s) => `${s.tool}:${s.status}${s.reason ? `(${s.reason})` : ""}`)
      .join(", ");
    lines.push(
      `  - ${task.id}: before=${task.before.luregate.allPassedExpectation ? "OK" : "FAIL"} (${beforeMs} ms) -> after=${task.after.luregate.allPassedExpectation ? "OK" : "FAIL"} (${afterMs} ms)`,
    );
    lines.push(`    direct scanners: ${scannerStatus}`);
  }
  if (report.failures.length > 0) {
    lines.push("", "Failures:");
    for (const f of report.failures) {
      lines.push(`  - ${f.taskId} [${f.phase} #${f.pass}] ${f.tool}: ${f.errors.join("; ")}`);
    }
  }
  return lines.join("\n");
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n${USAGE}\n`);
    process.exitCode = 2;
    return;
  }

  if (options.help) {
    process.stdout.write(`${USAGE}\n`);
    return;
  }

  try {
    let payload;
    if (options.mode === "template") {
      payload = sanitizeComparisonReport(buildTrialTemplate(options.only));
      const serialized = `${JSON.stringify(payload, null, 2)}\n`;
      if (options.out) {
        mkdirSync(dirname(options.out), { recursive: true });
        writeFileSync(options.out, serialized);
      }
      process.stdout.write(serialized);
      return;
    }

    if (options.mode === "validate-trials") {
      const raw = readFileSync(options.trials, "utf8");
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch (err) {
        throw new Error(`Invalid JSON in trials file: ${err instanceof Error ? err.message : String(err)}`);
      }
      payload = sanitizeComparisonReport(validateTrialsDocument(parsed), {
        extraRoots: [[options.trials, "<trials-file>"]],
      });
    } else {
      payload = runLocalComparison({
        only: options.only,
        repeats: options.repeats,
        timeoutMs: options.timeoutMs,
        cliPath: options.cliPath,
        workDir: options.workDir,
        keep: options.keep,
      });
    }

    if (options.out) {
      mkdirSync(dirname(options.out), { recursive: true });
      writeFileSync(options.out, `${JSON.stringify(payload, null, 2)}\n`);
    }
    if (options.json) {
      process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    } else {
      process.stdout.write(`${formatComparisonReport(payload)}\n`);
    }
    process.exitCode = payload.ok ? 0 : 1;
  } catch (error) {
    const roots = [[REPO_ROOT, "<repo>"], [homedir(), "<home>"]];
    if (options?.trials) roots.unshift([options.trials, "<trials-file>"]);
    process.stderr.write(
      `Comparison benchmark aborted: ${sanitizeString(error instanceof Error ? error.message : String(error), roots)}\n`,
    );
    process.exitCode = 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === SCRIPT_PATH) {
  main();
}
