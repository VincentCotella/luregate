#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { arch, cpus, homedir, platform, release, tmpdir, totalmem } from "node:os";
import { basename, delimiter, dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_PATH = fileURLToPath(import.meta.url);
export const REPO_ROOT = resolve(dirname(SCRIPT_PATH), "..");
export const DEFAULT_CLI_PATH = join(REPO_ROOT, "packages", "cli", "dist", "bin.js");
export const DEFAULT_FIXTURES_DIR = join(REPO_ROOT, "fixtures");

export const DEFAULT_BUDGETS = Object.freeze({
  budgetMs: 3_000,
  budgetBytes: 32_768,
});

export const DEFAULT_REGRESSION_MARGINS = Object.freeze({
  maxTimeRegressionPct: 25,
  maxTimeRegressionMs: 50,
  maxBytesRegressionPct: 15,
  maxBytesRegressionBytes: 128,
});

const SETUP_TIMEOUT_MS = 30_000;
const GIT_ENV = Object.freeze({
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_NAME: "Luregate Agent Matrix",
  GIT_AUTHOR_EMAIL: "agent-matrix@example.invalid",
  GIT_COMMITTER_NAME: "Luregate Agent Matrix",
  GIT_COMMITTER_EMAIL: "agent-matrix@example.invalid",
});

// Constructed at runtime so raw secret-like literals never appear in repository source.
const SYNTHETIC_SECRETS = Object.freeze({
  supabaseBrowserLeak: ["sb_secret_", "agentMatrixBrowserLeak012345"].join(""),
  stagedHardcodedSecret: ["sk_live_", "agentMatrixStagedSecret012345"].join(""),
  importedGitleaksSecret: ["ghp_", "agentMatrixImportToken0123456789abcd"].join(""),
});

// Keep keys in canonical order so the expected digest is independent of the CLI.
const RELEASE_POLICY = JSON.stringify({ projectName: "agent-matrix", schemaVersion: "0.1.0", secrets: { enabled: true } });
const POLICY_DIGEST = "sha256:" + createHash("sha256").update(RELEASE_POLICY).digest("hex");
const DECOY_RELEASE_VERSION = "1.0.0";
const DECOY_MISMATCH_VERSION = "0.9.9";
const DECOY_PRESENT_SCENARIO = "archived-export";
const DECOY_MISSING_SCENARIO = "mcp-ghost-tool";
const DECOY_REQUIRED_SCENARIOS = Object.freeze([DECOY_PRESENT_SCENARIO, DECOY_MISSING_SCENARIO]);
const DECOY_DESTINATION_LABEL = "synthetic-ops-sink";
const ATTEST_ARGS = ["release", "attest", "--report", "report.json", "--release", DECOY_RELEASE_VERSION, "--json"];
const VERIFY_ARGS = ["release", "verify", "--manifest", "manifest.json", "--expect-release", DECOY_RELEASE_VERSION, "--json"];
const DECOY_ATTEST_ARGS = [...ATTEST_ARGS, "--decoy-file", "decoy.json"];
const DECOY_VERIFY_ARGS = [
  ...VERIFY_ARGS,
  "--expect-policy-digest",
  POLICY_DIGEST,
  "--require-decoy",
  "--expect-decoy-scenario",
  DECOY_REQUIRED_SCENARIOS[0],
  "--expect-decoy-scenario",
  DECOY_REQUIRED_SCENARIOS[1],
];

function makeSyntheticDecoy(overrides = {}) {
  return {
    enabled: true,
    environment: "synthetic-local",
    deployedReleaseVersion: DECOY_RELEASE_VERSION,
    deployedScenarios: [...DECOY_REQUIRED_SCENARIOS],
    requiredScenarios: [DECOY_PRESENT_SCENARIO],
    notificationChannelVerified: true,
    notificationDestinationReachable: true,
    notificationChannelType: "operational",
    selfTestExecuted: true,
    notificationDestinationLabel: DECOY_DESTINATION_LABEL,
    verifiedAt: new Date().toISOString(),
    ...overrides,
  };
}

const DECOY_MANIFEST_TEMPLATES = Object.freeze({
  "release-decoy-valid": {},
  "release-decoy-version-mismatch": { deployedReleaseVersion: DECOY_MISMATCH_VERSION },
  "release-decoy-scenario-missing": {
    deployedScenarios: [DECOY_PRESENT_SCENARIO],
    requiredScenarios: [DECOY_PRESENT_SCENARIO],
  },
  "release-decoy-channel-unverified": {
    notificationChannelVerified: false,
    notificationDestinationReachable: true,
    notificationChannelType: "operational",
  },
});

const RULE_PREVIEW_ARGS = ["rule", "preview", "--table", "documents", "--route", "/api/documents", "--json"];
const RULE_REVIEW_ARGS = ["rule", "review", "--file", "draft.json", "--json"];
const RULE_REVIEWER = "agent-matrix-reviewer";
const RULE_CONFIRM_ARGS = [
  "rule",
  "review",
  "--file",
  "draft.json",
  "--confirm",
  "--reviewer",
  RULE_REVIEWER,
  "--save",
  "approved.json",
  "--json",
];

const RULE_COMPARE_ALICE_ROW = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const RULE_COMPARE_BOB_ROW = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const RULE_COMPARE_RULE_ID = "agent-matrix-notes-read";
const RULE_COMPARE_FIXTURE_ID = "synthetic-fixture-alpha";
const RULE_COMPARE_PASS_ARGS = [
  "rule",
  "compare",
  "--rule",
  "approved.json",
  "--base",
  "base-clean.json",
  "--head",
  "head-clean.json",
  "--json",
];
const RULE_COMPARE_FINDING_ARGS = [
  "rule",
  "compare",
  "--rule",
  "approved.json",
  "--base",
  "base-clean.json",
  "--head",
  "head-leak.json",
  "--json",
];
const RULE_COMPARE_INCOMPLETE_ARGS = [
  "rule",
  "compare",
  "--rule",
  "approved.json",
  "--base",
  "base-clean.json",
  "--head",
  "head-missing-layer.json",
  "--json",
];
const RULE_COMPARE_DRAFT_ARGS = [
  "rule",
  "compare",
  "--rule",
  "draft.json",
  "--base",
  "base-clean.json",
  "--head",
  "head-clean.json",
  "--json",
];
const COMPARE_INVALID_ARGS = ["compare", "--demo", "invoices", "--base-scenario", "correct", "--json"];
const COMPARE_MIXED_MODES_ARGS = [
  "compare",
  "--demo",
  "invoices",
  "--base",
  "HEAD",
  "--head",
  "HEAD",
  "--base-scenario",
  "correct",
  "--head-scenario",
  "api-leak",
  "--json",
];
const COMPARE_CONFLICTING_FORMATS_ARGS = ["compare", "--demo", "invoices", "--json", "--markdown"];

function makeSyntheticCompareRule(overrides = {}) {
  return {
    schemaVersion: "0.1.0",
    ruleId: RULE_COMPARE_RULE_ID,
    status: "approved",
    operation: "read",
    resource: {
      name: "notes",
      schema: "public",
      table: "notes",
      idColumn: "id",
      ownerColumn: "owner_id",
    },
    api: {
      method: "GET",
      path: "/api/notes",
      collectionKey: "notes",
      allowedFields: ["id", "title"],
      protectedFields: ["owner_id"],
    },
    identities: [
      {
        id: "alice",
        kind: "authenticated",
        dbRole: "authenticated",
        userId: "11111111-1111-1111-1111-111111111111",
      },
      {
        id: "bob",
        kind: "authenticated",
        dbRole: "authenticated",
        userId: "22222222-2222-2222-2222-222222222222",
      },
      { id: "visitor", kind: "anonymous", dbRole: "anon" },
    ],
    records: [
      { id: RULE_COMPARE_ALICE_ROW, ownerIdentityId: "alice" },
      { id: RULE_COMPARE_BOB_ROW, ownerIdentityId: "bob" },
    ],
    expectations: [
      {
        identityId: "alice",
        database: { expectedRowIds: [RULE_COMPARE_ALICE_ROW] },
        api: { expectedStatus: 200, expectedRowIds: [RULE_COMPARE_ALICE_ROW] },
      },
      {
        identityId: "bob",
        database: { expectedRowIds: [RULE_COMPARE_BOB_ROW] },
        api: { expectedStatus: 200, expectedRowIds: [RULE_COMPARE_BOB_ROW] },
      },
      {
        identityId: "visitor",
        database: { expectedRowIds: [] },
        api: { expectedStatus: 401, expectedRowIds: [] },
      },
    ],
    source: { kind: "human-authored", derivedFromPolicyOrResponse: false },
    approval: {
      status: "approved",
      confirmedBy: RULE_REVIEWER,
      confirmedAt: "2026-12-20T00:00:00Z",
      confirmationSource: "explicit-human",
      confirmedSections: ["resource", "owner", "identities", "expectedRows", "statuses", "protectedFields"],
    },
    pendingConfirmations: [],
    ...overrides,
  };
}

function makeSyntheticObservations() {
  return [
    { identityId: "alice", layer: "database", status: "observed", rowIds: [RULE_COMPARE_ALICE_ROW] },
    {
      identityId: "alice",
      layer: "api",
      status: "observed",
      rowIds: [RULE_COMPARE_ALICE_ROW],
      httpStatus: 200,
      fields: ["id", "title"],
    },
    { identityId: "bob", layer: "database", status: "observed", rowIds: [RULE_COMPARE_BOB_ROW] },
    {
      identityId: "bob",
      layer: "api",
      status: "observed",
      rowIds: [RULE_COMPARE_BOB_ROW],
      httpStatus: 200,
      fields: ["id", "title"],
    },
    { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
    { identityId: "visitor", layer: "api", status: "observed", rowIds: [], httpStatus: 401, fields: [] },
  ];
}

function makeObservationBundle(revision, observations) {
  return {
    schemaVersion: "0.1.0",
    ruleId: RULE_COMPARE_RULE_ID,
    fixtureId: RULE_COMPARE_FIXTURE_ID,
    revision,
    observations,
  };
}

export const USAGE = `Usage: node scripts/benchmark-agent-matrix.mjs [options]

Options:
  --samples <n>                     Measured samples per workflow (default: 3)
  --timeout-ms <ms>                 Strict timeout per CLI invocation in ms (default: 15000)
  --budget-ms <ms>                  Max allowed p95 elapsed time per workflow in ms (default: 3000)
  --budget-bytes <bytes>            Max allowed total output bytes (stdout + stderr) per workflow (default: 32768)
  --baseline <path>                 Pinned baseline JSON report to compare against
  --max-time-regression-pct <n>     Max relative timing increase vs baseline in % (default: 25)
  --max-time-regression-ms <ms>     Minimum absolute timing noise floor vs baseline in ms (default: 50)
  --max-bytes-regression-pct <n>    Max relative output-size increase vs baseline in % (default: 15)
  --max-bytes-regression-bytes <n>  Minimum absolute output-size floor vs baseline in bytes (default: 128)
  --out <path>                      Write sanitized JSON report to file
  --only <id,id>                    Run only the listed workflow IDs
  --cli <path>                      Path to compiled CLI entrypoint (default: packages/cli/dist/bin.js)
  --fixtures-dir <dir>              Path to fixtures directory (default: fixtures)
  --work-dir <dir>                  Parent directory for disposable temp workspaces (default: os.tmpdir())
  --keep                            Keep disposable temp workspace after run
  --json                            Print sanitized JSON report to stdout
  --help, -h                        Show this help text`;

// ---------------------------------------------------------------------------
// Pure helpers (exported for unit tests)
// ---------------------------------------------------------------------------

export function roundNumber(value, decimals = 1) {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

/**
 * Computes a percentile over numeric samples using R-7 linear interpolation:
 *   rank = (percentile / 100) * (n - 1)
 *   value = sorted[floor(rank)] + (sorted[ceil(rank)] - sorted[floor(rank)]) * (rank - floor(rank))
 * At percentile = 50 this equals the exact standard median for both odd and even sample counts.
 */
export function computePercentile(values, percentile) {
  if (typeof percentile !== "number" || !Number.isFinite(percentile) || percentile < 0 || percentile > 100) {
    throw new Error(`Percentile must be a finite number in [0, 100], got: ${percentile}`);
  }
  const sorted = values
    .filter((v) => typeof v === "number" && Number.isFinite(v))
    .sort((a, b) => a - b);
  if (sorted.length === 0) return null;
  if (sorted.length === 1) return sorted[0];

  const rank = (percentile / 100) * (sorted.length - 1);
  const lowerIndex = Math.floor(rank);
  const upperIndex = Math.ceil(rank);
  if (lowerIndex === upperIndex) return sorted[lowerIndex];
  const weight = rank - lowerIndex;
  return sorted[lowerIndex] + (sorted[upperIndex] - sorted[lowerIndex]) * weight;
}

export function computeMedian(values) {
  return computePercentile(values, 50);
}

export function computeP95(values) {
  return computePercentile(values, 95);
}

export function computeStats(values, { decimals = 1 } = {}) {
  const sorted = values
    .filter((v) => typeof v === "number" && Number.isFinite(v))
    .sort((a, b) => a - b);
  if (sorted.length === 0) return null;

  const sum = sorted.reduce((acc, v) => acc + v, 0);
  return {
    count: sorted.length,
    min: roundNumber(sorted[0], decimals),
    median: roundNumber(computePercentile(sorted, 50), decimals),
    p95: roundNumber(computePercentile(sorted, 95), decimals),
    max: roundNumber(sorted[sorted.length - 1], decimals),
    mean: roundNumber(sum / sorted.length, decimals),
  };
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function normalizePathVariants(rawPath) {
  if (!rawPath || typeof rawPath !== "string") return [];
  const trimmed = rawPath.replace(/[\\/]+$/, "");
  if (!trimmed || trimmed === "/") return [];
  const variants = new Set([trimmed]);
  if (trimmed.includes("\\")) {
    variants.add(trimmed.replace(/\\/g, "/"));
  }
  return [...variants];
}

/**
 * Redacts raw absolute user, temp, workspace, and OS paths from strings or nested JSON structures.
 */
export function sanitizePaths(value, { extraRoots = [], repoRoot = REPO_ROOT, homeDir = homedir(), tmpDir = tmpdir() } = {}) {
  const rootReplacements = [];
  const register = (rawPath, token) => {
    for (const variant of normalizePathVariants(rawPath)) {
      rootReplacements.push({ prefix: variant, token });
    }
  };

  for (const extra of extraRoots) {
    if (typeof extra === "string") {
      register(extra, "<work>");
    } else if (extra && typeof extra.path === "string" && typeof extra.token === "string") {
      register(extra.path, extra.token);
    }
  }
  register(repoRoot, "<repo>");
  register(homeDir, "<home>");
  register(tmpDir, "<tmp>");

  // Longest prefixes first so specific paths match before shorter parent directories.
  rootReplacements.sort((a, b) => b.prefix.length - a.prefix.length);

  const rootPatterns = rootReplacements.map(({ prefix, token }) => ({
    regex: new RegExp(`${escapeRegExp(prefix)}(?=$|[\\s"'\\),:;\\]}\\/\\\\])`, "g"),
    token,
  }));

  // Catch any remaining absolute POSIX home/temp/root paths or Windows drive paths.
  const genericPatterns = [
    { regex: /(?<![A-Za-z0-9_:])\/(?:Users|home|root|private\/var\/folders|var\/folders|var\/tmp|tmp)\/[^\s"'`,;)}\]]+/g, token: "<redacted-path>" },
    { regex: /(?<![A-Za-z0-9_:])[A-Za-z]:[\\/][^\s"'`,;)}\]]+/g, token: "<redacted-path>" },
  ];

  const sanitizeString = (input) => {
    let out = input;
    for (const { regex, token } of rootPatterns) {
      out = out.replace(regex, token);
    }
    for (const { regex, token } of genericPatterns) {
      out = out.replace(regex, token);
    }
    return out;
  };

  const walk = (node) => {
    if (typeof node === "string") return sanitizeString(node);
    if (Array.isArray(node)) return node.map(walk);
    if (node && typeof node === "object") {
      const result = {};
      for (const [key, val] of Object.entries(node)) {
        result[key] = walk(val);
      }
      return result;
    }
    return node;
  };

  return walk(value);
}

/**
 * Evaluates absolute elapsed-time (p95 ms) and total output-size (max bytes) budgets per workflow.
 */
export function evaluateBudgets(workflows, { budgetMs = DEFAULT_BUDGETS.budgetMs, budgetBytes = DEFAULT_BUDGETS.budgetBytes } = {}) {
  const violations = [];
  for (const wf of workflows) {
    const p95Ms = wf.elapsedMs?.p95;
    if (typeof p95Ms === "number" && p95Ms > budgetMs) {
      violations.push({
        workflowId: wf.id,
        metric: "elapsedMs.p95",
        actual: p95Ms,
        budget: budgetMs,
        reason: `p95 elapsed time ${p95Ms} ms exceeds budget ${budgetMs} ms`,
      });
    }

    const maxBytes = wf.outputBytes?.total?.max;
    if (typeof maxBytes === "number" && maxBytes > budgetBytes) {
      violations.push({
        workflowId: wf.id,
        metric: "outputBytes.total.max",
        actual: maxBytes,
        budget: budgetBytes,
        reason: `max output size ${maxBytes} bytes exceeds budget ${budgetBytes} bytes`,
      });
    }
  }

  return {
    ok: violations.length === 0,
    budgetMs,
    budgetBytes,
    violations,
  };
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonNegativeFiniteNumber(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function isNonNegativeInteger(value) {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isPositiveInteger(value) {
  return typeof value === "number" && Number.isInteger(value) && value >= 1;
}

/**
 * Validates that a parsed baseline JSON report is complete, passing, duplicate-free,
 * and contains usable timing and output-size measurements for every workflow.
 */
export function validateBaselineReport(baselineReport) {
  if (!isPlainObject(baselineReport)) {
    throw new Error("Invalid baseline report: expected a JSON object with a non-empty workflows array.");
  }

  if (baselineReport.schemaVersion !== undefined && baselineReport.schemaVersion !== "1.0") {
    throw new Error(
      `Invalid baseline report: unsupported schemaVersion ${JSON.stringify(baselineReport.schemaVersion)} (expected "1.0").`,
    );
  }

  if (
    baselineReport.generatedAt !== undefined &&
    baselineReport.generatedAt !== null &&
    (typeof baselineReport.generatedAt !== "string" || baselineReport.generatedAt.trim() === "")
  ) {
    throw new Error("Invalid baseline report: generatedAt must be a non-empty string when provided.");
  }

  if (baselineReport.versions !== undefined && baselineReport.versions !== null && !isPlainObject(baselineReport.versions)) {
    throw new Error("Invalid baseline report: versions must be an object when provided.");
  }

  if (baselineReport.ok !== undefined) {
    if (typeof baselineReport.ok !== "boolean") {
      throw new Error("Invalid baseline report: ok must be a boolean when provided.");
    }
    if (!baselineReport.ok) {
      throw new Error("Invalid baseline report: baseline report is not passing (ok: false).");
    }
  }

  if (baselineReport.exitCode !== undefined) {
    if (!isNonNegativeInteger(baselineReport.exitCode)) {
      throw new Error("Invalid baseline report: exitCode must be a non-negative integer when provided.");
    }
    if (baselineReport.exitCode !== 0) {
      throw new Error(`Invalid baseline report: baseline report is not passing (exitCode: ${baselineReport.exitCode}).`);
    }
  }

  if (baselineReport.budgets !== undefined) {
    if (!isPlainObject(baselineReport.budgets)) {
      throw new Error("Invalid baseline report: budgets must be an object when provided.");
    }
    if (baselineReport.budgets.ok !== undefined) {
      if (typeof baselineReport.budgets.ok !== "boolean") {
        throw new Error("Invalid baseline report: budgets.ok must be a boolean when provided.");
      }
      if (!baselineReport.budgets.ok) {
        throw new Error("Invalid baseline report: baseline report failed budget checks (budgets.ok: false).");
      }
    }
  }

  if (baselineReport.baselineComparison !== undefined && baselineReport.baselineComparison !== null) {
    if (!isPlainObject(baselineReport.baselineComparison)) {
      throw new Error("Invalid baseline report: baselineComparison must be an object or null when provided.");
    }
    if (baselineReport.baselineComparison.ok !== undefined) {
      if (typeof baselineReport.baselineComparison.ok !== "boolean") {
        throw new Error("Invalid baseline report: baselineComparison.ok must be a boolean when provided.");
      }
      if (!baselineReport.baselineComparison.ok) {
        throw new Error(
          "Invalid baseline report: baseline report failed its own baseline comparison (baselineComparison.ok: false).",
        );
      }
    }
  }

  if (!Array.isArray(baselineReport.workflows)) {
    throw new Error("Invalid baseline report: expected an object with a workflows array.");
  }
  if (baselineReport.workflows.length === 0) {
    throw new Error("Invalid baseline report: workflows array must not be empty.");
  }

  if (baselineReport.coverage !== undefined && baselineReport.coverage !== null) {
    if (!isPlainObject(baselineReport.coverage)) {
      throw new Error("Invalid baseline report: coverage must be an object when provided.");
    }
    if (baselineReport.coverage.failedWorkflows !== undefined) {
      if (!isNonNegativeInteger(baselineReport.coverage.failedWorkflows)) {
        throw new Error("Invalid baseline report: coverage.failedWorkflows must be a non-negative integer when provided.");
      }
      if (baselineReport.coverage.failedWorkflows !== 0) {
        throw new Error(
          `Invalid baseline report: baseline report contains failing workflows (coverage.failedWorkflows: ${baselineReport.coverage.failedWorkflows}).`,
        );
      }
    }
    if (
      baselineReport.coverage.totalWorkflows !== undefined &&
      (!isPositiveInteger(baselineReport.coverage.totalWorkflows) ||
        baselineReport.coverage.totalWorkflows !== baselineReport.workflows.length)
    ) {
      throw new Error(
        `Invalid baseline report: coverage.totalWorkflows (${JSON.stringify(baselineReport.coverage.totalWorkflows)}) does not match workflows length (${baselineReport.workflows.length}).`,
      );
    }
    if (
      baselineReport.coverage.passedWorkflows !== undefined &&
      (!isPositiveInteger(baselineReport.coverage.passedWorkflows) ||
        baselineReport.coverage.passedWorkflows !== baselineReport.workflows.length)
    ) {
      throw new Error(
        `Invalid baseline report: coverage.passedWorkflows (${JSON.stringify(baselineReport.coverage.passedWorkflows)}) does not match workflows length (${baselineReport.workflows.length}).`,
      );
    }
  }

  const seenIds = new Set();
  for (let idx = 0; idx < baselineReport.workflows.length; idx += 1) {
    const wf = baselineReport.workflows[idx];
    if (!isPlainObject(wf)) {
      throw new Error(`Invalid baseline report: workflows[${idx}] must be an object.`);
    }
    if (typeof wf.id !== "string" || wf.id.trim() === "" || wf.id !== wf.id.trim()) {
      throw new Error(`Invalid baseline report: workflows[${idx}].id must be a non-empty trimmed string.`);
    }
    if (seenIds.has(wf.id)) {
      throw new Error(`Invalid baseline report: duplicate workflow ID "${wf.id}".`);
    }
    seenIds.add(wf.id);

    if (typeof wf.ok !== "boolean") {
      throw new Error(`Invalid baseline report: workflow "${wf.id}" is missing boolean ok status.`);
    }
    if (!wf.ok) {
      throw new Error(`Invalid baseline report: workflow "${wf.id}" failed in baseline (ok: false).`);
    }
    if (wf.failures !== undefined) {
      if (!Array.isArray(wf.failures)) {
        throw new Error(`Invalid baseline report: workflow "${wf.id}" failures must be an array when provided.`);
      }
      if (wf.failures.length > 0) {
        throw new Error(`Invalid baseline report: workflow "${wf.id}" recorded ${wf.failures.length} failure(s).`);
      }
    }
    if (wf.samplesCount !== undefined && !isPositiveInteger(wf.samplesCount)) {
      throw new Error(`Invalid baseline report: workflow "${wf.id}" samplesCount must be a positive integer.`);
    }
    if (wf.passedSamples !== undefined) {
      if (!isPositiveInteger(wf.passedSamples)) {
        throw new Error(`Invalid baseline report: workflow "${wf.id}" passedSamples must be a positive integer.`);
      }
      if (wf.samplesCount !== undefined && wf.passedSamples !== wf.samplesCount) {
        throw new Error(
          `Invalid baseline report: workflow "${wf.id}" did not pass all samples (${wf.passedSamples}/${wf.samplesCount}).`,
        );
      }
    }

    if (wf.samples !== undefined) {
      if (!Array.isArray(wf.samples) || wf.samples.length === 0 ||
          [wf.samplesCount, wf.passedSamples, wf.elapsedMs?.count, wf.outputBytes?.total?.count]
            .some((count) => count !== undefined && count !== wf.samples.length)) {
        throw new Error(`Invalid baseline report: workflow "${wf.id}" has inconsistent sample counts.`);
      }
      if (wf.samples.some((sample) => sample?.ok !== true ||
          !isNonNegativeFiniteNumber(sample.elapsedMs) || !isNonNegativeInteger(sample.totalOutputBytes) ||
          (sample.failures !== undefined && (!Array.isArray(sample.failures) || sample.failures.length)))) {
        throw new Error(`Invalid baseline report: workflow "${wf.id}" has failed or invalid samples.`);
      }
    }

    if (!isPlainObject(wf.elapsedMs)) {
      throw new Error(`Invalid baseline report: workflow "${wf.id}" is missing elapsedMs measurements.`);
    }
    if (wf.elapsedMs.count !== undefined && !isPositiveInteger(wf.elapsedMs.count)) {
      throw new Error(`Invalid baseline report: workflow "${wf.id}" elapsedMs.count must be a positive integer.`);
    }
    if (!isNonNegativeFiniteNumber(wf.elapsedMs.median)) {
      throw new Error(`Invalid baseline report: workflow "${wf.id}" elapsedMs.median must be a finite non-negative number.`);
    }
    if (!isNonNegativeFiniteNumber(wf.elapsedMs.p95)) {
      throw new Error(`Invalid baseline report: workflow "${wf.id}" elapsedMs.p95 must be a finite non-negative number.`);
    }
    if (wf.elapsedMs.p95 < wf.elapsedMs.median) {
      throw new Error(
        `Invalid baseline report: workflow "${wf.id}" elapsedMs.p95 (${wf.elapsedMs.p95}) is less than elapsedMs.median (${wf.elapsedMs.median}).`,
      );
    }

    if (!isPlainObject(wf.outputBytes) || !isPlainObject(wf.outputBytes.total)) {
      throw new Error(`Invalid baseline report: workflow "${wf.id}" is missing outputBytes.total measurements.`);
    }
    if (wf.outputBytes.total.count !== undefined && !isPositiveInteger(wf.outputBytes.total.count)) {
      throw new Error(`Invalid baseline report: workflow "${wf.id}" outputBytes.total.count must be a positive integer.`);
    }
    if (!isNonNegativeInteger(wf.outputBytes.total.max)) {
      throw new Error(
        `Invalid baseline report: workflow "${wf.id}" outputBytes.total.max must be a non-negative integer.`,
      );
    }
  }
}

function loadBaselineReport(baselinePath) {
  if (!existsSync(baselinePath)) {
    throw new Error(`Baseline file not found: ${baselinePath}`);
  }
  let stats;
  try {
    stats = statSync(baselinePath);
  } catch (err) {
    throw new Error(`Unable to read baseline file "${baselinePath}": ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!stats.isFile()) {
    throw new Error(`Invalid baseline report: "${baselinePath}" is not a regular file.`);
  }
  const raw = readFileSync(baselinePath, "utf8");
  if (raw.trim() === "") {
    throw new Error(`Invalid baseline report: "${baselinePath}" is empty.`);
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid baseline report: failed to parse JSON from "${baselinePath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  validateBaselineReport(parsed);
  return parsed;
}

/**
 * Compares current workflow measurements against a pinned baseline JSON report.
 */
export function compareBaseline(
  currentWorkflows,
  baselineReport,
  {
    maxTimeRegressionPct = DEFAULT_REGRESSION_MARGINS.maxTimeRegressionPct,
    maxTimeRegressionMs = DEFAULT_REGRESSION_MARGINS.maxTimeRegressionMs,
    maxBytesRegressionPct = DEFAULT_REGRESSION_MARGINS.maxBytesRegressionPct,
    maxBytesRegressionBytes = DEFAULT_REGRESSION_MARGINS.maxBytesRegressionBytes,
    onlyFilter = null,
  } = {},
) {
  validateBaselineReport(baselineReport);

  const currentById = new Map();
  for (const curr of currentWorkflows) {
    if (!isPlainObject(curr) || typeof curr.id !== "string" || curr.id.trim() === "") {
      throw new Error("Invalid current workflow entry: expected an object with a non-empty id.");
    }
    if (currentById.has(curr.id)) {
      throw new Error(`Invalid current workflow entries: duplicate workflow ID "${curr.id}".`);
    }
    currentById.set(curr.id, curr);
  }
  const baselineById = new Map(baselineReport.workflows.map((wf) => [wf.id, wf]));

  const missingWorkflows = [];
  const addedWorkflows = [];
  const regressions = [];
  const deltas = [];

  for (const base of baselineReport.workflows) {
    if (onlyFilter && !onlyFilter.includes(base.id)) continue;
    if (!currentById.has(base.id)) {
      missingWorkflows.push(base.id);
      regressions.push({
        workflowId: base.id,
        metric: "coverage",
        baseline: "present",
        actual: "missing",
        reason: `Workflow "${base.id}" present in baseline is missing from current run.`,
      });
    }
  }

  for (const curr of currentWorkflows) {
    const base = baselineById.get(curr.id);
    if (!base) {
      addedWorkflows.push(curr.id);
      continue;
    }

    const baseMedian = base.elapsedMs.median;
    const currMedian = curr.elapsedMs?.median ?? null;
    const baseP95 = base.elapsedMs.p95;
    const currP95 = curr.elapsedMs?.p95 ?? null;
    const baseBytes = base.outputBytes.total.max;
    const currBytes = curr.outputBytes?.total?.max ?? null;

    deltas.push({
      workflowId: curr.id,
      medianMsDelta: isNonNegativeFiniteNumber(currMedian) ? roundNumber(currMedian - baseMedian, 1) : null,
      p95MsDelta: isNonNegativeFiniteNumber(currP95) ? roundNumber(currP95 - baseP95, 1) : null,
      outputBytesDelta: isNonNegativeInteger(currBytes) ? currBytes - baseBytes : null,
    });

    if (base.ok && !curr.ok) {
      regressions.push({
        workflowId: curr.id,
        metric: "status",
        baseline: "pass",
        actual: "fail",
        reason: `Workflow "${curr.id}" passed in baseline but failed in current run.`,
      });
    }

    if (!isNonNegativeFiniteNumber(currMedian)) {
      regressions.push({
        workflowId: curr.id,
        metric: "elapsedMs.median",
        baseline: baseMedian,
        actual: currMedian,
        reason: `median elapsed time is missing or invalid in current run (baseline ${baseMedian} ms)`,
      });
    } else {
      const allowedMedian = Math.max(
        baseMedian * (1 + maxTimeRegressionPct / 100),
        baseMedian + maxTimeRegressionMs,
      );
      if (currMedian > allowedMedian) {
        regressions.push({
          workflowId: curr.id,
          metric: "elapsedMs.median",
          baseline: baseMedian,
          actual: currMedian,
          threshold: roundNumber(allowedMedian, 1),
          reason: `median elapsed time ${currMedian} ms exceeded baseline ${baseMedian} ms (allowed <= ${roundNumber(allowedMedian, 1)} ms)`,
        });
      }
    }

    if (!isNonNegativeFiniteNumber(currP95)) {
      regressions.push({
        workflowId: curr.id,
        metric: "elapsedMs.p95",
        baseline: baseP95,
        actual: currP95,
        reason: `p95 elapsed time is missing or invalid in current run (baseline ${baseP95} ms)`,
      });
    } else {
      const allowedP95 = Math.max(
        baseP95 * (1 + maxTimeRegressionPct / 100),
        baseP95 + maxTimeRegressionMs,
      );
      if (currP95 > allowedP95) {
        regressions.push({
          workflowId: curr.id,
          metric: "elapsedMs.p95",
          baseline: baseP95,
          actual: currP95,
          threshold: roundNumber(allowedP95, 1),
          reason: `p95 elapsed time ${currP95} ms exceeded baseline ${baseP95} ms (allowed <= ${roundNumber(allowedP95, 1)} ms)`,
        });
      }
    }

    if (!isNonNegativeInteger(currBytes)) {
      regressions.push({
        workflowId: curr.id,
        metric: "outputBytes.total.max",
        baseline: baseBytes,
        actual: currBytes,
        reason: `max output size is missing or invalid in current run (baseline ${baseBytes} bytes)`,
      });
    } else {
      const allowedBytes = Math.max(
        Math.ceil(baseBytes * (1 + maxBytesRegressionPct / 100)),
        baseBytes + maxBytesRegressionBytes,
      );
      if (currBytes > allowedBytes) {
        regressions.push({
          workflowId: curr.id,
          metric: "outputBytes.total.max",
          baseline: baseBytes,
          actual: currBytes,
          threshold: allowedBytes,
          reason: `max output size ${currBytes} bytes exceeded baseline ${baseBytes} bytes (allowed <= ${allowedBytes} bytes)`,
        });
      }
    }
  }

  if (deltas.length === 0 && missingWorkflows.length === 0) {
    regressions.push({
      workflowId: "baseline",
      metric: "coverage",
      baseline: baselineReport.workflows.length,
      actual: 0,
      reason: "No common workflows between current run and baseline report.",
    });
  }

  return {
    ok: regressions.length === 0,
    baselineGeneratedAt: baselineReport.generatedAt ?? null,
    baselineCliVersion: baselineReport.versions?.cli ?? null,
    comparedWorkflows: deltas.length,
    missingWorkflows,
    addedWorkflows,
    regressions,
    deltas,
  };
}

export function parseArgs(argv) {
  const options = {
    samples: 3,
    timeoutMs: 15_000,
    budgetMs: DEFAULT_BUDGETS.budgetMs,
    budgetBytes: DEFAULT_BUDGETS.budgetBytes,
    baseline: null,
    maxTimeRegressionPct: DEFAULT_REGRESSION_MARGINS.maxTimeRegressionPct,
    maxTimeRegressionMs: DEFAULT_REGRESSION_MARGINS.maxTimeRegressionMs,
    maxBytesRegressionPct: DEFAULT_REGRESSION_MARGINS.maxBytesRegressionPct,
    maxBytesRegressionBytes: DEFAULT_REGRESSION_MARGINS.maxBytesRegressionBytes,
    out: null,
    only: null,
    cliPath: DEFAULT_CLI_PATH,
    fixturesDir: DEFAULT_FIXTURES_DIR,
    workDir: tmpdir(),
    keep: false,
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
      const val = Number(readValue(arg));
      if (!Number.isInteger(val) || val < 1) throw new Error("--samples must be a positive integer.");
      options.samples = val;
    } else if (arg === "--timeout-ms") {
      const val = Number(readValue(arg));
      if (!Number.isInteger(val) || val < 1) throw new Error("--timeout-ms must be a positive integer.");
      options.timeoutMs = val;
    } else if (arg === "--budget-ms") {
      const val = Number(readValue(arg));
      if (!Number.isFinite(val) || val <= 0) throw new Error("--budget-ms must be a positive number.");
      options.budgetMs = val;
    } else if (arg === "--budget-bytes") {
      const val = Number(readValue(arg));
      if (!Number.isInteger(val) || val < 1) throw new Error("--budget-bytes must be a positive integer.");
      options.budgetBytes = val;
    } else if (arg === "--baseline") {
      const value = readValue(arg);
      if (value.trim() === "") throw new Error("--baseline path must not be empty.");
      options.baseline = resolve(value);
    } else if (arg === "--max-time-regression-pct") {
      const val = Number(readValue(arg));
      if (!Number.isFinite(val) || val < 0) throw new Error("--max-time-regression-pct must be a non-negative number.");
      options.maxTimeRegressionPct = val;
    } else if (arg === "--max-time-regression-ms") {
      const val = Number(readValue(arg));
      if (!Number.isFinite(val) || val < 0) throw new Error("--max-time-regression-ms must be a non-negative number.");
      options.maxTimeRegressionMs = val;
    } else if (arg === "--max-bytes-regression-pct") {
      const val = Number(readValue(arg));
      if (!Number.isFinite(val) || val < 0) throw new Error("--max-bytes-regression-pct must be a non-negative number.");
      options.maxBytesRegressionPct = val;
    } else if (arg === "--max-bytes-regression-bytes") {
      const val = Number(readValue(arg));
      if (!Number.isInteger(val) || val < 0) throw new Error("--max-bytes-regression-bytes must be a non-negative integer.");
      options.maxBytesRegressionBytes = val;
    } else if (arg === "--out") {
      options.out = resolve(readValue(arg));
    } else if (arg === "--only") {
      const ids = readValue(arg)
        .split(",")
        .map((id) => id.trim())
        .filter(Boolean);
      if (ids.length === 0) throw new Error("--only needs at least one workflow ID.");
      options.only = [...new Set(ids)];
    } else if (arg === "--cli") {
      options.cliPath = resolve(readValue(arg));
    } else if (arg === "--fixtures-dir") {
      options.fixturesDir = resolve(readValue(arg));
    } else if (arg === "--work-dir") {
      options.workDir = resolve(readValue(arg));
    } else if (arg === "--keep") {
      options.keep = true;
    } else if (arg === "--json") {
      options.json = true;
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return options;
}

// ---------------------------------------------------------------------------
// Process, Git, and filesystem helpers
// ---------------------------------------------------------------------------

function findOnPath(name, pathValue = process.env.PATH ?? "") {
  for (const dir of pathValue.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, name);
    if (!existsSync(candidate)) continue;
    try {
      if (lstatSync(candidate).mode & 0o111) return candidate;
    } catch {
      // Ignore unreadable entries.
    }
  }
  return null;
}

function buildControlledEnv(homeDir) {
  const pathDirs = [dirname(process.execPath)];
  const gitBin = findOnPath("git");
  if (gitBin) {
    const gitDir = dirname(gitBin);
    if (!pathDirs.includes(gitDir)) pathDirs.push(gitDir);
  }
  const emptyGitConfig = join(homeDir, ".gitconfig");
  if (!existsSync(emptyGitConfig)) writeFileSync(emptyGitConfig, "", "utf8");

  return {
    PATH: pathDirs.join(delimiter),
    HOME: homeDir,
    CI: "1",
    NO_COLOR: "1",
    LANG: "C.UTF-8",
    HTTP_PROXY: "http://127.0.0.1:1",
    HTTPS_PROXY: "http://127.0.0.1:1",
    ALL_PROXY: "http://127.0.0.1:1",
    NO_PROXY: "",
    ...GIT_ENV,
    GIT_CONFIG_GLOBAL: emptyGitConfig,
  };
}

export function runCli(cliPath, args, { cwd, env, timeoutMs }) {
  const started = process.hrtime.bigint();
  const res = spawnSync(process.execPath, [cliPath, ...args], {
    cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: timeoutMs,
    killSignal: "SIGKILL",
    maxBuffer: 16 * 1024 * 1024,
  });
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
  const stdout = res.stdout ?? "";
  const stderr = res.stderr ?? "";
  const stdoutBytes = Buffer.byteLength(stdout, "utf8");
  const stderrBytes = Buffer.byteLength(stderr, "utf8");

  return {
    elapsedMs: roundNumber(elapsedMs, 1),
    status: res.status,
    signal: res.signal,
    stdout,
    stderr,
    stdoutBytes,
    stderrBytes,
    totalOutputBytes: stdoutBytes + stderrBytes,
    timedOut: res.error?.code === "ETIMEDOUT",
    spawnError: res.error && res.error.code !== "ETIMEDOUT" ? res.error.message : null,
  };
}

function runGit(args, cwd, env) {
  const res = spawnSync("git", args, {
    cwd,
    env,
    stdio: ["ignore", "pipe", "pipe"],
    encoding: "utf8",
    timeout: SETUP_TIMEOUT_MS,
    killSignal: "SIGKILL",
  });
  if (res.status !== 0) {
    const detail = (res.stderr || res.stdout || "").trim();
    throw new Error(`git ${args.join(" ")} failed (exit ${res.status}): ${detail}`);
  }
  return res.stdout.trim();
}

function snapshotTree(root) {
  const files = new Map();
  const walk = (dir, rel) => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.name === ".git") continue;
      const abs = join(dir, entry.name);
      const relPath = rel === "" ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) {
        walk(abs, relPath);
      } else if (entry.isFile()) {
        const content = readFileSync(abs);
        files.set(relPath, createHash("sha256").update(content).digest("hex"));
      }
    }
  };
  if (existsSync(root)) walk(root, "");
  return files;
}

function diffTrees(before, after) {
  const added = [...after.keys()].filter((rel) => !before.has(rel));
  const removed = [...before.keys()].filter((rel) => !after.has(rel));
  const modified = [...before.keys()].filter((rel) => after.has(rel) && after.get(rel) !== before.get(rel));
  return { added, removed, modified };
}

function describeSource() {
  const git = (args) => spawnSync("git", args, { cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const commit = git(["rev-parse", "HEAD"]);
  if (commit.status !== 0) return { commit: null, dirty: null };
  const status = git(["status", "--porcelain"]);
  return {
    commit: commit.stdout.trim(),
    dirty: status.status === 0 ? status.stdout.trim() !== "" : null,
  };
}

function readPackageVersion(relPath) {
  try {
    const parsed = JSON.parse(readFileSync(join(REPO_ROOT, relPath), "utf8"));
    return typeof parsed.version === "string" ? parsed.version : null;
  } catch {
    return null;
  }
}

function describeFileSystem(targetPath) {
  if (platform() !== "linux") return null;
  try {
    const resolved = resolve(targetPath);
    const mountsText = readFileSync("/proc/mounts", "utf8");
    let best = null;
    for (const line of mountsText.split("\n")) {
      const [, rawMount, fstype] = line.split(" ");
      if (!rawMount) continue;
      const mount = rawMount.replace(/\\040/g, " ");
      const prefix = mount === "/" ? "/" : `${mount}/`;
      if (resolved !== mount && !resolved.startsWith(prefix)) continue;
      if (!best || mount.length > best.mount.length) best = { mount, fstype };
    }
    return best?.fstype ?? null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Workflow matrix definition
// ---------------------------------------------------------------------------

function assertAgentContract(parsed, { expectedCommand, expectedOutcome, expectedExitCode }, failures) {
  if (parsed.contractVersion !== "1.0") {
    failures.push(`Expected contractVersion "1.0", got ${JSON.stringify(parsed.contractVersion)}.`);
  }
  if (parsed.command !== expectedCommand) {
    failures.push(`Expected command "${expectedCommand}", got ${JSON.stringify(parsed.command)}.`);
  }
  if (parsed.outcome !== expectedOutcome) {
    failures.push(`Expected outcome "${expectedOutcome}", got ${JSON.stringify(parsed.outcome)}.`);
  }
  if (parsed.exitCode !== expectedExitCode) {
    failures.push(`Expected JSON exitCode ${expectedExitCode}, got ${JSON.stringify(parsed.exitCode)}.`);
  }
  if (!Array.isArray(parsed.diagnostics)) {
    failures.push("Expected diagnostics to be an array.");
  }
}

function assertSecretRedacted(runResult, secretValue, failures) {
  if (runResult.stdout.includes(secretValue) || runResult.stderr.includes(secretValue)) {
    failures.push("Raw synthetic secret leaked in CLI output (redaction check failed).");
  }
}

function assertDecoyVerifyResult(parsed, res, expected, failures) {
  if (res.stderr.trim() !== "") {
    failures.push(`Expected empty stderr for JSON release verify output, got ${res.stderrBytes} bytes.`);
  }
  if (parsed.verdict !== expected.verdict) {
    failures.push(`Expected verdict ${JSON.stringify(expected.verdict)}, got ${JSON.stringify(parsed.verdict)}.`);
  }
  if (parsed.verified !== expected.verified) {
    failures.push(`Expected verified ${JSON.stringify(expected.verified)}, got ${JSON.stringify(parsed.verified)}.`);
  }
  if (parsed.releaseVersion !== DECOY_RELEASE_VERSION) {
    failures.push(
      `Expected releaseVersion ${JSON.stringify(DECOY_RELEASE_VERSION)}, got ${JSON.stringify(parsed.releaseVersion)}.`,
    );
  }
  const expectedChecks = {
    schemaValid: true,
    releaseMatches: true,
    policyDigestMatches: true,
    freshnessValid: true,
    decoyValid: expected.decoyValid,
  };
  for (const [key, value] of Object.entries(expectedChecks)) {
    if (parsed.checks?.[key] !== value) {
      failures.push(`Expected checks.${key}=${JSON.stringify(value)}, got ${JSON.stringify(parsed.checks?.[key])}.`);
    }
  }
  const actualDiagnostics = Array.isArray(parsed.diagnostics) ? parsed.diagnostics : [];
  if (actualDiagnostics.length !== expected.diagnostics.length) {
    failures.push(
      `Expected ${expected.diagnostics.length} diagnostic(s) [${expected.diagnostics.map((d) => d.code).join(", ")}], got ${actualDiagnostics.length} [${actualDiagnostics.map((d) => d.code).join(", ")}].`,
    );
    return;
  }
  for (const spec of expected.diagnostics) {
    const match = actualDiagnostics.find((d) => d.code === spec.code);
    if (!match) {
      failures.push(`Missing expected diagnostic code ${JSON.stringify(spec.code)}.`);
      continue;
    }
    if (match.kind !== spec.kind || match.severity !== spec.severity || match.path !== spec.path) {
      failures.push(
        `Unexpected metadata for ${spec.code}: got kind=${JSON.stringify(match.kind)} severity=${JSON.stringify(match.severity)} path=${JSON.stringify(match.path)}.`,
      );
    }
    if (spec.messagePattern && !spec.messagePattern.test(String(match.message ?? ""))) {
      failures.push(`Unexpected message for ${spec.code}: ${JSON.stringify(match.message)}.`);
    }
  }
}

function assertRuleReviewResult(parsed, res, expected, failures) {
  if (res.stderr.trim() !== "") {
    failures.push(`Expected empty stderr for JSON rule review output, got ${res.stderrBytes} bytes.`);
  }
  for (const field of ["mode", "saved", "savedPath", "persistedApproval"]) {
    if (parsed[field] !== expected[field]) {
      failures.push(`Expected ${field} ${JSON.stringify(expected[field])}, got ${JSON.stringify(parsed[field])}.`);
    }
  }
  if (
    parsed.guarantees?.nonInteractive !== true ||
    parsed.guarantees?.localOnly !== true ||
    parsed.guarantees?.derivedFromPolicyOrResponse !== false ||
    parsed.guarantees?.overwritesPrevented !== true
  ) {
    failures.push("Unexpected rule review safety guarantees.");
  }
  if (expected.errorCode) {
    if (parsed.error?.code !== expected.errorCode) {
      failures.push(
        `Expected error.code ${JSON.stringify(expected.errorCode)}, got ${JSON.stringify(parsed.error?.code)}.`,
      );
    }
    if (!parsed.diagnostics?.some((d) => d.code === expected.errorCode)) {
      failures.push(`Missing expected diagnostic code ${JSON.stringify(expected.errorCode)}.`);
    }
  }
}

function assertRuleCompareResult(parsed, res, expected, failures) {
  if (res.stderr.trim() !== "") {
    failures.push(`Expected empty stderr for JSON rule compare output, got ${res.stderrBytes} bytes.`);
  }
  if (
    parsed.contractVersion !== "1.0" ||
    parsed.command !== "rule compare" ||
    parsed.source !== "imported-observations" ||
    parsed.status !== expected.status ||
    parsed.outcome !== expected.outcome ||
    parsed.exitCode !== expected.exitCode
  ) {
    failures.push("Unexpected rule compare contract header.");
  }
  if (expected.errorCode) {
    if (parsed.comparison !== null) {
      failures.push(`Expected comparison to be null on error, got ${JSON.stringify(parsed.comparison)}.`);
    }
    if (parsed.error?.code !== expected.errorCode) {
      failures.push(
        `Expected error.code ${JSON.stringify(expected.errorCode)}, got ${JSON.stringify(parsed.error?.code)}.`,
      );
    }
    if (typeof parsed.error?.message !== "string" || parsed.error.message.trim() === "") {
      failures.push("Expected non-empty error.message on rule compare error.");
    }
    return;
  }
  if ("error" in parsed) {
    failures.push(`Expected no error field, got ${JSON.stringify(parsed.error)}.`);
  }
  const cmp = parsed.comparison;
  if (cmp?.status !== expected.status) {
    failures.push(`Expected comparison.status ${JSON.stringify(expected.status)}, got ${JSON.stringify(cmp?.status)}.`);
  }
  if (
    cmp?.guarantees?.pure !== true ||
    cmp?.guarantees?.sameRuleEnforced !== true ||
    cmp?.guarantees?.rawPayloadsIncluded !== false ||
    cmp?.guarantees?.protectedFieldValuesIncluded !== false ||
    cmp?.guarantees?.rawErrorsIncluded !== false
  ) {
    failures.push("Unexpected rule compare redaction/safety guarantees.");
  }
}

function assertCompareErrorResult(parsed, res, failures) {
  if (res.stderr.trim() !== "") {
    failures.push(`Expected empty stderr for JSON compare error output, got ${res.stderrBytes} bytes.`);
  }
  if (
    parsed.contractVersion !== "1.0" ||
    parsed.command !== "compare" ||
    parsed.demo !== "invoices" ||
    parsed.status !== "incomplete" ||
    parsed.outcome !== "error" ||
    parsed.exitCode !== 2
  ) {
    failures.push("Unexpected compare JSON error contract header.");
  }
  if (parsed.comparison !== null) {
    failures.push(`Expected comparison to be null on compare error, got ${JSON.stringify(parsed.comparison)}.`);
  }
  if (parsed.error?.code !== "INVALID_ARGUMENTS") {
    failures.push(`Expected error.code "INVALID_ARGUMENTS", got ${JSON.stringify(parsed.error?.code)}.`);
  }
  if (typeof parsed.error?.message !== "string" || parsed.error.message.trim() === "") {
    failures.push("Expected non-empty error.message on compare error.");
  }
  if (parsed.base !== null || parsed.head !== null || parsed.replayCommand !== "") {
    failures.push("Expected null base/head and empty replayCommand when compare fails argument validation.");
  }
}

/**
 * Returns the full ordered matrix of local CLI workflows verified with closed stdin.
 */
export function buildWorkflowMatrix() {
  return [
    {
      id: "init-dry-run",
      group: "discovery",
      description: "Preview project detection and initialization plan without writing files",
      command: ["init", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-fresh",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "init",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.mode !== "dry-run") failures.push(`Expected mode "dry-run", got ${JSON.stringify(parsed.mode)}.`);
        if (!Array.isArray(parsed.detection?.roots) || parsed.detection.roots.length < 1) {
          failures.push("Expected at least one detected root in detection.roots.");
        }
        if (!Array.isArray(parsed.plan?.changes) || parsed.plan.changes.length < 1) {
          failures.push("Expected planned file changes in plan.changes.");
        }
      },
    },
    {
      id: "init-apply",
      group: "init",
      description: "Apply baseline initialization in a clean fixture checkout",
      command: ["init", "--apply", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-fresh",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "init",
      zeroWrites: false,
      verify(parsed, _res, failures, cwd) {
        if (parsed.mode !== "applied") failures.push(`Expected mode "applied", got ${JSON.stringify(parsed.mode)}.`);
        if (!existsSync(join(cwd, "luregate.config.json"))) {
          failures.push("Expected luregate.config.json to be written by init --apply.");
        }
      },
    },
    {
      id: "hooks-status-initial",
      group: "hooks",
      description: "Inspect Git hook and assistant guidance status before installation",
      command: ["hooks", "status", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "hooks status",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (!Array.isArray(parsed.hooks) || !Array.isArray(parsed.guidance)) {
          failures.push("Expected hooks and guidance arrays in hooks status output.");
        }
        const native = parsed.hooks?.find((h) => h.integration === "native");
        if (native?.status !== "absent") {
          failures.push(`Expected native hook status "absent", got ${JSON.stringify(native?.status)}.`);
        }
      },
    },
    {
      id: "hooks-install-dry-run",
      group: "hooks",
      description: "Preview native hook plus Claude and Cursor guidance installation without writes",
      command: ["hooks", "install", "--native", "--claude", "--cursor", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "hooks install",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.mode !== "dry-run") failures.push(`Expected mode "dry-run", got ${JSON.stringify(parsed.mode)}.`);
        if (!(parsed.pendingChanges >= 1)) failures.push("Expected pendingChanges >= 1 in hooks install dry-run.");
      },
    },
    {
      id: "hooks-install-apply",
      group: "hooks",
      description: "Install native Git pre-commit hook and Claude/Cursor guidance files",
      command: ["hooks", "install", "--native", "--claude", "--cursor", "--apply", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "hooks install",
      zeroWrites: false,
      verify(parsed, _res, failures, cwd) {
        if (parsed.mode !== "applied") failures.push(`Expected mode "applied", got ${JSON.stringify(parsed.mode)}.`);
        if (!existsSync(join(cwd, ".git", "hooks", "pre-commit"))) {
          failures.push("Expected .git/hooks/pre-commit to exist after hooks install --apply.");
        }
      },
    },
    {
      id: "hooks-status-installed",
      group: "hooks",
      description: "Verify hooks status reports managed native hook after installation",
      command: ["hooks", "status", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-hooked",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "hooks status",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        const native = parsed.hooks?.find((h) => h.integration === "native");
        if (native?.status !== "managed") {
          failures.push(`Expected native hook status "managed", got ${JSON.stringify(native?.status)}.`);
        }
      },
    },
    {
      id: "config-validate",
      group: "config",
      description: "Validate generated luregate.config.json offline",
      command: ["config", "validate", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "config validate",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.valid !== true) failures.push(`Expected valid: true, got ${JSON.stringify(parsed.valid)}.`);
      },
    },
    {
      id: "config-validate-invalid",
      group: "config",
      description: "Reject an invalid configuration file with exit code 1 and finding diagnostics",
      command: ["config", "validate", "--config", "invalid.config.json", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 1,
      expectedOutcome: "finding",
      expectedCommand: "config validate",
      zeroWrites: true,
      prepare(cwd) {
        writeFileSync(join(cwd, "invalid.config.json"), `${JSON.stringify({ schemaVersion: "9.9.9" }, null, 2)}\n`, "utf8");
      },
      verify(parsed, _res, failures) {
        if (parsed.valid !== false) failures.push(`Expected valid: false, got ${JSON.stringify(parsed.valid)}.`);
        if (!Array.isArray(parsed.diagnostics) || parsed.diagnostics.length < 1) {
          failures.push("Expected at least one diagnostic for invalid config.");
        }
      },
    },
    {
      id: "config-explain",
      group: "config",
      description: "Explain effective modules, capabilities, and layer precedence offline",
      command: ["config", "explain", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "config explain",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.ok !== true) failures.push(`Expected ok: true, got ${JSON.stringify(parsed.ok)}.`);
        if (!Array.isArray(parsed.roots) || parsed.roots.length < 1) {
          failures.push("Expected at least one root entry in config explain output.");
        }
      },
    },
    {
      id: "config-migrate",
      group: "config",
      description: "Preview deterministic 0.1.0 to 1.0 configuration migration without writes",
      command: ["config", "migrate", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "config migrate",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.mutated !== false) failures.push(`Expected mutated: false, got ${JSON.stringify(parsed.mutated)}.`);
        if (parsed.fromVersion !== "0.1.0" || parsed.toVersion !== "1.0") {
          failures.push(`Expected 0.1.0 -> 1.0 migration preview, got ${parsed.fromVersion} -> ${parsed.toVersion}.`);
        }
      },
    },
    {
      id: "check-offline-clean",
      group: "check",
      description: "Run offline working-tree check on clean Next.js + Supabase fixture (outcome ok)",
      command: ["check", "--offline", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "check",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.overallStatus !== "pass") failures.push(`Expected overallStatus "pass", got ${JSON.stringify(parsed.overallStatus)}.`);
        if (parsed.summary?.failed !== 0 || parsed.summary?.skipped !== 0) {
          failures.push(`Expected 0 failed and 0 skipped checks, got ${JSON.stringify(parsed.summary)}.`);
        }
        if (!Array.isArray(parsed.coverage) || parsed.coverage.length < 1) {
          failures.push("Expected non-empty coverage array.");
        }
      },
    },
    {
      id: "check-offline-with-skips",
      group: "check",
      description: "Run offline working-tree check on generic fixture with optional scanners skipped (ok-with-skips)",
      command: ["check", "--offline", "--json"],
      fixture: "go-service",
      template: "go-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok-with-skips",
      expectedCommand: "check",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.overallStatus !== "pass") failures.push(`Expected overallStatus "pass", got ${JSON.stringify(parsed.overallStatus)}.`);
        if (!(parsed.summary?.skipped > 0)) failures.push("Expected summary.skipped > 0 for ok-with-skips.");
        if (!parsed.diagnostics?.some((d) => d.kind === "skipped")) {
          failures.push("Expected at least one skipped diagnostic.");
        }
      },
    },
    {
      id: "check-offline-finding",
      group: "check",
      description: "Detect a synthetic leaked browser secret offline (exit 1, redacted finding)",
      command: ["check", "--offline", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 1,
      expectedOutcome: "finding",
      expectedCommand: "check",
      zeroWrites: true,
      prepare(cwd) {
        writeFileSync(
          join(cwd, ".env.local"),
          `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${SYNTHETIC_SECRETS.supabaseBrowserLeak}\n`,
          "utf8",
        );
      },
      verify(parsed, res, failures) {
        if (parsed.overallStatus !== "fail") failures.push(`Expected overallStatus "fail", got ${JSON.stringify(parsed.overallStatus)}.`);
        if (!(parsed.summary?.failed >= 1)) failures.push("Expected summary.failed >= 1.");
        if (!parsed.diagnostics?.some((d) => d.kind === "finding" && d.code === "SEC-01")) {
          failures.push("Expected a SEC-01 finding diagnostic.");
        }
        assertSecretRedacted(res, SYNTHETIC_SECRETS.supabaseBrowserLeak, failures);
      },
    },
    {
      id: "check-ci-exports",
      group: "check",
      description: "Compare SARIF and GitLab SAST fingerprints for one offline finding",
      command: ["check", "--offline", "--json", "--sarif-out", "report.sarif", "--gitlab-sast-out", "gl-sast-report.json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 1,
      expectedOutcome: "finding",
      expectedCommand: "check",
      zeroWrites: false,
      prepare(cwd) {
        writeFileSync(join(cwd, ".env.local"), `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${SYNTHETIC_SECRETS.supabaseBrowserLeak}\n`);
      },
      verify(parsed, res, failures, cwd) {
        assertSecretRedacted(res, SYNTHETIC_SECRETS.supabaseBrowserLeak, failures);
        try {
          const sarif = readFileSync(join(cwd, "report.sarif"), "utf8");
          const sast = readFileSync(join(cwd, "gl-sast-report.json"), "utf8");
          if ([sarif, sast].some((text) => text.includes(SYNTHETIC_SECRETS.supabaseBrowserLeak))) {
            failures.push("Raw synthetic secret leaked in an exported report.");
          }
          const results = JSON.parse(sarif).runs[0].results;
          const vulns = JSON.parse(sast).vulnerabilities;
          const id = results[0]?.partialFingerprints?.["luregate/v1"];
          if (parsed.summary?.failed !== 1 || results.length !== 1 || vulns.length !== 1 ||
              results[0].ruleId !== "SEC-01" || !id || id !== vulns[0].cve) {
            failures.push("Expected one SEC-01 finding with matching SARIF and GitLab fingerprints.");
          }
        } catch {
          failures.push("Missing or malformed SARIF or GitLab SAST report.");
        }
      },
    },
    {
      id: "release-attest",
      group: "release",
      description: "Preview an unsigned manifest from a passing offline report",
      command: ATTEST_ARGS,
      fixture: "nextjs-supabase",
      template: "release-report",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "release attest",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.policyDigest !== POLICY_DIGEST || parsed.releaseVersion !== "1.0.0" ||
            parsed.overallStatus !== "pass" || parsed.signature !== undefined) {
          failures.push("Unexpected unsigned release manifest or policy digest.");
        }
      },
    },
    {
      id: "release-verify",
      group: "release",
      description: "Verify the expected release and independently pinned fixture policy",
      command: [...VERIFY_ARGS, "--expect-policy-digest", POLICY_DIGEST],
      fixture: "nextjs-supabase",
      template: "release-manifest",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "release verify",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.verified !== true || parsed.checks?.policyDigestMatches !== true ||
            parsed.checks?.releaseMatches !== true) failures.push("Release or policy verification failed.");
      },
    },
    {
      id: "release-verify-missing-policy",
      group: "release",
      description: "Reject verification without an expected policy digest",
      command: VERIFY_ARGS,
      fixture: "nextjs-supabase",
      template: "release-manifest",
      contract: "agent-json-1.0",
      expectedExitCode: 1,
      expectedOutcome: "finding",
      expectedCommand: "release verify",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.verified !== false || !parsed.diagnostics?.some((d) => d.code === "POLICY_DIGEST_EXPECTATION_MISSING")) {
          failures.push("Expected rejection for missing policy digest.");
        }
      },
    },
    {
      id: "release-attest-decoy",
      group: "release",
      description: "Preview an unsigned release manifest binding synthetic Decoy evidence without writing files",
      command: DECOY_ATTEST_ARGS,
      fixture: "nextjs-supabase",
      template: "release-report",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "release attest",
      zeroWrites: true,
      prepare(cwd) {
        writeFileSync(join(cwd, "decoy.json"), `${JSON.stringify(makeSyntheticDecoy(), null, 2)}\n`, "utf8");
      },
      verify(parsed, res, failures) {
        if (res.stderr.trim() !== "") {
          failures.push(`Expected empty stderr for JSON release attest output, got ${res.stderrBytes} bytes.`);
        }
        if (parsed.policyDigest !== POLICY_DIGEST || parsed.releaseVersion !== DECOY_RELEASE_VERSION ||
            parsed.overallStatus !== "pass" || parsed.signature !== undefined) {
          failures.push("Unexpected unsigned release manifest or policy digest.");
        }
        const decoy = parsed.decoy;
        const expectedDeployed = JSON.stringify([...DECOY_REQUIRED_SCENARIOS].sort());
        const expectedRequired = JSON.stringify([DECOY_PRESENT_SCENARIO]);
        if (
          decoy?.enabled !== true ||
          decoy?.environment !== "synthetic-local" ||
          decoy?.deployedReleaseVersion !== DECOY_RELEASE_VERSION ||
          JSON.stringify(decoy?.deployedScenarios) !== expectedDeployed ||
          JSON.stringify(decoy?.requiredScenarios) !== expectedRequired ||
          decoy?.notificationChannelType !== "operational" ||
          decoy?.notificationChannelVerified !== true ||
          decoy?.notificationDestinationReachable !== true ||
          decoy?.selfTestExecuted !== true ||
          decoy?.notificationDestinationLabel !== DECOY_DESTINATION_LABEL
        ) {
          failures.push("Bound synthetic Decoy evidence did not match expected fields.");
        }
        const decoyCoverage = parsed.coverage?.find((entry) => entry.domain === "decoy-runtime");
        if (decoyCoverage?.status !== "verified") {
          failures.push(
            `Expected decoy-runtime coverage status "verified", got ${JSON.stringify(decoyCoverage?.status)}.`,
          );
        }
        if (parsed.diagnostics.length !== 0) {
          failures.push(`Expected 0 diagnostics, got ${parsed.diagnostics.length}.`);
        }
      },
    },
    {
      id: "release-verify-decoy-ok",
      group: "release",
      description: "Verify release manifest when required synthetic Decoy scenarios and operational channel pass",
      command: DECOY_VERIFY_ARGS,
      fixture: "nextjs-supabase",
      template: "release-decoy-valid",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "release verify",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertDecoyVerifyResult(
          parsed,
          res,
          {
            verdict: "verified",
            verified: true,
            decoyValid: true,
            diagnostics: [],
          },
          failures,
        );
      },
    },
    {
      id: "release-verify-decoy-version-mismatch",
      group: "release",
      description: "Reject release manifest when deployed Decoy version differs from expected release",
      command: DECOY_VERIFY_ARGS,
      fixture: "nextjs-supabase",
      template: "release-decoy-version-mismatch",
      contract: "agent-json-1.0",
      expectedExitCode: 1,
      expectedOutcome: "finding",
      expectedCommand: "release verify",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertDecoyVerifyResult(
          parsed,
          res,
          {
            verdict: "failed",
            verified: false,
            decoyValid: false,
            diagnostics: [
              {
                code: "DECOY_RELEASE_MISMATCH",
                kind: "finding",
                severity: "error",
                path: "decoy.deployedReleaseVersion",
                messagePattern: new RegExp(`${DECOY_MISMATCH_VERSION}.*${DECOY_RELEASE_VERSION}`),
              },
            ],
          },
          failures,
        );
      },
    },
    {
      id: "release-verify-decoy-scenario-missing",
      group: "release",
      description: "Reject release manifest when a required Decoy scenario is absent from deployment",
      command: DECOY_VERIFY_ARGS,
      fixture: "nextjs-supabase",
      template: "release-decoy-scenario-missing",
      contract: "agent-json-1.0",
      expectedExitCode: 1,
      expectedOutcome: "finding",
      expectedCommand: "release verify",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertDecoyVerifyResult(
          parsed,
          res,
          {
            verdict: "failed",
            verified: false,
            decoyValid: false,
            diagnostics: [
              {
                code: "DECOY_SCENARIO_MISSING",
                kind: "finding",
                severity: "error",
                path: "decoy.deployedScenarios",
                messagePattern: new RegExp(DECOY_MISSING_SCENARIO),
              },
            ],
          },
          failures,
        );
      },
    },
    {
      id: "release-verify-decoy-channel-unverified",
      group: "release",
      description: "Mark release verification incomplete when operational Decoy notification receipt is unverified",
      command: DECOY_VERIFY_ARGS,
      fixture: "nextjs-supabase",
      template: "release-decoy-channel-unverified",
      contract: "agent-json-1.0",
      expectedExitCode: 1,
      expectedOutcome: "incomplete",
      expectedCommand: "release verify",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertDecoyVerifyResult(
          parsed,
          res,
          {
            verdict: "incomplete",
            verified: false,
            decoyValid: false,
            diagnostics: [
              {
                code: "DECOY_NOTIFICATION_UNVERIFIED",
                kind: "incomplete",
                severity: "error",
                path: "decoy.notificationChannelVerified",
                messagePattern: /not confirmed independently/i,
              },
            ],
          },
          failures,
        );
      },
    },
    {
      id: "rule-preview",
      group: "rule",
      description: "Preview a draft local Supabase read rule without writing files",
      command: RULE_PREVIEW_ARGS,
      fixture: "nextjs-supabase",
      template: "nextjs-fresh",
      contract: "rule-preview-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "rule preview",
      zeroWrites: true,
      verify(parsed, res, failures) {
        if (res.stderr.trim() !== "") {
          failures.push(`Expected empty stderr for JSON rule preview output, got ${res.stderrBytes} bytes.`);
        }
        if (
          parsed.contractVersion !== "1.0" ||
          parsed.command !== "rule preview" ||
          parsed.outcome !== "ok" ||
          parsed.exitCode !== 0
        ) {
          failures.push("Unexpected rule preview contract header.");
        }
        const rule = parsed.rule;
        if (
          rule?.status !== "draft" ||
          rule?.approval !== null ||
          rule?.source?.derivedFromPolicyOrResponse !== false ||
          rule?.resource?.table !== "documents" ||
          rule?.resource?.ownerColumn !== "owner_id" ||
          rule?.api?.method !== "GET" ||
          rule?.api?.path !== "/api/documents" ||
          !Array.isArray(rule?.expectations) ||
          rule.expectations.length !== 0 ||
          !Array.isArray(rule?.pendingConfirmations) ||
          rule.pendingConfirmations.length !== 6 ||
          !Array.isArray(parsed.confirmationChecklist) ||
          parsed.confirmationChecklist.length !== 6
        ) {
          failures.push("Unexpected draft read rule returned by rule preview.");
        }
      },
    },
    {
      id: "rule-review-dry-run",
      group: "rule",
      description: "Review a completed synthetic draft read rule without writing files",
      command: RULE_REVIEW_ARGS,
      fixture: "nextjs-supabase",
      template: "rule-draft",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "rule review",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertRuleReviewResult(
          parsed,
          res,
          { mode: "review", saved: false, savedPath: null, persistedApproval: false },
          failures,
        );
        if (parsed.inputStatus !== "draft" || parsed.approvable !== true || parsed.approval !== null) {
          failures.push("Expected approvable draft with null approval in review mode.");
        }
      },
    },
    {
      id: "rule-review-confirm-save",
      group: "rule",
      description: "Confirm and save a synthetic read rule into a disposable copy without altering draft.json",
      command: RULE_CONFIRM_ARGS,
      fixture: "nextjs-supabase",
      template: "rule-draft",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "rule review",
      zeroWrites: false,
      verify(parsed, res, failures, cwd) {
        assertRuleReviewResult(
          parsed,
          res,
          { mode: "confirm-save", saved: true, savedPath: "approved.json", persistedApproval: true },
          failures,
        );
        if (
          parsed.inputStatus !== "draft" ||
          parsed.approval?.status !== "approved" ||
          parsed.approval?.confirmedBy !== RULE_REVIEWER ||
          parsed.approval?.confirmationSource !== "explicit-human" ||
          parsed.approval?.confirmedSections?.length !== 6 ||
          parsed.pendingConfirmations?.length !== 0
        ) {
          failures.push("Unexpected approval metadata from rule review --confirm --save.");
        }
        const entries = readdirSync(cwd).sort();
        if (JSON.stringify(entries) !== JSON.stringify(["approved.json", "draft.json"])) {
          failures.push(`Expected only approved.json and draft.json, got [${entries.join(", ")}].`);
        }
        try {
          const draft = JSON.parse(readFileSync(join(cwd, "draft.json"), "utf8"));
          const approved = JSON.parse(readFileSync(join(cwd, "approved.json"), "utf8"));
          if (draft.status !== "draft" || draft.approval !== null || draft.pendingConfirmations?.length !== 6) {
            failures.push("Expected draft.json to remain an unapproved draft.");
          }
          if (
            approved.status !== "approved" ||
            approved.approval?.confirmedBy !== RULE_REVIEWER ||
            approved.approval?.confirmationSource !== "explicit-human" ||
            approved.approval?.confirmedSections?.length !== 6 ||
            approved.pendingConfirmations?.length !== 0 ||
            approved.source?.derivedFromPolicyOrResponse !== false
          ) {
            failures.push("Saved approved.json did not match expected approved access rule fields.");
          }
        } catch {
          failures.push("Missing or malformed draft.json or approved.json after confirm-save.");
        }
      },
    },
    {
      id: "rule-review-refuse-overwrite",
      group: "rule",
      description: "Refuse to overwrite an existing approved.json file when confirming a synthetic read rule",
      command: RULE_CONFIRM_ARGS,
      fixture: "nextjs-supabase",
      template: "rule-approved",
      contract: "agent-json-1.0",
      expectedExitCode: 2,
      expectedOutcome: "error",
      expectedCommand: "rule review",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertRuleReviewResult(
          parsed,
          res,
          {
            mode: "confirm-save",
            saved: false,
            savedPath: null,
            persistedApproval: false,
            errorCode: "FILE_ALREADY_EXISTS",
          },
          failures,
        );
      },
    },
    {
      id: "rule-compare-pass",
      group: "rule",
      description: "Compare passing synthetic base and head observations against an approved rule without writes",
      command: RULE_COMPARE_PASS_ARGS,
      fixture: "synthetic-observations",
      template: "rule-compare",
      contract: "rule-compare-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "rule compare",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertRuleCompareResult(parsed, res, { status: "pass", outcome: "ok", exitCode: 0 }, failures);
        if (parsed.comparison?.summary?.newFailures !== 0) {
          failures.push(`Expected 0 newFailures, got ${JSON.stringify(parsed.comparison?.summary?.newFailures)}.`);
        }
      },
    },
    {
      id: "rule-compare-finding",
      group: "rule",
      description: "Detect a cross-user leak from synthetic imported observations (exit 1, redacted JSON)",
      command: RULE_COMPARE_FINDING_ARGS,
      fixture: "synthetic-observations",
      template: "rule-compare",
      contract: "rule-compare-1.0",
      expectedExitCode: 1,
      expectedOutcome: "finding",
      expectedCommand: "rule compare",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertRuleCompareResult(parsed, res, { status: "fail", outcome: "finding", exitCode: 1 }, failures);
        if (parsed.comparison?.summary?.newFailures !== 1) {
          failures.push(`Expected 1 newFailure, got ${JSON.stringify(parsed.comparison?.summary?.newFailures)}.`);
        }
        const leakChange = parsed.comparison?.changes?.find((c) => c.identityId === "alice" && c.layer === "api");
        if (
          !leakChange ||
          leakChange.comparable !== true ||
          leakChange.baseStatus !== "pass" ||
          leakChange.headStatus !== "fail" ||
          leakChange.changed !== true ||
          JSON.stringify(leakChange.gainedRowIds) !== JSON.stringify([RULE_COMPARE_BOB_ROW]) ||
          JSON.stringify(leakChange.fields?.added) !== JSON.stringify(["owner_id"])
        ) {
          failures.push("Expected alice/api cross-user leak delta with gained Bob row ID and added owner_id field.");
        }
      },
    },
    {
      id: "rule-compare-incomplete-missing-layer",
      group: "rule",
      description: "Return incomplete (exit 2) when a required observation layer is missing from head",
      command: RULE_COMPARE_INCOMPLETE_ARGS,
      fixture: "synthetic-observations",
      template: "rule-compare",
      contract: "rule-compare-1.0",
      expectedExitCode: 2,
      expectedOutcome: "incomplete",
      expectedCommand: "rule compare",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertRuleCompareResult(parsed, res, { status: "incomplete", outcome: "incomplete", exitCode: 2 }, failures);
        if (parsed.comparison?.summary?.headComplete !== false) {
          failures.push("Expected comparison.summary.headComplete to be false.");
        }
        if (!(parsed.comparison?.summary?.incomparablePairs >= 1)) {
          failures.push("Expected at least 1 incomparable pair for missing layer.");
        }
      },
    },
    {
      id: "rule-compare-error-draft-rule",
      group: "rule",
      description: "Reject a draft/unapproved rule with exit 2 and RULE_NOT_APPROVED",
      command: RULE_COMPARE_DRAFT_ARGS,
      fixture: "synthetic-observations",
      template: "rule-compare",
      contract: "rule-compare-1.0",
      expectedExitCode: 2,
      expectedOutcome: "error",
      expectedCommand: "rule compare",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertRuleCompareResult(
          parsed,
          res,
          { status: "incomplete", outcome: "error", exitCode: 2, errorCode: "RULE_NOT_APPROVED" },
          failures,
        );
      },
    },
    {
      id: "compare-error-invalid-args",
      group: "error-handling",
      description: "Reject compare missing --head-scenario with exit 2 and INVALID_ARGUMENTS without replay",
      command: COMPARE_INVALID_ARGS,
      fixture: "empty",
      template: "empty",
      contract: "compare-1.0",
      expectedExitCode: 2,
      expectedOutcome: "error",
      expectedCommand: "compare",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertCompareErrorResult(parsed, res, failures);
      },
    },
    {
      id: "compare-error-mixed-modes",
      group: "error-handling",
      description: "Reject mixing --base/--head and --base-scenario/--head-scenario with exit 2 and INVALID_ARGUMENTS",
      command: COMPARE_MIXED_MODES_ARGS,
      fixture: "empty",
      template: "empty",
      contract: "compare-1.0",
      expectedExitCode: 2,
      expectedOutcome: "error",
      expectedCommand: "compare",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertCompareErrorResult(parsed, res, failures);
      },
    },
    {
      id: "compare-error-conflicting-formats",
      group: "error-handling",
      description: "Reject conflicting --json and --markdown flags on compare with exit 2 and INVALID_ARGUMENTS",
      command: COMPARE_CONFLICTING_FORMATS_ARGS,
      fixture: "empty",
      template: "empty",
      contract: "compare-1.0",
      expectedExitCode: 2,
      expectedOutcome: "error",
      expectedCommand: "compare",
      zeroWrites: true,
      verify(parsed, res, failures) {
        assertCompareErrorResult(parsed, res, failures);
      },
    },
    {
      id: "check-staged-clean",
      group: "check",
      description: "Run offline staged Git index check on clean staged change",
      command: ["check", "--staged", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "check",
      zeroWrites: true,
      prepare(cwd, env) {
        writeFileSync(join(cwd, "src", "staged-clean.ts"), "export const stagedClean = true;\n", "utf8");
        runGit(["add", "src/staged-clean.ts"], cwd, env);
      },
      verify(parsed, _res, failures) {
        if (parsed.overallStatus !== "pass") failures.push(`Expected overallStatus "pass", got ${JSON.stringify(parsed.overallStatus)}.`);
        if (parsed.summary?.failed !== 0) failures.push("Expected 0 failed staged checks.");
      },
    },
    {
      id: "check-staged-finding",
      group: "check",
      description: "Block staged Git index check when a synthetic secret is staged (exit 1, redacted)",
      command: ["check", "--staged", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 1,
      expectedOutcome: "finding",
      expectedCommand: "check",
      zeroWrites: true,
      prepare(cwd, env) {
        writeFileSync(
          join(cwd, "src", "staged-secret.ts"),
          `export const leaked = "${SYNTHETIC_SECRETS.stagedHardcodedSecret}";\n`,
          "utf8",
        );
        runGit(["add", "src/staged-secret.ts"], cwd, env);
      },
      verify(parsed, res, failures) {
        if (parsed.overallStatus !== "fail") failures.push(`Expected overallStatus "fail", got ${JSON.stringify(parsed.overallStatus)}.`);
        if (!parsed.diagnostics?.some((d) => d.kind === "finding" && d.code === "SEC-02")) {
          failures.push("Expected a SEC-02 finding diagnostic on staged secret.");
        }
        assertSecretRedacted(res, SYNTHETIC_SECRETS.stagedHardcodedSecret, failures);
      },
    },
    {
      id: "hooks-run-clean",
      group: "hooks",
      description: "Run staged check via hooks run alias on clean staged change",
      command: ["hooks", "run", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-inited",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "hooks run",
      zeroWrites: true,
      prepare(cwd, env) {
        writeFileSync(join(cwd, "src", "hooks-run-clean.ts"), "export const hookRunOk = 1;\n", "utf8");
        runGit(["add", "src/hooks-run-clean.ts"], cwd, env);
      },
      verify(parsed, _res, failures) {
        if (parsed.overallStatus !== "pass") failures.push(`Expected overallStatus "pass", got ${JSON.stringify(parsed.overallStatus)}.`);
      },
    },
    {
      id: "check-stale-scanner-data",
      group: "check",
      description: "Block expired scanner metadata before invoking any external binary",
      command: ["check", "--json", "--scanner-db-age", "trivy:86400000:db.json"],
      fixture: "nextjs-supabase",
      template: "nextjs-fresh",
      contract: "agent-json-1.0",
      expectedExitCode: 2,
      expectedOutcome: "incomplete",
      expectedCommand: "check",
      zeroWrites: true,
      prepare(cwd) {
        writeFileSync(join(cwd, "luregate.config.json"), JSON.stringify({
          schemaVersion: "0.1.0", projectName: "db-age", secrets: { enabled: false },
          scanners: [{ tool: "trivy", required: true }],
        }));
        writeFileSync(join(cwd, "db.json"), JSON.stringify({ UpdatedAt: "2000-01-01T00:00:00Z" }));
      },
      verify(parsed, _res, failures) {
        if (parsed.findings?.length !== 1 || parsed.findings[0].ruleId !== "EXT-TRIVY-DB-STALE" ||
            parsed.summary?.passed !== 0 || !parsed.coverage?.some((c) => c.tool === "trivy" && c.status === "incomplete")) {
          failures.push("Expected only the stale database diagnostic and incomplete scanner coverage.");
        }
      },
    },
    {
      id: "check-offline-incomplete",
      group: "check",
      description: "Return incomplete verdict (exit 2, CFG-01) when configuration is missing",
      command: ["check", "--offline", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-fresh",
      contract: "agent-json-1.0",
      expectedExitCode: 2,
      expectedOutcome: "incomplete",
      expectedCommand: "check",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.overallStatus !== "incomplete") {
          failures.push(`Expected overallStatus "incomplete", got ${JSON.stringify(parsed.overallStatus)}.`);
        }
        if (!parsed.diagnostics?.some((d) => d.kind === "incomplete" && d.code === "CFG-01")) {
          failures.push("Expected CFG-01 incomplete diagnostic.");
        }
      },
    },
    {
      id: "cli-error-envelope",
      group: "error-handling",
      description: "Emit structured JSON error envelope on stdout (exit 2, empty stderr) for CLI usage error",
      command: ["init", "--table", "documents", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-fresh",
      contract: "agent-json-1.0",
      expectedExitCode: 2,
      expectedOutcome: "error",
      expectedCommand: "init",
      zeroWrites: true,
      verify(parsed, res, failures) {
        if (parsed.ok !== false) failures.push(`Expected ok: false, got ${JSON.stringify(parsed.ok)}.`);
        if (parsed.error?.code !== "CLI_INCOMPLETE_OWNERSHIP") {
          failures.push(`Expected CLI_INCOMPLETE_OWNERSHIP error code, got ${JSON.stringify(parsed.error?.code)}.`);
        }
        if (res.stderr.trim() !== "") {
          failures.push(`Expected empty stderr for JSON error envelope, got ${res.stderrBytes} bytes.`);
        }
      },
    },
    {
      id: "import-gitleaks-clean",
      group: "import",
      description: "Import a clean external gitleaks JSON report offline (CheckReport 0.1.0)",
      command: ["import", "--tool", "gitleaks", "--input", "gitleaks-clean.json", "--json"],
      fixture: "synthetic-report",
      template: "import-reports",
      contract: "check-report-0.1.0",
      expectedExitCode: 0,
      expectedOutcome: "pass",
      expectedCommand: "import",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.schemaVersion !== "0.1.0") {
          failures.push(`Expected CheckReport schemaVersion "0.1.0", got ${JSON.stringify(parsed.schemaVersion)}.`);
        }
        if (parsed.overallStatus !== "pass") {
          failures.push(`Expected overallStatus "pass", got ${JSON.stringify(parsed.overallStatus)}.`);
        }
      },
    },
    {
      id: "import-gitleaks-finding",
      group: "import",
      description: "Import a gitleaks JSON report with a synthetic finding (exit 1, redacted)",
      command: ["import", "--tool", "gitleaks", "--input", "gitleaks-finding.json", "--json"],
      fixture: "synthetic-report",
      template: "import-reports",
      contract: "check-report-0.1.0",
      expectedExitCode: 1,
      expectedOutcome: "fail",
      expectedCommand: "import",
      zeroWrites: true,
      verify(parsed, res, failures) {
        if (parsed.schemaVersion !== "0.1.0") {
          failures.push(`Expected CheckReport schemaVersion "0.1.0", got ${JSON.stringify(parsed.schemaVersion)}.`);
        }
        if (parsed.overallStatus !== "fail" || !(parsed.summary?.failed >= 1)) {
          failures.push(`Expected overallStatus "fail" with summary.failed >= 1, got ${JSON.stringify(parsed.overallStatus)}.`);
        }
        assertSecretRedacted(res, SYNTHETIC_SECRETS.importedGitleaksSecret, failures);
      },
    },
    {
      id: "hooks-uninstall-dry-run",
      group: "removal",
      description: "Preview clean removal of Luregate-managed hooks and guidance without writes",
      command: ["hooks", "uninstall", "--all", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-hooked",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "hooks uninstall",
      zeroWrites: true,
      verify(parsed, _res, failures) {
        if (parsed.mode !== "dry-run") failures.push(`Expected mode "dry-run", got ${JSON.stringify(parsed.mode)}.`);
        if (!(parsed.pendingChanges >= 1)) failures.push("Expected pendingChanges >= 1 in uninstall dry-run.");
      },
    },
    {
      id: "hooks-uninstall-apply",
      group: "removal",
      description: "Remove Luregate-managed hooks and guidance cleanly",
      command: ["hooks", "uninstall", "--all", "--apply", "--json"],
      fixture: "nextjs-supabase",
      template: "nextjs-hooked",
      contract: "agent-json-1.0",
      expectedExitCode: 0,
      expectedOutcome: "ok",
      expectedCommand: "hooks uninstall",
      zeroWrites: false,
      verify(parsed, _res, failures, cwd) {
        if (parsed.mode !== "applied") failures.push(`Expected mode "applied", got ${JSON.stringify(parsed.mode)}.`);
        if (existsSync(join(cwd, ".git", "hooks", "pre-commit"))) {
          failures.push("Expected .git/hooks/pre-commit to be removed by hooks uninstall --all --apply.");
        }
      },
    },
  ];
}

// ---------------------------------------------------------------------------
// Workspace template preparation and execution
// ---------------------------------------------------------------------------

function initGitRepo(dir, env) {
  runGit(["init", "-q", "-b", "main"], dir, env);
  runGit(["add", "-A"], dir, env);
  runGit(["commit", "-q", "-m", "initial fixture"], dir, env);
}

function prepareTemplates(workDir, fixturesDir, cliPath, env, neededTemplates) {
  const templatesDir = join(workDir, "templates");
  mkdirSync(templatesDir, { recursive: true });
  const paths = {};

  const needDecoyTemplates = Object.keys(DECOY_MANIFEST_TEMPLATES).filter((name) => neededTemplates.has(name));
  const needRuleApproved = neededTemplates.has("rule-approved");
  const needRuleDraft = needRuleApproved || neededTemplates.has("rule-draft");
  const needRelease = neededTemplates.has("release-report") ||
    neededTemplates.has("release-manifest") ||
    needDecoyTemplates.length > 0;
  const needNextjsFresh = needRelease ||
    needRuleDraft ||
    neededTemplates.has("nextjs-fresh") ||
    neededTemplates.has("nextjs-inited") ||
    neededTemplates.has("nextjs-hooked");
  const needNextjsInited = neededTemplates.has("nextjs-inited") || neededTemplates.has("nextjs-hooked");
  const needNextjsHooked = neededTemplates.has("nextjs-hooked");

  if (needNextjsFresh) {
    const src = join(fixturesDir, "nextjs-supabase");
    if (!existsSync(src)) throw new Error(`Required fixture not found: ${src}`);
    const dir = join(templatesDir, "nextjs-fresh");
    cpSync(src, dir, { recursive: true });
    initGitRepo(dir, env);
    paths["nextjs-fresh"] = dir;
  }

  if (needRelease) {
    const dir = join(templatesDir, "release-report");
    cpSync(paths["nextjs-fresh"], dir, { recursive: true });
    writeFileSync(join(dir, "luregate.config.json"), RELEASE_POLICY);
    const setup = { cwd: dir, env, timeoutMs: SETUP_TIMEOUT_MS };
    const check = runCli(cliPath, ["check", "--offline", "--json"], setup);
    if (check.status !== 0) throw new Error("Release fixture offline check failed.");
    writeFileSync(join(dir, "report.json"), check.stdout);
    paths["release-report"] = dir;
    if (neededTemplates.has("release-manifest")) {
      const manifestDir = join(templatesDir, "release-manifest");
      cpSync(dir, manifestDir, { recursive: true });
      const result = runCli(cliPath, [...ATTEST_ARGS, "--out", "manifest.json"], { ...setup, cwd: manifestDir });
      if (result.status !== 0) throw new Error("Release fixture attestation failed.");
      paths["release-manifest"] = manifestDir;
    }
    for (const templateName of needDecoyTemplates) {
      const decoyDir = join(templatesDir, templateName);
      cpSync(dir, decoyDir, { recursive: true });
      writeFileSync(
        join(decoyDir, "decoy.json"),
        `${JSON.stringify(makeSyntheticDecoy(DECOY_MANIFEST_TEMPLATES[templateName]), null, 2)}\n`,
        "utf8",
      );
      const result = runCli(cliPath, [...DECOY_ATTEST_ARGS, "--out", "manifest.json"], { ...setup, cwd: decoyDir });
      if (result.status !== 0) {
        throw new Error(
          `Release Decoy fixture attestation "${templateName}" failed (exit ${result.status}): ${result.stderr || result.stdout}`,
        );
      }
      paths[templateName] = decoyDir;
    }
  }

  if (needNextjsInited) {
    const dir = join(templatesDir, "nextjs-inited");
    cpSync(paths["nextjs-fresh"], dir, { recursive: true });
    const res = runCli(cliPath, ["init", "--apply", "--json"], { cwd: dir, env, timeoutMs: SETUP_TIMEOUT_MS });
    if (res.status !== 0) {
      throw new Error(`Template setup "init --apply" failed on nextjs-supabase (exit ${res.status}): ${res.stderr || res.stdout}`);
    }
    runGit(["add", "-A"], dir, env);
    runGit(["commit", "-q", "-m", "init luregate"], dir, env);
    paths["nextjs-inited"] = dir;
  }

  if (needNextjsHooked) {
    const dir = join(templatesDir, "nextjs-hooked");
    cpSync(paths["nextjs-inited"], dir, { recursive: true });
    const res = runCli(cliPath, ["hooks", "install", "--native", "--claude", "--cursor", "--apply", "--json"], {
      cwd: dir,
      env,
      timeoutMs: SETUP_TIMEOUT_MS,
    });
    if (res.status !== 0) {
      throw new Error(`Template setup "hooks install --apply" failed (exit ${res.status}): ${res.stderr || res.stdout}`);
    }
    // Ensure pre-commit hook executable bit survives copy.
    const preCommit = join(dir, ".git", "hooks", "pre-commit");
    if (existsSync(preCommit)) chmodSync(preCommit, 0o755);
    paths["nextjs-hooked"] = dir;
  }

  if (neededTemplates.has("go-inited")) {
    const src = join(fixturesDir, "go-service");
    if (!existsSync(src)) throw new Error(`Required fixture not found: ${src}`);
    const dir = join(templatesDir, "go-inited");
    cpSync(src, dir, { recursive: true });
    initGitRepo(dir, env);
    const res = runCli(cliPath, ["init", "--apply", "--json"], { cwd: dir, env, timeoutMs: SETUP_TIMEOUT_MS });
    if (res.status !== 0) {
      throw new Error(`Template setup "init --apply" failed on go-service (exit ${res.status}): ${res.stderr || res.stdout}`);
    }
    paths["go-inited"] = dir;
  }

  if (needRuleDraft) {
    const dir = join(templatesDir, "rule-draft");
    mkdirSync(dir, { recursive: true });
    const preview = runCli(
      cliPath,
      ["rule", "preview", "--root", paths["nextjs-fresh"], "--table", "documents", "--route", "/api/documents", "--json"],
      { cwd: dir, env, timeoutMs: SETUP_TIMEOUT_MS },
    );
    if (preview.status !== 0) {
      throw new Error(`Rule preview template setup failed (exit ${preview.status}): ${preview.stderr || preview.stdout}`);
    }
    const { rule } = JSON.parse(preview.stdout);
    const { records, identities, expectations } = JSON.parse(
      readFileSync(join(REPO_ROOT, "examples", "demo-invoices", "access-rule.json"), "utf8"),
    );
    Object.assign(rule, { records, identities, expectations });
    rule.api.allowedFields = ["id", "title"];
    rule.api.protectedFields = ["owner_id"];
    writeFileSync(join(dir, "draft.json"), JSON.stringify(rule), "utf8");
    paths["rule-draft"] = dir;

    if (needRuleApproved) {
      const approvedDir = join(templatesDir, "rule-approved");
      cpSync(dir, approvedDir, { recursive: true });
      const res = runCli(cliPath, RULE_CONFIRM_ARGS, { cwd: approvedDir, env, timeoutMs: SETUP_TIMEOUT_MS });
      if (res.status !== 0) {
        throw new Error(`Rule approved template setup failed (exit ${res.status}): ${res.stderr || res.stdout}`);
      }
      paths["rule-approved"] = approvedDir;
    }
  }

  if (neededTemplates.has("import-reports")) {
    const dir = join(templatesDir, "import-reports");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "gitleaks-clean.json"), "[]\n", "utf8");
    writeFileSync(
      join(dir, "gitleaks-finding.json"),
      `${JSON.stringify(
        [
          {
            RuleID: "github-pat",
            Description: "Synthetic GitHub token for agent matrix benchmark",
            File: "src/client.ts",
            StartLine: 7,
            Secret: SYNTHETIC_SECRETS.importedGitleaksSecret,
          },
        ],
        null,
        2,
      )}\n`,
      "utf8",
    );
    paths["import-reports"] = dir;
  }

  if (neededTemplates.has("rule-compare")) {
    const dir = join(templatesDir, "rule-compare");
    mkdirSync(dir, { recursive: true });
    const clean = makeSyntheticObservations();
    const leak = clean.map((obs) =>
      obs.identityId === "alice" && obs.layer === "api"
        ? { ...obs, rowIds: [RULE_COMPARE_ALICE_ROW, RULE_COMPARE_BOB_ROW], fields: ["id", "title", "owner_id"] }
        : obs,
    );
    const missingLayer = clean.filter((obs) => !(obs.identityId === "bob" && obs.layer === "api"));
    writeFileSync(join(dir, "approved.json"), `${JSON.stringify(makeSyntheticCompareRule(), null, 2)}\n`, "utf8");
    writeFileSync(
      join(dir, "draft.json"),
      `${JSON.stringify(makeSyntheticCompareRule({ status: "draft", approval: null, pendingConfirmations: ["owner"] }), null, 2)}\n`,
      "utf8",
    );
    writeFileSync(
      join(dir, "base-clean.json"),
      `${JSON.stringify(makeObservationBundle("rev-base", clean), null, 2)}\n`,
      "utf8",
    );
    writeFileSync(
      join(dir, "head-clean.json"),
      `${JSON.stringify(makeObservationBundle("rev-head", clean), null, 2)}\n`,
      "utf8",
    );
    writeFileSync(
      join(dir, "head-leak.json"),
      `${JSON.stringify(makeObservationBundle("rev-head", leak), null, 2)}\n`,
      "utf8",
    );
    writeFileSync(
      join(dir, "head-missing-layer.json"),
      `${JSON.stringify(makeObservationBundle("rev-head", missingLayer), null, 2)}\n`,
      "utf8",
    );
    paths["rule-compare"] = dir;
  }

  if (neededTemplates.has("empty")) {
    const dir = join(templatesDir, "empty");
    mkdirSync(dir, { recursive: true });
    paths["empty"] = dir;
  }

  return paths;
}

function measureWorkflow(workflow, { samples, timeoutMs, cliPath, env, templateDir, runsDir }) {
  const sampleRecords = [];
  const workflowFailures = [];

  for (let sampleIdx = 1; sampleIdx <= samples; sampleIdx += 1) {
    const sampleDir = join(runsDir, workflow.id, `sample-${sampleIdx}`);
    mkdirSync(dirname(sampleDir), { recursive: true });
    cpSync(templateDir, sampleDir, { recursive: true });

    if (typeof workflow.prepare === "function") {
      workflow.prepare(sampleDir, env);
    }

    const beforeTree = workflow.zeroWrites ? snapshotTree(sampleDir) : null;
    const res = runCli(cliPath, workflow.command, { cwd: sampleDir, env, timeoutMs });
    const failures = [];

    if (res.timedOut) {
      failures.push(`Timed out after ${timeoutMs} ms (possible interactive prompt or hang with closed stdin).`);
    }
    if (res.spawnError) {
      failures.push(`Spawn error: ${res.spawnError}`);
    }
    if (!res.timedOut && !res.spawnError && res.status !== workflow.expectedExitCode) {
      failures.push(`Expected exit code ${workflow.expectedExitCode}, got ${res.status} (signal: ${res.signal ?? "none"}).`);
    }

    if (workflow.zeroWrites && beforeTree) {
      const diff = diffTrees(beforeTree, snapshotTree(sampleDir));
      if (diff.added.length + diff.removed.length + diff.modified.length > 0) {
        failures.push(
          `Expected zero filesystem writes, but observed added=[${diff.added.join(", ")}] modified=[${diff.modified.join(", ")}] removed=[${diff.removed.join(", ")}].`,
        );
      }
    }

    let parsed = null;
    if (!res.timedOut && !res.spawnError) {
      try {
        parsed = JSON.parse(res.stdout);
      } catch (err) {
        failures.push(`Invalid JSON on stdout: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    if (parsed !== null && typeof parsed === "object") {
      if (workflow.contract === "agent-json-1.0") {
        assertAgentContract(
          parsed,
          {
            expectedCommand: workflow.expectedCommand,
            expectedOutcome: workflow.expectedOutcome,
            expectedExitCode: workflow.expectedExitCode,
          },
          failures,
        );
      }
      if (typeof workflow.verify === "function") {
        workflow.verify(parsed, res, failures, sampleDir);
      }
    } else if (!res.timedOut && !res.spawnError) {
      failures.push("Parsed JSON output was not an object.");
    }

    const observedOutcome =
      parsed && typeof parsed === "object"
        ? (parsed.outcome ?? parsed.overallStatus ?? null)
        : null;

    sampleRecords.push({
      sample: sampleIdx,
      elapsedMs: res.elapsedMs,
      stdoutBytes: res.stdoutBytes,
      stderrBytes: res.stderrBytes,
      totalOutputBytes: res.totalOutputBytes,
      exitCode: res.status,
      outcome: observedOutcome,
      ok: failures.length === 0,
      failures,
    });

    for (const msg of failures) {
      workflowFailures.push(`sample ${sampleIdx}: ${msg}`);
    }
  }

  const passedSamples = sampleRecords.filter((s) => s.ok).length;
  return {
    id: workflow.id,
    group: workflow.group,
    description: workflow.description,
    command: [...workflow.command],
    fixture: workflow.fixture,
    contract: workflow.contract,
    expected: {
      exitCode: workflow.expectedExitCode,
      outcome: workflow.expectedOutcome,
      zeroWrites: workflow.zeroWrites,
    },
    ok: workflowFailures.length === 0,
    samplesCount: sampleRecords.length,
    passedSamples,
    elapsedMs: computeStats(sampleRecords.map((s) => s.elapsedMs), { decimals: 1 }),
    outputBytes: {
      stdout: computeStats(sampleRecords.map((s) => s.stdoutBytes), { decimals: 0 }),
      stderr: computeStats(sampleRecords.map((s) => s.stderrBytes), { decimals: 0 }),
      total: computeStats(sampleRecords.map((s) => s.totalOutputBytes), { decimals: 0 }),
    },
    samples: sampleRecords,
    failures: workflowFailures,
  };
}

export function runAgentMatrixBenchmark(rawOptions = {}) {
  const options = {
    samples: 3,
    timeoutMs: 15_000,
    budgetMs: DEFAULT_BUDGETS.budgetMs,
    budgetBytes: DEFAULT_BUDGETS.budgetBytes,
    baseline: null,
    maxTimeRegressionPct: DEFAULT_REGRESSION_MARGINS.maxTimeRegressionPct,
    maxTimeRegressionMs: DEFAULT_REGRESSION_MARGINS.maxTimeRegressionMs,
    maxBytesRegressionPct: DEFAULT_REGRESSION_MARGINS.maxBytesRegressionPct,
    maxBytesRegressionBytes: DEFAULT_REGRESSION_MARGINS.maxBytesRegressionBytes,
    out: null,
    only: null,
    cliPath: DEFAULT_CLI_PATH,
    fixturesDir: DEFAULT_FIXTURES_DIR,
    workDir: tmpdir(),
    keep: false,
    ...rawOptions,
  };

  if (!existsSync(options.cliPath) || !statSync(options.cliPath).isFile()) {
    throw new Error(`Compiled CLI not found at "${options.cliPath}". Run "npm run build" first.`);
  }

  const allWorkflows = buildWorkflowMatrix();
  const knownIds = new Set(allWorkflows.map((wf) => wf.id));
  if (options.only) {
    for (const id of options.only) {
      if (!knownIds.has(id)) {
        throw new Error(`Unknown workflow ID "${id}". Known IDs: ${[...knownIds].join(", ")}`);
      }
    }
  }
  const selectedWorkflows = options.only
    ? allWorkflows.filter((wf) => options.only.includes(wf.id))
    : allWorkflows;

  let baselineReport = null;
  if (options.baseline !== null && options.baseline !== undefined) {
    if (typeof options.baseline !== "string" || options.baseline.trim() === "") {
      throw new Error("Invalid --baseline option: path must not be empty.");
    }
    baselineReport = loadBaselineReport(options.baseline);
    if (options.only) {
      const baselineIds = new Set(baselineReport.workflows.map((wf) => wf.id));
      const commonIds = selectedWorkflows.map((wf) => wf.id).filter((id) => baselineIds.has(id));
      if (commonIds.length === 0) {
        throw new Error(
          `Invalid baseline report: no common workflows between --only (${selectedWorkflows.map((wf) => wf.id).join(", ")}) and baseline (${[...baselineIds].join(", ")}).`,
        );
      }
    }
  }

  mkdirSync(options.workDir, { recursive: true });
  const runRoot = mkdtempSync(join(options.workDir, "luregate-agent-matrix-"));
  const homeDir = join(runRoot, "home");
  const runsDir = join(runRoot, "runs");
  mkdirSync(homeDir, { recursive: true });
  mkdirSync(runsDir, { recursive: true });

  const env = buildControlledEnv(homeDir);
  let workflowResults;

  try {
    const neededTemplates = new Set(selectedWorkflows.map((wf) => wf.template));
    const templates = prepareTemplates(runRoot, options.fixturesDir, options.cliPath, env, neededTemplates);

    workflowResults = selectedWorkflows.map((workflow) =>
      measureWorkflow(workflow, {
        samples: options.samples,
        timeoutMs: options.timeoutMs,
        cliPath: options.cliPath,
        env,
        templateDir: templates[workflow.template],
        runsDir,
      }),
    );
  } finally {
    if (!options.keep) {
      rmSync(runRoot, { recursive: true, force: true });
    }
  }

  const budgets = evaluateBudgets(workflowResults, {
    budgetMs: options.budgetMs,
    budgetBytes: options.budgetBytes,
  });

  const baselineComparison = baselineReport
    ? compareBaseline(workflowResults, baselineReport, {
        maxTimeRegressionPct: options.maxTimeRegressionPct,
        maxTimeRegressionMs: options.maxTimeRegressionMs,
        maxBytesRegressionPct: options.maxBytesRegressionPct,
        maxBytesRegressionBytes: options.maxBytesRegressionBytes,
        onlyFilter: options.only,
      })
    : null;

  const passedWorkflows = workflowResults.filter((wf) => wf.ok).length;
  const allSampleTimes = workflowResults.flatMap((wf) => wf.samples.map((s) => s.elapsedMs));
  const totalRuns = workflowResults.reduce((sum, wf) => sum + wf.samplesCount, 0);
  const passedRuns = workflowResults.reduce((sum, wf) => sum + wf.passedSamples, 0);

  const ok =
    passedWorkflows === workflowResults.length &&
    budgets.ok &&
    (baselineComparison === null || baselineComparison.ok);

  const cpuInfo = cpus();
  const rawReport = {
    schemaVersion: "1.0",
    generatedAt: new Date().toISOString(),
    ok,
    exitCode: ok ? 0 : 1,
    source: describeSource(),
    versions: {
      cli: readPackageVersion("packages/cli/package.json"),
      core: readPackageVersion("packages/core/package.json"),
      node: process.version,
      platform: platform(),
      release: release(),
      arch: arch(),
    },
    environment: {
      ci: true,
      noColor: true,
      stdin: "closed",
      cpuCount: cpuInfo.length,
      cpuModel: cpuInfo[0]?.model ?? null,
      totalMemoryMb: Math.round(totalmem() / (1024 * 1024)),
      fileSystem: describeFileSystem(options.workDir),
    },
    config: {
      samples: options.samples,
      timeoutMs: options.timeoutMs,
      budgetMs: options.budgetMs,
      budgetBytes: options.budgetBytes,
      only: options.only,
      baselineFile: options.baseline ? basename(options.baseline) : null,
      regressionMargins: {
        maxTimeRegressionPct: options.maxTimeRegressionPct,
        maxTimeRegressionMs: options.maxTimeRegressionMs,
        maxBytesRegressionPct: options.maxBytesRegressionPct,
        maxBytesRegressionBytes: options.maxBytesRegressionBytes,
      },
    },
    coverage: {
      totalWorkflows: workflowResults.length,
      passedWorkflows,
      failedWorkflows: workflowResults.length - passedWorkflows,
      coveragePct: workflowResults.length > 0 ? roundNumber((passedWorkflows / workflowResults.length) * 100, 1) : 0,
      commandFamilies: [...new Set(workflowResults.map((wf) => wf.command[0]))].sort(),
      agentStatesCovered: [
        ...new Set(
          workflowResults
            .filter((wf) => wf.contract === "agent-json-1.0")
            .map((wf) => wf.expected.outcome),
        ),
      ].sort(),
      exitCodesCovered: [...new Set(workflowResults.map((wf) => wf.expected.exitCode))].sort((a, b) => a - b),
    },
    summary: {
      totalRuns,
      passedRuns,
      failedRuns: totalRuns - passedRuns,
      overallElapsedMs: computeStats(allSampleTimes, { decimals: 1 }),
      maxStdoutBytes: Math.max(0, ...workflowResults.map((wf) => wf.outputBytes.stdout?.max ?? 0)),
      maxStderrBytes: Math.max(0, ...workflowResults.map((wf) => wf.outputBytes.stderr?.max ?? 0)),
      maxTotalOutputBytes: Math.max(0, ...workflowResults.map((wf) => wf.outputBytes.total?.max ?? 0)),
    },
    workflows: workflowResults,
    budgets,
    baselineComparison,
  };

  const sanitizedReport = sanitizePaths(rawReport, {
    extraRoots: [
      { path: runRoot, token: "<work>" },
      { path: options.workDir, token: "<tmp>" },
      { path: options.fixturesDir, token: "<fixtures>" },
      { path: dirname(options.cliPath), token: "<cli-dist>" },
    ],
  });

  if (options.out) {
    mkdirSync(dirname(options.out), { recursive: true });
    writeFileSync(options.out, `${JSON.stringify(sanitizedReport, null, 2)}\n`, "utf8");
  }

  return sanitizedReport;
}

export function formatSummaryTable(report) {
  const lines = [];
  lines.push(
    `Luregate Agent Workflow Matrix (stdin closed, CI=1, NO_COLOR=1) · CLI v${report.versions.cli ?? "unknown"} · Node ${report.versions.node} · ${report.versions.platform}/${report.versions.arch} · samples=${report.config.samples}`,
  );
  lines.push("");
  lines.push(
    `${"Workflow".padEnd(28)} ${"Status".padEnd(6)} ${"Exit".padEnd(4)} ${"Median ms".padStart(10)} ${"p95 ms".padStart(9)} ${"Out B".padStart(8)} ${"Err B".padStart(6)}`,
  );
  lines.push("-".repeat(78));

  for (const wf of report.workflows) {
    const medianStr = typeof wf.elapsedMs?.median === "number" ? wf.elapsedMs.median.toFixed(1) : "-";
    const p95Str = typeof wf.elapsedMs?.p95 === "number" ? wf.elapsedMs.p95.toFixed(1) : "-";
    lines.push(
      `${wf.id.padEnd(28)} ${(wf.ok ? "PASS" : "FAIL").padEnd(6)} ${String(wf.expected.exitCode).padEnd(4)} ${medianStr.padStart(10)} ${p95Str.padStart(9)} ${String(wf.outputBytes.stdout?.max ?? "-").padStart(8)} ${String(wf.outputBytes.stderr?.max ?? "-").padStart(6)}`,
    );
    for (const err of wf.failures) {
      lines.push(`    ! ${err}`);
    }
  }

  lines.push("");
  lines.push(
    `Coverage: ${report.coverage.passedWorkflows}/${report.coverage.totalWorkflows} (${report.coverage.coveragePct}%) · Budgets: p95 <= ${report.budgets.budgetMs} ms, output <= ${report.budgets.budgetBytes} B (${report.budgets.ok ? "PASS" : "FAIL"})`,
  );

  if (!report.budgets.ok) {
    for (const v of report.budgets.violations) {
      lines.push(`  [BUDGET] ${v.workflowId}: ${v.reason}`);
    }
  }

  if (report.baselineComparison) {
    lines.push(
      `Baseline comparison (${report.config.baselineFile ?? "baseline"}): ${report.baselineComparison.comparedWorkflows} compared (${report.baselineComparison.ok ? "PASS" : "REGRESSION"})`,
    );
    for (const reg of report.baselineComparison.regressions) {
      lines.push(`  [REGRESSION] ${reg.workflowId}: ${reg.reason}`);
    }
  }

  lines.push(`Overall verdict: ${report.ok ? "PASS" : "FAIL"} (exit ${report.exitCode})`);
  return lines.join("\n");
}

export function main(argv = process.argv.slice(2)) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}\n\n${USAGE}`);
    return 2;
  }

  if (options.help) {
    console.log(USAGE);
    return 0;
  }

  try {
    const report = runAgentMatrixBenchmark(options);
    if (options.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatSummaryTable(report));
      if (options.out) {
        console.log(`Sanitized JSON written to ${relative(process.cwd(), options.out) || options.out}`);
      }
    }
    return report.exitCode;
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === SCRIPT_PATH) {
  process.exitCode = main(process.argv.slice(2));
}
