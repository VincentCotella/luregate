import { existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  evaluateAccess,
  styleAnsi,
  type AccessObservation,
  type AccessVerdictReport,
  type AccessVerdictStatus,
} from "@luregate/core";
import { hasJsonFlag, redactCliText } from "./agent-json.js";

export const VERIFY_DEMO_NAME = "invoices" as const;

export const VERIFY_DEMO_SCENARIOS = Object.freeze([
  "correct",
  "api-leak",
  "database-leak",
  "missing-owner",
  "unexpected-field",
  "deny-all",
] as const);

export type VerifyDemoScenario = (typeof VERIFY_DEMO_SCENARIOS)[number];

type VerifyOutcome = "ok" | "finding" | "incomplete" | "error";

interface ScenarioSpec {
  dbRevision: string;
  apiScenario: string;
}

const SCENARIO_SPECS: Record<VerifyDemoScenario, ScenarioSpec> = Object.freeze({
  correct: { dbRevision: "03-fixed-rls", apiScenario: "correct" },
  "api-leak": { dbRevision: "03-fixed-rls", apiScenario: "api-leak" },
  "database-leak": { dbRevision: "01-broken-rls", apiScenario: "correct" },
  "missing-owner": { dbRevision: "03-fixed-rls", apiScenario: "missing-owner" },
  "unexpected-field": { dbRevision: "03-fixed-rls", apiScenario: "unexpected-field" },
  "deny-all": { dbRevision: "03-fixed-rls", apiScenario: "deny-all" },
});

const VERIFY_ACTOR_IDS = Object.freeze(["alice", "bob", "visitor"] as const);

const DEFAULT_DEMO_DIR = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "../../../examples/demo-invoices",
);

const DEMO_REQUIRED_FILES = Object.freeze([
  "access-rule.json",
  "read-postgres.mjs",
  "read-api.mjs",
] as const);

const SAFE_ERROR_MESSAGES: Record<string, string> = Object.freeze({
  MISSING_PREREQUISITES:
    "PostgreSQL binaries (initdb, pg_ctl, psql) are unavailable. Set PG_BIN_DIR to a local PostgreSQL bin directory and retry.",
  INVALID_ROLE: "Disposable PostgreSQL roles failed privilege verification.",
  MISSING_SEED: "Synthetic invoice seed verification failed.",
  INVALID_SESSION: "Synthetic session identity verification failed.",
  QUERY_FAILED: "Synthetic invoice database query failed.",
  CLUSTER_ERROR: "Disposable local PostgreSQL cluster failed to run.",
  CLEANUP_ERROR: "Disposable local PostgreSQL cluster cleanup failed.",
  DATABASE_CLOSED: "Disposable PostgreSQL database closed before verification finished.",
  INVALID_REVISION: "Requested demo revision is unavailable.",
  INVALID_ACTOR: "Requested synthetic actor is invalid.",
  INVALID_SCENARIO: "Requested demo API scenario is invalid.",
  INVALID_READER: "Demo API reader adapter is invalid.",
  SERVER_ERROR: "Disposable loopback API server failed to start.",
  API_ERROR: "Loopback invoice API observation failed.",
  DEMO_NOT_AVAILABLE:
    "The bundled invoices demo is only available from a trusted local checkout of Luregate (examples/demo-invoices is missing).",
  RULE_LOAD_FAILED:
    "Failed to load or parse examples/demo-invoices/access-rule.json.",
});

const FALLBACK_ERROR_CODE = "VERIFY_FAILED";
const FALLBACK_ERROR_MESSAGE =
  "Local invoice demo verification could not complete.";

export interface InvoiceRowLike {
  id: string;
}

export type InvoiceReadFn = (actorId: string) => InvoiceRowLike[];

export interface DemoInvoiceAdapters {
  rule: unknown;
  withInvoiceDatabase: <T>(
    revision: string,
    callback: (ctx: { revision: string; read: InvoiceReadFn }) => Promise<T> | T,
  ) => Promise<T>;
  observeInvoiceApi: (
    read: InvoiceReadFn,
    scenario: string,
  ) => Promise<AccessObservation[]>;
}

export interface ParsedVerifyArgs {
  demo: typeof VERIFY_DEMO_NAME;
  scenario: VerifyDemoScenario;
  json: boolean;
}

export type ParseVerifyArgsResult =
  | { ok: true; value: ParsedVerifyArgs }
  | { ok: false; error: string; json: boolean };

export interface VerifyDemoJsonReport {
  contractVersion: "1.0";
  command: "verify";
  demo: typeof VERIFY_DEMO_NAME;
  scenario: VerifyDemoScenario | null;
  revision: string | null;
  apiScenario: string | null;
  outcome: VerifyOutcome;
  exitCode: 0 | 1 | 2;
  status: AccessVerdictStatus;
  trustBoundary: "trusted-local-checkout";
  replayCommand: string;
  staticAnalysis: {
    status: "not-run";
    reason: "STATIC_ANALYSIS_NOT_EXECUTED";
  };
  layers: {
    staticAnalysis: "not-run";
    database: AccessVerdictStatus;
    api: AccessVerdictStatus;
  };
  verdict: AccessVerdictReport | null;
  error?: {
    code: string;
    message: string;
  };
  guarantees: {
    localOnly: true;
    rawPayloadsIncluded: false;
    tokensIncluded: false;
    rawErrorsIncluded: false;
  };
}

export interface RunVerifyCommandDeps {
  demoDir?: string;
  loadAdapters?: (demoDir: string) => Promise<DemoInvoiceAdapters>;
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
}

function replayCommandFor(scenario: VerifyDemoScenario): string {
  return `luregate verify --demo ${VERIFY_DEMO_NAME} --scenario ${scenario}`;
}

function splitFlagAndValue(arg: string): { flag: string; inlineValue?: string } {
  const eqIndex = arg.indexOf("=");
  if (eqIndex === -1) return { flag: arg };
  return {
    flag: arg.slice(0, eqIndex),
    inlineValue: arg.slice(eqIndex + 1),
  };
}

export function isVerifyDemoScenario(value: string): value is VerifyDemoScenario {
  return (VERIFY_DEMO_SCENARIOS as readonly string[]).includes(value);
}

/**
 * Strictly parse arguments for `luregate verify --demo invoices [--scenario <name>] [--json]`.
 * Rejects unknown flags, positional arguments, and any external target or path inputs.
 */
export function parseVerifyArgs(args: string[]): ParseVerifyArgsResult {
  const json = hasJsonFlag(args);
  let demo: string | undefined;
  let scenarioRaw: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--") {
      if (i + 1 < args.length) {
        return { ok: false, error: "Unexpected positional argument.", json };
      }
      break;
    }
    if (arg === "--json") continue;

    const { flag, inlineValue } = splitFlagAndValue(arg);
    if (flag === "--demo") {
      if (demo !== undefined) {
        return { ok: false, error: "Duplicate --demo option.", json };
      }
      const value = inlineValue ?? args[++i];
      if (!value || value.startsWith("-")) {
        return { ok: false, error: "Missing value for --demo.", json };
      }
      demo = value;
      continue;
    }

    if (flag === "--scenario") {
      if (scenarioRaw !== undefined) {
        return { ok: false, error: "Duplicate --scenario option.", json };
      }
      const value = inlineValue ?? args[++i];
      if (!value || value.startsWith("-")) {
        return { ok: false, error: "Missing value for --scenario.", json };
      }
      scenarioRaw = value;
      continue;
    }

    if (arg.startsWith("-")) {
      return {
        ok: false,
        error: `Unknown option "${redactCliText(flag)}". Usage: luregate verify --demo invoices [--scenario <name>] [--json]`,
        json,
      };
    }

    return {
      ok: false,
      error: `Unexpected positional argument. Usage: luregate verify --demo invoices [--scenario <name>] [--json]`,
      json,
    };
  }

  if (demo !== VERIFY_DEMO_NAME) {
    return {
      ok: false,
      error: `Missing or unsupported --demo value. Expected "--demo ${VERIFY_DEMO_NAME}".`,
      json,
    };
  }

  const scenario: VerifyDemoScenario =
    scenarioRaw === undefined ? "correct" : isVerifyDemoScenario(scenarioRaw) ? scenarioRaw : ("" as VerifyDemoScenario);

  if (!scenario) {
    return {
      ok: false,
      error: `Invalid --scenario value. Expected one of: ${VERIFY_DEMO_SCENARIOS.join(", ")}.`,
      json,
    };
  }

  return { ok: true, value: { demo: VERIFY_DEMO_NAME, scenario, json } };
}

class SafeVerifyError extends Error {
  readonly code: string;

  constructor(code: string) {
    super(SAFE_ERROR_MESSAGES[code] ?? FALLBACK_ERROR_MESSAGE);
    this.name = "SafeVerifyError";
    this.code = code;
  }
}

export function classifySafeError(
  error: unknown,
  fallback: { code: string; message: string } = {
    code: FALLBACK_ERROR_CODE,
    message: FALLBACK_ERROR_MESSAGE,
  },
): { code: string; message: string } {
  const candidate =
    error && typeof error === "object" && "code" in error && typeof (error as { code?: unknown }).code === "string"
      ? (error as { code: string }).code
      : "";
  if (candidate && Object.hasOwn(SAFE_ERROR_MESSAGES, candidate)) {
    return { code: candidate, message: SAFE_ERROR_MESSAGES[candidate]! };
  }
  return fallback;
}

function resolveTrustedDemoFiles(demoDir: string): {
  rulePath: string;
  postgresModulePath: string;
  apiModulePath: string;
} {
  if (!existsSync(demoDir)) {
    throw new SafeVerifyError("DEMO_NOT_AVAILABLE");
  }

  let realDemoDir: string;
  try {
    realDemoDir = realpathSync(demoDir);
  } catch {
    throw new SafeVerifyError("DEMO_NOT_AVAILABLE");
  }

  const resolved: Record<string, string> = {};
  for (const name of DEMO_REQUIRED_FILES) {
    const candidate = join(demoDir, name);
    if (!existsSync(candidate)) {
      throw new SafeVerifyError("DEMO_NOT_AVAILABLE");
    }
    let realFile: string;
    try {
      realFile = realpathSync(candidate);
    } catch {
      throw new SafeVerifyError("DEMO_NOT_AVAILABLE");
    }
    if (realFile !== realDemoDir && !realFile.startsWith(`${realDemoDir}${sep}`)) {
      throw new SafeVerifyError("DEMO_NOT_AVAILABLE");
    }
    resolved[name] = realFile;
  }

  return {
    rulePath: resolved["access-rule.json"]!,
    postgresModulePath: resolved["read-postgres.mjs"]!,
    apiModulePath: resolved["read-api.mjs"]!,
  };
}

export async function loadTrustedDemoAdapters(demoDir = DEFAULT_DEMO_DIR): Promise<DemoInvoiceAdapters> {
  const files = resolveTrustedDemoFiles(demoDir);

  let rule: unknown;
  try {
    rule = JSON.parse(readFileSync(files.rulePath, "utf8"));
  } catch {
    throw new SafeVerifyError("RULE_LOAD_FAILED");
  }

  const pgMod = (await import(pathToFileURL(files.postgresModulePath).href)) as {
    withInvoiceDatabase?: DemoInvoiceAdapters["withInvoiceDatabase"];
  };
  const apiMod = (await import(pathToFileURL(files.apiModulePath).href)) as {
    observeInvoiceApi?: DemoInvoiceAdapters["observeInvoiceApi"];
  };

  if (typeof pgMod.withInvoiceDatabase !== "function" || typeof apiMod.observeInvoiceApi !== "function") {
    throw new SafeVerifyError("DEMO_NOT_AVAILABLE");
  }

  return {
    rule,
    withInvoiceDatabase: pgMod.withInvoiceDatabase,
    observeInvoiceApi: apiMod.observeInvoiceApi,
  };
}

/** Each invocation owns a fresh database and loopback server, including repeated scenarios. */
export async function observeInvoiceScenario(
  adapters: DemoInvoiceAdapters,
  scenario: VerifyDemoScenario,
): Promise<AccessObservation[]> {
  const spec = SCENARIO_SPECS[scenario];
  return adapters.withInvoiceDatabase(spec.dbRevision, async ({ read }) => {
    const dbObservations: AccessObservation[] = [];
    for (const identityId of VERIFY_ACTOR_IDS) {
      const rows = read(identityId);
      const rowIds = [...new Set(rows.map((row) => row.id))].sort();
      dbObservations.push({
        identityId,
        layer: "database",
        status: "observed",
        rowIds,
      });
    }
    const apiObservations = await adapters.observeInvoiceApi(read, spec.apiScenario);
    return [...dbObservations, ...apiObservations];
  });
}

function buildErrorReport(
  scenario: VerifyDemoScenario | null,
  outcome: "incomplete" | "error",
  code: string,
  message: string,
): VerifyDemoJsonReport {
  const spec = scenario ? SCENARIO_SPECS[scenario] : null;
  return {
    contractVersion: "1.0",
    command: "verify",
    demo: VERIFY_DEMO_NAME,
    scenario,
    revision: spec ? spec.dbRevision : null,
    apiScenario: spec ? spec.apiScenario : null,
    outcome,
    exitCode: 2,
    status: "incomplete",
    trustBoundary: "trusted-local-checkout",
    replayCommand: scenario
      ? replayCommandFor(scenario)
      : `luregate verify --demo ${VERIFY_DEMO_NAME}`,
    staticAnalysis: {
      status: "not-run",
      reason: "STATIC_ANALYSIS_NOT_EXECUTED",
    },
    layers: {
      staticAnalysis: "not-run",
      database: "incomplete",
      api: "incomplete",
    },
    verdict: null,
    error: { code, message },
    guarantees: {
      localOnly: true,
      rawPayloadsIncluded: false,
      tokensIncluded: false,
      rawErrorsIncluded: false,
    },
  };
}

function statusLabel(status: AccessVerdictStatus | "not-run"): string {
  if (status === "pass") return styleAnsi("PASS", "ok");
  if (status === "fail") return styleAnsi("FAIL", "fail");
  if (status === "not-run") return styleAnsi("NOT RUN", "muted");
  return styleAnsi("INCOMPLETE", "lure");
}

function formatVerifyTextReport(report: VerifyDemoJsonReport): string {
  const lines: string[] = [
    `${styleAnsi("LUREGATE", "brand")} verify · demo=${report.demo} · scenario=${report.scenario} · db=${report.revision} · api=${report.apiScenario}`,
    `Verdict         : ${statusLabel(report.status)} (exit ${report.exitCode})`,
    `Static analysis : ${statusLabel(report.layers.staticAnalysis)} (not executed by this command)`,
    `Database layer  : ${statusLabel(report.layers.database)}`,
    `API layer       : ${statusLabel(report.layers.api)}`,
  ];

  if (report.verdict) {
    lines.push("");
    for (const identity of report.verdict.identities) {
      const db = identity.database;
      const dbNotes: string[] = [];
      if (db.gainedRowIds.length > 0) dbNotes.push(`+${db.gainedRowIds.length} unexpected`);
      if (db.missingRowIds.length > 0) dbNotes.push(`-${db.missingRowIds.length} missing`);
      if (db.reason) dbNotes.push(`reason=${db.reason}`);
      const dbRows = db.observedRowIds === null ? "n/a" : `[${db.observedRowIds.join(", ")}]`;
      lines.push(
        `  ${identity.identityId.padEnd(7)} database ${statusLabel(db.status)} rows=${dbRows}${dbNotes.length ? ` (${dbNotes.join(", ")})` : ""}`,
      );

      const api = identity.api;
      const apiNotes: string[] = [];
      if (api.statusMismatch) apiNotes.push(`status mismatch`);
      if (api.gainedRowIds.length > 0) apiNotes.push(`+${api.gainedRowIds.length} unexpected`);
      if (api.missingRowIds.length > 0) apiNotes.push(`-${api.missingRowIds.length} missing`);
      if (api.forbiddenFields.length > 0) apiNotes.push(`forbidden=${api.forbiddenFields.join(",")}`);
      if (api.unexpectedFields.length > 0) apiNotes.push(`unexpected=${api.unexpectedFields.join(",")}`);
      if (api.reason) apiNotes.push(`reason=${api.reason}`);
      const apiStatus =
        api.observedHttpStatus === undefined
          ? `http=n/a(exp=${api.expectedHttpStatus ?? "n/a"})`
          : `http=${api.observedHttpStatus}(exp=${api.expectedHttpStatus ?? "n/a"})`;
      const apiRows = api.observedRowIds === null ? "n/a" : `[${api.observedRowIds.join(", ")}]`;
      lines.push(
        `  ${identity.identityId.padEnd(7)} api      ${statusLabel(api.status)} ${apiStatus} rows=${apiRows}${apiNotes.length ? ` (${apiNotes.join(", ")})` : ""}`,
      );
    }
    if (report.verdict.summary.blanketDenialDetected) {
      lines.push("");
      lines.push("  Blanket denial detected: all authenticated owner reads returned empty lists.");
    }
  } else if (report.error) {
    lines.push("");
    lines.push(`Reason          : ${report.error.code}`);
    lines.push(`Detail          : ${report.error.message}`);
  }

  lines.push("");
  lines.push(`Replay          : ${report.replayCommand}`);
  lines.push("Scope           : trusted local checkout only; synthetic data; no payloads, tokens, or raw errors.");
  return lines.join("\n");
}

/**
 * Run `luregate verify --demo invoices` non-interactively against the bundled local checkout.
 * Never loads code from `process.cwd()`, never accepts external targets, and never prints
 * invoice payloads, bearer tokens, or raw subprocess errors.
 */
export async function runVerifyCommand(
  args: string[],
  deps: RunVerifyCommandDeps = {},
): Promise<number> {
  const writeStdout = deps.writeStdout ?? ((line: string) => console.log(line));
  const writeStderr = deps.writeStderr ?? ((line: string) => console.error(line));
  const parsed = parseVerifyArgs(args);

  if (!parsed.ok) {
    if (parsed.json) {
      const errReport = buildErrorReport(null, "error", "INVALID_ARGUMENTS", parsed.error);
      writeStdout(JSON.stringify(errReport, null, 2));
    } else {
      writeStderr(`luregate verify: ${parsed.error}`);
    }
    return 2;
  }

  const { scenario, json } = parsed.value;
  const spec = SCENARIO_SPECS[scenario];
  const demoDir = deps.demoDir ?? DEFAULT_DEMO_DIR;
  const loadAdapters = deps.loadAdapters ?? loadTrustedDemoAdapters;

  let report: VerifyDemoJsonReport;
  try {
    const adapters = await loadAdapters(demoDir);
    const observations = await observeInvoiceScenario(adapters, scenario);
    const verdict = evaluateAccess(adapters.rule, observations);
    const outcome: VerifyOutcome =
      verdict.status === "pass" ? "ok" : verdict.status === "fail" ? "finding" : "incomplete";
    const exitCode: 0 | 1 | 2 =
      verdict.status === "pass" ? 0 : verdict.status === "fail" ? 1 : 2;

    report = {
      contractVersion: "1.0",
      command: "verify",
      demo: VERIFY_DEMO_NAME,
      scenario,
      revision: spec.dbRevision,
      apiScenario: spec.apiScenario,
      outcome,
      exitCode,
      status: verdict.status,
      trustBoundary: "trusted-local-checkout",
      replayCommand: replayCommandFor(scenario),
      staticAnalysis: {
        status: "not-run",
        reason: "STATIC_ANALYSIS_NOT_EXECUTED",
      },
      layers: {
        staticAnalysis: "not-run",
        database: verdict.layers.database,
        api: verdict.layers.api,
      },
      verdict,
      guarantees: {
        localOnly: true,
        rawPayloadsIncluded: false,
        tokensIncluded: false,
        rawErrorsIncluded: false,
      },
    };
  } catch (error) {
    const safe = classifySafeError(error);
    report = buildErrorReport(scenario, "incomplete", safe.code, safe.message);
  }

  if (json) {
    writeStdout(JSON.stringify(report, null, 2));
  } else {
    writeStdout(formatVerifyTextReport(report));
  }
  return report.exitCode;
}
