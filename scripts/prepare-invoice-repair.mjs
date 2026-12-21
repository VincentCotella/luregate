#!/usr/bin/env node
// Prepares and replays a disposable synthetic invoice repair exercise from a trusted checkout.
// Verifies protected files against the checkout before loading any module from the exercise.
// Only run locally reviewed, trusted select.mjs code; never execute arbitrary PR code here.
import { createHash, timingSafeEqual } from "node:crypto";
import {
  chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync,
  readdirSync, readFileSync, realpathSync, rmSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const CHECKOUT_DEMO_DIR = join(REPO_ROOT, "examples", "demo-invoices");
const CLI_VERIFY_PATH = join(REPO_ROOT, "packages", "cli", "dist", "verify.js");
const CORE_INDEX_PATH = join(REPO_ROOT, "packages", "core", "dist", "index.js");

const IMPORT_ANCHOR = 'import { INVOICE_ACTORS, InvoiceDatabaseError } from "./read-postgres.mjs";';
const INJECTED_IMPORT = 'import { listInvoices } from "../select.mjs";';
const HANDLER_ANCHOR = "async function handleInvoiceScenario(read, scenario, session) {";
const INJECTED_HANDLER_LINE = '  if (scenario === "correct") return listInvoices(read, session);';

export const INITIAL_SELECT_SOURCE =
  'export async function listInvoices(read, session) {const rows=await read("alice"); return rows.map(({id, reference, amount_cents})=>({id, reference, amount_cents}));}\n';

const SAFE_CODES = new Set([
  "INVALID_ARGUMENTS", "BUILD_MISSING", "CHECKOUT_INVALID", "INJECTION_ANCHOR_MISSING",
  "EXERCISE_INVALID", "SELECT_FILE_MISSING", "PROTECTED_FILE_MISSING", "PROTECTED_FILE_MODIFIED",
  "UNEXPECTED_FILE", "SYMLINK_FORBIDDEN", "UNSUPPORTED_FILE_TYPE", "RULE_LOAD_FAILED",
  "DEMO_NOT_AVAILABLE", "MISSING_PREREQUISITES", "INVALID_ROLE", "MISSING_SEED",
  "INVALID_SESSION", "QUERY_FAILED", "CLUSTER_ERROR", "CLEANUP_ERROR", "DATABASE_CLOSED",
  "INVALID_REVISION", "INVALID_ACTOR", "INVALID_SCENARIO", "INVALID_READER",
  "SERVER_ERROR", "API_ERROR", "VERIFY_FAILED",
]);

const GUARANTEES = Object.freeze({
  localOnly: true, rawPayloadsIncluded: false, tokensIncluded: false, rawErrorsIncluded: false,
});

const LIMITS = Object.freeze([
  "Executes locally reviewed select.mjs only; never run arbitrary PR code in this harness.",
  "Verifies protected demo files against the trusted local checkout, not external sources.",
  "Outputs codes, HTTP statuses, field names, and synthetic IDs only.",
]);

export const USAGE = `Usage:
  node scripts/prepare-invoice-repair.mjs prepare [--json]
  node scripts/prepare-invoice-repair.mjs replay --dir <exercise-dir> [--json]
  node scripts/prepare-invoice-repair.mjs --help

Exit codes:
  0  prepare succeeded, or replay integrity passed and access verdict is "pass"
  1  replay integrity passed and access verdict is "fail"
  2  invalid arguments, integrity failure, incomplete verdict, or prerequisite error`;

export class RepairError extends Error {
  constructor(code) {
    const safe = SAFE_CODES.has(code) ? code : "VERIFY_FAILED";
    super(safe);
    this.name = "RepairError";
    this.code = safe;
  }
}

const sha256 = (buf) => createHash("sha256").update(buf).digest();
const safeCode = (err) => (err && typeof err.code === "string" && SAFE_CODES.has(err.code) ? err.code : "VERIFY_FAILED");

export function injectReadApi(source) {
  const imp = source.split(IMPORT_ANCHOR);
  if (imp.length !== 2) throw new RepairError("INJECTION_ANCHOR_MISSING");
  const withImport = `${imp[0]}${IMPORT_ANCHOR}\n${INJECTED_IMPORT}${imp[1]}`;
  const fn = withImport.split(HANDLER_ANCHOR);
  if (fn.length !== 2) throw new RepairError("INJECTION_ANCHOR_MISSING");
  return `${fn[0]}${HANDLER_ANCHOR}\n${INJECTED_HANDLER_LINE}${fn[1]}`;
}

function scanTree(rootDir, { rootCode, specialCode }) {
  let rootStat;
  try { rootStat = lstatSync(rootDir); } catch { throw new RepairError(rootCode); }
  if (rootStat.isSymbolicLink()) throw new RepairError(rootCode === "CHECKOUT_INVALID" ? rootCode : "SYMLINK_FORBIDDEN");
  if (!rootStat.isDirectory()) throw new RepairError(rootCode);

  const dirs = new Set();
  const files = new Map();
  function walk(absDir, relPrefix) {
    for (const entry of readdirSync(absDir).sort()) {
      const abs = join(absDir, entry);
      const rel = relPrefix ? `${relPrefix}/${entry}` : entry;
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) throw new RepairError(specialCode === "CHECKOUT_INVALID" ? "CHECKOUT_INVALID" : "SYMLINK_FORBIDDEN");
      if (st.isDirectory()) { dirs.add(rel); walk(abs, rel); }
      else if (st.isFile()) files.set(rel, sha256(readFileSync(abs)));
      else throw new RepairError(specialCode);
    }
  }
  walk(rootDir, "");
  return { dirs, files };
}

export function prepareExercise(checkoutDemoDir = CHECKOUT_DEMO_DIR) {
  const tree = scanTree(checkoutDemoDir, { rootCode: "CHECKOUT_INVALID", specialCode: "CHECKOUT_INVALID" });
  for (const required of ["access-rule.json", "read-postgres.mjs", "read-api.mjs"]) {
    if (!tree.files.has(required)) throw new RepairError("CHECKOUT_INVALID");
  }
  const injectedApi = Buffer.from(injectReadApi(readFileSync(join(checkoutDemoDir, "read-api.mjs"), "utf8")), "utf8");
  const exerciseDir = mkdtempSync(join(tmpdir(), "lg-invoice-repair-"));
  chmodSync(exerciseDir, 0o700);
  try {
    const demoDir = join(exerciseDir, "demo-invoices");
    mkdirSync(demoDir, { mode: 0o700 });
    for (const relDir of tree.dirs) mkdirSync(join(demoDir, relDir), { mode: 0o700 });
    for (const relFile of tree.files.keys()) {
      const content = relFile === "read-api.mjs" ? injectedApi : readFileSync(join(checkoutDemoDir, relFile));
      writeFileSync(join(demoDir, relFile), content, { mode: 0o600 });
    }
    const selectPath = join(exerciseDir, "select.mjs");
    writeFileSync(selectPath, INITIAL_SELECT_SOURCE, { mode: 0o600 });
    return {
      command: "prepare", status: "ok", exitCode: 0, exerciseDir, demoDir, selectPath,
      protectedFilesCount: tree.files.size, trustBoundary: "trusted-local-checkout-only", limits: LIMITS,
    };
  } catch (error) {
    rmSync(exerciseDir, { recursive: true, force: true });
    throw error;
  }
}

export function verifyExerciseIntegrity(exerciseDir, checkoutDemoDir = CHECKOUT_DEMO_DIR) {
  if (typeof exerciseDir !== "string" || exerciseDir.length === 0) throw new RepairError("EXERCISE_INVALID");
  const checkout = scanTree(checkoutDemoDir, { rootCode: "CHECKOUT_INVALID", specialCode: "CHECKOUT_INVALID" });
  const actual = scanTree(exerciseDir, { rootCode: "EXERCISE_INVALID", specialCode: "UNSUPPORTED_FILE_TYPE" });

  const expectedDirs = new Set(["demo-invoices", ...[...checkout.dirs].map((d) => `demo-invoices/${d}`)]);
  const expectedFiles = new Map();
  for (const [relFile, digest] of checkout.files) {
    const expected = relFile === "read-api.mjs"
      ? sha256(Buffer.from(injectReadApi(readFileSync(join(checkoutDemoDir, relFile), "utf8")), "utf8"))
      : digest;
    expectedFiles.set(`demo-invoices/${relFile}`, expected);
  }

  for (const dir of actual.dirs) if (!expectedDirs.has(dir)) throw new RepairError("UNEXPECTED_FILE");
  for (const dir of expectedDirs) if (!actual.dirs.has(dir)) throw new RepairError("PROTECTED_FILE_MISSING");
  if (!actual.files.has("select.mjs")) throw new RepairError("SELECT_FILE_MISSING");
  for (const file of actual.files.keys()) {
    if (file !== "select.mjs" && !expectedFiles.has(file)) throw new RepairError("UNEXPECTED_FILE");
  }
  for (const [file, expectedDigest] of expectedFiles) {
    const actualDigest = actual.files.get(file);
    if (!actualDigest) throw new RepairError("PROTECTED_FILE_MISSING");
    if (actualDigest.length !== expectedDigest.length || !timingSafeEqual(actualDigest, expectedDigest)) {
      throw new RepairError("PROTECTED_FILE_MODIFIED");
    }
  }
  return { ok: true, demoDir: join(realpathSync(exerciseDir), "demo-invoices"), protectedFilesCount: expectedFiles.size };
}

const summarizeLayer = (l) => ({
  status: l.status, observationStatus: l.observationStatus,
  ...(l.reason ? { reason: l.reason } : {}),
  ...(l.observedHttpStatus !== undefined ? { observedHttpStatus: l.observedHttpStatus } : {}),
  ...(l.expectedHttpStatus !== undefined ? { expectedHttpStatus: l.expectedHttpStatus } : {}),
  statusMismatch: l.statusMismatch, observedRowIds: l.observedRowIds, gainedRowIds: l.gainedRowIds,
  missingRowIds: l.missingRowIds, unknownRowIds: l.unknownRowIds,
  forbiddenFields: l.forbiddenFields, unexpectedFields: l.unexpectedFields,
});

export async function replayExercise(exerciseDir, checkoutDemoDir = CHECKOUT_DEMO_DIR) {
  const integrity = verifyExerciseIntegrity(exerciseDir, checkoutDemoDir);
  if (!existsSync(CLI_VERIFY_PATH) || !existsSync(CORE_INDEX_PATH)) throw new RepairError("BUILD_MISSING");
  const [{ loadTrustedDemoAdapters, observeInvoiceScenario }, { evaluateAccess }] = await Promise.all([
    import(pathToFileURL(CLI_VERIFY_PATH).href),
    import(pathToFileURL(CORE_INDEX_PATH).href),
  ]);
  const adapters = await loadTrustedDemoAdapters(integrity.demoDir);
  const verdict = evaluateAccess(adapters.rule, await observeInvoiceScenario(adapters, "correct"));
  const { ownerReadControlPassed, blanketDenialDetected, complete, hasDiscrepancies } = verdict.summary;
  return {
    command: "replay", status: verdict.status,
    exitCode: verdict.status === "pass" ? 0 : verdict.status === "fail" ? 1 : 2,
    integrity: { status: "ok", protectedFilesCount: integrity.protectedFilesCount },
    layers: verdict.layers,
    summary: { ownerReadControlPassed, blanketDenialDetected, complete, hasDiscrepancies },
    identities: verdict.identities.map((id) => ({
      identityId: id.identityId, database: summarizeLayer(id.database), api: summarizeLayer(id.api),
    })),
    issueCodes: [...new Set(verdict.issues.map((i) => i.code))].sort(),
    trustBoundary: "trusted-local-checkout-only", limits: LIMITS, guarantees: GUARANTEES,
  };
}

function parseArgs(argv) {
  if (argv.includes("--help") || argv.includes("-h")) return { help: true };
  const [command, ...rest] = argv;
  if (command !== "prepare" && command !== "replay") throw new RepairError("INVALID_ARGUMENTS");
  let json = false;
  let dir;
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--json") { json = true; continue; }
    if (command === "replay" && (arg === "--dir" || arg.startsWith("--dir="))) {
      if (dir !== undefined) throw new RepairError("INVALID_ARGUMENTS");
      dir = arg === "--dir" ? rest[++i] : arg.slice(6);
      if (!dir) throw new RepairError("INVALID_ARGUMENTS");
      continue;
    }
    throw new RepairError("INVALID_ARGUMENTS");
  }
  if (command === "replay" && !dir) throw new RepairError("INVALID_ARGUMENTS");
  return { help: false, command, dir, json };
}

function formatText(report) {
  if (report.command === "prepare") {
    return `prepare: ok\nexerciseDir: ${report.exerciseDir}\nselectPath: ${report.selectPath}\nprotectedFiles: ${report.protectedFilesCount}\n`;
  }
  if (report.error) return `replay: ${report.status} (${report.error.code})\n`;
  const lines = [`replay: ${report.status} (db=${report.layers.database}, api=${report.layers.api}, exit=${report.exitCode})`];
  for (const id of report.identities) {
    lines.push(`  ${id.identityId} db=${id.database.status} rows=[${(id.database.observedRowIds ?? []).join(",")}] api=${id.api.status} http=${id.api.observedHttpStatus ?? "n/a"} rows=[${(id.api.observedRowIds ?? []).join(",")}] +[${id.api.gainedRowIds.join(",")}] -[${id.api.missingRowIds.join(",")}]`);
  }
  if (report.issueCodes.length) lines.push(`codes: ${report.issueCodes.join(",")}`);
  return `${lines.join("\n")}\n`;
}

export async function runCli(argv = process.argv.slice(2), io = { out: (s) => process.stdout.write(s), err: (s) => process.stderr.write(s) }) {
  let command = "replay";
  let json = argv.includes("--json");
  try {
    const parsed = parseArgs(argv);
    if (parsed.help) { io.out(`${USAGE}\n`); return 0; }
    ({ command, json } = parsed);
    const report = command === "prepare" ? prepareExercise() : await replayExercise(parsed.dir);
    io.out(json ? `${JSON.stringify(report, null, 2)}\n` : formatText(report));
    return report.exitCode;
  } catch (error) {
    const code = safeCode(error);
    const report = { command, status: "incomplete", exitCode: 2, error: { code }, trustBoundary: "trusted-local-checkout-only", guarantees: GUARANTEES };
    if (json) io.out(`${JSON.stringify(report, null, 2)}\n`);
    else io.err(`${command}: incomplete (${code})\n`);
    return 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === import.meta.filename) {
  process.exitCode = await runCli();
}
