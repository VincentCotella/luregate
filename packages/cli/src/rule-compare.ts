import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { parseArgs } from "node:util";
import {
  ACCESS_VERDICT_SCHEMA_VERSION, compareAccess, normalizeWorkspaceRoot, redactSecretText,
  validateApprovedAccessRule, type AccessComparison, type AccessObservation, type AccessVerdictStatus,
} from "@luregate/core";
import { AGENT_JSON_CONTRACT_VERSION, hasJsonFlag, redactCliText } from "./agent-json.js";

const COMMAND = "rule compare" as const;
const SOURCE = "imported-observations" as const;
const MAX_BYTES = 256 * 1024;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const SAFE_LABEL_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/i;
const SAFE_CODE_RE = /^[A-Za-z0-9_.:-]+$/;
const BUNDLE_KEYS = new Set(["schemaVersion", "ruleId", "fixtureId", "revision", "observations"]);

type RuleCompareErrorCode =
  | "INVALID_ARGUMENTS" | "UNSAFE_PATH" | "FILE_NOT_FOUND" | "INPUT_TOO_LARGE"
  | "INPUT_READ_FAILED" | "INVALID_JSON" | "RULE_NOT_APPROVED" | "INVALID_RULE"
  | "INVALID_OBSERVATIONS" | "RULE_ID_MISMATCH" | "FIXTURE_MISMATCH";

const SAFE_MESSAGES: Readonly<Record<RuleCompareErrorCode, string>> = Object.freeze({
  INVALID_ARGUMENTS: "Usage: luregate rule compare --rule <approved.json> --base <base.json> --head <head.json> [--json]",
  UNSAFE_PATH: "Paths must be clean relative .json files inside cwd without symlinks, hardlinks, traversal, or non-regular files.",
  FILE_NOT_FOUND: "A required input JSON file was not found inside the current working directory.",
  INPUT_TOO_LARGE: "An input JSON file exceeds the maximum allowed size (256 KiB).",
  INPUT_READ_FAILED: "An input JSON file could not be read safely.",
  INVALID_JSON: "An input file is not valid UTF-8 JSON.",
  RULE_NOT_APPROVED: "The rule file is a draft and has not been explicitly approved.",
  INVALID_RULE: "The rule file does not satisfy the approved AccessRule 0.1.0 contract.",
  INVALID_OBSERVATIONS: "Each observations file must be a strict 0.1.0 object with safe ruleId, fixtureId, revision, and observations array.",
  RULE_ID_MISMATCH: "Both observations files must match the approved rule ruleId.",
  FIXTURE_MISMATCH: "Both observations files must share the same fixtureId.",
});

class RuleCompareError extends Error {
  constructor(readonly code: RuleCompareErrorCode) { super(SAFE_MESSAGES[code]); }
}

interface ObservationBundle { ruleId: string; fixtureId: string; revision: string; observations: AccessObservation[]; }

interface RuleCompareJsonReport {
  contractVersion: typeof AGENT_JSON_CONTRACT_VERSION; command: typeof COMMAND; source: typeof SOURCE;
  status: AccessVerdictStatus; outcome: "ok" | "finding" | "incomplete" | "error";
  exitCode: 0 | 1 | 2; comparison: AccessComparison | null;
  error?: { code: RuleCompareErrorCode; message: string };
}

export interface RuleCompareDeps { cwd?: string; writeStdout?: (line: string) => void; writeStderr?: (line: string) => void; }

const isSafeLabel = (v: unknown): v is string => typeof v === "string" && SAFE_LABEL_RE.test(v) && redactSecretText(v) === v;
const errnoCode = (e: unknown): string | undefined => (e && typeof e === "object" && "code" in e && typeof e.code === "string" ? e.code : undefined);

function parseCliArgs(args: string[]): { rule: string; base: string; head: string; json: boolean } {
  let parsed;
  try {
    parsed = parseArgs({
      args, tokens: true,
      options: { rule: { type: "string" }, base: { type: "string" }, head: { type: "string" }, json: { type: "boolean" } },
    });
  } catch { throw new RuleCompareError("INVALID_ARGUMENTS"); }
  const seen = new Set<string>();
  for (const t of parsed.tokens) {
    if (t.kind !== "option" || seen.has(t.name)) throw new RuleCompareError("INVALID_ARGUMENTS");
    seen.add(t.name);
    if (typeof t.value === "string" && (!t.value || (t.inlineValue !== true && t.value.startsWith("-")))) throw new RuleCompareError("INVALID_ARGUMENTS");
  }
  const { rule, base, head, json } = parsed.values;
  if (!rule || !base || !head) throw new RuleCompareError("INVALID_ARGUMENTS");
  return { rule, base, head, json: json === true };
}

function assertContained(realCwd: string, target: string): void {
  const rel = relative(realCwd, target);
  if (!rel || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) throw new RuleCompareError("UNSAFE_PATH");
}

function readLocalJson(realCwd: string, rawPath: string): unknown {
  if (!rawPath || rawPath.length > 512 || CONTROL_CHAR_RE.test(rawPath) || rawPath.includes("://") || rawPath.endsWith("/")) {
    throw new RuleCompareError("UNSAFE_PATH");
  }
  const norm = normalizeWorkspaceRoot(rawPath);
  if (!norm.ok || norm.value === "." || !norm.value.endsWith(".json") || norm.value === ".json" || norm.value.endsWith("/.json")) {
    throw new RuleCompareError("UNSAFE_PATH");
  }
  const segments = norm.value.split("/");
  const lstat = (p: string) => {
    try { return lstatSync(p); } catch (e) { throw new RuleCompareError(errnoCode(e) === "ENOENT" ? "FILE_NOT_FOUND" : "INPUT_READ_FAILED"); }
  };
  let cur = realCwd;
  for (let i = 0; i < segments.length - 1; i += 1) {
    const st = lstat((cur = join(cur, segments[i]!)));
    if (st.isSymbolicLink() || !st.isDirectory()) throw new RuleCompareError("UNSAFE_PATH");
  }
  const abs = join(realCwd, ...segments);
  assertContained(realCwd, abs);
  const pre = lstat(abs);
  if (pre.isSymbolicLink() || !pre.isFile() || pre.nlink > 1) throw new RuleCompareError("UNSAFE_PATH");
  if (pre.size > MAX_BYTES) throw new RuleCompareError("INPUT_TOO_LARGE");
  let fd: number | undefined;
  let bytes: Buffer;
  try {
    fd = openSync(abs, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1 || st.dev !== pre.dev || st.ino !== pre.ino) throw new RuleCompareError("UNSAFE_PATH");
    if (st.size > MAX_BYTES) throw new RuleCompareError("INPUT_TOO_LARGE");
    const real = realpathSync(abs);
    assertContained(realCwd, real);
    if (real !== join(realCwd, norm.value)) throw new RuleCompareError("UNSAFE_PATH");
    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(64 * 1024);
    for (let total = 0; ; ) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) { bytes = Buffer.concat(chunks, total); break; }
      if ((total += n) > MAX_BYTES) throw new RuleCompareError("INPUT_TOO_LARGE");
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
  } catch (e) {
    if (e instanceof RuleCompareError) throw e;
    const code = errnoCode(e);
    throw new RuleCompareError(code === "ELOOP" ? "UNSAFE_PATH" : code === "ENOENT" ? "FILE_NOT_FOUND" : "INPUT_READ_FAILED");
  } finally {
    if (fd !== undefined) { try { closeSync(fd); } catch { /* ignore */ } }
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    if (!text.trim()) throw new RuleCompareError("INVALID_JSON");
    return JSON.parse(text) as unknown;
  } catch { throw new RuleCompareError("INVALID_JSON"); }
}

function parseBundle(raw: unknown): ObservationBundle {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new RuleCompareError("INVALID_OBSERVATIONS");
  const rec = raw as Record<string, unknown>;
  const keys = Object.keys(rec);
  if (keys.length !== BUNDLE_KEYS.size || keys.some((k) => !BUNDLE_KEYS.has(k) || !Object.hasOwn(rec, k))) throw new RuleCompareError("INVALID_OBSERVATIONS");
  if (rec.schemaVersion !== ACCESS_VERDICT_SCHEMA_VERSION || !isSafeLabel(rec.ruleId) || !isSafeLabel(rec.fixtureId) ||
      !isSafeLabel(rec.revision) || !Array.isArray(rec.observations)) throw new RuleCompareError("INVALID_OBSERVATIONS");
  for (const item of rec.observations) {
    const fields = item && typeof item === "object" && !Array.isArray(item) ? (item as { fields?: unknown }).fields : undefined;
    if (Array.isArray(fields) && fields.some((f) => typeof f === "string" && redactSecretText(f) !== f)) throw new RuleCompareError("INVALID_OBSERVATIONS");
  }
  return { ruleId: rec.ruleId, fixtureId: rec.fixtureId, revision: rec.revision, observations: rec.observations as AccessObservation[] };
}

function formatText(cmp: AccessComparison, meta: { ruleId: string; fixtureId: string; baseRev: string; headRev: string }): string {
  const lines = [
    `Rule read comparison · ${cmp.status.toUpperCase()}`,
    `Source: ${SOURCE} (not live proof or authenticity evidence)`,
    `Rule ${meta.ruleId} · fixture ${meta.fixtureId} · ${meta.baseRev} → ${meta.headRev}`,
    `Database  ${cmp.base.layers.database} → ${cmp.head.layers.database}`,
    `API       ${cmp.base.layers.api} → ${cmp.head.layers.api}`,
  ];
  for (const c of cmp.changes) {
    const parts = [`${redactCliText(c.identityId)} · ${c.layer} · ${c.baseStatus} → ${c.headStatus}`];
    if (!c.comparable) parts.push(c.reason && SAFE_CODE_RE.test(c.reason) ? `incomplete evidence (${c.reason})` : "incomplete evidence");
    else {
      if (c.httpStatus) parts.push(`HTTP ${c.httpStatus.before} → ${c.httpStatus.after}`);
      parts.push(...c.gainedRowIds.map((id) => `gained ${id}`), ...c.lostRowIds.map((id) => `lost ${id}`));
      parts.push(...(c.fields?.added ?? []).map((f) => `added field ${redactCliText(f)}`), ...(c.fields?.removed ?? []).map((f) => `removed field ${redactCliText(f)}`));
      if (c.headStatus === "fail" && !c.changed) parts.push("unchanged violation");
    }
    lines.push(parts.join("  "));
  }
  if (cmp.head.summary.blanketDenialDetected) lines.push("Blanket denial detected.");
  if (cmp.status === "incomplete") lines.push("Incomplete evidence: empty deltas do not establish isolation.");
  return lines.join("\n");
}

export async function runRuleCompare(args: string[], deps: RuleCompareDeps = {}): Promise<number> {
  const json = hasJsonFlag(args);
  const out = deps.writeStdout ?? ((s: string) => console.log(s));
  const errOut = deps.writeStderr ?? ((s: string) => console.error(s));
  try {
    const opts = parseCliArgs(args);
    let realCwd: string;
    try { realCwd = realpathSync(deps.cwd ?? process.cwd()); if (!lstatSync(realCwd).isDirectory()) throw new Error(); }
    catch { throw new RuleCompareError("UNSAFE_PATH"); }
    const ruleCheck = validateApprovedAccessRule(readLocalJson(realCwd, opts.rule));
    if (!ruleCheck.valid || !ruleCheck.rule) {
      throw new RuleCompareError(ruleCheck.issues.length === 1 && ruleCheck.issues[0]?.code === "ACCESS-RULE-NOT-APPROVED" ? "RULE_NOT_APPROVED" : "INVALID_RULE");
    }
    const base = parseBundle(readLocalJson(realCwd, opts.base));
    const head = parseBundle(readLocalJson(realCwd, opts.head));
    if (base.ruleId !== ruleCheck.rule.ruleId || head.ruleId !== ruleCheck.rule.ruleId) throw new RuleCompareError("RULE_ID_MISMATCH");
    if (base.fixtureId !== head.fixtureId) throw new RuleCompareError("FIXTURE_MISMATCH");
    const comparison = compareAccess(ruleCheck.rule, base.observations, head.observations);
    const exitCode: 0 | 1 | 2 = comparison.status === "pass" ? 0 : comparison.status === "fail" ? 1 : 2;
    const report: RuleCompareJsonReport = {
      contractVersion: AGENT_JSON_CONTRACT_VERSION, command: COMMAND, source: SOURCE, status: comparison.status,
      outcome: exitCode === 0 ? "ok" : exitCode === 1 ? "finding" : "incomplete", exitCode, comparison,
    };
    out(opts.json ? JSON.stringify(report, null, 2)
      : formatText(comparison, { ruleId: ruleCheck.rule.ruleId, fixtureId: base.fixtureId, baseRev: base.revision, headRev: head.revision }));
    return exitCode;
  } catch (e) {
    const code = e instanceof RuleCompareError ? e.code : "INPUT_READ_FAILED";
    const error = { code, message: SAFE_MESSAGES[code] };
    const report: RuleCompareJsonReport = {
      contractVersion: AGENT_JSON_CONTRACT_VERSION, command: COMMAND, source: SOURCE, status: "incomplete", outcome: "error", exitCode: 2, comparison: null, error,
    };
    if (json) out(JSON.stringify(report, null, 2)); else errOut(`${code}  ${error.message}`);
    return 2;
  }
}
