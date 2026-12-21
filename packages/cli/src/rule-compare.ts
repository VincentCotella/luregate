import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { parseArgs } from "node:util";
import {
  ACCESS_VERDICT_SCHEMA_VERSION, compareAccess, normalizeWorkspaceRoot, redactSecretText,
  validateApprovedAccessRule, type AccessComparison, type AccessObservation, type AccessVerdictStatus,
  type ApprovedAccessRule,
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
  INVALID_ARGUMENTS: "Usage: luregate rule compare --rule <approved.json> [--head-rule <head-rule.json>] --base <base.json> --head <head.json> [--json | --markdown]",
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

interface RuleChangeSummary {
  baseDigest: string;
  headDigest: string;
  headApproved: boolean;
  changedSections: string[];
}

interface RuleCompareJsonReport {
  contractVersion: typeof AGENT_JSON_CONTRACT_VERSION; command: typeof COMMAND; source: typeof SOURCE;
  status: AccessVerdictStatus; outcome: "ok" | "finding" | "incomplete" | "error";
  exitCode: 0 | 1 | 2;
  ruleChanged?: boolean;
  ruleChange?: RuleChangeSummary;
  comparison: AccessComparison | null;
  error?: { code: RuleCompareErrorCode; message: string };
}

export interface RuleCompareDeps { cwd?: string; writeStdout?: (line: string) => void; writeStderr?: (line: string) => void; }

const isSafeLabel = (v: unknown): v is string => typeof v === "string" && SAFE_LABEL_RE.test(v) && redactSecretText(v) === v;
const errnoCode = (e: unknown): string | undefined => (e && typeof e === "object" && "code" in e && typeof e.code === "string" ? e.code : undefined);

type OutputFormat = "text" | "json" | "markdown";

export function escapeMarkdownCell(raw: string): string {
  return redactCliText(raw)
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec).filter((k) => rec[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(rec[k])}`).join(",")}}`;
}

function sha256Digest(value: unknown): string {
  return `sha256:${createHash("sha256").update(canonicalJson(value), "utf8").digest("hex")}`;
}

function compareRules(baseRule: ApprovedAccessRule, headRule: ApprovedAccessRule): {
  ruleChanged: boolean;
  ruleChange: RuleChangeSummary;
} {
  const baseDigest = sha256Digest(baseRule);
  const headDigest = sha256Digest(headRule);
  const baseRec = baseRule as unknown as Record<string, unknown>;
  const headRec = headRule as unknown as Record<string, unknown>;
  const keys = Array.from(new Set([...Object.keys(baseRec), ...Object.keys(headRec)])).sort();
  const changedSections = keys.filter((k) => {
    const bv = baseRec[k];
    const hv = headRec[k];
    if (bv === undefined && hv === undefined) return false;
    if (bv === undefined || hv === undefined) return true;
    return canonicalJson(bv) !== canonicalJson(hv);
  });
  const ruleChanged = baseDigest !== headDigest || changedSections.length > 0;
  return {
    ruleChanged,
    ruleChange: {
      baseDigest,
      headDigest,
      headApproved: headRule.status === "approved" && headRule.approval !== null && headRule.pendingConfirmations.length === 0,
      changedSections,
    },
  };
}

function parseCliArgs(args: string[]): { rule: string; headRule?: string; base: string; head: string; format: OutputFormat } {
  let parsed;
  try {
    parsed = parseArgs({
      args, tokens: true,
      options: {
        rule: { type: "string" },
        "head-rule": { type: "string" },
        base: { type: "string" },
        head: { type: "string" },
        json: { type: "boolean" },
        markdown: { type: "boolean" },
      },
    });
  } catch { throw new RuleCompareError("INVALID_ARGUMENTS"); }
  const seen = new Set<string>();
  for (const t of parsed.tokens) {
    if (t.kind !== "option" || seen.has(t.name)) throw new RuleCompareError("INVALID_ARGUMENTS");
    seen.add(t.name);
    if (typeof t.value === "string" && (!t.value || (t.inlineValue !== true && t.value.startsWith("-")))) throw new RuleCompareError("INVALID_ARGUMENTS");
  }
  const { rule, base, head, json, markdown } = parsed.values;
  const headRule = parsed.values["head-rule"];
  if (!rule || !base || !head || (json && markdown)) throw new RuleCompareError("INVALID_ARGUMENTS");
  return {
    rule,
    ...(headRule !== undefined ? { headRule } : {}),
    base,
    head,
    format: json ? "json" : markdown ? "markdown" : "text",
  };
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

function readApprovedRule(realCwd: string, rawPath: string): ApprovedAccessRule {
  const ruleCheck = validateApprovedAccessRule(readLocalJson(realCwd, rawPath));
  if (!ruleCheck.valid || !ruleCheck.rule) {
    throw new RuleCompareError(
      ruleCheck.issues.length === 1 && ruleCheck.issues[0]?.code === "ACCESS-RULE-NOT-APPROVED"
        ? "RULE_NOT_APPROVED"
        : "INVALID_RULE",
    );
  }
  return ruleCheck.rule;
}

function formatText(
  cmp: AccessComparison,
  status: AccessVerdictStatus,
  meta: { ruleId: string; fixtureId: string; baseRev: string; headRev: string },
  ruleChangeInfo?: { ruleChanged: boolean; ruleChange: RuleChangeSummary },
): string {
  const lines = [
    `Rule read comparison · ${status.toUpperCase()}`,
    `Source: ${SOURCE} (not live proof or authenticity evidence)`,
    `Rule ${redactCliText(meta.ruleId)} · fixture ${redactCliText(meta.fixtureId)} · ${redactCliText(meta.baseRev)} → ${redactCliText(meta.headRev)}`,
    `Database  ${cmp.base.layers.database} → ${cmp.head.layers.database}`,
    `API       ${cmp.base.layers.api} → ${cmp.head.layers.api}`,
  ];
  for (const c of cmp.changes) {
    const parts = [`${redactCliText(c.identityId)} · ${c.layer} · ${c.baseStatus} → ${c.headStatus}`];
    if (!c.comparable) parts.push(c.reason && SAFE_CODE_RE.test(c.reason) ? `incomplete evidence (${c.reason})` : "incomplete evidence");
    else {
      if (c.httpStatus) parts.push(`HTTP ${c.httpStatus.before} → ${c.httpStatus.after}`);
      parts.push(...c.gainedRowIds.map((id) => `gained ${redactCliText(id)}`), ...c.lostRowIds.map((id) => `lost ${redactCliText(id)}`));
      parts.push(...(c.fields?.added ?? []).map((f) => `added field ${redactCliText(f)}`), ...(c.fields?.removed ?? []).map((f) => `removed field ${redactCliText(f)}`));
      if (c.headStatus === "fail" && !c.changed) parts.push("unchanged violation");
    }
    lines.push(parts.join("  "));
  }
  if (cmp.head.summary.blanketDenialDetected) lines.push("Blanket denial detected.");
  if (cmp.status === "incomplete") lines.push("Incomplete evidence: empty deltas do not establish isolation.");
  if (ruleChangeInfo?.ruleChanged) {
    lines.push(
      cmp.status === "pass"
        ? "Proposed rule change — explicit review required. Only the base rule was used. Passing observations cannot approve a changed rule."
        : "Proposed rule change — explicit review required. Only the base rule was used.",
    );
    lines.push(`Rule digest  ${ruleChangeInfo.ruleChange.baseDigest} → ${ruleChangeInfo.ruleChange.headDigest}`);
    if (ruleChangeInfo.ruleChange.changedSections.length > 0) {
      lines.push(`Changed sections: ${ruleChangeInfo.ruleChange.changedSections.map((s) => redactCliText(s)).join(", ")}`);
    }
  }
  return lines.join("\n");
}

function formatMarkdown(
  cmp: AccessComparison,
  status: AccessVerdictStatus,
  meta: { ruleId: string; fixtureId: string; baseRev: string; headRev: string },
  ruleChangeInfo?: { ruleChanged: boolean; ruleChange: RuleChangeSummary },
): string {
  const lines = [
    `### Luregate · Rule read comparison · ${status.toUpperCase()}`,
    "",
    `> **Warning:** Source is \`${SOURCE}\` (unverified local file input — not live proof or authenticity evidence).`,
    "",
    `- **Rule:** ${escapeMarkdownCell(meta.ruleId)}`,
    `- **Fixture:** ${escapeMarkdownCell(meta.fixtureId)}`,
    `- **Revisions:** ${escapeMarkdownCell(meta.baseRev)} → ${escapeMarkdownCell(meta.headRev)}`,
    `- **Layers:** Database ${cmp.base.layers.database} → ${cmp.head.layers.database} · API ${cmp.base.layers.api} → ${cmp.head.layers.api}`,
    "",
    "| Identity | Layer | Base | Head | HTTP | Gained / Lost rows | Fields / Violations |",
    "| --- | --- | --- | --- | --- | --- | --- |",
  ];
  for (const c of cmp.changes) {
    const identity = escapeMarkdownCell(c.identityId);
    const layer = escapeMarkdownCell(c.layer);
    const baseSt = escapeMarkdownCell(c.baseStatus);
    const headSt = escapeMarkdownCell(c.headStatus);
    let http = "—";
    let rows = "—";
    const details: string[] = [];
    if (!c.comparable) {
      details.push(c.reason && SAFE_CODE_RE.test(c.reason) ? `incomplete (${escapeMarkdownCell(c.reason)})` : "incomplete evidence");
    } else {
      if (c.httpStatus) http = escapeMarkdownCell(`${c.httpStatus.before ?? "—"} → ${c.httpStatus.after ?? "—"}`);
      const rowParts = [
        ...c.gainedRowIds.map((id) => `gained ${escapeMarkdownCell(id)}`),
        ...c.lostRowIds.map((id) => `lost ${escapeMarkdownCell(id)}`),
      ];
      if (rowParts.length > 0) rows = rowParts.join(", ");
      details.push(
        ...(c.fields?.added ?? []).map((f) => `added field ${escapeMarkdownCell(f)}`),
        ...(c.fields?.removed ?? []).map((f) => `removed field ${escapeMarkdownCell(f)}`),
      );
      const verdict = cmp.head.identities.find((i) => i.identityId === c.identityId)?.[c.layer];
      if (verdict) {
        details.push(
          ...verdict.gainedRowIds.map((id) => `unexpected row ${escapeMarkdownCell(id)}`),
          ...verdict.missingRowIds.map((id) => `missing row ${escapeMarkdownCell(id)}`),
          ...verdict.forbiddenFields.map((f) => `forbidden field ${escapeMarkdownCell(f)}`),
          ...verdict.unexpectedFields.map((f) => `unexpected field ${escapeMarkdownCell(f)}`),
        );
      }
      if (c.headStatus === "fail" && !c.changed) details.push("unchanged violation");
    }
    lines.push(`| ${identity} | ${layer} | ${baseSt} | ${headSt} | ${http} | ${rows} | ${details.length > 0 ? details.join("; ") : "—"} |`);
  }
  if (cmp.head.summary.blanketDenialDetected) lines.push("", "**Blanket denial detected.**");
  if (cmp.status === "incomplete") lines.push("", "Incomplete evidence: empty deltas do not establish isolation.");
  if (ruleChangeInfo?.ruleChanged) {
    const sections = ruleChangeInfo.ruleChange.changedSections.length > 0
      ? ruleChangeInfo.ruleChange.changedSections.map((s) => escapeMarkdownCell(s)).join(", ")
      : "none";
    lines.push(
      "",
      "#### Proposed rule change — explicit review required",
      "",
      cmp.status === "pass"
        ? "Both `base` and `head` observations were evaluated strictly against the **base** rule. Passing observations cannot approve a changed rule."
        : "Both `base` and `head` observations were evaluated strictly against the **base** rule.",
      "",
      `- **Base rule digest:** \`${escapeMarkdownCell(ruleChangeInfo.ruleChange.baseDigest)}\``,
      `- **Head rule digest:** \`${escapeMarkdownCell(ruleChangeInfo.ruleChange.headDigest)}\``,
      `- **Head rule approved:** ${ruleChangeInfo.ruleChange.headApproved ? "yes" : "no"}`,
      `- **Changed sections:** ${sections}`,
    );
  }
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
    const baseRule = readApprovedRule(realCwd, opts.rule);
    const ruleChangeInfo = opts.headRule !== undefined
      ? compareRules(baseRule, readApprovedRule(realCwd, opts.headRule))
      : undefined;
    const base = parseBundle(readLocalJson(realCwd, opts.base));
    const head = parseBundle(readLocalJson(realCwd, opts.head));
    if (base.ruleId !== baseRule.ruleId || head.ruleId !== baseRule.ruleId) throw new RuleCompareError("RULE_ID_MISMATCH");
    if (base.fixtureId !== head.fixtureId) throw new RuleCompareError("FIXTURE_MISMATCH");
    const comparison = compareAccess(baseRule, base.observations, head.observations);
    const status: AccessVerdictStatus = ruleChangeInfo?.ruleChanged && comparison.status === "pass"
      ? "incomplete"
      : comparison.status;
    const exitCode: 0 | 1 | 2 = status === "pass" ? 0 : status === "fail" ? 1 : 2;
    const report: RuleCompareJsonReport = {
      contractVersion: AGENT_JSON_CONTRACT_VERSION,
      command: COMMAND,
      source: SOURCE,
      status,
      outcome: exitCode === 0 ? "ok" : exitCode === 1 ? "finding" : "incomplete",
      exitCode,
      ...(ruleChangeInfo ? { ruleChanged: ruleChangeInfo.ruleChanged, ruleChange: ruleChangeInfo.ruleChange } : {}),
      comparison,
    };
    const meta = { ruleId: baseRule.ruleId, fixtureId: base.fixtureId, baseRev: base.revision, headRev: head.revision };
    out(opts.format === "json"
      ? JSON.stringify(report, null, 2)
      : opts.format === "markdown"
        ? formatMarkdown(comparison, status, meta, ruleChangeInfo)
        : formatText(comparison, status, meta, ruleChangeInfo));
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
