import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import {
  ACCESS_VERDICT_SCHEMA_VERSION,
  compareAccess,
  isSensitiveFieldName,
  normalizeWorkspaceRoot,
  redactSecretText,
  validateApprovedAccessRule,
  type AccessComparison,
  type AccessObservation,
  type AccessVerdictStatus,
  type ApprovedAccessRule,
} from "@luregate/core";
import { AGENT_JSON_CONTRACT_VERSION, redactCliText } from "./agent-json.js";

export const RULE_GIT_COMPARE_MAX_BYTES = 256 * 1024;
export const RULE_GIT_COMPARE_COMMAND = "rule compare" as const;
export const RULE_GIT_COMPARE_SOURCE = "imported-observations" as const;

const GIT_TIMEOUT_MS = 15_000;
const GIT_MAX_METADATA_BUFFER = 1024 * 1024;

const COMMIT_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const OID_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const SIZE_RE = /^(?:0|[1-9][0-9]*)$/;
const REVISION_CONTROL_OR_SPACE_RE = /[\x00-\x20\x7f\\]/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const SAFE_LABEL_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/i;
const TREE_ENTRY_RE = /^([0-7]{6}) (blob|tree|commit) ([0-9a-f]{40}|[0-9a-f]{64})\t([\s\S]+)$/;

const REGULAR_FILE_MODES = new Set(["100644", "100755"]);
const BUNDLE_KEYS = new Set(["schemaVersion", "ruleId", "fixtureId", "revision", "observations"]);
const KNOWN_RULE_SECTIONS = new Set([
  "schemaVersion",
  "ruleId",
  "status",
  "operation",
  "resource",
  "api",
  "identities",
  "records",
  "expectations",
  "source",
  "approval",
  "pendingConfirmations",
]);

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

const BASE_GIT_ARGS = Object.freeze([
  "--no-pager",
  "--no-replace-objects",
  "--no-optional-locks",
  "-c",
  "core.fsmonitor=false",
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "protocol.file.allow=never",
]);

const PROVENANCE_NOTE =
  "Observation bundles were read from local Git objects as unverified snapshots; no PR code was checked out or executed.";

export type RuleGitCompareErrorCode =
  | "INVALID_ARGUMENTS"
  | "INVALID_REVISION"
  | "UNSAFE_PATH"
  | "NOT_A_GIT_REPO"
  | "GIT_UNAVAILABLE"
  | "GIT_FAILED"
  | "FILE_NOT_FOUND"
  | "RULE_REMOVED"
  | "SYMLINK_REJECTED"
  | "UNSUPPORTED_ENTRY"
  | "FILE_TOO_LARGE"
  | "INVALID_JSON"
  | "RULE_NOT_APPROVED"
  | "INVALID_RULE"
  | "INVALID_OBSERVATIONS"
  | "RULE_ID_MISMATCH"
  | "FIXTURE_MISMATCH";

const SAFE_MESSAGES: Readonly<Record<RuleGitCompareErrorCode, string>> = Object.freeze({
  INVALID_ARGUMENTS:
    "compareRuleBundlesFromGit requires repoRoot, baseRef, headRef, rulePath, baseObservationsPath, and headObservationsPath.",
  INVALID_REVISION: "A Git revision reference is invalid or could not be resolved to a local commit.",
  UNSAFE_PATH:
    "Repository paths must be clean relative .json paths without traversal, control chars, or option prefixes.",
  NOT_A_GIT_REPO: "repoRoot must be the top-level directory of a local Git repository.",
  GIT_UNAVAILABLE: "Git executable is unavailable.",
  GIT_FAILED: "Local Git object inspection failed.",
  FILE_NOT_FOUND: "A required JSON blob was not found in the specified Git commit.",
  RULE_REMOVED: "The head commit removed the rule file; comparison cannot approve the change.",
  SYMLINK_REJECTED: "Symbolic links (mode 120000) are not allowed in inspected Git paths.",
  UNSUPPORTED_ENTRY:
    "Only regular Git blob entries (mode 100644 or 100755) are allowed; submodules and non-blobs are rejected.",
  FILE_TOO_LARGE: "A Git blob exceeds the maximum allowed size (256 KiB).",
  INVALID_JSON: "A Git blob is not valid UTF-8 JSON.",
  RULE_NOT_APPROVED: "The base commit rule is a draft and has not been explicitly approved.",
  INVALID_RULE: "The base commit rule does not satisfy the approved AccessRule 0.1.0 contract.",
  INVALID_OBSERVATIONS:
    "Each observations blob must be a strict 0.1.0 object with safe ruleId, fixtureId, revision, and observations array.",
  RULE_ID_MISMATCH: "Both observations bundles must match the base approved rule ruleId.",
  FIXTURE_MISMATCH: "Both observations bundles must share the same fixtureId.",
});

class RuleGitCompareError extends Error {
  constructor(readonly code: RuleGitCompareErrorCode) {
    super(SAFE_MESSAGES[code]);
    this.name = "RuleGitCompareError";
  }
}

export interface CompareRuleBundlesFromGitOptions {
  repoRoot: string;
  baseRef: string;
  headRef: string;
  rulePath: string;
  baseObservationsPath: string;
  headObservationsPath: string;
}

export interface RuleGitChangeSummary {
  baseDigest: string;
  headDigest: string;
  headApproved: boolean;
  changedSections: string[];
}

export interface RuleGitCompareReport {
  contractVersion: typeof AGENT_JSON_CONTRACT_VERSION;
  command: typeof RULE_GIT_COMPARE_COMMAND;
  source: typeof RULE_GIT_COMPARE_SOURCE;
  status: AccessVerdictStatus;
  outcome: "ok" | "finding" | "incomplete" | "error";
  exitCode: 0 | 1 | 2;
  base: string | null;
  head: string | null;
  rulePath: string | null;
  baseObservationsPath: string | null;
  headObservationsPath: string | null;
  unverifiedSnapshot: true;
  provenanceNote: string;
  ruleChanged?: boolean;
  ruleChange?: RuleGitChangeSummary;
  comparison: AccessComparison | null;
  error?: { code: RuleGitCompareErrorCode; message: string };
}

interface GitTreeEntry {
  mode: string;
  type: "blob" | "tree" | "commit";
  oid: string;
  name: string;
}

interface ObservationBundle {
  ruleId: string;
  fixtureId: string;
  revision: string;
  observations: AccessObservation[];
}

interface GitCache {
  trees: Map<string, Map<string, GitTreeEntry>>;
  blobs: Map<string, Buffer>;
}

const isSafeLabel = (value: unknown): value is string =>
  typeof value === "string" && SAFE_LABEL_RE.test(value) && redactSecretText(value) === value;

function buildIsolatedGitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_ATTR_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_NO_LAZY_FETCH: "1",
    LC_ALL: "C",
  };
  if (process.env.PATH !== undefined) env.PATH = process.env.PATH;
  if (process.env.SystemRoot !== undefined) env.SystemRoot = process.env.SystemRoot;
  return env;
}

function runGit(cwd: string, args: string[], maxBuffer = GIT_MAX_METADATA_BUFFER): Buffer {
  try {
    return execFileSync("git", [...BASE_GIT_ARGS, ...args], {
      cwd,
      env: buildIsolatedGitEnv(),
      stdio: ["ignore", "pipe", "pipe"],
      timeout: GIT_TIMEOUT_MS,
      maxBuffer,
      encoding: "buffer",
      shell: false,
    });
  } catch (error) {
    const err = error as NodeJS.ErrnoException | undefined;
    if (err?.code === "ENOENT") {
      throw new RuleGitCompareError("GIT_UNAVAILABLE");
    }
    throw new RuleGitCompareError("GIT_FAILED");
  }
}

function validateRepoRelativeJsonPath(rawPath: unknown): string {
  if (
    typeof rawPath !== "string" ||
    rawPath.length === 0 ||
    rawPath.length > 512 ||
    rawPath.startsWith("-") ||
    CONTROL_CHAR_RE.test(rawPath) ||
    rawPath.includes("://") ||
    rawPath.endsWith("/")
  ) {
    throw new RuleGitCompareError("UNSAFE_PATH");
  }
  const norm = normalizeWorkspaceRoot(rawPath);
  if (
    !norm.ok ||
    norm.value === "." ||
    !norm.value.endsWith(".json") ||
    norm.value === ".json" ||
    norm.value.endsWith("/.json")
  ) {
    throw new RuleGitCompareError("UNSAFE_PATH");
  }
  return norm.value;
}

function validateRevisionInput(ref: unknown): string {
  if (
    typeof ref !== "string" ||
    ref.length === 0 ||
    ref.length > 256 ||
    ref.startsWith("-") ||
    REVISION_CONTROL_OR_SPACE_RE.test(ref) ||
    ref.includes(":") ||
    ref.includes("..")
  ) {
    throw new RuleGitCompareError("INVALID_REVISION");
  }
  return ref;
}

function resolveRepositoryRoot(root: unknown): string {
  if (typeof root !== "string" || root.length === 0 || root.includes("\0")) {
    throw new RuleGitCompareError("INVALID_ARGUMENTS");
  }

  const resolved = resolve(root);
  let realRoot: string;
  try {
    const stat = lstatSync(resolved);
    if (!stat.isDirectory() && !stat.isSymbolicLink()) {
      throw new RuleGitCompareError("NOT_A_GIT_REPO");
    }
    realRoot = realpathSync(resolved);
    if (!lstatSync(realRoot).isDirectory()) {
      throw new RuleGitCompareError("NOT_A_GIT_REPO");
    }
  } catch (error) {
    if (error instanceof RuleGitCompareError) throw error;
    throw new RuleGitCompareError("NOT_A_GIT_REPO");
  }

  let top: Buffer;
  try {
    top = runGit(realRoot, ["rev-parse", "--show-toplevel"]);
  } catch (error) {
    if (error instanceof RuleGitCompareError && error.code === "GIT_UNAVAILABLE") throw error;
    throw new RuleGitCompareError("NOT_A_GIT_REPO");
  }

  let realTop: string;
  try {
    realTop = realpathSync(top.toString("utf8").trim());
  } catch {
    throw new RuleGitCompareError("NOT_A_GIT_REPO");
  }

  if (realTop !== realRoot) {
    throw new RuleGitCompareError("NOT_A_GIT_REPO");
  }

  return realRoot;
}

function resolveLocalCommitSha(repoRoot: string, ref: unknown): string {
  const validated = validateRevisionInput(ref);
  let sha: string;
  try {
    sha = runGit(repoRoot, [
      "rev-parse",
      "--verify",
      "--end-of-options",
      `${validated}^{commit}`,
    ])
      .toString("utf8")
      .trim();
  } catch (error) {
    if (error instanceof RuleGitCompareError && error.code === "GIT_UNAVAILABLE") throw error;
    throw new RuleGitCompareError("INVALID_REVISION");
  }

  if (!COMMIT_SHA_RE.test(sha)) {
    throw new RuleGitCompareError("INVALID_REVISION");
  }

  let objType: string;
  try {
    objType = runGit(repoRoot, ["cat-file", "-t", "--", sha]).toString("utf8").trim();
  } catch (error) {
    if (error instanceof RuleGitCompareError && error.code === "GIT_UNAVAILABLE") throw error;
    throw new RuleGitCompareError("INVALID_REVISION");
  }
  if (objType !== "commit") {
    throw new RuleGitCompareError("INVALID_REVISION");
  }

  return sha;
}

function listGitTree(repoRoot: string, treeOrCommitOid: string, cache: GitCache): Map<string, GitTreeEntry> {
  if (!OID_RE.test(treeOrCommitOid)) {
    throw new RuleGitCompareError("GIT_FAILED");
  }
  const cached = cache.trees.get(treeOrCommitOid);
  if (cached) return cached;

  const stdout = runGit(repoRoot, ["ls-tree", "-z", "--", treeOrCommitOid]);
  const entries = new Map<string, GitTreeEntry>();
  if (stdout.length > 0) {
    const records = stdout.toString("utf8").split("\0");
    for (const record of records) {
      if (record.length === 0) continue;
      const match = TREE_ENTRY_RE.exec(record);
      if (!match) {
        throw new RuleGitCompareError("GIT_FAILED");
      }
      const [, mode, type, oid, name] = match;
      if (entries.has(name!)) {
        throw new RuleGitCompareError("GIT_FAILED");
      }
      entries.set(name!, {
        mode: mode!,
        type: type as GitTreeEntry["type"],
        oid: oid!,
        name: name!,
      });
    }
  }

  cache.trees.set(treeOrCommitOid, entries);
  return entries;
}

function lookupGitBlobEntry(
  repoRoot: string,
  commitSha: string,
  normalizedPath: string,
  cache: GitCache,
): GitTreeEntry | null {
  const segments = normalizedPath.split("/");
  let currentEntries = listGitTree(repoRoot, commitSha, cache);

  for (let i = 0; i < segments.length - 1; i += 1) {
    const entry = currentEntries.get(segments[i]!);
    if (!entry) return null;
    if (entry.mode === "120000") {
      throw new RuleGitCompareError("SYMLINK_REJECTED");
    }
    if (entry.type !== "tree" || entry.mode !== "040000") {
      throw new RuleGitCompareError("UNSUPPORTED_ENTRY");
    }
    currentEntries = listGitTree(repoRoot, entry.oid, cache);
  }

  const leaf = currentEntries.get(segments[segments.length - 1]!);
  if (!leaf) return null;
  if (leaf.mode === "120000") {
    throw new RuleGitCompareError("SYMLINK_REJECTED");
  }
  if (leaf.type !== "blob" || !REGULAR_FILE_MODES.has(leaf.mode)) {
    throw new RuleGitCompareError("UNSUPPORTED_ENTRY");
  }
  return leaf;
}

function readGitBlobBytes(repoRoot: string, entry: GitTreeEntry, cache: GitCache): Buffer {
  if (entry.mode === "120000") {
    throw new RuleGitCompareError("SYMLINK_REJECTED");
  }
  if (entry.type !== "blob" || !REGULAR_FILE_MODES.has(entry.mode) || !OID_RE.test(entry.oid)) {
    throw new RuleGitCompareError("UNSUPPORTED_ENTRY");
  }

  const cached = cache.blobs.get(entry.oid);
  if (cached !== undefined) {
    if (cached.length > RULE_GIT_COMPARE_MAX_BYTES) {
      throw new RuleGitCompareError("FILE_TOO_LARGE");
    }
    return cached;
  }

  const sizeText = runGit(repoRoot, ["cat-file", "-s", "--", entry.oid]).toString("utf8").trim();
  if (!SIZE_RE.test(sizeText)) {
    throw new RuleGitCompareError("GIT_FAILED");
  }
  const expectedSize = Number(sizeText);
  if (!Number.isSafeInteger(expectedSize) || expectedSize > RULE_GIT_COMPARE_MAX_BYTES) {
    throw new RuleGitCompareError("FILE_TOO_LARGE");
  }

  const stdout = runGit(
    repoRoot,
    ["cat-file", "blob", "--", entry.oid],
    RULE_GIT_COMPARE_MAX_BYTES + 1024,
  );
  if (stdout.length !== expectedSize || stdout.length > RULE_GIT_COMPARE_MAX_BYTES) {
    throw new RuleGitCompareError("FILE_TOO_LARGE");
  }

  cache.blobs.set(entry.oid, stdout);
  return stdout;
}

function parseJsonBytes(bytes: Buffer): unknown {
  if (bytes.length === 0) {
    throw new RuleGitCompareError("INVALID_JSON");
  }
  let text: string;
  try {
    text = UTF8_DECODER.decode(bytes);
  } catch {
    throw new RuleGitCompareError("INVALID_JSON");
  }
  if (!text.trim()) {
    throw new RuleGitCompareError("INVALID_JSON");
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new RuleGitCompareError("INVALID_JSON");
  }
}

function readGitJsonBlob(
  repoRoot: string,
  commitSha: string,
  normalizedPath: string,
  cache: GitCache,
  missingCode: "FILE_NOT_FOUND" | "RULE_REMOVED",
): unknown {
  const entry = lookupGitBlobEntry(repoRoot, commitSha, normalizedPath, cache);
  if (!entry) {
    throw new RuleGitCompareError(missingCode);
  }
  return parseJsonBytes(readGitBlobBytes(repoRoot, entry, cache));
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec)
    .filter((k) => rec[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(rec[k])}`).join(",")}}`;
}

function sha256Digest(value: unknown): string {
  return `sha256:${createHash("sha256").update(canonicalJson(value), "utf8").digest("hex")}`;
}

function sanitizeSectionKey(key: string): string {
  if (KNOWN_RULE_SECTIONS.has(key)) return key;
  if (isSafeLabel(key) && !isSensitiveFieldName(key)) return key;
  return "other";
}

function diffTopLevelSections(baseRule: ApprovedAccessRule, headRaw: unknown): string[] {
  if (!headRaw || typeof headRaw !== "object" || Array.isArray(headRaw)) {
    return ["rule"];
  }
  const baseRec = baseRule as unknown as Record<string, unknown>;
  const headRec = headRaw as Record<string, unknown>;
  const keys = Array.from(new Set([...Object.keys(baseRec), ...Object.keys(headRec)])).sort();
  const changed = new Set<string>();
  for (const key of keys) {
    const bv = baseRec[key];
    const hv = headRec[key];
    if (bv === undefined && hv === undefined) continue;
    if (bv === undefined || hv === undefined || canonicalJson(bv) !== canonicalJson(hv)) {
      changed.add(sanitizeSectionKey(key));
    }
  }
  return Array.from(changed).sort();
}

function inspectHeadRule(
  baseRule: ApprovedAccessRule,
  headRaw: unknown,
): { ruleChanged: boolean; ruleChange: RuleGitChangeSummary } {
  const baseDigest = sha256Digest(baseRule);
  const headDigest = sha256Digest(headRaw);
  const headCheck = validateApprovedAccessRule(headRaw);

  if (!headCheck.valid || !headCheck.rule) {
    const changedSections = diffTopLevelSections(baseRule, headRaw);
    return {
      ruleChanged: true,
      ruleChange: {
        baseDigest,
        headDigest,
        headApproved: false,
        changedSections: changedSections.length > 0 ? changedSections : ["rule"],
      },
    };
  }

  const changedSections = diffTopLevelSections(baseRule, headCheck.rule);
  const ruleChanged = baseDigest !== headDigest || changedSections.length > 0;
  return {
    ruleChanged,
    ruleChange: {
      baseDigest,
      headDigest,
      headApproved:
        headCheck.rule.status === "approved" &&
        headCheck.rule.approval !== null &&
        headCheck.rule.pendingConfirmations.length === 0,
      changedSections,
    },
  };
}

function parseBundle(raw: unknown): ObservationBundle {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new RuleGitCompareError("INVALID_OBSERVATIONS");
  }
  const rec = raw as Record<string, unknown>;
  const keys = Object.keys(rec);
  if (
    keys.length !== BUNDLE_KEYS.size ||
    keys.some((k) => !BUNDLE_KEYS.has(k) || !Object.hasOwn(rec, k))
  ) {
    throw new RuleGitCompareError("INVALID_OBSERVATIONS");
  }
  if (
    rec.schemaVersion !== ACCESS_VERDICT_SCHEMA_VERSION ||
    !isSafeLabel(rec.ruleId) ||
    !isSafeLabel(rec.fixtureId) ||
    !isSafeLabel(rec.revision) ||
    !Array.isArray(rec.observations)
  ) {
    throw new RuleGitCompareError("INVALID_OBSERVATIONS");
  }
  for (const item of rec.observations) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const obj = item as { fields?: unknown; rowIds?: unknown };
    if (
      Array.isArray(obj.fields) &&
      obj.fields.some((f) => typeof f === "string" && redactSecretText(f) !== f)
    ) {
      throw new RuleGitCompareError("INVALID_OBSERVATIONS");
    }
    if (
      Array.isArray(obj.rowIds) &&
      obj.rowIds.some((r) => typeof r === "string" && redactSecretText(r) !== r)
    ) {
      throw new RuleGitCompareError("INVALID_OBSERVATIONS");
    }
  }
  return {
    ruleId: rec.ruleId,
    fixtureId: rec.fixtureId,
    revision: rec.revision,
    observations: rec.observations as AccessObservation[],
  };
}

function validateBaseApprovedRule(raw: unknown): ApprovedAccessRule {
  const ruleCheck = validateApprovedAccessRule(raw);
  if (!ruleCheck.valid || !ruleCheck.rule) {
    throw new RuleGitCompareError(
      ruleCheck.issues.length === 1 && ruleCheck.issues[0]?.code === "ACCESS-RULE-NOT-APPROVED"
        ? "RULE_NOT_APPROVED"
        : "INVALID_RULE",
    );
  }
  return ruleCheck.rule;
}

/**
 * Pure, read-only local Git comparator for an approved read AccessRule and observation bundles.
 *
 * Reads all JSON inputs directly from the local Git object database without checking out files,
 * creating worktrees, fetching over the network, or executing code from either commit.
 * Both `base` and `head` observations are evaluated strictly against the **base** approved rule.
 */
export function compareRuleBundlesFromGit(
  options: CompareRuleBundlesFromGitOptions,
): RuleGitCompareReport {
  let baseSha: string | null = null;
  let headSha: string | null = null;
  let rulePath: string | null = null;
  let baseObservationsPath: string | null = null;
  let headObservationsPath: string | null = null;
  let ruleChanged: boolean | undefined;
  let ruleChange: RuleGitChangeSummary | undefined;

  try {
    if (!options || typeof options !== "object" || Array.isArray(options)) {
      throw new RuleGitCompareError("INVALID_ARGUMENTS");
    }

    rulePath = redactCliText(validateRepoRelativeJsonPath(options.rulePath));
    baseObservationsPath = redactCliText(validateRepoRelativeJsonPath(options.baseObservationsPath));
    headObservationsPath = redactCliText(validateRepoRelativeJsonPath(options.headObservationsPath));

    const normRulePath = validateRepoRelativeJsonPath(options.rulePath);
    const normBaseObsPath = validateRepoRelativeJsonPath(options.baseObservationsPath);
    const normHeadObsPath = validateRepoRelativeJsonPath(options.headObservationsPath);

    const repoRoot = resolveRepositoryRoot(options.repoRoot);
    baseSha = resolveLocalCommitSha(repoRoot, options.baseRef);
    headSha = resolveLocalCommitSha(repoRoot, options.headRef);

    const cache: GitCache = { trees: new Map(), blobs: new Map() };

    const baseRuleRaw = readGitJsonBlob(repoRoot, baseSha, normRulePath, cache, "FILE_NOT_FOUND");
    const baseRule = validateBaseApprovedRule(baseRuleRaw);

    let headRuleRaw: unknown;
    try {
      headRuleRaw = readGitJsonBlob(repoRoot, headSha, normRulePath, cache, "RULE_REMOVED");
    } catch (error) {
      if (error instanceof RuleGitCompareError && error.code === "RULE_REMOVED") {
        ruleChanged = true;
      }
      throw error;
    }

    const headInspection = inspectHeadRule(baseRule, headRuleRaw);
    ruleChanged = headInspection.ruleChanged;
    ruleChange = headInspection.ruleChange;

    const baseBundle = parseBundle(
      readGitJsonBlob(repoRoot, baseSha, normBaseObsPath, cache, "FILE_NOT_FOUND"),
    );
    const headBundle = parseBundle(
      readGitJsonBlob(repoRoot, headSha, normHeadObsPath, cache, "FILE_NOT_FOUND"),
    );

    if (baseBundle.ruleId !== baseRule.ruleId || headBundle.ruleId !== baseRule.ruleId) {
      throw new RuleGitCompareError("RULE_ID_MISMATCH");
    }
    if (baseBundle.fixtureId !== headBundle.fixtureId) {
      throw new RuleGitCompareError("FIXTURE_MISMATCH");
    }

    const comparison = compareAccess(baseRule, baseBundle.observations, headBundle.observations);
    const status: AccessVerdictStatus =
      ruleChanged && comparison.status === "pass" ? "incomplete" : comparison.status;
    const exitCode: 0 | 1 | 2 = status === "pass" ? 0 : status === "fail" ? 1 : 2;
    const outcome = exitCode === 0 ? "ok" : exitCode === 1 ? "finding" : "incomplete";

    return {
      contractVersion: AGENT_JSON_CONTRACT_VERSION,
      command: RULE_GIT_COMPARE_COMMAND,
      source: RULE_GIT_COMPARE_SOURCE,
      status,
      outcome,
      exitCode,
      base: baseSha,
      head: headSha,
      rulePath,
      baseObservationsPath,
      headObservationsPath,
      unverifiedSnapshot: true,
      provenanceNote: PROVENANCE_NOTE,
      ruleChanged,
      ruleChange,
      comparison,
    };
  } catch (error) {
    const code: RuleGitCompareErrorCode =
      error instanceof RuleGitCompareError ? error.code : "GIT_FAILED";
    const outcome: RuleGitCompareReport["outcome"] = code === "RULE_REMOVED" ? "incomplete" : "error";
    return {
      contractVersion: AGENT_JSON_CONTRACT_VERSION,
      command: RULE_GIT_COMPARE_COMMAND,
      source: RULE_GIT_COMPARE_SOURCE,
      status: "incomplete",
      outcome,
      exitCode: 2,
      base: baseSha,
      head: headSha,
      rulePath,
      baseObservationsPath,
      headObservationsPath,
      unverifiedSnapshot: true,
      provenanceNote: PROVENANCE_NOTE,
      ...(ruleChanged !== undefined ? { ruleChanged } : {}),
      ...(ruleChange !== undefined ? { ruleChange } : {}),
      comparison: null,
      error: { code, message: SAFE_MESSAGES[code] },
    };
  }
}
