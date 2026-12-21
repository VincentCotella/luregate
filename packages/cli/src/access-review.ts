import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  realpathSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import {
  ACCESS_RULE_CONFIRMATION_SECTIONS,
  isApprovedAccessRule,
  styleAnsi,
  validateAccessRule,
  validateApprovedAccessRule,
  type AccessRule,
  type AccessRuleConfirmationSection,
  type AccessRuleValidationIssue,
  type AccessRuleValidationIssueCode,
  type ApprovedAccessRule,
} from "@luregate/core";
import {
  AGENT_JSON_CONTRACT_VERSION,
  hasJsonFlag,
  type AgentDiagnostic,
  type AgentJsonOutcome,
} from "./agent-json.js";

export const ACCESS_REVIEW_COMMAND = "rule review" as const;
export const MAX_ACCESS_RULE_BYTES = 256 * 1024;
const MAX_PATH_LENGTH = 512;
const MAX_REVIEWER_LENGTH = 128;

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const VALID_PATH_SEGMENT_RE = /^[a-zA-Z0-9_]+(?:\[\d+\])?$/;
const REVIEW_VALIDATION_PLACEHOLDER = "pending-human-confirmation";

const KNOWN_RULE_KEYS = new Set([
  "schemaVersion",
  "ruleId",
  "status",
  "operation",
  "resource",
  "name",
  "schema",
  "table",
  "idColumn",
  "ownerColumn",
  "api",
  "method",
  "path",
  "collectionKey",
  "allowedFields",
  "protectedFields",
  "identities",
  "id",
  "kind",
  "dbRole",
  "userId",
  "records",
  "ownerIdentityId",
  "expectations",
  "identityId",
  "database",
  "expectedRowIds",
  "expectedStatus",
  "source",
  "schemaFiles",
  "routeFiles",
  "derivedFromPolicyOrResponse",
  "approval",
  "confirmedBy",
  "confirmedAt",
  "confirmationSource",
  "confirmedSections",
  "pendingConfirmations",
]);

export type AccessReviewErrorCode =
  | "INVALID_ARGUMENTS"
  | "INCOMPLETE_CONFIRMATION"
  | "INVALID_REVIEWER"
  | "UNSAFE_PATH"
  | "FILE_NOT_FOUND"
  | "INPUT_TOO_LARGE"
  | "INPUT_READ_FAILED"
  | "INVALID_JSON"
  | "INVALID_ACCESS_RULE"
  | "RULE_NOT_APPROVABLE"
  | "FILE_ALREADY_EXISTS"
  | "SAVE_FAILED";

const SAFE_ERROR_MESSAGES: Record<AccessReviewErrorCode, string> = Object.freeze({
  INVALID_ARGUMENTS:
    "Invalid arguments. Usage: luregate rule review --file <relative-to-cwd.json> [--json] [--confirm --reviewer <name> --save <new-relative.json>]",
  INCOMPLETE_CONFIRMATION:
    "Confirmation and saving require all three flags together: --confirm --reviewer <name> --save <new-relative.json>.",
  INVALID_REVIEWER:
    "Invalid --reviewer value: provide a non-empty name (max 128 characters, no control characters).",
  UNSAFE_PATH:
    "Path must be a clean relative .json path inside the current working directory without symlinks, hardlinks, traversal, or non-regular files.",
  FILE_NOT_FOUND:
    "Candidate access rule file was not found inside the current working directory.",
  INPUT_TOO_LARGE:
    "Candidate access rule file exceeds the maximum allowed size (256 KiB).",
  INPUT_READ_FAILED:
    "Candidate access rule file could not be read safely.",
  INVALID_JSON:
    "Candidate access rule file is not valid UTF-8 JSON.",
  INVALID_ACCESS_RULE:
    "Candidate access rule does not satisfy the AccessRule 0.1.0 contract.",
  RULE_NOT_APPROVABLE:
    "Candidate access rule is incomplete or invalid for approval across all six required sections.",
  FILE_ALREADY_EXISTS:
    "Refusing to overwrite an existing file or reuse the input path for --save.",
  SAVE_FAILED:
    "Approved access rule could not be saved safely.",
});

const SAFE_ISSUE_MESSAGES: Record<AccessRuleValidationIssueCode, string> = Object.freeze({
  "ACCESS-RULE-TYPE": "Field has an unexpected JSON type.",
  "ACCESS-RULE-UNKNOWN-KEY": "Unexpected property is not allowed in AccessRule 0.1.0.",
  "ACCESS-RULE-SECRET-FORBIDDEN": "Sensitive field name is forbidden in an access rule.",
  "ACCESS-RULE-VERSION": "Unsupported or missing AccessRule schemaVersion.",
  "ACCESS-RULE-MISSING-FIELD": "Required field is missing or empty.",
  "ACCESS-RULE-INVALID-FIELD": "Field value does not satisfy the AccessRule contract.",
  "ACCESS-RULE-WRITE-NOT-ALLOWED": "Write operations and non-GET HTTP methods are not allowed.",
  "ACCESS-RULE-AMBIGUOUS": "Duplicate or ambiguous entry detected.",
  "ACCESS-RULE-CONTRADICTION": "Contradictory values detected across rule fields.",
  "ACCESS-RULE-UNKNOWN-IDENTITY": "Reference points to an undeclared identity.",
  "ACCESS-RULE-UNKNOWN-RECORD": "Reference points to an undeclared synthetic record.",
  "ACCESS-RULE-DERIVED-EXPECTATION-FORBIDDEN":
    "Expectations cannot be derived from existing policies or observed responses.",
  "ACCESS-RULE-AUTO-APPROVAL-FORBIDDEN": "Automatic or inferred approval is forbidden.",
  "ACCESS-RULE-APPROVAL-INCOMPLETE": "Human approval metadata is incomplete.",
  "ACCESS-RULE-MISSING-OWNER-CONTROL":
    "Approved rule requires at least one authenticated owner expecting HTTP 200 with their own record in both layers.",
  "ACCESS-RULE-NOT-APPROVED":
    "Rule is not explicitly approved across all six required sections.",
});

const SECTION_PROMPTS: Record<AccessRuleConfirmationSection, string> = Object.freeze({
  resource:
    "Confirm the database schema, table, primary ID column, GET route, collection key, and allowed response fields.",
  owner:
    "Confirm the column linking each record to its owning user (must differ from idColumn).",
  identities:
    "Confirm all synthetic authenticated and anonymous test identities, database roles, and UUIDs.",
  expectedRows:
    "Confirm the synthetic records and exact expected row UUIDs per identity in both database and API layers.",
  statuses:
    "Confirm the expected HTTP status code (200, 401, 403, or 404) for each identity without copying observed responses.",
  protectedFields:
    "Confirm which fields are forbidden in API responses (or confirm explicitly that none apply).",
});

const SECTION_TITLES: Record<AccessRuleConfirmationSection, string> = Object.freeze({
  resource: "Resource & API route",
  owner: "Owner linkage",
  identities: "Synthetic identities",
  expectedRows: "Expected rows",
  statuses: "Expected HTTP statuses",
  protectedFields: "Protected fields",
});

export interface AccessReviewIssue {
  code: AccessRuleValidationIssueCode;
  path: string;
  message: string;
}

export interface AccessReviewSectionSummary {
  section: AccessRuleConfirmationSection;
  title: string;
  complete: boolean;
  confirmed: boolean;
  actionRequired: string;
  details: Record<string, unknown>;
  issueCount: number;
}

export interface AccessReviewApprovalMetadata {
  confirmedBy: string;
  confirmedAt: string;
  confirmationSource: "explicit-human";
  confirmedSections: AccessRuleConfirmationSection[];
}

export interface AccessReviewJsonReport {
  contractVersion: typeof AGENT_JSON_CONTRACT_VERSION;
  command: typeof ACCESS_REVIEW_COMMAND;
  outcome: Extract<AgentJsonOutcome, "ok" | "error">;
  exitCode: 0 | 2;
  mode: "review" | "confirm-save";
  file: string | null;
  ruleId: string | null;
  schemaVersion: string | null;
  inputStatus: "draft" | "approved" | null;
  approvable: boolean;
  saved: boolean;
  savedPath: string | null;
  persistedApproval: boolean;
  pendingConfirmations: AccessRuleConfirmationSection[];
  existingApproval: AccessReviewApprovalMetadata | null;
  approval: ({ status: "approved" } & AccessReviewApprovalMetadata) | null;
  sections: AccessReviewSectionSummary[];
  candidateValidation: {
    validator: "validateApprovedAccessRule";
    valid: boolean;
    issueCount: number;
    issues: AccessReviewIssue[];
  };
  error?: {
    code: AccessReviewErrorCode;
    message: string;
  };
  diagnostics: AgentDiagnostic[];
  guarantees: {
    nonInteractive: true;
    localOnly: true;
    derivedFromPolicyOrResponse: false;
    overwritesPrevented: true;
    rawErrorsIncluded: false;
    invalidDataIncluded: false;
  };
}

interface ParsedAccessReviewArgs {
  file: string;
  json: boolean;
  confirm: boolean;
  reviewer?: string;
  save?: string;
}

type ParseResult =
  | { ok: true; value: ParsedAccessReviewArgs }
  | { ok: false; code: AccessReviewErrorCode; json: boolean };

class SafeReviewError extends Error {
  readonly code: AccessReviewErrorCode;

  constructor(code: AccessReviewErrorCode) {
    super(SAFE_ERROR_MESSAGES[code]);
    this.name = "SafeReviewError";
    this.code = code;
  }
}

function baseGuarantees(): AccessReviewJsonReport["guarantees"] {
  return {
    nonInteractive: true,
    localOnly: true,
    derivedFromPolicyOrResponse: false,
    overwritesPrevented: true,
    rawErrorsIncluded: false,
    invalidDataIncluded: false,
  };
}

function splitFlagAndValue(arg: string): { flag: string; inlineValue?: string } {
  const eqIndex = arg.indexOf("=");
  if (eqIndex === -1) return { flag: arg };
  return {
    flag: arg.slice(0, eqIndex),
    inlineValue: arg.slice(eqIndex + 1),
  };
}

function readOptionValue(
  args: string[],
  index: number,
  inlineValue: string | undefined,
): { ok: true; value: string; nextIndex: number } | { ok: false } {
  if (inlineValue !== undefined) {
    if (inlineValue.length === 0) return { ok: false };
    return { ok: true, value: inlineValue, nextIndex: index };
  }
  const next = args[index + 1];
  if (next === undefined || next.length === 0 || next.startsWith("-")) {
    return { ok: false };
  }
  return { ok: true, value: next, nextIndex: index + 1 };
}

function parseAccessReviewArgs(args: string[]): ParseResult {
  const json = hasJsonFlag(args);
  let file: string | undefined;
  let confirm = false;
  let reviewer: string | undefined;
  let save: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--") {
      if (i + 1 < args.length) {
        return { ok: false, code: "INVALID_ARGUMENTS", json };
      }
      break;
    }

    if (arg === "--json") {
      continue;
    }

    if (arg === "--confirm") {
      if (confirm) {
        return { ok: false, code: "INVALID_ARGUMENTS", json };
      }
      confirm = true;
      continue;
    }

    const { flag, inlineValue } = splitFlagAndValue(arg);

    if (flag === "--file") {
      if (file !== undefined) {
        return { ok: false, code: "INVALID_ARGUMENTS", json };
      }
      const read = readOptionValue(args, i, inlineValue);
      if (!read.ok) {
        return { ok: false, code: "INVALID_ARGUMENTS", json };
      }
      file = read.value;
      i = read.nextIndex;
      continue;
    }

    if (flag === "--reviewer") {
      if (reviewer !== undefined) {
        return { ok: false, code: "INVALID_ARGUMENTS", json };
      }
      const read = readOptionValue(args, i, inlineValue);
      if (!read.ok) {
        return { ok: false, code: "INVALID_ARGUMENTS", json };
      }
      reviewer = read.value;
      i = read.nextIndex;
      continue;
    }

    if (flag === "--save") {
      if (save !== undefined) {
        return { ok: false, code: "INVALID_ARGUMENTS", json };
      }
      const read = readOptionValue(args, i, inlineValue);
      if (!read.ok) {
        return { ok: false, code: "INVALID_ARGUMENTS", json };
      }
      save = read.value;
      i = read.nextIndex;
      continue;
    }

    return { ok: false, code: "INVALID_ARGUMENTS", json };
  }

  if (file === undefined) {
    return { ok: false, code: "INVALID_ARGUMENTS", json };
  }

  const providedConfirmFlags =
    (confirm ? 1 : 0) + (reviewer !== undefined ? 1 : 0) + (save !== undefined ? 1 : 0);
  if (providedConfirmFlags > 0 && providedConfirmFlags < 3) {
    return { ok: false, code: "INCOMPLETE_CONFIRMATION", json };
  }

  let normalizedReviewer: string | undefined;
  if (reviewer !== undefined) {
    if (CONTROL_CHAR_RE.test(reviewer)) {
      return { ok: false, code: "INVALID_REVIEWER", json };
    }
    const trimmed = reviewer.trim();
    if (trimmed.length === 0 || trimmed.length > MAX_REVIEWER_LENGTH) {
      return { ok: false, code: "INVALID_REVIEWER", json };
    }
    normalizedReviewer = trimmed;
  }

  return {
    ok: true,
    value: {
      file,
      json,
      confirm,
      reviewer: normalizedReviewer,
      save,
    },
  };
}

function normalizeRelativeJsonPath(rawPath: string): { normalized: string; segments: string[] } {
  if (
    rawPath.length === 0 ||
    rawPath.length > MAX_PATH_LENGTH ||
    CONTROL_CHAR_RE.test(rawPath) ||
    rawPath.includes("\\") ||
    rawPath.includes("://") ||
    isAbsolute(rawPath) ||
    rawPath.startsWith("/") ||
    /^[a-zA-Z]:/.test(rawPath) ||
    rawPath.endsWith("/")
  ) {
    throw new SafeReviewError("UNSAFE_PATH");
  }

  const rawSegments = rawPath.split("/");
  const segments: string[] = [];
  for (let i = 0; i < rawSegments.length; i++) {
    const seg = rawSegments[i]!;
    if (seg.length === 0 || seg === "..") {
      throw new SafeReviewError("UNSAFE_PATH");
    }
    if (seg === ".") {
      if (segments.length === 0 && i < rawSegments.length - 1) {
        continue;
      }
      throw new SafeReviewError("UNSAFE_PATH");
    }
    segments.push(seg);
  }

  if (segments.length === 0) {
    throw new SafeReviewError("UNSAFE_PATH");
  }
  const fileName = segments[segments.length - 1]!;
  if (!fileName.endsWith(".json") || fileName === ".json") {
    throw new SafeReviewError("UNSAFE_PATH");
  }

  return {
    normalized: segments.join("/"),
    segments,
  };
}

function resolveRealCwd(cwd: string): string {
  try {
    const real = realpathSync(cwd);
    const st = lstatSync(real);
    if (!st.isDirectory()) {
      throw new SafeReviewError("UNSAFE_PATH");
    }
    return real;
  } catch (err) {
    if (err instanceof SafeReviewError) throw err;
    throw new SafeReviewError("UNSAFE_PATH");
  }
}

function assertContainedInDir(realBase: string, candidatePath: string): void {
  const rel = relative(realBase, candidatePath);
  if (rel.length === 0 || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new SafeReviewError("UNSAFE_PATH");
  }
}

function getErrnoCode(error: unknown): string | undefined {
  if (error && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function readCandidateRuleFile(
  realCwd: string,
  segments: string[],
  normalizedPath: string,
): unknown {
  let current = realCwd;
  for (let i = 0; i < segments.length - 1; i++) {
    current = join(current, segments[i]!);
    let st;
    try {
      st = lstatSync(current);
    } catch (err) {
      if (getErrnoCode(err) === "ENOENT") {
        throw new SafeReviewError("FILE_NOT_FOUND");
      }
      throw new SafeReviewError("INPUT_READ_FAILED");
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new SafeReviewError("UNSAFE_PATH");
    }
  }

  const absPath = join(realCwd, ...segments);
  assertContainedInDir(realCwd, absPath);

  let preStat;
  try {
    preStat = lstatSync(absPath);
  } catch (err) {
    if (getErrnoCode(err) === "ENOENT") {
      throw new SafeReviewError("FILE_NOT_FOUND");
    }
    throw new SafeReviewError("INPUT_READ_FAILED");
  }

  if (preStat.isSymbolicLink() || !preStat.isFile() || preStat.nlink > 1) {
    throw new SafeReviewError("UNSAFE_PATH");
  }
  if (preStat.size > MAX_ACCESS_RULE_BYTES) {
    throw new SafeReviewError("INPUT_TOO_LARGE");
  }

  const openFlags =
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
  let fd: number | undefined;
  let contentBuffer: Buffer;
  try {
    fd = openSync(absPath, openFlags);
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile() || fdStat.nlink > 1) {
      throw new SafeReviewError("UNSAFE_PATH");
    }
    if (fdStat.size > MAX_ACCESS_RULE_BYTES) {
      throw new SafeReviewError("INPUT_TOO_LARGE");
    }

    let realFile: string;
    try {
      realFile = realpathSync(absPath);
    } catch {
      throw new SafeReviewError("UNSAFE_PATH");
    }
    assertContainedInDir(realCwd, realFile);
    if (realFile !== join(realCwd, normalizedPath)) {
      throw new SafeReviewError("UNSAFE_PATH");
    }

    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(64 * 1024);
    let totalBytes = 0;
    while (true) {
      const bytesRead = readSync(fd, buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      totalBytes += bytesRead;
      if (totalBytes > MAX_ACCESS_RULE_BYTES) {
        throw new SafeReviewError("INPUT_TOO_LARGE");
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }
    contentBuffer = Buffer.concat(chunks, totalBytes);
  } catch (err) {
    if (err instanceof SafeReviewError) throw err;
    const errno = getErrnoCode(err);
    if (errno === "ELOOP") throw new SafeReviewError("UNSAFE_PATH");
    if (errno === "ENOENT") throw new SafeReviewError("FILE_NOT_FOUND");
    throw new SafeReviewError("INPUT_READ_FAILED");
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(contentBuffer);
  } catch {
    throw new SafeReviewError("INVALID_JSON");
  }
  if (text.trim().length === 0) {
    throw new SafeReviewError("INVALID_JSON");
  }

  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new SafeReviewError("INVALID_JSON");
  }
}

function preflightSaveTarget(
  realCwd: string,
  saveSegments: string[],
  inputNormalized: string,
  saveNormalized: string,
): void {
  if (saveNormalized === inputNormalized) {
    throw new SafeReviewError("FILE_ALREADY_EXISTS");
  }

  let current = realCwd;
  for (let i = 0; i < saveSegments.length - 1; i++) {
    current = join(current, saveSegments[i]!);
    let st;
    try {
      st = lstatSync(current);
    } catch (err) {
      if (getErrnoCode(err) === "ENOENT") {
        // Remaining parent directories do not exist yet; we only create them after validation passes.
        return;
      }
      throw new SafeReviewError("SAVE_FAILED");
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new SafeReviewError("UNSAFE_PATH");
    }
  }

  const absTarget = join(realCwd, ...saveSegments);
  assertContainedInDir(realCwd, absTarget);

  try {
    const existing = lstatSync(absTarget);
    if (existing.isSymbolicLink()) {
      throw new SafeReviewError("UNSAFE_PATH");
    }
    throw new SafeReviewError("FILE_ALREADY_EXISTS");
  } catch (err) {
    if (err instanceof SafeReviewError) throw err;
    if (getErrnoCode(err) === "ENOENT") {
      return;
    }
    throw new SafeReviewError("SAVE_FAILED");
  }
}

function saveApprovedRuleExclusive(
  realCwd: string,
  saveSegments: string[],
  rule: ApprovedAccessRule,
): void {
  let current = realCwd;
  for (let i = 0; i < saveSegments.length - 1; i++) {
    current = join(current, saveSegments[i]!);
    let st;
    try {
      st = lstatSync(current);
    } catch (err) {
      if (getErrnoCode(err) !== "ENOENT") {
        throw new SafeReviewError("SAVE_FAILED");
      }
      try {
        mkdirSync(current, { mode: 0o755 });
        st = lstatSync(current);
      } catch (mkdirErr) {
        if (getErrnoCode(mkdirErr) === "EEXIST") {
          try {
            st = lstatSync(current);
          } catch {
            throw new SafeReviewError("SAVE_FAILED");
          }
        } else {
          throw new SafeReviewError("SAVE_FAILED");
        }
      }
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new SafeReviewError("UNSAFE_PATH");
    }
    let realParent: string;
    try {
      realParent = realpathSync(current);
    } catch {
      throw new SafeReviewError("UNSAFE_PATH");
    }
    assertContainedInDir(realCwd, realParent);
  }

  const absTarget = join(realCwd, ...saveSegments);
  assertContainedInDir(realCwd, absTarget);

  const payload = Buffer.from(`${JSON.stringify(rule, null, 2)}\n`, "utf8");
  const openFlags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_EXCL |
    (constants.O_NOFOLLOW ?? 0);

  let fd: number | undefined;
  let created = false;
  try {
    fd = openSync(absTarget, openFlags, 0o644);
    created = true;
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile()) {
      throw new SafeReviewError("UNSAFE_PATH");
    }
    let offset = 0;
    while (offset < payload.length) {
      offset += writeSync(fd, payload, offset, payload.length - offset);
    }
  } catch (err) {
    if (created) {
      try {
        unlinkSync(absTarget);
      } catch {
        // Ignore cleanup failure.
      }
    }
    if (err instanceof SafeReviewError) throw err;
    const errno = getErrnoCode(err);
    if (errno === "EEXIST") throw new SafeReviewError("FILE_ALREADY_EXISTS");
    if (errno === "ELOOP") throw new SafeReviewError("UNSAFE_PATH");
    throw new SafeReviewError("SAVE_FAILED");
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

function sanitizeIssuePath(
  rawPath: string,
  code: AccessRuleValidationIssueCode,
): string {
  if (rawPath.length === 0) return "$";
  if (rawPath.length > 128) return "$";

  const parts = rawPath.split(".");
  const sanitized: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]!;
    const isLast = i === parts.length - 1;
    if (isLast && code === "ACCESS-RULE-SECRET-FORBIDDEN") {
      sanitized.push("<forbidden>");
      continue;
    }
    if (isLast && code === "ACCESS-RULE-UNKNOWN-KEY") {
      sanitized.push("<unknown>");
      continue;
    }
    if (!VALID_PATH_SEGMENT_RE.test(part)) {
      sanitized.push("<unknown>");
      continue;
    }
    const baseKey = part.replace(/\[\d+\]$/, "");
    if (!KNOWN_RULE_KEYS.has(baseKey)) {
      sanitized.push("<unknown>");
      continue;
    }
    sanitized.push(part);
  }
  return sanitized.join(".");
}

function sanitizeIssues(issues: AccessRuleValidationIssue[]): AccessReviewIssue[] {
  return issues.map((issue) => ({
    code: issue.code,
    path: sanitizeIssuePath(issue.path, issue.code),
    message: SAFE_ISSUE_MESSAGES[issue.code],
  }));
}

function mapIssueToSection(path: string): AccessRuleConfirmationSection | null {
  if (path === "resource.ownerColumn") return "owner";
  if (path.startsWith("resource.") || path === "resource") return "resource";
  if (path.startsWith("api.protectedFields")) return "protectedFields";
  if (path.startsWith("api.")) return "resource";
  if (path.startsWith("identities")) return "identities";
  if (path.startsWith("records")) return "expectedRows";
  if (path.includes("expectedStatus")) return "statuses";
  if (path.startsWith("expectations")) return "expectedRows";
  return null;
}

function buildSectionSummaries(
  rule: AccessRule,
  issues: AccessReviewIssue[],
  persistedApproval: boolean,
): AccessReviewSectionSummary[] {
  const issuesBySection = new Map<AccessRuleConfirmationSection, number>();
  for (const issue of issues) {
    const section = mapIssueToSection(issue.path);
    if (section) {
      issuesBySection.set(section, (issuesBySection.get(section) ?? 0) + 1);
    }
  }

  const confirmedSet = new Set<AccessRuleConfirmationSection>(
    persistedApproval
      ? ACCESS_RULE_CONFIRMATION_SECTIONS
      : isApprovedAccessRule(rule)
        ? rule.approval.confirmedSections
        : [],
  );

  const expectationsById = new Map(rule.expectations.map((exp) => [exp.identityId, exp]));
  const hasAuthenticated = rule.identities.some((id) => id.kind === "authenticated");

  const sectionDefs: Array<{
    section: AccessRuleConfirmationSection;
    dataComplete: boolean;
    details: Record<string, unknown>;
    actionNote?: string;
  }> = [
    {
      section: "resource",
      dataComplete:
        rule.resource.name !== null &&
        rule.resource.schema !== null &&
        rule.resource.table !== null &&
        rule.resource.idColumn !== null &&
        rule.api.method !== null &&
        rule.api.path !== null &&
        rule.api.collectionKey !== null &&
        rule.api.allowedFields.length > 0,
      details: {
        name: rule.resource.name,
        schema: rule.resource.schema,
        table: rule.resource.table,
        idColumn: rule.resource.idColumn,
        apiMethod: rule.api.method,
        apiPath: rule.api.path,
        collectionKey: rule.api.collectionKey,
        allowedFields: [...rule.api.allowedFields],
      },
    },
    {
      section: "owner",
      dataComplete:
        rule.resource.ownerColumn !== null &&
        rule.resource.idColumn !== null &&
        rule.resource.ownerColumn.toLowerCase() !== rule.resource.idColumn.toLowerCase(),
      details: {
        ownerColumn: rule.resource.ownerColumn,
        idColumn: rule.resource.idColumn,
      },
    },
    {
      section: "identities",
      dataComplete: rule.identities.length > 0 && hasAuthenticated,
      details: {
        count: rule.identities.length,
        identities: rule.identities.map((id) => ({
          id: id.id,
          kind: id.kind,
          dbRole: id.dbRole,
          ...(id.userId !== undefined ? { userId: id.userId } : {}),
        })),
      },
    },
    {
      section: "expectedRows",
      dataComplete:
        rule.records.length > 0 &&
        rule.identities.length > 0 &&
        rule.identities.every((id) => expectationsById.has(id.id)),
      details: {
        recordCount: rule.records.length,
        records: rule.records.map((rec) => ({
          id: rec.id,
          ownerIdentityId: rec.ownerIdentityId,
        })),
        expectations: rule.expectations.map((exp) => ({
          identityId: exp.identityId,
          databaseExpectedRowIds: [...exp.database.expectedRowIds],
          apiExpectedRowIds: [...exp.api.expectedRowIds],
        })),
      },
    },
    {
      section: "statuses",
      dataComplete:
        rule.identities.length > 0 &&
        rule.identities.every((id) => expectationsById.has(id.id)),
      details: {
        statuses: rule.expectations.map((exp) => ({
          identityId: exp.identityId,
          expectedStatus: exp.api.expectedStatus,
        })),
      },
    },
    {
      section: "protectedFields",
      dataComplete: true,
      details: {
        protectedFields: [...rule.api.protectedFields],
      },
      actionNote:
        rule.api.protectedFields.length === 0
          ? "No protected fields listed yet. Explicitly confirm none apply or add forbidden fields before approving."
          : undefined,
    },
  ];

  return sectionDefs.map((def) => {
    const issueCount = issuesBySection.get(def.section) ?? 0;
    const complete = def.dataComplete && issueCount === 0;
    const confirmed = persistedApproval || (confirmedSet.has(def.section) && complete);
    const actionRequired = !complete
      ? `Complete/fix required fields for "${def.section}" before confirming.`
      : confirmed
        ? def.section === "protectedFields" && def.actionNote
          ? def.actionNote
          : "Confirmed in existing rule metadata."
        : def.actionNote ?? SECTION_PROMPTS[def.section];

    return {
      section: def.section,
      title: SECTION_TITLES[def.section],
      complete,
      confirmed,
      actionRequired,
      details: def.details,
      issueCount,
    };
  });
}

function buildErrorDiagnostics(
  code: AccessReviewErrorCode,
  message: string,
  issues: AccessReviewIssue[],
  file: string | null,
): AgentDiagnostic[] {
  if (issues.length > 0) {
    return issues.map((issue) => ({
      code: issue.code,
      kind: "error",
      severity: "error",
      message: issue.message,
      ...(file ? { file } : {}),
      path: issue.path,
    }));
  }
  return [
    {
      code,
      kind: "error",
      severity: "error",
      message,
      ...(file ? { file } : {}),
    },
  ];
}

function formatTextReport(report: AccessReviewJsonReport): string {
  const lines: string[] = [];
  const modeLabel =
    report.mode === "confirm-save" ? "confirm-save" : "review (read-only)";
  const statusLabel =
    report.exitCode === 0
      ? styleAnsi("OK", "ok")
      : styleAnsi("INVALID", "fail");

  lines.push(
    `${styleAnsi("LUREGATE", "brand")} rule review · mode=${modeLabel} · status=${statusLabel} (exit ${report.exitCode})`,
  );
  if (report.file) lines.push(`File             : ${report.file}`);
  if (report.ruleId) lines.push(`Rule ID          : ${report.ruleId}`);
  if (report.inputStatus) lines.push(`Input status     : ${report.inputStatus}`);
  lines.push(`Approvable       : ${report.approvable ? "yes" : "no"}`);
  lines.push(`Saved            : ${report.saved ? `yes (${report.savedPath})` : "no"}`);
  lines.push(`Persisted        : ${report.persistedApproval ? "yes" : "no"}`);

  if (report.existingApproval && !report.persistedApproval) {
    lines.push(
      `Existing approval: confirmedBy=${report.existingApproval.confirmedBy}, confirmedAt=${report.existingApproval.confirmedAt} (not re-persisted by this review)`,
    );
  }
  if (report.approval && report.persistedApproval) {
    lines.push(
      `Saved approval   : confirmedBy=${report.approval.confirmedBy}, confirmedAt=${report.approval.confirmedAt}`,
    );
  }

  if (report.sections.length > 0) {
    lines.push("");
    lines.push("Six confirmation sections:");
    for (let i = 0; i < report.sections.length; i++) {
      const s = report.sections[i]!;
      const state = !s.complete
        ? styleAnsi("NEEDS INPUT", "fail")
        : s.confirmed
          ? styleAnsi("CONFIRMED", "ok")
          : styleAnsi("TO CONFIRM", "lure");
      lines.push(`  ${i + 1}. ${s.section} (${s.title}) — ${state}`);
      lines.push(`     Action: ${s.actionRequired}`);
      lines.push(`     Values: ${JSON.stringify(s.details)}`);
    }
  }

  if (report.candidateValidation.issues.length > 0) {
    lines.push("");
    lines.push("Validation issues:");
    for (const issue of report.candidateValidation.issues) {
      lines.push(`  - [${issue.code}] ${issue.path}: ${issue.message}`);
    }
  }

  if (report.error) {
    lines.push("");
    lines.push(`Error            : ${report.error.code}`);
    lines.push(`Detail           : ${report.error.message}`);
  } else if (report.approvable && report.mode === "review" && report.file) {
    lines.push("");
    lines.push("No file was written and no persistent approval was created.");
    lines.push(
      `To confirm and save: luregate rule review --file ${report.file} --confirm --reviewer <name> --save <new-relative.json>`,
    );
  }

  lines.push("");
  lines.push("Scope            : non-interactive; local only; no overwrite; no raw errors or invalid data.");
  return lines.join("\n");
}

function emitReport(
  report: AccessReviewJsonReport,
  json: boolean,
): number {
  if (json) {
    console.log(JSON.stringify(report, null, 2));
  } else if (report.exitCode === 2 && report.sections.length === 0 && report.error) {
    console.error(`luregate rule review: ${report.error.code} — ${report.error.message}`);
  } else {
    console.log(formatTextReport(report));
  }
  return report.exitCode;
}

function buildErrorReport(params: {
  mode: "review" | "confirm-save";
  code: AccessReviewErrorCode;
  file?: string | null;
  rule?: AccessRule;
  issues?: AccessReviewIssue[];
  sections?: AccessReviewSectionSummary[];
}): AccessReviewJsonReport {
  const message = SAFE_ERROR_MESSAGES[params.code];
  const issues = params.issues ?? [];
  const file = params.file ?? null;
  const rule = params.rule;
  const existingApproval: AccessReviewApprovalMetadata | null =
    rule && isApprovedAccessRule(rule)
      ? {
          confirmedBy: rule.approval.confirmedBy,
          confirmedAt: rule.approval.confirmedAt,
          confirmationSource: rule.approval.confirmationSource,
          confirmedSections: [...rule.approval.confirmedSections],
        }
      : null;

  return {
    contractVersion: AGENT_JSON_CONTRACT_VERSION,
    command: ACCESS_REVIEW_COMMAND,
    outcome: "error",
    exitCode: 2,
    mode: params.mode,
    file,
    ruleId: rule ? rule.ruleId : null,
    schemaVersion: rule ? rule.schemaVersion : null,
    inputStatus: rule ? rule.status : null,
    approvable: false,
    saved: false,
    savedPath: null,
    persistedApproval: false,
    pendingConfirmations: rule ? [...rule.pendingConfirmations] : [],
    existingApproval,
    approval: null,
    sections: params.sections ?? [],
    candidateValidation: {
      validator: "validateApprovedAccessRule",
      valid: false,
      issueCount: issues.length,
      issues,
    },
    error: {
      code: params.code,
      message,
    },
    diagnostics: buildErrorDiagnostics(params.code, message, issues, file),
    guarantees: baseGuarantees(),
  };
}

function buildCandidateForApproval(
  rule: AccessRule,
  reviewer: string,
  confirmedAt: string,
): Record<string, unknown> {
  return {
    schemaVersion: rule.schemaVersion,
    ruleId: rule.ruleId,
    status: "approved",
    operation: rule.operation,
    resource: { ...rule.resource },
    api: {
      ...rule.api,
      allowedFields: [...rule.api.allowedFields],
      protectedFields: [...rule.api.protectedFields],
    },
    identities: rule.identities.map((id) => ({ ...id })),
    records: rule.records.map((rec) => ({ ...rec })),
    expectations: rule.expectations.map((exp) => ({
      identityId: exp.identityId,
      database: { expectedRowIds: [...exp.database.expectedRowIds] },
      api: {
        expectedStatus: exp.api.expectedStatus,
        expectedRowIds: [...exp.api.expectedRowIds],
      },
    })),
    source: {
      kind: rule.source.kind,
      ...(rule.source.schemaFiles !== undefined ? { schemaFiles: [...rule.source.schemaFiles] } : {}),
      ...(rule.source.routeFiles !== undefined ? { routeFiles: [...rule.source.routeFiles] } : {}),
      derivedFromPolicyOrResponse: rule.source.derivedFromPolicyOrResponse,
    },
    approval: {
      status: "approved",
      confirmedBy: reviewer,
      confirmedAt,
      confirmationSource: "explicit-human",
      confirmedSections: [...ACCESS_RULE_CONFIRMATION_SECTIONS],
    },
    pendingConfirmations: [],
  };
}

/**
 * Non-interactive review and opt-in approval/save handler for `luregate rule review`.
 * Receives arguments AFTER `luregate rule review`.
 */
export async function runAccessReview(args: string[]): Promise<number> {
  const parsedArgs = parseAccessReviewArgs(args);
  if (!parsedArgs.ok) {
    return emitReport(
      buildErrorReport({
        mode: "review",
        code: parsedArgs.code,
      }),
      parsedArgs.json,
    );
  }

  const { file, json, confirm, reviewer, save } = parsedArgs.value;
  const mode: "review" | "confirm-save" = confirm ? "confirm-save" : "review";

  let realCwd: string;
  let inputNormalized: string;
  let inputSegments: string[];
  let saveNormalized: string | undefined;
  let saveSegments: string[] | undefined;

  try {
    realCwd = resolveRealCwd(process.cwd());
    const normalizedInput = normalizeRelativeJsonPath(file);
    inputNormalized = normalizedInput.normalized;
    inputSegments = normalizedInput.segments;
  } catch (err) {
    const code = err instanceof SafeReviewError ? err.code : "UNSAFE_PATH";
    return emitReport(buildErrorReport({ mode, code }), json);
  }

  if (confirm && save !== undefined) {
    try {
      const normalizedSave = normalizeRelativeJsonPath(save);
      saveNormalized = normalizedSave.normalized;
      saveSegments = normalizedSave.segments;
      preflightSaveTarget(realCwd, saveSegments, inputNormalized, saveNormalized);
    } catch (err) {
      const code = err instanceof SafeReviewError ? err.code : "UNSAFE_PATH";
      return emitReport(buildErrorReport({ mode, code, file: inputNormalized }), json);
    }
  }

  let rawRule: unknown;
  try {
    rawRule = readCandidateRuleFile(realCwd, inputSegments, inputNormalized);
  } catch (err) {
    const code = err instanceof SafeReviewError ? err.code : "INPUT_READ_FAILED";
    return emitReport(
      buildErrorReport({
        mode,
        code,
        file: code === "UNSAFE_PATH" ? null : inputNormalized,
      }),
      json,
    );
  }

  const baseValidation = validateAccessRule(rawRule);
  if (!baseValidation.valid || !baseValidation.rule) {
    return emitReport(
      buildErrorReport({
        mode,
        code: "INVALID_ACCESS_RULE",
        file: inputNormalized,
        issues: sanitizeIssues(baseValidation.issues),
      }),
      json,
    );
  }

  const rule = baseValidation.rule;
  const existingApproval: AccessReviewApprovalMetadata | null = isApprovedAccessRule(rule)
    ? {
        confirmedBy: rule.approval.confirmedBy,
        confirmedAt: rule.approval.confirmedAt,
        confirmationSource: rule.approval.confirmationSource,
        confirmedSections: [...rule.approval.confirmedSections],
      }
    : null;

  const confirmedAt = new Date().toISOString();
  const candidateReviewer =
    mode === "confirm-save" && reviewer !== undefined
      ? reviewer
      : existingApproval?.confirmedBy ?? REVIEW_VALIDATION_PLACEHOLDER;

  const candidateObject = buildCandidateForApproval(rule, candidateReviewer, confirmedAt);
  const approvalValidation = validateApprovedAccessRule(candidateObject);

  if (!approvalValidation.valid || !approvalValidation.rule) {
    const safeIssues = sanitizeIssues(approvalValidation.issues);
    const sections = buildSectionSummaries(rule, safeIssues, false);
    return emitReport(
      buildErrorReport({
        mode,
        code: "RULE_NOT_APPROVABLE",
        file: inputNormalized,
        rule,
        issues: safeIssues,
        sections,
      }),
      json,
    );
  }

  if (mode === "confirm-save" && saveSegments !== undefined && saveNormalized !== undefined) {
    try {
      saveApprovedRuleExclusive(realCwd, saveSegments, approvalValidation.rule);
    } catch (err) {
      const code = err instanceof SafeReviewError ? err.code : "SAVE_FAILED";
      const sections = buildSectionSummaries(rule, [], false);
      return emitReport(
        buildErrorReport({
          mode,
          code,
          file: inputNormalized,
          rule,
          sections,
        }),
        json,
      );
    }

    const savedRule = approvalValidation.rule;
    const savedApproval: { status: "approved" } & AccessReviewApprovalMetadata = {
      status: "approved",
      confirmedBy: savedRule.approval.confirmedBy,
      confirmedAt: savedRule.approval.confirmedAt,
      confirmationSource: savedRule.approval.confirmationSource,
      confirmedSections: [...savedRule.approval.confirmedSections],
    };

    const report: AccessReviewJsonReport = {
      contractVersion: AGENT_JSON_CONTRACT_VERSION,
      command: ACCESS_REVIEW_COMMAND,
      outcome: "ok",
      exitCode: 0,
      mode: "confirm-save",
      file: inputNormalized,
      ruleId: savedRule.ruleId,
      schemaVersion: savedRule.schemaVersion,
      inputStatus: rule.status,
      approvable: true,
      saved: true,
      savedPath: saveNormalized,
      persistedApproval: true,
      pendingConfirmations: [],
      existingApproval,
      approval: savedApproval,
      sections: buildSectionSummaries(savedRule, [], true),
      candidateValidation: {
        validator: "validateApprovedAccessRule",
        valid: true,
        issueCount: 0,
        issues: [],
      },
      diagnostics: [],
      guarantees: baseGuarantees(),
    };
    return emitReport(report, json);
  }

  const report: AccessReviewJsonReport = {
    contractVersion: AGENT_JSON_CONTRACT_VERSION,
    command: ACCESS_REVIEW_COMMAND,
    outcome: "ok",
    exitCode: 0,
    mode: "review",
    file: inputNormalized,
    ruleId: rule.ruleId,
    schemaVersion: rule.schemaVersion,
    inputStatus: rule.status,
    approvable: true,
    saved: false,
    savedPath: null,
    persistedApproval: false,
    pendingConfirmations: [...rule.pendingConfirmations],
    existingApproval,
    approval: null,
    sections: buildSectionSummaries(rule, [], false),
    candidateValidation: {
      validator: "validateApprovedAccessRule",
      valid: true,
      issueCount: 0,
      issues: [],
    },
    diagnostics: [],
    guarantees: baseGuarantees(),
  };
  return emitReport(report, json);
}
