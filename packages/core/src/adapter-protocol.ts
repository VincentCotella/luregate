import { redactSecretText, sanitizeJsonParseError } from "./config-redact.js";
import type { CheckEvidenceKind, Finding, FindingStatus, Severity } from "./types.js";

/**
 * Experimental pilot (Milestone 6): versioned JSON-lines contract for operator-installed
 * external adapter executables. This module is pure: it never touches the filesystem,
 * the environment, subprocesses or the network. Spawning adapter processes, enforcing
 * wall-clock timeouts at the process level and OS-level isolation belong to a future host
 * runner; see docs/adapter-protocol.md for the contract and its security rules.
 */

export const ADAPTER_PROTOCOL_VERSION = "0.1.0" as const;
export type AdapterProtocolVersion = typeof ADAPTER_PROTOCOL_VERSION;

export const ADAPTER_PROTOCOL_SCHEMA_ID =
  "https://luregate.dev/schemas/luregate.adapter-protocol.0.1.0.schema.json" as const;

/** Maximum size of one JSON-lines frame (request or response), in UTF-8 bytes. */
export const ADAPTER_PROTOCOL_MAX_LINE_BYTES = 4 * 1024 * 1024;

/** Bounded input/output limits, mirrored by the published JSON Schema. */
export const ADAPTER_PROTOCOL_LIMITS = Object.freeze({
  maxFindingsPerResponse: 200,
  maxDiagnosticsPerResponse: 50,
  maxShortTextLength: 200,
  maxMediumTextLength: 1000,
  maxLongTextLength: 2000,
  maxPathLength: 1024,
  maxAdapterIdLength: 64,
  maxAdapterVersionLength: 64,
  maxIdentifierLength: 128,
  maxTimeoutMs: 3_600_000,
});

export const ADAPTER_REQUEST_KINDS = Object.freeze(["describe", "run"] as const);
export type AdapterRequestKind = (typeof ADAPTER_REQUEST_KINDS)[number];

export const ADAPTER_RESPONSE_KINDS = Object.freeze(["describe", "result", "error"] as const);
export type AdapterResponseKind = (typeof ADAPTER_RESPONSE_KINDS)[number];

export const ADAPTER_RESPONSE_STATUSES = Object.freeze(["ok", "incomplete", "skipped", "error"] as const);
export type AdapterResponseStatus = (typeof ADAPTER_RESPONSE_STATUSES)[number];

export const ADAPTER_DIAGNOSTIC_SEVERITIES = Object.freeze(["error", "warning", "info"] as const);
export type AdapterDiagnosticSeverity = (typeof ADAPTER_DIAGNOSTIC_SEVERITIES)[number];

/** Evidence kinds that can only be produced through a network or database connection. */
export const NETWORK_EVIDENCE_KINDS: readonly CheckEvidenceKind[] = Object.freeze([
  "http-status",
  "live-database",
]);

export interface AdapterRequest {
  readonly protocolVersion: AdapterProtocolVersion;
  readonly kind: AdapterRequestKind;
  readonly target: string;
  readonly offline: boolean;
  readonly timeoutMs: number;
  readonly config: Readonly<Record<string, unknown>>;
}

export interface AdapterDescriptor {
  readonly id: string;
  readonly version: string;
  readonly requiresNetwork: boolean;
}

export interface AdapterFinding {
  readonly ruleId: string;
  readonly status: FindingStatus;
  readonly severity: Severity;
  readonly title: string;
  readonly summary: string;
  readonly evidence: string;
  readonly evidenceKind?: CheckEvidenceKind;
  readonly file?: string;
  readonly line?: number;
  readonly assistantPrompt?: string;
}

export interface AdapterDiagnostic {
  readonly code: string;
  readonly severity: AdapterDiagnosticSeverity;
  readonly message: string;
  readonly file?: string;
  readonly line?: number;
}

export interface AdapterDescribeResponse {
  readonly protocolVersion: AdapterProtocolVersion;
  readonly kind: "describe";
  readonly adapter: AdapterDescriptor;
  readonly status: "ok";
  readonly findings: readonly AdapterFinding[];
  readonly diagnostics: readonly AdapterDiagnostic[];
}

export interface AdapterResultResponse {
  readonly protocolVersion: AdapterProtocolVersion;
  readonly kind: "result";
  readonly adapter: AdapterDescriptor;
  readonly status: AdapterResponseStatus;
  readonly findings: readonly AdapterFinding[];
  readonly diagnostics: readonly AdapterDiagnostic[];
}

export interface AdapterErrorResponse {
  readonly protocolVersion: AdapterProtocolVersion;
  readonly kind: "error";
  readonly adapter: AdapterDescriptor;
  readonly status: "error";
  readonly findings: readonly AdapterFinding[];
  readonly diagnostics: readonly AdapterDiagnostic[];
}

export type AdapterResponse = AdapterDescribeResponse | AdapterResultResponse | AdapterErrorResponse;

export type AdapterProtocolIssueCode =
  | "ADAPTER-PROTOCOL-TYPE"
  | "ADAPTER-PROTOCOL-VERSION"
  | "ADAPTER-PROTOCOL-KIND"
  | "ADAPTER-PROTOCOL-FIELD"
  | "ADAPTER-PROTOCOL-UNEXPECTED-FIELD"
  | "ADAPTER-PROTOCOL-STATUS"
  | "ADAPTER-PROTOCOL-RULE-ID"
  | "ADAPTER-PROTOCOL-PATH"
  | "ADAPTER-PROTOCOL-OFFLINE-NETWORK"
  | "ADAPTER-PROTOCOL-OFFLINE-EVIDENCE"
  | "ADAPTER-PROTOCOL-HANDLER"
  | "ADAPTER-PROTOCOL-TIMEOUT"
  | "ADAPTER-PROTOCOL-SECRET-LEAK";

export interface AdapterProtocolIssue {
  readonly code: AdapterProtocolIssueCode;
  /** JSON-pointer-like location inside the message, e.g. "/findings/0/file". */
  readonly path: string;
  /** Redacted explanation; never echoes raw secrets or absolute paths. */
  readonly message: string;
}

export type AdapterValidationResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly issues: readonly AdapterProtocolIssue[] };

export type AdapterRequestValidationResult = AdapterValidationResult<AdapterRequest>;
export type AdapterResponseValidationResult = AdapterValidationResult<AdapterResponse>;

const ADAPTER_ID_RE = /^[a-z][a-z0-9-]*$/;
const ADAPTER_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._+-]*$/;
const UPPERCASE_IDENTIFIER_RE = /^[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f]/;
const WINDOWS_DRIVE_RE = /^[A-Za-z]:/;
const PATH_SEGMENT_RE = /^\.{0,2}[^./\\\u0000-\u0020][^/\\\u0000-\u001f]*$/u;
const NON_WHITESPACE_RE = /\S/;
const FINDING_STATUSES: readonly FindingStatus[] = Object.freeze(["pass", "fail", "incomplete", "skipped"]);
const SEVERITIES: readonly Severity[] = Object.freeze(["critical", "high", "medium", "info"]);
const EVIDENCE_KINDS: readonly CheckEvidenceKind[] = Object.freeze([
  "external-scanner",
  "http-status",
  "live-database",
  "static-sql",
  "secret-scan",
  "configuration",
]);

const REQUEST_FIELDS = new Set(["protocolVersion", "kind", "target", "offline", "timeoutMs", "config"]);
const RESPONSE_FIELDS = new Set(["protocolVersion", "kind", "adapter", "status", "findings", "diagnostics"]);
const DESCRIPTOR_FIELDS = new Set(["id", "version", "requiresNetwork"]);
const FINDING_FIELDS = new Set([
  "ruleId",
  "status",
  "severity",
  "title",
  "summary",
  "evidence",
  "evidenceKind",
  "file",
  "line",
  "assistantPrompt",
]);
const DIAGNOSTIC_FIELDS = new Set(["code", "severity", "message", "file", "line"]);

const ABSOLUTE_POSIX_PATH_RE = /(^|[\s"'(=[,{])\/(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+/g;
const WINDOWS_ABSOLUTE_PATH_RE = /\b[A-Za-z]:\\(?:[^\\\s"']*\\)*[^\\\s"']+/g;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isOneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T {
  return typeof value === "string" && (allowed as readonly string[]).includes(value);
}

function isIntegerInRange(value: unknown, min: number, max: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= min && value <= max;
}

function isBoundedText(value: unknown, maxLength: number): value is string {
  return typeof value === "string" && value.length <= maxLength && NON_WHITESPACE_RE.test(value);
}

function issue(
  code: AdapterProtocolIssueCode,
  path: string,
  message: string,
): AdapterProtocolIssue {
  return Object.freeze({ code, path, message });
}

function failure(issues: readonly AdapterProtocolIssue[]): { ok: false; issues: readonly AdapterProtocolIssue[] } {
  return { ok: false, issues: Object.freeze([...issues]) };
}

/**
 * Replaces absolute POSIX paths (e.g. /home/alice/proj/src/a.ts) and Windows drive paths
 * (e.g. C:\Users\alice\proj) with [REDACTED-PATH]. URLs and "and/or" style prose are left intact.
 */
export function redactAbsolutePaths(text: string): string {
  return text
    .replace(ABSOLUTE_POSIX_PATH_RE, (_match, prefix: string) => `${prefix}[REDACTED-PATH]`)
    .replace(WINDOWS_ABSOLUTE_PATH_RE, "[REDACTED-PATH]");
}

function sanitizeText(text: string): string {
  return redactAbsolutePaths(redactSecretText(text));
}

function truncate(text: string, maxLength: number): string {
  return text.length > maxLength ? `${text.slice(0, maxLength - 1)}…` : text;
}

/** Bounded, redacted rendering of an untrusted value for issue messages. */
function describeValue(value: unknown): string {
  let text: string;
  try {
    text = JSON.stringify(value) ?? String(value);
  } catch {
    text = String(value);
  }
  return truncate(sanitizeText(text), 120);
}

function safeKey(key: string): string {
  return truncate(sanitizeText(key), 64);
}

function safeJsonText(value: unknown): string {
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return "[unserializable response]";
  }
}

function deepFreeze<T>(value: T, seen: WeakSet<object> = new WeakSet()): T {
  if (typeof value !== "object" || value === null || seen.has(value)) return value;
  seen.add(value);
  for (const child of Object.values(value as Record<string, unknown>)) {
    deepFreeze(child, seen);
  }
  return Object.freeze(value);
}

function checkProtocolVersion(value: unknown, issues: AdapterProtocolIssue[]): void {
  if (value === undefined) {
    issues.push(
      issue("ADAPTER-PROTOCOL-VERSION", "/protocolVersion", `Missing protocolVersion; expected "${ADAPTER_PROTOCOL_VERSION}".`),
    );
    return;
  }
  if (value !== ADAPTER_PROTOCOL_VERSION) {
    issues.push(
      issue(
        "ADAPTER-PROTOCOL-VERSION",
        "/protocolVersion",
        `Unsupported protocolVersion ${describeValue(value)}; this host speaks "${ADAPTER_PROTOCOL_VERSION}".`,
      ),
    );
  }
}

function collectUnexpectedFields(
  record: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  basePath: string,
  issues: AdapterProtocolIssue[],
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) {
      issues.push(
        issue(
          "ADAPTER-PROTOCOL-UNEXPECTED-FIELD",
          `${basePath}/${safeKey(key)}`,
          `Unexpected field ${describeValue(key)}; allowed fields are ${[...allowed].map((k) => `"${k}"`).join(", ")}.`,
        ),
      );
    }
  }
}

type PathCheck = { ok: true; value: string } | { ok: false; code: AdapterProtocolIssueCode; message: string };

function checkWorkspaceRelativePath(value: unknown): PathCheck {
  if (typeof value !== "string") {
    return { ok: false, code: "ADAPTER-PROTOCOL-FIELD", message: "must be a workspace-relative POSIX path string." };
  }
  if (value === ".") return { ok: true, value };
  if (value.length === 0 || value.length > ADAPTER_PROTOCOL_LIMITS.maxPathLength) {
    return {
      ok: false,
      code: "ADAPTER-PROTOCOL-FIELD",
      message: `must be between 1 and ${ADAPTER_PROTOCOL_LIMITS.maxPathLength} characters long (or exactly ".").`,
    };
  }
  if (CONTROL_CHAR_RE.test(value)) {
    return { ok: false, code: "ADAPTER-PROTOCOL-FIELD", message: "must not contain control characters." };
  }
  if (value.startsWith("/") || WINDOWS_DRIVE_RE.test(value)) {
    return { ok: false, code: "ADAPTER-PROTOCOL-PATH", message: "must be workspace-relative; absolute paths are rejected." };
  }
  if (value.includes("\\")) {
    return { ok: false, code: "ADAPTER-PROTOCOL-PATH", message: "must use '/' separators; backslashes are rejected." };
  }
  for (const segment of value.split("/")) {
    if (segment === "") {
      return {
        ok: false,
        code: "ADAPTER-PROTOCOL-FIELD",
        message: "must not contain empty segments ('//' or a leading/trailing '/').",
      };
    }
    if (segment === "." || segment === "..") {
      return { ok: false, code: "ADAPTER-PROTOCOL-PATH", message: "must not contain '.' or '..' segments; path traversal is rejected." };
    }
    if (!PATH_SEGMENT_RE.test(segment)) {
      return { ok: false, code: "ADAPTER-PROTOCOL-FIELD", message: "contains an invalid path segment." };
    }
  }
  return { ok: true, value };
}

function pushPathIssue(issues: AdapterProtocolIssue[], check: PathCheck, path: string, label: string): void {
  if (check.ok) return;
  issues.push(issue(check.code, path, `${label} ${check.message}`));
}

/**
 * Pure, fail-closed validator for a protocol 0.1.0 request. Rejects unknown versions,
 * missing or unexpected fields, unsafe targets and non-object config. The returned value is
 * a frozen copy; the input is never mutated.
 */
export function validateAdapterRequest(input: unknown): AdapterRequestValidationResult {
  if (!isPlainObject(input)) {
    return failure([issue("ADAPTER-PROTOCOL-TYPE", "/", "Adapter request must be a JSON object.")]);
  }

  const issues: AdapterProtocolIssue[] = [];
  checkProtocolVersion(input.protocolVersion, issues);
  collectUnexpectedFields(input, REQUEST_FIELDS, "", issues);

  let kind: AdapterRequestKind | undefined;
  if (isOneOf(input.kind, ADAPTER_REQUEST_KINDS)) {
    kind = input.kind;
  } else {
    issues.push(
      issue("ADAPTER-PROTOCOL-KIND", "/kind", `Missing or invalid kind ${describeValue(input.kind)}; expected "describe" or "run".`),
    );
  }

  const target = checkWorkspaceRelativePath(input.target);
  pushPathIssue(issues, target, "/target", "target");

  let offline: boolean | undefined;
  if (typeof input.offline === "boolean") {
    offline = input.offline;
  } else {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", "/offline", "offline must be a boolean."));
  }

  let timeoutMs: number | undefined;
  if (isIntegerInRange(input.timeoutMs, 1, ADAPTER_PROTOCOL_LIMITS.maxTimeoutMs)) {
    timeoutMs = input.timeoutMs;
  } else {
    issues.push(
      issue(
        "ADAPTER-PROTOCOL-FIELD",
        "/timeoutMs",
        `timeoutMs must be an integer between 1 and ${ADAPTER_PROTOCOL_LIMITS.maxTimeoutMs}.`,
      ),
    );
  }

  let config: Record<string, unknown> | undefined;
  if (isPlainObject(input.config)) {
    config = input.config;
  } else {
    issues.push(
      issue("ADAPTER-PROTOCOL-FIELD", "/config", 'config must be a JSON object; use {} when the adapter needs no configuration.'),
    );
  }

  if (issues.length > 0 || !kind || !target.ok || offline === undefined || timeoutMs === undefined || !config) {
    return failure(issues);
  }

  return {
    ok: true,
    value: Object.freeze({
      protocolVersion: ADAPTER_PROTOCOL_VERSION,
      kind,
      target: target.value,
      offline,
      timeoutMs,
      config: deepFreeze({ ...config }),
    }),
  };
}

function validateAdapterDescriptor(
  raw: unknown,
  issues: AdapterProtocolIssue[],
): AdapterDescriptor | null {
  if (!isPlainObject(raw)) {
    issues.push(
      issue("ADAPTER-PROTOCOL-FIELD", "/adapter", 'Missing or invalid adapter descriptor; expected { id, version, requiresNetwork }.'),
    );
    return null;
  }
  const before = issues.length;
  collectUnexpectedFields(raw, DESCRIPTOR_FIELDS, "/adapter", issues);

  let id: string | undefined;
  if (typeof raw.id === "string" && raw.id.length <= ADAPTER_PROTOCOL_LIMITS.maxAdapterIdLength && ADAPTER_ID_RE.test(raw.id)) {
    id = raw.id;
  } else {
    issues.push(
      issue("ADAPTER-PROTOCOL-FIELD", "/adapter/id", `adapter.id must be a lowercase slug matching ${ADAPTER_ID_RE.source}.`),
    );
  }
  let version: string | undefined;
  if (
    typeof raw.version === "string" &&
    raw.version.length <= ADAPTER_PROTOCOL_LIMITS.maxAdapterVersionLength &&
    ADAPTER_VERSION_RE.test(raw.version)
  ) {
    version = raw.version;
  } else {
    issues.push(
      issue("ADAPTER-PROTOCOL-FIELD", "/adapter/version", `adapter.version must be a non-empty identifier matching ${ADAPTER_VERSION_RE.source}.`),
    );
  }
  let requiresNetwork: boolean | undefined;
  if (typeof raw.requiresNetwork === "boolean") {
    requiresNetwork = raw.requiresNetwork;
  } else {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", "/adapter/requiresNetwork", "adapter.requiresNetwork must be a boolean."));
  }
  if (issues.length > before || !id || !version || requiresNetwork === undefined) return null;

  return Object.freeze({ id, version, requiresNetwork });
}

function validateAdapterFinding(
  raw: unknown,
  path: string,
  adapterId: string | null,
  issues: AdapterProtocolIssue[],
): AdapterFinding | null {
  if (!isPlainObject(raw)) {
    issues.push(issue("ADAPTER-PROTOCOL-TYPE", path, "Finding must be a JSON object."));
    return null;
  }
  const before = issues.length;
  collectUnexpectedFields(raw, FINDING_FIELDS, path, issues);

  let ruleId: string | undefined;
  if (typeof raw.ruleId === "string" && raw.ruleId.length <= ADAPTER_PROTOCOL_LIMITS.maxIdentifierLength && UPPERCASE_IDENTIFIER_RE.test(raw.ruleId)) {
    ruleId = raw.ruleId;
    if (adapterId !== null && !ruleId.startsWith(`EXT-${adapterId.toUpperCase()}-`)) {
      issues.push(
        issue(
          "ADAPTER-PROTOCOL-RULE-ID",
          `${path}/ruleId`,
          `ruleId must start with "EXT-${adapterId.toUpperCase()}-" so an adapter cannot spoof built-in rule IDs.`,
        ),
      );
    }
  } else {
    issues.push(
      issue("ADAPTER-PROTOCOL-FIELD", `${path}/ruleId`, `ruleId must be an upper-case hyphenated identifier matching ${UPPERCASE_IDENTIFIER_RE.source}.`),
    );
  }

  let status: FindingStatus | undefined;
  if (isOneOf(raw.status, FINDING_STATUSES)) {
    status = raw.status;
  } else {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/status`, `status must be one of ${FINDING_STATUSES.map((s) => `"${s}"`).join(", ")}.`));
  }
  let severity: Severity | undefined;
  if (isOneOf(raw.severity, SEVERITIES)) {
    severity = raw.severity;
  } else {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/severity`, `severity must be one of ${SEVERITIES.map((s) => `"${s}"`).join(", ")}.`));
  }

  let title: string | undefined;
  if (isBoundedText(raw.title, ADAPTER_PROTOCOL_LIMITS.maxShortTextLength)) {
    title = raw.title;
  } else {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/title`, `title must be a non-blank string of at most ${ADAPTER_PROTOCOL_LIMITS.maxShortTextLength} characters.`));
  }
  let summary: string | undefined;
  if (isBoundedText(raw.summary, ADAPTER_PROTOCOL_LIMITS.maxMediumTextLength)) {
    summary = raw.summary;
  } else {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/summary`, `summary must be a non-blank string of at most ${ADAPTER_PROTOCOL_LIMITS.maxMediumTextLength} characters.`));
  }
  let evidence: string | undefined;
  if (isBoundedText(raw.evidence, ADAPTER_PROTOCOL_LIMITS.maxLongTextLength)) {
    evidence = raw.evidence;
  } else {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/evidence`, `evidence must be a non-blank string of at most ${ADAPTER_PROTOCOL_LIMITS.maxLongTextLength} characters.`));
  }

  let evidenceKind: CheckEvidenceKind | undefined;
  if (raw.evidenceKind !== undefined) {
    if (isOneOf(raw.evidenceKind, EVIDENCE_KINDS)) {
      evidenceKind = raw.evidenceKind;
    } else {
      issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/evidenceKind`, `evidenceKind must be one of ${EVIDENCE_KINDS.map((k) => `"${k}"`).join(", ")}.`));
    }
  }

  let file: string | undefined;
  if (raw.file !== undefined) {
    const check = checkWorkspaceRelativePath(raw.file);
    if (check.ok) {
      file = check.value;
    } else {
      pushPathIssue(issues, check, `${path}/file`, "file");
    }
  }

  let line: number | undefined;
  if (raw.line !== undefined) {
    if (isIntegerInRange(raw.line, 1, Number.MAX_SAFE_INTEGER)) {
      line = raw.line;
    } else {
      issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/line`, "line must be a positive integer."));
    }
  }

  let assistantPrompt: string | undefined;
  if (raw.assistantPrompt !== undefined) {
    if (isBoundedText(raw.assistantPrompt, ADAPTER_PROTOCOL_LIMITS.maxMediumTextLength)) {
      assistantPrompt = raw.assistantPrompt;
    } else {
      issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/assistantPrompt`, `assistantPrompt must be a non-blank string of at most ${ADAPTER_PROTOCOL_LIMITS.maxMediumTextLength} characters.`));
    }
  }

  if (issues.length > before || !ruleId || !status || !severity || !title || !summary || !evidence) return null;

  return Object.freeze({
    ruleId,
    status,
    severity,
    title: sanitizeText(title),
    summary: sanitizeText(summary),
    evidence: sanitizeText(evidence),
    ...(evidenceKind ? { evidenceKind } : {}),
    ...(file !== undefined ? { file } : {}),
    ...(line !== undefined ? { line } : {}),
    ...(assistantPrompt ? { assistantPrompt: sanitizeText(assistantPrompt) } : {}),
  });
}

function validateAdapterDiagnostic(raw: unknown, path: string, issues: AdapterProtocolIssue[]): AdapterDiagnostic | null {
  if (!isPlainObject(raw)) {
    issues.push(issue("ADAPTER-PROTOCOL-TYPE", path, "Diagnostic must be a JSON object."));
    return null;
  }
  const before = issues.length;
  collectUnexpectedFields(raw, DIAGNOSTIC_FIELDS, path, issues);

  let code: string | undefined;
  if (typeof raw.code === "string" && raw.code.length <= ADAPTER_PROTOCOL_LIMITS.maxIdentifierLength && UPPERCASE_IDENTIFIER_RE.test(raw.code)) {
    code = raw.code;
  } else {
    issues.push(
      issue("ADAPTER-PROTOCOL-FIELD", `${path}/code`, `code must be an upper-case hyphenated identifier matching ${UPPERCASE_IDENTIFIER_RE.source}.`),
    );
  }
  let severity: AdapterDiagnosticSeverity | undefined;
  if (isOneOf(raw.severity, ADAPTER_DIAGNOSTIC_SEVERITIES)) {
    severity = raw.severity;
  } else {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/severity`, `severity must be one of ${ADAPTER_DIAGNOSTIC_SEVERITIES.map((s) => `"${s}"`).join(", ")}.`));
  }
  let message: string | undefined;
  if (isBoundedText(raw.message, ADAPTER_PROTOCOL_LIMITS.maxMediumTextLength)) {
    message = raw.message;
  } else {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/message`, `message must be a non-blank string of at most ${ADAPTER_PROTOCOL_LIMITS.maxMediumTextLength} characters.`));
  }

  let file: string | undefined;
  if (raw.file !== undefined) {
    const check = checkWorkspaceRelativePath(raw.file);
    if (check.ok) {
      file = check.value;
    } else {
      pushPathIssue(issues, check, `${path}/file`, "file");
    }
  }

  let line: number | undefined;
  if (raw.line !== undefined) {
    if (isIntegerInRange(raw.line, 1, Number.MAX_SAFE_INTEGER)) {
      line = raw.line;
    } else {
      issues.push(issue("ADAPTER-PROTOCOL-FIELD", `${path}/line`, "line must be a positive integer."));
    }
  }

  if (issues.length > before || !code || !severity || !message) return null;

  return Object.freeze({
    code,
    severity,
    message: sanitizeText(message),
    ...(file !== undefined ? { file } : {}),
    ...(line !== undefined ? { line } : {}),
  });
}

function checkStatusConsistency(
  kind: AdapterResponseKind,
  status: AdapterResponseStatus,
  findings: readonly AdapterFinding[],
  diagnostics: readonly AdapterDiagnostic[],
  issues: AdapterProtocolIssue[],
): void {
  if (kind === "describe") {
    if (findings.length > 0) {
      issues.push(issue("ADAPTER-PROTOCOL-STATUS", "/findings", 'A describe response must carry an empty findings array.'));
    }
    return;
  }

  switch (status) {
    case "ok": {
      if (findings.length === 0 || findings.some((f) => f.status !== "pass" && f.status !== "fail")) {
        issues.push(
          issue(
            "ADAPTER-PROTOCOL-STATUS",
            "/findings",
            'Status "ok" requires at least one finding and only "pass" or "fail" finding statuses; emit an explicit pass finding when the run found nothing.',
          ),
        );
      }
      if (diagnostics.some((d) => d.severity === "error")) {
        issues.push(
          issue(
            "ADAPTER-PROTOCOL-STATUS",
            "/diagnostics",
            'Status "ok" must not carry diagnostics with severity "error"; use status "incomplete" or "error" instead.',
          ),
        );
      }
      return;
    }
    case "incomplete": {
      if (diagnostics.length === 0) {
        issues.push(
          issue("ADAPTER-PROTOCOL-STATUS", "/diagnostics", 'Status "incomplete" requires at least one diagnostic explaining what did not complete.'),
        );
      }
      return;
    }
    case "skipped": {
      if (findings.length > 0) {
        issues.push(issue("ADAPTER-PROTOCOL-STATUS", "/findings", 'Status "skipped" requires an empty findings array.'));
      }
      if (diagnostics.length === 0) {
        issues.push(
          issue("ADAPTER-PROTOCOL-STATUS", "/diagnostics", 'Status "skipped" requires at least one diagnostic explaining why the run was skipped.'),
        );
      }
      return;
    }
    case "error": {
      if (findings.length > 0) {
        issues.push(issue("ADAPTER-PROTOCOL-STATUS", "/findings", 'Status "error" requires an empty findings array; partial results are not trusted.'));
      }
      if (!diagnostics.some((d) => d.severity === "error")) {
        issues.push(issue("ADAPTER-PROTOCOL-STATUS", "/diagnostics", 'Status "error" requires at least one diagnostic with severity "error".'));
      }
      return;
    }
  }
}

/**
 * Pure, fail-closed validator for a protocol 0.1.0 response.
 *
 * Structural and semantic rules are always applied. When the validated `request` is passed,
 * the response kind must match the request kind and an `offline: true` request additionally
 * refuses any response whose adapter declares `requiresNetwork: true` or whose findings carry
 * network evidence (`evidenceKind` of `http-status` or `live-database`).
 *
 * Text fields in the returned frozen copy are redacted (secrets and absolute paths). Unsafe
 * `file` paths are rejected, never rewritten.
 */
export function validateAdapterResponse(
  input: unknown,
  request?: Readonly<AdapterRequest>,
): AdapterResponseValidationResult {
  if (!isPlainObject(input)) {
    return failure([issue("ADAPTER-PROTOCOL-TYPE", "/", "Adapter response must be a JSON object.")]);
  }

  const issues: AdapterProtocolIssue[] = [];
  checkProtocolVersion(input.protocolVersion, issues);
  collectUnexpectedFields(input, RESPONSE_FIELDS, "", issues);

  let kind: AdapterResponseKind | undefined;
  if (isOneOf(input.kind, ADAPTER_RESPONSE_KINDS)) {
    kind = input.kind;
  } else {
    issues.push(
      issue("ADAPTER-PROTOCOL-KIND", "/kind", `Missing or invalid kind ${describeValue(input.kind)}; expected "describe", "result" or "error".`),
    );
  }

  const adapter = validateAdapterDescriptor(input.adapter, issues);

  let status: AdapterResponseStatus | undefined;
  if (isOneOf(input.status, ADAPTER_RESPONSE_STATUSES)) {
    status = input.status;
  } else {
    issues.push(
      issue("ADAPTER-PROTOCOL-STATUS", "/status", `Missing or invalid status ${describeValue(input.status)}; expected one of ${ADAPTER_RESPONSE_STATUSES.map((s) => `"${s}"`).join(", ")}.`),
    );
  }
  if (kind === "describe" && status !== undefined && status !== "ok") {
    issues.push(issue("ADAPTER-PROTOCOL-STATUS", "/status", 'A describe response must have status "ok".'));
  }
  if (kind === "error" && status !== undefined && status !== "error") {
    issues.push(issue("ADAPTER-PROTOCOL-STATUS", "/status", 'An error response must have status "error".'));
  }

  const rawFindings = input.findings;
  const parsedFindings: AdapterFinding[] = [];
  if (!Array.isArray(rawFindings)) {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", "/findings", "findings must be an array."));
  } else if (rawFindings.length > ADAPTER_PROTOCOL_LIMITS.maxFindingsPerResponse) {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", "/findings", `findings must not exceed ${ADAPTER_PROTOCOL_LIMITS.maxFindingsPerResponse} items.`));
  } else {
    for (const [index, raw] of rawFindings.entries()) {
      const finding = validateAdapterFinding(raw, `/findings/${index}`, adapter?.id ?? null, issues);
      if (finding) parsedFindings.push(finding);
    }
  }

  const rawDiagnostics = input.diagnostics;
  const parsedDiagnostics: AdapterDiagnostic[] = [];
  if (!Array.isArray(rawDiagnostics)) {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", "/diagnostics", "diagnostics must be an array."));
  } else if (rawDiagnostics.length > ADAPTER_PROTOCOL_LIMITS.maxDiagnosticsPerResponse) {
    issues.push(issue("ADAPTER-PROTOCOL-FIELD", "/diagnostics", `diagnostics must not exceed ${ADAPTER_PROTOCOL_LIMITS.maxDiagnosticsPerResponse} items.`));
  } else {
    for (const [index, raw] of rawDiagnostics.entries()) {
      const diagnostic = validateAdapterDiagnostic(raw, `/diagnostics/${index}`, issues);
      if (diagnostic) parsedDiagnostics.push(diagnostic);
    }
  }

  if (kind && status && Array.isArray(rawFindings) && Array.isArray(rawDiagnostics)) {
    checkStatusConsistency(kind, status, parsedFindings, parsedDiagnostics, issues);
  }

  if (request && kind) {
    if (request.kind === "describe" && kind !== "describe") {
      issues.push(issue("ADAPTER-PROTOCOL-KIND", "/kind", 'A "describe" request must be answered with a "describe" response.'));
    }
    if (request.kind === "run" && kind === "describe") {
      issues.push(issue("ADAPTER-PROTOCOL-KIND", "/kind", 'A "run" request must be answered with a "result" or "error" response.'));
    }
    if (request.offline) {
      if (adapter?.requiresNetwork === true) {
        issues.push(
          issue(
            "ADAPTER-PROTOCOL-OFFLINE-NETWORK",
            "/adapter/requiresNetwork",
            "The request set offline: true but the adapter declares requiresNetwork: true; the response is refused.",
          ),
        );
      }
      for (const [index, finding] of parsedFindings.entries()) {
        if (finding.evidenceKind && NETWORK_EVIDENCE_KINDS.includes(finding.evidenceKind)) {
          issues.push(
            issue(
              "ADAPTER-PROTOCOL-OFFLINE-EVIDENCE",
              `/findings/${index}/evidenceKind`,
              `The request set offline: true but a finding carries evidenceKind "${finding.evidenceKind}" (network evidence); the response is refused.`,
            ),
          );
        }
      }
    }
  }

  if (issues.length > 0 || !kind || !status || !adapter) {
    return failure(issues);
  }

  const frozenFindings = Object.freeze(parsedFindings);
  const frozenDiagnostics = Object.freeze(parsedDiagnostics);
  const value: AdapterResponse =
    kind === "describe"
      ? Object.freeze({
          protocolVersion: ADAPTER_PROTOCOL_VERSION,
          kind: "describe" as const,
          adapter,
          status: "ok" as const,
          findings: frozenFindings,
          diagnostics: frozenDiagnostics,
        })
      : kind === "error"
        ? Object.freeze({
            protocolVersion: ADAPTER_PROTOCOL_VERSION,
            kind: "error" as const,
            adapter,
            status: "error" as const,
            findings: frozenFindings,
            diagnostics: frozenDiagnostics,
          })
        : Object.freeze({
            protocolVersion: ADAPTER_PROTOCOL_VERSION,
            kind: "result" as const,
            adapter,
            status,
            findings: frozenFindings,
            diagnostics: frozenDiagnostics,
          });

  return { ok: true, value };
}

function ruleIdPrefix(adapterId: string): string {
  return `EXT-${adapterId.toUpperCase()}`;
}

function buildAdapterMarkerFinding(response: AdapterResultResponse | AdapterErrorResponse): Finding {
  const tool = response.adapter.id;
  const diagnosticsSummary = truncate(
    response.diagnostics.map((d) => `${d.code}: ${d.message}`).join("; "),
    ADAPTER_PROTOCOL_LIMITS.maxMediumTextLength,
  );
  const summary = diagnosticsSummary || "The adapter did not explain why.";

  if (response.status === "skipped") {
    return {
      ruleId: `${ruleIdPrefix(tool)}-ADAPTER-SKIPPED`,
      category: "scanner",
      status: "skipped",
      severity: "info",
      sourceTool: tool,
      title: `Adapter "${tool}" skipped the run`,
      summary,
      evidence: "The adapter did not execute the requested run. A skipped run never counts as passing.",
    };
  }

  if (response.status === "incomplete") {
    return {
      ruleId: `${ruleIdPrefix(tool)}-ADAPTER-INCOMPLETE`,
      category: "scanner",
      status: "incomplete",
      severity: "high",
      sourceTool: tool,
      title: `Adapter "${tool}" reported an incomplete run`,
      summary,
      evidence: "A partial or incomplete adapter run never counts as passing.",
      assistantPrompt: `Resolve the adapter diagnostics listed in the summary, or disable "${tool}" in configuration if it is optional.`,
    };
  }

  return {
    ruleId: `${ruleIdPrefix(tool)}-ADAPTER-ERROR`,
    category: "scanner",
    status: "incomplete",
    severity: "high",
    sourceTool: tool,
    title: response.kind === "error" ? `Adapter "${tool}" rejected the request` : `Adapter "${tool}" failed during the run`,
    summary,
    evidence: "An adapter error never counts as passing.",
    assistantPrompt: `Fix the adapter error described in the diagnostics, or disable "${tool}" in configuration if it is optional.`,
  };
}

/**
 * Pure conversion of a validated response into Luregate `Finding`s.
 *
 * - `describe` responses convert to no findings.
 * - Adapter findings become `category: "scanner"` findings attributed to `sourceTool` and
 *   stamped with a provenance note (the host validated the shape only).
 * - Non-`ok` statuses add one `EXT-<ID>-ADAPTER-SKIPPED|INCOMPLETE|ERROR` marker finding so a
 *   skipped, partial or failed run is always visible and never counts as passing.
 */
export function convertAdapterResponseToFindings(response: Readonly<AdapterResponse>): Finding[] {
  if (response.kind === "describe") return [];

  const tool = response.adapter.id;
  const provenance = `Reported by external adapter "${tool}" ${response.adapter.version} via protocol ${ADAPTER_PROTOCOL_VERSION}. Luregate validated the response shape only; it did not verify the adapter's rule set, scope, or freshness.`;

  const findings: Finding[] = response.findings.map((finding) => ({
    ruleId: finding.ruleId,
    category: "scanner",
    status: finding.status,
    severity: finding.severity,
    title: finding.title,
    summary: finding.summary,
    evidence: `${provenance} ${finding.evidence}`,
    evidenceKind: finding.evidenceKind ?? "external-scanner",
    sourceTool: tool,
    ...(finding.file !== undefined ? { file: finding.file } : {}),
    ...(finding.line !== undefined ? { line: finding.line } : {}),
    ...(finding.assistantPrompt !== undefined ? { assistantPrompt: finding.assistantPrompt } : {}),
  }));

  if (response.status !== "ok") {
    findings.push(buildAdapterMarkerFinding(response));
  }

  return findings;
}

/**
 * Parses one JSON-lines frame. Bounds the frame size, never echoes raw JSON snippets on
 * parse errors, and requires a JSON object (callers then run the matching validator).
 */
export function parseAdapterJsonLine(
  line: string,
  maxBytes: number = ADAPTER_PROTOCOL_MAX_LINE_BYTES,
): { ok: true; value: unknown } | { ok: false; error: string } {
  if (typeof line !== "string") {
    return { ok: false, error: "Adapter protocol frame must be a string." };
  }
  const trimmed = line.trim();
  if (trimmed === "") {
    return { ok: false, error: "Adapter protocol frame is empty." };
  }
  if (Buffer.byteLength(line, "utf8") > maxBytes) {
    return { ok: false, error: `Adapter protocol frame exceeds ${maxBytes} bytes.` };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    return { ok: false, error: `Adapter protocol frame is not valid JSON: ${sanitizeJsonParseError(err)}` };
  }
  if (!isPlainObject(parsed)) {
    return { ok: false, error: "Adapter protocol frame must contain a JSON object." };
  }
  return { ok: true, value: parsed };
}

/** Serializes one request or response as a single JSON-lines frame terminated by "\n". */
export function formatAdapterJsonLine(message: Readonly<AdapterRequest | AdapterResponse>): string {
  if (!isPlainObject(message)) {
    throw new Error("Adapter protocol frame must be a plain object.");
  }
  return `${JSON.stringify(message)}\n`;
}

export type AdapterHandler = (request: Readonly<AdapterRequest>) => unknown | Promise<unknown>;

export interface AdapterCompatibilityFixture {
  /** Workspace-relative target sent in every request. Default "." */
  readonly target?: string;
  /** Timeout budget sent in every request and enforced by the suite on each handler call. Default 5000 */
  readonly timeoutMs?: number;
  /** Adapter config for the describe requests. Default {} */
  readonly describeConfig?: Readonly<Record<string, unknown>>;
  /** Adapter config for the run expected to complete with status "ok". Default {} */
  readonly runConfig?: Readonly<Record<string, unknown>>;
  /** Adapter config for the run expected to return status "incomplete". Omit to skip the case. */
  readonly incompleteConfig?: Readonly<Record<string, unknown>>;
  /** Adapter config for the run expected to return status "skipped". Omit to skip the case. */
  readonly skippedConfig?: Readonly<Record<string, unknown>>;
}

export type AdapterCompatibilityCaseId =
  | "describe"
  | "offline"
  | "run-ok"
  | "run-incomplete"
  | "run-skipped"
  | "secret-leak";

export interface AdapterCompatibilityCaseResult {
  readonly id: AdapterCompatibilityCaseId;
  readonly ok: boolean;
  readonly status: AdapterResponseStatus | null;
  readonly issues: readonly AdapterProtocolIssue[];
}

export interface AdapterCompatibilityReport {
  readonly protocolVersion: AdapterProtocolVersion;
  readonly adapterId: string | null;
  readonly ok: boolean;
  readonly cases: readonly AdapterCompatibilityCaseResult[];
}

const DEFAULT_SUITE_TIMEOUT_MS = 5_000;

class AdapterHandlerTimeoutError extends Error {
  constructor(readonly timeoutMs: number) {
    super(`adapter handler did not answer within ${timeoutMs} ms`);
  }
}

function containsSecretLikeText(text: string): boolean {
  return redactSecretText(text) !== text;
}

/**
 * Runs the published protocol 0.1.0 compatibility suite against an adapter handler and
 * returns a frozen, fail-closed report. The suite is pure and offline: every request carries
 * `offline: true`, each handler call is bounded by the fixture timeout, and a raw response
 * containing secret-like text fails the `secret-leak` case even though the host would
 * redact it. It never throws for adapter defects; only a suite-internal bug (an invalid
 * suite request) surfaces as a failed case.
 */
export async function executeAdapterCompatibilitySuite(
  handler: AdapterHandler,
  fixture: AdapterCompatibilityFixture = {},
): Promise<AdapterCompatibilityReport> {
  const cases: AdapterCompatibilityCaseResult[] = [];
  const leaks: AdapterProtocolIssue[] = [];
  let adapterId: string | null = null;

  const base = {
    protocolVersion: ADAPTER_PROTOCOL_VERSION,
    target: fixture.target ?? ".",
    offline: true,
    timeoutMs: fixture.timeoutMs ?? DEFAULT_SUITE_TIMEOUT_MS,
  };

  const exchange = async (
    caseId: AdapterCompatibilityCaseId,
    request: unknown,
  ): Promise<{ value: AdapterResponse | null; issues: readonly AdapterProtocolIssue[] }> => {
    const validated = validateAdapterRequest(request);
    if (!validated.ok) {
      return { value: null, issues: validated.issues };
    }
    let raw: unknown;
    try {
      raw = await new Promise<unknown>((resolve, reject) => {
        const timer = setTimeout(
          () => reject(new AdapterHandlerTimeoutError(validated.value.timeoutMs)),
          validated.value.timeoutMs,
        );
        Promise.resolve()
          .then(() => handler(validated.value))
          .then(
            (value) => {
              clearTimeout(timer);
              resolve(value);
            },
            (err: unknown) => {
              clearTimeout(timer);
              reject(err);
            },
          );
      });
    } catch (err) {
      if (err instanceof AdapterHandlerTimeoutError) {
        return {
          value: null,
          issues: [issue("ADAPTER-PROTOCOL-TIMEOUT", "", `Adapter handler did not answer within ${err.timeoutMs} ms.`)],
        };
      }
      const detail = truncate(sanitizeText(err instanceof Error ? err.message : String(err)), ADAPTER_PROTOCOL_LIMITS.maxMediumTextLength);
      return {
        value: null,
        issues: [issue("ADAPTER-PROTOCOL-HANDLER", "", `Adapter handler threw: ${detail || "unknown error"}`)],
      };
    }

    if (containsSecretLikeText(safeJsonText(raw))) {
      leaks.push(
        issue(
          "ADAPTER-PROTOCOL-SECRET-LEAK",
          "",
          `Raw response for case "${caseId}" contains secret-like text; adapters must redact secrets before emitting.`,
        ),
      );
    }

    const result = validateAdapterResponse(raw, validated.value);
    if (result.ok) {
      if (adapterId === null) adapterId = result.value.adapter.id;
      return { value: result.value, issues: [] };
    }
    return { value: null, issues: result.issues };
  };

  interface Expectation {
    readonly ok: boolean;
    readonly code: AdapterProtocolIssueCode;
    readonly path: string;
    readonly message: string;
  }

  const record = (
    id: AdapterCompatibilityCaseId,
    outcome: { value: AdapterResponse | null; issues: readonly AdapterProtocolIssue[] },
    expectations: readonly Expectation[] = [],
  ): void => {
    const issues = [...outcome.issues];
    // Expectations only apply to responses that passed validation; a refused response
    // already carries the validator issues that explain the failure.
    if (outcome.value !== null) {
      for (const expectation of expectations) {
        if (!expectation.ok) issues.push(issue(expectation.code, expectation.path, expectation.message));
      }
    }
    cases.push(
      Object.freeze({
        id,
        ok: issues.length === 0,
        status: outcome.value ? outcome.value.status : null,
        issues: Object.freeze(issues),
      }),
    );
  };

  const describeRequest = { ...base, kind: "describe", config: fixture.describeConfig ?? {} };
  const describeOutcome = await exchange("describe", describeRequest);
  record("describe", describeOutcome);

  const offlineOutcome = await exchange("offline", describeRequest);
  record("offline", offlineOutcome, [
    {
      ok: offlineOutcome.value !== null && offlineOutcome.value.adapter.requiresNetwork === false,
      code: "ADAPTER-PROTOCOL-OFFLINE-NETWORK",
      path: "/adapter/requiresNetwork",
      message: "The adapter declares requiresNetwork: true; it cannot run under offline: true and is not compatible with this protocol pilot.",
    },
  ]);

  const runRequest = (config: Readonly<Record<string, unknown>> | undefined) => ({ ...base, kind: "run", config: config ?? {} });
  const expectStatus = (
    outcome: { value: AdapterResponse | null; issues: readonly AdapterProtocolIssue[] },
    expected: AdapterResponseStatus,
    caseId: AdapterCompatibilityCaseId,
  ): Expectation => ({
    ok: outcome.value !== null && outcome.value.status === expected,
    code: "ADAPTER-PROTOCOL-STATUS",
    path: "/status",
    message: `Case "${caseId}" expected status "${expected}", received ${outcome.value ? `"${outcome.value.status}"` : "no valid response"}.`,
  });

  const okOutcome = await exchange("run-ok", runRequest(fixture.runConfig));
  record("run-ok", okOutcome, [expectStatus(okOutcome, "ok", "run-ok")]);

  if (fixture.incompleteConfig) {
    const incompleteOutcome = await exchange("run-incomplete", runRequest(fixture.incompleteConfig));
    record("run-incomplete", incompleteOutcome, [expectStatus(incompleteOutcome, "incomplete", "run-incomplete")]);
  }

  if (fixture.skippedConfig) {
    const skippedOutcome = await exchange("run-skipped", runRequest(fixture.skippedConfig));
    record("run-skipped", skippedOutcome, [expectStatus(skippedOutcome, "skipped", "run-skipped")]);
  }

  cases.push(
    Object.freeze({
      id: "secret-leak" as const,
      ok: leaks.length === 0,
      status: null,
      issues: Object.freeze(leaks),
    }),
  );

  return Object.freeze({
    protocolVersion: ADAPTER_PROTOCOL_VERSION,
    adapterId,
    ok: cases.every((c) => c.ok),
    cases: Object.freeze(cases),
  });
}
