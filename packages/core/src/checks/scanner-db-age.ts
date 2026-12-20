import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
} from "node:fs";
import { extname, isAbsolute, relative, resolve, sep } from "node:path";
import { redactSecretText, validateSafeRelativePath } from "../config-redact.js";
import { parseStrictIsoTimestamp } from "../release-evidence.js";
import type { ExternalScannerTool, Finding, Severity } from "../types.js";

export const SCANNER_DB_AGE_HOUR_MS = 60 * 60 * 1000;
export const SCANNER_DB_AGE_DAY_MS = 24 * SCANNER_DB_AGE_HOUR_MS;
export const DEFAULT_METADATA_MAX_BYTES = 64 * 1024;

/** Maximum representable JavaScript Date timestamp (ECMAScript specification). */
const MAX_VALID_EPOCH_MS = 8_640_000_000_000_000;
const EXTERNAL_SCANNER_ID_RE = /^[a-z][a-z0-9-]*$/;
const SAFE_ARTIFACT_LABEL_RE = /^[a-zA-Z0-9._-]+$/;
const MAX_REVISION_LENGTH = 128;

const DEFAULT_TIMESTAMP_FIELDS: readonly string[] = Object.freeze([
  "UpdatedAt",
  "updatedAt",
  "updated_at",
  "DownloadedAt",
  "downloadedAt",
  "fetchedAt",
  "fetched_at",
  "generatedAt",
  "generated_at",
  "builtAt",
  "built_at",
  "committedAt",
  "committed_at",
]);

const DEFAULT_REVISION_FIELDS: readonly string[] = Object.freeze([
  "revision",
  "version",
  "Version",
  "commitSha",
  "commit_sha",
  "tag",
]);

export type ScannerDatabaseTimestampSource =
  | "metadata-json"
  | "file-mtime"
  | "caller-metadata"
  | "missing";

export type ScannerDatabaseAgeStatus = "fresh" | "stale" | "unknown" | "invalid";

export type ScannerDatabaseAgeDecision = "allow" | "block" | "warn";

export type ScannerDatabaseAgeReason =
  | "within-max-age"
  | "exceeds-max-age"
  | "missing-metadata"
  | "missing-timestamp"
  | "invalid-timestamp"
  | "future-timestamp"
  | "invalid-clock"
  | "invalid-max-age"
  | "invalid-future-skew"
  | "unknown-policy"
  | "io-error"
  | "symlink-rejected"
  | "path-traversal-rejected"
  | "not-regular-file"
  | "oversized-metadata"
  | "invalid-metadata-json";

export interface ScannerDatabaseAgePolicy {
  readonly tool: ExternalScannerTool;
  readonly artifact: string;
  readonly defaultMaxAgeMs: number;
  readonly metadataFields: readonly string[];
  readonly note: string;
}

/**
 * Default database/ruleset maximum ages aligned with docs/scanner-operations.md.
 *
 * - Vulnerability databases (trivy) age quickly (daily/weekly cadence): 7 days.
 * - Template and SAST rulesets (nuclei, opengrep, semgrep): 30 days.
 * - Secret scanner rulesets (gitleaks, betterleaks, compiled or custom TOML): 90 days.
 *
 * Operators in higher-risk environments should tighten these budgets (for example,
 * 24-48 hours for Trivy vulnerability DBs) via explicit maxAgeMs overrides.
 */
export const DEFAULT_SCANNER_DB_MAX_AGE_MS: Readonly<Record<ExternalScannerTool, number>> =
  Object.freeze({
    trivy: 7 * SCANNER_DB_AGE_DAY_MS,
    nuclei: 30 * SCANNER_DB_AGE_DAY_MS,
    opengrep: 30 * SCANNER_DB_AGE_DAY_MS,
    semgrep: 30 * SCANNER_DB_AGE_DAY_MS,
    gitleaks: 90 * SCANNER_DB_AGE_DAY_MS,
    betterleaks: 90 * SCANNER_DB_AGE_DAY_MS,
  });

export const DEFAULT_SCANNER_DB_POLICIES: Readonly<
  Record<ExternalScannerTool, ScannerDatabaseAgePolicy>
> = Object.freeze({
  trivy: Object.freeze({
    tool: "trivy",
    artifact: "trivy-db",
    defaultMaxAgeMs: DEFAULT_SCANNER_DB_MAX_AGE_MS.trivy,
    metadataFields: Object.freeze([
      "UpdatedAt",
      "updatedAt",
      "updated_at",
      "DownloadedAt",
      "downloadedAt",
    ]),
    note: "Pre-seeded vulnerability DB metadata (UpdatedAt). Vulnerability DBs age rapidly; tighten to 24-48h for frequent CI builds.",
  }),
  nuclei: Object.freeze({
    tool: "nuclei",
    artifact: "nuclei-templates",
    defaultMaxAgeMs: DEFAULT_SCANNER_DB_MAX_AGE_MS.nuclei,
    metadataFields: Object.freeze([
      "updatedAt",
      "UpdatedAt",
      "updated_at",
      "fetchedAt",
      "fetched_at",
      "committedAt",
      "committed_at",
    ]),
    note: "Pinned nuclei-templates release tag/commit metadata or local timestamp file.",
  }),
  opengrep: Object.freeze({
    tool: "opengrep",
    artifact: "opengrep-rules",
    defaultMaxAgeMs: DEFAULT_SCANNER_DB_MAX_AGE_MS.opengrep,
    metadataFields: Object.freeze([
      "updatedAt",
      "UpdatedAt",
      "updated_at",
      "fetchedAt",
      "fetched_at",
      "committedAt",
      "committed_at",
    ]),
    note: "Local YAML ruleset metadata or pinned archive timestamp.",
  }),
  semgrep: Object.freeze({
    tool: "semgrep",
    artifact: "semgrep-rules",
    defaultMaxAgeMs: DEFAULT_SCANNER_DB_MAX_AGE_MS.semgrep,
    metadataFields: Object.freeze([
      "updatedAt",
      "UpdatedAt",
      "updated_at",
      "fetchedAt",
      "fetched_at",
      "committedAt",
      "committed_at",
    ]),
    note: "Local YAML ruleset metadata or pinned archive timestamp.",
  }),
  gitleaks: Object.freeze({
    tool: "gitleaks",
    artifact: "gitleaks-rules",
    defaultMaxAgeMs: DEFAULT_SCANNER_DB_MAX_AGE_MS.gitleaks,
    metadataFields: Object.freeze([
      "updatedAt",
      "UpdatedAt",
      "updated_at",
      "fetchedAt",
      "fetched_at",
      "committedAt",
      "committed_at",
    ]),
    note: "Custom TOML ruleset or binary-bundled rule review timestamp.",
  }),
  betterleaks: Object.freeze({
    tool: "betterleaks",
    artifact: "betterleaks-rules",
    defaultMaxAgeMs: DEFAULT_SCANNER_DB_MAX_AGE_MS.betterleaks,
    metadataFields: Object.freeze([
      "updatedAt",
      "UpdatedAt",
      "updated_at",
      "fetchedAt",
      "fetched_at",
      "committedAt",
      "committed_at",
    ]),
    note: "Custom TOML ruleset or binary-bundled rule review timestamp.",
  }),
});

export interface ScannerDatabaseMetadata {
  tool: ExternalScannerTool | string;
  /** Optional non-secret artifact label (e.g. "trivy-db", "trivy-java-db", "nuclei-templates"). */
  artifact?: string;
  /**
   * Database/ruleset freshness timestamp:
   * - RFC 3339 / ISO 8601 string with explicit timezone designator,
   * - finite non-negative Unix epoch milliseconds, or
   * - valid Date instance.
   */
  updatedAt?: string | number | Date | null;
  /** Optional non-secret revision, release tag, or commit SHA label. */
  revision?: string;
  /** Where updatedAt originated (defaults to "caller-metadata" when provided). */
  source?: ScannerDatabaseTimestampSource;
}

export interface EvaluateScannerDatabaseAgeOptions {
  /**
   * Injected reference clock representing "now" (Date, finite Unix epoch ms,
   * or strict RFC 3339 string). Required: this module never reads Date.now() implicitly.
   */
  now: Date | number | string;
  /** Override max allowed age in milliseconds (must be finite and >= 0). */
  maxAgeMs?: number;
  /** Maximum tolerated future clock skew in milliseconds (defaults to 0, fail-closed). */
  maxFutureSkewMs?: number;
  /**
   * Strict enforcement flag (defaults to true).
   * When true, any status other than "fresh" yields blocking: true and decision: "block".
   * When false, status stays honest (never coerced to "fresh") with blocking: false and decision: "warn".
   */
  enforceMaxAge?: boolean;
}

export interface ScannerDatabaseAgeEvaluation {
  readonly tool: string;
  readonly artifact: string;
  readonly status: ScannerDatabaseAgeStatus;
  readonly reason: ScannerDatabaseAgeReason;
  readonly enforceMaxAge: boolean;
  readonly blocking: boolean;
  readonly decision: ScannerDatabaseAgeDecision;
  readonly source: ScannerDatabaseTimestampSource;
  readonly updatedAt: string | null;
  readonly evaluatedAt: string | null;
  readonly ageMs: number | null;
  readonly maxAgeMs: number | null;
  readonly futureSkewMs: number | null;
  readonly revision?: string;
  readonly diagnostic: string;
}

export interface InspectLocalDatabaseFileAgeOptions extends EvaluateScannerDatabaseAgeOptions {
  tool: ExternalScannerTool | string;
  /** Optional non-secret artifact label. */
  artifact?: string;
  /**
   * Optional allowed base directory. When set, lexical ".." traversal and resolved
   * realpath escapes outside baseDir are rejected fail-closed.
   */
  baseDir?: string;
  /** Reject symlinks at the target path and intermediate segments under baseDir (defaults to true). */
  rejectSymlinks?: boolean;
  /**
   * Inspection strategy:
   * - "auto" (default): JSON metadata when extension is .json, otherwise file mtime.
   * - "json-metadata": parse JSON file and read the first present timestamp field.
   * - "mtime": use regular file mtimeMs.
   */
  mode?: "auto" | "mtime" | "json-metadata";
  /** Maximum JSON metadata file size in bytes (defaults to 64 KiB). */
  maxMetadataBytes?: number;
  /** Override JSON fields inspected for freshness timestamp (defaults to policy metadataFields). */
  timestampFields?: readonly string[];
  /** Override JSON fields inspected for revision/tag/commit metadata. */
  revisionFields?: readonly string[];
}

export interface FormatDatabaseAgeFindingOptions {
  /** Whether the scanner is required (defaults to true). */
  required?: boolean;
  /**
   * Finding status used for stale databases when blocking (defaults to "incomplete"
   * to match exit code 2 operational semantics in docs/scanner-operations.md).
   */
  staleFindingStatus?: "incomplete" | "fail";
  /** Severity for blocking findings (defaults to "high"). */
  blockingSeverity?: Exclude<Severity, "info">;
  /** Optional safe workspace-relative POSIX path for Finding.file (absolute paths are ignored). */
  file?: string;
}

export function getDefaultScannerDatabasePolicy(
  tool: string,
): ScannerDatabaseAgePolicy | undefined {
  if (!Object.prototype.hasOwnProperty.call(DEFAULT_SCANNER_DB_POLICIES, tool)) {
    return undefined;
  }
  return DEFAULT_SCANNER_DB_POLICIES[tool as ExternalScannerTool];
}

/**
 * Strips control characters, redacts credentials/tokens, and replaces absolute
 * filesystem paths and file:// URIs so diagnostics never leak host paths or raw secrets.
 */
export function redactDatabaseAgeDiagnostic(input: string): string {
  // Replace control characters with spaces first so path/secret regexes stay bounded.
  let out = input.replace(/[\u0000-\u001f\u007f]+/g, " ");
  out = redactSecretText(out);
  // Redact file:// URIs.
  out = out.replace(/\bfile:\/\/[^\s"'`,;)\]]+/gi, "[path-redacted]");
  // Redact Windows UNC paths (\\server\share\...).
  out = out.replace(/\\\\[^\s"'`,;)\]]+/g, "[path-redacted]");
  // Redact Windows drive-letter paths (C:\... or C:/...).
  out = out.replace(/(^|[\s"'`(=:,])([A-Za-z]:[\\/][^\s"'`,;)\]]*)/g, "$1[path-redacted]");
  // Redact Unix absolute paths anchored at start or delimiter (avoids prose like "daily/weekly").
  out = out.replace(
    /(^|[\s"'`(=:,-])(\/(?:[^\s"'`,;)\]/]+\/)*[^\s"'`,;)\]/]+)/g,
    "$1[path-redacted]",
  );
  return out.trim();
}

function sanitizeToolId(rawTool: unknown): string {
  if (
    typeof rawTool === "string" &&
    EXTERNAL_SCANNER_ID_RE.test(rawTool) &&
    redactSecretText(rawTool) === rawTool
  ) {
    return rawTool;
  }
  return "unknown";
}

function sanitizeArtifactLabel(
  rawArtifact: unknown,
  safeTool: string,
  policy: ScannerDatabaseAgePolicy | undefined,
): string {
  if (
    typeof rawArtifact === "string" &&
    rawArtifact.length > 0 &&
    SAFE_ARTIFACT_LABEL_RE.test(rawArtifact) &&
    !rawArtifact.includes("..") &&
    redactSecretText(rawArtifact) === rawArtifact
  ) {
    return rawArtifact;
  }
  return policy?.artifact ?? `${safeTool}-database`;
}

function sanitizeRevision(rawRevision: unknown): string | undefined {
  if (typeof rawRevision !== "string") return undefined;
  if (rawRevision.includes("/") || rawRevision.includes("\\") || rawRevision.includes("..")) {
    return undefined;
  }
  const cleaned = redactDatabaseAgeDiagnostic(rawRevision);
  if (!cleaned) return undefined;
  return cleaned.length > MAX_REVISION_LENGTH
    ? `${cleaned.slice(0, MAX_REVISION_LENGTH)}...`
    : cleaned;
}

function parseTimestampValue(value: unknown): number | null {
  if (typeof value === "string") {
    if (value.length === 0) return null;
    const ms = parseStrictIsoTimestamp(value);
    if (ms === null || !Number.isFinite(ms) || ms < 0 || ms > MAX_VALID_EPOCH_MS) {
      return null;
    }
    return ms;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value < 0 || value > MAX_VALID_EPOCH_MS) {
      return null;
    }
    return value;
  }
  if (value instanceof Date) {
    const ms = value.getTime();
    if (!Number.isFinite(ms) || ms < 0 || ms > MAX_VALID_EPOCH_MS) {
      return null;
    }
    return ms;
  }
  return null;
}

function decisionFor(
  status: ScannerDatabaseAgeStatus,
  enforceMaxAge: boolean,
): { blocking: boolean; decision: ScannerDatabaseAgeDecision } {
  if (status === "fresh") {
    return { blocking: false, decision: "allow" };
  }
  if (enforceMaxAge) {
    return { blocking: true, decision: "block" };
  }
  return { blocking: false, decision: "warn" };
}

function buildEvaluation(params: {
  tool: string;
  artifact: string;
  status: ScannerDatabaseAgeStatus;
  reason: ScannerDatabaseAgeReason;
  enforceMaxAge: boolean;
  source: ScannerDatabaseTimestampSource;
  updatedAt: string | null;
  evaluatedAt: string | null;
  ageMs: number | null;
  maxAgeMs: number | null;
  futureSkewMs: number | null;
  revision?: string;
  diagnostic: string;
}): ScannerDatabaseAgeEvaluation {
  const { blocking, decision } = decisionFor(params.status, params.enforceMaxAge);
  const evaluation: {
    tool: string;
    artifact: string;
    status: ScannerDatabaseAgeStatus;
    reason: ScannerDatabaseAgeReason;
    enforceMaxAge: boolean;
    blocking: boolean;
    decision: ScannerDatabaseAgeDecision;
    source: ScannerDatabaseTimestampSource;
    updatedAt: string | null;
    evaluatedAt: string | null;
    ageMs: number | null;
    maxAgeMs: number | null;
    futureSkewMs: number | null;
    revision?: string;
    diagnostic: string;
  } = {
    tool: params.tool,
    artifact: params.artifact,
    status: params.status,
    reason: params.reason,
    enforceMaxAge: params.enforceMaxAge,
    blocking,
    decision,
    source: params.source,
    updatedAt: params.updatedAt,
    evaluatedAt: params.evaluatedAt,
    ageMs: params.ageMs,
    maxAgeMs: params.maxAgeMs,
    futureSkewMs: params.futureSkewMs,
    diagnostic: redactDatabaseAgeDiagnostic(params.diagnostic),
  };
  if (params.revision !== undefined) {
    evaluation.revision = params.revision;
  }
  return Object.freeze(evaluation);
}

function formatDurationCompact(ms: number): string {
  const totalSeconds = Math.floor(ms / 1000);
  if (totalSeconds < 60) return `${ms}ms`;
  const days = Math.floor(totalSeconds / 86_400);
  const hours = Math.floor((totalSeconds % 86_400) / 3_600);
  const minutes = Math.floor((totalSeconds % 3_600) / 60);
  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0) parts.push(`${hours}h`);
  if (minutes > 0 && days === 0) parts.push(`${minutes}m`);
  return parts.length > 0 ? parts.join(" ") : `${totalSeconds}s`;
}

function resolveValidatedClockAndLimits(options: EvaluateScannerDatabaseAgeOptions | undefined): {
  enforceMaxAge: boolean;
  nowMs: number | null;
  evaluatedAt: string | null;
  maxFutureSkewMs: number | null;
  explicitMaxAgeInvalid: boolean;
  explicitMaxAgeMs: number | undefined;
} {
  const enforceMaxAge = options?.enforceMaxAge !== false;
  const nowMs = options ? parseTimestampValue(options.now) : null;
  const evaluatedAt = nowMs !== null ? new Date(nowMs).toISOString() : null;

  const rawSkew = options?.maxFutureSkewMs ?? 0;
  const maxFutureSkewMs =
    typeof rawSkew === "number" && Number.isFinite(rawSkew) && rawSkew >= 0 ? rawSkew : null;

  let explicitMaxAgeInvalid = false;
  let explicitMaxAgeMs: number | undefined;
  if (options?.maxAgeMs !== undefined) {
    if (
      typeof options.maxAgeMs === "number" &&
      Number.isFinite(options.maxAgeMs) &&
      options.maxAgeMs >= 0
    ) {
      explicitMaxAgeMs = options.maxAgeMs;
    } else {
      explicitMaxAgeInvalid = true;
    }
  }

  return {
    enforceMaxAge,
    nowMs,
    evaluatedAt,
    maxFutureSkewMs,
    explicitMaxAgeInvalid,
    explicitMaxAgeMs,
  };
}

/**
 * Evaluates scanner database/ruleset freshness deterministically using an injected clock.
 *
 * Fail-closed guarantees:
 * - Missing metadata or missing updatedAt is "unknown" (never "fresh").
 * - Malformed timestamps, invalid clock, invalid maxAgeMs, or future timestamps beyond
 *   maxFutureSkewMs are "invalid" (never "fresh").
 * - Boundary condition: ageMs <= maxAgeMs is "fresh"; ageMs > maxAgeMs is "stale".
 * - enforceMaxAge defaults to true, blocking every non-"fresh" evaluation.
 */
export function evaluateScannerDatabaseAge(
  metadata: ScannerDatabaseMetadata | null | undefined,
  options: EvaluateScannerDatabaseAgeOptions,
): ScannerDatabaseAgeEvaluation {
  const safeTool = sanitizeToolId(metadata?.tool);
  const policy = getDefaultScannerDatabasePolicy(safeTool);
  const artifact = sanitizeArtifactLabel(metadata?.artifact, safeTool, policy);
  const revision = sanitizeRevision(metadata?.revision);
  const limits = resolveValidatedClockAndLimits(options);
  const effectiveMaxAgeMs = limits.explicitMaxAgeMs ?? policy?.defaultMaxAgeMs ?? null;
  const source: ScannerDatabaseTimestampSource = metadata
    ? (metadata.source ?? (metadata.updatedAt !== undefined && metadata.updatedAt !== null ? "caller-metadata" : "missing"))
    : "missing";

  if (limits.nowMs === null) {
    return buildEvaluation({
      tool: safeTool,
      artifact,
      status: "invalid",
      reason: "invalid-clock",
      enforceMaxAge: limits.enforceMaxAge,
      source,
      updatedAt: null,
      evaluatedAt: null,
      ageMs: null,
      maxAgeMs: effectiveMaxAgeMs,
      futureSkewMs: null,
      revision,
      diagnostic: `Scanner "${safeTool}" (${artifact}) freshness check received an invalid or missing reference clock.`,
    });
  }

  if (limits.maxFutureSkewMs === null) {
    return buildEvaluation({
      tool: safeTool,
      artifact,
      status: "invalid",
      reason: "invalid-future-skew",
      enforceMaxAge: limits.enforceMaxAge,
      source,
      updatedAt: null,
      evaluatedAt: limits.evaluatedAt,
      ageMs: null,
      maxAgeMs: effectiveMaxAgeMs,
      futureSkewMs: null,
      revision,
      diagnostic: `Scanner "${safeTool}" (${artifact}) freshness check received an invalid maxFutureSkewMs budget.`,
    });
  }

  if (limits.explicitMaxAgeInvalid) {
    return buildEvaluation({
      tool: safeTool,
      artifact,
      status: "invalid",
      reason: "invalid-max-age",
      enforceMaxAge: limits.enforceMaxAge,
      source,
      updatedAt: null,
      evaluatedAt: limits.evaluatedAt,
      ageMs: null,
      maxAgeMs: null,
      futureSkewMs: null,
      revision,
      diagnostic: `Scanner "${safeTool}" (${artifact}) freshness check received an invalid maxAgeMs budget.`,
    });
  }

  if (!metadata) {
    return buildEvaluation({
      tool: safeTool,
      artifact,
      status: "unknown",
      reason: "missing-metadata",
      enforceMaxAge: limits.enforceMaxAge,
      source: "missing",
      updatedAt: null,
      evaluatedAt: limits.evaluatedAt,
      ageMs: null,
      maxAgeMs: effectiveMaxAgeMs,
      futureSkewMs: null,
      diagnostic: `Scanner "${safeTool}" (${artifact}) database age metadata is missing; freshness cannot be verified.`,
    });
  }

  if (metadata.updatedAt === undefined || metadata.updatedAt === null) {
    return buildEvaluation({
      tool: safeTool,
      artifact,
      status: "unknown",
      reason: "missing-timestamp",
      enforceMaxAge: limits.enforceMaxAge,
      source: metadata.source ?? "missing",
      updatedAt: null,
      evaluatedAt: limits.evaluatedAt,
      ageMs: null,
      maxAgeMs: effectiveMaxAgeMs,
      futureSkewMs: null,
      revision,
      diagnostic: `Scanner "${safeTool}" (${artifact}) database metadata has no freshness timestamp; freshness cannot be verified.`,
    });
  }

  const updatedAtMs = parseTimestampValue(metadata.updatedAt);
  if (updatedAtMs === null) {
    return buildEvaluation({
      tool: safeTool,
      artifact,
      status: "invalid",
      reason: "invalid-timestamp",
      enforceMaxAge: limits.enforceMaxAge,
      source,
      updatedAt: null,
      evaluatedAt: limits.evaluatedAt,
      ageMs: null,
      maxAgeMs: effectiveMaxAgeMs,
      futureSkewMs: null,
      revision,
      diagnostic: `Scanner "${safeTool}" (${artifact}) database metadata contains an invalid freshness timestamp (expected strict RFC 3339 with timezone or finite non-negative epoch milliseconds).`,
    });
  }

  const updatedAtIso = new Date(updatedAtMs).toISOString();
  const rawDeltaMs = limits.nowMs - updatedAtMs;

  if (rawDeltaMs < -limits.maxFutureSkewMs) {
    const futureSkewMs = -rawDeltaMs;
    return buildEvaluation({
      tool: safeTool,
      artifact,
      status: "invalid",
      reason: "future-timestamp",
      enforceMaxAge: limits.enforceMaxAge,
      source,
      updatedAt: updatedAtIso,
      evaluatedAt: limits.evaluatedAt,
      ageMs: null,
      maxAgeMs: effectiveMaxAgeMs,
      futureSkewMs,
      revision,
      diagnostic: `Scanner "${safeTool}" (${artifact}) database timestamp (${updatedAtIso}) is ${formatDurationCompact(futureSkewMs)} in the future relative to reference clock (${limits.evaluatedAt}).`,
    });
  }

  const ageMs = rawDeltaMs < 0 ? 0 : rawDeltaMs;
  const futureSkewMs = rawDeltaMs < 0 ? -rawDeltaMs : 0;

  if (effectiveMaxAgeMs === null) {
    return buildEvaluation({
      tool: safeTool,
      artifact,
      status: "unknown",
      reason: "unknown-policy",
      enforceMaxAge: limits.enforceMaxAge,
      source,
      updatedAt: updatedAtIso,
      evaluatedAt: limits.evaluatedAt,
      ageMs,
      maxAgeMs: null,
      futureSkewMs,
      revision,
      diagnostic: `Scanner "${safeTool}" (${artifact}) has no default max-age policy; supply an explicit maxAgeMs.`,
    });
  }

  if (ageMs <= effectiveMaxAgeMs) {
    return buildEvaluation({
      tool: safeTool,
      artifact,
      status: "fresh",
      reason: "within-max-age",
      enforceMaxAge: limits.enforceMaxAge,
      source,
      updatedAt: updatedAtIso,
      evaluatedAt: limits.evaluatedAt,
      ageMs,
      maxAgeMs: effectiveMaxAgeMs,
      futureSkewMs,
      revision,
      diagnostic: `Scanner "${safeTool}" (${artifact}) age ${formatDurationCompact(ageMs)} is within the ${formatDurationCompact(effectiveMaxAgeMs)} limit (updatedAt=${updatedAtIso}).`,
    });
  }

  return buildEvaluation({
    tool: safeTool,
    artifact,
    status: "stale",
    reason: "exceeds-max-age",
    enforceMaxAge: limits.enforceMaxAge,
    source,
    updatedAt: updatedAtIso,
    evaluatedAt: limits.evaluatedAt,
    ageMs,
    maxAgeMs: effectiveMaxAgeMs,
    futureSkewMs,
    revision,
    diagnostic: `Scanner "${safeTool}" (${artifact}) age ${formatDurationCompact(ageMs)} exceeds the ${formatDurationCompact(effectiveMaxAgeMs)} limit (updatedAt=${updatedAtIso}).`,
  });
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function findFirstOwnValue(
  record: Record<string, unknown>,
  fields: readonly string[],
): { found: boolean; value: unknown } {
  for (const field of fields) {
    if (!Object.prototype.hasOwnProperty.call(record, field)) continue;
    const value = record[field];
    if (value !== undefined && value !== null) {
      return { found: true, value };
    }
  }
  return { found: false, value: undefined };
}

function getErrnoCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function isPathOutsideBase(baseDir: string, targetPath: string): boolean {
  const rel = relative(baseDir, targetPath);
  return rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel);
}

function buildLocalFileFailure(params: {
  tool: string;
  artifact: string;
  source: ScannerDatabaseTimestampSource;
  status: Exclude<ScannerDatabaseAgeStatus, "fresh">;
  reason: ScannerDatabaseAgeReason;
  options: InspectLocalDatabaseFileAgeOptions;
  diagnostic: string;
}): ScannerDatabaseAgeEvaluation {
  const policy = getDefaultScannerDatabasePolicy(params.tool);
  const limits = resolveValidatedClockAndLimits(params.options);
  const maxAgeMs = limits.explicitMaxAgeInvalid
    ? null
    : (limits.explicitMaxAgeMs ?? policy?.defaultMaxAgeMs ?? null);
  return buildEvaluation({
    tool: params.tool,
    artifact: params.artifact,
    status: params.status,
    reason: params.reason,
    enforceMaxAge: limits.enforceMaxAge,
    source: params.source,
    updatedAt: null,
    evaluatedAt: limits.evaluatedAt,
    ageMs: null,
    maxAgeMs,
    futureSkewMs: null,
    diagnostic: params.diagnostic,
  });
}

function openRegularLocalFile(
  candidatePath: string,
  rejectSymlinks: boolean,
):
  | { ok: true; fd: number; size: number; mtimeMs: number }
  | { ok: false; status: "unknown" | "invalid"; reason: ScannerDatabaseAgeReason; detail: string } {
  let lstat: ReturnType<typeof lstatSync>;
  try {
    lstat = lstatSync(candidatePath);
  } catch (err) {
    const code = getErrnoCode(err);
    if (code === "ENOENT") {
      return {
        ok: false,
        status: "unknown",
        reason: "missing-metadata",
        detail: "local database metadata file does not exist.",
      };
    }
    if (code === "ELOOP") {
      return {
        ok: false,
        status: "invalid",
        reason: "symlink-rejected",
        detail: "symlinked database metadata file was rejected.",
      };
    }
    return {
      ok: false,
      status: "invalid",
      reason: "io-error",
      detail: `unable to inspect local database metadata file (${code ?? "IO_ERROR"}).`,
    };
  }

  if (lstat.isSymbolicLink() && rejectSymlinks) {
    return {
      ok: false,
      status: "invalid",
      reason: "symlink-rejected",
      detail: "symlinked database metadata file was rejected.",
    };
  }

  if (!lstat.isSymbolicLink() && !lstat.isFile()) {
    return {
      ok: false,
      status: "invalid",
      reason: "not-regular-file",
      detail: "local database metadata target is not a regular file.",
    };
  }

  const noFollowFlag = rejectSymlinks && typeof constants.O_NOFOLLOW === "number"
    ? constants.O_NOFOLLOW
    : 0;
  let fd: number;
  try {
    fd = openSync(candidatePath, constants.O_RDONLY | noFollowFlag);
  } catch (err) {
    const code = getErrnoCode(err);
    if (code === "ELOOP") {
      return {
        ok: false,
        status: "invalid",
        reason: "symlink-rejected",
        detail: "symlinked database metadata file was rejected.",
      };
    }
    if (code === "ENOENT") {
      return {
        ok: false,
        status: "unknown",
        reason: "missing-metadata",
        detail: "local database metadata file does not exist.",
      };
    }
    return {
      ok: false,
      status: "invalid",
      reason: "io-error",
      detail: `unable to open local database metadata file (${code ?? "IO_ERROR"}).`,
    };
  }

  try {
    const fstat = fstatSync(fd);
    if (!fstat.isFile()) {
      closeSync(fd);
      return {
        ok: false,
        status: "invalid",
        reason: "not-regular-file",
        detail: "local database metadata target is not a regular file.",
      };
    }
    return {
      ok: true,
      fd,
      size: fstat.size,
      mtimeMs: fstat.mtimeMs,
    };
  } catch (err) {
    closeSync(fd);
    const code = getErrnoCode(err);
    return {
      ok: false,
      status: "invalid",
      reason: "io-error",
      detail: `unable to stat local database metadata file (${code ?? "IO_ERROR"}).`,
    };
  }
}

/**
 * Inspects a local scanner database or JSON metadata file offline (no network, no subprocesses).
 *
 * Security protections:
 * - Rejects NUL bytes and baseDir escapes (".." traversal or realpath escapes).
 * - Rejects symlinks by default (including intermediate segments under baseDir and O_NOFOLLOW open).
 * - Requires a regular file and bounds JSON metadata reads by maxMetadataBytes (default 64 KiB).
 * - Never leaks absolute filesystem paths or raw JSON contents in diagnostics.
 */
export function inspectLocalDatabaseFileAge(
  filePath: string,
  options: InspectLocalDatabaseFileAgeOptions,
): ScannerDatabaseAgeEvaluation {
  const safeTool = sanitizeToolId(options?.tool);
  const policy = getDefaultScannerDatabasePolicy(safeTool);
  const artifact = sanitizeArtifactLabel(options?.artifact, safeTool, policy);
  const rejectSymlinks = options?.rejectSymlinks !== false;
  const mode = options?.mode ?? "auto";
  const maxMetadataBytes = options?.maxMetadataBytes ?? DEFAULT_METADATA_MAX_BYTES;
  const expectedSource: ScannerDatabaseTimestampSource =
    mode === "mtime"
      ? "file-mtime"
      : mode === "json-metadata"
        ? "metadata-json"
        : typeof filePath === "string" && extname(filePath).toLowerCase() === ".json"
          ? "metadata-json"
          : "file-mtime";

  if (typeof filePath !== "string" || filePath.length === 0 || filePath.includes("\0")) {
    return buildLocalFileFailure({
      tool: safeTool,
      artifact,
      source: expectedSource,
      status: "invalid",
      reason: "path-traversal-rejected",
      options,
      diagnostic: `Scanner "${safeTool}" (${artifact}) local metadata path is empty or invalid.`,
    });
  }

  let targetPath = filePath;
  if (options.baseDir !== undefined) {
    if (
      typeof options.baseDir !== "string" ||
      options.baseDir.length === 0 ||
      options.baseDir.includes("\0")
    ) {
      return buildLocalFileFailure({
        tool: safeTool,
        artifact,
        source: expectedSource,
        status: "invalid",
        reason: "path-traversal-rejected",
        options,
        diagnostic: `Scanner "${safeTool}" (${artifact}) baseDir is empty or invalid.`,
      });
    }

    let realBaseDir: string;
    try {
      realBaseDir = realpathSync(options.baseDir);
    } catch (err) {
      const code = getErrnoCode(err);
      return buildLocalFileFailure({
        tool: safeTool,
        artifact,
        source: expectedSource,
        status: code === "ENOENT" ? "unknown" : "invalid",
        reason: code === "ENOENT" ? "missing-metadata" : "io-error",
        options,
        diagnostic: `Scanner "${safeTool}" (${artifact}) base directory could not be resolved (${code ?? "IO_ERROR"}).`,
      });
    }

    const candidate = isAbsolute(filePath)
      ? resolve(filePath)
      : resolve(realBaseDir, filePath);

    if (isPathOutsideBase(realBaseDir, candidate)) {
      return buildLocalFileFailure({
        tool: safeTool,
        artifact,
        source: expectedSource,
        status: "invalid",
        reason: "path-traversal-rejected",
        options,
        diagnostic: `Scanner "${safeTool}" (${artifact}) metadata path escapes the configured baseDir.`,
      });
    }

    const relPath = relative(realBaseDir, candidate);
    const segments = relPath ? relPath.split(sep).filter(Boolean) : [];
    if (rejectSymlinks && segments.length > 0) {
      let current = realBaseDir;
      for (const seg of segments) {
        current = resolve(current, seg);
        let segStat: ReturnType<typeof lstatSync>;
        try {
          segStat = lstatSync(current);
        } catch (err) {
          const code = getErrnoCode(err);
          if (code === "ENOENT") {
            return buildLocalFileFailure({
              tool: safeTool,
              artifact,
              source: expectedSource,
              status: "unknown",
              reason: "missing-metadata",
              options,
              diagnostic: `Scanner "${safeTool}" (${artifact}) local database metadata file does not exist.`,
            });
          }
          return buildLocalFileFailure({
            tool: safeTool,
            artifact,
            source: expectedSource,
            status: "invalid",
            reason: "io-error",
            options,
            diagnostic: `Scanner "${safeTool}" (${artifact}) unable to inspect local database metadata path (${code ?? "IO_ERROR"}).`,
          });
        }
        if (segStat.isSymbolicLink()) {
          return buildLocalFileFailure({
            tool: safeTool,
            artifact,
            source: expectedSource,
            status: "invalid",
            reason: "symlink-rejected",
            options,
            diagnostic: `Scanner "${safeTool}" (${artifact}) rejected a symlink along the local database metadata path.`,
          });
        }
      }
    } else if (!rejectSymlinks) {
      try {
        const realTarget = realpathSync(candidate);
        if (isPathOutsideBase(realBaseDir, realTarget)) {
          return buildLocalFileFailure({
            tool: safeTool,
            artifact,
            source: expectedSource,
            status: "invalid",
            reason: "path-traversal-rejected",
            options,
            diagnostic: `Scanner "${safeTool}" (${artifact}) resolved metadata path escapes the configured baseDir.`,
          });
        }
        targetPath = realTarget;
      } catch (err) {
        const code = getErrnoCode(err);
        if (code === "ENOENT") {
          return buildLocalFileFailure({
            tool: safeTool,
            artifact,
            source: expectedSource,
            status: "unknown",
            reason: "missing-metadata",
            options,
            diagnostic: `Scanner "${safeTool}" (${artifact}) local database metadata file does not exist.`,
          });
        }
        return buildLocalFileFailure({
          tool: safeTool,
          artifact,
          source: expectedSource,
          status: "invalid",
          reason: "io-error",
          options,
          diagnostic: `Scanner "${safeTool}" (${artifact}) unable to resolve local database metadata path (${code ?? "IO_ERROR"}).`,
        });
      }
    }

    if (rejectSymlinks) {
      targetPath = candidate;
    }
  }

  const opened = openRegularLocalFile(targetPath, rejectSymlinks);
  if (!opened.ok) {
    return buildLocalFileFailure({
      tool: safeTool,
      artifact,
      source: expectedSource,
      status: opened.status,
      reason: opened.reason,
      options,
      diagnostic: `Scanner "${safeTool}" (${artifact}) ${opened.detail}`,
    });
  }

  try {
    if (expectedSource === "file-mtime") {
      return evaluateScannerDatabaseAge(
        {
          tool: safeTool,
          artifact,
          updatedAt: opened.mtimeMs,
          source: "file-mtime",
        },
        options,
      );
    }

    if (
      typeof maxMetadataBytes !== "number" ||
      !Number.isInteger(maxMetadataBytes) ||
      maxMetadataBytes <= 0
    ) {
      return buildLocalFileFailure({
        tool: safeTool,
        artifact,
        source: "metadata-json",
        status: "invalid",
        reason: "invalid-metadata-json",
        options,
        diagnostic: `Scanner "${safeTool}" (${artifact}) received an invalid maxMetadataBytes limit.`,
      });
    }

    if (opened.size > maxMetadataBytes) {
      return buildLocalFileFailure({
        tool: safeTool,
        artifact,
        source: "metadata-json",
        status: "invalid",
        reason: "oversized-metadata",
        options,
        diagnostic: `Scanner "${safeTool}" (${artifact}) JSON metadata file exceeds the ${maxMetadataBytes}-byte safety limit.`,
      });
    }

    let rawJson: string;
    try {
      rawJson = readFileSync(opened.fd, "utf8");
    } catch (err) {
      const code = getErrnoCode(err);
      return buildLocalFileFailure({
        tool: safeTool,
        artifact,
        source: "metadata-json",
        status: "invalid",
        reason: "io-error",
        options,
        diagnostic: `Scanner "${safeTool}" (${artifact}) unable to read JSON metadata file (${code ?? "IO_ERROR"}).`,
      });
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      return buildLocalFileFailure({
        tool: safeTool,
        artifact,
        source: "metadata-json",
        status: "invalid",
        reason: "invalid-metadata-json",
        options,
        diagnostic: `Scanner "${safeTool}" (${artifact}) JSON metadata file could not be parsed.`,
      });
    }

    if (!isPlainRecord(parsed)) {
      return buildLocalFileFailure({
        tool: safeTool,
        artifact,
        source: "metadata-json",
        status: "invalid",
        reason: "invalid-metadata-json",
        options,
        diagnostic: `Scanner "${safeTool}" (${artifact}) JSON metadata root must be an object.`,
      });
    }

    const timestampFields =
      options.timestampFields ?? policy?.metadataFields ?? DEFAULT_TIMESTAMP_FIELDS;
    const revisionFields = options.revisionFields ?? DEFAULT_REVISION_FIELDS;

    const tsEntry = findFirstOwnValue(parsed, timestampFields);
    const revEntry = findFirstOwnValue(parsed, revisionFields);

    // Do not fall back to file mtime when JSON metadata omits a freshness timestamp.
    return evaluateScannerDatabaseAge(
      {
        tool: safeTool,
        artifact,
        updatedAt: tsEntry.found ? (tsEntry.value as string | number | Date) : undefined,
        revision: typeof revEntry.value === "string" ? revEntry.value : undefined,
        source: "metadata-json",
      },
      options,
    );
  } finally {
    closeSync(opened.fd);
  }
}

/**
 * Formats a database age evaluation as a CheckReport 0.1.0 compatible Finding.
 *
 * Guarantees:
 * - category is "scanner" and evidenceKind is "external-scanner".
 * - Unknown, stale, and invalid evaluations never emit status "pass".
 * - Invalid evaluations always emit status "incomplete" (never "skipped").
 * - Diagnostics, titles, and evidence are redacted (no absolute paths or raw secrets).
 */
export function formatDatabaseAgeFinding(
  evaluation: ScannerDatabaseAgeEvaluation,
  options?: FormatDatabaseAgeFindingOptions,
): Finding {
  const safeTool = sanitizeToolId(evaluation.tool);
  const upperTool = safeTool.toUpperCase();
  const policy = getDefaultScannerDatabasePolicy(safeTool);
  const artifact = sanitizeArtifactLabel(evaluation.artifact, safeTool, policy);
  const required = options?.required ?? true;
  const staleStatus = options?.staleFindingStatus ?? "incomplete";
  const blockingSeverity: Exclude<Severity, "info"> = options?.blockingSeverity ?? "high";
  const safeFile =
    options?.file !== undefined ? validateSafeRelativePath(options.file) : undefined;

  const diagnostic = redactDatabaseAgeDiagnostic(evaluation.diagnostic) ||
    `Scanner "${safeTool}" (${artifact}) database freshness status: ${evaluation.status}.`;
  const revisionClause = evaluation.revision
    ? ` Revision: ${sanitizeRevision(evaluation.revision)}.`
    : "";

  let ruleId: string;
  let status: Finding["status"];
  let severity: Severity;
  let title: string;
  let evidence: string;
  let assistantPrompt: string | undefined;

  if (evaluation.status === "fresh") {
    ruleId = `EXT-${upperTool}-DB-OK`;
    status = "pass";
    severity = "info";
    title = `${safeTool}: ${artifact} database age is fresh`;
    evidence = redactDatabaseAgeDiagnostic(
      `source=${evaluation.source}; updatedAt=${evaluation.updatedAt ?? "unknown"}; ageMs=${evaluation.ageMs ?? "n/a"}; maxAgeMs=${evaluation.maxAgeMs ?? "n/a"}; decision=${evaluation.decision}.${revisionClause}`,
    );
  } else if (evaluation.status === "stale") {
    ruleId = `EXT-${upperTool}-DB-STALE`;
    const allowSkip = !evaluation.enforceMaxAge && !required;
    status = allowSkip ? "skipped" : staleStatus;
    severity = allowSkip ? "info" : blockingSeverity;
    title = allowSkip
      ? `${safeTool}: ${artifact} database age is stale (optional, skipped)`
      : `${safeTool}: ${artifact} database age exceeds max-age limit`;
    evidence = redactDatabaseAgeDiagnostic(
      `Stale scanner database never counts as passing. source=${evaluation.source}; updatedAt=${evaluation.updatedAt ?? "unknown"}; ageMs=${evaluation.ageMs ?? "n/a"}; maxAgeMs=${evaluation.maxAgeMs ?? "n/a"}; decision=${evaluation.decision}.${revisionClause}`,
    );
    assistantPrompt = redactDatabaseAgeDiagnostic(
      `Refresh "${artifact}" for "${safeTool}" in your online build/cache step, record the new UpdatedAt timestamp, and re-run offline verification.`,
    );
  } else if (evaluation.status === "unknown") {
    ruleId = `EXT-${upperTool}-DB-UNKNOWN`;
    const allowSkip = !evaluation.enforceMaxAge && !required;
    status = allowSkip ? "skipped" : "incomplete";
    severity = allowSkip ? "info" : blockingSeverity;
    title = allowSkip
      ? `${safeTool}: ${artifact} database age unknown (optional, skipped)`
      : `${safeTool}: ${artifact} database age is unknown`;
    evidence = redactDatabaseAgeDiagnostic(
      `Unknown scanner database age never counts as passing. reason=${evaluation.reason}; source=${evaluation.source}; maxAgeMs=${evaluation.maxAgeMs ?? "n/a"}; decision=${evaluation.decision}.${revisionClause}`,
    );
    assistantPrompt = redactDatabaseAgeDiagnostic(
      `Record a valid RFC 3339 freshness timestamp for "${artifact}" (${safeTool}) when staging the scanner cache, or pass an explicit maxAgeMs policy.`,
    );
  } else {
    ruleId = `EXT-${upperTool}-DB-INVALID`;
    status = "incomplete";
    severity = blockingSeverity;
    title = `${safeTool}: ${artifact} database age metadata is invalid`;
    evidence = redactDatabaseAgeDiagnostic(
      `Invalid scanner database metadata never counts as passing or skipped. reason=${evaluation.reason}; source=${evaluation.source}; decision=${evaluation.decision}.${revisionClause}`,
    );
    assistantPrompt = redactDatabaseAgeDiagnostic(
      `Fix the invalid or untrusted freshness metadata for "${artifact}" (${safeTool}) and re-stage from a regular non-symlinked file with a valid RFC 3339 timestamp.`,
    );
  }

  const finding: Finding = {
    ruleId,
    category: "scanner",
    status,
    severity,
    title,
    summary: diagnostic,
    evidence,
    evidenceKind: "external-scanner",
    sourceTool: safeTool,
  };
  if (safeFile?.ok) {
    finding.file = safeFile.value;
  }
  if (assistantPrompt) {
    finding.assistantPrompt = assistantPrompt;
  }
  return finding;
}
