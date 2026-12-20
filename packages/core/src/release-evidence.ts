import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import {
  compareCodePoint,
  inspectUrlSafety,
  isSensitiveFieldName,
  redactSecretText,
} from "./config-redact.js";
import type {
  AnyLuregateConfig,
  CheckEvidenceKind,
  CheckReport,
  CheckStatus,
  FindingCategory,
} from "./types.js";

export const RELEASE_EVIDENCE_SCHEMA_VERSION = "0.1.0" as const;
export const RELEASE_EVIDENCE_TOOL_VERSION = "0.1.0" as const;
export const RELEASE_EVIDENCE_SCHEMA_ID =
  "https://luregate.dev/schemas/luregate.release-evidence.0.1.0.schema.json" as const;

const HMAC_DOMAIN_SEPARATOR = "luregate-release-evidence:v0.1.0\n";

export type Sha256Digest = `sha256:${string}`;

export type ReleaseCoverageDomain =
  | "secret-scan"
  | "static-sql"
  | "live-database"
  | "http-status"
  | "external-scanner"
  | "decoy-runtime";

export const RELEASE_COVERAGE_DOMAINS: readonly ReleaseCoverageDomain[] = Object.freeze([
  "secret-scan",
  "static-sql",
  "live-database",
  "http-status",
  "external-scanner",
  "decoy-runtime",
]);

export type ReleaseCoverageStatus =
  | "verified"
  | "failed"
  | "incomplete"
  | "skipped"
  | "needs-configuration"
  | "not-run";

export interface DomainCoverageEntry {
  domain: ReleaseCoverageDomain;
  status: ReleaseCoverageStatus;
  /** RFC 3339 / ISO 8601 timestamp when this domain was checked, or null when not run. */
  checkedAt: string | null;
  tools?: string[];
  detail?: string;
}

export type DecoyNotificationVerificationChannel =
  | "operational"
  | "self_test"
  | "none";

export interface ReleaseDecoyEvidence {
  enabled: boolean;
  environment?: string;
  deployedReleaseVersion: string;
  deployedScenarios: string[];
  requiredScenarios: string[];
  /**
   * True only when receipt of a verification notification was confirmed independently of alert
   * event creation.
   */
  notificationChannelVerified: boolean;
  /**
   * True only when the configured notification destination was reachable during verification.
   */
  notificationDestinationReachable: boolean;
  /**
   * Distinguishes an operational notification channel check from a CI self-test-only check or
   * no notification verification.
   */
  notificationChannelType?: DecoyNotificationVerificationChannel;
  /** Records whether a CI self-test probe executed (independent from operational receipt). */
  selfTestExecuted?: boolean;
  /** Symbolic, non-URL label identifying the destination (e.g. "ops-slack"). */
  notificationDestinationLabel?: string;
  verifiedAt: string;
}

/**
 * Optional local HMAC-SHA256 integrity signature.
 *
 * Trust boundary: this is a local shared-key integrity primitive verified with `timingSafeEqual`.
 * It does NOT provide public-key non-repudiation, transparency logs, or keyless OIDC identity
 * and is NOT a replacement for Sigstore / Cosign / SLSA attestations in CI/CD.
 */
export interface ReleaseEvidenceHmacSignature {
  algorithm: "hmac-sha256";
  scope: "local-shared-key";
  keyId?: string;
  signedAt: string;
  payloadDigest: Sha256Digest;
  value: string;
}

export interface ReleaseEvidenceManifest {
  $schema?: string;
  schemaVersion: typeof RELEASE_EVIDENCE_SCHEMA_VERSION;
  toolVersion: string;
  releaseVersion: string;
  commitSha?: string;
  projectName: string;
  generatedAt: string;
  reportGeneratedAt: string;
  policyDigest: Sha256Digest;
  reportDigest: Sha256Digest;
  overallStatus: CheckStatus;
  summary: {
    totalChecks: number;
    passed: number;
    failed: number;
    incomplete: number;
    skipped: number;
  };
  coverage: DomainCoverageEntry[];
  decoy?: ReleaseDecoyEvidence;
  signature?: ReleaseEvidenceHmacSignature;
}

export interface BuildReleaseEvidenceInput {
  releaseVersion: string;
  commitSha?: string;
  projectName?: string;
  /** ISO 8601 timestamp or Date for manifest generation; defaults to current UTC time. */
  generatedAt?: string | Date;
  toolVersion?: string;
  /** Optional $schema URI to include in the emitted manifest. */
  schemaUri?: string;
  /** Configuration / policy object whose redacted canonical SHA-256 will be bound. */
  config?: AnyLuregateConfig | Readonly<Record<string, unknown>>;
  /** Pre-computed canonical policy digest; if `config` is also provided, both must match. */
  policyDigest?: Sha256Digest;
  /** Gate CheckReport 0.1.0 to bind into the release manifest. */
  report: CheckReport;
  /** Optional explicit coverage overrides (e.g. externally executed pgTAP live-database evidence). */
  domainCoverageOverrides?: Partial<Record<ReleaseCoverageDomain, Omit<DomainCoverageEntry, "domain">>>;
  /** Optional Decoy runtime deployment and notification verification evidence. */
  decoy?: ReleaseDecoyEvidence;
  /**
   * Optional local shared key for embedding an HMAC-SHA256 signature.
   * Local integrity primitive only — does not replace Sigstore/Cosign.
   */
  signingKey?: string | Buffer;
  signingKeyId?: string;
}

export interface ReleaseEvidenceHmacExpectation {
  key: string | Buffer;
  keyId?: string;
  /** Optional detached signature to verify instead of (or in lockstep with) `manifest.signature`. */
  detachedSignature?: ReleaseEvidenceHmacSignature;
  /** Defaults to true when `hmac` expectation is supplied. */
  required?: boolean;
}

export interface ReleaseEvidenceExpectations {
  expectedReleaseVersion: string;
  expectedCommitSha?: string;
  expectedPolicyDigest?: string;
  expectedPolicyConfig?: AnyLuregateConfig | Readonly<Record<string, unknown>>;
  expectedReportDigest?: string;
  expectedReport?: CheckReport;
  /** Maximum allowed age of the manifest, report, and verification timestamps in milliseconds. */
  maxAgeMs: number;
  /** Injected clock representing "now" (Date, epoch ms, or RFC 3339 string). Defaults to Date.now(). */
  now?: Date | number | string;
  /** Maximum allowed future clock skew in ms (defaults to 0, fail-closed). */
  maxFutureSkewMs?: number;
  /** Require Decoy verification even if the manifest omits or disables the `decoy` block. */
  requireDecoy?: boolean;
  /** Required Decoy scenario identifiers that must be present in `decoy.deployedScenarios`. */
  requiredDecoyScenarios?: readonly string[];
  /**
   * Require that notification verification confirmed the operational channel (not `self_test` only).
   * Defaults to true whenever Decoy is enabled or required.
   */
  requireOperationalNotificationChannel?: boolean;
  /** Coverage domains that must have status "verified" and a fresh `checkedAt` timestamp. */
  requiredCoverageDomains?: readonly ReleaseCoverageDomain[];
  /** Optional local HMAC-SHA256 verification settings. */
  hmac?: ReleaseEvidenceHmacExpectation;
}

export type ReleaseVerificationVerdict = "verified" | "failed" | "incomplete";

export type ReleaseVerificationDiagnosticCode =
  | "MANIFEST_INVALID"
  | "MANIFEST_SECRET_LEAK"
  | "INVALID_EXPECTATION"
  | "GATE_STATUS_FAILED"
  | "GATE_STATUS_INCOMPLETE"
  | "RELEASE_VERSION_MISMATCH"
  | "COMMIT_SHA_MISSING"
  | "COMMIT_SHA_MISMATCH"
  | "POLICY_DIGEST_EXPECTATION_MISSING"
  | "POLICY_DIGEST_MISMATCH"
  | "REPORT_DIGEST_MISMATCH"
  | "REPORT_STATUS_MISMATCH"
  | "RELEASE_TIMESTAMP_INVALID"
  | "RELEASE_TIMESTAMP_IN_FUTURE"
  | "RELEASE_STALE"
  | "REPORT_TIMESTAMP_INVALID"
  | "REPORT_TIMESTAMP_IN_FUTURE"
  | "REPORT_STALE"
  | "DECOY_REQUIRED_BUT_MISSING"
  | "DECOY_REQUIRED_BUT_DISABLED"
  | "DECOY_RELEASE_MISMATCH"
  | "DECOY_NO_SCENARIOS_DEPLOYED"
  | "DECOY_SCENARIO_MISSING"
  | "DECOY_NOTIFICATION_UNREACHABLE"
  | "DECOY_NOTIFICATION_UNVERIFIED"
  | "DECOY_SELF_TEST_ONLY"
  | "DECOY_TIMESTAMP_INVALID"
  | "DECOY_TIMESTAMP_IN_FUTURE"
  | "DECOY_VERIFICATION_STALE"
  | "COVERAGE_INVALID"
  | "COVERAGE_STATUS_CONFLICT"
  | "COVERAGE_DOMAIN_NOT_VERIFIED"
  | "COVERAGE_DOMAIN_STALE"
  | "SIGNATURE_MISSING"
  | "SIGNATURE_CONFLICT"
  | "SIGNATURE_INVALID";

export interface ReleaseVerificationDiagnostic {
  code: ReleaseVerificationDiagnosticCode;
  severity: "error" | "warning";
  field?: string;
  message: string;
}

export interface ReleaseVerificationChecks {
  schemaValid: boolean;
  overallStatusPassed: boolean;
  releaseMatches: boolean;
  commitMatches: boolean | null;
  policyDigestMatches: boolean;
  reportDigestMatches: boolean | null;
  freshnessValid: boolean;
  signatureValid: boolean | null;
  decoyValid: boolean | null;
  coverageValid: boolean;
  noSecretLeak: boolean;
}

export interface ReleaseVerificationResult {
  verdict: ReleaseVerificationVerdict;
  verified: boolean;
  releaseVersion: string | null;
  evaluatedAt: string;
  ageMs: number | null;
  checks: ReleaseVerificationChecks;
  diagnostics: ReleaseVerificationDiagnostic[];
}

export interface HmacSignatureVerificationResult {
  valid: boolean;
  code?: "SIGNATURE_INVALID";
  reason?: string;
}

const SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const HEX_64_RE = /^[0-9a-f]{64}$/;
const COMMIT_SHA_RE = /^[0-9a-fA-F]{7,64}$/;
const ISO_DATETIME_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;

const VALID_CHECK_STATUSES = new Set<string>(["pass", "fail", "incomplete"]);
const VALID_COVERAGE_DOMAINS = new Set<string>(RELEASE_COVERAGE_DOMAINS);
const VALID_COVERAGE_STATUSES = new Set<string>([
  "verified",
  "failed",
  "incomplete",
  "skipped",
  "needs-configuration",
  "not-run",
]);
const VALID_NOTIFICATION_CHANNELS = new Set<string>(["operational", "self_test", "none"]);

const EXTRA_SENSITIVE_KEY_TOKENS = [
  "webhook",
  "notificationurl",
  "notification_url",
  "callbackurl",
  "callback_url",
  "hmackey",
  "hmac_key",
  "signingkey",
  "signing_key",
  "bearer",
  "authheadervalue",
];

const EXTRA_SECRET_PATTERNS: readonly RegExp[] = [
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
];

const WEBHOOK_URL_PATTERNS: readonly RegExp[] = [
  /\bhttps?:\/\/hooks\.slack\.com\/[^\s"'<>]+/gi,
  /\bhttps?:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/[^\s"'<>]+/gi,
  /\bhttps?:\/\/[^\s"'<>]*\.webhook\.office\.com\/[^\s"'<>]+/gi,
  /\bhttps?:\/\/events\.pagerduty\.com\/[^\s"'<>]+/gi,
  /\bhttps?:\/\/[^\s"'<>]*(?:webhook|incoming-hook|slack-hook|discord-hook)[^\s"'<>]*/gi,
];

const ANY_HTTP_URL_RE = /\bhttps?:\/\/[^\s"'<>]+/gi;

const INCOMPLETE_ONLY_CODES = new Set<ReleaseVerificationDiagnosticCode>([
  "GATE_STATUS_INCOMPLETE",
  "DECOY_NOTIFICATION_UNVERIFIED",
  "DECOY_SELF_TEST_ONLY",
  "DECOY_NO_SCENARIOS_DEPLOYED",
  "COVERAGE_DOMAIN_NOT_VERIFIED",
]);

const CATEGORY_TO_DOMAIN: Record<FindingCategory, ReleaseCoverageDomain | null> = {
  secrets: "secret-scan",
  rls: "static-sql",
  "api-auth": "http-status",
  scanner: "external-scanner",
  config: null,
};

const EVIDENCE_KIND_TO_DOMAIN: Record<CheckEvidenceKind, ReleaseCoverageDomain | null> = {
  "secret-scan": "secret-scan",
  "static-sql": "static-sql",
  "live-database": "live-database",
  "http-status": "http-status",
  "external-scanner": "external-scanner",
  configuration: null,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function daysInMonth(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

/**
 * Strictly parses an RFC 3339 / ISO 8601 timestamp with timezone designator and real calendar
 * date bounds (rejecting rolled-over dates such as 2026-02-30).
 */
export function parseStrictIsoTimestamp(value: string): number | null {
  if (typeof value !== "string") return null;
  const match = ISO_DATETIME_RE.exec(value);
  if (!match) return null;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (month < 1 || month > 12) return null;
  if (day < 1 || day > daysInMonth(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;

  if (match[8] !== "Z") {
    const offsetHour = Number(match[10]);
    const offsetMinute = Number(match[11]);
    if (offsetHour > 23 || offsetMinute > 59) return null;
  }

  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
}

function normalizeTimestampInput(input: string | Date | undefined, fieldName: string): string {
  if (input === undefined) {
    return new Date().toISOString();
  }
  if (input instanceof Date) {
    if (!Number.isFinite(input.getTime())) {
      throw new Error(`${fieldName} must be a valid Date.`);
    }
    return input.toISOString();
  }
  if (parseStrictIsoTimestamp(input) === null) {
    throw new Error(`${fieldName} must be a valid RFC 3339 / ISO 8601 timestamp.`);
  }
  return input;
}

function parseClockInput(now: Date | number | string | undefined): number | null {
  if (now === undefined) return Date.now();
  if (now instanceof Date) {
    const ms = now.getTime();
    return Number.isFinite(ms) ? ms : null;
  }
  if (typeof now === "number") {
    return Number.isFinite(now) ? now : null;
  }
  if (typeof now === "string") {
    return parseStrictIsoTimestamp(now);
  }
  return null;
}

function isSensitiveOrWebhookFieldName(key: string): boolean {
  if (isSensitiveFieldName(key)) return true;
  const lower = key.trim().toLowerCase();
  if (!lower) return false;
  if (lower.endsWith("env") || lower.endsWith("_env")) return false;
  return EXTRA_SENSITIVE_KEY_TOKENS.some((token) => lower.includes(token));
}

function isWebhookUrl(text: string): boolean {
  for (const pattern of WEBHOOK_URL_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(text)) return true;
  }
  return false;
}

/**
 * Redacts raw secrets, embedded URL credentials, sensitive query parameters, and webhook URLs
 * from text so neither manifests nor verification diagnostics can leak them.
 */
export function redactReleaseEvidenceText(input: string): string {
  let out = redactSecretText(input);

  for (const pattern of EXTRA_SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, "[REDACTED]");
  }

  for (const pattern of WEBHOOK_URL_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, "[REDACTED_WEBHOOK_URL]");
  }

  // Redact sensitive query params on any remaining HTTP(S) URLs
  ANY_HTTP_URL_RE.lastIndex = 0;
  out = out.replace(ANY_HTTP_URL_RE, (candidate) => {
    const inspected = inspectUrlSafety(candidate);
    if (inspected.valid && (inspected.hadCredentials || inspected.hadSensitiveQuery) && inspected.sanitized) {
      return inspected.sanitized;
    }
    return candidate;
  });

  return out;
}

function sanitizeDestinationLabel(label: string): string {
  const trimmed = label.trim();
  if (!trimmed) {
    throw new Error("decoy.notificationDestinationLabel must be a non-empty string when provided.");
  }
  ANY_HTTP_URL_RE.lastIndex = 0;
  if (ANY_HTTP_URL_RE.test(trimmed)) {
    throw new Error(
      "decoy.notificationDestinationLabel must be a symbolic label, never an HTTP(S) or webhook URL.",
    );
  }
  const redacted = redactReleaseEvidenceText(trimmed);
  if (redacted !== trimmed) {
    throw new Error(
      "decoy.notificationDestinationLabel must not contain secrets or credentials.",
    );
  }
  return trimmed;
}

function sanitizeOptionalFreeText(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const redacted = redactReleaseEvidenceText(value).trim();
  return redacted.length > 0 ? redacted : undefined;
}

function detectLeakedSecretOrWebhookInText(value: string): boolean {
  if (isWebhookUrl(value)) return true;
  if (redactReleaseEvidenceText(value) !== value) return true;
  return false;
}

function detectManifestSecretLeak(value: unknown, keyName?: string): boolean {
  if (typeof value === "string") {
    if (keyName === "notificationDestinationLabel") {
      ANY_HTTP_URL_RE.lastIndex = 0;
      if (ANY_HTTP_URL_RE.test(value)) return true;
    }
    return detectLeakedSecretOrWebhookInText(value);
  }
  if (Array.isArray(value)) {
    return value.some((item) => detectManifestSecretLeak(item));
  }
  if (isRecord(value)) {
    for (const [k, v] of Object.entries(value)) {
      if (isSensitiveOrWebhookFieldName(k) && isNonEmptyString(v) && v !== "[REDACTED]") {
        return true;
      }
      if (detectManifestSecretLeak(v, k)) return true;
    }
  }
  return false;
}

// A Luregate "secrets" module contains scanner settings. Only preserve its
// documented fields, and keep treating arbitrary secret containers as sensitive.
function redactScanSettings(settings: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (typeof settings.enabled === "boolean") out.enabled = settings.enabled;
  for (const key of ["ignorePaths", "scanPaths"]) {
    const paths = settings[key];
    if (Array.isArray(paths) && paths.every((path) => typeof path === "string")) {
      out[key] = redactPolicyValue(paths);
    }
  }
  return out;
}

function redactPolicyValue(value: unknown, keyName?: string, schemaVersion?: unknown): unknown {
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Policy values must not contain non-finite numbers.");
    }
    return value;
  }
  if (typeof value === "string") {
    if (keyName !== undefined && isSensitiveOrWebhookFieldName(keyName)) {
      return "[REDACTED]";
    }
    if (isWebhookUrl(value)) {
      return "[REDACTED_WEBHOOK_URL]";
    }
    const inspected = inspectUrlSafety(value);
    if (inspected.valid && (inspected.hadCredentials || inspected.hadSensitiveQuery) && inspected.sanitized) {
      return redactReleaseEvidenceText(inspected.sanitized);
    }
    return redactReleaseEvidenceText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactPolicyValue(item));
  }
  if (isRecord(value)) {
    if (keyName !== undefined && isSensitiveOrWebhookFieldName(keyName)) {
      return "[REDACTED]";
    }
    const sortedKeys = Object.keys(value).sort(compareCodePoint);
    const out: Record<string, unknown> = {};
    const scanModule =
      (keyName === undefined && schemaVersion === "0.1.0") ||
      (schemaVersion === "1.0" && (keyName === "modules" || keyName === "overrides"));
    for (const key of sortedKeys) {
      const child = value[key];
      if (child === undefined) continue;
      if (key === "secrets" && scanModule && isRecord(child)) {
        out[key] = redactScanSettings(child);
      } else if (isSensitiveOrWebhookFieldName(key)) {
        out[key] = "[REDACTED]";
      } else {
        out[key] = redactPolicyValue(child, key, schemaVersion);
      }
    }
    return out;
  }
  throw new Error(`Unsupported policy value type: ${typeof value}`);
}

/**
 * Produces a deep-cloned, deterministically key-sorted, secret-redacted copy of a policy or
 * Luregate configuration suitable for canonical hashing without retaining plaintext secrets
 * or webhook URLs.
 */
export function redactPolicyForDigest(
  config: AnyLuregateConfig | Readonly<Record<string, unknown>>,
): Record<string, unknown> {
  if (!isRecord(config)) {
    throw new Error("Policy config must be a plain object.");
  }
  const schema = config.schemaVersion ?? (typeof config.projectName === "string" ? "0.1.0" : null);
  return redactPolicyValue(config, undefined, schema) as Record<string, unknown>;
}

function canonicalizeJsonValue(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Cannot canonicalize non-finite number.");
    }
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? "null" : canonicalizeJsonValue(item)));
    return `[${items.join(",")}]`;
  }
  if (isRecord(value)) {
    const keys = Object.keys(value).sort(compareCodePoint);
    const entries: string[] = [];
    for (const key of keys) {
      const child = value[key];
      if (child === undefined) continue;
      entries.push(`${JSON.stringify(key)}:${canonicalizeJsonValue(child)}`);
    }
    return `{${entries.join(",")}}`;
  }
  throw new Error(`Cannot canonicalize unsupported value type: ${typeof value}`);
}

/**
 * Serializes any JSON-compatible value into deterministic canonical JSON with recursive
 * code-point key sorting and no insignificant whitespace.
 */
export function canonicalizeJson(value: unknown): string {
  return canonicalizeJsonValue(value);
}

function sha256Hex(content: string): string {
  return createHash("sha256").update(content, "utf8").digest("hex");
}

function sha256Digest(content: string): Sha256Digest {
  return `sha256:${sha256Hex(content)}`;
}

function safeDigestEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Computes the canonical SHA-256 digest of a redacted Luregate configuration / policy object.
 * Object key order does not affect the resulting digest, and plaintext secrets or webhook URLs
 * are redacted before hashing.
 */
export function computePolicyDigest(
  config: AnyLuregateConfig | Readonly<Record<string, unknown>>,
): Sha256Digest {
  const redacted = redactPolicyForDigest(config);
  return sha256Digest(canonicalizeJson(redacted));
}

/**
 * Computes the canonical SHA-256 digest of a Luregate `CheckReport` (0.1.0).
 * Object key order and omitted `undefined` properties do not affect the resulting digest.
 */
export function computeReportDigest(report: CheckReport): Sha256Digest {
  if (!isRecord(report)) {
    throw new Error("CheckReport must be an object.");
  }
  if (report.schemaVersion !== "0.1.0") {
    throw new Error(
      `Unsupported CheckReport schemaVersion "${String(report.schemaVersion)}" (expected "0.1.0").`,
    );
  }
  if (!Array.isArray(report.findings) || !isRecord(report.summary)) {
    throw new Error("CheckReport must include valid summary and findings.");
  }
  return sha256Digest(canonicalizeJson(report));
}

function uniqueSortedStrings(values: readonly string[]): string[] {
  const set = new Set<string>();
  for (const raw of values) {
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error("Scenario and tool identifiers must be non-empty strings.");
    }
    set.add(trimmed);
  }
  return [...set].sort(compareCodePoint);
}

function deriveGateDomainCoverage(
  report: CheckReport,
  domain: Exclude<ReleaseCoverageDomain, "decoy-runtime">,
): DomainCoverageEntry {
  const domainFindings = report.findings.filter((f) => {
    const kind = f.evidenceKind;
    if (kind && EVIDENCE_KIND_TO_DOMAIN[kind] === domain) return true;
    return CATEGORY_TO_DOMAIN[f.category] === domain;
  });

  const reportCoverage = (report.coverage ?? []).filter(
    (entry) => EVIDENCE_KIND_TO_DOMAIN[entry.kind] === domain,
  );

  const tools = new Set<string>();
  for (const finding of domainFindings) {
    if (domain === "external-scanner" && isNonEmptyString(finding.sourceTool)) {
      tools.add(finding.sourceTool.trim());
    }
  }
  for (const entry of reportCoverage) {
    if (isNonEmptyString(entry.tool)) {
      tools.add(entry.tool.trim());
    }
  }

  const sortedTools = [...tools].sort(compareCodePoint);
  const details = reportCoverage
    .map((entry) => sanitizeOptionalFreeText(entry.detail))
    .filter((item): item is string => item !== undefined);
  const combinedDetail = details.length > 0 ? [...new Set(details)].join(" ") : undefined;

  let status: ReleaseCoverageStatus;
  if (domainFindings.some((f) => f.status === "fail")) {
    status = "failed";
  } else if (
    domainFindings.some((f) => f.status === "incomplete") ||
    reportCoverage.some((c) => c.status === "incomplete")
  ) {
    status = "incomplete";
  } else if (domainFindings.some((f) => f.status === "pass")) {
    status = "verified";
  } else if (
    domainFindings.some((f) => f.needsConfiguration) ||
    reportCoverage.some((c) => c.status === "needs-configuration")
  ) {
    status = "needs-configuration";
  } else if (
    domainFindings.some((f) => f.status === "skipped") ||
    reportCoverage.some((c) => c.status === "skipped")
  ) {
    status = "skipped";
  } else if (reportCoverage.some((c) => c.status === "ran")) {
    // Fail-closed: coverage marked "ran" without a pass finding cannot claim "verified".
    status = "incomplete";
  } else {
    status = "not-run";
  }

  const ranStatuses = new Set<ReleaseCoverageStatus>(["verified", "failed", "incomplete", "skipped"]);
  const checkedAt = ranStatuses.has(status) ? report.generatedAt : null;

  const entry: DomainCoverageEntry = {
    domain,
    status,
    checkedAt,
  };
  if (sortedTools.length > 0) {
    entry.tools = sortedTools;
  }
  if (combinedDetail) {
    entry.detail = combinedDetail;
  } else if (domain === "live-database" && status === "not-run") {
    entry.detail = "Static SQL analysis does not execute live database tests.";
  }
  return entry;
}

function normalizeDecoyEvidence(decoy: ReleaseDecoyEvidence): ReleaseDecoyEvidence {
  if (!isNonEmptyString(decoy.deployedReleaseVersion)) {
    throw new Error("decoy.deployedReleaseVersion must be a non-empty string.");
  }
  if (!Array.isArray(decoy.deployedScenarios) || !Array.isArray(decoy.requiredScenarios)) {
    throw new Error("decoy.deployedScenarios and decoy.requiredScenarios must be string arrays.");
  }
  if (parseStrictIsoTimestamp(decoy.verifiedAt) === null) {
    throw new Error("decoy.verifiedAt must be a valid RFC 3339 / ISO 8601 timestamp.");
  }
  if (
    decoy.notificationChannelType !== undefined &&
    !VALID_NOTIFICATION_CHANNELS.has(decoy.notificationChannelType)
  ) {
    throw new Error(
      `Invalid decoy.notificationChannelType "${String(decoy.notificationChannelType)}".`,
    );
  }

  const normalized: ReleaseDecoyEvidence = {
    enabled: Boolean(decoy.enabled),
    deployedReleaseVersion: decoy.deployedReleaseVersion.trim(),
    deployedScenarios: uniqueSortedStrings(decoy.deployedScenarios),
    requiredScenarios: uniqueSortedStrings(decoy.requiredScenarios),
    notificationChannelVerified: Boolean(decoy.notificationChannelVerified),
    notificationDestinationReachable: Boolean(decoy.notificationDestinationReachable),
    verifiedAt: decoy.verifiedAt,
  };

  const env = sanitizeOptionalFreeText(decoy.environment);
  if (env !== undefined) {
    normalized.environment = env;
  }
  if (decoy.notificationChannelType !== undefined) {
    normalized.notificationChannelType = decoy.notificationChannelType;
  }
  if (decoy.selfTestExecuted !== undefined) {
    normalized.selfTestExecuted = Boolean(decoy.selfTestExecuted);
  }
  if (decoy.notificationDestinationLabel !== undefined) {
    normalized.notificationDestinationLabel = sanitizeDestinationLabel(
      decoy.notificationDestinationLabel,
    );
  }

  return normalized;
}

function deriveDecoyDomainCoverage(
  releaseVersion: string,
  decoy: ReleaseDecoyEvidence | undefined,
): DomainCoverageEntry {
  if (!decoy || !decoy.enabled) {
    return {
      domain: "decoy-runtime",
      status: "not-run",
      checkedAt: null,
      detail: "Decoy runtime is not enabled for this release.",
    };
  }

  const deployedSet = new Set(decoy.deployedScenarios);
  const missingScenarios = decoy.requiredScenarios.filter((s) => !deployedSet.has(s));

  if (decoy.deployedReleaseVersion !== releaseVersion) {
    return {
      domain: "decoy-runtime",
      status: "failed",
      checkedAt: decoy.verifiedAt,
      detail: `Deployed Decoy release (${decoy.deployedReleaseVersion}) does not match release (${releaseVersion}).`,
    };
  }
  if (missingScenarios.length > 0) {
    return {
      domain: "decoy-runtime",
      status: "failed",
      checkedAt: decoy.verifiedAt,
      detail: `Missing required Decoy scenario(s): ${missingScenarios.join(", ")}.`,
    };
  }
  if (decoy.deployedScenarios.length === 0) {
    return {
      domain: "decoy-runtime",
      status: "incomplete",
      checkedAt: decoy.verifiedAt,
      detail: "Decoy is enabled but reports zero deployed scenarios.",
    };
  }
  if (!decoy.notificationDestinationReachable) {
    return {
      domain: "decoy-runtime",
      status: "failed",
      checkedAt: decoy.verifiedAt,
      detail: "Decoy notification destination is unreachable.",
    };
  }
  if (!decoy.notificationChannelVerified || decoy.notificationChannelType === "none") {
    return {
      domain: "decoy-runtime",
      status: "incomplete",
      checkedAt: decoy.verifiedAt,
      detail: "Decoy notification receipt has not been independently verified.",
    };
  }
  if (decoy.notificationChannelType === "self_test") {
    return {
      domain: "decoy-runtime",
      status: "incomplete",
      checkedAt: decoy.verifiedAt,
      detail: "Only Decoy self-test notification channel was checked; operational channel unverified.",
    };
  }

  return {
    domain: "decoy-runtime",
    status: "verified",
    checkedAt: decoy.verifiedAt,
    detail: `Verified ${decoy.deployedScenarios.length} deployed scenario(s) and operational notification receipt.`,
  };
}

function stripSignature(manifest: ReleaseEvidenceManifest): Omit<ReleaseEvidenceManifest, "signature"> {
  const { signature: _ignored, ...unsigned } = manifest;
  return unsigned;
}

/**
 * Computes the canonical SHA-256 digest of the unsigned manifest payload (excluding `signature`).
 */
export function computeManifestPayloadDigest(manifest: ReleaseEvidenceManifest): Sha256Digest {
  return sha256Digest(canonicalizeJson(stripSignature(manifest)));
}

function normalizeSigningKey(key: string | Buffer): Buffer {
  const buf = typeof key === "string" ? Buffer.from(key, "utf8") : Buffer.from(key);
  if (buf.length === 0 || (typeof key === "string" && key.trim().length === 0)) {
    throw new Error("HMAC signing key must be non-empty.");
  }
  return buf;
}

function computeHmacHex(manifest: ReleaseEvidenceManifest, keyBuf: Buffer): string {
  const unsignedCanonical = canonicalizeJson(stripSignature(manifest));
  return createHmac("sha256", keyBuf)
    .update(HMAC_DOMAIN_SEPARATOR, "utf8")
    .update(unsignedCanonical, "utf8")
    .digest("hex");
}

/**
 * Creates a detached local HMAC-SHA256 signature over the canonical unsigned manifest payload.
 *
 * Note: This is a local shared-key integrity primitive and does not replace Sigstore/Cosign.
 */
export function createReleaseEvidenceSignature(
  manifest: ReleaseEvidenceManifest,
  signingKey: string | Buffer,
  options?: { keyId?: string; signedAt?: string | Date },
): ReleaseEvidenceHmacSignature {
  const keyBuf = normalizeSigningKey(signingKey);
  const signedAt = normalizeTimestampInput(options?.signedAt ?? manifest.generatedAt, "signedAt");
  const payloadDigest = computeManifestPayloadDigest(manifest);
  const value = computeHmacHex(manifest, keyBuf);

  const sig: ReleaseEvidenceHmacSignature = {
    algorithm: "hmac-sha256",
    scope: "local-shared-key",
    signedAt,
    payloadDigest,
    value,
  };
  if (options?.keyId !== undefined) {
    if (!isNonEmptyString(options.keyId)) {
      throw new Error("signingKeyId must be a non-empty string when provided.");
    }
    sig.keyId = options.keyId.trim();
  }
  return sig;
}

/**
 * Returns a new manifest with an embedded local HMAC-SHA256 signature (without mutating input).
 *
 * Note: This is a local shared-key integrity primitive and does not replace Sigstore/Cosign.
 */
export function signReleaseEvidenceManifest(
  manifest: ReleaseEvidenceManifest,
  signingKey: string | Buffer,
  options?: { keyId?: string; signedAt?: string | Date },
): ReleaseEvidenceManifest {
  const signature = createReleaseEvidenceSignature(manifest, signingKey, options);
  return {
    ...stripSignature(manifest),
    signature,
  };
}

/**
 * Verifies an embedded or detached local HMAC-SHA256 signature using constant-time comparison
 * (`crypto.timingSafeEqual`). Never echoes key material or expected HMAC tags in errors.
 */
export function verifyReleaseEvidenceSignature(
  manifest: ReleaseEvidenceManifest,
  signingKey: string | Buffer,
  options?: { detachedSignature?: ReleaseEvidenceHmacSignature; expectedKeyId?: string },
): HmacSignatureVerificationResult {
  let keyBuf: Buffer;
  try {
    keyBuf = normalizeSigningKey(signingKey);
  } catch {
    return {
      valid: false,
      code: "SIGNATURE_INVALID",
      reason: "Verification HMAC key must be non-empty.",
    };
  }

  const candidate = options?.detachedSignature ?? manifest.signature;
  if (!isRecord(candidate)) {
    return {
      valid: false,
      code: "SIGNATURE_INVALID",
      reason: "No HMAC signature present on manifest or detached input.",
    };
  }

  if (candidate.algorithm !== "hmac-sha256" || candidate.scope !== "local-shared-key") {
    return {
      valid: false,
      code: "SIGNATURE_INVALID",
      reason: "Unsupported signature algorithm or scope (expected hmac-sha256 / local-shared-key).",
    };
  }

  if (!isNonEmptyString(candidate.signedAt) || parseStrictIsoTimestamp(candidate.signedAt) === null) {
    return {
      valid: false,
      code: "SIGNATURE_INVALID",
      reason: "Signature signedAt timestamp is missing or invalid.",
    };
  }

  if (options?.expectedKeyId !== undefined && candidate.keyId !== options.expectedKeyId) {
    return {
      valid: false,
      code: "SIGNATURE_INVALID",
      reason: "Signature keyId does not match expected keyId.",
    };
  }

  if (typeof candidate.payloadDigest !== "string" || !SHA256_DIGEST_RE.test(candidate.payloadDigest)) {
    return {
      valid: false,
      code: "SIGNATURE_INVALID",
      reason: "Signature payloadDigest is malformed.",
    };
  }

  if (typeof candidate.value !== "string" || !HEX_64_RE.test(candidate.value)) {
    return {
      valid: false,
      code: "SIGNATURE_INVALID",
      reason: "Signature value is malformed (expected 64 lowercase hex characters).",
    };
  }

  const expectedPayloadDigest = computeManifestPayloadDigest(manifest);
  const expectedMacHex = computeHmacHex(manifest, keyBuf);

  const actualMacBuf = Buffer.from(candidate.value, "hex");
  const expectedMacBuf = Buffer.from(expectedMacHex, "hex");
  const macMatches =
    actualMacBuf.length === expectedMacBuf.length && timingSafeEqual(actualMacBuf, expectedMacBuf);
  const digestMatches = safeDigestEqual(candidate.payloadDigest, expectedPayloadDigest);

  if (!macMatches || !digestMatches) {
    return {
      valid: false,
      code: "SIGNATURE_INVALID",
      reason: "HMAC-SHA256 signature verification failed (manifest tampered or wrong key).",
    };
  }

  return { valid: true };
}

/**
 * Builds a versioned `0.1.0` Release Evidence Manifest binding a release identifier, redacted
 * policy digest, Gate CheckReport digest, timestamped per-domain coverage, optional Decoy
 * deployment/notification evidence, and optional local HMAC-SHA256 signature.
 */
export function buildReleaseEvidenceManifest(
  input: BuildReleaseEvidenceInput,
): ReleaseEvidenceManifest {
  if (!isNonEmptyString(input.releaseVersion)) {
    throw new Error("releaseVersion must be a non-empty string.");
  }
  const releaseVersion = input.releaseVersion.trim();

  if (input.commitSha !== undefined) {
    if (typeof input.commitSha !== "string" || !COMMIT_SHA_RE.test(input.commitSha.trim())) {
      throw new Error("commitSha must be a 7-64 character hexadecimal Git SHA when provided.");
    }
  }

  const report = input.report;
  const reportDigest = computeReportDigest(report);
  if (parseStrictIsoTimestamp(report.generatedAt) === null) {
    throw new Error("report.generatedAt must be a valid RFC 3339 / ISO 8601 timestamp.");
  }

  let policyDigest: Sha256Digest;
  if (input.config !== undefined) {
    policyDigest = computePolicyDigest(input.config);
    if (input.policyDigest !== undefined && !safeDigestEqual(policyDigest, input.policyDigest)) {
      throw new Error("Provided policyDigest does not match the digest computed from config.");
    }
  } else if (input.policyDigest !== undefined) {
    if (!SHA256_DIGEST_RE.test(input.policyDigest)) {
      throw new Error('policyDigest must match "sha256:<64-lowercase-hex>".');
    }
    policyDigest = input.policyDigest;
  } else {
    throw new Error("Either config or policyDigest must be provided to build a release manifest.");
  }

  const projectName = sanitizeOptionalFreeText(input.projectName ?? report.projectName);
  if (!projectName) {
    throw new Error("projectName must be a non-empty string.");
  }

  const generatedAt = normalizeTimestampInput(input.generatedAt, "generatedAt");
  const toolVersion = isNonEmptyString(input.toolVersion)
    ? input.toolVersion.trim()
    : RELEASE_EVIDENCE_TOOL_VERSION;

  const normalizedDecoy = input.decoy ? normalizeDecoyEvidence(input.decoy) : undefined;

  const coverage: DomainCoverageEntry[] = RELEASE_COVERAGE_DOMAINS.map((domain) => {
    const override = input.domainCoverageOverrides?.[domain];
    if (override) {
      if (!VALID_COVERAGE_STATUSES.has(override.status)) {
        throw new Error(`Invalid override coverage status "${String(override.status)}" for ${domain}.`);
      }
      if (override.checkedAt !== null && parseStrictIsoTimestamp(override.checkedAt) === null) {
        throw new Error(`Invalid override checkedAt timestamp for ${domain}.`);
      }
      if (override.status === "verified" && override.checkedAt === null) {
        throw new Error(`Domain "${domain}" cannot have status "verified" with checkedAt: null.`);
      }
      const entry: DomainCoverageEntry = {
        domain,
        status: override.status,
        checkedAt: override.checkedAt,
      };
      if (override.tools && override.tools.length > 0) {
        entry.tools = uniqueSortedStrings(override.tools);
      }
      const detail = sanitizeOptionalFreeText(override.detail);
      if (detail) entry.detail = detail;
      return entry;
    }
    if (domain === "decoy-runtime") {
      return deriveDecoyDomainCoverage(releaseVersion, normalizedDecoy);
    }
    return deriveGateDomainCoverage(report, domain);
  });

  const manifest: ReleaseEvidenceManifest = {
    ...(input.schemaUri ? { $schema: input.schemaUri } : {}),
    schemaVersion: RELEASE_EVIDENCE_SCHEMA_VERSION,
    toolVersion,
    releaseVersion,
    ...(input.commitSha !== undefined ? { commitSha: input.commitSha.trim().toLowerCase() } : {}),
    projectName,
    generatedAt,
    reportGeneratedAt: report.generatedAt,
    policyDigest,
    reportDigest,
    overallStatus: report.overallStatus,
    summary: {
      totalChecks: report.summary.totalChecks,
      passed: report.summary.passed,
      failed: report.summary.failed,
      incomplete: report.summary.incomplete,
      skipped: report.summary.skipped,
    },
    coverage,
    ...(normalizedDecoy ? { decoy: normalizedDecoy } : {}),
  };

  if (input.signingKey !== undefined) {
    return signReleaseEvidenceManifest(manifest, input.signingKey, {
      keyId: input.signingKeyId,
      signedAt: generatedAt,
    });
  }

  return manifest;
}

function addDiagnostic(
  diagnostics: ReleaseVerificationDiagnostic[],
  code: ReleaseVerificationDiagnosticCode,
  message: string,
  field?: string,
  severity: "error" | "warning" = "error",
): void {
  const safeMessage = redactReleaseEvidenceText(message);
  diagnostics.push({
    code,
    severity,
    ...(field !== undefined ? { field } : {}),
    message: safeMessage,
  });
}

function validateManifestShape(
  manifest: unknown,
  diagnostics: ReleaseVerificationDiagnostic[],
): manifest is ReleaseEvidenceManifest {
  if (!isRecord(manifest)) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "Manifest must be a JSON object.");
    return false;
  }

  let ok = true;

  if (manifest.schemaVersion !== RELEASE_EVIDENCE_SCHEMA_VERSION) {
    addDiagnostic(
      diagnostics,
      "MANIFEST_INVALID",
      `Unsupported manifest schemaVersion "${String(manifest.schemaVersion)}" (expected "${RELEASE_EVIDENCE_SCHEMA_VERSION}").`,
      "schemaVersion",
    );
    ok = false;
  }
  if (!isNonEmptyString(manifest.toolVersion)) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "toolVersion must be a non-empty string.", "toolVersion");
    ok = false;
  }
  if (!isNonEmptyString(manifest.releaseVersion)) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "releaseVersion must be a non-empty string.", "releaseVersion");
    ok = false;
  }
  if (manifest.commitSha !== undefined && (typeof manifest.commitSha !== "string" || !COMMIT_SHA_RE.test(manifest.commitSha))) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "commitSha must be a 7-64 character hexadecimal string.", "commitSha");
    ok = false;
  }
  if (!isNonEmptyString(manifest.projectName)) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "projectName must be a non-empty string.", "projectName");
    ok = false;
  }
  if (typeof manifest.policyDigest !== "string" || !SHA256_DIGEST_RE.test(manifest.policyDigest)) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "policyDigest must be a valid sha256:<64-hex> digest.", "policyDigest");
    ok = false;
  }
  if (typeof manifest.reportDigest !== "string" || !SHA256_DIGEST_RE.test(manifest.reportDigest)) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "reportDigest must be a valid sha256:<64-hex> digest.", "reportDigest");
    ok = false;
  }
  if (typeof manifest.overallStatus !== "string" || !VALID_CHECK_STATUSES.has(manifest.overallStatus)) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "overallStatus must be one of pass, fail, incomplete.", "overallStatus");
    ok = false;
  }
  if (!isRecord(manifest.summary)) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "summary must be an object.", "summary");
    ok = false;
  } else {
    for (const key of ["totalChecks", "passed", "failed", "incomplete", "skipped"]) {
      const val = manifest.summary[key];
      if (typeof val !== "number" || !Number.isInteger(val) || val < 0) {
        addDiagnostic(diagnostics, "MANIFEST_INVALID", `summary.${key} must be a non-negative integer.`, `summary.${key}`);
        ok = false;
      }
    }
  }
  if (!Array.isArray(manifest.coverage) || manifest.coverage.length === 0) {
    addDiagnostic(diagnostics, "MANIFEST_INVALID", "coverage must be a non-empty array.", "coverage");
    ok = false;
  }

  return ok;
}

/**
 * Verifies a Release Evidence Manifest in strict fail-closed mode against expected release,
 * policy digest, report digest, freshness window (`maxAgeMs` with injected clock `now`),
 * per-domain coverage, optional Decoy runtime & notification channel verification, and optional
 * local HMAC-SHA256 signature.
 */
export function verifyReleaseEvidence(
  manifest: unknown,
  expectations: ReleaseEvidenceExpectations,
): ReleaseVerificationResult {
  const diagnostics: ReleaseVerificationDiagnostic[] = [];

  const nowMs = parseClockInput(expectations?.now);
  const evaluatedAt = nowMs !== null ? new Date(nowMs).toISOString() : new Date().toISOString();

  const checks: ReleaseVerificationChecks = {
    schemaValid: false,
    overallStatusPassed: false,
    releaseMatches: false,
    commitMatches: expectations?.expectedCommitSha !== undefined ? false : null,
    policyDigestMatches: false,
    reportDigestMatches:
      expectations?.expectedReportDigest !== undefined || expectations?.expectedReport !== undefined
        ? false
        : null,
    freshnessValid: false,
    signatureValid: expectations?.hmac !== undefined ? false : null,
    decoyValid: null,
    coverageValid: false,
    noSecretLeak: true,
  };

  const releaseVersion =
    isRecord(manifest) && isNonEmptyString(manifest.releaseVersion)
      ? manifest.releaseVersion
      : null;

  // Validate caller expectations (fail-closed)
  if (!isRecord(expectations) || !isNonEmptyString(expectations.expectedReleaseVersion)) {
    addDiagnostic(
      diagnostics,
      "INVALID_EXPECTATION",
      "expectations.expectedReleaseVersion must be a non-empty string.",
      "expectedReleaseVersion",
    );
  }
  if (nowMs === null) {
    addDiagnostic(
      diagnostics,
      "INVALID_EXPECTATION",
      "expectations.now must be a valid Date, epoch millisecond number, or RFC 3339 timestamp.",
      "now",
    );
  }
  if (
    typeof expectations?.maxAgeMs !== "number" ||
    !Number.isFinite(expectations.maxAgeMs) ||
    expectations.maxAgeMs < 0
  ) {
    addDiagnostic(
      diagnostics,
      "INVALID_EXPECTATION",
      "expectations.maxAgeMs must be a finite non-negative number.",
      "maxAgeMs",
    );
  }
  const maxFutureSkewMs = expectations?.maxFutureSkewMs ?? 0;
  if (typeof maxFutureSkewMs !== "number" || !Number.isFinite(maxFutureSkewMs) || maxFutureSkewMs < 0) {
    addDiagnostic(
      diagnostics,
      "INVALID_EXPECTATION",
      "expectations.maxFutureSkewMs must be a finite non-negative number.",
      "maxFutureSkewMs",
    );
  }

  // Secret / webhook URL leak check on manifest
  if (detectManifestSecretLeak(manifest)) {
    checks.noSecretLeak = false;
    addDiagnostic(
      diagnostics,
      "MANIFEST_SECRET_LEAK",
      "Manifest contains an unredacted secret, credential, or webhook URL.",
    );
  }

  const shapeOk = validateManifestShape(manifest, diagnostics);
  checks.schemaValid = shapeOk;

  if (!shapeOk) {
    return {
      verdict: "failed",
      verified: false,
      releaseVersion,
      evaluatedAt,
      ageMs: null,
      checks,
      diagnostics,
    };
  }

  const m = manifest;

  // 1. Gate overall status (fail-closed)
  if (m.overallStatus === "pass") {
    checks.overallStatusPassed = true;
  } else if (m.overallStatus === "incomplete") {
    addDiagnostic(
      diagnostics,
      "GATE_STATUS_INCOMPLETE",
      'Gate overallStatus is "incomplete"; release evidence cannot be verified.',
      "overallStatus",
    );
  } else {
    addDiagnostic(
      diagnostics,
      "GATE_STATUS_FAILED",
      `Gate overallStatus is "${m.overallStatus}"; release delivery is blocked.`,
      "overallStatus",
    );
  }

  // 2. Release version & optional commit SHA
  if (isNonEmptyString(expectations.expectedReleaseVersion)) {
    if (m.releaseVersion === expectations.expectedReleaseVersion.trim()) {
      checks.releaseMatches = true;
    } else {
      addDiagnostic(
        diagnostics,
        "RELEASE_VERSION_MISMATCH",
        `Manifest releaseVersion "${m.releaseVersion}" does not match expected "${expectations.expectedReleaseVersion.trim()}".`,
        "releaseVersion",
      );
    }
  }

  if (expectations.expectedCommitSha !== undefined) {
    const expectedSha = expectations.expectedCommitSha.trim().toLowerCase();
    if (!COMMIT_SHA_RE.test(expectedSha)) {
      addDiagnostic(
        diagnostics,
        "INVALID_EXPECTATION",
        "expectations.expectedCommitSha must be a 7-64 character hexadecimal SHA.",
        "expectedCommitSha",
      );
      checks.commitMatches = false;
    } else if (!m.commitSha) {
      addDiagnostic(
        diagnostics,
        "COMMIT_SHA_MISSING",
        "Expected commitSha was required, but manifest omits commitSha.",
        "commitSha",
      );
      checks.commitMatches = false;
    } else if (m.commitSha.toLowerCase() === expectedSha) {
      checks.commitMatches = true;
    } else {
      addDiagnostic(
        diagnostics,
        "COMMIT_SHA_MISMATCH",
        `Manifest commitSha "${m.commitSha}" does not match expected "${expectedSha}".`,
        "commitSha",
      );
      checks.commitMatches = false;
    }
  }

  // 3. Policy digest binding (required fail-closed)
  let resolvedExpectedPolicyDigest: string | null = null;
  if (expectations.expectedPolicyConfig !== undefined) {
    try {
      resolvedExpectedPolicyDigest = computePolicyDigest(expectations.expectedPolicyConfig);
    } catch {
      addDiagnostic(
        diagnostics,
        "INVALID_EXPECTATION",
        "Failed to compute canonical digest from expectations.expectedPolicyConfig.",
        "expectedPolicyConfig",
      );
    }
  }
  if (expectations.expectedPolicyDigest !== undefined) {
    if (!SHA256_DIGEST_RE.test(expectations.expectedPolicyDigest)) {
      addDiagnostic(
        diagnostics,
        "INVALID_EXPECTATION",
        'expectations.expectedPolicyDigest must match "sha256:<64-lowercase-hex>".',
        "expectedPolicyDigest",
      );
    } else if (
      resolvedExpectedPolicyDigest !== null &&
      !safeDigestEqual(resolvedExpectedPolicyDigest, expectations.expectedPolicyDigest)
    ) {
      addDiagnostic(
        diagnostics,
        "POLICY_DIGEST_MISMATCH",
        "expectations.expectedPolicyDigest conflicts with digest computed from expectations.expectedPolicyConfig.",
        "policyDigest",
      );
    } else {
      resolvedExpectedPolicyDigest = expectations.expectedPolicyDigest;
    }
  }

  if (resolvedExpectedPolicyDigest === null) {
    if (
      expectations.expectedPolicyDigest === undefined &&
      expectations.expectedPolicyConfig === undefined
    ) {
      addDiagnostic(
        diagnostics,
        "POLICY_DIGEST_EXPECTATION_MISSING",
        "Either expectedPolicyDigest or expectedPolicyConfig must be supplied for release verification.",
        "policyDigest",
      );
    }
  } else if (safeDigestEqual(m.policyDigest, resolvedExpectedPolicyDigest)) {
    checks.policyDigestMatches = true;
  } else {
    addDiagnostic(
      diagnostics,
      "POLICY_DIGEST_MISMATCH",
      `Manifest policyDigest "${m.policyDigest}" does not match expected "${resolvedExpectedPolicyDigest}".`,
      "policyDigest",
    );
  }

  // 4. Report digest binding
  if (expectations.expectedReport !== undefined || expectations.expectedReportDigest !== undefined) {
    let resolvedExpectedReportDigest: string | null = null;
    if (expectations.expectedReport !== undefined) {
      try {
        resolvedExpectedReportDigest = computeReportDigest(expectations.expectedReport);
      } catch {
        addDiagnostic(
          diagnostics,
          "INVALID_EXPECTATION",
          "Failed to compute canonical digest from expectations.expectedReport.",
          "expectedReport",
        );
      }
      if (expectations.expectedReport.overallStatus !== m.overallStatus) {
        addDiagnostic(
          diagnostics,
          "REPORT_STATUS_MISMATCH",
          `Manifest overallStatus "${m.overallStatus}" conflicts with expected report overallStatus "${expectations.expectedReport.overallStatus}".`,
          "overallStatus",
        );
      }
    }
    if (expectations.expectedReportDigest !== undefined) {
      if (!SHA256_DIGEST_RE.test(expectations.expectedReportDigest)) {
        addDiagnostic(
          diagnostics,
          "INVALID_EXPECTATION",
          'expectations.expectedReportDigest must match "sha256:<64-lowercase-hex>".',
          "expectedReportDigest",
        );
      } else if (
        resolvedExpectedReportDigest !== null &&
        !safeDigestEqual(resolvedExpectedReportDigest, expectations.expectedReportDigest)
      ) {
        addDiagnostic(
          diagnostics,
          "REPORT_DIGEST_MISMATCH",
          "expectations.expectedReportDigest conflicts with digest computed from expectations.expectedReport.",
          "reportDigest",
        );
      } else {
        resolvedExpectedReportDigest = expectations.expectedReportDigest;
      }
    }

    if (resolvedExpectedReportDigest !== null) {
      if (safeDigestEqual(m.reportDigest, resolvedExpectedReportDigest)) {
        checks.reportDigestMatches = true;
      } else {
        addDiagnostic(
          diagnostics,
          "REPORT_DIGEST_MISMATCH",
          `Manifest reportDigest "${m.reportDigest}" does not match expected "${resolvedExpectedReportDigest}".`,
          "reportDigest",
        );
      }
    }
  }

  // 5. Freshness / stale release detection
  let ageMs: number | null = null;
  let freshnessOk = true;
  const generatedAtMs = parseStrictIsoTimestamp(m.generatedAt);
  if (generatedAtMs === null) {
    freshnessOk = false;
    addDiagnostic(
      diagnostics,
      "RELEASE_TIMESTAMP_INVALID",
      "Manifest generatedAt is not a valid RFC 3339 / ISO 8601 timestamp.",
      "generatedAt",
    );
  } else if (nowMs !== null && Number.isFinite(expectations.maxAgeMs) && expectations.maxAgeMs >= 0) {
    ageMs = nowMs - generatedAtMs;
    if (ageMs < -maxFutureSkewMs) {
      freshnessOk = false;
      addDiagnostic(
        diagnostics,
        "RELEASE_TIMESTAMP_IN_FUTURE",
        `Manifest generatedAt (${m.generatedAt}) is in the future relative to evaluation time (${evaluatedAt}).`,
        "generatedAt",
      );
    } else if (ageMs > expectations.maxAgeMs) {
      freshnessOk = false;
      addDiagnostic(
        diagnostics,
        "RELEASE_STALE",
        `Release evidence is stale: age ${ageMs}ms exceeds maxAgeMs ${expectations.maxAgeMs}ms.`,
        "generatedAt",
      );
    }
  } else {
    freshnessOk = false;
  }

  const reportGeneratedAtMs = parseStrictIsoTimestamp(m.reportGeneratedAt);
  if (reportGeneratedAtMs === null) {
    freshnessOk = false;
    addDiagnostic(
      diagnostics,
      "REPORT_TIMESTAMP_INVALID",
      "Manifest reportGeneratedAt is not a valid RFC 3339 / ISO 8601 timestamp.",
      "reportGeneratedAt",
    );
  } else if (nowMs !== null && Number.isFinite(expectations.maxAgeMs) && expectations.maxAgeMs >= 0) {
    const reportAgeMs = nowMs - reportGeneratedAtMs;
    if (reportAgeMs < -maxFutureSkewMs) {
      freshnessOk = false;
      addDiagnostic(
        diagnostics,
        "REPORT_TIMESTAMP_IN_FUTURE",
        `Underlying Gate report timestamp (${m.reportGeneratedAt}) is in the future relative to evaluation time (${evaluatedAt}).`,
        "reportGeneratedAt",
      );
    } else if (reportAgeMs > expectations.maxAgeMs) {
      freshnessOk = false;
      addDiagnostic(
        diagnostics,
        "REPORT_STALE",
        `Underlying Gate report is stale: age ${reportAgeMs}ms exceeds maxAgeMs ${expectations.maxAgeMs}ms.`,
        "reportGeneratedAt",
      );
    }
  }

  // 6. Coverage domain verification
  let coverageOk = true;
  const coverageByDomain = new Map<ReleaseCoverageDomain, DomainCoverageEntry>();
  for (let i = 0; i < m.coverage.length; i++) {
    const rawEntry = m.coverage[i];
    if (!isRecord(rawEntry)) {
      coverageOk = false;
      addDiagnostic(diagnostics, "COVERAGE_INVALID", `coverage[${i}] must be an object.`, `coverage[${i}]`);
      continue;
    }
    if (typeof rawEntry.domain !== "string" || !VALID_COVERAGE_DOMAINS.has(rawEntry.domain)) {
      coverageOk = false;
      addDiagnostic(
        diagnostics,
        "COVERAGE_INVALID",
        `Unknown coverage domain "${String(rawEntry.domain)}".`,
        `coverage[${i}].domain`,
      );
      continue;
    }
    const domain = rawEntry.domain as ReleaseCoverageDomain;
    if (coverageByDomain.has(domain)) {
      coverageOk = false;
      addDiagnostic(
        diagnostics,
        "COVERAGE_INVALID",
        `Duplicate coverage entry for domain "${domain}".`,
        `coverage[${i}].domain`,
      );
      continue;
    }
    if (typeof rawEntry.status !== "string" || !VALID_COVERAGE_STATUSES.has(rawEntry.status)) {
      coverageOk = false;
      addDiagnostic(
        diagnostics,
        "COVERAGE_INVALID",
        `Invalid coverage status "${String(rawEntry.status)}" for domain "${domain}".`,
        `coverage[${i}].status`,
      );
      continue;
    }
    const status = rawEntry.status as ReleaseCoverageStatus;
    if (rawEntry.checkedAt !== null) {
      if (typeof rawEntry.checkedAt !== "string" || parseStrictIsoTimestamp(rawEntry.checkedAt) === null) {
        coverageOk = false;
        addDiagnostic(
          diagnostics,
          "COVERAGE_INVALID",
          `Invalid checkedAt timestamp for coverage domain "${domain}".`,
          `coverage[${i}].checkedAt`,
        );
        continue;
      }
    }
    if (status === "verified" && rawEntry.checkedAt === null) {
      coverageOk = false;
      addDiagnostic(
        diagnostics,
        "COVERAGE_INVALID",
        `Coverage domain "${domain}" claims "verified" without a checkedAt timestamp.`,
        `coverage[${i}].checkedAt`,
      );
      continue;
    }

    coverageByDomain.set(domain, rawEntry as unknown as DomainCoverageEntry);
  }

  // Non-decoy failed/incomplete coverage conflicts with a "pass" overallStatus
  for (const [domain, entry] of coverageByDomain.entries()) {
    if (domain === "decoy-runtime") continue;
    if (m.overallStatus === "pass" && (entry.status === "failed" || entry.status === "incomplete")) {
      coverageOk = false;
      addDiagnostic(
        diagnostics,
        "COVERAGE_STATUS_CONFLICT",
        `Coverage domain "${domain}" is "${entry.status}" which conflicts with overallStatus "pass".`,
        `coverage.${domain}`,
      );
    }
  }

  for (const reqDomain of expectations.requiredCoverageDomains ?? []) {
    const entry = coverageByDomain.get(reqDomain);
    if (!entry || entry.status !== "verified") {
      coverageOk = false;
      addDiagnostic(
        diagnostics,
        "COVERAGE_DOMAIN_NOT_VERIFIED",
        `Required coverage domain "${reqDomain}" has status "${entry?.status ?? "missing"}" (expected "verified").`,
        `coverage.${reqDomain}`,
      );
      continue;
    }
    if (entry.checkedAt !== null && nowMs !== null && Number.isFinite(expectations.maxAgeMs) && expectations.maxAgeMs >= 0) {
      const checkedMs = parseStrictIsoTimestamp(entry.checkedAt);
      if (checkedMs === null || nowMs - checkedMs > expectations.maxAgeMs || nowMs - checkedMs < -maxFutureSkewMs) {
        coverageOk = false;
        freshnessOk = false;
        addDiagnostic(
          diagnostics,
          "COVERAGE_DOMAIN_STALE",
          `Required coverage domain "${reqDomain}" timestamp (${entry.checkedAt}) is outside the allowed freshness window.`,
          `coverage.${reqDomain}.checkedAt`,
        );
      }
    }
  }
  checks.coverageValid = coverageOk;

  // 7. Decoy verification (when required or enabled on the manifest)
  const decoyExpected = Boolean(expectations.requireDecoy);
  const decoyPresentEnabled = isRecord(m.decoy) && m.decoy.enabled === true;

  if (decoyExpected || decoyPresentEnabled) {
    let decoyOk = true;
    const requireOperational = expectations.requireOperationalNotificationChannel !== false;

    if (!isRecord(m.decoy)) {
      decoyOk = false;
      addDiagnostic(
        diagnostics,
        "DECOY_REQUIRED_BUT_MISSING",
        "Decoy verification is required, but manifest has no decoy section.",
        "decoy",
      );
    } else if (m.decoy.enabled !== true) {
      decoyOk = false;
      addDiagnostic(
        diagnostics,
        "DECOY_REQUIRED_BUT_DISABLED",
        "Decoy verification is required, but manifest.decoy.enabled is false.",
        "decoy.enabled",
      );
    } else {
      const d = m.decoy;

      // Release version strict match
      if (
        !isNonEmptyString(d.deployedReleaseVersion) ||
        (isNonEmptyString(expectations.expectedReleaseVersion) &&
          d.deployedReleaseVersion !== expectations.expectedReleaseVersion.trim()) ||
        d.deployedReleaseVersion !== m.releaseVersion
      ) {
        decoyOk = false;
        addDiagnostic(
          diagnostics,
          "DECOY_RELEASE_MISMATCH",
          `Decoy deployedReleaseVersion "${String(d.deployedReleaseVersion)}" does not match expected release "${expectations.expectedReleaseVersion?.trim() ?? m.releaseVersion}".`,
          "decoy.deployedReleaseVersion",
        );
      }

      // Scenarios presence
      const deployedScenarios = Array.isArray(d.deployedScenarios)
        ? d.deployedScenarios.filter((s): s is string => isNonEmptyString(s))
        : [];
      const manifestRequiredScenarios = Array.isArray(d.requiredScenarios)
        ? d.requiredScenarios.filter((s): s is string => isNonEmptyString(s))
        : [];
      const expectedRequiredScenarios = (expectations.requiredDecoyScenarios ?? []).filter((s) =>
        isNonEmptyString(s),
      );

      const allRequired = new Set<string>([
        ...manifestRequiredScenarios.map((s) => s.trim()),
        ...expectedRequiredScenarios.map((s) => s.trim()),
      ]);
      const deployedSet = new Set(deployedScenarios.map((s) => s.trim()));

      if (deployedSet.size === 0) {
        decoyOk = false;
        addDiagnostic(
          diagnostics,
          "DECOY_NO_SCENARIOS_DEPLOYED",
          "Decoy is enabled but reports zero deployed scenarios.",
          "decoy.deployedScenarios",
        );
      }

      const missingScenarios = [...allRequired]
        .filter((scenario) => !deployedSet.has(scenario))
        .sort(compareCodePoint);
      if (missingScenarios.length > 0) {
        decoyOk = false;
        addDiagnostic(
          diagnostics,
          "DECOY_SCENARIO_MISSING",
          `Required Decoy scenario(s) missing from deployment: ${missingScenarios.join(", ")}.`,
          "decoy.deployedScenarios",
        );
      }

      // Notification destination reachability (strictly separated from event creation)
      if (d.notificationDestinationReachable !== true) {
        decoyOk = false;
        addDiagnostic(
          diagnostics,
          "DECOY_NOTIFICATION_UNREACHABLE",
          "Decoy notification destination is unavailable or unreachable.",
          "decoy.notificationDestinationReachable",
        );
      }

      // Strict distinction: operational channel verified vs self-test-only vs unverified
      if (d.notificationChannelType !== undefined && !VALID_NOTIFICATION_CHANNELS.has(d.notificationChannelType)) {
        decoyOk = false;
        addDiagnostic(
          diagnostics,
          "MANIFEST_INVALID",
          `Invalid decoy.notificationChannelType "${String(d.notificationChannelType)}".`,
          "decoy.notificationChannelType",
        );
      } else {
        if (d.notificationChannelType === "self_test" && requireOperational) {
          decoyOk = false;
          addDiagnostic(
            diagnostics,
            "DECOY_SELF_TEST_ONLY",
            "Only the Decoy self-test channel was exercised; operational notification channel receipt is not verified.",
            "decoy.notificationChannelType",
          );
        }
        if (d.notificationChannelVerified !== true || d.notificationChannelType === "none") {
          decoyOk = false;
          addDiagnostic(
            diagnostics,
            "DECOY_NOTIFICATION_UNVERIFIED",
            "Decoy notification receipt was not confirmed independently of alert event creation.",
            "decoy.notificationChannelVerified",
          );
        }
      }

      // Decoy verification freshness
      const decoyVerifiedAtMs = parseStrictIsoTimestamp(d.verifiedAt);
      if (decoyVerifiedAtMs === null) {
        decoyOk = false;
        freshnessOk = false;
        addDiagnostic(
          diagnostics,
          "DECOY_TIMESTAMP_INVALID",
          "decoy.verifiedAt is not a valid RFC 3339 / ISO 8601 timestamp.",
          "decoy.verifiedAt",
        );
      } else if (nowMs !== null && Number.isFinite(expectations.maxAgeMs) && expectations.maxAgeMs >= 0) {
        const decoyAgeMs = nowMs - decoyVerifiedAtMs;
        if (decoyAgeMs < -maxFutureSkewMs) {
          decoyOk = false;
          freshnessOk = false;
          addDiagnostic(
            diagnostics,
            "DECOY_TIMESTAMP_IN_FUTURE",
            `Decoy verification timestamp (${d.verifiedAt}) is in the future relative to evaluation time (${evaluatedAt}).`,
            "decoy.verifiedAt",
          );
        } else if (decoyAgeMs > expectations.maxAgeMs) {
          decoyOk = false;
          freshnessOk = false;
          addDiagnostic(
            diagnostics,
            "DECOY_VERIFICATION_STALE",
            `Decoy verification is stale: age ${decoyAgeMs}ms exceeds maxAgeMs ${expectations.maxAgeMs}ms.`,
            "decoy.verifiedAt",
          );
        }
      }

      // Cross-check decoy-runtime coverage entry when present
      const decoyCoverage = coverageByDomain.get("decoy-runtime");
      if (decoyCoverage && decoyCoverage.status !== "verified") {
        // Avoid duplicate failure if we already emitted a more specific Decoy diagnostic,
        // but fail closed if decoy fields claimed ok while coverage says failed/incomplete/not-run.
        if (decoyOk) {
          decoyOk = false;
          addDiagnostic(
            diagnostics,
            "COVERAGE_STATUS_CONFLICT",
            `decoy-runtime coverage status is "${decoyCoverage.status}" while Decoy evidence is enabled.`,
            "coverage.decoy-runtime",
          );
        }
      }
    }

    checks.decoyValid = decoyOk;
  }

  checks.freshnessValid = freshnessOk;

  // 8. Optional local HMAC-SHA256 signature verification
  if (expectations.hmac !== undefined) {
    const hmacRequired = expectations.hmac.required !== false;
    const embeddedSig = m.signature;
    const detachedSig = expectations.hmac.detachedSignature;

    if (embeddedSig !== undefined && detachedSig !== undefined) {
      if (canonicalizeJson(embeddedSig) !== canonicalizeJson(detachedSig)) {
        checks.signatureValid = false;
        addDiagnostic(
          diagnostics,
          "SIGNATURE_CONFLICT",
          "Detached HMAC signature conflicts with embedded manifest.signature.",
          "signature",
        );
      }
    }

    const activeSig = detachedSig ?? embeddedSig;
    if (activeSig === undefined) {
      if (hmacRequired) {
        checks.signatureValid = false;
        addDiagnostic(
          diagnostics,
          "SIGNATURE_MISSING",
          "HMAC-SHA256 signature is required by verification expectations, but none was provided.",
          "signature",
        );
      } else {
        checks.signatureValid = null;
      }
    } else if (!diagnostics.some((d) => d.code === "SIGNATURE_CONFLICT")) {
      const sigRes = verifyReleaseEvidenceSignature(m, expectations.hmac.key, {
        detachedSignature: detachedSig,
        expectedKeyId: expectations.hmac.keyId,
      });
      checks.signatureValid = sigRes.valid;
      if (!sigRes.valid) {
        addDiagnostic(
          diagnostics,
          "SIGNATURE_INVALID",
          sigRes.reason ?? "HMAC-SHA256 signature verification failed.",
          "signature",
        );
      }
    }
  }

  // Final verdict precedence: failed > incomplete > verified
  const errorDiagnostics = diagnostics.filter((d) => d.severity === "error");
  let verdict: ReleaseVerificationVerdict;
  if (errorDiagnostics.length === 0) {
    verdict = "verified";
  } else if (errorDiagnostics.every((d) => INCOMPLETE_ONLY_CODES.has(d.code))) {
    verdict = "incomplete";
  } else {
    verdict = "failed";
  }

  return {
    verdict,
    verified: verdict === "verified",
    releaseVersion,
    evaluatedAt,
    ageMs,
    checks,
    diagnostics,
  };
}
