import { createHash } from "node:crypto";
import { redactSecretText } from "./config-redact.js";
import type {
  CheckEvidenceKind,
  CheckReport,
  Finding,
  FindingCategory,
  Severity,
} from "./types.js";

/**
 * Versioned fingerprint identifier used in SARIF `partialFingerprints` and GitLab SAST reports.
 */
export const FINGERPRINT_ALGORITHM = "luregate/v1" as const;

/**
 * Target GitLab Security Report Schema (SAST) version emitted by `formatGitLabSecurityReport`.
 * Reference URI is a logical metadata string; Luregate never fetches remote schemas at runtime.
 */
export const GITLAB_SAST_SCHEMA_VERSION = "15.1.4" as const;
export const GITLAB_SAST_SCHEMA_URI =
  "https://gitlab.com/gitlab-org/security-products/security-report-schemas/-/raw/v15.1.4/dist/sast-report-format.json" as const;

export const GITLAB_SEVERITIES = [
  "Critical",
  "High",
  "Medium",
  "Low",
  "Info",
  "Unknown",
] as const;

export const SARIF_VALID_LEVELS = ["error", "warning", "note", "none"] as const;

export type GitLabSeverity = (typeof GITLAB_SEVERITIES)[number];
export type GitLabScanStatus = "success" | "failure";
export type GitLabScanMessageLevel = "info" | "warn" | "fatal";

export type FindingFingerprintInput = Pick<
  Finding,
  "ruleId" | "category" | "sourceTool" | "evidenceKind" | "file" | "line"
>;

export interface GitLabIdentifier {
  type: string;
  name: string;
  value: string;
  url?: string;
}

export interface GitLabLocation {
  file?: string;
  start_line?: number;
}

export interface GitLabNamedTextField {
  type: "text";
  name: string;
  value: string;
}

export interface GitLabVulnerability {
  id: string;
  cve: string;
  name: string;
  description: string;
  severity: GitLabSeverity;
  solution?: string;
  location: GitLabLocation;
  identifiers: GitLabIdentifier[];
  details: {
    fingerprint_algorithm: GitLabNamedTextField;
    evidence_kind: GitLabNamedTextField;
    source_tool: GitLabNamedTextField;
    category: GitLabNamedTextField;
  };
}

export interface GitLabScanMessage {
  level: GitLabScanMessageLevel;
  value: string;
}

export interface GitLabToolInfo {
  id: string;
  name: string;
  url: string;
  vendor: {
    name: string;
  };
  version: string;
}

export interface GitLabSecurityReport {
  schema: string;
  version: string;
  vulnerabilities: GitLabVulnerability[];
  scan: {
    analyzer: GitLabToolInfo;
    scanner: GitLabToolInfo;
    type: "sast";
    start_time: string;
    end_time: string;
    status: GitLabScanStatus;
    messages?: GitLabScanMessage[];
  };
}

export interface IngestionValidationIssue {
  path: string;
  message: string;
}

export interface IngestionValidationResult {
  valid: boolean;
  target: "github-sarif" | "gitlab-sast" | "defectdojo-reimport";
  errors: IngestionValidationIssue[];
}

export interface DefectDojoReimportComparison {
  stable: boolean;
  baselineCount: number;
  candidateCount: number;
  matchedFingerprints: string[];
  onlyInBaseline: string[];
  onlyInCandidate: string[];
}

const EVIDENCE_KIND_BY_CATEGORY: Record<FindingCategory, CheckEvidenceKind> = {
  rls: "static-sql",
  "api-auth": "http-status",
  secrets: "secret-scan",
  scanner: "external-scanner",
  config: "configuration",
};

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const GITLAB_VERSION_RE = /^\d+\.\d+\.\d+$/;
const GITLAB_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/;
const CVE_IN_RULE_ID_RE = /\b(CVE-\d{4}-\d{4,})\b/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const URI_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\//;
const WINDOWS_DRIVE_RE = /^[a-zA-Z]:/;
const LUREGATE_INFO_URI = "https://github.com/luregate/luregate";

/**
 * Resolves the canonical `CheckEvidenceKind` for a finding, falling back to its
 * category mapping when `evidenceKind` was omitted (for example, historical 0.1.0 payloads).
 */
export function resolveEvidenceKind(
  category: FindingCategory,
  explicit?: CheckEvidenceKind,
): CheckEvidenceKind {
  return explicit ?? EVIDENCE_KIND_BY_CATEGORY[category];
}

/**
 * Normalizes a 1-indexed line number. Non-integer or non-positive values are omitted.
 */
export function normalizeLineNumber(line: number | undefined): number | undefined {
  if (typeof line !== "number" || !Number.isInteger(line) || line < 1) {
    return undefined;
  }
  return line;
}

/**
 * Normalizes a finding artifact path into a portable repository-relative POSIX path.
 *
 * - Converts `\` separators to `/`.
 * - Removes redundant `./` prefixes, duplicate `/`, and safe internal `.` / `..` segments.
 * - Rejects empty values, control characters, URI schemes (`file:/`, `http://`, ...),
 *   POSIX/UNC absolute paths (`/etc/...`, `\\server\share`), Windows drive paths (`C:\...`),
 *   and parent-directory escapes (`../...`) by returning `undefined` rather than inventing
 *   or leaking unsafe paths.
 */
export function normalizeArtifactPath(filePath: string | undefined): string | undefined {
  if (typeof filePath !== "string") return undefined;
  const trimmed = filePath.trim();
  if (!trimmed) return undefined;
  if (CONTROL_CHAR_RE.test(trimmed)) return undefined;
  if (URI_SCHEME_RE.test(trimmed)) return undefined;
  if (WINDOWS_DRIVE_RE.test(trimmed)) return undefined;

  const slashed = trimmed.replace(/\\/g, "/");
  if (slashed.startsWith("/")) return undefined;

  const segments: string[] = [];
  for (const segment of slashed.split("/")) {
    if (segment === "" || segment === ".") {
      continue;
    }
    if (segment === "..") {
      if (segments.length === 0) {
        return undefined;
      }
      segments.pop();
      continue;
    }
    segments.push(segment);
  }

  if (segments.length === 0) return undefined;
  return segments.join("/");
}

/**
 * Computes the deterministic `luregate/v1` SHA-256 hex fingerprint for a finding.
 *
 * Derived strictly from stable, non-sensitive structural fields:
 *   `["luregate/v1", ruleId, category, sourceTool, evidenceKind, normalizedFile, normalizedLine]`
 *
 * Never incorporates raw `evidence` prose, secrets, timestamps, or absolute checkout directories.
 */
export function computeFindingFingerprint(finding: FindingFingerprintInput): string {
  const ruleId = finding.ruleId.trim();
  const category = finding.category;
  const sourceTool = finding.sourceTool?.trim() || "luregate";
  const evidenceKind = resolveEvidenceKind(category, finding.evidenceKind);
  const normalizedFile = normalizeArtifactPath(finding.file) ?? "";
  const normalizedLine = normalizeLineNumber(finding.line) ?? null;

  const canonicalPayload = JSON.stringify([
    FINGERPRINT_ALGORITHM,
    ruleId,
    category,
    sourceTool,
    evidenceKind,
    normalizedFile,
    normalizedLine,
  ]);

  return createHash("sha256").update(canonicalPayload, "utf8").digest("hex");
}

function mapGitLabSeverity(severity: Severity): GitLabSeverity {
  switch (severity) {
    case "critical":
      return "Critical";
    case "high":
      return "High";
    case "medium":
      return "Medium";
    case "info":
      return "Info";
  }
}

function formatGitLabTimestamp(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return "1970-01-01T00:00:00";
  }
  return parsed.toISOString().slice(0, 19);
}

function truncateText(value: string, maxLength: number): string {
  if (value.length <= maxLength) return value;
  return `${value.slice(0, maxLength - 3)}...`;
}

function buildGitLabIdentifiers(finding: Finding, fingerprint: string): GitLabIdentifier[] {
  const identifiers: GitLabIdentifier[] = [
    {
      type: "luregate_rule_id",
      name: `Luregate ${finding.ruleId}`,
      value: finding.ruleId,
      url: LUREGATE_INFO_URI,
    },
    {
      type: "luregate_fingerprint",
      name: FINGERPRINT_ALGORITHM,
      value: fingerprint,
    },
  ];

  const cveMatch = finding.ruleId.match(CVE_IN_RULE_ID_RE);
  if (cveMatch?.[1]) {
    const cveId = cveMatch[1].toUpperCase();
    identifiers.push({
      type: "cve",
      name: cveId,
      value: cveId,
    });
  }

  return identifiers;
}

/**
 * Builds a pure, redacted GitLab SAST Security Report (v15.1.4) object from a `CheckReport`.
 *
 * Guarantees:
 * - Only confirmed `"fail"` findings are emitted in `vulnerabilities`.
 * - `"skipped"` checks are never converted into vulnerabilities or silent passes; they are
 *   surfaced in `scan.messages`.
 * - `scan.status` fails closed (`"failure"`) whenever `overallStatus === "incomplete"`,
 *   any check recorded `"incomplete"`, or zero checks completed (`passed === 0 && failed === 0`).
 * - Artifact locations use normalized relative POSIX paths; unsafe paths are omitted rather
 *   than fabricated or leaked.
 * - Free-text fields are redacted via `redactSecretText`.
 */
export function buildGitLabSecurityReport(report: CheckReport): GitLabSecurityReport {
  const failFindings = report.findings.filter((f) => f.status === "fail");
  const incompleteFindings = report.findings.filter((f) => f.status === "incomplete");
  const skippedFindings = report.findings.filter((f) => f.status === "skipped");

  const hasIncomplete =
    report.overallStatus === "incomplete" ||
    report.summary.incomplete > 0 ||
    incompleteFindings.length > 0 ||
    (report.summary.passed === 0 && report.summary.failed === 0);

  const fingerprintOccurrences = new Map<string, number>();

  const vulnerabilities: GitLabVulnerability[] = failFindings.map((finding) => {
    const fingerprint = computeFindingFingerprint(finding);
    const seenCount = (fingerprintOccurrences.get(fingerprint) ?? 0) + 1;
    fingerprintOccurrences.set(fingerprint, seenCount);
    const id = seenCount === 1 ? fingerprint : `${fingerprint}:${seenCount}`;

    const normalizedFile = normalizeArtifactPath(finding.file);
    const normalizedLine = normalizeLineNumber(finding.line);
    const location: GitLabLocation = {};
    if (normalizedFile) {
      location.file = normalizedFile;
      if (normalizedLine !== undefined) {
        location.start_line = normalizedLine;
      }
    }

    const evidenceKind = resolveEvidenceKind(finding.category, finding.evidenceKind);
    const sourceTool = finding.sourceTool?.trim() || "luregate";
    const safeTitle = redactSecretText(finding.title);
    const safeSummary = redactSecretText(finding.summary);
    const safeEvidence = redactSecretText(finding.evidence);
    const safeSolution = finding.assistantPrompt
      ? redactSecretText(finding.assistantPrompt)
      : undefined;

    return {
      id,
      cve: fingerprint,
      name: truncateText(safeTitle, 255),
      description: `${safeSummary} Evidence: ${safeEvidence}`,
      severity: mapGitLabSeverity(finding.severity),
      ...(safeSolution ? { solution: safeSolution } : {}),
      location,
      identifiers: buildGitLabIdentifiers(finding, fingerprint),
      details: {
        fingerprint_algorithm: {
          type: "text",
          name: "Fingerprint Algorithm",
          value: FINGERPRINT_ALGORITHM,
        },
        evidence_kind: {
          type: "text",
          name: "Evidence Kind",
          value: evidenceKind,
        },
        source_tool: {
          type: "text",
          name: "Source Tool",
          value: sourceTool,
        },
        category: {
          type: "text",
          name: "Category",
          value: finding.category,
        },
      },
    };
  });

  const messages: GitLabScanMessage[] = [];

  for (const finding of incompleteFindings) {
    const evidenceKind = resolveEvidenceKind(finding.category, finding.evidenceKind);
    const safeTitle = redactSecretText(finding.title);
    const safeSummary = redactSecretText(finding.summary);
    const safeEvidence = redactSecretText(finding.evidence);
    messages.push({
      level: "fatal",
      value: `Incomplete check ${finding.ruleId} (${evidenceKind}): ${safeTitle}. ${safeSummary} Evidence: ${safeEvidence}`,
    });
  }

  for (const finding of skippedFindings) {
    const evidenceKind = resolveEvidenceKind(finding.category, finding.evidenceKind);
    const safeTitle = redactSecretText(finding.title);
    const safeSummary = redactSecretText(finding.summary);
    const safeEvidence = redactSecretText(finding.evidence);
    messages.push({
      level: hasIncomplete ? "warn" : "info",
      value: `Skipped optional check ${finding.ruleId} (${evidenceKind}): ${safeTitle}. ${safeSummary} Evidence: ${safeEvidence}`,
    });
  }

  if (hasIncomplete && incompleteFindings.length === 0) {
    messages.push({
      level: "fatal",
      value:
        "Scan incomplete: no check completed with a verified pass or fail result; skipped checks never count as passing.",
    });
  }

  const timestamp = formatGitLabTimestamp(report.generatedAt);
  const toolInfo: GitLabToolInfo = {
    id: "luregate",
    name: "Luregate",
    url: LUREGATE_INFO_URI,
    vendor: {
      name: "Luregate",
    },
    version: report.toolVersion,
  };

  return {
    schema: GITLAB_SAST_SCHEMA_URI,
    version: GITLAB_SAST_SCHEMA_VERSION,
    vulnerabilities,
    scan: {
      analyzer: toolInfo,
      scanner: toolInfo,
      type: "sast",
      start_time: timestamp,
      end_time: timestamp,
      status: hasIncomplete ? "failure" : "success",
      ...(messages.length > 0 ? { messages } : {}),
    },
  };
}

/**
 * Formats a `CheckReport` as a GitLab SAST Security Report JSON string.
 */
export function formatGitLabSecurityReport(report: CheckReport): string {
  return JSON.stringify(buildGitLabSecurityReport(report), null, 2);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseJsonOrValue(
  input: string | unknown,
): { ok: true; value: unknown } | { ok: false; error: string } {
  if (typeof input !== "string") {
    return { ok: true, value: input };
  }
  try {
    return { ok: true, value: JSON.parse(input) as unknown };
  } catch (err) {
    return {
      ok: false,
      error: `Invalid JSON document: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Lightweight, zero-dependency structural validator for GitHub Code Scanning SARIF 2.1.0 ingestion.
 */
export function validateGitHubSarifDocument(input: string | unknown): IngestionValidationResult {
  const errors: IngestionValidationIssue[] = [];
  const parsed = parseJsonOrValue(input);
  if (!parsed.ok) {
    return {
      valid: false,
      target: "github-sarif",
      errors: [{ path: "$", message: parsed.error }],
    };
  }

  const doc = parsed.value;
  if (!isPlainObject(doc)) {
    return {
      valid: false,
      target: "github-sarif",
      errors: [{ path: "$", message: "SARIF document must be a JSON object." }],
    };
  }

  if (typeof doc.$schema !== "string" || !doc.$schema.includes("sarif-2.1.0")) {
    errors.push({
      path: "$.$schema",
      message: 'Expected "$schema" to reference SARIF 2.1.0.',
    });
  }
  if (doc.version !== "2.1.0") {
    errors.push({
      path: "$.version",
      message: `Expected SARIF version "2.1.0", got ${JSON.stringify(doc.version)}.`,
    });
  }
  if (!Array.isArray(doc.runs) || doc.runs.length === 0) {
    errors.push({
      path: "$.runs",
      message: 'SARIF "runs" must be a non-empty array.',
    });
    return { valid: false, target: "github-sarif", errors };
  }

  const validLevels = new Set<string>(SARIF_VALID_LEVELS);

  for (const [runIdx, rawRun] of doc.runs.entries()) {
    const runPath = `$.runs[${runIdx}]`;
    if (!isPlainObject(rawRun)) {
      errors.push({ path: runPath, message: "Run entry must be an object." });
      continue;
    }

    const tool = isPlainObject(rawRun.tool) ? rawRun.tool : undefined;
    const driver = tool && isPlainObject(tool.driver) ? tool.driver : undefined;
    const ruleIds = new Set<string>();

    if (!driver) {
      errors.push({ path: `${runPath}.tool.driver`, message: "Missing tool.driver object." });
    } else {
      if (typeof driver.name !== "string" || driver.name.trim() === "") {
        errors.push({
          path: `${runPath}.tool.driver.name`,
          message: "tool.driver.name must be a non-empty string.",
        });
      }
      if (typeof driver.version !== "string" || driver.version.trim() === "") {
        errors.push({
          path: `${runPath}.tool.driver.version`,
          message: "tool.driver.version must be a non-empty string.",
        });
      }
      if (!Array.isArray(driver.rules)) {
        errors.push({
          path: `${runPath}.tool.driver.rules`,
          message: "tool.driver.rules must be an array.",
        });
      } else {
        for (const [ruleIdx, rawRule] of driver.rules.entries()) {
          const rulePath = `${runPath}.tool.driver.rules[${ruleIdx}]`;
          if (!isPlainObject(rawRule) || typeof rawRule.id !== "string" || rawRule.id.trim() === "") {
            errors.push({ path: rulePath, message: "Rule must be an object with a non-empty id." });
            continue;
          }
          if (ruleIds.has(rawRule.id)) {
            errors.push({ path: `${rulePath}.id`, message: `Duplicate rule id "${rawRule.id}".` });
          }
          ruleIds.add(rawRule.id);
        }
      }
    }

    let hasIncompleteResult = false;
    if (!Array.isArray(rawRun.results)) {
      errors.push({ path: `${runPath}.results`, message: "results must be an array." });
    } else {
      for (const [resIdx, rawRes] of rawRun.results.entries()) {
        const resPath = `${runPath}.results[${resIdx}]`;
        if (!isPlainObject(rawRes)) {
          errors.push({ path: resPath, message: "Result entry must be an object." });
          continue;
        }
        if (typeof rawRes.ruleId !== "string" || rawRes.ruleId.trim() === "") {
          errors.push({ path: `${resPath}.ruleId`, message: "ruleId must be a non-empty string." });
        } else if (!ruleIds.has(rawRes.ruleId)) {
          errors.push({
            path: `${resPath}.ruleId`,
            message: `Result ruleId "${rawRes.ruleId}" is missing from tool.driver.rules.`,
          });
        }

        if (typeof rawRes.level !== "string" || !validLevels.has(rawRes.level)) {
          errors.push({
            path: `${resPath}.level`,
            message: `Invalid SARIF level ${JSON.stringify(rawRes.level)}.`,
          });
        }

        if (
          !isPlainObject(rawRes.message) ||
          typeof rawRes.message.text !== "string" ||
          rawRes.message.text.trim() === ""
        ) {
          errors.push({
            path: `${resPath}.message.text`,
            message: "Result message.text must be a non-empty string.",
          });
        }

        const props = isPlainObject(rawRes.properties) ? rawRes.properties : undefined;
        if (props?.status === "skipped") {
          errors.push({
            path: `${resPath}.properties.status`,
            message: 'Skipped checks must never appear in SARIF "results".',
          });
        }
        if (props?.status === "incomplete") {
          hasIncompleteResult = true;
        }

        if (!isPlainObject(rawRes.partialFingerprints)) {
          errors.push({
            path: `${resPath}.partialFingerprints`,
            message: "Result must include a partialFingerprints object.",
          });
        } else {
          const entries = Object.entries(rawRes.partialFingerprints);
          if (entries.length === 0) {
            errors.push({
              path: `${resPath}.partialFingerprints`,
              message: "partialFingerprints must not be empty.",
            });
          }
          const primary = rawRes.partialFingerprints[FINGERPRINT_ALGORITHM];
          if (typeof primary !== "string" || !SHA256_HEX_RE.test(primary)) {
            errors.push({
              path: `${resPath}.partialFingerprints["${FINGERPRINT_ALGORITHM}"]`,
              message: `Expected "${FINGERPRINT_ALGORITHM}" to be a 64-character lowercase SHA-256 hex digest.`,
            });
          }
        }

        if (rawRes.locations !== undefined) {
          if (!Array.isArray(rawRes.locations)) {
            errors.push({ path: `${resPath}.locations`, message: "locations must be an array." });
          } else {
            for (const [locIdx, rawLoc] of rawRes.locations.entries()) {
              const locPath = `${resPath}.locations[${locIdx}]`;
              if (!isPlainObject(rawLoc) || !isPlainObject(rawLoc.physicalLocation)) {
                errors.push({
                  path: locPath,
                  message: "Location entry must contain a physicalLocation object.",
                });
                continue;
              }
              const art = rawLoc.physicalLocation.artifactLocation;
              if (!isPlainObject(art) || typeof art.uri !== "string" || art.uri.trim() === "") {
                errors.push({
                  path: `${locPath}.physicalLocation.artifactLocation.uri`,
                  message: "artifactLocation.uri must be a non-empty string.",
                });
              } else {
                const normalized = normalizeArtifactPath(art.uri);
                if (!normalized || normalized !== art.uri) {
                  errors.push({
                    path: `${locPath}.physicalLocation.artifactLocation.uri`,
                    message: `artifactLocation.uri "${art.uri}" is not a normalized relative POSIX path.`,
                  });
                }
              }
              const region = rawLoc.physicalLocation.region;
              if (region !== undefined) {
                if (
                  !isPlainObject(region) ||
                  typeof region.startLine !== "number" ||
                  !Number.isInteger(region.startLine) ||
                  region.startLine < 1
                ) {
                  errors.push({
                    path: `${locPath}.physicalLocation.region.startLine`,
                    message: "region.startLine must be an integer >= 1.",
                  });
                }
              }
            }
          }
        }
      }
    }

    if (!Array.isArray(rawRun.invocations) || rawRun.invocations.length === 0) {
      errors.push({
        path: `${runPath}.invocations`,
        message: "Run must include at least one invocation.",
      });
    } else {
      const inv = rawRun.invocations[0];
      if (!isPlainObject(inv) || typeof inv.executionSuccessful !== "boolean") {
        errors.push({
          path: `${runPath}.invocations[0].executionSuccessful`,
          message: "invocations[0].executionSuccessful must be a boolean.",
        });
      } else {
        const runProps = isPlainObject(rawRun.properties) ? rawRun.properties : undefined;
        const summary = runProps && isPlainObject(runProps.summary) ? runProps.summary : undefined;
        const summaryIncomplete =
          typeof summary?.incomplete === "number" ? summary.incomplete : 0;
        const runIncomplete =
          hasIncompleteResult ||
          runProps?.overallStatus === "incomplete" ||
          summaryIncomplete > 0;

        if (runIncomplete && inv.executionSuccessful !== false) {
          errors.push({
            path: `${runPath}.invocations[0].executionSuccessful`,
            message: "executionSuccessful must be false whenever any check or the run is incomplete.",
          });
        }

        if (inv.toolExecutionNotifications !== undefined) {
          if (!Array.isArray(inv.toolExecutionNotifications)) {
            errors.push({
              path: `${runPath}.invocations[0].toolExecutionNotifications`,
              message: "toolExecutionNotifications must be an array.",
            });
          } else {
            for (const [nIdx, rawNotif] of inv.toolExecutionNotifications.entries()) {
              const nPath = `${runPath}.invocations[0].toolExecutionNotifications[${nIdx}]`;
              if (!isPlainObject(rawNotif)) {
                errors.push({ path: nPath, message: "Notification entry must be an object." });
                continue;
              }
              if (
                !isPlainObject(rawNotif.descriptor) ||
                typeof rawNotif.descriptor.id !== "string" ||
                rawNotif.descriptor.id.trim() === ""
              ) {
                errors.push({
                  path: `${nPath}.descriptor.id`,
                  message: "Notification descriptor.id must be a non-empty string.",
                });
              }
              if (typeof rawNotif.level !== "string" || !validLevels.has(rawNotif.level)) {
                errors.push({
                  path: `${nPath}.level`,
                  message: `Invalid notification level ${JSON.stringify(rawNotif.level)}.`,
                });
              }
              if (
                !isPlainObject(rawNotif.message) ||
                typeof rawNotif.message.text !== "string" ||
                rawNotif.message.text.trim() === ""
              ) {
                errors.push({
                  path: `${nPath}.message.text`,
                  message: "Notification message.text must be a non-empty string.",
                });
              }
            }
          }
        }
      }
    }
  }

  return {
    valid: errors.length === 0,
    target: "github-sarif",
    errors,
  };
}

/**
 * Lightweight, zero-dependency structural validator for GitLab SAST Security Report ingestion.
 */
export function validateGitLabSecurityReport(input: string | unknown): IngestionValidationResult {
  const errors: IngestionValidationIssue[] = [];
  const parsed = parseJsonOrValue(input);
  if (!parsed.ok) {
    return {
      valid: false,
      target: "gitlab-sast",
      errors: [{ path: "$", message: parsed.error }],
    };
  }

  const doc = parsed.value;
  if (!isPlainObject(doc)) {
    return {
      valid: false,
      target: "gitlab-sast",
      errors: [{ path: "$", message: "GitLab security report must be a JSON object." }],
    };
  }

  if (typeof doc.version !== "string" || !GITLAB_VERSION_RE.test(doc.version)) {
    errors.push({
      path: "$.version",
      message: `Expected semantic version string (e.g. "${GITLAB_SAST_SCHEMA_VERSION}"), got ${JSON.stringify(doc.version)}.`,
    });
  }

  if (!isPlainObject(doc.scan)) {
    errors.push({ path: "$.scan", message: "Missing scan object." });
  } else {
    const scan = doc.scan;
    if (scan.type !== "sast") {
      errors.push({
        path: "$.scan.type",
        message: `Expected scan.type "sast", got ${JSON.stringify(scan.type)}.`,
      });
    }
    if (scan.status !== "success" && scan.status !== "failure") {
      errors.push({
        path: "$.scan.status",
        message: `Expected scan.status "success" or "failure", got ${JSON.stringify(scan.status)}.`,
      });
    }
    for (const field of ["start_time", "end_time"] as const) {
      const value = scan[field];
      if (typeof value !== "string" || !GITLAB_TIMESTAMP_RE.test(value)) {
        errors.push({
          path: `$.scan.${field}`,
          message: `Expected scan.${field} matching YYYY-MM-DDTHH:MM:SS, got ${JSON.stringify(value)}.`,
        });
      }
    }
    for (const toolField of ["analyzer", "scanner"] as const) {
      const tool = scan[toolField];
      const basePath = `$.scan.${toolField}`;
      if (!isPlainObject(tool)) {
        errors.push({ path: basePath, message: `Missing scan.${toolField} object.` });
        continue;
      }
      for (const reqKey of ["id", "name", "version"] as const) {
        if (typeof tool[reqKey] !== "string" || tool[reqKey].trim() === "") {
          errors.push({
            path: `${basePath}.${reqKey}`,
            message: `${toolField}.${reqKey} must be a non-empty string.`,
          });
        }
      }
      if (!isPlainObject(tool.vendor) || typeof tool.vendor.name !== "string" || tool.vendor.name.trim() === "") {
        errors.push({
          path: `${basePath}.vendor.name`,
          message: `${toolField}.vendor.name must be a non-empty string.`,
        });
      }
    }

    if (scan.messages !== undefined) {
      if (!Array.isArray(scan.messages)) {
        errors.push({ path: "$.scan.messages", message: "scan.messages must be an array." });
      } else {
        let hasFatalMessage = false;
        for (const [mIdx, rawMsg] of scan.messages.entries()) {
          const mPath = `$.scan.messages[${mIdx}]`;
          if (!isPlainObject(rawMsg)) {
            errors.push({ path: mPath, message: "Scan message must be an object." });
            continue;
          }
          if (rawMsg.level !== "info" && rawMsg.level !== "warn" && rawMsg.level !== "fatal") {
            errors.push({
              path: `${mPath}.level`,
              message: `Invalid scan message level ${JSON.stringify(rawMsg.level)}.`,
            });
          } else if (rawMsg.level === "fatal") {
            hasFatalMessage = true;
          }
          if (typeof rawMsg.value !== "string" || rawMsg.value.trim() === "") {
            errors.push({
              path: `${mPath}.value`,
              message: "Scan message value must be a non-empty string.",
            });
          }
        }
        if (hasFatalMessage && scan.status !== "failure") {
          errors.push({
            path: "$.scan.status",
            message: 'scan.status must be "failure" when scan.messages contains a fatal entry.',
          });
        }
      }
    }
  }

  const validSeverities = new Set<string>(GITLAB_SEVERITIES);
  const seenIds = new Set<string>();

  if (!Array.isArray(doc.vulnerabilities)) {
    errors.push({ path: "$.vulnerabilities", message: "vulnerabilities must be an array." });
  } else {
    for (const [vIdx, rawVuln] of doc.vulnerabilities.entries()) {
      const vPath = `$.vulnerabilities[${vIdx}]`;
      if (!isPlainObject(rawVuln)) {
        errors.push({ path: vPath, message: "Vulnerability entry must be an object." });
        continue;
      }

      if (typeof rawVuln.id !== "string" || rawVuln.id.trim() === "") {
        errors.push({ path: `${vPath}.id`, message: "id must be a non-empty string." });
      } else if (seenIds.has(rawVuln.id)) {
        errors.push({ path: `${vPath}.id`, message: `Duplicate vulnerability id "${rawVuln.id}".` });
      } else {
        seenIds.add(rawVuln.id);
      }

      if (typeof rawVuln.cve !== "string" || !SHA256_HEX_RE.test(rawVuln.cve)) {
        errors.push({
          path: `${vPath}.cve`,
          message: "cve must be a stable 64-character lowercase SHA-256 hex fingerprint.",
        });
      }

      if (typeof rawVuln.name !== "string" || rawVuln.name.trim() === "" || rawVuln.name.length > 255) {
        errors.push({
          path: `${vPath}.name`,
          message: "name must be a non-empty string of at most 255 characters.",
        });
      }

      if (typeof rawVuln.severity !== "string" || !validSeverities.has(rawVuln.severity)) {
        errors.push({
          path: `${vPath}.severity`,
          message: `Invalid GitLab severity ${JSON.stringify(rawVuln.severity)}.`,
        });
      }

      if (!Array.isArray(rawVuln.identifiers) || rawVuln.identifiers.length === 0) {
        errors.push({
          path: `${vPath}.identifiers`,
          message: "identifiers must be a non-empty array.",
        });
      } else {
        for (const [iIdx, rawIdent] of rawVuln.identifiers.entries()) {
          const iPath = `${vPath}.identifiers[${iIdx}]`;
          if (!isPlainObject(rawIdent)) {
            errors.push({ path: iPath, message: "Identifier must be an object." });
            continue;
          }
          for (const key of ["type", "name", "value"] as const) {
            if (typeof rawIdent[key] !== "string" || rawIdent[key].trim() === "") {
              errors.push({
                path: `${iPath}.${key}`,
                message: `Identifier ${key} must be a non-empty string.`,
              });
            }
          }
        }
      }

      if (!isPlainObject(rawVuln.location)) {
        errors.push({ path: `${vPath}.location`, message: "location must be an object." });
      } else {
        const { file, start_line } = rawVuln.location;
        if (file !== undefined) {
          if (typeof file !== "string" || file.trim() === "") {
            errors.push({
              path: `${vPath}.location.file`,
              message: "location.file must be a non-empty string when present.",
            });
          } else {
            const normalized = normalizeArtifactPath(file);
            if (!normalized || normalized !== file) {
              errors.push({
                path: `${vPath}.location.file`,
                message: `location.file "${file}" is not a normalized relative POSIX path.`,
              });
            }
          }
        }
        if (start_line !== undefined) {
          if (typeof start_line !== "number" || !Number.isInteger(start_line) || start_line < 1) {
            errors.push({
              path: `${vPath}.location.start_line`,
              message: "location.start_line must be an integer >= 1 when present.",
            });
          }
          if (file === undefined) {
            errors.push({
              path: `${vPath}.location.start_line`,
              message: "location.start_line must not be emitted without location.file.",
            });
          }
        }
      }
    }
  }

  return {
    valid: errors.length === 0,
    target: "gitlab-sast",
    errors,
  };
}

/**
 * Extracts `luregate/v1` fingerprints from either a SARIF 2.1.0 document or a GitLab SAST report.
 */
export function extractIngestionFingerprints(input: string | unknown): string[] {
  const parsed = parseJsonOrValue(input);
  if (!parsed.ok || !isPlainObject(parsed.value)) {
    throw new Error(parsed.ok ? "Ingestion document must be a JSON object." : parsed.error);
  }
  const doc = parsed.value;

  if (Array.isArray(doc.runs)) {
    const fingerprints: string[] = [];
    for (const run of doc.runs) {
      if (!isPlainObject(run) || !Array.isArray(run.results)) continue;
      for (const result of run.results) {
        if (!isPlainObject(result) || !isPlainObject(result.partialFingerprints)) {
          throw new Error("SARIF result is missing partialFingerprints.");
        }
        const fp = result.partialFingerprints[FINGERPRINT_ALGORITHM];
        if (typeof fp !== "string" || !SHA256_HEX_RE.test(fp)) {
          throw new Error(`SARIF result is missing a valid "${FINGERPRINT_ALGORITHM}" fingerprint.`);
        }
        fingerprints.push(fp);
      }
    }
    return fingerprints;
  }

  if (Array.isArray(doc.vulnerabilities)) {
    const fingerprints: string[] = [];
    for (const vuln of doc.vulnerabilities) {
      if (!isPlainObject(vuln) || typeof vuln.cve !== "string" || !SHA256_HEX_RE.test(vuln.cve)) {
        throw new Error("GitLab vulnerability is missing a valid SHA-256 fingerprint in cve.");
      }
      fingerprints.push(vuln.cve);
    }
    return fingerprints;
  }

  throw new Error("Unrecognized ingestion document: expected SARIF 2.1.0 or GitLab SAST JSON.");
}

/**
 * Compares finding fingerprints between a baseline import and a candidate reimport
 * (DefectDojo SARIF or GitLab SAST reimport deduplication contract).
 */
export function compareDefectDojoReimport(
  baseline: string | unknown,
  candidate: string | unknown,
): DefectDojoReimportComparison {
  const baselineFps = extractIngestionFingerprints(baseline);
  const candidateFps = extractIngestionFingerprints(candidate);

  const baselineCounts = new Map<string, number>();
  for (const fp of baselineFps) {
    baselineCounts.set(fp, (baselineCounts.get(fp) ?? 0) + 1);
  }

  const candidateCounts = new Map<string, number>();
  for (const fp of candidateFps) {
    candidateCounts.set(fp, (candidateCounts.get(fp) ?? 0) + 1);
  }

  const allFingerprints = new Set<string>([...baselineCounts.keys(), ...candidateCounts.keys()]);
  const matchedFingerprints: string[] = [];
  const onlyInBaseline: string[] = [];
  const onlyInCandidate: string[] = [];

  for (const fp of [...allFingerprints].sort()) {
    const bCount = baselineCounts.get(fp) ?? 0;
    const cCount = candidateCounts.get(fp) ?? 0;
    const common = Math.min(bCount, cCount);
    for (let i = 0; i < common; i++) matchedFingerprints.push(fp);
    for (let i = 0; i < bCount - common; i++) onlyInBaseline.push(fp);
    for (let i = 0; i < cCount - common; i++) onlyInCandidate.push(fp);
  }

  return {
    stable: onlyInBaseline.length === 0 && onlyInCandidate.length === 0,
    baselineCount: baselineFps.length,
    candidateCount: candidateFps.length,
    matchedFingerprints,
    onlyInBaseline,
    onlyInCandidate,
  };
}
