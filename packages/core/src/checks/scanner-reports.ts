import { inspectUrlSafety, redactSecretText, sanitizeJsonParseError } from "../config-redact.js";
import type {
  ExternalScannerTool,
  Finding,
  Severity,
  SeverityThreshold,
} from "../types.js";

/**
 * Pure report-reading contracts for external scanner outputs.
 *
 * This module performs no filesystem, environment, subprocess, or network access.
 * Callers (such as `scanners.ts` or future offline report importers) supply raw text
 * and receive normalized Luregate findings or explicit `ScannerInvalidReportError` failures.
 */

export type ScannerReportFormat =
  | "gitleaks-json"
  | "trivy-json"
  | "opengrep-json"
  | "nuclei-jsonl";

export interface ParseScannerReportOptions {
  minSeverity?: SeverityThreshold;
}

export interface ScannerReportSpec {
  tool: ExternalScannerTool;
  format: ScannerReportFormat;
  usesMinSeverity: boolean;
  emptyReportBehaviors: readonly string[];
}

export const SCANNER_REPORT_SPECS: Readonly<Record<ExternalScannerTool, ScannerReportSpec>> =
  Object.freeze({
    gitleaks: Object.freeze({
      tool: "gitleaks",
      format: "gitleaks-json",
      usesMinSeverity: false,
      emptyReportBehaviors: Object.freeze(["[]", "null"]),
    }),
    betterleaks: Object.freeze({
      tool: "betterleaks",
      format: "gitleaks-json",
      usesMinSeverity: false,
      emptyReportBehaviors: Object.freeze(["[]", "null"]),
    }),
    trivy: Object.freeze({
      tool: "trivy",
      format: "trivy-json",
      usesMinSeverity: true,
      emptyReportBehaviors: Object.freeze([
        '{"Results":[]}',
        '{"SchemaVersion":2}',
        '{"SchemaVersion":2,"Results":null}',
      ]),
    }),
    opengrep: Object.freeze({
      tool: "opengrep",
      format: "opengrep-json",
      usesMinSeverity: true,
      emptyReportBehaviors: Object.freeze(['{"results":[]}']),
    }),
    semgrep: Object.freeze({
      tool: "semgrep",
      format: "opengrep-json",
      usesMinSeverity: true,
      emptyReportBehaviors: Object.freeze(['{"results":[]}']),
    }),
    nuclei: Object.freeze({
      tool: "nuclei",
      format: "nuclei-jsonl",
      usesMinSeverity: true,
      emptyReportBehaviors: Object.freeze(["empty file", "whitespace-only lines"]),
    }),
  });

export class ScannerInvalidReportError extends Error {
  readonly tool?: ExternalScannerTool;

  constructor(message: string, tool?: ExternalScannerTool) {
    super(message);
    this.name = "ScannerInvalidReportError";
    this.tool = tool;
  }
}

export type ParseScannerReportResult =
  | {
      ok: true;
      tool: ExternalScannerTool;
      format: ScannerReportFormat;
      findings: Finding[];
    }
  | {
      ok: false;
      tool: ExternalScannerTool;
      format: ScannerReportFormat;
      error: ScannerInvalidReportError;
      finding: Finding;
    };

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function normalizeScannerSeverity(raw?: string): Severity {
  const s = (raw ?? "").toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high" || s === "error") return "high";
  if (s === "medium" || s === "warning" || s === "moderate") return "medium";
  return "info";
}

export function meetsSeverityThreshold(
  sev: Severity,
  minSeverity: SeverityThreshold,
): boolean {
  return SEVERITY_RANK[sev] >= SEVERITY_RANK[minSeverity];
}

/**
 * Redacts a raw secret string using the same prefix/suffix policy as native secret checks,
 * without importing filesystem-bearing modules.
 */
export function redactScannerSecret(raw: string): string {
  const clean = raw.trim().replace(/^["']|["']$/g, "");
  if (clean.length <= 10) return "***";
  return `${clean.slice(0, 8)}***${clean.slice(-3)}`;
}

function sanitizeScannerLocation(raw?: string): string | undefined {
  if (raw === undefined) return undefined;
  const urlCheck = inspectUrlSafety(raw);
  if (urlCheck.valid && (urlCheck.hadCredentials || urlCheck.hadSensitiveQuery) && urlCheck.sanitized) {
    return redactSecretText(urlCheck.sanitized);
  }
  return redactSecretText(raw);
}

function parseJsonStrict(
  rawJson: string,
  label: string,
  tool: ExternalScannerTool,
): unknown {
  try {
    return JSON.parse(rawJson);
  } catch (err) {
    const detail = sanitizeJsonParseError(err);
    throw new ScannerInvalidReportError(`${label} is not valid JSON: ${detail}`, tool);
  }
}

export function buildInvalidScannerReportFinding(
  tool: ExternalScannerTool,
  summary: string,
): Finding {
  return {
    ruleId: `EXT-${tool.toUpperCase()}-INVALID-REPORT`,
    category: "scanner",
    status: "incomplete",
    severity: "high",
    sourceTool: tool,
    title: `Scanner "${tool}" produced a missing or invalid report`,
    summary: redactSecretText(summary),
    evidence: "A missing or malformed scanner report never counts as passing.",
  };
}

export function buildPartialScannerReportFinding(
  tool: ExternalScannerTool,
  params: {
    title: string;
    summary: string;
    evidence: string;
    assistantPrompt?: string;
  },
): Finding {
  return {
    ruleId: `EXT-${tool.toUpperCase()}-PARTIAL-REPORT`,
    category: "scanner",
    status: "incomplete",
    severity: "high",
    sourceTool: tool,
    title: params.title,
    summary: params.summary,
    evidence: params.evidence,
    ...(params.assistantPrompt ? { assistantPrompt: params.assistantPrompt } : {}),
  };
}

const OPENGREP_BENIGN_WARNING_TYPES = new Set([
  "deprecation",
  "deprecationwarning",
  "metricswarning",
  "metricsnotice",
  "telemetrywarning",
  "telemetrynotice",
  "versionwarning",
  "versioncheckwarning",
  "updatenotice",
  "updatewarning",
  "notice",
  "info",
  "informational",
  "benignwarning",
]);

type OpengrepErrorLevelBucket = "error" | "warn" | "info" | "unspecified";

function extractOpengrepErrorType(rawType: unknown): string | undefined {
  if (typeof rawType === "string") return rawType;
  if (Array.isArray(rawType) && typeof rawType[0] === "string") return rawType[0];
  return undefined;
}

function normalizeErrorTypeToken(rawType: string): string {
  return rawType.toLowerCase().replace(/[^a-z0-9]/g, "");
}

function classifyOpengrepErrorLevel(rawLevel: unknown): OpengrepErrorLevelBucket {
  if (typeof rawLevel !== "string") return "unspecified";
  const normalized = rawLevel.trim().toLowerCase();
  if (normalized === "error" || normalized === "fatal" || normalized === "critical") return "error";
  if (normalized === "warn" || normalized === "warning") return "warn";
  if (normalized === "info" || normalized === "informational") return "info";
  return "unspecified";
}

function isExplicitlyBenignOpengrepError(rawError: Record<string, unknown>): boolean {
  const level = classifyOpengrepErrorLevel(rawError.level);
  if (level !== "warn" && level !== "info") {
    return false;
  }

  if (rawError.code !== undefined && rawError.code !== null) {
    if (
      typeof rawError.code !== "number" ||
      !Number.isInteger(rawError.code) ||
      rawError.code !== 0
    ) {
      return false;
    }
  }

  if (rawError.path !== undefined && rawError.path !== null) {
    if (typeof rawError.path !== "string" || rawError.path.trim() !== "") {
      return false;
    }
  }

  if (rawError.spans !== undefined && rawError.spans !== null) {
    if (!Array.isArray(rawError.spans) || rawError.spans.length > 0) {
      return false;
    }
  }

  if (rawError.type !== undefined && rawError.type !== null) {
    const rawType = extractOpengrepErrorType(rawError.type);
    if (!rawType) return false;
    return OPENGREP_BENIGN_WARNING_TYPES.has(normalizeErrorTypeToken(rawType));
  }

  if (level === "info") {
    return rawError.rule_id === undefined || rawError.rule_id === null;
  }

  return false;
}

function parseTrivyMisconfigStatus(
  rawStatus: unknown,
  resIdx: number,
  mIdx: number,
): "FAIL" | "PASS" | "EXCEPTION" {
  if (rawStatus === undefined) {
    return "FAIL";
  }
  if (typeof rawStatus !== "string") {
    throw new ScannerInvalidReportError(
      `trivy report Results[${resIdx}].Misconfigurations[${mIdx}].Status must be "FAIL", "PASS", or "EXCEPTION" when provided.`,
      "trivy",
    );
  }
  const normalized = rawStatus.trim().toUpperCase();
  if (normalized === "FAIL" || normalized === "PASS" || normalized === "EXCEPTION") {
    return normalized;
  }
  throw new ScannerInvalidReportError(
    `trivy report Results[${resIdx}].Misconfigurations[${mIdx}].Status must be "FAIL", "PASS", or "EXCEPTION" when provided.`,
    "trivy",
  );
}

/**
 * Parses a Gitleaks / Betterleaks JSON report.
 * Accepts `[]` and Go's nil-slice `"null"` as valid zero-finding reports.
 * Rejects empty strings, invalid JSON, non-array payloads, and non-object entries.
 */
export function parseGitleaksJson(
  rawJson: string,
  toolName: "gitleaks" | "betterleaks" = "gitleaks",
): Finding[] {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    throw new ScannerInvalidReportError(
      `${toolName} report is empty (expected JSON array).`,
      toolName,
    );
  }
  if (trimmed === "null") return [];

  const parsed = parseJsonStrict(trimmed, `${toolName} report`, toolName);
  if (!Array.isArray(parsed)) {
    throw new ScannerInvalidReportError(`${toolName} report must be a JSON array.`, toolName);
  }

  const findings: Finding[] = [];
  for (const [idx, rawItem] of parsed.entries()) {
    if (!isPlainObject(rawItem)) {
      throw new ScannerInvalidReportError(
        `${toolName} report entry at index ${idx} must be an object.`,
        toolName,
      );
    }
    const item = rawItem as {
      RuleID?: string;
      Description?: string;
      File?: string;
      StartLine?: number;
      Secret?: string;
    };
    const ruleIdSuffix = typeof item.RuleID === "string" ? item.RuleID : "SECRET";
    const description =
      typeof item.Description === "string" ? redactSecretText(item.Description) : undefined;
    const file = typeof item.File === "string" ? item.File : undefined;
    const startLine = typeof item.StartLine === "number" ? item.StartLine : undefined;
    const secret = typeof item.Secret === "string" ? item.Secret : "secret";

    findings.push({
      ruleId: `EXT-${toolName.toUpperCase()}-${ruleIdSuffix}`,
      category: "scanner",
      status: "fail",
      severity: "critical",
      sourceTool: toolName,
      title: `${toolName}: ${description ?? (typeof item.RuleID === "string" ? item.RuleID : "Secret detected")}`,
      summary: `External secret scanner (${toolName}) flagged a potential credential leak.`,
      evidence: `${file ?? "unknown"}:${startLine ?? 1} -> redacted ${redactScannerSecret(secret)}`,
      file,
      line: startLine,
      assistantPrompt: `Remove the secret flagged by ${toolName} in "${file ?? "the repository"}" (line ${startLine ?? 1}), move it to a server environment variable, and revoke it if live.`,
    });
  }

  return findings;
}

/**
 * Parses a Betterleaks JSON report (Gitleaks-compatible JSON array schema).
 */
export function parseBetterleaksJson(rawJson: string): Finding[] {
  return parseGitleaksJson(rawJson, "betterleaks");
}

/**
 * Parses a Trivy JSON report (`trivy fs --format json`).
 * Requires a JSON object containing a `Results` array (or a numeric `SchemaVersion` when
 * Trivy omits/nulls `Results` on an empty target).
 *
 * - `Misconfigurations[].Status`: `"PASS"` and `"EXCEPTION"` are non-failures; omitted `Status`
 *   remains backwards-compatible with `"FAIL"`; unknown or non-string statuses fail closed.
 * - `Results[].Secrets`: validated as an array of objects when present; non-empty entries emit
 *   an explicit `EXT-TRIVY-PARTIAL-REPORT` (`status: "incomplete"`) without copying raw secrets
 *   while preserving all valid vulnerability and misconfiguration findings.
 */
export function parseTrivyJson(
  rawJson: string,
  minSeverity: SeverityThreshold = "high",
): Finding[] {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    throw new ScannerInvalidReportError("trivy report is empty (expected JSON object).", "trivy");
  }

  const parsed = parseJsonStrict(trimmed, "trivy report", "trivy");
  if (!isPlainObject(parsed)) {
    throw new ScannerInvalidReportError("trivy report must be a JSON object.", "trivy");
  }

  const rawResults = parsed.Results;
  if (rawResults === undefined || rawResults === null) {
    if (typeof parsed.SchemaVersion !== "number") {
      throw new ScannerInvalidReportError(
        'trivy report is missing a valid "Results" array.',
        "trivy",
      );
    }
    return [];
  }
  if (!Array.isArray(rawResults)) {
    throw new ScannerInvalidReportError(
      'trivy report field "Results" must be an array.',
      "trivy",
    );
  }

  const findings: Finding[] = [];
  let unsupportedSecretsCount = 0;
  let unsupportedSecretsTargets = 0;

  for (const [resIdx, rawRes] of rawResults.entries()) {
    if (!isPlainObject(rawRes)) {
      throw new ScannerInvalidReportError(
        `trivy report Results[${resIdx}] must be an object.`,
        "trivy",
      );
    }

    const res = rawRes as {
      Target?: string;
      Vulnerabilities?: unknown;
      Misconfigurations?: unknown;
      Secrets?: unknown;
    };
    const target = typeof res.Target === "string" ? res.Target : undefined;

    if (res.Vulnerabilities !== undefined && res.Vulnerabilities !== null) {
      if (!Array.isArray(res.Vulnerabilities)) {
        throw new ScannerInvalidReportError(
          `trivy report Results[${resIdx}].Vulnerabilities must be an array.`,
          "trivy",
        );
      }
      for (const [vIdx, rawVuln] of res.Vulnerabilities.entries()) {
        if (!isPlainObject(rawVuln)) {
          throw new ScannerInvalidReportError(
            `trivy report Results[${resIdx}].Vulnerabilities[${vIdx}] must be an object.`,
            "trivy",
          );
        }
        const v = rawVuln as {
          VulnerabilityID?: string;
          PkgName?: string;
          InstalledVersion?: string;
          FixedVersion?: string;
          Severity?: string;
          Title?: string;
        };
        const sev = normalizeScannerSeverity(v.Severity);
        if (!meetsSeverityThreshold(sev, minSeverity)) continue;
        const safeTitle = typeof v.Title === "string" ? redactSecretText(v.Title) : undefined;
        findings.push({
          ruleId: `EXT-TRIVY-${v.VulnerabilityID ?? "CVE"}`,
          category: "scanner",
          status: "fail",
          severity: sev,
          sourceTool: "trivy",
          title: `trivy: ${v.VulnerabilityID ?? "Vulnerability"} in ${v.PkgName ?? "dependency"}`,
          summary:
            safeTitle ?? `Vulnerable dependency ${v.PkgName ?? ""} (${v.InstalledVersion ?? "?"}).`,
          evidence: `${target ?? "repo"} -> ${v.PkgName ?? "?"}@${v.InstalledVersion ?? "?"}${v.FixedVersion ? ` (fix: ${v.FixedVersion})` : ""}`,
          file: target,
          assistantPrompt: v.FixedVersion
            ? `Upgrade "${v.PkgName}" from ${v.InstalledVersion ?? "current"} to ${v.FixedVersion} to resolve ${v.VulnerabilityID}, run tests, and re-run luregate check.`
            : `Review ${v.VulnerabilityID} in "${v.PkgName}" (${target ?? "repo"}) and apply a mitigation or replacement dependency.`,
        });
      }
    }

    if (res.Misconfigurations !== undefined && res.Misconfigurations !== null) {
      if (!Array.isArray(res.Misconfigurations)) {
        throw new ScannerInvalidReportError(
          `trivy report Results[${resIdx}].Misconfigurations must be an array.`,
          "trivy",
        );
      }
      for (const [mIdx, rawMisconfig] of res.Misconfigurations.entries()) {
        if (!isPlainObject(rawMisconfig)) {
          throw new ScannerInvalidReportError(
            `trivy report Results[${resIdx}].Misconfigurations[${mIdx}] must be an object.`,
            "trivy",
          );
        }
        const m = rawMisconfig as {
          ID?: string;
          Title?: string;
          Severity?: string;
          Status?: unknown;
          Message?: string;
          CauseMetadata?: { StartLine?: number };
        };
        const misconfigStatus = parseTrivyMisconfigStatus(m.Status, resIdx, mIdx);
        if (misconfigStatus === "PASS" || misconfigStatus === "EXCEPTION") continue;

        const sev = normalizeScannerSeverity(m.Severity);
        if (!meetsSeverityThreshold(sev, minSeverity)) continue;
        const safeTitle = typeof m.Title === "string" ? redactSecretText(m.Title) : undefined;
        const safeMessage = typeof m.Message === "string" ? redactSecretText(m.Message) : undefined;
        const startLine =
          isPlainObject(m.CauseMetadata) && typeof m.CauseMetadata.StartLine === "number"
            ? m.CauseMetadata.StartLine
            : undefined;
        findings.push({
          ruleId: `EXT-TRIVY-${m.ID ?? "MISCONFIG"}`,
          category: "scanner",
          status: "fail",
          severity: sev,
          sourceTool: "trivy",
          title: `trivy IaC: ${safeTitle ?? m.ID ?? "Misconfiguration"}`,
          summary:
            safeMessage ?? "Infrastructure or container misconfiguration detected by Trivy.",
          evidence: `${target ?? "iac"}:${startLine ?? 1} -> ${m.ID ?? "MISCONFIG"}`,
          file: target,
          line: startLine,
          assistantPrompt: `Fix Trivy misconfiguration ${m.ID ?? ""} in "${target ?? "your IaC file"}" (${safeTitle ?? ""}), then re-run luregate check.`,
        });
      }
    }

    if (res.Secrets !== undefined && res.Secrets !== null) {
      if (!Array.isArray(res.Secrets)) {
        throw new ScannerInvalidReportError(
          `trivy report Results[${resIdx}].Secrets must be an array.`,
          "trivy",
        );
      }
      for (const [sIdx, rawSecret] of res.Secrets.entries()) {
        if (!isPlainObject(rawSecret)) {
          throw new ScannerInvalidReportError(
            `trivy report Results[${resIdx}].Secrets[${sIdx}] must be an object.`,
            "trivy",
          );
        }
      }
      if (res.Secrets.length > 0) {
        unsupportedSecretsCount += res.Secrets.length;
        unsupportedSecretsTargets += 1;
      }
    }
  }

  if (unsupportedSecretsCount > 0) {
    findings.push(
      buildPartialScannerReportFinding("trivy", {
        title: 'Scanner "trivy" report contains unsupported Results[].Secrets entries',
        summary: `Trivy report includes ${unsupportedSecretsCount} entry(ies) across ${unsupportedSecretsTargets} result(s) in Results[].Secrets, which Luregate's Trivy parser does not evaluate; the report is incomplete and cannot count as a clean pass.`,
        evidence: `Unsupported Results[].Secrets section: ${unsupportedSecretsCount} entry(ies) across ${unsupportedSecretsTargets} result(s) (raw secret fields omitted).`,
        assistantPrompt:
          'Use Luregate\'s built-in secrets check, Gitleaks, or Betterleaks to evaluate repository secrets, or run Trivy with "--scanners vuln,misconfig" and re-run luregate check.',
      }),
    );
  }

  return findings;
}

/**
 * Parses an Opengrep / Semgrep JSON report (`scan --json`).
 * Requires a JSON object with a `results` array of objects and an optional `errors` array of objects.
 *
 * Non-benign `errors[]` entries preserve valid `results[]` findings and emit an explicit
 * `EXT-<TOOL>-PARTIAL-REPORT` (`status: "incomplete"`) without copying raw error messages so
 * partial scans never produce a silent pass. Only explicitly benign warnings/notices are ignored.
 */
export function parseOpengrepJson(
  rawJson: string,
  toolName: "opengrep" | "semgrep" = "opengrep",
  minSeverity: SeverityThreshold = "high",
): Finding[] {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    throw new ScannerInvalidReportError(
      `${toolName} report is empty (expected JSON object).`,
      toolName,
    );
  }

  const parsed = parseJsonStrict(trimmed, `${toolName} report`, toolName);
  if (!isPlainObject(parsed)) {
    throw new ScannerInvalidReportError(`${toolName} report must be a JSON object.`, toolName);
  }
  if (!Array.isArray(parsed.results)) {
    throw new ScannerInvalidReportError(
      `${toolName} report must contain a "results" array.`,
      toolName,
    );
  }
  if (parsed.errors !== undefined && !Array.isArray(parsed.errors)) {
    throw new ScannerInvalidReportError(
      `${toolName} report field "errors" must be an array.`,
      toolName,
    );
  }

  const findings: Finding[] = [];
  for (const [idx, rawEntry] of parsed.results.entries()) {
    if (!isPlainObject(rawEntry)) {
      throw new ScannerInvalidReportError(
        `${toolName} report results[${idx}] must be an object.`,
        toolName,
      );
    }
    const r = rawEntry as {
      check_id?: string;
      path?: string;
      start?: { line?: number };
      extra?: { severity?: string; message?: string };
    };
    const extra = isPlainObject(r.extra)
      ? (r.extra as { severity?: string; message?: string })
      : undefined;
    const start = isPlainObject(r.start) ? (r.start as { line?: number }) : undefined;
    const sev = normalizeScannerSeverity(
      typeof extra?.severity === "string" ? extra.severity : undefined,
    );
    if (!meetsSeverityThreshold(sev, minSeverity)) continue;

    const checkId = typeof r.check_id === "string" ? r.check_id : undefined;
    const filePath = typeof r.path === "string" ? r.path : undefined;
    const line = typeof start?.line === "number" ? start.line : undefined;
    const safeMessage =
      typeof extra?.message === "string" ? redactSecretText(extra.message) : undefined;

    findings.push({
      ruleId: `EXT-${toolName.toUpperCase()}-${checkId ?? "RULE"}`,
      category: "scanner",
      status: "fail",
      severity: sev,
      sourceTool: toolName,
      title: `${toolName}: ${checkId ?? "SAST finding"}`,
      summary: safeMessage ?? `Static analysis finding reported by ${toolName}.`,
      evidence: `${filePath ?? "unknown"}:${line ?? 1} -> ${checkId ?? "rule"}`,
      file: filePath,
      line,
      assistantPrompt: `Inspect and fix the ${toolName} finding (${checkId ?? "rule"}) at "${filePath ?? "file"}:${line ?? 1}". Preserve existing behavior and re-run luregate check.`,
    });
  }

  if (Array.isArray(parsed.errors) && parsed.errors.length > 0) {
    let blockingErrors = 0;
    let benignWarnings = 0;
    const levelCounts: Record<OpengrepErrorLevelBucket, number> = {
      error: 0,
      warn: 0,
      info: 0,
      unspecified: 0,
    };
    const errorCodes = new Set<number>();

    for (const [idx, rawError] of parsed.errors.entries()) {
      if (!isPlainObject(rawError)) {
        throw new ScannerInvalidReportError(
          `${toolName} report errors[${idx}] must be an object.`,
          toolName,
        );
      }
      if (isExplicitlyBenignOpengrepError(rawError)) {
        benignWarnings += 1;
        continue;
      }
      blockingErrors += 1;
      levelCounts[classifyOpengrepErrorLevel(rawError.level)] += 1;
      if (
        typeof rawError.code === "number" &&
        Number.isInteger(rawError.code) &&
        rawError.code > 0
      ) {
        errorCodes.add(rawError.code);
      }
    }

    if (blockingErrors > 0) {
      const levelParts: string[] = [];
      for (const bucket of ["error", "warn", "info", "unspecified"] as const) {
        const count = levelCounts[bucket];
        if (count > 0) levelParts.push(`${bucket}=${count}`);
      }
      const sortedCodes = [...errorCodes].sort((a, b) => a - b);
      const codeSummary =
        sortedCodes.length > 0
          ? `; codes: ${sortedCodes.slice(0, 5).join(", ")}${sortedCodes.length > 5 ? ", ..." : ""}`
          : "";
      const benignNote =
        benignWarnings > 0 ? `; benign warnings ignored: ${benignWarnings}` : "";
      findings.push(
        buildPartialScannerReportFinding(toolName, {
          title: `Scanner "${toolName}" reported analysis errors (partial scan)`,
          summary: `External scanner "${toolName}" reported ${blockingErrors} non-benign analysis error(s) in errors[]; the scan is incomplete and cannot count as a clean pass.`,
          evidence: `errors[] non-benign entries: ${blockingErrors} (levels: ${levelParts.join(", ")}${codeSummary}${benignNote}; raw error messages omitted).`,
          assistantPrompt: `Resolve the ${toolName} scan errors locally (such as syntax errors, timeouts, or invalid rules) and re-run luregate check until the scan completes cleanly.`,
        }),
      );
    }
  }

  return findings;
}

/**
 * Parses a Semgrep JSON report (`semgrep scan --json`).
 */
export function parseSemgrepJson(
  rawJson: string,
  minSeverity: SeverityThreshold = "high",
): Finding[] {
  return parseOpengrepJson(rawJson, "semgrep", minSeverity);
}

/**
 * Parses a Nuclei JSONL report (`-jsonl`).
 * An empty file represents zero matches when Nuclei exits cleanly; every non-empty line
 * must be a valid JSON object containing a non-empty `template-id` or an `info` object.
 */
export function parseNucleiJsonl(
  rawJsonl: string,
  minSeverity: SeverityThreshold = "high",
): Finding[] {
  const findings: Finding[] = [];
  const lines = rawJsonl.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] ?? "").trim();
    if (!trimmed) continue;
    const lineNum = i + 1;
    const parsed = parseJsonStrict(trimmed, `nuclei JSONL line ${lineNum}`, "nuclei");
    if (!isPlainObject(parsed)) {
      throw new ScannerInvalidReportError(
        `nuclei JSONL line ${lineNum} must be a JSON object.`,
        "nuclei",
      );
    }
    const hasTemplateId =
      typeof parsed["template-id"] === "string" && parsed["template-id"].trim() !== "";
    const hasInfoObj = isPlainObject(parsed.info);
    if (!hasTemplateId && !hasInfoObj) {
      throw new ScannerInvalidReportError(
        `nuclei JSONL line ${lineNum} is missing required "template-id" or "info" object.`,
        "nuclei",
      );
    }

    const item = parsed as {
      "template-id"?: string;
      "matched-at"?: string;
      info?: { name?: string; severity?: string; description?: string };
    };
    const info = isPlainObject(item.info)
      ? (item.info as { name?: string; severity?: string; description?: string })
      : undefined;
    const sev = normalizeScannerSeverity(
      typeof info?.severity === "string" ? info.severity : undefined,
    );
    if (!meetsSeverityThreshold(sev, minSeverity)) continue;

    const templateId =
      typeof item["template-id"] === "string" ? item["template-id"] : undefined;
    const matchedAt = sanitizeScannerLocation(
      typeof item["matched-at"] === "string" ? item["matched-at"] : undefined,
    );
    const safeName = typeof info?.name === "string" ? redactSecretText(info.name) : undefined;
    const safeDescription =
      typeof info?.description === "string" ? redactSecretText(info.description) : undefined;

    findings.push({
      ruleId: `EXT-NUCLEI-${templateId ?? "TEMPLATE"}`,
      category: "scanner",
      status: "fail",
      severity: sev,
      sourceTool: "nuclei",
      title: `nuclei: ${safeName ?? templateId ?? "Finding"}`,
      summary:
        safeDescription ?? `Staging endpoint matched Nuclei template ${templateId ?? ""}.`,
      evidence: `${matchedAt ?? "staging"} -> template ${templateId ?? "unknown"}`,
      assistantPrompt: `Investigate the staging finding "${safeName ?? templateId}" at ${matchedAt ?? "staging"}, fix the root cause in code/config, and re-run luregate check.`,
    });
  }
  return findings;
}

/**
 * Pure dispatcher that parses a saved or captured report for any of the six supported
 * external scanner formats without filesystem, environment, subprocess, or network access.
 */
export function parseScannerReport(
  tool: ExternalScannerTool,
  rawReport: string,
  options?: ParseScannerReportOptions,
): Finding[] {
  const minSeverity = options?.minSeverity ?? "high";
  switch (tool) {
    case "gitleaks":
      return parseGitleaksJson(rawReport, "gitleaks");
    case "betterleaks":
      return parseGitleaksJson(rawReport, "betterleaks");
    case "trivy":
      return parseTrivyJson(rawReport, minSeverity);
    case "opengrep":
      return parseOpengrepJson(rawReport, "opengrep", minSeverity);
    case "semgrep":
      return parseOpengrepJson(rawReport, "semgrep", minSeverity);
    case "nuclei":
      return parseNucleiJsonl(rawReport, minSeverity);
    default: {
      const unknownTool: never = tool;
      throw new ScannerInvalidReportError(
        `Unsupported scanner tool "${String(unknownTool)}".`,
      );
    }
  }
}

/**
 * Safe variant of `parseScannerReport` that turns malformed-report errors into the canonical
 * `EXT-<TOOL>-INVALID-REPORT` incomplete finding without throwing.
 */
export function parseScannerReportSafe(
  tool: ExternalScannerTool,
  rawReport: string,
  options?: ParseScannerReportOptions,
): ParseScannerReportResult {
  const spec = SCANNER_REPORT_SPECS[tool];
  if (!spec) {
    const error = new ScannerInvalidReportError(`Unsupported scanner tool "${String(tool)}".`);
    return {
      ok: false,
      tool,
      format: "gitleaks-json",
      error,
      finding: {
        ruleId: `EXT-${String(tool).toUpperCase()}-INVALID-REPORT`,
        category: "scanner",
        status: "incomplete",
        severity: "high",
        sourceTool: String(tool),
        title: `Scanner "${String(tool)}" produced a missing or invalid report`,
        summary: redactSecretText(error.message),
        evidence: "A missing or malformed scanner report never counts as passing.",
      },
    };
  }

  try {
    const findings = parseScannerReport(tool, rawReport, options);
    return {
      ok: true,
      tool,
      format: spec.format,
      findings,
    };
  } catch (err) {
    const error =
      err instanceof ScannerInvalidReportError
        ? err
        : new ScannerInvalidReportError(
            err instanceof Error ? err.message : String(err),
            tool,
          );
    return {
      ok: false,
      tool,
      format: spec.format,
      error,
      finding: buildInvalidScannerReportFinding(tool, error.message),
    };
  }
}
