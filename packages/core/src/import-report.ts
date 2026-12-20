import { redactSecretText } from "./config-redact.js";
import {
  buildInvalidScannerReportFinding,
  parseScannerReportSafe,
  SCANNER_REPORT_SPECS,
} from "./checks/scanner-reports.js";
import { buildReport } from "./report.js";
import type {
  CheckReport,
  ExternalScannerTool,
  Finding,
  SeverityThreshold,
} from "./types.js";

/**
 * Supported external scanner report tools, derived from `SCANNER_REPORT_SPECS`.
 */
export const EXTERNAL_SCANNER_TOOLS: readonly ExternalScannerTool[] = Object.freeze(
  Object.keys(SCANNER_REPORT_SPECS) as ExternalScannerTool[],
);

export function isExternalScannerTool(value: string): value is ExternalScannerTool {
  return Object.prototype.hasOwnProperty.call(SCANNER_REPORT_SPECS, value);
}

export const DEFAULT_IMPORT_COVERAGE_LIMITS: readonly string[] = Object.freeze([
  "Results were imported from saved external scanner reports. Luregate did not execute the scanners.",
  "Luregate did not verify scanner versions, CLI flags, rule sets, scan scope, or report freshness.",
  "Built-in Luregate checks (static SQL RLS, native secret scan, HTTP status checks, and live pgTAP tests) were not executed.",
]);

export interface ExternalReportInput {
  tool: ExternalScannerTool;
  content: string;
  sourcePath?: string;
  minSeverity?: SeverityThreshold;
}

export interface ImportExternalReportsOptions {
  projectName: string;
  targetDir: string;
  reports: readonly ExternalReportInput[];
  coverageLimits?: readonly string[];
}

const IMPORTED_PROVENANCE_PREFIX =
  "Imported from a saved report, not executed by Luregate";

function sanitizeSourcePath(sourcePath?: string): string | undefined {
  if (typeof sourcePath !== "string") return undefined;
  const trimmed = sourcePath.trim();
  if (!trimmed) return undefined;
  return redactSecretText(trimmed);
}

function sanitizeReportLabel(value: string | undefined, fallback: string): string {
  if (typeof value !== "string") return fallback;
  const trimmed = value.trim();
  if (!trimmed) return fallback;
  const redacted = redactSecretText(trimmed).trim();
  return redacted || fallback;
}

function formatSourceNote(safeSource: string | undefined): string {
  return safeSource ? ` (source: ${safeSource})` : "";
}

function buildInvalidImportFinding(
  tool: ExternalScannerTool,
  summary: string,
  safeSource: string | undefined,
): Finding {
  const base = isExternalScannerTool(tool)
    ? buildInvalidScannerReportFinding(tool, summary)
    : {
        ruleId: `EXT-${String(tool).toUpperCase()}-INVALID-REPORT`,
        category: "scanner" as const,
        status: "incomplete" as const,
        severity: "high" as const,
        sourceTool: String(tool),
        title: `Scanner "${String(tool)}" produced a missing or invalid report`,
        summary: redactSecretText(summary),
        evidence: "A missing or malformed scanner report never counts as passing.",
      };
  const sourceNote = formatSourceNote(safeSource);
  return {
    ...base,
    summary: redactSecretText(base.summary),
    evidence: `${IMPORTED_PROVENANCE_PREFIX}${sourceNote}. ${base.evidence}`,
    ...(safeSource ? { file: safeSource } : {}),
  };
}

function parseSingleImportedReport(input: ExternalReportInput): Finding[] {
  const safeSource = sanitizeSourcePath(input.sourcePath);
  const sourceNote = formatSourceNote(safeSource);

  if (!isExternalScannerTool(input.tool)) {
    const safeTool = redactSecretText(String(input.tool));
    return [
      buildInvalidImportFinding(
        input.tool,
        `Unsupported scanner tool "${safeTool}".`,
        safeSource,
      ),
    ];
  }

  // Offline import has no scanner exit status, so an empty file can never prove 0 findings
  // (including for Nuclei JSONL, where empty output is only clean after exit code 0).
  if (typeof input.content !== "string" || input.content.trim() === "") {
    return [
      buildInvalidImportFinding(
        input.tool,
        `${input.tool} report is empty. An empty imported report cannot count as passing.`,
        safeSource,
      ),
    ];
  }

  const spec = SCANNER_REPORT_SPECS[input.tool];
  const effectiveMinSeverity =
    spec.usesMinSeverity && input.minSeverity !== undefined
      ? input.minSeverity
      : undefined;

  const parsed = parseScannerReportSafe(
    input.tool,
    input.content,
    effectiveMinSeverity ? { minSeverity: effectiveMinSeverity } : undefined,
  );

  if (!parsed.ok) {
    return [buildInvalidImportFinding(input.tool, parsed.finding.summary, safeSource)];
  }

  if (parsed.findings.length === 0) {
    const minSevNote = effectiveMinSeverity ? `, minSeverity: ${effectiveMinSeverity}` : "";
    return [
      {
        ruleId: `EXT-${parsed.tool.toUpperCase()}-IMPORT-OK`,
        category: "scanner",
        status: "pass",
        severity: "info",
        sourceTool: parsed.tool,
        title: `Imported ${parsed.tool} report: 0 findings`,
        summary: `Parsed saved ${parsed.tool} (${parsed.format}) report with 0 blocking findings${sourceNote}. ${IMPORTED_PROVENANCE_PREFIX}.`,
        evidence: `${IMPORTED_PROVENANCE_PREFIX}${sourceNote} (format: ${parsed.format}${minSevNote}, 0 findings).`,
        ...(safeSource ? { file: safeSource } : {}),
      },
    ];
  }

  return parsed.findings.map((finding) => {
    const safeFile = finding.file ? redactSecretText(finding.file) : safeSource;
    const safeAssistantPrompt = finding.assistantPrompt
      ? redactSecretText(finding.assistantPrompt)
      : undefined;
    return {
      ...finding,
      title: redactSecretText(finding.title),
      summary: redactSecretText(finding.summary),
      evidence: `${IMPORTED_PROVENANCE_PREFIX}${sourceNote}. ${redactSecretText(finding.evidence)}`,
      ...(safeFile ? { file: safeFile } : {}),
      ...(safeAssistantPrompt ? { assistantPrompt: safeAssistantPrompt } : {}),
    };
  });
}

/**
 * Pure offline importer for a single saved external scanner report.
 * Performs no filesystem, environment, subprocess, or network access.
 */
export function importExternalReport(input: ExternalReportInput): CheckReport {
  const safeTool = isExternalScannerTool(input.tool) ? input.tool : "unknown";
  const safeSource = sanitizeSourcePath(input.sourcePath);
  return importExternalReports({
    projectName: `imported-${safeTool}`,
    targetDir: safeSource ?? "imported-report",
    reports: [input],
  });
}

/**
 * Pure offline importer that aggregates one or more saved external scanner reports
 * into a canonical CheckReport with strict fail-safe semantics:
 * - Empty `reports` array produces `overallStatus: "incomplete"`, never `"pass"`.
 * - Empty or malformed reports emit `EXT-<TOOL>-INVALID-REPORT` (`status: "incomplete"`).
 * - Partial reports preserve valid findings alongside `status: "incomplete"`.
 * - Clean valid reports (0 findings) emit `EXT-<TOOL>-IMPORT-OK` (`status: "pass"`).
 */
export function importExternalReports(
  options: ImportExternalReportsOptions,
): CheckReport {
  const findings: Finding[] = [];
  for (const report of options.reports) {
    findings.push(...parseSingleImportedReport(report));
  }

  const coverageLimits = options.coverageLimits
    ? [...options.coverageLimits]
    : [...DEFAULT_IMPORT_COVERAGE_LIMITS];

  return buildReport({
    projectName: sanitizeReportLabel(options.projectName, "imported-reports"),
    targetDir: sanitizeReportLabel(options.targetDir, "imported-report"),
    findings,
    coverageLimits,
  });
}
