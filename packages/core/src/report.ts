import { styleAnsi, supportsAnsiColor, type AnsiTone } from "./theme.js";
import type {
  CheckCoverage, CheckEvidenceKind, CheckReport, CheckStatus, Finding, FindingCategory,
  FindingStatus, LuregateConfig,
} from "./types.js";

export const DEFAULT_COVERAGE_LIMITS = [
  "Static SQL analysis inspects migration text. Gate does not execute database queries or generated pgTAP tests.",
  "HTTP checks compare status codes only. They do not inspect response bodies.",
  "V0 does not yet cover write policies (INSERT/UPDATE/DELETE), Storage buckets, or server routes running with service_role privileges.",
];

const evidenceKinds: Record<FindingCategory, CheckEvidenceKind> = {
  rls: "static-sql",
  "api-auth": "http-status",
  secrets: "secret-scan",
  scanner: "external-scanner",
  config: "configuration",
};

const evidenceLabels: Record<CheckEvidenceKind, string> = {
  "static-sql": "Static SQL analysis (RLS)",
  "live-database": "Live database tests (pgTAP)",
  "http-status": "HTTP status checks",
  "secret-scan": "Secret scan",
  "external-scanner": "External scanner",
  configuration: "Configuration",
};

function collectCoverage(findings: Finding[], config?: LuregateConfig): CheckCoverage[] {
  // Keep distinct outcomes for partial runs, e.g. one HTTP route timed out and another ran.
  const entries = new Map<string, CheckCoverage>();
  for (const finding of findings) {
    const kind = evidenceKinds[finding.category];
    const tool = kind === "external-scanner" ? finding.sourceTool : undefined;
    const status = finding.status === "pass" || finding.status === "fail"
      ? "ran"
      : finding.needsConfiguration ? "needs-configuration" : finding.status;
    const entry: CheckCoverage = { kind, status };
    if (tool) entry.tool = tool;
    entries.set(`${kind}:${tool ?? ""}:${status}`, entry);
  }
  const coverage = [...entries.values()];
  if (config) {
    if (config.secrets?.enabled === false) {
      coverage.push({ kind: "secret-scan", status: "not-run", detail: "Disabled in configuration." });
    }
    if (!config.privateTables?.length) {
      const hasRlsConfig = config.migrationsDir !== undefined || config.privateTables !== undefined;
      coverage.push({
        kind: "static-sql",
        status: hasRlsConfig ? "needs-configuration" : "not-run",
        detail: hasRlsConfig
          ? "No private tables declared. Add a table and ownerColumn to privateTables."
          : "No private tables declared.",
      });
    }
    if (!findings.some((f) => f.category === "api-auth")) {
      coverage.push({
        kind: "http-status", status: "not-run",
        detail: config.apiAuth ? "Requires runChecksAsync." : "No apiAuth routes configured.",
      });
    }
  }
  // Neither generating pgTAP SQL nor matching a policy executes a database test.
  if (config || findings.some((f) => f.category === "rls")) {
    coverage.push({ kind: "live-database", status: "not-run" });
  }
  return coverage;
}

function coverageLines(report: CheckReport): string[] {
  return (report.coverage ?? []).map(({ kind, status, tool, detail }) => {
    const name = tool ?? evidenceLabels[kind];
    return `${name} — ${status.replaceAll("-", " ")}${detail ? `. ${detail}` : ""}`;
  });
}

/**
 * Computes the overall report verdict with strict fail-safe precedence:
 * 1. Confirmed policy failure ("fail") always wins, even if other checks are incomplete or skipped.
 * 2. Any incomplete check ("incomplete") blocks a clean pass.
 * 3. An empty finding list or a run with only skipped checks ("pass" count === 0) is "incomplete".
 * 4. Otherwise ("pass" count >= 1, no "fail", no "incomplete"), the run passes.
 */
export function computeOverallStatus(findings: Finding[]): CheckStatus {
  if (findings.some((f) => f.status === "fail")) return "fail";
  if (findings.some((f) => f.status === "incomplete")) return "incomplete";
  if (!findings.some((f) => f.status === "pass")) return "incomplete";
  return "pass";
}

export function buildReport(params: {
  targetDir: string;
  projectName: string;
  findings: Finding[];
  config?: LuregateConfig;
  coverageLimits?: string[];
}): CheckReport {
  const passed = params.findings.filter((f) => f.status === "pass").length;
  const failed = params.findings.filter((f) => f.status === "fail").length;
  const incomplete = params.findings.filter((f) => f.status === "incomplete").length;
  const skipped = params.findings.filter((f) => f.status === "skipped").length;

  const coverageLimits = [...(params.coverageLimits ?? DEFAULT_COVERAGE_LIMITS)];
  if (skipped > 0) {
    coverageLimits.push(
      `${skipped} optional check(s) were skipped and did not count as passed.`,
    );
  }
  if (passed === 0 && failed === 0) {
    coverageLimits.push(
      "No check completed with a verified pass or fail result; the run cannot pass.",
    );
  }

  return {
    schemaVersion: "0.1.0",
    toolVersion: "0.1.0",
    generatedAt: new Date().toISOString(),
    targetDir: params.targetDir,
    projectName: params.projectName,
    overallStatus: computeOverallStatus(params.findings),
    summary: {
      totalChecks: params.findings.length,
      passed,
      failed,
      incomplete,
      skipped,
    },
    findings: params.findings.map((f) => ({ ...f, evidenceKind: evidenceKinds[f.category] })),
    coverage: collectCoverage(params.findings, params.config),
    coverageLimits,
  };
}

function statusLabel(status: CheckStatus): string {
  if (status === "pass") return "EXECUTED CHECKS PASSED";
  if (status === "fail") return "DELIVERY BLOCKED";
  return "INCOMPLETE CHECK";
}

function statusBadge(status: FindingStatus): string {
  if (status === "pass") return "✓ [OK]";
  if (status === "fail") return "✕ [FAIL]";
  if (status === "skipped") return "○ [SKIPPED]";
  return "! [INCOMPLETE]";
}

function statusTone(status: FindingStatus): AnsiTone {
  if (status === "pass") return "ok";
  if (status === "fail") return "fail";
  if (status === "skipped") return "muted";
  return "lure";
}

export function formatMarkdownReport(report: CheckReport): string {
  const lines: string[] = [];
  lines.push(`## Luregate Security Report · ${report.projectName}`);
  lines.push("");
  lines.push(`**Status:** ${statusBadge(report.overallStatus)} **${statusLabel(report.overallStatus)}**`);
  lines.push(
    `**Summary:** ${report.summary.passed} passed · ${report.summary.failed} failed · ${report.summary.incomplete} incomplete · ${report.summary.skipped} skipped`,
  );
  lines.push("");

  if (report.coverage?.length) {
    lines.push("### Check coverage", "", ...coverageLines(report).map((line) => `- ${line}`), "");
  }
  for (const finding of report.findings) {
    lines.push(`### ${statusBadge(finding.status)} ${finding.ruleId} · ${finding.title}`);
    lines.push("");
    lines.push(finding.summary);
    lines.push("");
    lines.push(`- **Evidence:** \`${finding.evidence}\``);
    if (finding.file) {
      const loc = finding.line ? `${finding.file}:${finding.line}` : finding.file;
      lines.push(`- **Location:** \`${loc}\``);
    }
    if (finding.assistantPrompt) {
      lines.push("");
      lines.push("> **Paste into your coding assistant:**");
      lines.push(`> ${finding.assistantPrompt}`);
    }
    lines.push("");
  }

  lines.push("---");
  lines.push("**V0 coverage limits:**");
  for (const limit of report.coverageLimits) {
    lines.push(`- ${limit}`);
  }

  return lines.join("\n");
}

export function formatTerminalReport(report: CheckReport, useColor = supportsAnsiColor()): string {
  const lines: string[] = [];
  const headerTone = statusTone(report.overallStatus);
  const headerBadge = styleAnsi(statusBadge(report.overallStatus), headerTone, useColor);
  const headerStatus = styleAnsi(statusLabel(report.overallStatus), headerTone, useColor);
  lines.push(
    `${styleAnsi("LUREGATE", "brand", useColor)} · ${styleAnsi(report.projectName, "white", useColor)} :: ${headerBadge} ${headerStatus}`,
  );
  lines.push(
    styleAnsi(
      `Checks: ${report.summary.passed} ok | ${report.summary.failed} failed | ${report.summary.incomplete} incomplete | ${report.summary.skipped} skipped`,
      "muted",
      useColor,
    ),
  );
  lines.push("");

  if (report.coverage?.length) {
    lines.push("Check coverage", ...coverageLines(report).map((line) => `  ${line}`), "");
  }
  for (const f of report.findings) {
    const loc = f.file ? ` (${f.file}${f.line ? `:${f.line}` : ""})` : "";
    const badge = styleAnsi(statusBadge(f.status), statusTone(f.status), useColor);
    lines.push(`${badge} ${styleAnsi(f.ruleId, "white", useColor)} · ${f.title}${styleAnsi(loc, "muted", useColor)}`);
    lines.push(`    ${f.summary}`);
    lines.push(`    ${styleAnsi(`Evidence: ${f.evidence}`, "muted", useColor)}`);
    if (f.assistantPrompt) {
      lines.push(`    ${styleAnsi("Paste into your coding assistant:", "white", useColor)} ${f.assistantPrompt}`);
    }
    lines.push("");
  }

  return lines.join("\n").trimEnd();
}
