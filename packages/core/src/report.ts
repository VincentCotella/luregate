import { styleAnsi, supportsAnsiColor, type AnsiTone } from "./theme.js";
import type { CheckReport, CheckStatus, Finding, FindingStatus } from "./types.js";

export const DEFAULT_COVERAGE_LIMITS = [
  "Checks verify direct SELECT access on declared private tables under application roles (RLS) and offline detection of known server secrets.",
  "V0 does not yet cover write policies (INSERT/UPDATE/DELETE), Storage buckets, or server routes running with service_role privileges.",
];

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
    findings: params.findings,
    coverageLimits,
  };
}

function statusLabel(status: CheckStatus): string {
  if (status === "pass") return "ALL CHECKS PASSED";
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
