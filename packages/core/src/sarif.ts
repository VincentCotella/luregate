import type { CheckReport, Finding } from "./types.js";

function mapSarifLevel(finding: Finding): "error" | "warning" | "note" {
  if (finding.status === "pass" || finding.status === "skipped") return "note";
  if (finding.status === "incomplete") return "warning";
  if (finding.severity === "critical" || finding.severity === "high") return "error";
  return "warning";
}

/**
 * Formats a Luregate CheckReport as SARIF 2.1.0 JSON for native ingestion in
 * GitHub Code Scanning, GitLab Security Dashboard, DefectDojo, and SIEMs.
 *
 * - Only "fail" and "incomplete" findings appear in `runs[0].results`.
 * - "skipped" checks are recorded separately in `runs[0].invocations[0].toolExecutionNotifications`
 *   at level "note" so optional unavailable tools never masquerade as passing checks or false alerts.
 * - `runs[0].invocations[0].executionSuccessful` is false whenever `overallStatus === "incomplete"`
 *   or any check in the run recorded an `"incomplete"` status.
 */
export function formatSarifReport(report: CheckReport): string {
  const uniqueRules = new Map<
    string,
    { id: string; name: string; shortDescription: { text: string }; help: { text: string } }
  >();

  const actionFindings = report.findings.filter(
    (f) => f.status === "fail" || f.status === "incomplete",
  );
  const skippedFindings = report.findings.filter((f) => f.status === "skipped");

  for (const f of actionFindings) {
    if (!uniqueRules.has(f.ruleId)) {
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        name: f.title,
        shortDescription: { text: f.title },
        help: { text: f.assistantPrompt ?? f.summary },
      });
    }
  }

  const results = actionFindings.map((f) => ({
    ruleId: f.ruleId,
    level: mapSarifLevel(f),
    message: {
      text: `${f.summary} Evidence: ${f.evidence}`,
    },
    locations: f.file
      ? [
          {
            physicalLocation: {
              artifactLocation: { uri: f.file },
              ...(f.line ? { region: { startLine: f.line } } : {}),
            },
          },
        ]
      : [],
    properties: {
      category: f.category,
      evidenceKind: f.evidenceKind,
      severity: f.severity,
      status: f.status,
      sourceTool: f.sourceTool ?? "luregate",
    },
  }));

  const toolExecutionNotifications = skippedFindings.map((f) => ({
    descriptor: { id: f.ruleId },
    level: "note" as const,
    message: {
      text: `${f.title}. ${f.summary} Evidence: ${f.evidence}`,
    },
    properties: {
      category: f.category,
      evidenceKind: f.evidenceKind,
      severity: f.severity,
      status: f.status,
      sourceTool: f.sourceTool ?? "luregate",
    },
  }));

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Luregate",
            version: report.toolVersion,
            informationUri: "https://github.com/luregate/luregate",
            rules: [...uniqueRules.values()],
          },
        },
        invocations: [
          {
            executionSuccessful:
              report.overallStatus !== "incomplete" && report.summary.incomplete === 0,
            toolExecutionNotifications,
          },
        ],
        properties: {
          overallStatus: report.overallStatus,
          summary: report.summary,
          coverage: report.coverage,
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
