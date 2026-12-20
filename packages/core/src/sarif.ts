import {
  computeFindingFingerprint,
  FINGERPRINT_ALGORITHM,
  normalizeArtifactPath,
  normalizeLineNumber,
  resolveEvidenceKind,
} from "./ci-ingestion.js";
import { redactSecretText } from "./config-redact.js";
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
 * - Each result includes deterministic `partialFingerprints["luregate/v1"]`
 *   computed strictly from stable non-sensitive fields (never raw evidence,
 *   secrets, timestamps, or absolute checkout directories).
 * - Artifact URIs are normalized to safe repository-relative POSIX paths;
 *   unsafe paths (`..` escapes, absolute paths, URI schemes) are omitted rather
 *   than fabricated or leaked.
 * - Free-text fields are redacted via `redactSecretText`.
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
      const safeTitle = redactSecretText(f.title);
      const safeHelp = redactSecretText(f.assistantPrompt ?? f.summary);
      uniqueRules.set(f.ruleId, {
        id: f.ruleId,
        name: safeTitle,
        shortDescription: { text: safeTitle },
        help: { text: safeHelp },
      });
    }
  }

  const results = actionFindings.map((f) => {
    const normalizedUri = normalizeArtifactPath(f.file);
    const normalizedLine = normalizeLineNumber(f.line);
    const fingerprint = computeFindingFingerprint(f);
    const safeSummary = redactSecretText(f.summary);
    const safeEvidence = redactSecretText(f.evidence);

    return {
      ruleId: f.ruleId,
      level: mapSarifLevel(f),
      message: {
        text: `${safeSummary} Evidence: ${safeEvidence}`,
      },
      partialFingerprints: {
        [FINGERPRINT_ALGORITHM]: fingerprint,
      },
      locations: normalizedUri
        ? [
            {
              physicalLocation: {
                artifactLocation: { uri: normalizedUri },
                ...(normalizedLine !== undefined ? { region: { startLine: normalizedLine } } : {}),
              },
            },
          ]
        : [],
      properties: {
        category: f.category,
        evidenceKind: resolveEvidenceKind(f.category, f.evidenceKind),
        severity: f.severity,
        status: f.status,
        sourceTool: f.sourceTool ?? "luregate",
      },
    };
  });

  const toolExecutionNotifications = skippedFindings.map((f) => ({
    descriptor: { id: f.ruleId },
    level: "note" as const,
    message: {
      text: `${redactSecretText(f.title)}. ${redactSecretText(f.summary)} Evidence: ${redactSecretText(f.evidence)}`,
    },
    properties: {
      category: f.category,
      evidenceKind: resolveEvidenceKind(f.category, f.evidenceKind),
      severity: f.severity,
      status: f.status,
      sourceTool: f.sourceTool ?? "luregate",
    },
  }));

  const hasIncomplete =
    report.overallStatus === "incomplete" ||
    report.summary.incomplete > 0 ||
    actionFindings.some((f) => f.status === "incomplete");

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
            executionSuccessful: !hasIncomplete,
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
