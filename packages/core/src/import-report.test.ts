import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  BUILTIN_REPORTER_REGISTRY,
  buildReport,
  createReporterRegistry,
  EXTERNAL_SCANNER_TOOLS,
  formatMarkdownReport,
  formatSarifReport,
  formatTerminalReport,
  importExternalReport,
  importExternalReports,
  renderReport,
  type CheckReport,
  type ExternalScannerTool,
  type ReporterAdapter,
} from "./index.js";

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    Object.freeze(value);
    for (const child of Object.values(value as Record<string, unknown>)) {
      deepFreeze(child);
    }
  }
  return value;
}

const SYNTHETIC_SECRET = ["sk_live_", "importTestFakeSecretValue987654321"].join("");

describe("Pure reporter contract and registry", () => {
  test("BUILTIN_REPORTER_REGISTRY registers 5 unique pure adapters", () => {
    assert.equal(BUILTIN_REPORTER_REGISTRY.size, 5);
    assert.deepEqual(BUILTIN_REPORTER_REGISTRY.ids(), [
      "json",
      "markdown",
      "sarif",
      "terminal",
      "gitlab-sast",
    ]);
    assert.deepEqual(BUILTIN_REPORTER_REGISTRY.formats(), [
      "json",
      "markdown",
      "sarif",
      "terminal",
      "gitlab-sast",
    ]);

    for (const adapter of BUILTIN_REPORTER_REGISTRY.list()) {
      assert.equal(adapter.apiVersion, 1);
      assert.equal(adapter.kind, "reporter");
      assert.ok(adapter.version.length > 0);
      assert.ok(adapter.contentType.length > 0);
      assert.deepEqual(adapter.capabilities, {
        filesystem: "none",
        network: false,
        subprocess: false,
      });
      assert.equal(Object.isFrozen(adapter), true);
      assert.equal(Object.isFrozen(adapter.capabilities), true);
    }
  });

  test("renderReport matches built-in formatters, does not mutate input, and rejects unknown formats", () => {
    const report: CheckReport = deepFreeze(
      buildReport({
        projectName: "pure-reporter-test",
        targetDir: "/workspace/app",
        findings: [
          {
            ruleId: "EXT-TRIVY-CVE-2026-0001",
            category: "scanner",
            status: "fail",
            severity: "high",
            sourceTool: "trivy",
            title: "trivy: CVE-2026-0001 in pkg",
            summary: "Vulnerable dependency.",
            evidence: "Imported from a saved report, not executed by Luregate.",
            file: "package-lock.json",
          },
        ],
      }),
    );

    const snapshot = structuredClone(report);

    assert.equal(renderReport(report, "json"), JSON.stringify(report, null, 2));
    assert.equal(renderReport(report, "markdown"), formatMarkdownReport(report));
    assert.equal(renderReport(report, "sarif"), formatSarifReport(report));
    assert.equal(renderReport(report, "terminal"), formatTerminalReport(report));
    assert.deepEqual(report, snapshot);

    assert.throws(
      () => renderReport(report, "webhook"),
      /Unsupported report format "webhook"/,
    );
  });

  test("createReporterRegistry rejects duplicate ids/formats and impure delivery capabilities", () => {
    const validCustom: ReporterAdapter = {
      id: "custom-text",
      version: "0.1.0",
      apiVersion: 1,
      kind: "reporter",
      format: "custom",
      contentType: "text/plain",
      capabilities: { filesystem: "none", network: false, subprocess: false },
      render: (r) => `${r.projectName}:${r.overallStatus}`,
    };

    const registry = createReporterRegistry([validCustom]);
    assert.equal(registry.size, 1);
    assert.equal(registry.get("custom")?.id, "custom-text");
    assert.equal(registry.getById("custom-text")?.format, "custom");

    const sampleReport = buildReport({
      projectName: "demo",
      targetDir: ".",
      findings: [],
    });
    assert.equal(renderReport(sampleReport, "custom", registry), "demo:incomplete");

    assert.throws(
      () => createReporterRegistry([validCustom, { ...validCustom, format: "other" }]),
      /Duplicate reporter id/,
    );
    assert.throws(
      () => createReporterRegistry([validCustom, { ...validCustom, id: "other-id" }]),
      /Duplicate reporter format/,
    );
    assert.throws(
      () =>
        createReporterRegistry([
          {
            ...validCustom,
            capabilities: { filesystem: "none", network: true, subprocess: false } as unknown as ReporterAdapter["capabilities"],
          },
        ]),
      /must be pure/,
    );
    assert.throws(
      () =>
        createReporterRegistry([
          {
            ...validCustom,
            capabilities: { filesystem: "read", network: false, subprocess: false } as unknown as ReporterAdapter["capabilities"],
          },
        ]),
      /must be pure/,
    );
    assert.throws(
      () =>
        createReporterRegistry([
          {
            ...validCustom,
            capabilities: { filesystem: "none", network: false, subprocess: true } as unknown as ReporterAdapter["capabilities"],
          },
        ]),
      /must be pure/,
    );
  });
});

describe("Offline external report importer", () => {
  const cleanPayloads: Record<ExternalScannerTool, string> = {
    gitleaks: "[]",
    betterleaks: JSON.stringify({
      schema_version: "1",
      findings: [],
      scan: { state: "complete", num_findings: 0 },
    }),
    trivy: JSON.stringify({ SchemaVersion: 2, Results: [] }),
    opengrep: JSON.stringify({ results: [] }),
    semgrep: JSON.stringify({ results: [] }),
    nuclei: JSON.stringify({
      "template-id": "info-banner",
      "matched-at": "https://staging.example.invalid",
      info: { name: "Server header", severity: "info" },
    }),
  };

  const findingPayloads: Record<ExternalScannerTool, string> = {
    gitleaks: JSON.stringify([
      {
        RuleID: "generic-api-key",
        Description: `Leaked key ${SYNTHETIC_SECRET}`,
        File: "src/config.ts",
        StartLine: 12,
        Secret: SYNTHETIC_SECRET,
      },
    ]),
    betterleaks: JSON.stringify({
      schema_version: "1",
      findings: [
        {
          rule_id: "stripe-key",
          description: `Found ${SYNTHETIC_SECRET}`,
          location: { path: "src/pay.ts", start_line: 7 },
          match: { value: SYNTHETIC_SECRET },
        },
      ],
      scan: { state: "complete", num_findings: 1 },
    }),
    trivy: JSON.stringify({
      SchemaVersion: 2,
      Results: [
        {
          Target: "package-lock.json",
          Vulnerabilities: [
            {
              VulnerabilityID: "CVE-2026-1234",
              PkgName: "example-lib",
              InstalledVersion: "1.0.0",
              FixedVersion: "1.0.1",
              Severity: "HIGH",
              Title: `Title mentioning ${SYNTHETIC_SECRET}`,
            },
          ],
        },
      ],
    }),
    opengrep: JSON.stringify({
      results: [
        {
          check_id: "js.sql-injection",
          path: "src/db.ts",
          start: { line: 42 },
          extra: { severity: "ERROR", message: `Unsafe query with ${SYNTHETIC_SECRET}` },
        },
      ],
    }),
    semgrep: JSON.stringify({
      results: [
        {
          check_id: "py.eval-use",
          path: "app.py",
          start: { line: 9 },
          extra: { severity: "ERROR", message: `Avoid eval with ${SYNTHETIC_SECRET}` },
        },
      ],
    }),
    nuclei: JSON.stringify({
      "template-id": "exposed-env",
      "matched-at": "https://user:pass@staging.example.invalid/.env?token=secretvalue123",
      info: {
        name: "Exposed .env file",
        severity: "critical",
        description: `Sensitive file with ${SYNTHETIC_SECRET}`,
      },
    }),
  };

  test("handles clean, finding, malformed, and empty reports across all 6 tools", () => {
    assert.equal(EXTERNAL_SCANNER_TOOLS.length, 6);

    for (const tool of EXTERNAL_SCANNER_TOOLS) {
      // Clean valid report -> explicit pass with imported provenance wording
      const cleanReport = importExternalReport({
        tool,
        content: cleanPayloads[tool],
        sourcePath: `reports/${tool}.out`,
      });
      assert.equal(cleanReport.overallStatus, "pass", `${tool} clean should pass`);
      assert.equal(cleanReport.summary.passed, 1);
      assert.equal(cleanReport.summary.failed, 0);
      assert.equal(cleanReport.summary.incomplete, 0);
      assert.equal(cleanReport.findings[0]?.ruleId, `EXT-${tool.toUpperCase()}-IMPORT-OK`);
      assert.equal(cleanReport.findings[0]?.category, "scanner");
      assert.equal(cleanReport.findings[0]?.status, "pass");
      assert.equal(cleanReport.findings[0]?.sourceTool, tool);
      assert.match(
        cleanReport.findings[0]!.evidence,
        /imported from a saved report, not executed by Luregate/i,
      );
      assert.ok(
        cleanReport.coverageLimits.some((line) => /did not execute the scanners/i.test(line)),
      );
      assert.ok(
        cleanReport.coverageLimits.some((line) => /freshness/i.test(line)),
      );

      // Valid report with findings -> fail + secret redaction + imported wording
      const failReport = importExternalReport({
        tool,
        content: findingPayloads[tool],
        sourcePath: `reports/${tool}.out`,
      });
      assert.equal(failReport.overallStatus, "fail", `${tool} finding should fail`);
      assert.ok(failReport.summary.failed >= 1);
      const failJson = JSON.stringify(failReport);
      assert.equal(failJson.includes(SYNTHETIC_SECRET), false, `${tool} leaked synthetic secret`);
      assert.match(
        failReport.findings[0]!.evidence,
        /imported from a saved report, not executed by Luregate/i,
      );

      // Malformed payload -> EXT-<TOOL>-INVALID-REPORT (incomplete), never pass
      const malformedReport = importExternalReport({
        tool,
        content: `{ not valid json ${SYNTHETIC_SECRET}`,
        sourcePath: `reports/${tool}-${SYNTHETIC_SECRET}.bad`,
      });
      assert.equal(malformedReport.overallStatus, "incomplete", `${tool} malformed must be incomplete`);
      assert.equal(malformedReport.findings[0]?.ruleId, `EXT-${tool.toUpperCase()}-INVALID-REPORT`);
      assert.equal(malformedReport.findings[0]?.status, "incomplete");
      assert.equal(
        JSON.stringify(malformedReport).includes(SYNTHETIC_SECRET),
        false,
        `${tool} malformed leaked synthetic secret`,
      );

      // Empty / whitespace string -> EXT-<TOOL>-INVALID-REPORT (incomplete), never pass (including nuclei!)
      for (const empty of ["", "   \n\t  "]) {
        const emptyReport = importExternalReport({
          tool,
          content: empty,
          sourcePath: `reports/${tool}.empty`,
        });
        assert.equal(emptyReport.overallStatus, "incomplete", `${tool} empty must be incomplete`);
        assert.equal(emptyReport.findings[0]?.ruleId, `EXT-${tool.toUpperCase()}-INVALID-REPORT`);
        assert.equal(emptyReport.findings[0]?.status, "incomplete");
      }
    }
  });

  test("preserves partial reports alongside valid findings with incomplete status", () => {
    // Partial with 0 fail findings -> overallStatus incomplete
    const partialOnly = importExternalReport({
      tool: "opengrep",
      content: JSON.stringify({
        results: [],
        errors: [{ level: "error", code: 2, message: `crash with ${SYNTHETIC_SECRET}` }],
      }),
    });
    assert.equal(partialOnly.overallStatus, "incomplete");
    assert.equal(partialOnly.summary.incomplete, 1);
    assert.equal(partialOnly.findings[0]?.ruleId, "EXT-OPENGREP-PARTIAL-REPORT");
    assert.equal(JSON.stringify(partialOnly).includes(SYNTHETIC_SECRET), false);

    // Partial with 1 valid fail finding -> overallStatus fail, partial finding retained
    const partialWithFinding = importExternalReport({
      tool: "trivy",
      content: JSON.stringify({
        SchemaVersion: 2,
        Results: [
          {
            Target: "Dockerfile",
            Vulnerabilities: [
              {
                VulnerabilityID: "CVE-2026-9999",
                PkgName: "openssl",
                InstalledVersion: "1.0",
                Severity: "CRITICAL",
              },
            ],
            Secrets: [{ RuleID: "aws-key", Match: SYNTHETIC_SECRET }],
          },
        ],
      }),
    });
    assert.equal(partialWithFinding.overallStatus, "fail");
    assert.equal(partialWithFinding.summary.failed, 1);
    assert.equal(partialWithFinding.summary.incomplete, 1);
    assert.ok(
      partialWithFinding.findings.some((f) => f.ruleId === "EXT-TRIVY-PARTIAL-REPORT" && f.status === "incomplete"),
    );
    assert.equal(JSON.stringify(partialWithFinding).includes(SYNTHETIC_SECRET), false);

    // Betterleaks v2 incomplete scan state
    const partialBetterleaks = importExternalReport({
      tool: "betterleaks",
      content: JSON.stringify({
        schema_version: "1",
        findings: [],
        scan: { state: "partial", num_findings: 0 },
      }),
    });
    assert.equal(partialBetterleaks.overallStatus, "incomplete");
    assert.equal(partialBetterleaks.findings[0]?.ruleId, "EXT-BETTERLEAKS-PARTIAL-REPORT");
  });

  test("applies minSeverity threshold on supported tools", () => {
    const trivyMedium = JSON.stringify({
      SchemaVersion: 2,
      Results: [
        {
          Target: "package-lock.json",
          Vulnerabilities: [
            { VulnerabilityID: "CVE-2026-0100", PkgName: "minor-pkg", Severity: "MEDIUM" },
          ],
        },
      ],
    });

    const filteredPass = importExternalReport({
      tool: "trivy",
      content: trivyMedium,
      minSeverity: "high",
    });
    assert.equal(filteredPass.overallStatus, "pass");
    assert.equal(filteredPass.findings[0]?.ruleId, "EXT-TRIVY-IMPORT-OK");
    assert.match(filteredPass.findings[0]!.evidence, /minSeverity: high/);

    const mediumFail = importExternalReport({
      tool: "trivy",
      content: trivyMedium,
      minSeverity: "medium",
    });
    assert.equal(mediumFail.overallStatus, "fail");
    assert.equal(mediumFail.findings[0]?.ruleId, "EXT-TRIVY-CVE-2026-0100");
  });

  test("aggregates multiple reports with fail > incomplete > pass precedence and rejects empty report lists", () => {
    // Empty reports list -> incomplete, never pass
    const empty = importExternalReports({
      projectName: "empty-import",
      targetDir: "/workspace",
      reports: [],
    });
    assert.equal(empty.overallStatus, "incomplete");
    assert.equal(empty.summary.totalChecks, 0);

    // pass + incomplete -> incomplete
    const passPlusIncomplete = importExternalReports({
      projectName: "mixed-incomplete",
      targetDir: "/workspace",
      reports: [
        { tool: "gitleaks", content: "[]" },
        { tool: "semgrep", content: "{bad" },
      ],
    });
    assert.equal(passPlusIncomplete.overallStatus, "incomplete");
    assert.equal(passPlusIncomplete.summary.passed, 1);
    assert.equal(passPlusIncomplete.summary.incomplete, 1);

    // pass + incomplete + fail -> fail
    const failWins = importExternalReports({
      projectName: `proj-${SYNTHETIC_SECRET}`,
      targetDir: `/tmp/${SYNTHETIC_SECRET}`,
      reports: [
        { tool: "gitleaks", content: "[]" },
        { tool: "semgrep", content: "{bad" },
        {
          tool: "trivy",
          content: JSON.stringify({
            SchemaVersion: 2,
            Results: [
              {
                Target: "lock.json",
                Vulnerabilities: [{ VulnerabilityID: "CVE-2026-5555", PkgName: "foo", Severity: "CRITICAL" }],
              },
            ],
          }),
        },
      ],
    });
    assert.equal(failWins.overallStatus, "fail");
    assert.equal(failWins.summary.passed, 1);
    assert.equal(failWins.summary.incomplete, 1);
    assert.equal(failWins.summary.failed, 1);
    assert.equal(JSON.stringify(failWins).includes(SYNTHETIC_SECRET), false);

    // Runtime unsupported tool -> incomplete finding, never throws
    const unknown = importExternalReport({
      tool: "unknown-tool" as ExternalScannerTool,
      content: "[]",
    });
    assert.equal(unknown.overallStatus, "incomplete");
    assert.equal(unknown.findings[0]?.ruleId, "EXT-UNKNOWN-TOOL-INVALID-REPORT");
  });
});
