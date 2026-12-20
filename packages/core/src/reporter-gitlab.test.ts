import assert from "node:assert/strict";
import { describe, test } from "node:test";
import {
  BUILTIN_REPORTER_REGISTRY,
  buildReport,
  computeFindingFingerprint,
  extractIngestionFingerprints,
  FINGERPRINT_ALGORITHM,
  formatGitLabSecurityReport,
  GITLAB_SAST_SCHEMA_URI,
  GITLAB_SAST_SCHEMA_VERSION,
  gitlabSastReporter,
  renderReport,
  validateGitLabSecurityReport,
  type CheckReport,
  type Finding,
  type GitLabSecurityReport,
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

// Assembled at runtime so the literal never appears in source and cannot trip secret scanners.
const SYNTHETIC_SECRET = ["sk", "live", "GitlabReporterFakeSecret987654321"].join("_");

const TARGET_DIR = "/workspace/gitlab-sast-fixture";
const PROJECT_NAME = "gitlab-sast-reporter";

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    ruleId: "EXT-TRIVY-CVE-2026-0001",
    category: "scanner",
    status: "fail",
    severity: "high",
    title: "trivy: CVE-2026-0001 in example-lib",
    summary: "Vulnerable dependency installed.",
    evidence: "package-lock.json pins example-lib 1.0.0 with a known CVE.",
    evidenceKind: "external-scanner",
    sourceTool: "trivy",
    file: "package-lock.json",
    ...overrides,
  };
}

function makePassFinding(overrides: Partial<Finding> = {}): Finding {
  return makeFinding({
    ruleId: "LG-SECRETS-OK",
    category: "secrets",
    status: "pass",
    severity: "info",
    title: "No hardcoded secrets detected",
    summary: "No synthetic secret pattern matched in application code.",
    evidence: "Scanned 12 files; no matches.",
    evidenceKind: "secret-scan",
    sourceTool: "luregate-secrets",
    file: undefined,
    ...overrides,
  });
}

function makeIncompleteFinding(overrides: Partial<Finding> = {}): Finding {
  return makeFinding({
    ruleId: "LG-API-003",
    category: "api-auth",
    status: "incomplete",
    severity: "medium",
    title: "API authentication probe did not complete",
    summary: "Probe timed out before a verified response.",
    evidence: "GET /health -> timeout after 2000ms",
    evidenceKind: "http-status",
    sourceTool: "luregate-api-auth",
    file: undefined,
    ...overrides,
  });
}

function makeSkippedFinding(overrides: Partial<Finding> = {}): Finding {
  return makeFinding({
    ruleId: "LG-RLS-007",
    category: "rls",
    status: "skipped",
    severity: "info",
    title: "Optional RLS policy check skipped",
    summary: "Check disabled by project configuration.",
    evidence: "Disabled via luregate.config (rls.optionalPolicies).",
    evidenceKind: "static-sql",
    sourceTool: "luregate-rls",
    file: undefined,
    ...overrides,
  });
}

function buildFixtureReport(findings: Finding[]): CheckReport {
  return buildReport({ projectName: PROJECT_NAME, targetDir: TARGET_DIR, findings });
}

function parseGitLab(rendered: string): GitLabSecurityReport {
  return JSON.parse(rendered) as GitLabSecurityReport;
}

function assertValidGitLabSast(rendered: string): GitLabSecurityReport {
  const validation = validateGitLabSecurityReport(rendered);
  assert.equal(validation.target, "gitlab-sast");
  assert.deepEqual(validation.errors, []);
  assert.equal(validation.valid, true);
  return parseGitLab(rendered);
}

describe("gitlabSastReporter (pure GitLab SAST adapter)", () => {
  test("is resolvable from BUILTIN_REPORTER_REGISTRY as a frozen pure adapter and matches formatGitLabSecurityReport", () => {
    assert.equal(gitlabSastReporter.id, "gitlab-sast");
    assert.equal(gitlabSastReporter.format, "gitlab-sast");
    assert.equal(gitlabSastReporter.apiVersion, 1);
    assert.equal(gitlabSastReporter.kind, "reporter");
    assert.equal(gitlabSastReporter.version, "1.0.0");
    assert.equal(gitlabSastReporter.contentType, "application/json");
    assert.deepEqual(gitlabSastReporter.capabilities, {
      filesystem: "none",
      network: false,
      subprocess: false,
    });

    assert.equal(BUILTIN_REPORTER_REGISTRY.has("gitlab-sast"), true);
    assert.ok(BUILTIN_REPORTER_REGISTRY.ids().includes("gitlab-sast"));
    assert.ok(BUILTIN_REPORTER_REGISTRY.formats().includes("gitlab-sast"));

    const registered = BUILTIN_REPORTER_REGISTRY.get("gitlab-sast");
    assert.ok(registered);
    assert.equal(registered.id, gitlabSastReporter.id);
    assert.equal(registered.format, gitlabSastReporter.format);
    assert.equal(registered.contentType, gitlabSastReporter.contentType);
    assert.deepEqual(registered.capabilities, gitlabSastReporter.capabilities);
    assert.equal(Object.isFrozen(registered), true);
    assert.equal(Object.isFrozen(registered.capabilities), true);
    assert.equal(BUILTIN_REPORTER_REGISTRY.getById("gitlab-sast"), registered);

    // Existing formats keep their relative order; the new format is appended.
    assert.deepEqual(BUILTIN_REPORTER_REGISTRY.formats().slice(0, 4), [
      "json",
      "markdown",
      "sarif",
      "terminal",
    ]);

    const frozenReport = deepFreeze(
      buildFixtureReport([makePassFinding(), makeFinding({ file: ".\\src\\app.ts", line: 42 })]),
    );
    const snapshot = structuredClone(frozenReport);

    const direct = gitlabSastReporter.render(frozenReport);
    assert.equal(direct, formatGitLabSecurityReport(frozenReport));
    assert.equal(registered.render(frozenReport), direct);
    assert.equal(renderReport(frozenReport, "gitlab-sast"), direct);
    assert.equal(BUILTIN_REPORTER_REGISTRY.getById("gitlab-sast")?.render(frozenReport), direct);

    // Pure rendering is deterministic and never mutates the (deep-frozen) input report.
    assert.equal(gitlabSastReporter.render(frozenReport), direct);
    assert.deepEqual(frozenReport, snapshot);

    assert.throws(
      () => renderReport(frozenReport, "webhook"),
      /Unsupported report format "webhook"\. Supported formats: json, markdown, sarif, terminal, gitlab-sast\./,
    );
  });

  test("renders a clean passing report with zero vulnerabilities and scan.status success", () => {
    const report = buildFixtureReport([makePassFinding()]);
    assert.equal(report.overallStatus, "pass");

    const doc = assertValidGitLabSast(renderReport(report, "gitlab-sast"));
    assert.equal(doc.version, GITLAB_SAST_SCHEMA_VERSION);
    assert.equal(doc.schema, GITLAB_SAST_SCHEMA_URI);
    assert.deepEqual(doc.vulnerabilities, []);
    assert.equal(doc.scan.type, "sast");
    assert.equal(doc.scan.status, "success");
    assert.equal(doc.scan.messages, undefined);
    assert.equal(doc.scan.start_time, report.generatedAt.slice(0, 19));
    assert.equal(doc.scan.end_time, report.generatedAt.slice(0, 19));
    assert.equal(doc.scan.analyzer.id, "luregate");
    assert.equal(doc.scan.scanner.id, "luregate");
    assert.equal(doc.scan.scanner.name, "Luregate");
    assert.equal(doc.scan.scanner.vendor.name, "Luregate");
    assert.equal(doc.scan.scanner.version, report.toolVersion);
    assert.deepEqual(extractIngestionFingerprints(gitlabSastReporter.render(report)), []);
  });

  test("emits exactly one vulnerability per confirmed fail finding with luregate/v1 fingerprint parity", () => {
    const report = buildFixtureReport([
      makeFinding({ file: ".\\src\\app.ts", line: 42 }),
      makeFinding({
        ruleId: "LG-RLS-002",
        category: "rls",
        severity: "critical",
        evidenceKind: "static-sql",
        sourceTool: "luregate-rls",
        title: "Table invoices lacks a row-level security policy",
        summary: "Row-level security is disabled on a tenant table.",
        evidence: "ALTER TABLE invoices NO ROW LEVEL SECURITY;",
        file: "db/migrations/001.sql",
        line: 7,
      }),
      makeFinding({ file: ".\\src\\app.ts", line: 42 }),
      makePassFinding(),
    ]);
    assert.equal(report.overallStatus, "fail");
    assert.equal(report.summary.failed, 3);
    assert.equal(report.summary.passed, 1);

    const rendered = gitlabSastReporter.render(report);
    const doc = assertValidGitLabSast(rendered);
    assert.equal(doc.vulnerabilities.length, 3);
    assert.equal(doc.scan.status, "success");
    assert.equal(doc.scan.messages, undefined);

    const fingerprints = report.findings
      .filter((f) => f.status === "fail")
      .map((f) => computeFindingFingerprint(f));
    assert.equal(new Set(fingerprints).size, 2);
    assert.deepEqual(
      doc.vulnerabilities.map((v) => v.cve),
      fingerprints,
    );
    assert.deepEqual(doc.vulnerabilities.map((v) => v.id), [
      fingerprints[0],
      fingerprints[1],
      `${fingerprints[2]}:2`,
    ]);
    assert.deepEqual(extractIngestionFingerprints(rendered), fingerprints);

    const [trivy, rls, trivyDuplicate] = doc.vulnerabilities;
    assert.ok(trivy && rls && trivyDuplicate);

    assert.equal(trivy.name, "trivy: CVE-2026-0001 in example-lib");
    assert.equal(
      trivy.description,
      "Vulnerable dependency installed. Evidence: package-lock.json pins example-lib 1.0.0 with a known CVE.",
    );
    assert.equal(trivy.severity, "High");
    assert.deepEqual(trivy.location, { file: "src/app.ts", start_line: 42 });
    assert.equal(Object.hasOwn(trivy, "solution"), false);
    assert.deepEqual(
      trivy.identifiers.map((i) => [i.type, i.name, i.value]),
      [
        ["luregate_rule_id", "Luregate EXT-TRIVY-CVE-2026-0001", "EXT-TRIVY-CVE-2026-0001"],
        ["luregate_fingerprint", FINGERPRINT_ALGORITHM, fingerprints[0]],
        ["cve", "CVE-2026-0001", "CVE-2026-0001"],
      ],
    );
    assert.equal(trivy.identifiers[0]?.url, "https://github.com/luregate/luregate");
    assert.deepEqual(trivy.details, {
      fingerprint_algorithm: { type: "text", name: "Fingerprint Algorithm", value: FINGERPRINT_ALGORITHM },
      evidence_kind: { type: "text", name: "Evidence Kind", value: "external-scanner" },
      source_tool: { type: "text", name: "Source Tool", value: "trivy" },
      category: { type: "text", name: "Category", value: "scanner" },
    });

    assert.equal(rls.severity, "Critical");
    assert.deepEqual(rls.location, { file: "db/migrations/001.sql", start_line: 7 });
    assert.equal(rls.details.evidence_kind.value, "static-sql");
    assert.equal(rls.details.source_tool.value, "luregate-rls");
    assert.equal(rls.details.category.value, "rls");
    assert.equal(rls.identifiers.some((i) => i.type === "cve"), false);

    // Duplicate fingerprints keep the stable cve but get a unique ":2" id so validation passes.
    assert.equal(trivyDuplicate.cve, fingerprints[2]);
    assert.equal(trivyDuplicate.id, `${fingerprints[2]}:2`);
    assert.equal(trivyDuplicate.cve, trivy.cve);
  });

  test("fails closed: incomplete reports never emit scan.status success", () => {
    // Explicit incomplete check -> fatal scan message, never a vulnerability.
    const incomplete = buildFixtureReport([makePassFinding(), makeIncompleteFinding()]);
    assert.equal(incomplete.overallStatus, "incomplete");

    const docIncomplete = assertValidGitLabSast(renderReport(incomplete, "gitlab-sast"));
    assert.equal(docIncomplete.scan.status, "failure");
    assert.deepEqual(docIncomplete.vulnerabilities, []);
    assert.deepEqual(
      docIncomplete.scan.messages?.map((m) => m.level),
      ["fatal"],
    );
    assert.match(
      docIncomplete.scan.messages?.[0]?.value ?? "",
      /^Incomplete check LG-API-003 \(http-status\): API authentication probe did not complete\. /,
    );

    // overallStatus incomplete with a stale summary (no incomplete findings) still fails closed.
    const staleSummary: CheckReport = {
      ...buildFixtureReport([makePassFinding()]),
      overallStatus: "incomplete",
    };
    const docStale = assertValidGitLabSast(renderReport(staleSummary, "gitlab-sast"));
    assert.equal(docStale.scan.status, "failure");
    assert.deepEqual(docStale.vulnerabilities, []);
    assert.deepEqual(
      docStale.scan.messages?.map((m) => m.level),
      ["fatal"],
    );
    assert.match(
      docStale.scan.messages?.[0]?.value ?? "",
      /^Scan incomplete: no check completed with a verified pass or fail result/,
    );

    // A failing run that also contains an incomplete check never reports success either.
    const failPlusIncomplete = buildFixtureReport([
      makeFinding(),
      makeIncompleteFinding(),
      makeSkippedFinding(),
    ]);
    assert.equal(failPlusIncomplete.overallStatus, "fail");
    const docMixed = assertValidGitLabSast(renderReport(failPlusIncomplete, "gitlab-sast"));
    assert.equal(docMixed.scan.status, "failure");
    assert.equal(docMixed.vulnerabilities.length, 1);
    assert.deepEqual(
      docMixed.scan.messages?.map((m) => m.level),
      ["fatal", "warn"],
    );
  });

  test("skipped-only reports never fabricate vulnerabilities and fail closed", () => {
    const skippedOnly = buildFixtureReport([makeSkippedFinding()]);
    assert.equal(skippedOnly.overallStatus, "incomplete");
    assert.equal(skippedOnly.summary.passed, 0);
    assert.equal(skippedOnly.summary.failed, 0);

    const doc = assertValidGitLabSast(renderReport(skippedOnly, "gitlab-sast"));
    assert.equal(doc.scan.status, "failure");
    assert.deepEqual(doc.vulnerabilities, []);
    assert.deepEqual(
      doc.scan.messages?.map((m) => m.level),
      ["warn", "fatal"],
    );
    assert.match(
      doc.scan.messages?.[0]?.value ?? "",
      /^Skipped optional check LG-RLS-007 \(static-sql\): Optional RLS policy check skipped\. /,
    );

    // Skipped checks alongside a verified pass: success with an informational message, still no vulnerabilities.
    const passPlusSkipped = buildFixtureReport([makePassFinding(), makeSkippedFinding()]);
    assert.equal(passPlusSkipped.overallStatus, "pass");
    const docPass = assertValidGitLabSast(renderReport(passPlusSkipped, "gitlab-sast"));
    assert.equal(docPass.scan.status, "success");
    assert.deepEqual(docPass.vulnerabilities, []);
    assert.deepEqual(
      docPass.scan.messages?.map((m) => m.level),
      ["info"],
    );
  });

  test("redacts synthetic secrets from every free-text field while keeping structural fields intact", () => {
    const report = buildFixtureReport([
      makeFinding({
        title: `Hardcoded key ${SYNTHETIC_SECRET} in config`,
        summary: `Found ${SYNTHETIC_SECRET} committed to the repository.`,
        evidence: `src/config.ts:3 -> ${SYNTHETIC_SECRET}`,
        assistantPrompt: `Revoke ${SYNTHETIC_SECRET} and move it to an environment variable.`,
        file: "src/config.ts",
        line: 3,
      }),
      makeIncompleteFinding({
        title: `Probe aborted for ${SYNTHETIC_SECRET}`,
        summary: `Upstream rejected ${SYNTHETIC_SECRET}.`,
        evidence: `Authorization: Bearer ${SYNTHETIC_SECRET}`,
      }),
      makeSkippedFinding({
        title: `Skipped check for ${SYNTHETIC_SECRET}`,
        summary: `${SYNTHETIC_SECRET} handling disabled.`,
        evidence: `Ignored ${SYNTHETIC_SECRET}.`,
      }),
    ]);
    // The input report still carries the secret, so redaction must come from the reporter itself.
    assert.equal(JSON.stringify(report).includes(SYNTHETIC_SECRET), true);

    const rendered = renderReport(report, "gitlab-sast");
    assert.equal(rendered.includes(SYNTHETIC_SECRET), false);
    assert.equal(rendered.includes("[REDACTED]"), true);

    const doc = assertValidGitLabSast(rendered);
    assert.equal(doc.scan.status, "failure");
    assert.equal(doc.vulnerabilities.length, 1);

    const [vuln] = doc.vulnerabilities;
    assert.ok(vuln);
    assert.equal(vuln.name, "Hardcoded key [REDACTED] in config");
    assert.equal(
      vuln.description,
      "Found [REDACTED] committed to the repository. Evidence: src/config.ts:3 -> [REDACTED]",
    );
    assert.equal(vuln.solution, "Revoke [REDACTED] and move it to an environment variable.");
    assert.equal(vuln.severity, "High");
    assert.deepEqual(vuln.location, { file: "src/config.ts", start_line: 3 });
    assert.equal(vuln.details.category.value, "scanner");
    assert.equal(vuln.details.source_tool.value, "trivy");
    assert.equal(vuln.cve, computeFindingFingerprint(report.findings[0]!));

    const messages = doc.scan.messages ?? [];
    assert.equal(messages.length, 2);
    for (const message of messages) {
      assert.equal(message.value.includes(SYNTHETIC_SECRET), false);
      assert.equal(message.value.includes("[REDACTED]"), true);
    }
  });

  test("omits unsafe artifact locations instead of fabricating them and stays valid", () => {
    const report = buildFixtureReport([
      makeFinding({ ruleId: "LG-UNSAFE-ABS", file: "/etc/app/config.ts", line: 7 }),
      makeFinding({ ruleId: "LG-UNSAFE-ESC", file: "../outside.ts", line: 7 }),
      makeFinding({ ruleId: "LG-UNSAFE-URI", file: "file:///workspace/app/src/a.ts", line: 7 }),
      makeFinding({ ruleId: "LG-UNSAFE-LINE", file: "src/ok.ts", line: 0 }),
    ]);
    assert.equal(report.overallStatus, "fail");

    const doc = assertValidGitLabSast(gitlabSastReporter.render(report));
    assert.deepEqual(
      doc.vulnerabilities.map((v) => v.location),
      [{}, {}, {}, { file: "src/ok.ts" }],
    );
    assert.deepEqual(
      doc.vulnerabilities.map((v) => v.cve),
      report.findings.map((f) => computeFindingFingerprint(f)),
    );
  });
});
