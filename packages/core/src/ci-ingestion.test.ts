import assert from "node:assert/strict";
import { resolve } from "node:path";
import test from "node:test";
import {
  buildGitLabSecurityReport,
  compareDefectDojoReimport,
  computeFindingFingerprint,
  extractIngestionFingerprints,
  FINGERPRINT_ALGORITHM,
  formatGitLabSecurityReport,
  GITLAB_SAST_SCHEMA_URI,
  GITLAB_SAST_SCHEMA_VERSION,
  GITLAB_SEVERITIES,
  normalizeArtifactPath,
  validateGitHubSarifDocument,
  validateGitLabSecurityReport,
  type GitLabSecurityReport,
} from "./ci-ingestion.js";
import { runChecks } from "./index.js";
import { buildReport } from "./report.js";
import { formatSarifReport } from "./sarif.js";
import type { CheckReport, Finding } from "./types.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    ruleId: "SEC-01",
    category: "secrets",
    status: "fail",
    severity: "critical",
    title: "Hardcoded secret detected in source",
    summary: "A synthetic server credential pattern was matched in application code.",
    evidence: "src/a.ts:12 -> matched synthetic secret pattern",
    evidenceKind: "secret-scan",
    sourceTool: "luregate-secrets",
    file: "src/a.ts",
    line: 12,
    assistantPrompt: "Move the secret to an environment variable and revoke it.",
    ...overrides,
  };
}

function makeReport(findings: Finding[], overrides: Partial<CheckReport> = {}): CheckReport {
  const base = buildReport({
    targetDir: "/workspace/project-alpha",
    projectName: "ci-ingestion-fixture",
    findings,
  });
  return {
    ...base,
    ...overrides,
  };
}

test("normalizeArtifactPath normalizes portable POSIX paths and rejects unsafe inputs", () => {
  assert.equal(normalizeArtifactPath("src/a.ts"), "src/a.ts");
  assert.equal(normalizeArtifactPath("./src/a.ts"), "src/a.ts");
  assert.equal(normalizeArtifactPath("./src\\a.ts"), "src/a.ts");
  assert.equal(normalizeArtifactPath(".\\src\\nested\\..\\a.ts"), "src/a.ts");
  assert.equal(normalizeArtifactPath("././src//./nested///a.ts"), "src/nested/a.ts");
  assert.equal(normalizeArtifactPath("Dockerfile"), "Dockerfile");
  assert.equal(normalizeArtifactPath("src/a.ts/"), "src/a.ts");

  // Empty, dot-only, traversal escapes, absolute paths, URI schemes, and control chars return undefined
  for (const unsafe of [
    undefined,
    "",
    "   ",
    ".",
    "./",
    "..",
    "../outside.ts",
    "src/../../outside.ts",
    "/etc/passwd",
    "/home/runner/work/repo/src/a.ts",
    "C:\\Users\\dev\\repo\\src\\a.ts",
    "C:/repo/src/a.ts",
    "d:relative-drive.ts",
    "\\\\server\\share\\file.ts",
    "//server/share/file.ts",
    "file:///workspace/src/a.ts",
    "file:/etc/passwd",
    "https://example.invalid/src/a.ts",
    "src/bad\0file.ts",
    "src/bad\nfile.ts",
  ]) {
    assert.equal(normalizeArtifactPath(unsafe), undefined, `Expected unsafe path to be omitted: ${String(unsafe)}`);
  }
});

test("GitHub Code Scanning (SARIF 2.1.0): structure, normalized URIs, partialFingerprints, invocations, and skipped isolation", () => {
  const report = makeReport([
    makeFinding({
      ruleId: "SEC-01",
      file: "./src\\config\\keys.ts",
      line: 14,
      severity: "critical",
    }),
    makeFinding({
      ruleId: "RLS-02",
      category: "rls",
      evidenceKind: "static-sql",
      sourceTool: "luregate-rls",
      severity: "high",
      file: "supabase/migrations/001_init.sql",
      line: 7,
      title: "Overly permissive SELECT policy",
      summary: "Static SQL analysis matched USING (true); no live database query was executed.",
      evidence: "allow_all_read USING (true)",
    }),
    makeFinding({
      ruleId: "EXT-TRIVY-UNSAFE-PATH",
      category: "scanner",
      evidenceKind: "external-scanner",
      sourceTool: "trivy",
      severity: "medium",
      file: "../../etc/passwd",
      line: 1,
      title: "Finding with unsafe relative escape",
      summary: "Scanner emitted an out-of-tree path.",
      evidence: "Unsafe path should be omitted from SARIF locations.",
    }),
    makeFinding({
      ruleId: "EXT-GITLEAKS-MISSING",
      category: "scanner",
      status: "skipped",
      severity: "info",
      evidenceKind: "external-scanner",
      sourceTool: "gitleaks",
      file: undefined,
      line: undefined,
      title: "Optional scanner gitleaks skipped",
      summary: "Binary not installed on runner.",
      evidence: "spawnSync gitleaks ENOENT",
    }),
    makeFinding({
      ruleId: "SEC-OK",
      status: "pass",
      severity: "info",
      file: undefined,
      line: undefined,
      title: "Passing check",
      summary: "Should not appear in SARIF results.",
      evidence: "Clean",
    }),
  ]);

  const sarifText = formatSarifReport(report);
  const validation = validateGitHubSarifDocument(sarifText);
  assert.equal(validation.valid, true, JSON.stringify(validation.errors, null, 2));

  const sarif = JSON.parse(sarifText) as {
    $schema: string;
    version: string;
    runs: Array<{
      tool: { driver: { name: string; version: string; rules: Array<{ id: string }> } };
      invocations: Array<{
        executionSuccessful: boolean;
        toolExecutionNotifications: Array<{
          descriptor: { id: string };
          level: string;
          properties: { status: string; evidenceKind: string };
        }>;
      }>;
      results: Array<{
        ruleId: string;
        level: string;
        partialFingerprints: Record<string, string>;
        locations: Array<{
          physicalLocation: {
            artifactLocation: { uri: string };
            region?: { startLine: number };
          };
        }>;
        properties: { status: string; evidenceKind: string; sourceTool: string };
      }>;
    }>;
  };

  assert.equal(sarif.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
  assert.equal(sarif.version, "2.1.0");
  const run = sarif.runs[0]!;
  assert.equal(run.results.length, 3);

  // Every result ruleId is declared in tool.driver.rules
  const ruleIds = new Set(run.tool.driver.rules.map((r) => r.id));
  for (const res of run.results) {
    assert.ok(ruleIds.has(res.ruleId), `Missing driver rule for ${res.ruleId}`);
    assert.match(res.partialFingerprints[FINGERPRINT_ALGORITHM] ?? "", /^[0-9a-f]{64}$/);
    assert.notEqual(res.properties.status, "skipped");
  }

  // Normalized URI and startLine on valid relative path
  const secResult = run.results.find((r) => r.ruleId === "SEC-01")!;
  assert.equal(secResult.level, "error");
  assert.equal(secResult.locations[0]?.physicalLocation.artifactLocation.uri, "src/config/keys.ts");
  assert.equal(secResult.locations[0]?.physicalLocation.region?.startLine, 14);
  assert.equal(secResult.properties.evidenceKind, "secret-scan");

  // Unsafe path is omitted rather than emitting ".." or fabricating a path
  const unsafePathResult = run.results.find((r) => r.ruleId === "EXT-TRIVY-UNSAFE-PATH")!;
  assert.equal(unsafePathResult.level, "warning");
  assert.deepEqual(unsafePathResult.locations, []);

  // Skipped checks stay strictly in toolExecutionNotifications at level "note"
  assert.equal(run.invocations[0]?.executionSuccessful, true);
  assert.equal(run.invocations[0]?.toolExecutionNotifications.length, 1);
  assert.equal(run.invocations[0]?.toolExecutionNotifications[0]?.descriptor.id, "EXT-GITLEAKS-MISSING");
  assert.equal(run.invocations[0]?.toolExecutionNotifications[0]?.level, "note");
  assert.equal(run.invocations[0]?.toolExecutionNotifications[0]?.properties.status, "skipped");
  assert.equal(run.invocations[0]?.toolExecutionNotifications[0]?.properties.evidenceKind, "external-scanner");

  // Incomplete check forces executionSuccessful: false
  const incompleteReport = makeReport([
    makeFinding({
      ruleId: "AUTH-00",
      category: "api-auth",
      status: "incomplete",
      severity: "high",
      evidenceKind: "http-status",
      sourceTool: "luregate-api-auth",
      file: undefined,
      line: undefined,
      title: "Incomplete HTTP status check",
      summary: "Staging URL not configured.",
      evidence: "Missing LUREGATE_STAGING_URL.",
    }),
  ]);
  const incompleteSarifText = formatSarifReport(incompleteReport);
  assert.equal(validateGitHubSarifDocument(incompleteSarifText).valid, true);
  const incompleteSarif = JSON.parse(incompleteSarifText) as typeof sarif;
  assert.equal(incompleteSarif.runs[0]?.invocations[0]?.executionSuccessful, false);
  assert.equal(incompleteSarif.runs[0]?.results[0]?.level, "warning");
  assert.match(
    incompleteSarif.runs[0]?.results[0]?.partialFingerprints[FINGERPRINT_ALGORITHM] ?? "",
    /^[0-9a-f]{64}$/,
  );

  // Real demo-invoices check reports validate cleanly against GitHub SARIF contract
  for (const rev of ["01-broken-rls", "03-fixed-rls"]) {
    const targetDir = resolve(REPO_ROOT, "examples/demo-invoices/revisions", rev);
    const demoSarif = formatSarifReport(runChecks({ targetDir }));
    const demoRes = validateGitHubSarifDocument(demoSarif);
    assert.equal(demoRes.valid, true, `${rev}: ${JSON.stringify(demoRes.errors)}`);
  }
});

test("GitHub SARIF validator rejects contract violations", () => {
  const validDoc = JSON.parse(
    formatSarifReport(makeReport([makeFinding()])),
  ) as Record<string, unknown>;

  // Mutated invalid cases
  const badVersion = structuredClone(validDoc);
  badVersion.version = "2.0.0";
  assert.equal(validateGitHubSarifDocument(badVersion).valid, false);

  const missingFingerprint = structuredClone(validDoc) as {
    runs: Array<{ results: Array<Record<string, unknown>> }>;
  };
  delete missingFingerprint.runs[0]!.results[0]!.partialFingerprints;
  assert.equal(validateGitHubSarifDocument(missingFingerprint).valid, false);

  const unnormalizedUri = structuredClone(validDoc) as {
    runs: Array<{
      results: Array<{
        locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
      }>;
    }>;
  };
  unnormalizedUri.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri =
    "./src\\a.ts";
  assert.equal(validateGitHubSarifDocument(unnormalizedUri).valid, false);

  const skippedInResults = structuredClone(validDoc) as {
    runs: Array<{ results: Array<{ properties: { status: string } }> }>;
  };
  skippedInResults.runs[0]!.results[0]!.properties.status = "skipped";
  assert.equal(validateGitHubSarifDocument(skippedInResults).valid, false);

  const incompleteMarkedSuccess = JSON.parse(
    formatSarifReport(
      makeReport([
        makeFinding({
          ruleId: "CFG-01",
          category: "config",
          status: "incomplete",
          severity: "high",
          file: undefined,
          line: undefined,
        }),
      ]),
    ),
  ) as { runs: Array<{ invocations: Array<{ executionSuccessful: boolean }> }> };
  incompleteMarkedSuccess.runs[0]!.invocations[0]!.executionSuccessful = true;
  assert.equal(validateGitHubSarifDocument(incompleteMarkedSuccess).valid, false);
});

test("GitLab Security / SAST ingestion: schema fields, severities, identifiers, location, fail-closed incomplete, and skipped isolation", () => {
  const report = makeReport(
    [
      makeFinding({
        ruleId: "SEC-01",
        severity: "critical",
        file: "./src\\auth\\client.ts",
        line: 22,
      }),
      makeFinding({
        ruleId: "EXT-TRIVY-CVE-2025-12345",
        category: "scanner",
        evidenceKind: "external-scanner",
        sourceTool: "trivy",
        severity: "high",
        file: "package-lock.json",
        line: undefined,
        title: "trivy: CVE-2025-12345 in example-pkg",
        summary: "Known vulnerability in dependency.",
        evidence: "package-lock.json -> example-pkg@1.0.0",
      }),
      makeFinding({
        ruleId: "RLS-03",
        category: "rls",
        evidenceKind: "static-sql",
        sourceTool: "luregate-rls",
        severity: "medium",
        file: "/abs/checkout/escape.sql",
        line: 9,
        title: "No active SELECT policy",
        summary: "Static SQL analysis found 0 active SELECT policies; no live database query was executed.",
        evidence: "0 active SELECT/ALL policies",
      }),
      makeFinding({
        ruleId: "INFO-01",
        category: "config",
        evidenceKind: "configuration",
        sourceTool: "luregate-config",
        severity: "info",
        file: undefined,
        line: undefined,
        title: "Informational policy failure",
        summary: "Informational finding.",
        evidence: "Config rule triggered.",
      }),
      makeFinding({
        ruleId: "EXT-OPENGREP-MISSING",
        category: "scanner",
        status: "skipped",
        severity: "info",
        evidenceKind: "external-scanner",
        sourceTool: "opengrep",
        file: undefined,
        line: undefined,
        title: "Optional scanner opengrep skipped",
        summary: "opengrep binary was not found on PATH.",
        evidence: "spawnSync opengrep ENOENT",
      }),
    ],
    { generatedAt: "2026-12-20T14:05:09.876Z" },
  );

  const gitlabText = formatGitLabSecurityReport(report);
  const validation = validateGitLabSecurityReport(gitlabText);
  assert.equal(validation.valid, true, JSON.stringify(validation.errors, null, 2));

  const gitlab = JSON.parse(gitlabText) as GitLabSecurityReport;
  assert.equal(gitlab.schema, GITLAB_SAST_SCHEMA_URI);
  assert.equal(gitlab.version, GITLAB_SAST_SCHEMA_VERSION);
  assert.equal(gitlab.scan.type, "sast");
  assert.equal(gitlab.scan.status, "success");
  assert.equal(gitlab.scan.start_time, "2026-12-20T14:05:09");
  assert.equal(gitlab.scan.end_time, "2026-12-20T14:05:09");
  assert.equal(gitlab.scan.analyzer.id, "luregate");
  assert.equal(gitlab.scan.scanner.vendor.name, "Luregate");

  // Only the 4 fail findings become vulnerabilities; skipped never becomes a vulnerability
  assert.equal(gitlab.vulnerabilities.length, 4);
  assert.ok(
    gitlab.vulnerabilities.every((v) =>
      (GITLAB_SEVERITIES as readonly string[]).includes(v.severity),
    ),
  );
  assert.deepEqual(
    gitlab.vulnerabilities.map((v) => v.severity),
    ["Critical", "High", "Medium", "Info"],
  );
  assert.ok(
    gitlab.vulnerabilities.every(
      (v) => !v.identifiers.some((ident) => ident.value === "EXT-OPENGREP-MISSING"),
    ),
  );

  // Normalized location.file & start_line
  const secVuln = gitlab.vulnerabilities[0]!;
  assert.equal(secVuln.location.file, "src/auth/client.ts");
  assert.equal(secVuln.location.start_line, 22);
  assert.match(secVuln.cve, /^[0-9a-f]{64}$/);
  assert.equal(secVuln.id, secVuln.cve);
  assert.ok(secVuln.identifiers.some((i) => i.type === "luregate_rule_id" && i.value === "SEC-01"));
  assert.ok(secVuln.identifiers.some((i) => i.type === "luregate_fingerprint" && i.value === secVuln.cve));

  // Trivy CVE ruleId adds a cve identifier
  const trivyVuln = gitlab.vulnerabilities[1]!;
  assert.equal(trivyVuln.location.file, "package-lock.json");
  assert.equal(trivyVuln.location.start_line, undefined);
  assert.ok(trivyVuln.identifiers.some((i) => i.type === "cve" && i.value === "CVE-2025-12345"));

  // Unsafe absolute path is omitted cleanly (no start_line without file)
  const unsafePathVuln = gitlab.vulnerabilities[2]!;
  assert.deepEqual(unsafePathVuln.location, {});

  // Skipped check is surfaced in scan.messages, never silent
  assert.equal(gitlab.scan.messages?.length, 1);
  assert.equal(gitlab.scan.messages?.[0]?.level, "info");
  assert.match(gitlab.scan.messages?.[0]?.value ?? "", /EXT-OPENGREP-MISSING/);
});

test("GitLab Security / SAST ingestion fails closed on incomplete runs and skipped-only runs", () => {
  // Case 1: Incomplete finding alongside a passing check -> scan.status MUST be "failure"
  const incompleteReport = makeReport([
    makeFinding({ ruleId: "SEC-OK", status: "pass", severity: "info", file: undefined, line: undefined }),
    makeFinding({
      ruleId: "AUTH-00",
      category: "api-auth",
      status: "incomplete",
      severity: "high",
      evidenceKind: "http-status",
      sourceTool: "luregate-api-auth",
      file: undefined,
      line: undefined,
      title: "HTTP status probe timed out",
      summary: "Route /api/invoices timed out.",
      evidence: "Request timed out after 5000ms.",
    }),
  ]);
  const glIncomplete = buildGitLabSecurityReport(incompleteReport);
  assert.equal(validateGitLabSecurityReport(glIncomplete).valid, true);
  assert.equal(glIncomplete.scan.status, "failure");
  assert.deepEqual(glIncomplete.vulnerabilities, []);
  assert.ok(glIncomplete.scan.messages?.some((m) => m.level === "fatal" && m.value.includes("AUTH-00")));

  // Case 2: Confirmed fail + incomplete check (partial failure) -> still fails closed ("failure") while preserving confirmed vulnerability
  const partialFailReport = makeReport([
    makeFinding({ ruleId: "SEC-01", status: "fail", severity: "critical", file: "src/a.ts", line: 4 }),
    makeFinding({
      ruleId: "EXT-TRIVY-ERR",
      category: "scanner",
      status: "incomplete",
      severity: "high",
      evidenceKind: "external-scanner",
      sourceTool: "trivy",
      file: undefined,
      line: undefined,
      title: "Trivy exited with error",
      summary: "Trivy could not load offline DB.",
      evidence: "exit status 1",
    }),
  ]);
  assert.equal(partialFailReport.overallStatus, "fail");
  assert.equal(partialFailReport.summary.incomplete, 1);
  const glPartial = buildGitLabSecurityReport(partialFailReport);
  assert.equal(validateGitLabSecurityReport(glPartial).valid, true);
  assert.equal(glPartial.scan.status, "failure");
  assert.equal(glPartial.vulnerabilities.length, 1);
  assert.ok(glPartial.scan.messages?.some((m) => m.level === "fatal" && m.value.includes("EXT-TRIVY-ERR")));

  // Case 3: Skipped-only run (0 passed, 0 failed, 2 skipped) -> NEVER silent success, NEVER vulnerabilities
  const skippedOnlyReport = makeReport([
    makeFinding({
      ruleId: "EXT-GITLEAKS-MISSING",
      category: "scanner",
      status: "skipped",
      severity: "info",
      evidenceKind: "external-scanner",
      sourceTool: "gitleaks",
      file: undefined,
      line: undefined,
    }),
    makeFinding({
      ruleId: "EXT-TRIVY-MISSING",
      category: "scanner",
      status: "skipped",
      severity: "info",
      evidenceKind: "external-scanner",
      sourceTool: "trivy",
      file: undefined,
      line: undefined,
    }),
  ]);
  assert.equal(skippedOnlyReport.overallStatus, "incomplete");
  const glSkippedOnly = buildGitLabSecurityReport(skippedOnlyReport);
  assert.equal(validateGitLabSecurityReport(glSkippedOnly).valid, true);
  assert.equal(glSkippedOnly.scan.status, "failure");
  assert.deepEqual(glSkippedOnly.vulnerabilities, []);
  assert.ok(glSkippedOnly.scan.messages?.some((m) => m.level === "fatal"));
  assert.ok(glSkippedOnly.scan.messages?.some((m) => m.value.includes("EXT-GITLEAKS-MISSING")));

  // Validator catches invalid fail-open mutation
  const failOpen = structuredClone(glIncomplete);
  failOpen.scan.status = "success";
  assert.equal(validateGitLabSecurityReport(failOpen).valid, false);
});

test("DefectDojo reimport: fingerprint stability across runs, timestamps, checkout paths, path variants, and evidence wording", () => {
  const baselineReport = makeReport(
    [
      makeFinding({
        ruleId: "SEC-01",
        file: "src/a.ts",
        line: 10,
        evidence: "src/a.ts:10 -> initial evidence phrasing",
      }),
      makeFinding({
        ruleId: "RLS-02",
        category: "rls",
        evidenceKind: "static-sql",
        sourceTool: "luregate-rls",
        severity: "high",
        file: "supabase/migrations/001.sql",
        line: 4,
        evidence: "policy allow_all USING (true)",
      }),
    ],
    {
      generatedAt: "2026-01-01T00:00:00.000Z",
      targetDir: "/home/runner/work/project-a/checkout",
    },
  );

  // 1. Identical re-run
  const identicalRunSarifA = formatSarifReport(baselineReport);
  const identicalRunSarifB = formatSarifReport(baselineReport);
  const identicalComparison = compareDefectDojoReimport(identicalRunSarifA, identicalRunSarifB);
  assert.equal(identicalComparison.stable, true);
  assert.equal(identicalComparison.baselineCount, 2);
  assert.equal(identicalComparison.matchedFingerprints.length, 2);

  // 2. Different timestamps, different absolute checkout dirs, path separator variants, and changed evidence wording
  const variedReport = makeReport(
    [
      makeFinding({
        ruleId: "SEC-01",
        file: "./src\\sub\\..\\a.ts",
        line: 10,
        title: "Updated finding title wording",
        summary: "Reworded summary text for second run.",
        evidence: "Completely rewritten evidence phrasing on second run",
      }),
      makeFinding({
        ruleId: "RLS-02",
        category: "rls",
        evidenceKind: "static-sql",
        sourceTool: "luregate-rls",
        severity: "high",
        file: ".\\supabase\\migrations\\001.sql",
        line: 4,
        evidence: "Different static SQL evidence excerpt",
      }),
    ],
    {
      generatedAt: "2026-12-20T23:59:59.000Z",
      targetDir: "D:\\build-agent\\work\\another-dir",
    },
  );

  const baselineSarif = formatSarifReport(baselineReport);
  const variedSarif = formatSarifReport(variedReport);
  const sarifReimport = compareDefectDojoReimport(baselineSarif, variedSarif);
  assert.equal(sarifReimport.stable, true, JSON.stringify(sarifReimport));
  assert.deepEqual(sarifReimport.onlyInBaseline, []);
  assert.deepEqual(sarifReimport.onlyInCandidate, []);

  // 3. Cross-format stability: SARIF partialFingerprints["luregate/v1"] matches GitLab SAST cve
  const baselineGitlab = formatGitLabSecurityReport(baselineReport);
  const variedGitlab = formatGitLabSecurityReport(variedReport);
  assert.equal(compareDefectDojoReimport(baselineGitlab, variedGitlab).stable, true);
  assert.equal(compareDefectDojoReimport(baselineSarif, variedGitlab).stable, true);
  assert.deepEqual(
    extractIngestionFingerprints(baselineSarif),
    extractIngestionFingerprints(variedGitlab),
  );
});

test("DefectDojo reimport: non-collision when ruleId, file, line, category, sourceTool, or evidenceKind changes", () => {
  const base = makeFinding({
    ruleId: "SEC-01",
    category: "secrets",
    sourceTool: "luregate-secrets",
    evidenceKind: "secret-scan",
    file: "src/a.ts",
    line: 10,
  });
  const baseFp = computeFindingFingerprint(base);

  const variants: Array<[string, Finding]> = [
    ["different ruleId", { ...base, ruleId: "SEC-02" }],
    ["different file", { ...base, file: "src/b.ts" }],
    ["different line", { ...base, line: 11 }],
    ["missing line", { ...base, line: undefined }],
    ["missing file", { ...base, file: undefined }],
    ["different category", { ...base, category: "scanner", evidenceKind: "external-scanner" }],
    ["different sourceTool", { ...base, sourceTool: "gitleaks" }],
    ["different evidenceKind", { ...base, evidenceKind: "live-database" }],
  ];

  const seen = new Set<string>([baseFp]);
  for (const [label, variant] of variants) {
    const fp = computeFindingFingerprint(variant);
    assert.match(fp, /^[0-9a-f]{64}$/);
    assert.notEqual(fp, baseFp, `Expected non-collision for ${label}`);
    assert.equal(seen.has(fp), false, `Unexpected collision across variants for ${label}`);
    seen.add(fp);

    const baselineReport = makeReport([base]);
    const variantReport: CheckReport = {
      ...makeReport([variant]),
      // Preserve explicit variant.evidenceKind (buildReport overwrites it from category)
      findings: [variant],
    };
    const diff = compareDefectDojoReimport(
      formatSarifReport(baselineReport),
      formatSarifReport(variantReport),
    );
    assert.equal(diff.stable, false, `Expected reimport diff for ${label}`);
    assert.deepEqual(diff.onlyInBaseline, [baseFp]);
    assert.deepEqual(diff.onlyInCandidate, [fp]);
  }
});

test("Zero synthetic secret leakage in SARIF, GitLab SAST, and fingerprint computation", () => {
  // Construct synthetic secrets dynamically to avoid tripping repo-level scanners on test literals
  const stripeSynthetic = ["sk_live_", "SyntheticTestKey1234567890abcd"].join("");
  const githubSynthetic = ["ghp_", "SyntheticGitHubToken1234567890abcd"].join("");
  const awsSynthetic = ["AKIA", "SYNTHETICTEST123"].join("");
  const dbUriSynthetic = ["postgres://admin:", "SyntheticPass987654", "@db.example.invalid:5432/app"].join("");
  const bearerSynthetic = ["Bearer ", "SyntheticJwtTokenValue987654321"].join("");

  const secretSentinels = [
    stripeSynthetic,
    githubSynthetic,
    awsSynthetic,
    "SyntheticPass987654",
    "SyntheticJwtTokenValue987654321",
  ];

  const findingWithSecretA = makeFinding({
    ruleId: "SEC-01",
    file: "src/leak.ts",
    line: 8,
    title: `Secret found: ${stripeSynthetic}`,
    summary: `Authorization ${bearerSynthetic} and ${dbUriSynthetic}`,
    evidence: `Matched ${githubSynthetic} and ${awsSynthetic}`,
    assistantPrompt: `Rotate ${stripeSynthetic} immediately.`,
  });

  const findingWithSecretB = makeFinding({
    ruleId: "SEC-01",
    file: "src/leak.ts",
    line: 8,
    title: "Secret found: rotated-placeholder",
    summary: "Different summary text",
    evidence: "Different secret evidence value",
    assistantPrompt: "Rotate secret.",
  });

  // Fingerprint must NOT depend on raw secret text
  const fpA = computeFindingFingerprint(findingWithSecretA);
  const fpB = computeFindingFingerprint(findingWithSecretB);
  assert.equal(fpA, fpB);

  const report = makeReport([
    findingWithSecretA,
    makeFinding({
      ruleId: "EXT-GITLEAKS-MISSING",
      category: "scanner",
      status: "skipped",
      severity: "info",
      evidenceKind: "external-scanner",
      sourceTool: "gitleaks",
      file: undefined,
      line: undefined,
      summary: `Skipped while holding ${bearerSynthetic}`,
      evidence: `Env leaked ${dbUriSynthetic}`,
    }),
  ]);

  const sarifText = formatSarifReport(report);
  const gitlabText = formatGitLabSecurityReport(report);

  assert.equal(validateGitHubSarifDocument(sarifText).valid, true);
  assert.equal(validateGitLabSecurityReport(gitlabText).valid, true);

  for (const sentinel of secretSentinels) {
    assert.equal(sarifText.includes(sentinel), false, `SARIF leaked synthetic secret: ${sentinel}`);
    assert.equal(gitlabText.includes(sentinel), false, `GitLab SAST leaked synthetic secret: ${sentinel}`);
    assert.equal(fpA.includes(sentinel), false, `Fingerprint leaked synthetic secret: ${sentinel}`);
  }

  assert.match(sarifText, /\[REDACTED\]/);
  assert.match(gitlabText, /\[REDACTED\]/);
});
