import assert from "node:assert/strict";
import test from "node:test";
import type { CheckCoverage, CheckReport, Finding } from "@luregate/core";
import { compareReports, recordValidReport, type ComparisonHistory } from "./ui-comparison.js";

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    ruleId: "RLS-02",
    category: "rls",
    status: "fail",
    severity: "critical",
    title: 'SELECT policy does not match the owner rule for "invoices"',
    summary: "Static SQL analysis could not match the owner rule.",
    evidence: 'Policy "open_read" on "public.invoices".',
    evidenceKind: "static-sql",
    file: "supabase/migrations/001_invoices.sql",
    ...overrides,
  };
}

function makeReport(overrides: Partial<CheckReport> = {}): CheckReport {
  const findings = overrides.findings ?? [];
  const summary = overrides.summary ?? {
    totalChecks: findings.length,
    passed: findings.filter(f => f.status === "pass").length,
    failed: findings.filter(f => f.status === "fail").length,
    incomplete: findings.filter(f => f.status === "incomplete").length,
    skipped: findings.filter(f => f.status === "skipped").length,
  };
  const coverage: CheckCoverage[] | undefined = Object.hasOwn(overrides, "coverage")
    ? overrides.coverage
    : [
        { kind: "static-sql", status: "ran" },
        { kind: "secret-scan", status: "ran" },
      ];
  return {
    schemaVersion: "0.1.0",
    toolVersion: "0.1.0",
    generatedAt: "2026-12-20T20:00:00.000Z",
    targetDir: "/tmp/demo-invoices",
    projectName: "demo-invoices",
    overallStatus: summary.failed > 0 ? "fail" : summary.incomplete > 0 ? "incomplete" : "pass",
    summary,
    findings,
    ...(coverage !== undefined ? { coverage } : {}),
    coverageLimits: ["Local UI runs only built-in offline checks."],
    ...overrides,
  };
}

test("first run keeps only current report and produces no comparison", () => {
  const first = makeReport({ findings: [makeFinding()] });
  const history = recordValidReport({}, first);
  assert.equal(history.previous, undefined);
  assert.equal(history.current, first);
  assert.equal(compareReports(history.previous, history.current), undefined);
});

test("history retains at most two valid reports in memory", () => {
  const r1 = makeReport({ generatedAt: "2026-12-20T20:00:00.000Z", findings: [makeFinding({ ruleId: "RLS-01" })] });
  const r2 = makeReport({ generatedAt: "2026-12-20T20:01:00.000Z", findings: [makeFinding({ ruleId: "RLS-02" })] });
  const r3 = makeReport({ generatedAt: "2026-12-20T20:02:00.000Z", findings: [makeFinding({ ruleId: "RLS-03" })] });

  let history: ComparisonHistory = {};
  history = recordValidReport(history, r1);
  history = recordValidReport(history, r2);
  history = recordValidReport(history, r3);

  assert.equal(history.previous, r2);
  assert.equal(history.current, r3);
  assert.deepEqual(Object.keys(history).sort(), ["current", "previous"]);
});

test("project change resets comparison baseline", () => {
  const rA = makeReport({ targetDir: "/tmp/project-a", projectName: "alpha", findings: [makeFinding()] });
  const rB = makeReport({ targetDir: "/tmp/project-b", projectName: "beta", findings: [] });
  const history = recordValidReport(recordValidReport({}, rA), rB);
  assert.equal(history.previous, undefined);
  assert.equal(history.current, rB);
  assert.equal(compareReports(rA, rB), undefined);

  const rASameDirDifferentName = makeReport({ targetDir: "/tmp/project-a", projectName: "alpha-v2", findings: [] });
  const renamed = recordValidReport(recordValidReport({}, rA), rASameDirDifferentName);
  assert.equal(renamed.previous, undefined);
  assert.equal(compareReports(rA, rASameDirDifferentName), undefined);
});

test("identical rerun reports zero changes and comparable coverage", () => {
  const r1 = makeReport({
    generatedAt: "2026-12-20T20:00:00.000Z",
    findings: [makeFinding(), makeFinding({ ruleId: "SEC-01", category: "secrets", sourceTool: "luregate-secrets", evidenceKind: "secret-scan", file: ".env.example", line: 3, title: "Exposed key" })],
  });
  const r2 = makeReport({
    generatedAt: "2026-12-20T20:05:00.000Z",
    findings: [makeFinding(), makeFinding({ ruleId: "SEC-01", category: "secrets", sourceTool: "luregate-secrets", evidenceKind: "secret-scan", file: ".env.example", line: 3, title: "Exposed key" })],
  });
  const cmp = compareReports(r1, r2)!;
  assert.equal(cmp.identical, true);
  assert.equal(cmp.newFailures.length, 0);
  assert.equal(cmp.persistentFailures.length, 2);
  assert.equal(cmp.notFoundFailures.length, 0);
  assert.equal(cmp.coverageStatus, "comparable");
  assert.equal(cmp.warnings.length, 0);
});

test("distinguishes new, persistent, and not-found failures without claiming fixed", () => {
  const rlsBroken = makeFinding({ ruleId: "RLS-02", title: 'Open read on "invoices"' });
  const secFail = makeFinding({
    ruleId: "SEC-01",
    category: "secrets",
    sourceTool: "luregate-secrets",
    evidenceKind: "secret-scan",
    file: ".env.example",
    line: 3,
    title: "Server secret exposed to browser (NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY)",
  });
  const rlsDenyAll = makeFinding({ ruleId: "RLS-03", severity: "high", title: 'Missing owner policy on "invoices"' });
  const secOk = makeFinding({
    ruleId: "SEC-OK",
    category: "secrets",
    status: "pass",
    severity: "info",
    sourceTool: "luregate-secrets",
    evidenceKind: "secret-scan",
    file: undefined,
    title: "No exposed server secrets found",
  });

  const r1 = makeReport({ findings: [rlsBroken, secFail] });
  const r2 = makeReport({ findings: [rlsDenyAll, secOk] });
  const cmp = compareReports(r1, r2)!;

  assert.equal(cmp.identical, false);
  assert.equal(cmp.newFailures.length, 1);
  assert.equal(cmp.newFailures[0]?.finding.ruleId, "RLS-03");
  assert.equal(cmp.persistentFailures.length, 0);
  assert.equal(cmp.notFoundFailures.length, 2);

  const secNotFound = cmp.notFoundFailures.find(item => item.finding.ruleId === "SEC-01")!;
  assert.equal(secNotFound.notFoundReason, "absence-of-signal");
  assert.match(secNotFound.notFoundDetail!, /does not prove/i);

  const rlsNotFound = cmp.notFoundFailures.find(item => item.finding.ruleId === "RLS-02")!;
  assert.equal(rlsNotFound.notFoundReason, "absence-of-signal");
  assert.match(rlsNotFound.notFoundDetail!, /live database/i);

  const serialized = JSON.stringify(cmp).toLowerCase();
  assert.equal(/\b(marked|is|are|verified)\s+fixed\b|\bresolved\b|\bremediated\b/.test(serialized), false);
});

test("never claims fixed when checks are skipped, incomplete, not-run, or disappear", () => {
  const trivyFail = makeFinding({
    ruleId: "TRIVY-1",
    category: "scanner",
    sourceTool: "trivy",
    evidenceKind: "external-scanner",
    file: "package-lock.json",
    title: "CVE-2026-0001",
  });
  const sqlFail = makeFinding({ ruleId: "RLS-02", title: 'Open read on "invoices"' });
  const secretFail = makeFinding({
    ruleId: "SEC-01",
    category: "secrets",
    sourceTool: "luregate-secrets",
    evidenceKind: "secret-scan",
    file: ".env.example",
    title: "Exposed token",
  });
  const httpFail = makeFinding({
    ruleId: "API-01",
    category: "api-auth",
    evidenceKind: "http-status",
    file: undefined,
    title: "Cross-tenant GET /invoices",
  });

  const prev = makeReport({
    findings: [trivyFail, sqlFail, secretFail, httpFail],
    coverage: [
      { kind: "external-scanner", tool: "trivy", status: "ran" },
      { kind: "static-sql", status: "ran" },
      { kind: "secret-scan", status: "ran" },
      { kind: "http-status", status: "ran" },
    ],
  });
  const curr = makeReport({
    findings: [
      makeFinding({
        ruleId: "TRIVY-1",
        category: "scanner",
        sourceTool: "trivy",
        evidenceKind: "external-scanner",
        file: "package-lock.json",
        status: "skipped",
        title: "CVE-2026-0001",
      }),
    ],
    coverage: [
      { kind: "external-scanner", tool: "trivy", status: "skipped" },
      { kind: "static-sql", status: "not-run" },
      { kind: "secret-scan", status: "incomplete" },
    ],
  });

  const cmp = compareReports(prev, curr)!;
  assert.equal(cmp.coverageStatus, "incomparable");
  assert.ok(cmp.warnings.length >= 1);

  const byRule = new Map(cmp.notFoundFailures.map(item => [item.finding.ruleId, item]));
  assert.equal(byRule.get("TRIVY-1")?.notFoundReason, "check-skipped");
  assert.equal(byRule.get("RLS-02")?.notFoundReason, "check-not-run");
  assert.equal(byRule.get("SEC-01")?.notFoundReason, "check-incomplete");
  assert.equal(byRule.get("API-01")?.notFoundReason, "check-disappeared");
});

test("flags reduced coverage when a previously ran check stops running", () => {
  const prev = makeReport({
    findings: [makeFinding()],
    coverage: [
      { kind: "static-sql", status: "ran" },
      { kind: "secret-scan", status: "ran" },
    ],
  });
  const curr = makeReport({
    findings: [
      makeFinding({
        ruleId: "SEC-OK",
        category: "secrets",
        status: "pass",
        severity: "info",
        evidenceKind: "secret-scan",
        file: undefined,
        title: "No exposed server secrets found",
      }),
    ],
    coverage: [
      { kind: "static-sql", status: "not-run" },
      { kind: "secret-scan", status: "ran" },
    ],
  });

  const cmp = compareReports(prev, curr)!;
  assert.equal(cmp.coverageStatus, "reduced");
  assert.equal(cmp.coverageChanges.find(c => c.kind === "static-sql")?.change, "reduced");
  assert.equal(cmp.notFoundFailures[0]?.notFoundReason, "check-not-run");
});

test("marks missing coverage metadata as incomparable", () => {
  const prev = makeReport({ findings: [makeFinding()], coverage: undefined });
  const curr = makeReport({ findings: [], coverage: [{ kind: "static-sql", status: "ran" }] });
  const cmp = compareReports(prev, curr)!;
  assert.equal(cmp.coverageStatus, "incomparable");
  assert.equal(cmp.notFoundFailures[0]?.notFoundReason, "coverage-incomparable");
});

test("handles duplicate findings accurately with multiset pairing", () => {
  const dup = () => makeFinding({ ruleId: "SEC-01", category: "secrets", evidenceKind: "secret-scan", file: ".env.example", line: 3, title: "Duplicate secret" });
  const prev = makeReport({ findings: [dup(), dup()] });
  const currOneLeft = makeReport({ findings: [dup()] });

  const c1 = compareReports(prev, currOneLeft)!;
  assert.equal(c1.persistentFailures.length, 1);
  assert.equal(c1.notFoundFailures.length, 1);
  assert.equal(c1.newFailures.length, 0);
  assert.equal(c1.notFoundFailures[0]?.previousCount, 2);
  assert.equal(c1.notFoundFailures[0]?.currentCount, 1);

  const currThree = makeReport({ findings: [dup(), dup(), dup()] });
  const c2 = compareReports(currOneLeft, currThree)!;
  assert.equal(c2.persistentFailures.length, 1);
  assert.equal(c2.newFailures.length, 2);
  assert.equal(c2.notFoundFailures.length, 0);
});

test("marks new findings from newly run scopes as expanded coverage", () => {
  const prev = makeReport({
    findings: [],
    coverage: [
      { kind: "static-sql", status: "not-run" },
      { kind: "secret-scan", status: "ran" },
    ],
  });
  const curr = makeReport({
    findings: [makeFinding()],
    coverage: [
      { kind: "static-sql", status: "ran" },
      { kind: "secret-scan", status: "ran" },
    ],
  });
  const cmp = compareReports(prev, curr)!;
  assert.equal(cmp.coverageStatus, "comparable");
  assert.equal(cmp.newFailures.length, 1);
  assert.equal(cmp.newFailures[0]?.fromExpandedCoverage, true);
  assert.ok(cmp.warnings.some(w => /did not run previously/i.test(w)));
});

test("comparison key ignores raw evidence text and detects severity changes", () => {
  const f1 = makeFinding({ evidence: "raw wording A with synthetic placeholder" });
  const f2 = makeFinding({ evidence: "raw wording B", severity: "high" });
  const cmp = compareReports(makeReport({ findings: [f1] }), makeReport({ findings: [f2] }))!;
  assert.equal(cmp.identical, false);
  assert.equal(cmp.persistentFailures.length, 1);
  assert.equal(cmp.persistentFailures[0]?.severityChanged?.from, "critical");
  assert.equal(cmp.persistentFailures[0]?.severityChanged?.to, "high");
});

test("marks check disappeared when a SQL file disappears while static-sql stays ran for another file", () => {
  const prev = makeReport({
    findings: [
      makeFinding({ ruleId: "RLS-02", file: "supabase/migrations/001.sql", title: 'Open read on "invoices"' }),
      makeFinding({ ruleId: "RLS-02", file: "supabase/migrations/002.sql", title: 'Open read on "payments"' }),
    ],
    coverage: [{ kind: "static-sql", status: "ran" }],
  });
  const curr = makeReport({
    findings: [
      makeFinding({ ruleId: "RLS-02", file: "supabase/migrations/001.sql", title: 'Open read on "invoices"' }),
    ],
    coverage: [{ kind: "static-sql", status: "ran" }],
  });
  const cmp = compareReports(prev, curr)!;
  assert.equal(cmp.persistentFailures.length, 1);
  assert.equal(cmp.notFoundFailures.length, 1);
  assert.equal(cmp.notFoundFailures[0]?.finding.file, "supabase/migrations/002.sql");
  assert.equal(cmp.notFoundFailures[0]?.notFoundReason, "check-disappeared");
});
