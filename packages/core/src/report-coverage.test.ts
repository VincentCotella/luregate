import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  applyInitPlan, formatMarkdownReport, formatSarifReport, formatTerminalReport,
  planInit, runChecks, runChecksAsync, type CheckReport,
} from "./index.js";

function formats(report: CheckReport) {
  const terminal = formatTerminalReport(report, false);
  const markdown = formatMarkdownReport(report);
  const json = JSON.parse(JSON.stringify(report)) as CheckReport;
  assert.ok(json.coverage);
  const sarif = JSON.parse(formatSarifReport(report)).runs[0];
  assert.deepEqual(sarif.properties.coverage, json.coverage);
  assert.deepEqual(json.coverage.filter((c) => c.kind === "live-database"), [
    { kind: "live-database", status: "not-run" },
  ]);
  for (const text of [terminal, markdown]) {
    assert.match(text, /Live database tests \(pgTAP\) — not run/);
  }
  return { terminal, markdown, json, sarif };
}

test("default Supabase init reports a secrets-only pass without counting unconfigured RLS", async (t) => {
  const targetDir = mkdtempSync(join(tmpdir(), "luregate-scope-"));
  t.after(() => rmSync(targetDir, { recursive: true, force: true }));
  mkdirSync(join(targetDir, "supabase/migrations"), { recursive: true });
  writeFileSync(join(targetDir, "supabase/migrations/001.sql"), "CREATE TABLE invoices (user_id uuid);");
  applyInitPlan(planInit({ targetDir }));

  for (const report of [runChecks({ targetDir }), await runChecksAsync({ targetDir })]) {
    const { terminal, markdown, json, sarif } = formats(report);
    assert.equal(json.overallStatus, "pass");
    assert.equal(json.summary.totalChecks, 1);
    assert.equal(json.findings[0]?.ruleId, "SEC-OK");
    assert.equal(json.findings[0]?.evidenceKind, "secret-scan");
    assert.deepEqual(json.coverage?.map(({ kind, status }) => [kind, status]), [
      ["secret-scan", "ran"], ["static-sql", "needs-configuration"],
      ["http-status", "not-run"], ["live-database", "not-run"],
    ]);
    assert.deepEqual(sarif.results, []);
    assert.deepEqual(sarif.invocations[0].toolExecutionNotifications, []);
    for (const text of [terminal, markdown]) {
      assert.match(text, /EXECUTED CHECKS PASSED/);
      assert.match(text, /Secret scan — ran/);
      assert.match(text, /Static SQL analysis \(RLS\) — needs configuration.*privateTables/);
      assert.match(text, /HTTP status checks — not run/);
    }
  }
});

test("invoice migrations never claim live database reads across the four formats", () => {
  for (const revision of ["01-broken-rls", "02-deny-all-rls", "03-fixed-rls"]) {
    const targetDir = resolve(import.meta.dirname, "../../../examples/demo-invoices/revisions", revision);
    const { terminal, markdown, json, sarif } = formats(runChecks({ targetDir }));
    assert.equal(json.findings.find((f) => f.category === "rls")?.evidenceKind, "static-sql");
    if (revision !== "03-fixed-rls") {
      const result = sarif.results.find((r: { ruleId: string }) => r.ruleId.startsWith("RLS-"));
      assert.equal(result.properties.evidenceKind, "static-sql");
    }
    for (const text of [terminal, markdown]) assert.match(text, /Static SQL analysis \(RLS\) — ran/);
    for (const text of [terminal, markdown, JSON.stringify(json), JSON.stringify(sarif)]) {
      assert.doesNotMatch(text, /Alice reads her row|Bob can read a row|owner isolation verified|verify direct SELECT access/i);
    }
  }
});

test("HTTP status evidence distinguishes missing setup, the sync runner, skipped tools and partial probes", async (t) => {
  const targetDir = mkdtempSync(join(tmpdir(), "luregate-scope-http-"));
  t.after(() => rmSync(targetDir, { recursive: true, force: true }));
  writeFileSync(join(targetDir, "luregate.config.json"), JSON.stringify({
    projectName: "api", secrets: { enabled: false },
    scanners: [{ tool: "trivy", required: false }],
    apiAuth: { routes: [
      { name: "test", path: "/test", owner: "alice" },
      { name: "offline", path: "/offline", owner: "alice" },
    ] },
  }));
  const options = { targetDir, scannerCommandRunner: () => ({ status: null, error: new Error("missing") }) };
  const sync = runChecks(options);
  assert.equal(sync.coverage?.find((c) => c.kind === "http-status")?.status, "not-run");
  const missing = await runChecksAsync({ ...options, env: {} });
  assert.equal(missing.overallStatus, "incomplete");
  assert.equal(missing.coverage?.find((c) => c.kind === "http-status")?.status, "needs-configuration");

  const report = await runChecksAsync({
    ...options,
    env: { LUREGATE_STAGING_URL: "https://example.invalid", LUREGATE_ALICE_TOKEN: "a", LUREGATE_BOB_TOKEN: "b" },
    fetchFn: async (url) => {
      if (String(url).endsWith("/offline")) throw new Error("offline");
      return new Response(null, { status: 200 });
    },
  });
  const { terminal, markdown, sarif } = formats(report);
  assert.equal(report.overallStatus, "fail");
  assert.equal(report.summary.incomplete, 1);
  assert.equal(report.summary.skipped, 1);
  assert.equal(sarif.invocations[0].toolExecutionNotifications[0].properties.evidenceKind, "external-scanner");
  assert.equal(sarif.results.length, 3);
  for (const result of sarif.results) assert.equal(result.properties.evidenceKind, "http-status");
  for (const text of [terminal, markdown]) {
    assert.match(text, /trivy — skipped/);
    assert.match(text, /HTTP status checks — ran/);
    assert.match(text, /HTTP status checks — incomplete/);
    assert.match(text, /Secret scan — not run/);
  }
});
