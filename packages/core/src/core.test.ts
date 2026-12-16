import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { formatMarkdownReport, generatePgTapSql, runChecks } from "./index.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");

test("demo 01-broken-rls fails on RLS-02 and SEC-01 and redacts secret value", () => {
  const dir = resolve(REPO_ROOT, "examples/demo-invoices/revisions/01-broken-rls");
  const report = runChecks({ targetDir: dir });

  assert.equal(report.overallStatus, "fail");
  assert.ok(report.findings.some((f) => f.ruleId === "RLS-02" && f.status === "fail"));
  assert.ok(report.findings.some((f) => f.ruleId === "SEC-01" && f.status === "fail"));

  const md = formatMarkdownReport(report);
  assert.doesNotMatch(md, /sb_secret_DEMO_FAKE_KEY_DO_NOT_EXPOSE_987654/);
  assert.match(md, /Paste into your coding assistant/);
});

test("demo 02-deny-all-rls fails on RLS-03 (deny-all never passes)", () => {
  const dir = resolve(REPO_ROOT, "examples/demo-invoices/revisions/02-deny-all-rls");
  const report = runChecks({ targetDir: dir });

  assert.equal(report.overallStatus, "fail");
  assert.ok(report.findings.some((f) => f.ruleId === "RLS-03" && f.status === "fail"));
});

test("demo 03-fixed-rls passes all checks and allows publishable Supabase key", () => {
  const dir = resolve(REPO_ROOT, "examples/demo-invoices/revisions/03-fixed-rls");
  const report = runChecks({ targetDir: dir });

  assert.equal(report.overallStatus, "pass");
  assert.equal(report.summary.failed, 0);
  assert.equal(report.summary.incomplete, 0);
  assert.ok(report.findings.some((f) => f.ruleId === "RLS-OK" && f.status === "pass"));
  assert.ok(report.findings.some((f) => f.ruleId === "SEC-OK" && f.status === "pass"));
});

test("missing config returns incomplete (never pass)", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-empty-"));
  try {
    const report = runChecks({ targetDir: tmp });
    assert.equal(report.overallStatus, "incomplete");
    assert.ok(report.findings.some((f) => f.ruleId === "CFG-01" && f.status === "incomplete"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("anon policy fails on RLS-04 and DROP POLICY is tracked across migrations", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-anon-"));
  try {
    mkdirSync(join(tmp, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(tmp, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "test-anon",
        migrationsDir: "supabase/migrations",
        privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
      }),
    );
    writeFileSync(
      join(tmp, "supabase/migrations/001_init.sql"),
      `CREATE TABLE public.invoices (id uuid, user_id uuid);
       ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
       CREATE POLICY "public_read" ON public.invoices FOR SELECT TO anon USING (true);`,
    );

    const first = runChecks({ targetDir: tmp });
    assert.equal(first.overallStatus, "fail");
    assert.ok(first.findings.some((f) => f.ruleId === "RLS-04"));

    writeFileSync(
      join(tmp, "supabase/migrations/002_fix.sql"),
      `DROP POLICY "public_read" ON public.invoices;
       CREATE POLICY "owner_only" ON public.invoices FOR SELECT TO authenticated USING ((select auth.uid()) = user_id);`,
    );

    const second = runChecks({ targetDir: tmp });
    assert.equal(second.overallStatus, "pass");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("generatePgTapSql includes 6 assertions for Alice, Bob, and Anon", () => {
  const sql = generatePgTapSql({ table: "invoices", ownerColumn: "user_id" });
  assert.match(sql, /SELECT plan\(6\);/);
  assert.match(sql, /SET LOCAL ROLE authenticated;/);
  assert.match(sql, /SET LOCAL ROLE anon;/);
});
