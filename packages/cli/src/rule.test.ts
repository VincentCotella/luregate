import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { validateApprovedAccessRule } from "@luregate/core";

test("closed stdin: discover, review and explicitly save a synthetic read rule", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "lg-rule-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const root = resolve(import.meta.dirname, "../../..");
  function run(status: number, ...args: string[]) {
    const child = spawnSync(process.execPath, [join(import.meta.dirname, "bin.js"), "rule", ...args, "--json"],
      { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 10000 });
    assert.equal(child.status, status, child.stderr + child.stdout);
    assert.equal(child.stderr, "");
    const report = JSON.parse(child.stdout);
    assert.equal(report.exitCode, status);
    assert.equal(report.contractVersion, "1.0");
    return report;
  }
  const args = ["preview", "--root", join(root, "fixtures/nextjs-supabase"),
    "--table", "documents", "--route", "/api/documents"];
  run(2, ...args, "--table", "invoices");
  run(2, ...args, "--save", "bad.json");
  const { rule } = run(0, ...args);
  assert.deepEqual(readdirSync(cwd), []);
  assert.equal(rule.resource.ownerColumn, "owner_id");
  assert.equal(rule.status, "draft");
  assert.deepEqual(rule.expectations, []);
  const file = join(cwd, "draft.json");
  writeFileSync(file, JSON.stringify(rule));
  const review = ["review", "--file", "draft.json"];
  const approve = [...review, "--confirm", "--reviewer", "fixture-reviewer", "--save", "approved.json"];
  run(2, ...approve);
  const { records, identities, expectations } = JSON.parse(readFileSync(
    join(root, "examples/demo-invoices/access-rule.json"), "utf8"));
  Object.assign(rule, { records, identities, expectations });
  rule.api.allowedFields = ["id", "title"];
  rule.api.protectedFields = ["owner_id"];
  writeFileSync(file, JSON.stringify(rule));
  run(0, ...review);
  assert.deepEqual(readdirSync(cwd), ["draft.json"]);
  run(0, ...approve);
  const approved = readFileSync(join(cwd, "approved.json"), "utf8");
  assert.ok(validateApprovedAccessRule(JSON.parse(approved)).valid);
  run(2, ...approve);
  assert.equal(readFileSync(join(cwd, "approved.json"), "utf8"), approved);
  assert.equal(readFileSync(file, "utf8"), JSON.stringify(rule));

  // Independent synthetic observations against the rule just approved for documents.
  const alice = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
  const bob = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
  for (const revision of ["before", "after"]) {
    const observations = [
      { identityId: "alice", layer: "database", rowIds: [alice] },
      { identityId: "bob", layer: "database", rowIds: [bob] },
      { identityId: "visitor", layer: "database", rowIds: [] },
      { identityId: "alice", layer: "api", rowIds: [alice], httpStatus: 200, fields: ["id", "title"] },
      { identityId: "bob", layer: "api", rowIds: revision === "before" ? [bob] : [alice, bob],
        httpStatus: 200, fields: ["id", "title"] },
      { identityId: "visitor", layer: "api", rowIds: [], httpStatus: 401, fields: [] },
    ].map(entry => ({ ...entry, status: "observed" }));
    writeFileSync(join(cwd, revision + ".json"), JSON.stringify({
      schemaVersion: "0.1.0", ruleId: rule.ruleId, fixtureId: "documents-v1", revision, observations,
    }));
  }
  function compare(code: number, base: string, head: string) {
    const report = run(code, "compare", "--rule", "approved.json", "--base", base, "--head", head);
    assert.equal(report.source, "imported-observations");
    assert.equal(report.command, "rule compare");
    return report.comparison;
  }
  const leak = compare(1, "before.json", "after.json");
  assert.equal(leak.summary.changedPairs, 1);
  assert.equal(leak.head.layers.database, "pass");
  assert.equal(leak.head.layers.api, "fail");
  assert.deepEqual(leak.changes.find((item: { changed: boolean }) => item.changed).gainedRowIds, [alice]);
  assert.equal(compare(0, "after.json", "before.json").summary.lostRowCount, 1);
  assert.equal(compare(1, "after.json", "after.json").summary.preexistingFailures, 1);
  assert.equal(compare(2, "before.json", "missing.json"), null);
  assert.deepEqual(readdirSync(cwd).sort(), ["after.json", "approved.json", "before.json", "draft.json"]);
  assert.equal(readFileSync(join(cwd, "approved.json"), "utf8"), approved);
});

test("CLI rule preview supports split --schema-root and --app-root and refuses escapes and symlinks", (t) => {
  const base = mkdtempSync(join(tmpdir(), "lg-rule-split-"));
  t.after(() => rmSync(base, { recursive: true, force: true }));
  const cwd = join(base, "cwd");
  const repo = join(base, "repo");
  const outside = join(base, "outside");
  mkdirSync(cwd);
  mkdirSync(join(repo, "apps/database/supabase/migrations"), { recursive: true });
  mkdirSync(join(repo, "apps/web/src/app/api/invoices"), { recursive: true });
  mkdirSync(join(outside, "supabase/migrations"), { recursive: true });
  writeFileSync(
    join(repo, "apps/database/supabase/migrations/001_invoices.sql"),
    "CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid NOT NULL);\n",
  );
  writeFileSync(join(repo, "apps/web/src/app/api/invoices/route.ts"), "export async function GET() { return new Response(); }\n");
  symlinkSync(outside, join(repo, "apps/escaped"));

  function run(status: number, ...args: string[]) {
    const child = spawnSync(process.execPath, [join(import.meta.dirname, "bin.js"), "rule", "preview", "--root", repo, ...args, "--json"],
      { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 10000 });
    assert.equal(child.status, status, child.stderr + child.stdout);
    assert.equal(child.stderr, "");
    const report = JSON.parse(child.stdout);
    assert.equal(report.exitCode, status);
    return report;
  }

  const target = ["--table", "invoices", "--route", "/api/invoices"];
  const ok = run(0, "--schema-root", "apps/database", "--app-root", "apps/web", ...target);
  assert.deepEqual(readdirSync(cwd), []);
  assert.equal(ok.rule.status, "draft");
  assert.equal(ok.rule.resource.ownerColumn, "user_id");
  assert.deepEqual(ok.rule.expectations, []);
  assert.deepEqual(ok.rule.source.schemaFiles, ["apps/database/supabase/migrations/001_invoices.sql"]);
  assert.deepEqual(ok.rule.source.routeFiles, ["apps/web/src/app/api/invoices/route.ts"]);
  assert.equal(run(2, "--schema-root", "../outside", "--app-root", "apps/web", ...target).error.code, "DISCOVERY_INVALID_INPUT");
  assert.equal(run(2, "--schema-root", "apps/database", "--app-root", outside, ...target).error.code, "DISCOVERY_INVALID_INPUT");
  assert.equal(run(2, "--schema-root", "apps/escaped", "--app-root", "apps/web", ...target).error.code, "DISCOVERY_SYMLINK_FORBIDDEN");
  assert.equal(run(2, "--schema-root", "apps/database", "--app-root", "apps/escaped", ...target).error.code, "DISCOVERY_SYMLINK_FORBIDDEN");
  assert.equal(run(2, "--schema-root", "apps/database", "--schema-root", "apps/database", ...target).error.code, "INVALID_ARGUMENTS");
});
