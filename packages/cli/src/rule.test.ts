import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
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
});
