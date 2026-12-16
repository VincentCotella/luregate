import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { loadConfig } from "./config.js";
import { runChecks } from "./index.js";
import {
  AGENTS_MARKER_END,
  AGENTS_MARKER_START,
  applyInitPlan,
  buildPrWorkflowYaml,
  formatInitPlan,
  planInit,
} from "./init.js";
import type { LuregateConfig } from "./types.js";

function snapshotTree(root: string): Map<string, Buffer> {
  const files = new Map<string, Buffer>();
  const walk = (dir: string, rel: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const childRel = rel === "" ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) walk(join(dir, entry.name), childRel);
      else files.set(childRel, readFileSync(join(dir, entry.name)));
    }
  };
  walk(root, "");
  return files;
}

function assertSameTree(actual: Map<string, Buffer>, expected: Map<string, Buffer>): void {
  assert.deepEqual([...actual.keys()], [...expected.keys()]);
  for (const [rel, content] of expected) {
    assert.ok(actual.get(rel)?.equals(content), `${rel} must stay byte-identical`);
  }
}

/**
 * Layout documented in kits/vibe-coding/UNINSTALL.md: `init` appends one line break when the
 * existing file lacks one, then a blank line, the marked block and a closing line break.
 */
function documentedAgentsAppendix(existing: string, block: string): string {
  const separator = existing === "" ? "" : existing.endsWith("\n") ? "\n" : "\n\n";
  return `${separator}${block}\n`;
}

function extractAgentsBlock(agentsMd: string): string {
  const start = agentsMd.indexOf(AGENTS_MARKER_START);
  const end = agentsMd.indexOf(AGENTS_MARKER_END, start);
  assert.ok(start !== -1 && end !== -1, "AGENTS.md must contain the Luregate block");
  assert.equal(agentsMd.indexOf(AGENTS_MARKER_START, start + 1), -1, "AGENTS.md must not duplicate the block");
  return agentsMd.slice(start, end + AGENTS_MARKER_END.length);
}

function assertNoImplicitDemoOwnership(plan: ReturnType<typeof planInit>): void {
  const formatted = formatInitPlan(plan, false);
  assert.doesNotMatch(formatted, /\binvoices\b/i);
  assert.doesNotMatch(formatted, /\buser_id\b/i);

  for (const change of plan.changes) {
    assert.doesNotMatch(change.relativePath, /\binvoices\b/i);
    assert.doesNotMatch(change.reason, /\binvoices\b|\buser_id\b/i);
    assert.doesNotMatch(change.content, /\binvoices\b|\buser_id\b/i);
  }
}

test("generic init creates stack-agnostic config without implicit ownership assumptions", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-init-generic-"));
  try {
    const dryPlan = planInit({ targetDir: tmp, includeCursorRule: true });
    assert.equal(existsSync(join(tmp, "luregate.config.json")), false);
    assertNoImplicitDemoOwnership(dryPlan);
    assert.equal(
      dryPlan.changes.some((c) => c.relativePath.startsWith("supabase/tests/")),
      false,
    );

    const written = applyInitPlan(dryPlan);
    assert.equal(written.length, 4);
    assert.equal(existsSync(join(tmp, "luregate.config.json")), true);
    assert.equal(existsSync(join(tmp, "AGENTS.md")), true);
    assert.equal(existsSync(join(tmp, ".cursor/rules/luregate.mdc")), true);
    assert.equal(existsSync(join(tmp, ".github/workflows/luregate.yml")), true);

    const config = JSON.parse(readFileSync(join(tmp, "luregate.config.json"), "utf8")) as LuregateConfig;
    assert.equal(config.migrationsDir, undefined);
    assert.equal(config.privateTables, undefined);
    assert.equal(config.secrets?.enabled, true);
    assert.ok(Array.isArray(config.scanners) && config.scanners.length > 0);

    const loaded = loadConfig(tmp);
    assert.equal(loaded.error, undefined);
    const report = runChecks({ targetDir: tmp });
    assert.equal(report.overallStatus, "pass");

    const secondPlan = planInit({ targetDir: tmp, includeCursorRule: true });
    assert.ok(secondPlan.changes.every((c) => c.action === "unchanged"));
    assert.equal(applyInitPlan(secondPlan).length, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("supabase init without table/owner leaves privateTables empty and makes no implicit ownership assumptions", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-init-supabase-empty-"));
  try {
    const dryPlan = planInit({ targetDir: tmp, stack: "supabase" });
    assertNoImplicitDemoOwnership(dryPlan);
    assert.equal(
      dryPlan.changes.some((c) => c.relativePath.startsWith("supabase/tests/")),
      false,
    );

    const written = applyInitPlan(dryPlan);
    assert.equal(written.length, 3);
    assert.equal(existsSync(join(tmp, "luregate.config.json")), true);
    assert.equal(existsSync(join(tmp, "AGENTS.md")), true);
    assert.equal(existsSync(join(tmp, ".github/workflows/luregate.yml")), true);
    assert.equal(existsSync(join(tmp, "supabase/tests")), false);

    const config = JSON.parse(readFileSync(join(tmp, "luregate.config.json"), "utf8")) as LuregateConfig;
    assert.equal(config.migrationsDir, "supabase/migrations");
    assert.deepEqual(config.privateTables, []);
    assert.equal(config.secrets?.enabled, true);

    const agents = readFileSync(join(tmp, "AGENTS.md"), "utf8");
    assert.ok(agents.includes(AGENTS_MARKER_START));
    assert.doesNotMatch(agents, /Declared private tables/);
    assert.doesNotMatch(agents, /\binvoices\b|\buser_id\b/i);

    const loaded = loadConfig(tmp);
    assert.equal(loaded.error, undefined);
    const report = runChecks({ targetDir: tmp });
    assert.equal(report.overallStatus, "pass");

    const secondPlan = planInit({ targetDir: tmp, stack: "supabase" });
    assert.ok(secondPlan.changes.every((c) => c.action === "unchanged"));
    assert.equal(applyInitPlan(secondPlan).length, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("auto-detected supabase repo (supabase dir or migrationsDir) without table/owner assumes no demo ownership", () => {
  const tmpDirAuto = mkdtempSync(join(tmpdir(), "luregate-init-supabase-dir-"));
  const tmpMigAuto = mkdtempSync(join(tmpdir(), "luregate-init-supabase-mig-"));
  try {
    mkdirSync(join(tmpDirAuto, "supabase"), { recursive: true });
    const dirPlan = planInit({ targetDir: tmpDirAuto });
    assertNoImplicitDemoOwnership(dirPlan);
    applyInitPlan(dirPlan);
    const dirConfig = JSON.parse(readFileSync(join(tmpDirAuto, "luregate.config.json"), "utf8")) as LuregateConfig;
    assert.equal(dirConfig.migrationsDir, "supabase/migrations");
    assert.deepEqual(dirConfig.privateTables, []);
    assert.equal(existsSync(join(tmpDirAuto, "supabase/tests")), false);

    const migPlan = planInit({ targetDir: tmpMigAuto, migrationsDir: "db/migrations" });
    assertNoImplicitDemoOwnership(migPlan);
    applyInitPlan(migPlan);
    const migConfig = JSON.parse(readFileSync(join(tmpMigAuto, "luregate.config.json"), "utf8")) as LuregateConfig;
    assert.equal(migConfig.migrationsDir, "db/migrations");
    assert.deepEqual(migConfig.privateTables, []);
    assert.equal(existsSync(join(tmpMigAuto, "supabase/tests")), false);
  } finally {
    rmSync(tmpDirAuto, { recursive: true, force: true });
    rmSync(tmpMigAuto, { recursive: true, force: true });
  }
});

test("supabase init with explicit table/owner pair is idempotent and preserves existing AGENTS.md instructions", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-init-explicit-"));
  try {
    const existingAgents = "# Project rules\n\nAlways use strict TypeScript.\n";
    writeFileSync(join(tmp, "AGENTS.md"), existingAgents, "utf8");

    const dryPlan = planInit({
      targetDir: tmp,
      table: "orders",
      ownerColumn: "account_id",
      label: "Customer orders",
    });
    assert.equal(existsSync(join(tmp, "luregate.config.json")), false);
    assert.equal(readFileSync(join(tmp, "AGENTS.md"), "utf8"), existingAgents);
    assertNoImplicitDemoOwnership(dryPlan);
    assert.ok(dryPlan.changes.some((c) => c.relativePath === "luregate.config.json" && c.action === "create"));
    assert.ok(dryPlan.changes.some((c) => c.relativePath === "AGENTS.md" && c.action === "append"));
    assert.ok(dryPlan.changes.some((c) => c.relativePath === "supabase/tests/rls_orders.sql" && c.action === "create"));

    const written = applyInitPlan(dryPlan);
    assert.equal(written.length, 4);
    assert.equal(existsSync(join(tmp, "luregate.config.json")), true);
    assert.equal(existsSync(join(tmp, "supabase/tests/rls_orders.sql")), true);
    assert.equal(existsSync(join(tmp, ".github/workflows/luregate.yml")), true);

    const config = JSON.parse(readFileSync(join(tmp, "luregate.config.json"), "utf8")) as LuregateConfig;
    assert.equal(config.migrationsDir, "supabase/migrations");
    assert.deepEqual(config.privateTables, [
      {
        table: "orders",
        schema: "public",
        ownerColumn: "account_id",
        label: "Customer orders",
      },
    ]);

    const pgTap = readFileSync(join(tmp, "supabase/tests/rls_orders.sql"), "utf8");
    assert.match(pgTap, /FROM public\.orders WHERE account_id =/);
    assert.doesNotMatch(pgTap, /\binvoices\b|\buser_id\b/i);

    const updatedAgents = readFileSync(join(tmp, "AGENTS.md"), "utf8");
    assert.ok(updatedAgents.includes("Always use strict TypeScript."));
    assert.ok(updatedAgents.includes(AGENTS_MARKER_START));
    assert.ok(updatedAgents.includes("`public.orders` (owner column: `account_id`)"));
    assert.doesNotMatch(updatedAgents, /\binvoices\b|\buser_id\b/i);

    const wf = readFileSync(join(tmp, ".github/workflows/luregate.yml"), "utf8");
    assert.match(wf, /actions\/checkout@[0-9a-f]{40}/);
    assert.match(wf, /actions\/setup-node@[0-9a-f]{40}/);

    const secondPlan = planInit({ targetDir: tmp, table: "orders", ownerColumn: "account_id" });
    assert.ok(secondPlan.changes.every((c) => c.action === "unchanged"));
    assert.equal(applyInitPlan(secondPlan).length, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("init rejects incomplete or invalid ownership options without writing files", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-init-incomplete-"));
  try {
    assert.throws(
      () => planInit({ targetDir: tmp, table: "orders" }),
      /Incomplete ownership declaration/,
    );
    assert.throws(
      () => planInit({ targetDir: tmp, stack: "supabase", table: "orders" }),
      /Incomplete ownership declaration/,
    );
    assert.throws(
      () => planInit({ targetDir: tmp, ownerColumn: "account_id" }),
      /Incomplete ownership declaration/,
    );
    assert.throws(
      () => planInit({ targetDir: tmp, stack: "supabase", ownerColumn: "account_id" }),
      /Incomplete ownership declaration/,
    );
    assert.throws(
      () => planInit({ targetDir: tmp, table: "   ", ownerColumn: "account_id" }),
      /"table" must be a non-empty string/,
    );
    assert.throws(
      () => planInit({ targetDir: tmp, table: "orders", ownerColumn: "" }),
      /"ownerColumn" must be a non-empty string/,
    );
    assert.throws(
      () => planInit({ targetDir: tmp, stack: "generic", table: "orders", ownerColumn: "account_id" }),
      /require the "supabase" stack/,
    );

    assert.equal(existsSync(join(tmp, "luregate.config.json")), false);
    assert.equal(existsSync(join(tmp, "AGENTS.md")), false);
    assert.equal(existsSync(join(tmp, "supabase/tests")), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("existing config without privateTables or with invalid JSON never falls back to demo ownership", () => {
  const tmpNoTables = mkdtempSync(join(tmpdir(), "luregate-init-existing-notables-"));
  const tmpInvalid = mkdtempSync(join(tmpdir(), "luregate-init-existing-invalid-"));
  const tmpWithTables = mkdtempSync(join(tmpdir(), "luregate-init-existing-tables-"));
  try {
    mkdirSync(join(tmpNoTables, "supabase"), { recursive: true });
    writeFileSync(
      join(tmpNoTables, "luregate.config.json"),
      JSON.stringify({ schemaVersion: "0.1.0", projectName: "existing-app", secrets: { enabled: true } }),
      "utf8",
    );
    const planNoTables = planInit({ targetDir: tmpNoTables });
    assertNoImplicitDemoOwnership(planNoTables);
    assert.equal(
      planNoTables.changes.some((c) => c.relativePath.startsWith("supabase/tests/")),
      false,
    );

    writeFileSync(join(tmpInvalid, "luregate.config.json"), "{ invalid json", "utf8");
    const planInvalid = planInit({ targetDir: tmpInvalid, stack: "supabase" });
    assertNoImplicitDemoOwnership(planInvalid);
    assert.equal(
      planInvalid.changes.some((c) => c.relativePath.startsWith("supabase/tests/")),
      false,
    );

    writeFileSync(
      join(tmpWithTables, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "existing-rls-app",
        migrationsDir: "supabase/migrations",
        privateTables: [{ table: "projects", schema: "public", ownerColumn: "org_id" }],
      }),
      "utf8",
    );
    const planWithTables = planInit({ targetDir: tmpWithTables, stack: "supabase" });
    assertNoImplicitDemoOwnership(planWithTables);
    assert.ok(
      planWithTables.changes.some((c) => c.relativePath === "supabase/tests/rls_projects.sql" && c.action === "create"),
    );
  } finally {
    rmSync(tmpNoTables, { recursive: true, force: true });
    rmSync(tmpInvalid, { recursive: true, force: true });
    rmSync(tmpWithTables, { recursive: true, force: true });
  }
});

test("init preserves customized .github/workflows/luregate.yml and unrelated existing workflows", () => {
  const tmpCustom = mkdtempSync(join(tmpdir(), "luregate-init-preserve-wf-"));
  const tmpSibling = mkdtempSync(join(tmpdir(), "luregate-init-sibling-wf-"));
  try {
    // 1. Existing customized .github/workflows/luregate.yml must be left untouched
    const customWorkflowDir = join(tmpCustom, ".github/workflows");
    mkdirSync(customWorkflowDir, { recursive: true });
    const customWorkflow = "name: Custom Luregate Gate\non: [push]\npermissions: {}\n";
    writeFileSync(join(customWorkflowDir, "luregate.yml"), customWorkflow, "utf8");

    const customPlan = planInit({ targetDir: tmpCustom });
    const wfChange = customPlan.changes.find((c) => c.relativePath === ".github/workflows/luregate.yml");
    assert.ok(wfChange, "Expected workflow entry in plan");
    assert.equal(wfChange.action, "unchanged");
    assert.equal(wfChange.content, customWorkflow);

    const writtenCustom = applyInitPlan(customPlan);
    assert.equal(
      writtenCustom.some((c) => c.relativePath === ".github/workflows/luregate.yml"),
      false,
      "applyInitPlan must not rewrite an existing .github/workflows/luregate.yml",
    );
    assert.equal(readFileSync(join(customWorkflowDir, "luregate.yml"), "utf8"), customWorkflow);

    // 2. Existing unrelated workflows stay untouched when luregate.yml is added alongside them
    const siblingWorkflowDir = join(tmpSibling, ".github/workflows");
    mkdirSync(siblingWorkflowDir, { recursive: true });
    const existingCi = "name: App CI\non: [pull_request]\njobs:\n  test:\n    runs-on: ubuntu-24.04\n";
    writeFileSync(join(siblingWorkflowDir, "ci.yml"), existingCi, "utf8");

    const siblingPlan = planInit({ targetDir: tmpSibling });
    applyInitPlan(siblingPlan);

    assert.equal(readFileSync(join(siblingWorkflowDir, "ci.yml"), "utf8"), existingCi);
    assert.equal(readFileSync(join(siblingWorkflowDir, "luregate.yml"), "utf8"), buildPrWorkflowYaml());
  } finally {
    rmSync(tmpCustom, { recursive: true, force: true });
    rmSync(tmpSibling, { recursive: true, force: true });
  }
});

test("repeated init never rewrites pre-existing assistant rules, Cursor rules, workflows, config or SQL and appends the AGENTS.md block once", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-init-repeat-"));
  try {
    const existing: Record<string, string> = {
      "AGENTS.md": "# Team rules\n\nRun `npm test` before pushing.",
      "CLAUDE.md": "# Claude instructions\n\nNever force-push.\n",
      ".cursor/rules/project.mdc":
        "---\ndescription: Project conventions\nalwaysApply: true\n---\n\nUse strict TypeScript.\n",
      ".cursor/rules/luregate.mdc":
        "---\ndescription: Luregate guardrails (customized)\nalwaysApply: true\n---\n\nCustom rule without markers.\n",
      ".github/workflows/ci.yml":
        "name: App CI\non: [pull_request]\njobs:\n  test:\n    runs-on: ubuntu-24.04\n",
      ".github/workflows/luregate.yml": "name: Luregate (customized)\non: [push]\npermissions: {}\n",
      "luregate.config.json": JSON.stringify(
        {
          schemaVersion: "0.1.0",
          projectName: "existing-app",
          migrationsDir: "supabase/migrations",
          privateTables: [
            { table: "orders", schema: "public", ownerColumn: "account_id", label: "Orders" },
            { table: "invoices", schema: "public", ownerColumn: "org_id" },
          ],
          secrets: { enabled: true },
        },
        null,
        4,
      ),
      "supabase/tests/rls_orders.sql":
        "-- Hand-written pgTAP test\nSELECT plan(1);\nSELECT finishes_ok();\nSELECT * FROM finish();\n",
    };
    for (const [rel, content] of Object.entries(existing)) {
      mkdirSync(dirname(join(tmp, rel)), { recursive: true });
      writeFileSync(join(tmp, rel), content, "utf8");
    }
    const before = snapshotTree(tmp);

    const written = applyInitPlan(planInit({ targetDir: tmp, includeCursorRule: true }));
    assert.deepEqual(
      written.map((c) => `${c.action} ${c.relativePath}`).sort(),
      ["append AGENTS.md", "create supabase/tests/rls_invoices.sql"],
    );

    const afterFirst = snapshotTree(tmp);
    assert.deepEqual(
      [...afterFirst.keys()].filter((rel) => !before.has(rel)),
      ["supabase/tests/rls_invoices.sql"],
      "exactly one new file, no duplicated rules or workflows",
    );
    for (const [rel, content] of before) {
      if (rel !== "AGENTS.md") {
        assert.ok(afterFirst.get(rel)?.equals(content), `${rel} must stay byte-identical`);
      }
    }

    const originalAgents = existing["AGENTS.md"]!;
    const agents = afterFirst.get("AGENTS.md")!.toString("utf8");
    const block = extractAgentsBlock(agents);
    assert.equal(agents, originalAgents + documentedAgentsAppendix(originalAgents, block));
    assert.match(block, /`public\.orders` \(owner column: `account_id`\)/);
    assert.match(block, /`public\.invoices` \(owner column: `org_id`\)/);

    const secondPlan = planInit({ targetDir: tmp, includeCursorRule: true });
    assert.ok(secondPlan.changes.every((c) => c.action === "unchanged"));
    assert.equal(applyInitPlan(secondPlan).length, 0);
    assertSameTree(snapshotTree(tmp), afterFirst);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

for (const original of ["", "  \t", "\n\n", " \r\n\t\r\n"]) {
  test(`init preserves AGENTS.md whitespace on rerun and removal (${JSON.stringify(original)})`, (t) => {
    const tmp = mkdtempSync(join(tmpdir(), "luregate-init-whitespace-"));
    t.after(() => rmSync(tmp, { recursive: true, force: true }));
    const path = join(tmp, "AGENTS.md");
    writeFileSync(path, original);

    applyInitPlan(planInit({ targetDir: tmp }));
    const agents = readFileSync(path, "utf8");
    const appendix = documentedAgentsAppendix(original, extractAgentsBlock(agents));
    assert.equal(agents, original + appendix);
    assert.equal(applyInitPlan(planInit({ targetDir: tmp })).length, 0);
    assert.equal(readFileSync(path, "utf8").slice(0, -appendix.length), original);
  });
}
