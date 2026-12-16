import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  AGENTS_MARKER_END,
  AGENTS_MARKER_START,
  buildPrWorkflowYaml,
  type InitJsonOutput,
} from "@luregate/core";

const CLI_PATH = fileURLToPath(new URL("./bin.js", import.meta.url));

function writeTree(baseDir: string, files: Record<string, string>): void {
  for (const [relPath, content] of Object.entries(files)) {
    const abs = join(baseDir, relPath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
}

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

/** Mirrors UNINSTALL.md step 2: drop exactly the text `init` appended to a pre-existing AGENTS.md. */
function removeAppendedAgentsBlock(agentsMd: string, original: string): string {
  const appendix = documentedAgentsAppendix(original, extractAgentsBlock(agentsMd));
  assert.ok(agentsMd.startsWith(original), "init must keep the original AGENTS.md content as prefix");
  assert.ok(agentsMd.endsWith(appendix), "appended text must match the layout documented in UNINSTALL.md");
  return agentsMd.slice(0, agentsMd.length - appendix.length);
}

function runInit(repo: string, args: string[]): InitJsonOutput {
  const result = spawnSync(process.execPath, [CLI_PATH, "init", repo, "--apply", "--json", ...args], {
    encoding: "utf8",
  });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout) as InitJsonOutput;
}

function assertNothingPlanned(output: InitJsonOutput): void {
  assert.equal(output.plan.pendingChanges, 0);
  assert.ok(output.plan.changes.length > 0);
  assert.ok(output.plan.changes.every((c) => c.action === "unchanged"));
}

test("init rejects incomplete ownership before writing files", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "luregate-init-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  for (const args of [["--table", "orders"], ["--owner"], ["--table", "--owner", "uid"]]) {
    const result = spawnSync(process.execPath, [CLI_PATH, "init", "--apply", ...args], {
      cwd,
      encoding: "utf8",
    });
    assert.equal(result.status, 2);
    assert.match(result.stderr, /^luregate init: (Incomplete ownership|Missing value)/);
    assert.doesNotMatch(result.stderr, /\n\s+at /);
    assert.deepEqual(readdirSync(cwd), []);
  }
});

test("init --json outputs deterministic per-root detection, ambiguities, and suggestions without writing files", (t) => {
  const repo = mkdtempSync(join(tmpdir(), "luregate-cli-init-json-"));
  t.after(() => rmSync(repo, { recursive: true, force: true }));

  writeTree(repo, {
    ".github/workflows/ci.yml": "name: CI\n",
    "apps/web/package.json": JSON.stringify({
      name: "web",
      dependencies: { next: "15.1.0", "@supabase/supabase-js": "^2.49.0" },
    }),
    "apps/web/supabase/config.toml": "[api]\nport = 54321\n",
    "services/api/pyproject.toml": '[project]\ndependencies = ["fastapi", "psycopg"]\n',
    "services/api/migrations/001.sql": "CREATE TABLE items (id UUID PRIMARY KEY);\n",
    "services/worker/go.mod": "module example.com/worker\n\ngo 1.23\n",
    "infra/main.tf": 'terraform {}\nresource "null_resource" "x" {}\n',
    "db-generic/migrations/001.sql": "CREATE TABLE things (id INT PRIMARY KEY);\n",
    ".env": "SECRET_KEY=CLI_TEST_NEVER_READ_SECRET\n",
  });

  const run1 = spawnSync(process.execPath, [CLI_PATH, "init", repo, "--json"], {
    encoding: "utf8",
  });
  const run2 = spawnSync(process.execPath, [CLI_PATH, "init", repo, "--json"], {
    encoding: "utf8",
  });

  assert.equal(run1.status, 0, run1.stderr);
  assert.equal(run2.status, 0, run2.stderr);
  assert.equal(run1.stdout, run2.stdout, "JSON output must be deterministic across runs");
  assert.equal(existsSync(join(repo, "luregate.config.json")), false);
  assert.equal(run1.stdout.includes("CLI_TEST_NEVER_READ_SECRET"), false);

  const parsed = JSON.parse(run1.stdout) as InitJsonOutput;
  assert.equal(parsed.schemaVersion, "0.1.0");
  assert.equal(parsed.mode, "dry-run");
  assert.equal(parsed.detection.workspaceKind, "multi-root");
  assert.equal(parsed.detection.guarantees.offline, true);
  assert.equal(parsed.detection.guarantees.projectCodeExecuted, false);
  assert.equal(parsed.detection.guarantees.secretsRead, false);
  assert.equal(parsed.detection.guarantees.implicitActivation, false);
  assert.equal(parsed.detection.guarantees.assumedOwnership, false);

  assert.deepEqual(
    parsed.detection.roots.map((r) => r.root),
    [".", "apps/web", "db-generic", "infra", "services/api", "services/worker"],
  );
  assert.ok(
    parsed.detection.ambiguities.some(
      (a) => a.root === "db-generic" && a.code === "ambiguous-sql-dialect",
    ),
  );
  assert.ok(parsed.plan.pendingChanges > 0);
  assert.ok(
    parsed.plan.changes.some(
      (c) => c.relativePath === "luregate.config.json" && c.action === "create",
    ),
  );
});

test("init supports --override and --overrides-file with --json and --apply idempotency", (t) => {
  const repo = mkdtempSync(join(tmpdir(), "luregate-cli-init-ov-"));
  const metaDir = mkdtempSync(join(tmpdir(), "luregate-cli-init-ovfile-"));
  t.after(() => {
    rmSync(repo, { recursive: true, force: true });
    rmSync(metaDir, { recursive: true, force: true });
  });

  writeTree(repo, {
    ".github/workflows/ci.yml": "name: CI\n",
    ".gitlab-ci.yml": "stages: [test]\n",
    "db-generic/migrations/001.sql": "CREATE TABLE notes (id INT PRIMARY KEY);\n",
    "legacy/go.mod": "module example.com/legacy\n\ngo 1.22\n",
  });

  const overridesFile = join(metaDir, "overrides.json");
  writeFileSync(
    overridesFile,
    JSON.stringify({
      overrides: [{ root: "legacy", ignore: true, reason: "Archived" }],
    }),
    "utf8",
  );

  const dryRes = spawnSync(
    process.execPath,
    [
      CLI_PATH,
      "init",
      repo,
      "--overrides-file",
      overridesFile,
      "--override",
      "db-generic:enable:postgresql",
      "--override=.:disable:gitlab-ci",
      "--json",
    ],
    { encoding: "utf8" },
  );
  assert.equal(dryRes.status, 0, dryRes.stderr);

  const dryJson = JSON.parse(dryRes.stdout) as InitJsonOutput;
  assert.equal(dryJson.detection.ambiguities.length, 0);
  assert.equal(dryJson.detection.overrides.length, 3);

  const dbRoot = dryJson.detection.roots.find((r) => r.root === "db-generic");
  assert.equal(
    dbRoot?.capabilities.find((c) => c.id === "postgresql")?.status,
    "enabled-override",
  );
  const legacyRoot = dryJson.detection.roots.find((r) => r.root === "legacy");
  assert.equal(legacyRoot?.ignored, true);

  // Apply and verify idempotent second run preserves existing CI
  const applyRes = spawnSync(
    process.execPath,
    [CLI_PATH, "init", repo, "--apply", "--json"],
    { encoding: "utf8" },
  );
  assert.equal(applyRes.status, 0, applyRes.stderr);
  const applyJson = JSON.parse(applyRes.stdout) as InitJsonOutput;
  assert.equal(applyJson.mode, "applied");
  assert.equal(existsSync(join(repo, "luregate.config.json")), true);
  assert.equal(existsSync(join(repo, ".github/workflows/luregate.yml")), true);
  assert.equal(
    readFileSync(join(repo, ".github/workflows/ci.yml"), "utf8"),
    "name: CI\n",
  );

  const secondRes = spawnSync(
    process.execPath,
    [CLI_PATH, "init", repo, "--apply", "--json"],
    { encoding: "utf8" },
  );
  assert.equal(secondRes.status, 0, secondRes.stderr);
  const secondJson = JSON.parse(secondRes.stdout) as InitJsonOutput;
  assert.equal(secondJson.plan.pendingChanges, 0);
  assert.ok(secondJson.plan.changes.every((c) => c.action === "unchanged"));
});

test("init rejects invalid overrides, escaping roots, and unknown flags before writing files", (t) => {
  const repo = mkdtempSync(join(tmpdir(), "luregate-cli-init-err-"));
  t.after(() => rmSync(repo, { recursive: true, force: true }));

  const invalidCalls: Array<{ args: string[]; pattern: RegExp }> = [
    {
      args: ["--override", ".:enable:not-a-cap"],
      pattern: /Unknown capability/,
    },
    {
      args: ["--override", "../outside:enable:go"],
      pattern: /escapes the workspace/,
    },
    {
      args: ["--override", ".:enable:go", "--override", ".:disable:go"],
      pattern: /cannot be both enabled and disabled/,
    },
    {
      args: ["--unknown-flag"],
      pattern: /Unknown option/,
    },
    {
      args: ["--stack", "invalid"],
      pattern: /Invalid value "invalid" for --stack/,
    },
  ];

  for (const item of invalidCalls) {
    const res = spawnSync(
      process.execPath,
      [CLI_PATH, "init", repo, "--apply", ...item.args],
      { encoding: "utf8" },
    );
    assert.equal(res.status, 2);
    assert.match(res.stderr, /^luregate init:/);
    assert.match(res.stderr, item.pattern);
    assert.doesNotMatch(res.stderr, /\n\s+at /);
    assert.deepEqual(readdirSync(repo), []);
  }
});

test("init on a project with existing rules preserves them byte for byte, is a no-op on rerun, and UNINSTALL.md restores the original tree", (t) => {
  const repo = mkdtempSync(join(tmpdir(), "luregate-cli-init-existing-"));
  t.after(() => rmSync(repo, { recursive: true, force: true }));

  const existing: Record<string, string> = {
    "AGENTS.md": "# Team rules\n\nRun `npm test` before pushing.\n",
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
  writeTree(repo, existing);
  const before = snapshotTree(repo);

  const first = runInit(repo, ["--cursor"]);
  assert.equal(first.mode, "applied");
  assert.deepEqual(
    first.plan.changes
      .filter((c) => c.action !== "unchanged")
      .map((c) => `${c.action} ${c.relativePath}`)
      .sort(),
    ["append AGENTS.md", "create supabase/tests/rls_invoices.sql"],
  );

  const afterFirst = snapshotTree(repo);
  assert.deepEqual(
    [...afterFirst.keys()].filter((rel) => !before.has(rel)),
    ["supabase/tests/rls_invoices.sql"],
    "only the missing pgTAP test is created; no duplicate rule, workflow or config",
  );
  for (const [rel, content] of before) {
    if (rel !== "AGENTS.md") {
      assert.ok(afterFirst.get(rel)?.equals(content), `${rel} must stay byte-identical`);
    }
  }
  const originalAgents = existing["AGENTS.md"]!;
  const agents = afterFirst.get("AGENTS.md")!.toString("utf8");
  assert.equal(agents, originalAgents + documentedAgentsAppendix(originalAgents, extractAgentsBlock(agents)));
  assert.deepEqual(readdirSync(join(repo, ".cursor/rules")).sort(), ["luregate.mdc", "project.mdc"]);
  assert.deepEqual(readdirSync(join(repo, ".github/workflows")).sort(), ["ci.yml", "luregate.yml"]);
  assert.deepEqual(readdirSync(join(repo, "supabase/tests")).sort(), ["rls_invoices.sql", "rls_orders.sql"]);

  assertNothingPlanned(runInit(repo, ["--cursor"]));
  assertSameTree(snapshotTree(repo), afterFirst);

  // UNINSTALL.md: only the generated pgTAP test and the appended AGENTS.md block were added by init;
  // the pre-existing config, Cursor rule and workflow are kept because init did not create them.
  unlinkSync(join(repo, "supabase/tests/rls_invoices.sql"));
  writeFileSync(join(repo, "AGENTS.md"), removeAppendedAgentsBlock(agents, originalAgents), "utf8");
  assertSameTree(snapshotTree(repo), before);
});

test("init on a fresh project creates exactly the documented files and UNINSTALL.md restores the original tree", (t) => {
  const repo = mkdtempSync(join(tmpdir(), "luregate-cli-init-fresh-"));
  t.after(() => rmSync(repo, { recursive: true, force: true }));

  const existing: Record<string, string> = {
    "CLAUDE.md": "# Claude instructions\n\nNever force-push.\n",
    ".cursor/rules/project.mdc": "---\ndescription: Project conventions\n---\n\nUse strict TypeScript.\n",
    ".github/workflows/ci.yml": "name: App CI\non: [pull_request]\n",
  };
  writeTree(repo, existing);
  const before = snapshotTree(repo);

  runInit(repo, ["--cursor", "--table", "orders", "--owner", "account_id"]);

  const afterFirst = snapshotTree(repo);
  const created = [...afterFirst.keys()].filter((rel) => !before.has(rel));
  assert.deepEqual(created, [
    ".cursor/rules/luregate.mdc",
    ".github/workflows/luregate.yml",
    "AGENTS.md",
    "luregate.config.json",
    "supabase/tests/rls_orders.sql",
  ]);
  for (const [rel, content] of before) {
    assert.ok(afterFirst.get(rel)?.equals(content), `${rel} must stay byte-identical`);
  }

  const agents = afterFirst.get("AGENTS.md")!.toString("utf8");
  const block = extractAgentsBlock(agents);
  assert.equal(agents, `# Coding Assistant Instructions\n\n${block}\n`);
  assert.match(block, /`public\.orders` \(owner column: `account_id`\)/);
  assert.equal(
    afterFirst.get(".cursor/rules/luregate.mdc")!.toString("utf8"),
    `---\ndescription: Luregate security guardrails\nalwaysApply: true\n---\n\n${block}\n`,
    "Cursor rule carries the same single marked block as AGENTS.md",
  );
  assert.equal(
    afterFirst.get(".github/workflows/luregate.yml")!.toString("utf8"),
    buildPrWorkflowYaml(),
  );
  assert.deepEqual(readdirSync(join(repo, ".cursor/rules")).sort(), ["luregate.mdc", "project.mdc"]);
  assert.deepEqual(readdirSync(join(repo, ".github/workflows")).sort(), ["ci.yml", "luregate.yml"]);
  assert.deepEqual(readdirSync(join(repo, "supabase/tests")), ["rls_orders.sql"]);

  assertNothingPlanned(runInit(repo, ["--cursor", "--table", "orders", "--owner", "account_id"]));
  assertSameTree(snapshotTree(repo), afterFirst);

  // UNINSTALL.md: every file init created is deleted, including AGENTS.md because it holds nothing else.
  for (const rel of created) {
    unlinkSync(join(repo, rel));
  }
  assertSameTree(snapshotTree(repo), before);
});
