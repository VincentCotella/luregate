import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import type { AccessComparison, AccessComparisonChange, AccessObservation } from "@luregate/core";
import { escapeMarkdownCell, runCompareCommand } from "./compare.js";
import { InvoiceSnapshotError } from "./invoice-snapshots.js";
import type { DemoInvoiceAdapters } from "./verify.js";

const CLI_PATH = fileURLToPath(new URL("./bin.js", import.meta.url));
const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const DEMO_RULE = JSON.parse(readFileSync(join(REPO_ROOT, "examples/demo-invoices/access-rule.json"), "utf8")) as unknown;
const ALICE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const FORBIDDEN = [
  "FAC-ALICE-001", "FAC-BOB-001", "120000", "85000", "Bearer ", "authorization",
  "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222",
  "SECRET_CANARY_TOKEN", "/tmp/secret-raw-path",
];

interface CompareJsonReport {
  contractVersion: "1.0";
  command: "compare";
  demo: "invoices";
  status: "pass" | "fail" | "incomplete";
  exitCode: 0 | 1 | 2;
  outcome: "ok" | "finding" | "incomplete" | "error";
  base: string | null;
  head: string | null;
  ruleChanged: boolean;
  baseScenario: string | null;
  headScenario: string | null;
  comparison: AccessComparison | null;
  error?: { code: string; message: string };
  replayCommand: string;
}

const VALID_OBSERVATIONS: AccessObservation[] = [
  { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_ID] },
  { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_ID] },
  { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
  { identityId: "alice", layer: "api", status: "observed", httpStatus: 200, rowIds: [ALICE_ID], fields: ["id", "reference", "amount_cents"] },
  { identityId: "bob", layer: "api", status: "observed", httpStatus: 200, rowIds: [BOB_ID], fields: ["id", "reference", "amount_cents"] },
  { identityId: "visitor", layer: "api", status: "observed", httpStatus: 401, rowIds: [], fields: [] },
];

const API_LEAK_OBSERVATIONS: AccessObservation[] = [
  { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_ID] },
  { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_ID] },
  { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
  { identityId: "alice", layer: "api", status: "observed", httpStatus: 200, rowIds: [ALICE_ID], fields: ["id", "reference", "amount_cents"] },
  { identityId: "bob", layer: "api", status: "observed", httpStatus: 200, rowIds: [ALICE_ID, BOB_ID], fields: ["id", "reference", "amount_cents"] },
  { identityId: "visitor", layer: "api", status: "observed", httpStatus: 401, rowIds: [], fields: [] },
];

const STUB_ADAPTERS: DemoInvoiceAdapters = {
  rule: DEMO_RULE,
  async withInvoiceDatabase(_revision, cb) {
    return cb({ revision: _revision, read: () => [] });
  },
  async observeInvoiceApi() {
    return [];
  },
};

function hasRealPgBinaries(): boolean {
  const dirs = process.env.PG_BIN_DIR
    ? [resolve(process.env.PG_BIN_DIR)]
    : (process.env.PATH ?? "").split(delimiter).filter(Boolean);
  return dirs.some((dir) =>
    ["initdb", "pg_ctl", "psql"].every((name) => {
      const file = statSync(resolve(dir, name), { throwIfNoEntry: false });
      return file?.isFile() && Boolean(file.mode & 0o111);
    }),
  );
}

function runCli(args: string[], envOverrides: Record<string, string | undefined> = {}) {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...process.env, ...envOverrides })) {
    if (v !== undefined) env[k] = v;
  }
  env.NO_COLOR = "1";
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: REPO_ROOT, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 60_000,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null, `CLI killed by signal ${res.signal}`);
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function assertNoLeaks(text: string): void {
  for (const token of FORBIDDEN) {
    assert.equal(text.includes(token), false, `Output leaked forbidden value: ${token}`);
  }
}

function parseJson(res: { status: number | null; stdout: string; stderr: string }): CompareJsonReport {
  assert.equal(res.stderr, "");
  assertNoLeaks(res.stdout);
  const report = JSON.parse(res.stdout) as CompareJsonReport;
  assert.equal(res.status, report.exitCode);
  assert.equal(report.contractVersion, "1.0");
  assert.equal(report.command, "compare");
  assert.equal(report.demo, "invoices");
  assert.equal(typeof report.ruleChanged, "boolean");
  assert.equal(typeof report.replayCommand, "string");
  return report;
}

function runCompareJson(baseScenario: string, headScenario: string): CompareJsonReport {
  const report = parseJson(runCli([
    "compare", "--demo", "invoices", "--base-scenario", baseScenario, "--head-scenario", headScenario, "--json",
  ]));
  assert.equal(report.ruleChanged, false);
  assert.equal(report.baseScenario, baseScenario);
  assert.equal(report.headScenario, headScenario);
  assert.ok(report.replayCommand.includes("compare"));
  return report;
}

function findChange(c: AccessComparison, identityId: string, layer: "database" | "api"): AccessComparisonChange {
  const found = c.changes.find((x) => x.identityId === identityId && x.layer === layer);
  assert.ok(found, `Missing change for ${identityId}/${layer}`);
  return found;
}

describe("luregate compare CLI (without PostgreSQL)", () => {
  test("rejects invalid, duplicate, mixed, and external-target arguments without replay", async () => {
    const cases: string[][] = [
      ["--demo", "other", "--json"],
      ["--demo", "invoices", "--base-scenario", "bogus", "--head-scenario", "correct", "--json"],
      ["--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "bogus", "--json"],
      ["--demo", "invoices", "--base-scenario", "correct", "--json"],
      ["--demo", "invoices", "--head-scenario", "correct", "--json"],
      ["--demo", "invoices", "--base", "HEAD", "--json"],
      ["--demo", "invoices", "--base", "HEAD", "--head", "HEAD", "--base-scenario", "correct", "--json"],
      ["--demo", "invoices", "--demo", "invoices", "--json"],
      ["--demo", "invoices", "--base-scenario", "correct", "--base-scenario", "api-leak", "--head-scenario", "correct", "--json"],
      ["--demo", "invoices", "--json", "--json"],
      ["--demo", "invoices", "--markdown", "--markdown"],
      ["--demo", "invoices", "--json", "--markdown"],
      ["--demo", "invoices", "--base", "HEAD", "--head", "--json"],
      ["--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--", "--json"],
      ["--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--url", "http://127.0.0.1:9999", "--json"],
      ["--demo", "invoices", "--api-key=SECRET_CANARY_TOKEN", "--json"],
    ];

    for (const args of cases) {
      let readCalls = 0;
      let loadCalls = 0;
      let observeCalls = 0;
      const out: string[] = [];
      const code = await runCompareCommand(args, {
        readSnapshots: () => {
          readCalls += 1;
          throw new Error("readSnapshots must not be called");
        },
        loadAdapters: async () => {
          loadCalls += 1;
          return STUB_ADAPTERS;
        },
        observeScenario: async () => {
          observeCalls += 1;
          return VALID_OBSERVATIONS;
        },
        writeStdout: (line) => out.push(line),
      });
      assert.equal(code, 2, `Expected exit 2 for: ${args.join(" ")}`);
      assert.equal(readCalls, 0, `readSnapshots called for: ${args.join(" ")}`);
      assert.equal(loadCalls, 0, `loadAdapters called for: ${args.join(" ")}`);
      assert.equal(observeCalls, 0, `observeScenario called for: ${args.join(" ")}`);
      const text = out.join("\n");
      assertNoLeaks(text);
      assert.equal(text.includes("Replay"), false, `Unexpected Replay block for: ${args.join(" ")}`);
      if (args.includes("--json") && !args.includes("--")) {
        const report = JSON.parse(text) as CompareJsonReport;
        assert.equal(report.status, "incomplete");
        assert.equal(report.exitCode, 2);
        assert.equal(report.outcome, "error");
        assert.equal(report.comparison, null);
        assert.equal(report.replayCommand, "");
        assert.equal(report.error?.code, "INVALID_ARGUMENTS");
      } else {
        assert.match(text, /INVALID_ARGUMENTS/);
      }
    }

    const cliRes = runCli(["compare", "--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--url", "http://127.0.0.1:9999", "--json"]);
    const report = parseJson(cliRes);
    assert.equal(report.status, "incomplete");
    assert.equal(report.exitCode, 2);
    assert.equal(report.outcome, "error");
    assert.equal(report.comparison, null);
    assert.equal(report.error?.code, "INVALID_ARGUMENTS");
  });

  test("returns MISSING_PREREQUISITES exit 2 when PG_BIN_DIR is empty", () => {
    const emptyPgBin = mkdtempSync(join(tmpdir(), "lg-compare-empty-pg-"));
    try {
      const report = parseJson(runCli(
        ["compare", "--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--json"],
        { PG_BIN_DIR: emptyPgBin },
      ));
      assert.equal(report.status, "incomplete");
      assert.equal(report.exitCode, 2);
      assert.equal(report.outcome, "incomplete");
      assert.equal(report.baseScenario, "correct");
      assert.equal(report.headScenario, "api-leak");
      assert.equal(report.comparison, null);
      assert.equal(report.error?.code, "MISSING_PREREQUISITES");
      assert.match(report.error?.message ?? "", /PG_BIN_DIR/);

      const md = runCli(
        ["compare", "--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--markdown"],
        { PG_BIN_DIR: emptyPgBin },
      );
      assert.equal(md.status, 2);
      assertNoLeaks(md.stdout + md.stderr);
      assert.match(md.stdout, /### Luregate · Invoice read comparison · \*\*INCOMPLETE\*\*/);
      assert.match(md.stdout, /MISSING_PREREQUISITES/);
      assert.match(md.stdout, /PG_BIN_DIR/);
      assert.match(md.stdout, /#### Replay\n\n```sh\nluregate compare --demo invoices --base-scenario correct --head-scenario api-leak\n```/);
    } finally {
      rmSync(emptyPgBin, { recursive: true, force: true });
    }
  });

  test("classifies PostgreSQL/adapter errors safely and redacts unknown failures", async () => {
    const cases: Array<{ code?: string; expectedCode: string; expectedHint: RegExp }> = [
      { code: "CLUSTER_ERROR", expectedCode: "CLUSTER_ERROR", expectedHint: /PostgreSQL cluster/i },
      { code: "CLEANUP_ERROR", expectedCode: "CLEANUP_ERROR", expectedHint: /cleanup/i },
      { code: "QUERY_FAILED", expectedCode: "QUERY_FAILED", expectedHint: /query/i },
      { code: "DEMO_NOT_AVAILABLE", expectedCode: "DEMO_NOT_AVAILABLE", expectedHint: /trusted local checkout/i },
      { code: "RULE_LOAD_FAILED", expectedCode: "RULE_LOAD_FAILED", expectedHint: /access-rule\.json/i },
      { code: "UNMAPPED_CODE", expectedCode: "OBSERVATION_FAILED", expectedHint: /PG_BIN_DIR/i },
      { expectedCode: "OBSERVATION_FAILED", expectedHint: /PG_BIN_DIR/i },
    ];

    for (const tc of cases) {
      const out: string[] = [];
      const exitCode = await runCompareCommand(
        ["--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--json"],
        {
          loadAdapters: async () => STUB_ADAPTERS,
          observeScenario: async () => {
            const err = new Error("SECRET_CANARY_TOKEN /tmp/secret-raw-path");
            if (tc.code) (err as { code?: string }).code = tc.code;
            throw err;
          },
          writeStdout: (line) => out.push(line),
        },
      );
      const raw = out.join("\n");
      assertNoLeaks(raw);
      const report = JSON.parse(raw) as CompareJsonReport;
      assert.equal(exitCode, 2);
      assert.equal(report.exitCode, 2);
      assert.equal(report.status, "incomplete");
      assert.equal(report.outcome, "incomplete");
      assert.equal(report.comparison, null);
      assert.equal(report.error?.code, tc.expectedCode);
      assert.match(report.error?.message ?? "", tc.expectedHint);
    }
  });

  test("returns actionable redacted snapshot diagnostics without replaying", async () => {
    const cases = [
      { code: "INVALID_REVISION" as const, hint: /local commit/i },
      { code: "INVALID_MANIFEST" as const, hint: /revision\.json/i },
      { code: "HARNESS_MISMATCH" as const, hint: /grading fixtures/i },
      { code: "HARNESS_REDUCED" as const, hint: /removed/i },
    ];
    for (const tc of cases) {
      let loadCalls = 0;
      const out: string[] = [];
      const exitCode = await runCompareCommand(
        ["--demo", "invoices", "--base", "HEAD", "--head", "HEAD", "--json"],
        {
          readSnapshots: () => {
            throw new InvoiceSnapshotError(tc.code, "SECRET_CANARY_TOKEN /tmp/secret-raw-path");
          },
          loadAdapters: async () => {
            loadCalls += 1;
            return STUB_ADAPTERS;
          },
          writeStdout: (line) => out.push(line),
        },
      );
      assert.equal(loadCalls, 0);
      assert.equal(exitCode, 2);
      const raw = out.join("\n");
      assertNoLeaks(raw);
      const report = JSON.parse(raw) as CompareJsonReport;
      assert.equal(report.outcome, "incomplete");
      assert.equal(report.comparison, null);
      assert.equal(report.replayCommand, "");
      assert.equal(report.error?.code, tc.code);
      assert.match(report.error?.message ?? "", tc.hint);
    }
  });

  test("surfaces incomplete evidence reasons safely and flags unavailable rule", async () => {
    const partialHead: AccessObservation[] = [
      ...VALID_OBSERVATIONS.filter((o) => !(o.identityId === "bob" && o.layer === "api")),
      { identityId: "bob", layer: "api", status: "incomplete", reason: "READ_FAILED" },
    ];
    const mdOut: string[] = [];
    const mdCode = await runCompareCommand(
      ["--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--markdown"],
      {
        loadAdapters: async () => STUB_ADAPTERS,
        observeScenario: async (_adapters, scenario) =>
          scenario === "correct" ? VALID_OBSERVATIONS : partialHead,
        writeStdout: (line) => mdOut.push(line),
      },
    );
    assert.equal(mdCode, 2);
    const mdText = mdOut.join("\n");
    assertNoLeaks(mdText);
    assert.match(mdText, /### Luregate · Invoice read comparison · \*\*INCOMPLETE\*\*/);
    assert.match(mdText, /- \*\*Resource:\*\* `invoices`/);
    assert.match(mdText, /\| Identity \| Layer \| Base \| Head \| HTTP \| Gained \/ Lost rows \| Fields \/ Violations \|/);
    assert.match(mdText, /\| bob \| api \| pass \| incomplete \| — \| — \| incomplete evidence \(READ_FAILED\) \|/);
    assert.match(mdText, /empty deltas do not establish isolation/i);
    assert.equal(mdText.includes("Proposed rule change"), false);

    const ruleOut: string[] = [];
    const ruleCode = await runCompareCommand(
      ["--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "correct", "--markdown"],
      {
        loadAdapters: async () => ({ ...STUB_ADAPTERS, rule: { status: "draft" } }),
        observeScenario: async () => VALID_OBSERVATIONS,
        writeStdout: (line) => ruleOut.push(line),
      },
    );
    assert.equal(ruleCode, 2);
    const ruleText = ruleOut.join("\n");
    assertNoLeaks(ruleText);
    assert.match(ruleText, /RULE_UNAVAILABLE/);
    assert.match(ruleText, /access-rule\.json/);

    const unsafeReasonHead: AccessObservation[] = [
      ...VALID_OBSERVATIONS.filter((o) => !(o.identityId === "bob" && o.layer === "api")),
      { identityId: "bob", layer: "api", status: "incomplete", reason: "SECRET_CANARY_TOKEN /tmp/secret-raw-path" },
    ];
    const safeOut: string[] = [];
    const safeCode = await runCompareCommand(
      ["--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak"],
      {
        loadAdapters: async () => STUB_ADAPTERS,
        observeScenario: async (_adapters, scenario) =>
          scenario === "correct" ? VALID_OBSERVATIONS : unsafeReasonHead,
        writeStdout: (line) => safeOut.push(line),
      },
    );
    assert.equal(safeCode, 2);
    assertNoLeaks(safeOut.join("\n"));
    assert.match(safeOut.join("\n"), /incomplete evidence/);
  });

  test("handles ruleChanged for pass (exit 2), fail (exit 1), and incomplete (exit 2)", async () => {
    const shaA = "a".repeat(40);
    const shaB = "b".repeat(40);

    const scenarios: Array<{
      label: string;
      headObs: AccessObservation[];
      expectedStatus: "incomplete" | "fail";
      expectedExit: 1 | 2;
      expectedOutcome: "incomplete" | "finding";
      expectedText: RegExp;
    }> = [
      {
        label: "passing head blocked by ruleChanged",
        headObs: VALID_OBSERVATIONS,
        expectedStatus: "incomplete",
        expectedExit: 2,
        expectedOutcome: "incomplete",
        expectedText: /Passing observations cannot silently approve a changed rule/i,
      },
      {
        label: "failing head remains fail under base rule",
        headObs: API_LEAK_OBSERVATIONS,
        expectedStatus: "fail",
        expectedExit: 1,
        expectedOutcome: "finding",
        expectedText: /Only the base rule was used/i,
      },
      {
        label: "incomplete head stays incomplete",
        headObs: VALID_OBSERVATIONS.slice(0, 3),
        expectedStatus: "incomplete",
        expectedExit: 2,
        expectedOutcome: "incomplete",
        expectedText: /empty deltas do not establish isolation/i,
      },
    ];

    for (const sc of scenarios) {
      let jsonCallIndex = 0;
      const jsonOut: string[] = [];
      const jsonCode = await runCompareCommand(
        ["--demo", "invoices", "--base", shaA, "--head", shaB, "--json"],
        {
          readSnapshots: () => ({
            base: shaA,
            head: shaB,
            baseScenario: "correct",
            headScenario: "correct",
            ruleChanged: true,
          }),
          loadAdapters: async () => STUB_ADAPTERS,
          observeScenario: async () => {
            jsonCallIndex += 1;
            return jsonCallIndex === 1 ? VALID_OBSERVATIONS : sc.headObs;
          },
          writeStdout: (line) => jsonOut.push(line),
        },
      );
      const report = JSON.parse(jsonOut.join("\n")) as CompareJsonReport;
      assert.equal(jsonCode, sc.expectedExit, sc.label);
      assert.equal(report.status, sc.expectedStatus, sc.label);
      assert.equal(report.exitCode, sc.expectedExit, sc.label);
      assert.equal(report.outcome, sc.expectedOutcome, sc.label);
      assert.equal(report.ruleChanged, true, sc.label);
      assert.equal(report.base, shaA, sc.label);
      assert.equal(report.head, shaB, sc.label);

      let callIndex = 0;
      const mdOut: string[] = [];
      const mdCode = await runCompareCommand(
        ["--demo", "invoices", "--base", shaA, "--head", shaB, "--markdown"],
        {
          readSnapshots: () => ({
            base: shaA,
            head: shaB,
            baseScenario: "correct",
            headScenario: "correct",
            ruleChanged: true,
          }),
          loadAdapters: async () => STUB_ADAPTERS,
          observeScenario: async () => {
            callIndex += 1;
            return callIndex === 1 ? VALID_OBSERVATIONS : sc.headObs;
          },
          writeStdout: (line) => mdOut.push(line),
        },
      );
      assert.equal(mdCode, sc.expectedExit, `${sc.label} (markdown)`);
      const mdText = mdOut.join("\n");
      assertNoLeaks(mdText);
      assert.match(mdText, /#### Proposed rule change — explicit review required/);
      assert.match(mdText, /Rule changed\. Review separately\. Only the base rule was used\./);
      assert.match(mdText, new RegExp(`\`${shaA}\` → \`${shaB}\``));
      assert.match(mdText, sc.expectedText);
      assert.match(mdText, new RegExp(`#### Replay\\n\\n\`\`\`sh\\nluregate compare --demo invoices --base ${shaA} --head ${shaB}\\n\`\`\``));
    }
  });

  test("escapes markdown special characters and renders forbidden/unexpected fields and unchanged violations", async () => {
    assert.equal(
      escapeMarkdownCell("meta|col\nwith\r\n`ticks`\\end"),
      "meta\\|col with \\`ticks\\`\\\\end",
    );
    const baseWithLeak: AccessObservation[] = [
      { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_ID] },
      { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_ID] },
      { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
      { identityId: "alice", layer: "api", status: "observed", httpStatus: 200, rowIds: [ALICE_ID], fields: ["id", "reference", "amount_cents"] },
      { identityId: "bob", layer: "api", status: "observed", httpStatus: 200, rowIds: [ALICE_ID, BOB_ID], fields: ["id", "reference", "amount_cents"] },
      { identityId: "visitor", layer: "api", status: "observed", httpStatus: 401, rowIds: [], fields: [] },
    ];
    const headWithExtraFields: AccessObservation[] = [
      { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_ID] },
      { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_ID] },
      { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
      { identityId: "alice", layer: "api", status: "observed", httpStatus: 200, rowIds: [ALICE_ID], fields: ["id", "reference", "amount_cents", "user_id", "internal_note"] },
      { identityId: "bob", layer: "api", status: "observed", httpStatus: 200, rowIds: [ALICE_ID, BOB_ID], fields: ["id", "reference", "amount_cents"] },
      { identityId: "visitor", layer: "api", status: "observed", httpStatus: 401, rowIds: [], fields: [] },
    ];
    let idx = 0;
    const mdOut: string[] = [];
    const code = await runCompareCommand(
      ["--demo", "invoices", "--base-scenario", "api-leak", "--head-scenario", "unexpected-field", "--markdown"],
      {
        loadAdapters: async () => STUB_ADAPTERS,
        observeScenario: async () => {
          idx += 1;
          return idx === 1 ? baseWithLeak : headWithExtraFields;
        },
        writeStdout: (line) => mdOut.push(line),
      },
    );
    assert.equal(code, 1);
    const mdText = mdOut.join("\n");
    assertNoLeaks(mdText);
    assert.match(mdText, /### Luregate · Invoice read comparison · \*\*FAIL\*\*/);
    assert.match(mdText, /forbidden field user_id/);
    assert.match(mdText, /unexpected field internal_note/);
    assert.match(mdText, /unchanged violation/);
    // Every data row in the table must have exactly 7 cells (8 unescaped pipes).
    const tableRows = mdText.split("\n").filter((line) => line.startsWith("| "));
    assert.ok(tableRows.length >= 8, `Expected header + separator + 6 rows, got ${tableRows.length}`);
    for (const row of tableRows) {
      const unescapedPipes = row.match(/(?<!\\)\|/g) ?? [];
      assert.equal(unescapedPipes.length, 8, `Malformed markdown table row: ${row}`);
    }
    assert.equal(mdText.includes("Proposed rule change"), false);
  });
});

describe("luregate compare CLI (real PostgreSQL e2e)", { skip: !hasRealPgBinaries() }, () => {
  test("detects HTTP 200 API leak in JSON and markdown without leaks", () => {
    const report = runCompareJson("correct", "api-leak");
    assert.equal(report.status, "fail");
    assert.equal(report.exitCode, 1);
    assert.ok(report.comparison);
    assert.equal(report.comparison.status, "fail");
    assert.ok(report.comparison.summary.newFailures > 0);
    const bobApi = findChange(report.comparison, "bob", "api");
    assert.equal(bobApi.baseStatus, "pass");
    assert.equal(bobApi.headStatus, "fail");
    assert.equal(bobApi.changed, true);
    assert.deepEqual(bobApi.gainedRowIds, [ALICE_ID]);
    assert.equal(report.comparison.head.identities.find((i) => i.identityId === "bob")?.api.observedHttpStatus, 200);

    const md = runCli(["compare", "--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--markdown"]);
    assert.equal(md.status, 1);
    assertNoLeaks(md.stdout + md.stderr);
    assert.match(md.stdout, /### Luregate · Invoice read comparison · \*\*FAIL\*\*/);
    assert.match(md.stdout, /- \*\*Resource:\*\* `invoices`/);
    assert.match(md.stdout, /- \*\*Database:\*\* `pass` → `pass`/);
    assert.match(md.stdout, /- \*\*API:\*\* `pass` → `fail`/);
    assert.match(md.stdout, /\| Identity \| Layer \| Base \| Head \| HTTP \| Gained \/ Lost rows \| Fields \/ Violations \|/);
    assert.match(md.stdout, new RegExp(`\\| bob \\| api \\| pass \\| fail \\| 200 → 200 \\| gained ${ALICE_ID} \\| unexpected row ${ALICE_ID} \\|`));
    assert.match(md.stdout, /#### Replay\n\n```sh\nluregate compare --demo invoices --base-scenario correct --head-scenario api-leak\n```/);
    assert.equal(md.stdout.includes("Proposed rule change"), false);
  });

  test("flags unchanged violation, accepts fix, and catches blanket denial", () => {
    const unchanged = runCompareJson("api-leak", "api-leak");
    assert.equal(unchanged.status, "fail");
    assert.equal(unchanged.exitCode, 1);
    assert.ok(unchanged.comparison);
    assert.equal(unchanged.comparison.status, "fail");
    assert.equal(unchanged.comparison.summary.newFailures, 0);
    assert.ok(unchanged.comparison.summary.preexistingFailures > 0);
    const unchangedBob = findChange(unchanged.comparison, "bob", "api");
    assert.equal(unchangedBob.baseStatus, "fail");
    assert.equal(unchangedBob.headStatus, "fail");
    assert.equal(unchangedBob.changed, false);

    const fixed = runCompareJson("api-leak", "correct");
    assert.equal(fixed.status, "pass");
    assert.equal(fixed.exitCode, 0);
    assert.ok(fixed.comparison);
    assert.equal(fixed.comparison.status, "pass");
    assert.equal(fixed.comparison.summary.newFailures, 0);
    assert.equal(fixed.comparison.summary.preexistingFailures, 0);
    assert.ok(fixed.comparison.summary.resolvedFailures > 0);
    assert.equal(findChange(fixed.comparison, "bob", "api").headStatus, "pass");
    assert.deepEqual(findChange(fixed.comparison, "bob", "api").lostRowIds, [ALICE_ID]);

    const denied = runCompareJson("correct", "deny-all");
    assert.equal(denied.status, "fail");
    assert.equal(denied.exitCode, 1);
    assert.ok(denied.comparison);
    assert.equal(denied.comparison.status, "fail");
    assert.equal(denied.comparison.head.summary.blanketDenialDetected, true);
    assert.deepEqual(findChange(denied.comparison, "alice", "api").lostRowIds, [ALICE_ID]);
    assert.deepEqual(findChange(denied.comparison, "bob", "api").lostRowIds, [BOB_ID]);
  });
});
