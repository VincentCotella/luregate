import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import type { AccessComparison, AccessComparisonChange } from "@luregate/core";

const CLI_PATH = fileURLToPath(new URL("./bin.js", import.meta.url));
const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const ALICE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const FORBIDDEN = [
  "FAC-ALICE-001", "FAC-BOB-001", "120000", "85000", "Bearer ", "authorization",
  "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "SECRET_CANARY_TOKEN",
];

interface CompareJsonReport {
  contractVersion: "1.0";
  command: "compare";
  demo: "invoices";
  status: "pass" | "fail" | "incomplete";
  exitCode: 0 | 1 | 2;
  ruleChanged: false;
  baseScenario: string | null;
  headScenario: string | null;
  comparison: AccessComparison | null;
  replayCommand: string;
}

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
  assert.equal(report.ruleChanged, false);
  assert.equal(typeof report.replayCommand, "string");
  return report;
}

function runCompareJson(baseScenario: string, headScenario: string): CompareJsonReport {
  const report = parseJson(runCli([
    "compare", "--demo", "invoices", "--base-scenario", baseScenario, "--head-scenario", headScenario, "--json",
  ]));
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
  test("rejects invalid arguments and --url with JSON exit 2", () => {
    const cases = [
      ["compare", "--demo", "other", "--json"],
      ["compare", "--demo", "invoices", "--base-scenario", "bogus", "--head-scenario", "correct", "--json"],
      ["compare", "--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "bogus", "--json"],
      ["compare", "--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--url", "http://127.0.0.1:9999", "--json"],
    ];
    for (const args of cases) {
      const report = parseJson(runCli(args));
      assert.equal(report.status, "incomplete");
      assert.equal(report.exitCode, 2);
      assert.equal(report.comparison, null);
    }
  });

  test("returns incomplete exit 2 when PG_BIN_DIR is empty", () => {
    const emptyPgBin = mkdtempSync(join(tmpdir(), "lg-compare-empty-pg-"));
    try {
      const report = parseJson(runCli(
        ["compare", "--demo", "invoices", "--base-scenario", "correct", "--head-scenario", "api-leak", "--json"],
        { PG_BIN_DIR: emptyPgBin },
      ));
      assert.equal(report.status, "incomplete");
      assert.equal(report.exitCode, 2);
      assert.equal(report.baseScenario, "correct");
      assert.equal(report.headScenario, "api-leak");
      assert.equal(report.comparison, null);
    } finally {
      rmSync(emptyPgBin, { recursive: true, force: true });
    }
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
    const lower = md.stdout.toLowerCase();
    for (const needle of ["bob", "api", "200", ALICE_ID]) {
      assert.ok(lower.includes(needle), `Markdown missing token: ${needle}`);
    }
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
