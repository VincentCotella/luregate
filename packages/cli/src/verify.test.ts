import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  parseVerifyArgs,
  runVerifyCommand,
  VERIFY_DEMO_SCENARIOS,
  type DemoInvoiceAdapters,
  type VerifyDemoJsonReport,
  type VerifyDemoScenario,
} from "./verify.js";

const CLI_PATH = fileURLToPath(new URL("./bin.js", import.meta.url));
const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const DEMO_DIR = resolve(REPO_ROOT, "examples/demo-invoices");

const ALICE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const ALICE_USER_ID = "11111111-1111-1111-1111-111111111111";
const BOB_USER_ID = "22222222-2222-2222-2222-222222222222";

const ALICE_ROW = {
  id: ALICE_ID,
  user_id: ALICE_USER_ID,
  reference: "FAC-ALICE-001",
  amount_cents: 120000,
};

const BOB_ROW = {
  id: BOB_ID,
  user_id: BOB_USER_ID,
  reference: "FAC-BOB-001",
  amount_cents: 85000,
};

interface CliResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

function hasRealPgBinaries(): boolean {
  const dirs = process.env.PG_BIN_DIR
    ? [resolve(process.env.PG_BIN_DIR)]
    : (process.env.PATH ?? "").split(delimiter).filter(Boolean);
  for (const dir of dirs) {
    const paths = ["initdb", "pg_ctl", "psql"].map((name) => resolve(dir, name));
    if (
      paths.every((path) => {
        const file = statSync(path, { throwIfNoEntry: false });
        return file?.isFile() && Boolean(file.mode & 0o111);
      })
    ) {
      return true;
    }
  }
  return false;
}

function runCli(
  args: string[],
  options: { cwd?: string; env?: Record<string, string | undefined> } = {},
): CliResult {
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries({ ...process.env, ...options.env })) {
    if (value !== undefined) env[key] = value;
  }
  env.NO_COLOR = "1";
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd: options.cwd ?? REPO_ROOT,
    env,
    encoding: "utf8",
    // Closed stdin verifies the command is strictly non-interactive.
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 60_000,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null, `CLI killed by signal ${res.signal}`);
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function assertNoSensitiveLeaks(text: string): void {
  for (const forbidden of [
    "FAC-ALICE-001",
    "FAC-BOB-001",
    "120000",
    "85000",
    "Bearer ",
    "authorization",
    ALICE_USER_ID,
    BOB_USER_ID,
    "SECRET_CANARY_TOKEN",
    "/tmp/secret-raw-path",
  ]) {
    assert.equal(text.includes(forbidden), false, `Output leaked forbidden value: ${forbidden}`);
  }
}

async function createInMemoryAdapters(): Promise<DemoInvoiceAdapters> {
  const rule = JSON.parse(readFileSync(join(DEMO_DIR, "access-rule.json"), "utf8")) as unknown;
  const apiMod = (await import(pathToFileURL(join(DEMO_DIR, "read-api.mjs")).href)) as {
    observeInvoiceApi: DemoInvoiceAdapters["observeInvoiceApi"];
  };

  const rowsByRevision: Record<string, Record<string, typeof ALICE_ROW[]>> = {
    "01-broken-rls": {
      alice: [ALICE_ROW, BOB_ROW],
      bob: [ALICE_ROW, BOB_ROW],
      visitor: [],
    },
    "03-fixed-rls": {
      alice: [ALICE_ROW],
      bob: [BOB_ROW],
      visitor: [],
    },
  };

  return {
    rule,
    async withInvoiceDatabase(revision, callback) {
      const table = rowsByRevision[revision];
      if (!table) {
        const err = new Error("raw secret path /tmp/secret-raw-path");
        (err as { code?: string }).code = "INVALID_REVISION";
        throw err;
      }
      return callback({
        revision,
        read: (actorId: string) => (table[actorId] ?? []).map((row) => ({ ...row })),
      });
    },
    observeInvoiceApi: apiMod.observeInvoiceApi,
  };
}

function assertScenarioReport(scenario: VerifyDemoScenario, report: VerifyDemoJsonReport, exitCode: number): void {
  assert.equal(report.contractVersion, "1.0");
  assert.equal(report.command, "verify");
  assert.equal(report.demo, "invoices");
  assert.equal(report.scenario, scenario);
  assert.equal(report.exitCode, exitCode);
  assert.equal(report.trustBoundary, "trusted-local-checkout");
  assert.equal(report.replayCommand, `luregate verify --demo invoices --scenario ${scenario}`);
  assert.equal(report.staticAnalysis.status, "not-run");
  assert.equal(report.layers.staticAnalysis, "not-run");
  assert.deepEqual(report.guarantees, {
    localOnly: true,
    rawPayloadsIncluded: false,
    tokensIncluded: false,
    rawErrorsIncluded: false,
  });
  assert.ok(report.verdict);

  if (scenario === "correct") {
    assert.equal(exitCode, 0);
    assert.equal(report.outcome, "ok");
    assert.equal(report.status, "pass");
    assert.equal(report.revision, "03-fixed-rls");
    assert.equal(report.layers.database, "pass");
    assert.equal(report.layers.api, "pass");
    return;
  }

  assert.equal(exitCode, 1);
  assert.equal(report.outcome, "finding");
  assert.equal(report.status, "fail");

  const byId = new Map(report.verdict.identities.map((entry) => [entry.identityId, entry]));
  const alice = byId.get("alice")!;
  const bob = byId.get("bob")!;
  const visitor = byId.get("visitor")!;

  assert.equal(visitor.database.status, "pass");
  assert.equal(visitor.api.status, "pass");
  assert.equal(visitor.api.observedHttpStatus, 401);

  if (scenario === "api-leak") {
    assert.equal(report.revision, "03-fixed-rls");
    assert.equal(report.layers.database, "pass");
    assert.equal(report.layers.api, "fail");
    assert.equal(bob.database.status, "pass");
    assert.equal(bob.api.observedHttpStatus, 200);
    assert.deepEqual(bob.api.gainedRowIds, [ALICE_ID]);
  } else if (scenario === "database-leak") {
    assert.equal(report.revision, "01-broken-rls");
    assert.equal(report.apiScenario, "correct");
    assert.equal(report.layers.database, "fail");
    assert.equal(report.layers.api, "pass");
    assert.deepEqual(alice.database.gainedRowIds, [BOB_ID]);
    assert.deepEqual(bob.database.gainedRowIds, [ALICE_ID]);
  } else if (scenario === "missing-owner") {
    assert.equal(report.revision, "03-fixed-rls");
    assert.equal(report.layers.database, "pass");
    assert.equal(report.layers.api, "fail");
    assert.deepEqual(alice.api.missingRowIds, [ALICE_ID]);
    assert.equal(bob.api.status, "pass");
  } else if (scenario === "unexpected-field") {
    assert.equal(report.revision, "03-fixed-rls");
    assert.equal(report.layers.database, "pass");
    assert.equal(report.layers.api, "fail");
    assert.deepEqual(alice.api.forbiddenFields, ["user_id"]);
    assert.deepEqual(bob.api.forbiddenFields, ["user_id"]);
  } else if (scenario === "deny-all") {
    assert.equal(report.revision, "03-fixed-rls");
    assert.equal(report.layers.database, "pass");
    assert.equal(report.layers.api, "fail");
    assert.equal(report.verdict.summary.blanketDenialDetected, true);
    assert.deepEqual(alice.api.missingRowIds, [ALICE_ID]);
    assert.deepEqual(bob.api.missingRowIds, [BOB_ID]);
  }
}

describe("parseVerifyArgs", () => {
  test("accepts --demo invoices with optional --scenario and --json", () => {
    const def = parseVerifyArgs(["--demo", "invoices"]);
    assert.equal(def.ok, true);
    if (def.ok) {
      assert.deepEqual(def.value, { demo: "invoices", scenario: "correct", json: false });
    }

    const full = parseVerifyArgs(["--demo=invoices", "--scenario=api-leak", "--json"]);
    assert.equal(full.ok, true);
    if (full.ok) {
      assert.deepEqual(full.value, { demo: "invoices", scenario: "api-leak", json: true });
    }
  });

  test("rejects missing demo, invalid scenario, external target flags, and positional args", () => {
    for (const args of [
      [],
      ["--demo", "other"],
      ["--demo", "invoices", "--scenario", "unknown"],
      ["--demo", "invoices", "--url", "http://127.0.0.1:9999"],
      ["--demo", "invoices", "./arbitrary"],
      ["--demo", "invoices", "--demo", "invoices"],
      ["--demo", "invoices", "--scenario", "correct", "--scenario", "api-leak"],
    ]) {
      const parsed = parseVerifyArgs(args);
      assert.equal(parsed.ok, false, `Expected failure for args: ${args.join(" ")}`);
    }
  });
});

describe("luregate verify --demo invoices (deterministic adapter tests)", () => {
  test("covers correct (exit 0) and all 5 regressions (exit 1) in JSON and text with real loopback API", async () => {
    const adapters = await createInMemoryAdapters();

    for (const scenario of VERIFY_DEMO_SCENARIOS) {
      const jsonLines: string[] = [];
      const jsonErr: string[] = [];
      const jsonCode = await runVerifyCommand(["--demo", "invoices", "--scenario", scenario, "--json"], {
        loadAdapters: async () => adapters,
        writeStdout: (line) => jsonLines.push(line),
        writeStderr: (line) => jsonErr.push(line),
      });
      assert.equal(jsonErr.length, 0);
      const rawJson = jsonLines.join("\n");
      assertNoSensitiveLeaks(rawJson);
      const report = JSON.parse(rawJson) as VerifyDemoJsonReport;
      assertScenarioReport(scenario, report, jsonCode);

      const textLines: string[] = [];
      const textErr: string[] = [];
      const textCode = await runVerifyCommand(["--demo", "invoices", "--scenario", scenario], {
        loadAdapters: async () => adapters,
        writeStdout: (line) => textLines.push(line),
        writeStderr: (line) => textErr.push(line),
      });
      assert.equal(textErr.length, 0);
      const textOutput = textLines.join("\n");
      assertNoSensitiveLeaks(textOutput);
      assert.equal(textCode, jsonCode);
      assert.match(textOutput, /Static analysis\s*:\s*NOT RUN/);
      assert.match(textOutput, new RegExp(`Replay\\s*:\\s*luregate verify --demo invoices --scenario ${scenario}`));
      if (scenario === "deny-all") {
        assert.match(textOutput, /Blanket denial detected/);
      }
      if (scenario === "database-leak") {
        assert.match(textOutput, /Database layer\s*:\s*FAIL/);
        assert.match(textOutput, /API layer\s*:\s*PASS/);
      }
      if (scenario === "api-leak") {
        assert.match(textOutput, /Database layer\s*:\s*PASS/);
        assert.match(textOutput, /API layer\s*:\s*FAIL/);
        assert.match(textOutput, /bob\s+api\s+FAIL\s+http=200/);
      }
    }
  });

  test("redacts raw adapter errors and returns incomplete exit 2", async () => {
    const out: string[] = [];
    const code = await runVerifyCommand(["--demo", "invoices", "--json"], {
      loadAdapters: async () => ({
        rule: {},
        async withInvoiceDatabase() {
          const err = new Error("SECRET_CANARY_TOKEN /tmp/secret-raw-path");
          (err as { code?: string }).code = "CLUSTER_ERROR";
          throw err;
        },
        async observeInvoiceApi() {
          return [];
        },
      }),
      writeStdout: (line) => out.push(line),
    });

    assert.equal(code, 2);
    const raw = out.join("\n");
    assertNoSensitiveLeaks(raw);
    const parsed = JSON.parse(raw) as VerifyDemoJsonReport;
    assert.equal(parsed.status, "incomplete");
    assert.equal(parsed.outcome, "incomplete");
    assert.equal(parsed.error?.code, "CLUSTER_ERROR");
    assert.equal(parsed.staticAnalysis.status, "not-run");
  });

  test("reports DEMO_NOT_AVAILABLE exit 2 when bundled examples are missing", async () => {
    const emptyDir = mkdtempSync(join(tmpdir(), "lg-no-demo-"));
    try {
      const out: string[] = [];
      const code = await runVerifyCommand(["--demo", "invoices", "--json"], {
        demoDir: emptyDir,
        writeStdout: (line) => out.push(line),
      });
      assert.equal(code, 2);
      const parsed = JSON.parse(out.join("\n")) as VerifyDemoJsonReport;
      assert.equal(parsed.status, "incomplete");
      assert.equal(parsed.error?.code, "DEMO_NOT_AVAILABLE");
      assert.match(parsed.error?.message ?? "", /trusted local checkout/i);
    } finally {
      rmSync(emptyDir, { recursive: true, force: true });
    }
  });
});

describe("luregate verify CLI (closed stdin, cwd isolation, missing PostgreSQL)", () => {
  test("invalid arguments return exit 2 in JSON and text with closed stdin", () => {
    const jsonRes = runCli(["verify", "--demo", "invoices", "--url", "http://example.invalid", "--json"]);
    assert.equal(jsonRes.status, 2);
    assert.equal(jsonRes.stderr, "");
    const parsed = JSON.parse(jsonRes.stdout) as VerifyDemoJsonReport;
    assert.equal(parsed.outcome, "error");
    assert.equal(parsed.scenario, null);
    assert.equal(parsed.error?.code, "INVALID_ARGUMENTS");

    const textRes = runCli(["verify", "--scenario", "bogus"]);
    assert.equal(textRes.status, 2);
    assert.match(textRes.stderr, /luregate verify:/);
  });

  test("missing PostgreSQL returns incomplete exit 2 and ignores arbitrary cwd", () => {
    const emptyPgBin = mkdtempSync(join(tmpdir(), "lg-empty-pgbin-"));
    const hostileCwd = mkdtempSync(join(tmpdir(), "lg-hostile-cwd-"));
    const markerFile = join(hostileCwd, "pwned");
    try {
      // Plant fake files in cwd that must never be loaded or executed.
      mkdirSync(join(hostileCwd, "examples/demo-invoices"), { recursive: true });
      writeFileSync(
        join(hostileCwd, "examples/demo-invoices/read-postgres.mjs"),
        `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(markerFile)}, "yes"); export async function withInvoiceDatabase() { throw new Error("SECRET_CANARY_TOKEN"); }\n`,
      );
      writeFileSync(
        join(hostileCwd, "examples/demo-invoices/read-api.mjs"),
        `export async function observeInvoiceApi() { return []; }\n`,
      );
      writeFileSync(join(hostileCwd, "examples/demo-invoices/access-rule.json"), "{}");

      const jsonRes = runCli(["verify", "--demo", "invoices", "--json"], {
        cwd: hostileCwd,
        env: { PG_BIN_DIR: emptyPgBin },
      });
      assert.equal(jsonRes.status, 2);
      assert.equal(existsSync(markerFile), false);
      assertNoSensitiveLeaks(jsonRes.stdout + jsonRes.stderr);
      const parsed = JSON.parse(jsonRes.stdout) as VerifyDemoJsonReport;
      assert.equal(parsed.status, "incomplete");
      assert.equal(parsed.outcome, "incomplete");
      assert.equal(parsed.error?.code, "MISSING_PREREQUISITES");
      assert.equal(parsed.staticAnalysis.status, "not-run");
      assert.equal(parsed.replayCommand, "luregate verify --demo invoices --scenario correct");

      const textRes = runCli(["verify", "--demo", "invoices"], {
        cwd: hostileCwd,
        env: { PG_BIN_DIR: emptyPgBin },
      });
      assert.equal(textRes.status, 2);
      assert.equal(existsSync(markerFile), false);
      assertNoSensitiveLeaks(textRes.stdout + textRes.stderr);
      assert.match(textRes.stdout, /INCOMPLETE \(exit 2\)/);
      assert.match(textRes.stdout, /MISSING_PREREQUISITES/);
      assert.match(textRes.stdout, /Static analysis\s*:\s*NOT RUN/);
    } finally {
      rmSync(emptyPgBin, { recursive: true, force: true });
      rmSync(hostileCwd, { recursive: true, force: true });
    }
  });

  test(
    "end-to-end with real PostgreSQL verifies all 6 scenarios when PostgreSQL binaries are available",
    { skip: !hasRealPgBinaries() },
    () => {
      for (const scenario of VERIFY_DEMO_SCENARIOS) {
        const res = runCli(["verify", "--demo", "invoices", "--scenario", scenario, "--json"]);
        assert.equal(res.stderr, "");
        assertNoSensitiveLeaks(res.stdout);
        const report = JSON.parse(res.stdout) as VerifyDemoJsonReport;
        assertScenarioReport(scenario, report, res.status ?? -1);
      }

      const textRes = runCli(["verify", "--demo", "invoices", "--scenario", "api-leak"]);
      assert.equal(textRes.status, 1);
      assertNoSensitiveLeaks(textRes.stdout + textRes.stderr);
      assert.match(textRes.stdout, /Database layer\s*:\s*PASS/);
      assert.match(textRes.stdout, /API layer\s*:\s*FAIL/);
      assert.match(textRes.stdout, /bob\s+api\s+FAIL\s+http=200/);
    },
  );
});
