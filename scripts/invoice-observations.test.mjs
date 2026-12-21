import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { findPgBinaries } from "../examples/demo-invoices/verify-evidence.mjs";
import { VERIFY_DEMO_SCENARIOS } from "../packages/cli/dist/verify.js";
import { evaluateAccess } from "../packages/core/dist/index.js";
import {
  FIXTURE_ID,
  parseArgs,
  RULE_ID,
  runInvoiceObservations,
  SCHEMA_VERSION,
} from "./invoice-observations.mjs";

const REPO_ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const SCRIPT_PATH = join(REPO_ROOT, "scripts", "invoice-observations.mjs");
const RULE_PATH = join(REPO_ROOT, "examples", "demo-invoices", "access-rule.json");
const DEMO_RULE = JSON.parse(readFileSync(RULE_PATH, "utf8"));

const ALICE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const ALICE_USER_ID = "11111111-1111-1111-1111-111111111111";
const BOB_USER_ID = "22222222-2222-2222-2222-222222222222";
const ALLOWED_FIELDS = ["amount_cents", "id", "reference"];

function makeMemoryIo() {
  let out = "";
  let err = "";
  return {
    stdout: { write: (chunk) => { out += String(chunk); } },
    stderr: { write: (chunk) => { err += String(chunk); } },
    getOut: () => out,
    getErr: () => err,
  };
}

function makeObservations(scenario) {
  const bobApiRows = scenario === "api-leak" ? [ALICE_ID, BOB_ID] : [BOB_ID];
  return [
    { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_ID] },
    { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_ID] },
    { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
    {
      identityId: "alice",
      layer: "api",
      status: "observed",
      rowIds: [ALICE_ID],
      httpStatus: 200,
      fields: ALLOWED_FIELDS,
    },
    {
      identityId: "bob",
      layer: "api",
      status: "observed",
      rowIds: bobApiRows,
      httpStatus: 200,
      fields: ALLOWED_FIELDS,
    },
    {
      identityId: "visitor",
      layer: "api",
      status: "observed",
      rowIds: [],
      httpStatus: 401,
      fields: [],
    },
  ];
}

function runCli(args, cwd = REPO_ROOT) {
  const res = spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    cwd,
    env: { ...process.env },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 60_000,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null, `script killed by signal ${res.signal}`);
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function assertNoSensitiveLeaks(text) {
  for (const forbidden of [
    "FAC-ALICE-001",
    "FAC-BOB-001",
    "120000",
    "85000",
    ALICE_USER_ID,
    BOB_USER_ID,
    "Bearer ",
    "authorization",
    "SECRET_SENTINEL",
    "/tmp/secret-path",
  ]) {
    assert.equal(text.includes(forbidden), false, `Output leaked forbidden value: ${forbidden}`);
  }
}

function assertEnvelopeShape(envelope, expectedScenario) {
  assert.deepEqual(Object.keys(envelope).sort(), [
    "fixtureId",
    "observations",
    "revision",
    "ruleId",
    "schemaVersion",
  ]);
  assert.equal(envelope.schemaVersion, SCHEMA_VERSION);
  assert.equal(envelope.ruleId, RULE_ID);
  assert.equal(envelope.fixtureId, FIXTURE_ID);
  assert.equal(envelope.revision, expectedScenario);
  assert.ok(Array.isArray(envelope.observations));
  assert.equal(envelope.observations.length, 6);
}

test("parseArgs accepts only a single valid --scenario flag", () => {
  for (const scenario of VERIFY_DEMO_SCENARIOS) {
    assert.deepEqual(parseArgs(["--scenario", scenario]), { ok: true, scenario });
    assert.deepEqual(parseArgs([`--scenario=${scenario}`]), { ok: true, scenario });
  }

  for (const bad of [
    [],
    ["--scenario"],
    ["--scenario="],
    ["--scenario", "unknown"],
    ["--scenario=../correct"],
    ["--scenario", "constructor"],
    ["--scenario", "__proto__"],
    ["--scenario", "correct", "--scenario", "api-leak"],
    ["--scenario=correct", "--scenario=correct"],
    ["--scenario", "correct", "--output", "/tmp/out.json"],
    ["--scenario", "correct", "--dir", "/tmp/demo"],
    ["--scenario", "correct", "--json"],
    ["--scenario", "correct", "extra-positional"],
    ["--scenario", "correct", "--"],
    ["--help"],
    ["-h"],
  ]) {
    assert.deepEqual(parseArgs(bad), { ok: false }, `expected rejection for ${JSON.stringify(bad)}`);
  }
});

test("CLI rejects invalid options with exit 2, empty stdout, and no echoed input", () => {
  for (const args of [
    [],
    ["--scenario"],
    ["--scenario", "SECRET_SENTINEL"],
    ["--dir", "/tmp/secret-path"],
    ["--scenario", "correct", "--extra=/tmp/secret-path"],
    ["--scenario", "correct", "SECRET_SENTINEL"],
    ["--help"],
  ]) {
    const res = runCli(args);
    assert.equal(res.status, 2, `expected exit 2 for ${JSON.stringify(args)}`);
    assert.equal(res.stdout, "", `expected empty stdout for ${JSON.stringify(args)}`);
    assert.match(res.stderr, /INVALID_ARGUMENTS/);
    assertNoSensitiveLeaks(res.stderr);
  }
});

test("exports complete envelope with exit 0 for both passing and violating scenarios", async () => {
  for (const [scenario, args, expectedVerdict] of [
    ["correct", ["--scenario", "correct"], "pass"],
    ["correct", ["--scenario=correct"], "pass"],
    ["api-leak", ["--scenario", "api-leak"], "fail"],
  ]) {
    const io = makeMemoryIo();
    let seenArgs;
    let loadArgCount;
    const code = await runInvoiceObservations(args, {
      stdout: io.stdout,
      stderr: io.stderr,
      loadAdapters: async (...callArgs) => {
        loadArgCount = callArgs.length;
        return { rule: DEMO_RULE };
      },
      observeScenario: async (_adapters, selected) => {
        seenArgs = selected;
        return makeObservations(selected);
      },
    });

    assert.equal(code, 0);
    assert.equal(loadArgCount, 0);
    assert.equal(seenArgs, scenario);
    assert.equal(io.getErr(), "");

    const raw = io.getOut();
    assertNoSensitiveLeaks(raw);
    const envelope = JSON.parse(raw);
    assertEnvelopeShape(envelope, scenario);

    const verdict = evaluateAccess(DEMO_RULE, envelope.observations);
    assert.equal(verdict.summary.complete, true);
    assert.equal(verdict.status, expectedVerdict);
  }
});

test("exits 2 without stdout for incomplete, missing, raw-payload, or mismatched-rule observations", async () => {
  const cases = [
    {
      name: "incomplete observation",
      rule: DEMO_RULE,
      observations: makeObservations("correct").map((entry) =>
        entry.identityId === "bob" && entry.layer === "api"
          ? { identityId: "bob", layer: "api", status: "incomplete", reason: "REQUEST_TIMEOUT" }
          : entry,
      ),
    },
    {
      name: "missing layer observation",
      rule: DEMO_RULE,
      observations: makeObservations("correct").slice(1),
    },
    {
      name: "raw payload property",
      rule: DEMO_RULE,
      observations: makeObservations("correct").map((entry) =>
        entry.identityId === "alice" && entry.layer === "api"
          ? { ...entry, reference: "FAC-ALICE-001" }
          : entry,
      ),
    },
    {
      name: "mismatched ruleId",
      rule: { ...DEMO_RULE, ruleId: "other-rule" },
      observations: makeObservations("correct"),
    },
    {
      name: "draft rule",
      rule: { ...DEMO_RULE, status: "draft", approval: { ...DEMO_RULE.approval, status: "draft" } },
      observations: makeObservations("correct"),
    },
  ];

  for (const tc of cases) {
    const io = makeMemoryIo();
    const code = await runInvoiceObservations(["--scenario", "correct"], {
      stdout: io.stdout,
      stderr: io.stderr,
      loadAdapters: async () => ({ rule: tc.rule }),
      observeScenario: async () => tc.observations,
    });
    assert.equal(code, 2, `${tc.name}: expected exit 2`);
    assert.equal(io.getOut(), "", `${tc.name}: expected empty stdout`);
    assert.match(io.getErr(), /OBSERVATIONS_INCOMPLETE/, `${tc.name}: expected safe incomplete code`);
    assertNoSensitiveLeaks(io.getErr());
  }
});

test("exits 2 without stdout and redacts raw adapter errors", async () => {
  for (const [err, expectedCode] of [
    [Object.assign(new Error("SECRET_SENTINEL /tmp/secret-path"), { code: "MISSING_PREREQUISITES" }), "MISSING_PREREQUISITES"],
    [new Error("SECRET_SENTINEL /tmp/secret-path"), "OBSERVATIONS_EXPORT_FAILED"],
  ]) {
    const io = makeMemoryIo();
    const code = await runInvoiceObservations(["--scenario", "correct"], {
      stdout: io.stdout,
      stderr: io.stderr,
      loadAdapters: async () => { throw err; },
    });
    assert.equal(code, 2);
    assert.equal(io.getOut(), "");
    assert.match(io.getErr(), new RegExp(expectedCode));
    assertNoSensitiveLeaks(io.getErr());
  }
});

const realPgBins = findPgBinaries();
test(
  "[real PG] exports importable api-leak observations with exit 0 and no cwd writes",
  { skip: realPgBins.ok ? false : `Real PostgreSQL unavailable on host: ${realPgBins.reason}` },
  () => {
    const emptyCwd = mkdtempSync(join(tmpdir(), "lg-obs-export-cwd-"));
    try {
      const res = runCli(["--scenario", "api-leak"], emptyCwd);
      assert.equal(res.status, 0, `expected exit 0, stderr=${res.stderr}`);
      assert.equal(res.stderr, "");
      assert.deepEqual(readdirSync(emptyCwd), [], "script must not write to cwd");
      assertNoSensitiveLeaks(res.stdout);

      const envelope = JSON.parse(res.stdout);
      assertEnvelopeShape(envelope, "api-leak");

      const verdict = evaluateAccess(DEMO_RULE, envelope.observations);
      assert.equal(verdict.summary.complete, true);
      assert.equal(verdict.status, "fail");
      assert.equal(verdict.layers.database, "pass");
      assert.equal(verdict.layers.api, "fail");

      const byId = new Map(verdict.identities.map((entry) => [entry.identityId, entry]));
      assert.equal(byId.get("alice").database.status, "pass");
      assert.equal(byId.get("bob").database.status, "pass");
      assert.equal(byId.get("bob").api.observedHttpStatus, 200);
      assert.deepEqual(byId.get("bob").api.gainedRowIds, [ALICE_ID]);
      assert.equal(byId.get("visitor").api.observedHttpStatus, 401);
      assert.equal(byId.get("visitor").api.status, "pass");
    } finally {
      rmSync(emptyCwd, { recursive: true, force: true });
    }
  },
);
