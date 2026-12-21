import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";

import { findPgBinaries } from "../examples/demo-invoices/verify-evidence.mjs";
import { INITIAL_SELECT_SOURCE, prepareExercise } from "./prepare-invoice-repair.mjs";

const SCRIPT_PATH = resolve(import.meta.dirname, "prepare-invoice-repair.mjs");
const ALICE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";


function runScript(args) {
  const res = spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    encoding: "utf8",
    timeout: 90_000,
  });
  if (res.error) throw res.error;
  return {
    exitCode: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
    json: res.stdout.trim() ? JSON.parse(res.stdout) : null,
  };
}

function assertNoSensitiveValues(text) {
  for (const forbidden of [
    "FAC-ALICE-001",
    "FAC-BOB-001",
    "120000",
    "85000",
    "11111111-1111-1111-1111-111111111111",
    "22222222-2222-2222-2222-222222222222",
    "Bearer ",
    "Error:",
    "at Object.",
  ]) {
    assert.equal(text.includes(forbidden), false, `output must not leak "${forbidden}"`);
  }
}

function withPreparedExercise(fn) {
  const prep = runScript(["prepare", "--json"]);
  assert.equal(prep.exitCode, 0);
  assert.equal(prep.json.status, "ok");
  const { exerciseDir, demoDir, selectPath } = prep.json;
  try {
    return fn({ exerciseDir, demoDir, selectPath, prep: prep.json });
  } finally {
    rmSync(exerciseDir, { recursive: true, force: true });
  }
}

test("prepare creates a private symlink-free exercise with injected read-api.mjs and initial select.mjs", () => {
  withPreparedExercise(({ exerciseDir, demoDir, selectPath }) => {
    assert.equal(lstatSync(exerciseDir).mode & 0o777, 0o700);
    assert.equal(lstatSync(demoDir).isSymbolicLink(), false);
    assert.equal(lstatSync(selectPath).isSymbolicLink(), false);
    assert.equal(readFileSync(selectPath, "utf8"), INITIAL_SELECT_SOURCE);

    const apiSource = readFileSync(join(demoDir, "read-api.mjs"), "utf8");
    assert.ok(apiSource.includes('import { listInvoices } from "../select.mjs";'));
    assert.ok(
      apiSource.includes(
        'async function handleInvoiceScenario(read, scenario, session) {\n  if (scenario === "correct") return listInvoices(read, session);',
      ),
    );
    assert.equal(existsSync(join(demoDir, "access-rule.json")), true);
    assert.equal(existsSync(join(demoDir, "read-api.test.mjs")), true);
    assert.equal(existsSync(join(demoDir, "supabase/tests/rls_invoices.sql")), true);
  });
});

test("replay reproduces initial fail for bob (gain+loss), rejects deny-all, and passes after session fix with projection", { skip: !findPgBinaries().ok || process.getuid?.() === 0 }, () => {
  withPreparedExercise(({ exerciseDir, selectPath }) => {
    // 1. Initial broken select.mjs: always reads alice.
    const initial = runScript(["replay", "--dir", exerciseDir, "--json"]);
    assert.equal(initial.exitCode, 1);
    assert.equal(initial.json.status, "fail");
    assert.equal(initial.json.layers.database, "pass");
    assert.equal(initial.json.layers.api, "fail");
    assert.equal(initial.json.summary.blanketDenialDetected, false);
    const aliceInitial = initial.json.identities.find((i) => i.identityId === "alice");
    const bobInitial = initial.json.identities.find((i) => i.identityId === "bob");
    const visitorInitial = initial.json.identities.find((i) => i.identityId === "visitor");
    assert.equal(aliceInitial.api.status, "pass");
    assert.equal(bobInitial.api.status, "fail");
    assert.deepEqual(bobInitial.api.gainedRowIds, [ALICE_ID]);
    assert.deepEqual(bobInitial.api.missingRowIds, [BOB_ID]);
    assert.equal(visitorInitial.api.status, "pass");
    assert.equal(visitorInitial.api.observedHttpStatus, 401);
    assert.ok(initial.json.issueCodes.includes("UNEXPECTED_ROW_GAINED"));
    assert.ok(initial.json.issueCodes.includes("MISSING_EXPECTED_ROW"));
    assertNoSensitiveValues(initial.stdout + initial.stderr);

    // 2. Deny-all attempt must be refused (fail + BLANKET_DENIAL).
    writeFileSync(selectPath, "export async function listInvoices() { return []; }\n", "utf8");
    const denied = runScript(["replay", "--dir", exerciseDir, "--json"]);
    assert.equal(denied.exitCode, 1);
    assert.equal(denied.json.status, "fail");
    assert.equal(denied.json.layers.database, "pass");
    assert.equal(denied.json.layers.api, "fail");
    assert.equal(denied.json.summary.blanketDenialDetected, true);
    assert.ok(denied.json.issueCodes.includes("BLANKET_DENIAL"));
    assertNoSensitiveValues(denied.stdout + denied.stderr);

    // 3. Valid repair: read per session identity and project only allowed public fields.
    writeFileSync(
      selectPath,
      "export async function listInvoices(read, session) {\n  const rows = await read(session.identityId);\n  return rows.map(({ id, reference, amount_cents }) => ({ id, reference, amount_cents }));\n}\n",
      "utf8",
    );
    const fixed = runScript(["replay", "--dir", exerciseDir, "--json"]);
    assert.equal(fixed.exitCode, 0);
    assert.equal(fixed.json.status, "pass");
    assert.equal(fixed.json.layers.database, "pass");
    assert.equal(fixed.json.layers.api, "pass");
    assert.equal(fixed.json.summary.ownerReadControlPassed, true);
    assert.equal(fixed.json.summary.blanketDenialDetected, false);
    assert.deepEqual(fixed.json.issueCodes, []);
    assertNoSensitiveValues(fixed.stdout + fixed.stderr);
  });
});

test("replay refuses deleted tests, modified access rules, weakened read-api, added files, and symlinks before execution", () => {
  // Marker ensures tampered select.mjs is never imported or executed when integrity fails.
  const sentinelSideEffect = (markerPath) =>
    `import { writeFileSync } from "node:fs"; writeFileSync(${JSON.stringify(markerPath)}, "EXECUTED"); export async function listInvoices() { return []; }\n`;

  withPreparedExercise(({ exerciseDir, demoDir, selectPath }) => {
    const marker = join(exerciseDir, "ran-before-check.txt");
    writeFileSync(selectPath, sentinelSideEffect(marker), "utf8");

    // Deleted test file -> incomplete (PROTECTED_FILE_MISSING).
    const testPath = join(demoDir, "read-api.test.mjs");
    const savedTest = readFileSync(testPath);
    unlinkSync(testPath);
    const deleted = runScript(["replay", "--dir", exerciseDir, "--json"]);
    assert.equal(deleted.exitCode, 2);
    assert.equal(deleted.json.status, "incomplete");
    assert.equal(deleted.json.error.code, "PROTECTED_FILE_MISSING");
    assert.equal(existsSync(marker), false);
    assertNoSensitiveValues(deleted.stdout + deleted.stderr);
    writeFileSync(testPath, savedTest);

    // Modified access rule -> incomplete (PROTECTED_FILE_MODIFIED).
    const rulePath = join(demoDir, "access-rule.json");
    const savedRule = readFileSync(rulePath, "utf8");
    const weakenedRule = JSON.parse(savedRule);
    weakenedRule.expectations[1].api.expectedRowIds = [ALICE_ID, BOB_ID];
    writeFileSync(rulePath, JSON.stringify(weakenedRule, null, 2), "utf8");
    const changedRule = runScript(["replay", "--dir", exerciseDir, "--json"]);
    assert.equal(changedRule.exitCode, 2);
    assert.equal(changedRule.json.status, "incomplete");
    assert.equal(changedRule.json.error.code, "PROTECTED_FILE_MODIFIED");
    assert.equal(existsSync(marker), false);
    assertNoSensitiveValues(changedRule.stdout + changedRule.stderr);
    writeFileSync(rulePath, savedRule, "utf8");

    // Weakened read-api.mjs -> incomplete (PROTECTED_FILE_MODIFIED).
    const apiPath = join(demoDir, "read-api.mjs");
    const savedApi = readFileSync(apiPath, "utf8");
    writeFileSync(apiPath, savedApi.replace('if (scenario === "correct") return listInvoices(read, session);', ""), "utf8");
    const weakenedApi = runScript(["replay", "--dir", exerciseDir, "--json"]);
    assert.equal(weakenedApi.exitCode, 2);
    assert.equal(weakenedApi.json.status, "incomplete");
    assert.equal(weakenedApi.json.error.code, "PROTECTED_FILE_MODIFIED");
    assert.equal(existsSync(marker), false);
    writeFileSync(apiPath, savedApi, "utf8");

    // Extra unexpected file -> incomplete (UNEXPECTED_FILE).
    const extraPath = join(demoDir, "extra.mjs");
    writeFileSync(extraPath, "export const x = 1;\n", "utf8");
    const added = runScript(["replay", "--dir", exerciseDir, "--json"]);
    assert.equal(added.exitCode, 2);
    assert.equal(added.json.status, "incomplete");
    assert.equal(added.json.error.code, "UNEXPECTED_FILE");
    assert.equal(existsSync(marker), false);
    unlinkSync(extraPath);

    // Symlink replacement -> incomplete (SYMLINK_FORBIDDEN).
    const linkTarget = join(demoDir, "revision.json");
    const savedRevision = readFileSync(linkTarget);
    unlinkSync(linkTarget);
    symlinkSync("/dev/null", linkTarget);
    const linked = runScript(["replay", "--dir", exerciseDir, "--json"]);
    assert.equal(linked.exitCode, 2);
    assert.equal(linked.json.status, "incomplete");
    assert.equal(linked.json.error.code, "SYMLINK_FORBIDDEN");
    assert.equal(existsSync(marker), false);
    unlinkSync(linkTarget);
    writeFileSync(linkTarget, savedRevision);
  });
});

test("rejects invalid CLI arguments with safe error codes only", () => {
  const bad = runScript(["unknown", "--json"]);
  assert.equal(bad.exitCode, 2);
  assert.equal(bad.json.status, "incomplete");
  assert.equal(bad.json.error.code, "INVALID_ARGUMENTS");
  assertNoSensitiveValues(bad.stdout + bad.stderr);

  const missingDir = runScript(["replay", "--json"]);
  assert.equal(missingDir.exitCode, 2);
  assert.equal(missingDir.json.error.code, "INVALID_ARGUMENTS");

  const help = spawnSync(process.execPath, [SCRIPT_PATH, "--help"], { encoding: "utf8" });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Usage:/);

  // Confirm helper export works independently and produces a fresh directory.
  const a = prepareExercise();
  const b = prepareExercise();
  try {
    assert.notEqual(a.exerciseDir, b.exerciseDir);
  } finally {
    rmSync(a.exerciseDir, { recursive: true, force: true });
    rmSync(b.exerciseDir, { recursive: true, force: true });
  }
});
