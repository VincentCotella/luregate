import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { findPgBinaries } from "../demo-invoices/verify-evidence.mjs";
import {
  ACTORS,
  FIXTURE_STATES,
  SCHEMA_VERSION,
  parseReadResult,
  runTenantReadEvidence,
} from "./read.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SCRIPT_PATH = resolve(__dirname, "read.mjs");
const PG_BINS = findPgBinaries();
const SKIP_PG_REASON = PG_BINS.ok && process.getuid?.() !== 0 ? false : "PostgreSQL binaries unavailable (set PG_BIN_DIR)";

function noPgEnv() {
  const env = { ...process.env, PATH: "", PG_BIN_DIR: resolve(__dirname, "missing-pg-binaries") };
  return env;
}

function runCli(args, env = process.env) {
  return spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    encoding: "utf8",
    env,
    timeout: 60_000,
  });
}

test("explicit expectations stay independent and cover lifecycle states across both orgs", () => {
  const byId = Object.fromEntries(FIXTURE_STATES.map((s) => [s.id, s.expected]));
  assert.deepEqual(Object.keys(byId), ["initial", "member_removed", "member_promoted", "admin_demoted"]);
  assert.deepEqual(byId.initial.alice, ["doc_a_admin", "doc_a_shared"]);
  assert.deepEqual(byId.initial.bob, ["doc_a_shared"]);
  assert.deepEqual(byId.initial.carol, ["doc_b_admin", "doc_b_shared"]);
  assert.deepEqual(byId.initial.visitor, []);
  assert.deepEqual(byId.member_removed.bob, []);
  assert.deepEqual(byId.member_promoted.bob, ["doc_a_admin", "doc_a_shared"]);
  assert.deepEqual(byId.admin_demoted.alice, ["doc_a_shared"]);
  assert.deepEqual(byId.admin_demoted.bob, ["doc_a_admin", "doc_a_shared"]);
  for (const expected of Object.values(byId)) {
    assert.deepEqual(Object.keys(expected).sort(), Object.keys(ACTORS).sort());
    assert.deepEqual(expected.visitor, []);
  }
});

test("returns incomplete (exit 2) without leaking raw errors or paths when PostgreSQL is unavailable", async () => {
  const result = await runTenantReadEvidence({ scenario: "clean", env: noPgEnv() });
  assert.equal(result.schema, SCHEMA_VERSION);
  assert.equal(result.status, "incomplete");
  assert.equal(result.exitCode, 2);
  assert.equal(result.readOnly, true);
  assert.equal(result.reason, "PG_BINARIES_MISSING");
  assert.deepEqual(result.checks, []);

  const envWithSecret = { ...noPgEnv(), SECRET_TOKEN: "should-never-leak" };
  const cli = runCli(["--json"], envWithSecret);
  assert.equal(cli.status, 2);
  assert.equal(cli.stderr, "");
  assert.doesNotMatch(cli.stdout, /should-never-leak|\/tmp\/|\/usr\//);
  const parsed = JSON.parse(cli.stdout);
  assert.equal(parsed.status, "incomplete");
  assert.equal(parsed.exitCode, 2);
  assert.equal(parsed.reason, "PG_BINARIES_MISSING");
});

test("rejects unknown scenarios and external CLI arguments cleanly", async () => {
  const badScenario = await runTenantReadEvidence({ scenario: "external-sql" });
  assert.equal(badScenario.status, "incomplete");
  assert.equal(badScenario.exitCode, 2);
  assert.equal(badScenario.reason, "INVALID_SCENARIO");

  const cli = runCli(["--target", "https://secret.example.invalid"], noPgEnv());
  assert.equal(cli.status, 2);
  assert.equal(cli.stderr, "");
  assert.doesNotMatch(cli.stdout, /secret\.example\.invalid/);
  const parsed = JSON.parse(cli.stdout);
  assert.equal(parsed.status, "incomplete");
  assert.equal(parsed.reason, "INVALID_ARGS");
});

test("parseReadResult rejects privileged roles, mismatched identities, and unknown rows", () => {
  const ok = JSON.stringify({
    current_user: "authenticated",
    rolsuper: false,
    rolbypassrls: false,
    auth_uid: ACTORS.bob.sub,
    claims: JSON.stringify(ACTORS.bob.claims),
    docs: ["doc_a_shared"],
  });
  assert.deepEqual(parseReadResult(ok, ACTORS.bob), ["doc_a_shared"]);

  const cases = [
    { current_user: "postgres" },
    { rolsuper: true },
    { rolbypassrls: true },
    { auth_uid: ACTORS.alice.sub },
    { claims: JSON.stringify(ACTORS.alice.claims) },
    { docs: ["doc_unknown"] },
  ];
  for (const override of cases) {
    const bad = JSON.stringify({ ...JSON.parse(ok), ...override });
    assert.throws(() => parseReadResult(bad, ACTORS.bob));
  }
});

test("live PostgreSQL: clean policy passes all 16 checks across both orgs and lifecycle states", { skip: SKIP_PG_REASON }, async () => {
  const result = await runTenantReadEvidence({ scenario: "clean" });
  assert.equal(result.status, "pass");
  assert.equal(result.exitCode, 0);
  assert.equal(result.readOnly, true);
  assert.equal(result.database.rlsEnabled, true);
  assert.equal(result.database.roleVerified, true);
  assert.deepEqual(result.summary, {
    states: 4,
    checks: 16,
    passed: 16,
    failed: 0,
    extraRows: 0,
    missingRows: 0,
  });
  assert.equal(result.checks.every((c) => c.ok && c.sessionVerified), true);

  const cli = runCli(["--json"]);
  assert.equal(cli.status, 0);
  assert.equal(cli.stderr, "");
  const parsed = JSON.parse(cli.stdout);
  assert.equal(parsed.status, "pass");
  assert.equal(parsed.exitCode, 0);
  assert.equal(parsed.summary.passed, 16);
});

test("live PostgreSQL: overly permissive policy fails with extra rows across orgs and states", { skip: SKIP_PG_REASON }, async () => {
  const result = await runTenantReadEvidence({ scenario: "overly-permissive" });
  assert.equal(result.status, "fail");
  assert.equal(result.exitCode, 1);
  assert.equal(result.summary.missingRows, 0);
  assert.ok(result.summary.extraRows > 0);

  const find = (state, actor) => result.checks.find((c) => c.state === state && c.actor === actor);
  assert.deepEqual(find("initial", "bob").extra, ["doc_a_admin", "doc_b_admin", "doc_b_shared"]);
  assert.deepEqual(find("member_removed", "bob").extra, ["doc_a_admin", "doc_a_shared", "doc_b_admin", "doc_b_shared"]);
  assert.deepEqual(find("admin_demoted", "alice").extra, ["doc_a_admin", "doc_b_admin", "doc_b_shared"]);
  assert.equal(find("initial", "visitor").ok, true);
});

test("live PostgreSQL: overly restrictive policy fails with missing rows and preserves anon denial", { skip: SKIP_PG_REASON }, async () => {
  const result = await runTenantReadEvidence({ scenario: "overly-restrictive" });
  assert.equal(result.status, "fail");
  assert.equal(result.exitCode, 1);
  assert.equal(result.summary.extraRows, 0);
  assert.ok(result.summary.missingRows > 0);

  const find = (state, actor) => result.checks.find((c) => c.state === state && c.actor === actor);
  assert.deepEqual(find("initial", "alice").missing, ["doc_a_admin", "doc_a_shared"]);
  assert.deepEqual(find("member_promoted", "bob").missing, ["doc_a_admin", "doc_a_shared"]);
  assert.equal(find("initial", "visitor").ok, true);
  assert.equal(find("member_removed", "bob").ok, true);
});
