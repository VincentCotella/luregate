import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ASSERTION_DESCRIPTIONS,
  EXPECTED_REVISIONS,
  buildIsolatedPgEnv,
  findPgBinaries,
  loadGeneratedPgTapForRevision,
  runStaticCheck,
  verifyPgTapOutput,
  verifyStaticReport,
} from "./verify-evidence.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SCRIPT_PATH = resolve(__dirname, "verify-evidence.mjs");

function buildSampleTapOutput(okVector) {
  const lines = [
    "1..6",
    '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}',
  ];
  let failures = 0;
  for (let i = 0; i < 6; i++) {
    if (i === 2) {
      lines.push('{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}');
    }
    if (i === 4) {
      lines.push("{}");
    }
    const num = i + 1;
    const desc = ASSERTION_DESCRIPTIONS[i];
    if (okVector[i]) {
      lines.push(`ok ${num} - ${desc}`);
    } else {
      failures++;
      lines.push(`not ok ${num} - ${desc}`);
      lines.push(`# Failed test ${num}: "${desc}"`);
      lines.push("#     Results differ beginning at row 1:");
      lines.push("#         have: (1)");
      lines.push("#         want: (0)");
    }
  }
  if (failures > 0) {
    lines.push(`# Looks like you failed ${failures} ${failures === 1 ? "test" : "tests"} of 6`);
  }
  return `${lines.join("\n")}\n`;
}

function createStubPgBinDir(mode = "pass") {
  const dir = mkdtempSync(join(tmpdir(), "lg-pg-stubs-"));
  const traceFile = join(dir, "trace.log");
  const modeFile = join(dir, "mode.txt");
  writeFileSync(modeFile, mode, "utf8");

  const initdbStub = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const dIdx = args.indexOf("-D");
const dataDir = args[dIdx + 1];
fs.mkdirSync(dataDir, { recursive: true });
fs.writeFileSync(path.join(dataDir, "postgresql.conf"), "# stub config\\n");
fs.appendFileSync(${JSON.stringify(traceFile)}, JSON.stringify({
  bin: "initdb",
  args,
  leakedPgEnv: Object.keys(process.env).filter(k => /^PG/i.test(k) || k === "DATABASE_URL"),
}) + "\\n");
`;

  const pgCtlStub = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const dIdx = args.indexOf("-D");
const dataDir = args[dIdx + 1];
const action = args[args.length - 1];
const conf = action === "start" ? fs.readFileSync(path.join(dataDir, "postgresql.conf"), "utf8") : "";
fs.appendFileSync(${JSON.stringify(traceFile)}, JSON.stringify({
  bin: "pg_ctl",
  action,
  dataDir,
  conf,
}) + "\\n");
`;

  const psqlStub = `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const dIdx = args.indexOf("-d");
const fIdx = args.indexOf("-f");
const db = dIdx >= 0 ? args[dIdx + 1] : "";
const file = fIdx >= 0 ? args[fIdx + 1] : "";
const mode = fs.readFileSync(${JSON.stringify(modeFile)}, "utf8").trim();

fs.appendFileSync(${JSON.stringify(traceFile)}, JSON.stringify({
  bin: "psql",
  db,
  file,
  hasOnErrorStop: args.includes("ON_ERROR_STOP=1"),
  leakedPgEnv: Object.keys(process.env).filter(k => /^PG/i.test(k) || k === "DATABASE_URL"),
}) + "\\n");

if (mode === "bootstrap-fail" && file.endsWith("bootstrap.sql")) {
  process.stderr.write('ERROR:  extension "pgtap" is not available\\n');
  process.exit(3);
}

if (file.endsWith(".rls.sql")) {
  const sql = fs.readFileSync(file, "utf8");
  if (!sql.includes("SELECT plan(6);") || !sql.includes("Alice can read her own row in public.invoices")) {
    process.stderr.write("ERROR: unexpected generated SQL\\n");
    process.exit(3);
  }
  const vectors = {
    rev_01_broken: mode === "mismatch"
      ? [true, true, true, true, true, true]
      : [true, false, true, false, true, true],
    rev_02_deny_all: [false, true, false, true, true, true],
    rev_03_fixed: [true, true, true, true, true, true],
  };
  const vec = vectors[db];
  const descs = ${JSON.stringify(ASSERTION_DESCRIPTIONS)};
  process.stdout.write("1..6\\n");
  let failed = 0;
  for (let i = 0; i < 6; i++) {
    if (vec[i]) {
      process.stdout.write("ok " + (i + 1) + " - " + descs[i] + "\\n");
    } else {
      failed++;
      process.stdout.write("not ok " + (i + 1) + " - " + descs[i] + "\\n");
      process.stdout.write('# Failed test ' + (i + 1) + ': "' + descs[i] + '"\\n');
    }
  }
  if (failed > 0) {
    process.stdout.write("# Looks like you failed " + failed + " tests of 6\\n");
  }
}
`;

  for (const [name, content] of [
    ["initdb", initdbStub],
    ["pg_ctl", pgCtlStub],
    ["psql", psqlStub],
  ]) {
    const filePath = join(dir, name);
    writeFileSync(filePath, content, "utf8");
    chmodSync(filePath, 0o755);
  }

  return { dir, traceFile };
}

test("real static Gate checks match expectations on all 3 existing revisions", () => {
  for (const rev of EXPECTED_REVISIONS) {
    const run = runStaticCheck(rev.id);
    const verified = verifyStaticReport(run.report, run.exitCode, rev.staticExpected);
    assert.equal(verified.ok, true, `${rev.id} static mismatch: ${verified.errors.join("; ")}`);
    assert.equal(verified.rlsFinding?.ruleId, rev.staticExpected.rlsRuleId);
    assert.equal(verified.secretsFinding?.ruleId, rev.staticExpected.secretsRuleId);
  }
});

test("real generatePgTapSql produces the exact 6 assertions for all 3 revisions", async () => {
  for (const rev of EXPECTED_REVISIONS) {
    const { rule, sql } = await loadGeneratedPgTapForRevision(rev.id);
    assert.equal(rule.table, "invoices");
    assert.equal(rule.ownerColumn, "user_id");
    assert.match(sql, /SELECT plan\(6\);/);
    assert.match(sql, /SET LOCAL ROLE authenticated;/);
    assert.match(sql, /SET LOCAL ROLE anon;/);
    assert.match(sql, /SELECT \* FROM finish\(\);/);
    for (const desc of ASSERTION_DESCRIPTIONS) {
      const sqlEscaped = desc.replace(/'/g, "''");
      assert.ok(sql.includes(`'${sqlEscaped}'`), `${rev.id}: missing assertion "${desc}" in generated SQL`);
    }
  }
});

test("verifyPgTapOutput accepts exact expected TAP output for all 3 revisions", () => {
  for (const rev of EXPECTED_REVISIONS) {
    const tap = buildSampleTapOutput(rev.pgTapExpectedOk);
    const res = verifyPgTapOutput(tap, rev.pgTapExpectedOk);
    assert.equal(res.ok, true, `${rev.id}: ${res.errors.join("; ")}`);
    assert.equal(res.assertions.length, 6);
    assert.equal(res.failedCount, rev.pgTapExpectedOk.filter((v) => !v).length);
  }
});

test("verifyPgTapOutput rejects wrong failing assertions, setup truncations, and directives", () => {
  // Wrong assertions fail on 01-broken-rls (all 6 pass instead of #2 and #4 failing)
  const allPassTap = buildSampleTapOutput([true, true, true, true, true, true]);
  assert.equal(verifyPgTapOutput(allPassTap, EXPECTED_REVISIONS[0].pgTapExpectedOk).ok, false);

  // Wrong pair fails (deny-all output checked against broken-rls expectation)
  const denyAllTap = buildSampleTapOutput([false, true, false, true, true, true]);
  assert.equal(verifyPgTapOutput(denyAllTap, EXPECTED_REVISIONS[0].pgTapExpectedOk).ok, false);

  // Missing plan
  const noPlan = allPassTap.replace("1..6\n", "");
  assert.equal(verifyPgTapOutput(noPlan, [true, true, true, true, true, true]).ok, false);

  // Wrong plan
  const wrongPlan = allPassTap.replace("1..6\n", "1..5\n");
  assert.equal(verifyPgTapOutput(wrongPlan, [true, true, true, true, true, true]).ok, false);

  // Truncated mid-run (only 2 assertions ran)
  const truncated = [
    "1..6",
    `ok 1 - ${ASSERTION_DESCRIPTIONS[0]}`,
    `not ok 2 - ${ASSERTION_DESCRIPTIONS[1]}`,
    "# Looks like you planned 6 tests but ran 2",
  ].join("\n");
  assert.equal(verifyPgTapOutput(truncated, EXPECTED_REVISIONS[0].pgTapExpectedOk).ok, false);

  // Bail out
  const bailOut = `1..6\nBail out! permission denied for table invoices\n`;
  assert.equal(verifyPgTapOutput(bailOut, [true, true, true, true, true, true]).ok, false);

  // SKIP / TODO directive
  const skipped = allPassTap.replace(
    `ok 5 - ${ASSERTION_DESCRIPTIONS[4]}`,
    `ok 5 - ${ASSERTION_DESCRIPTIONS[4]} # SKIP no anon role`,
  );
  assert.equal(verifyPgTapOutput(skipped, [true, true, true, true, true, true]).ok, false);

  // Mismatched finish() summary count
  const badSummary = buildSampleTapOutput(EXPECTED_REVISIONS[0].pgTapExpectedOk).replace(
    "# Looks like you failed 2 tests of 6",
    "# Looks like you failed 1 test of 6",
  );
  assert.equal(verifyPgTapOutput(badSummary, EXPECTED_REVISIONS[0].pgTapExpectedOk).ok, false);
});

test("buildIsolatedPgEnv strips ambient PostgreSQL connection variables", () => {
  const clean = buildIsolatedPgEnv({
    PATH: "/usr/bin",
    PGHOST: "prod.example.com",
    PGPORT: "5432",
    PGUSER: "admin",
    PGPASSWORD: "secret",
    PGDATABASE: "prod",
    PGSERVICE: "prod-svc",
    DATABASE_URL: "postgres://admin:secret@prod.example.com/prod",
    LC_ALL: "fr_FR.UTF-8",
  });

  assert.equal(clean.PATH, "/usr/bin");
  assert.equal(clean.NO_COLOR, "1");
  assert.equal(clean.LC_MESSAGES, "C");
  for (const key of ["PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGDATABASE", "PGSERVICE", "DATABASE_URL", "LC_ALL"]) {
    assert.equal(clean[key], undefined, `${key} should be stripped`);
  }
});

test("CLI exits 2 when PostgreSQL binaries are missing and never reports a false pass", () => {
  const emptyDir = mkdtempSync(join(tmpdir(), "lg-empty-pg-"));
  try {
    const res = spawnSync(process.execPath, [SCRIPT_PATH], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, PG_BIN_DIR: emptyDir },
    });
    assert.equal(res.status, 2);
    assert.match(res.stderr, /Missing PostgreSQL binaries/);
    assert.equal(findPgBinaries({ PG_BIN_DIR: emptyDir }).ok, false);
  } finally {
    rmSync(emptyDir, { recursive: true, force: true });
  }
});

test("CLI end-to-end orchestration (stubbed PG): verifies isolation, SQL order, cleanup, and exit codes", () => {
  // 1. Happy path -> exit 0, socket-only config, stripped PG env, exact SQL sequence, temp dir cleaned
  {
    const stub = createStubPgBinDir("pass");
    try {
      const res = spawnSync(process.execPath, [SCRIPT_PATH, "--json"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        env: {
          ...process.env,
          PG_BIN_DIR: stub.dir,
          PGHOST: "should-not-leak.invalid",
          DATABASE_URL: "postgres://should-not-leak.invalid/db",
        },
      });
      assert.equal(res.status, 0, `stderr: ${res.stderr}`);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.ok, true);
      assert.equal(parsed.results.length, 3);

      const trace = readFileSync(stub.traceFile, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));

      const startEvt = trace.find((e) => e.bin === "pg_ctl" && e.action === "start");
      const stopEvt = trace.find((e) => e.bin === "pg_ctl" && e.action === "stop");
      assert.ok(startEvt, "pg_ctl start was called");
      assert.ok(stopEvt, "pg_ctl stop was called");
      assert.match(startEvt.conf, /listen_addresses = ''/);
      assert.match(startEvt.conf, /unix_socket_directories = '/);
      assert.equal(existsSync(dirname(startEvt.dataDir)), false, "temporary cluster dir must be cleaned up");

      for (const evt of trace.filter((e) => e.bin === "initdb" || e.bin === "psql")) {
        assert.deepEqual(evt.leakedPgEnv, [], "no PG* or DATABASE_URL env var may leak");
      }

      const rev1Files = trace
        .filter((e) => e.bin === "psql" && e.db === "rev_01_broken" && e.file)
        .map((e) => e.file);
      assert.equal(rev1Files.length, 5);
      assert.ok(rev1Files[0].endsWith("evidence/bootstrap.sql"));
      assert.ok(rev1Files[1].endsWith("01-broken-rls/supabase/migrations/001_invoices.sql"));
      assert.ok(rev1Files[2].endsWith("supabase/seed.sql"));
      assert.ok(rev1Files[3].endsWith("evidence/preflight.sql"));
      assert.ok(rev1Files[4].endsWith("01-broken-rls.rls.sql"));
    } finally {
      rmSync(stub.dir, { recursive: true, force: true });
    }
  }

  // 2. Setup failure (missing pgTAP extension) -> exit 2 + cleanup
  {
    const stub = createStubPgBinDir("bootstrap-fail");
    try {
      const res = spawnSync(process.execPath, [SCRIPT_PATH], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        env: { ...process.env, PG_BIN_DIR: stub.dir },
      });
      assert.equal(res.status, 2);
      assert.match(res.stderr, /extension "pgtap" is not available/);

      const trace = readFileSync(stub.traceFile, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
      const startEvt = trace.find((e) => e.bin === "pg_ctl" && e.action === "start");
      const stopEvt = trace.find((e) => e.bin === "pg_ctl" && e.action === "stop");
      assert.ok(stopEvt, "cluster must stop even after setup failure");
      assert.equal(existsSync(dirname(startEvt.dataDir)), false, "temp dir must be removed on setup failure");
    } finally {
      rmSync(stub.dir, { recursive: true, force: true });
    }
  }

  // 3. Assertion mismatch (wrong pgTAP results on 01-broken-rls) -> exit 1 + cleanup
  {
    const stub = createStubPgBinDir("mismatch");
    try {
      const res = spawnSync(process.execPath, [SCRIPT_PATH], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        env: { ...process.env, PG_BIN_DIR: stub.dir },
      });
      assert.equal(res.status, 1);
      assert.match(res.stdout, /MISMATCH/);

      const trace = readFileSync(stub.traceFile, "utf8")
        .trim()
        .split("\n")
        .map((l) => JSON.parse(l));
      const startEvt = trace.find((e) => e.bin === "pg_ctl" && e.action === "start");
      assert.equal(existsSync(dirname(startEvt.dataDir)), false, "temp dir must be removed on mismatch");
    } finally {
      rmSync(stub.dir, { recursive: true, force: true });
    }
  }
});
