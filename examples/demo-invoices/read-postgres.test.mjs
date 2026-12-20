import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";

import {
  INVOICE_ACTORS,
  InvoiceDatabaseError,
  REVISION_IDS,
  SEEDED_INVOICES,
  withInvoiceDatabase,
} from "./read-postgres.mjs";
import { findPgBinaries } from "./verify-evidence.mjs";

const ALICE_ROW = SEEDED_INVOICES[0];
const BOB_ROW = SEEDED_INVOICES[1];

const EXPECTED_OBSERVED_IDS = {
  "01-broken-rls": {
    alice: [ALICE_ROW.id, BOB_ROW.id],
    bob: [ALICE_ROW.id, BOB_ROW.id],
    visitor: [],
  },
  "02-deny-all-rls": {
    alice: [],
    bob: [],
    visitor: [],
  },
  "03-fixed-rls": {
    alice: [ALICE_ROW.id],
    bob: [BOB_ROW.id],
    visitor: [],
  },
};

function createStubPgBinDir(mode = "pass") {
  const dir = mkdtempSync(join(tmpdir(), "lg-read-pg-stubs-"));
  const traceFile = join(dir, "trace.log");
  const stateFile = join(dir, "state.json");
  const modeFile = join(dir, "mode.txt");
  writeFileSync(modeFile, mode, "utf8");
  writeFileSync(stateFile, JSON.stringify({ dbs: {} }), "utf8");

  const initdbStub = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const mode = fs.readFileSync(${JSON.stringify(modeFile)}, "utf8").trim();
const dIdx = args.indexOf("-D");
const dataDir = args[dIdx + 1];
fs.mkdirSync(dataDir, { recursive: true });
fs.writeFileSync(path.join(dataDir, "postgresql.conf"), "# stub config\\n");
fs.appendFileSync(${JSON.stringify(traceFile)}, JSON.stringify({
  bin: "initdb",
  args,
  dataDir,
  leakedPgEnv: Object.keys(process.env).filter(k => /^PG/i.test(k) || k === "DATABASE_URL" || k === "LC_ALL"),
}) + "\\n");
if (mode === "initdb-fail") {
  process.stderr.write("initdb: error: simulated initdb failure\\n");
  process.exit(1);
}
`;

  const pgCtlStub = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const mode = fs.readFileSync(${JSON.stringify(modeFile)}, "utf8").trim();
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
if (action === "stop" && mode === "stop-fail") {
  process.stderr.write("pg_ctl: simulated stop failure\\n");
  process.exit(1);
}
`;

  const psqlStub = `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
const dIdx = args.indexOf("-d");
const fIdx = args.indexOf("-f");
const cIdx = args.indexOf("-c");
const db = dIdx >= 0 ? args[dIdx + 1] : "";
const file = fIdx >= 0 ? args[fIdx + 1] : "";
const command = cIdx >= 0 ? args[cIdx + 1] : "";
const mode = fs.readFileSync(${JSON.stringify(modeFile)}, "utf8").trim();
const state = JSON.parse(fs.readFileSync(${JSON.stringify(stateFile)}, "utf8"));

fs.appendFileSync(${JSON.stringify(traceFile)}, JSON.stringify({
  bin: "psql",
  db,
  file,
  command,
  hasOnErrorStop: args.includes("ON_ERROR_STOP=1"),
  leakedPgEnv: Object.keys(process.env).filter(k => /^PG/i.test(k) || k === "DATABASE_URL" || k === "LC_ALL"),
}) + "\\n");

function save() {
  fs.writeFileSync(${JSON.stringify(stateFile)}, JSON.stringify(state), "utf8");
}

if (command.startsWith("CREATE DATABASE ")) {
  const name = command.slice("CREATE DATABASE ".length).trim();
  state.dbs[name] = { bootstrapped: false, policy: null, rows: [], preflightOk: false };
  save();
  process.exit(0);
}

if (!file) process.exit(0);
const sql = fs.readFileSync(file, "utf8");
const dbState = state.dbs[db];

if (file.endsWith("read-bootstrap.sql")) {
  if (mode === "bootstrap-fail") {
    process.stderr.write("ERROR:  permission denied for schema auth\\n");
    process.exit(3);
  }
  if (/CREATE\\s+EXTENSION\\s+pgtap/i.test(sql)) {
    process.stderr.write('ERROR:  read-postgres must not require pgtap\\n');
    process.exit(3);
  }
  dbState.bootstrapped = true;
  save();
  process.exit(0);
}

if (file.includes("supabase/migrations/")) {
  if (/USING\\s*\\(\\s*true\\s*\\)/i.test(sql)) dbState.policy = "allow-all-auth";
  else if (/auth\\.uid\\(\\)\\s*\\)\\s*=\\s*user_id/i.test(sql)) dbState.policy = "owner-only";
  else dbState.policy = "deny-all";
  save();
  process.exit(0);
}

if (file.endsWith("supabase/seed.sql")) {
  const re = /\\('([^']+)',\\s*'([^']+)',\\s*'([^']+)',\\s*(\\d+)\\)/g;
  let m;
  while ((m = re.exec(sql)) !== null) {
    dbState.rows.push({ id: m[1], user_id: m[2], reference: m[3], amount_cents: Number(m[4]) });
  }
  save();
  process.exit(0);
}

if (file.endsWith("read-preflight.sql")) {
  if (mode === "seed-missing") {
    process.stderr.write("ERROR:  LG_MISSING_SEED: Expected 2 seeded rows in public.invoices (1 Alice, 1 Bob), got total=0, alice=0, bob=0\\n");
    process.exit(3);
  }
  if (mode === "invalid-role") {
    process.stderr.write("ERROR:  LG_INVALID_ROLE: Expected anon and authenticated roles without SUPERUSER or BYPASSRLS\\n");
    process.exit(3);
  }
  if (mode === "preflight-session-fail") {
    process.stderr.write("ERROR:  LG_INVALID_SESSION: auth.uid() failed to resolve Alice JWT sub claim\\n");
    process.exit(3);
  }
  if (dbState.rows.length !== 2) {
    process.stderr.write("ERROR:  LG_MISSING_SEED: Unexpected row count\\n");
    process.exit(3);
  }
  dbState.preflightOk = true;
  save();
  process.exit(0);
}

if (/read-(alice|bob|visitor)\\.sql$/.test(file)) {
  if (!dbState.preflightOk) {
    process.stderr.write("ERROR:  preflight did not run\\n");
    process.exit(3);
  }
  if (mode === "query-fail") {
    process.stderr.write("ERROR:  permission denied for table invoices\\n");
    process.exit(3);
  }
  if (mode === "empty-read-output") {
    process.exit(0);
  }
  if (mode === "malformed-read-json") {
    process.stdout.write("not-json\\n");
    process.exit(0);
  }
  if (mode === "multi-json-documents") {
    process.stdout.write('{"session":{},"rows":[]}\\n{"session":{},"rows":[]}\\n');
    process.exit(0);
  }

  const roleMatch = /SET LOCAL ROLE (authenticated|anon);/.exec(sql);
  const claimsMatch = /set_config\\('request\\.jwt\\.claims', '([^']*)', true\\)/.exec(sql);
  const role = roleMatch ? roleMatch[1] : "unknown";
  const claimsRaw = claimsMatch ? claimsMatch[1].replace(/''/g, "'") : "";
  const claims = claimsRaw ? JSON.parse(claimsRaw) : {};
  const authUid = typeof claims.sub === "string" ? claims.sub : null;

  let rows = [];
  if (role === "authenticated") {
    if (dbState.policy === "allow-all-auth") {
      rows = [...dbState.rows];
    } else if (dbState.policy === "owner-only") {
      rows = dbState.rows.filter((r) => r.user_id === authUid);
    }
  }
  rows.sort((a, b) => a.id.localeCompare(b.id));

  const session = {
    current_user: role,
    rolsuper: false,
    rolbypassrls: false,
    auth_uid: authUid,
    claims: claimsRaw,
  };

  if (mode === "wrong-role") session.current_user = "postgres";
  if (mode === "bypassrls-role") session.rolbypassrls = true;
  if (mode === "superuser-role") session.rolsuper = true;
  if (mode === "wrong-auth-uid") session.auth_uid = "99999999-9999-9999-9999-999999999999";
  if (mode === "wrong-claims") session.claims = '{"sub":"99999999-9999-9999-9999-999999999999","role":"authenticated"}';
  if (mode === "malformed-row") {
    rows = [{ id: "bad-id", user_id: "SECRET-LEAK-SENTINEL", reference: "FAC-LEAK", amount_cents: "120000" }];
  }

  if (mode === "multiline-json") {
    const serializedRows = rows.map((row) => JSON.stringify(row)).join(", \\n ");
    process.stdout.write(
      \`{"session" : \${JSON.stringify(session)}, "rows" : [\${serializedRows}]}\\n\`,
    );
    process.exit(0);
  }

  process.stdout.write(JSON.stringify({ session, rows }) + "\\n");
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

function readTrace(traceFile) {
  return readFileSync(traceFile, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

async function withEnv(overrides, fn) {
  const previous = new Map();
  for (const [key, value] of Object.entries(overrides)) {
    previous.set(key, process.env[key]);
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  try {
    return await fn();
  } finally {
    for (const [key, value] of previous.entries()) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

function assertClusterCleaned(traceFile) {
  const trace = readTrace(traceFile);
  const startEvt = trace.find((e) => e.bin === "pg_ctl" && e.action === "start");
  const initEvt = trace.find((e) => e.bin === "initdb");
  const targetDir = startEvt?.dataDir ?? initEvt?.dataDir;
  assert.ok(targetDir, "expected temp cluster directory to be recorded");
  if (startEvt) {
    assert.ok(trace.find((e) => e.bin === "pg_ctl" && e.action === "stop"), "pg_ctl stop must run");
  }
  assert.equal(existsSync(dirname(targetDir)), false, "temporary cluster dir must be cleaned up");
  return trace;
}

function verifyInvoiceObservations(revision, read) {
  const observed = {};
  for (const actorId of Object.keys(INVOICE_ACTORS)) {
    const rows = read(actorId);
    assert.ok(Array.isArray(rows), `${revision}/${actorId}: expected array`);
    for (const row of rows) {
      assert.deepEqual(Object.keys(row).sort(), ["amount_cents", "id", "reference", "user_id"]);
      assert.equal(typeof row.id, "string");
      assert.equal(typeof row.user_id, "string");
      assert.equal(typeof row.reference, "string");
      assert.equal(typeof row.amount_cents, "number");
      assert.ok(Number.isInteger(row.amount_cents));
    }
    observed[actorId] = rows.map((row) => row.id);
  }
  assert.deepEqual(observed, EXPECTED_OBSERVED_IDS[revision]);
}

test("[simulated PG] observes exact invoice UUIDs for all 3 actors across all 3 revisions with isolation and cleanup", async () => {
  for (const revision of REVISION_IDS) {
    const stub = createStubPgBinDir("pass");
    try {
      const returnValue = await withEnv(
        {
          PG_BIN_DIR: stub.dir,
          PGHOST: "should-not-leak.invalid",
          PGPORT: "9999",
          PGUSER: "ambient_user",
          DATABASE_URL: "postgres://should-not-leak.invalid/prod",
          LC_ALL: "fr_FR.UTF-8",
        },
        () => withInvoiceDatabase(revision, async (db) => {
          assert.equal(db.revision, revision);
          verifyInvoiceObservations(revision, db.read);
          return `done:${revision}`;
        }),
      );

      assert.equal(returnValue, `done:${revision}`);
      const trace = assertClusterCleaned(stub.traceFile);
      const startEvt = trace.find((e) => e.bin === "pg_ctl" && e.action === "start");
      assert.match(startEvt.conf, /listen_addresses = ''/);
      assert.match(startEvt.conf, /unix_socket_directories = '/);

      const initEvt = trace.find((e) => e.bin === "initdb");
      assert.ok(initEvt.args.includes("--auth-local=trust"));
      assert.ok(initEvt.args.includes("--auth-host=reject"));

      for (const evt of trace.filter((e) => e.bin === "initdb" || e.bin === "psql")) {
        assert.deepEqual(evt.leakedPgEnv, [], "no ambient PG*, DATABASE_URL, or LC_ALL may leak");
      }

      const setupFiles = trace
        .filter((e) => e.bin === "psql" && e.file && !/read-(alice|bob|visitor)\.sql$/.test(e.file))
        .map((e) => e.file);
      assert.equal(setupFiles.length, 4);
      assert.ok(setupFiles[0].endsWith("read-bootstrap.sql"));
      assert.ok(setupFiles[1].endsWith(`${revision}/supabase/migrations/001_invoices.sql`));
      assert.ok(setupFiles[2].endsWith("supabase/seed.sql"));
      assert.ok(setupFiles[3].endsWith("read-preflight.sql"));
    } finally {
      rmSync(stub.dir, { recursive: true, force: true });
    }
  }
});

test("[simulated PG] rejects missing prerequisites, invalid revision, invalid callback, invalid actor, and post-close reads", async () => {
  const emptyDir = mkdtempSync(join(tmpdir(), "lg-empty-read-pg-"));
  try {
    await assert.rejects(
      () => withEnv({ PG_BIN_DIR: emptyDir }, () => withInvoiceDatabase("03-fixed-rls", () => {})),
      (err) => err instanceof InvoiceDatabaseError && err.code === "MISSING_PREREQUISITES",
    );
  } finally {
    rmSync(emptyDir, { recursive: true, force: true });
  }

  for (const badRevision of ["unknown", "../01-broken-rls", "constructor", ""]) {
    await assert.rejects(
      () => withInvoiceDatabase(badRevision, () => {}),
      (err) => err instanceof InvoiceDatabaseError && err.code === "INVALID_REVISION",
    );
  }

  await assert.rejects(
    () => withInvoiceDatabase("03-fixed-rls", null),
    (err) => err instanceof InvoiceDatabaseError && err.code === "INVALID_CALLBACK",
  );

  const stub = createStubPgBinDir("pass");
  try {
    let leakedRead;
    await withEnv({ PG_BIN_DIR: stub.dir }, () => withInvoiceDatabase("03-fixed-rls", ({ read }) => {
      leakedRead = read;
      for (const badActor of ["charlie", "__proto__", "toString", "", null, undefined]) {
        assert.throws(
          () => read(badActor),
          (err) => err instanceof InvoiceDatabaseError && err.code === "INVALID_ACTOR",
        );
      }
    }));
    assert.throws(
      () => leakedRead("alice"),
      (err) => err instanceof InvoiceDatabaseError && err.code === "DATABASE_CLOSED",
    );
    assertClusterCleaned(stub.traceFile);
  } finally {
    rmSync(stub.dir, { recursive: true, force: true });
  }
});

test("[simulated PG] distinguishes missing seed, invalid roles, invalid sessions, and query failures from empty lists", async () => {
  const setupCases = [
    ["seed-missing", "MISSING_SEED"],
    ["invalid-role", "INVALID_ROLE"],
    ["preflight-session-fail", "INVALID_SESSION"],
    ["bootstrap-fail", "CLUSTER_ERROR"],
    ["initdb-fail", "CLUSTER_ERROR"],
  ];

  for (const [mode, expectedCode] of setupCases) {
    const stub = createStubPgBinDir(mode);
    try {
      await assert.rejects(
        () => withEnv({ PG_BIN_DIR: stub.dir }, () => withInvoiceDatabase("03-fixed-rls", () => {
          throw new Error("callback must not execute on setup failure");
        })),
        (err) => err instanceof InvoiceDatabaseError && err.code === expectedCode,
      );
      assertClusterCleaned(stub.traceFile);
    } finally {
      rmSync(stub.dir, { recursive: true, force: true });
    }
  }

  const readCases = [
    ["wrong-role", "INVALID_SESSION"],
    ["bypassrls-role", "INVALID_SESSION"],
    ["superuser-role", "INVALID_SESSION"],
    ["wrong-auth-uid", "INVALID_SESSION"],
    ["wrong-claims", "INVALID_SESSION"],
    ["empty-read-output", "INVALID_SESSION"],
    ["malformed-read-json", "INVALID_SESSION"],
    ["multi-json-documents", "INVALID_SESSION"],
    ["malformed-row", "QUERY_FAILED"],
    ["query-fail", "QUERY_FAILED"],
  ];

  for (const [mode, expectedCode] of readCases) {
    const stub = createStubPgBinDir(mode);
    try {
      await withEnv({ PG_BIN_DIR: stub.dir }, () => withInvoiceDatabase("03-fixed-rls", ({ read }) => {
        assert.throws(
          () => read("alice"),
          (err) => {
            assert.ok(err instanceof InvoiceDatabaseError, `${mode}: expected InvoiceDatabaseError`);
            assert.equal(err.code, expectedCode, `${mode}: expected ${expectedCode}, got ${err.code}`);
            assert.doesNotMatch(err.message, /SECRET-LEAK-SENTINEL/);
            return true;
          },
        );
      }));
      assertClusterCleaned(stub.traceFile);
    } finally {
      rmSync(stub.dir, { recursive: true, force: true });
    }
  }
});

test("[simulated PG] parses multiline json_agg-style envelope across multiple rows", async () => {
  const stub = createStubPgBinDir("multiline-json");
  try {
    await withEnv({ PG_BIN_DIR: stub.dir }, () => withInvoiceDatabase("01-broken-rls", ({ read }) => {
      verifyInvoiceObservations("01-broken-rls", read);
    }));
    assertClusterCleaned(stub.traceFile);
  } finally {
    rmSync(stub.dir, { recursive: true, force: true });
  }
});

test("[simulated PG] guarantees cleanup on callback error and reports stop failure without leaking temp dir", async () => {
  // Callback throws -> original error preserved and cluster cleaned up.
  {
    const stub = createStubPgBinDir("pass");
    try {
      const boom = new Error("callback boom");
      await assert.rejects(
        () => withEnv({ PG_BIN_DIR: stub.dir }, () => withInvoiceDatabase("03-fixed-rls", () => {
          throw boom;
        })),
        (err) => err === boom,
      );
      assertClusterCleaned(stub.traceFile);
    } finally {
      rmSync(stub.dir, { recursive: true, force: true });
    }
  }

  // pg_ctl stop fails after callback succeeds -> CLEANUP_ERROR and temp dir still removed.
  {
    const stub = createStubPgBinDir("stop-fail");
    try {
      await assert.rejects(
        () => withEnv({ PG_BIN_DIR: stub.dir }, () => withInvoiceDatabase("03-fixed-rls", ({ read }) => {
          assert.equal(read("visitor").length, 0);
        })),
        (err) => err instanceof InvoiceDatabaseError && err.code === "CLEANUP_ERROR",
      );
      assertClusterCleaned(stub.traceFile);
    } finally {
      rmSync(stub.dir, { recursive: true, force: true });
    }
  }

  // pg_ctl stop fails after callback throws -> primary callback error preserved and temp dir still removed.
  {
    const stub = createStubPgBinDir("stop-fail");
    try {
      const boom = new Error("primary callback error");
      await assert.rejects(
        () => withEnv({ PG_BIN_DIR: stub.dir }, () => withInvoiceDatabase("03-fixed-rls", () => {
          throw boom;
        })),
        (err) => err === boom,
      );
      assertClusterCleaned(stub.traceFile);
    } finally {
      rmSync(stub.dir, { recursive: true, force: true });
    }
  }
});

const realPgBins = findPgBinaries();
test(
  "[real PG] observes exact invoice UUIDs for all 3 actors across all 3 revisions",
  { skip: realPgBins.ok ? false : `Real PostgreSQL unavailable on host: ${realPgBins.reason}` },
  async () => {
    for (const revision of REVISION_IDS) {
      await withInvoiceDatabase(revision, ({ read }) => {
        verifyInvoiceObservations(revision, read);
      });
    }
  },
);
