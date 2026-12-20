#!/usr/bin/env node
// Compare the three bundled migrations against real SELECTs in a disposable local cluster.
import { execFileSync, spawnSync } from "node:child_process";
import {
  appendFileSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { setImmediate } from "node:timers/promises";

const demo = import.meta.dirname;
const cli = resolve(demo, "../../packages/cli/dist/bin.js");
export const DEMO_DIR = demo;
export const revisionDir = (id) => join(demo, "revisions", id);
const user = "luregate_test";

export function listRevisionMigrations(id) {
  const migrationsDir = join(revisionDir(id), "supabase/migrations");
  if (!existsSync(migrationsDir)) return [];
  return readdirSync(migrationsDir)
    .filter((f) => /\.sql$/i.test(f))
    .sort((a, b) => a.localeCompare(b))
    .map((file) => join(migrationsDir, file));
}

export async function withDisposablePgCluster(bins, callback) {
  const env = buildIsolatedPgEnv();
  // Keep the socket path short and avoid quoting user paths in postgresql.conf.
  const base = tmpdir();
  const work = mkdtempSync(join(/^\/[a-zA-Z0-9._/-]{0,65}$/.test(base) ? base : "/tmp", "lg-pg-"));
  const data = join(work, "pgdata");
  const log = join(work, "pg.log");
  function run(bin, ...args) {
    return execFileSync(bin, args, { env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 45_000 });
  }
  function psql(db, ...args) {
    return run(bins.psql, "-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1",
      "-h", work, "-p", "5432", "-U", user, "-d", db, ...args);
  }

  let started = false;
  let interrupted = false;
  let hasPrimaryError = false;
  const interrupt = () => { interrupted = true; };
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", interrupt);
  try {
    run(bins.initdb, "-D", data, "-U", user, "--auth-local=trust", "--auth-host=reject", "--encoding=UTF8", "--locale=C", "--no-sync");
    appendFileSync(join(data, "postgresql.conf"), [
      "", "listen_addresses = ''", `unix_socket_directories = '${work}'`, "port = 5432", "",
    ].join("\n"));
    run(bins.pgCtl, "-D", data, "-l", log, "-w", "-t", "30", "start");
    started = true;
    psql("postgres", "-c", "CREATE ROLE anon NOLOGIN NOINHERIT", "-c", "CREATE ROLE authenticated NOLOGIN NOINHERIT");
    return await callback({ work, data, log, user, env, bins, run, psql, isInterrupted: () => interrupted });
  } catch (error) {
    hasPrimaryError = true;
    throw error;
  } finally {
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", interrupt);
    let stopError;
    if (started || existsSync(join(data, "postmaster.pid"))) {
      try {
        run(bins.pgCtl, "-D", data, "-m", "fast", "-w", "-t", "15", "stop");
      } catch (error) {
        stopError = error;
      }
    }
    rmSync(work, { recursive: true, force: true });
    if (!hasPrimaryError && stopError) {
      throw stopError;
    }
  }
}

export const ASSERTION_DESCRIPTIONS = [
  "Alice can read her own row in public.invoices",
  "Alice cannot read Bob's row in public.invoices",
  "Bob can read his own row in public.invoices",
  "Bob cannot read Alice's row in public.invoices",
  "Anonymous visitor cannot read Alice's row",
  "Anonymous visitor cannot read Bob's row",
];

export const EXPECTED_REVISIONS = [
  {
    id: "01-broken-rls", dbName: "rev_01_broken", scenario: "Any signed-in user can read both invoices",
    staticExpected: { exitCode: 1, rlsRuleId: "RLS-02", secretsRuleId: "SEC-01" },
    pgTapExpectedOk: [true, false, true, false, true, true],
  },
  {
    id: "02-deny-all-rls", dbName: "rev_02_deny_all", scenario: "Even owners lose access",
    staticExpected: { exitCode: 1, rlsRuleId: "RLS-03", secretsRuleId: "SEC-OK" },
    pgTapExpectedOk: [false, true, false, true, true, true],
  },
  {
    id: "03-fixed-rls", dbName: "rev_03_fixed", scenario: "Only the owner can read each invoice",
    staticExpected: { exitCode: 0, rlsRuleId: "RLS-OK", secretsRuleId: "SEC-OK" },
    pgTapExpectedOk: [true, true, true, true, true, true],
  },
];

export function buildIsolatedPgEnv(baseEnv = process.env) {
  const clean = {};
  for (const [key, value] of Object.entries(baseEnv)) {
    if (value === undefined) continue;
    if (/^PG/i.test(key) || key === "DATABASE_URL" || key === "LC_ALL") continue;
    clean[key] = value;
  }
  clean.NO_COLOR = "1";
  clean.LC_MESSAGES = "C";
  return clean;
}

export function findPgBinaries(env = process.env) {
  const dirs = env.PG_BIN_DIR ? [resolve(env.PG_BIN_DIR)] : (env.PATH ?? "").split(delimiter).filter(Boolean);
  if (!env.PG_BIN_DIR && existsSync("/usr/lib/postgresql")) {
    const versions = readdirSync("/usr/lib/postgresql").filter((v) => /^\d+$/.test(v));
    dirs.push(...versions.sort((a, b) => Number(b) - Number(a)).map((v) => join("/usr/lib/postgresql", v, "bin")));
  }
  // Prefer one installation so pg_ctl and initdb agree on the data directory format.
  for (const dir of dirs) {
    const paths = ["initdb", "pg_ctl", "psql"].map((name) => resolve(dir, name));
    if (paths.every((path) => {
      const file = statSync(path, { throwIfNoEntry: false });
      return file?.isFile() && (file.mode & 0o111);
    })) return { ok: true, initdb: paths[0], pgCtl: paths[1], psql: paths[2] };
  }
  return { ok: false, reason: "Missing PostgreSQL binaries. Set PG_BIN_DIR to the directory containing initdb, pg_ctl and psql." };
}

export function runStaticCheck(id) {
  const run = spawnSync(process.execPath, [cli, "check", revisionDir(id), "--json"], {
    encoding: "utf8", env: buildIsolatedPgEnv(), timeout: 30_000,
  });
  if (run.error) throw run.error;
  if (!run.stdout) throw new Error(run.stderr || "Gate returned no report.");
  return { exitCode: run.status, report: JSON.parse(run.stdout) };
}

export function verifyStaticReport(report, exitCode, expected) {
  const errors = [];
  if (exitCode !== expected.exitCode || report.overallStatus !== (expected.exitCode ? "fail" : "pass")) {
    errors.push(`Unexpected Gate verdict ${report.overallStatus} (exit ${exitCode})`);
  }
  const findings = report.findings ?? [];
  if (findings.length !== 2) errors.push(`Expected two findings, got ${findings.length}`);
  function check(kind, ruleId) {
    const finding = findings.find((f) => f.evidenceKind === kind);
    const status = ruleId.endsWith("-OK") ? "pass" : "fail";
    if (finding?.ruleId !== ruleId || finding.status !== status) errors.push(`Expected ${kind} ${ruleId} (${status})`);
    return finding;
  }
  const rlsFinding = check("static-sql", expected.rlsRuleId);
  const secretsFinding = check("secret-scan", expected.secretsRuleId);
  const live = report.coverage?.filter((c) => c.kind === "live-database") ?? [];
  if (live.length !== 1 || live[0].status !== "not-run") errors.push("Gate must report live database tests as not run.");
  return { ok: !errors.length, errors, exitCode, rlsFinding, secretsFinding };
}

export async function loadGeneratedPgTapForRevision(id) {
  const { generatePgTapSql } = await import("../../packages/core/dist/index.js");
  const config = JSON.parse(readFileSync(join(revisionDir(id), "luregate.config.json"), "utf8"));
  if (config.privateTables?.length !== 1) throw new Error(`Expected one table in ${id}`);
  const [rule] = config.privateTables;
  return { rule, sql: generatePgTapSql(rule) };
}

// psql exits successfully for failed assertions. Validate the specific six-test TAP stream,
// including the row counts for expected failures, so a different failure cannot stand in for one.
export function verifyPgTapOutput(stdout, expectedOk) {
  const errors = [];
  const assertions = [];
  const summaries = [];
  let plans = 0;
  for (const line of stdout.split(/\r?\n/).map((s) => s.trim())) {
    if (!line || line.startsWith("{")) continue; // set_config returns the fixture claims.
    if (line === "1..6") {
      plans++;
      if (assertions.length) errors.push("Late TAP plan");
      continue;
    }
    const match = /^(ok|not ok) (\d+) - (.+)$/.exec(line);
    if (match) {
      const index = assertions.length;
      const number = Number(match[2]);
      const ok = match[1] === "ok";
      const description = match[3];
      assertions.push({ number, ok, description });
      if (number !== index + 1 || description !== ASSERTION_DESCRIPTIONS[index] || ok !== expectedOk[index]) {
        errors.push(`Unexpected assertion at position ${index + 1}: ${line}`);
      }
    } else if (line.startsWith("# Looks like")) {
      summaries.push(line);
    } else if (line.startsWith("#")) {
      const counts = /^#\s+(have|want):\s+\(([01])\)$/.exec(line);
      if (counts && assertions.length) assertions.at(-1)[counts[1]] = Number(counts[2]);
    } else {
      errors.push(`Unexpected TAP output: ${line}`);
    }
  }
  if (plans !== 1 || assertions.length !== 6) errors.push("Expected one 1..6 plan and six assertions.");
  const failures = assertions.filter((a) => !a.ok);
  for (const { number, have, want } of failures) {
    const owner = number === 1 || number === 3;
    if (want !== Number(owner) || have !== Number(!owner)) errors.push(`Unexpected row counts for #${number}`);
  }
  const count = failures.length;
  const summary = count ? `# Looks like you failed ${count} test${count === 1 ? "" : "s"} of 6` : "";
  if (summaries.length !== Number(count > 0) || summaries.join("") !== summary) errors.push("Unexpected pgTAP finish() summary.");
  return { ok: !errors.length, errors, assertions, passedCount: assertions.length - count, failedCount: count };
}

function compareRevision(revision, generated, work, psql) {
  const { id, dbName, scenario, staticExpected, pgTapExpectedOk } = revision;
  const { report, exitCode } = runStaticCheck(id);
  const gate = verifyStaticReport(report, exitCode, staticExpected);

  psql("postgres", "-c", `CREATE DATABASE ${dbName}`);
  const migrationPaths = listRevisionMigrations(id);
  if (!migrationPaths.length) throw new Error(`No migrations in ${id}`);
  psql(dbName, "-f", join(demo, "evidence/bootstrap.sql"));
  for (const file of migrationPaths) psql(dbName, "-f", file);
  psql(dbName, "-f", join(demo, "supabase/seed.sql"));
  psql(dbName, "-f", join(demo, "evidence/preflight.sql"));
  const path = join(work, `${id}.rls.sql`);
  writeFileSync(path, generated.sql);
  const pgTap = verifyPgTapOutput(psql(dbName, "-f", path), pgTapExpectedOk);
  return { id, scenario, static: gate, pgTap };
}

async function runComparison() {
  if (!existsSync(cli)) throw new Error("Run npm run build first.");
  const bins = findPgBinaries();
  if (!bins.ok) throw new Error(bins.reason);
  const sql = await Promise.all(EXPECTED_REVISIONS.map((rev) => loadGeneratedPgTapForRevision(rev.id)));
  return withDisposablePgCluster(bins, async ({ work, psql, isInterrupted }) => {
    const results = [];
    for (const [i, revision] of EXPECTED_REVISIONS.entries()) {
      // Give Node a chance to deliver signals between synchronous subprocesses.
      await setImmediate();
      if (isInterrupted()) throw new Error("Invoice comparison interrupted.");
      results.push(compareRevision(revision, sql[i], work, psql));
    }
    return { ok: results.every((r) => r.static.ok && r.pgTap.ok), results };
  });
}

function printSummary({ ok, results }) {
  for (const { id, scenario, static: gate, pgTap } of results) {
    console.log(`${id} — ${scenario}`);
    console.log(`  Static Gate    ${gate.rlsFinding?.ruleId ?? "?"}, ${gate.secretsFinding?.ruleId ?? "?"} (exit ${gate.exitCode})`);
    console.log(`  Live pgTAP     ${pgTap.passedCount}/6 passed`);
    for (const a of pgTap.assertions.filter((a) => !a.ok)) {
      console.log(`    Failed #${a.number} — ${a.description} (got ${a.have}, expected ${a.want})`);
    }
    for (const error of [...gate.errors, ...pgTap.errors]) console.log(`    ${error}`);
  }
  console.log(ok ? "VERIFIED — All three Gate verdicts and 18 database assertions matched expectations." : "MISMATCH — Unexpected evidence.");
}

if (process.argv[1] && resolve(process.argv[1]) === import.meta.filename) {
  const args = process.argv.slice(2);
  if (args.some((arg) => !["--json", "--help", "-h"].includes(arg))) {
    console.error("Expected --json or --help.");
    process.exitCode = 2;
  } else if (args.includes("--help") || args.includes("-h")) {
    console.log("Usage: node examples/demo-invoices/verify-evidence.mjs [--json]\nSet PG_BIN_DIR to the directory containing initdb, pg_ctl and psql.");
  } else {
    try {
      const outcome = await runComparison();
      if (args.includes("--json")) console.log(JSON.stringify(outcome, null, 2));
      else printSummary(outcome);
      process.exitCode = outcome.ok ? 0 : 1;
    } catch (error) {
      console.error(error.message);
      process.exitCode = 2;
    }
  }
}
