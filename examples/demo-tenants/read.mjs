#!/usr/bin/env node
// Standalone read-only multi-tenant RLS evidence runner using a disposable local PostgreSQL cluster.
import { writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { findPgBinaries, withDisposablePgCluster } from "../demo-invoices/verify-evidence.mjs";

export const SCHEMA_VERSION = "luregate.demo-tenants.read/v1";

export const ORGS = Object.freeze({
  org_a: "10000000-0000-4000-8000-00000000000a",
  org_b: "20000000-0000-4000-8000-00000000000b",
});

const mkActor = (id, role, sub) =>
  Object.freeze({ id, role, sub, claims: Object.freeze(sub ? { sub, role } : {}) });

export const ACTORS = Object.freeze({
  alice: mkActor("alice", "authenticated", "11111111-1111-4111-8111-111111111111"),
  bob: mkActor("bob", "authenticated", "22222222-2222-4222-8222-222222222222"),
  carol: mkActor("carol", "authenticated", "33333333-3333-4333-8333-333333333333"),
  visitor: mkActor("visitor", "anon", null),
});

export const DOCUMENTS = Object.freeze([
  Object.freeze({ id: "doc_a_admin", org: "org_a", visibility: "admin" }),
  Object.freeze({ id: "doc_a_shared", org: "org_a", visibility: "org" }),
  Object.freeze({ id: "doc_b_admin", org: "org_b", visibility: "admin" }),
  Object.freeze({ id: "doc_b_shared", org: "org_b", visibility: "org" }),
]);

const DOC_IDS = new Set(DOCUMENTS.map((d) => d.id));
const A_ALL = ["doc_a_admin", "doc_a_shared"];
const B_ALL = ["doc_b_admin", "doc_b_shared"];

// Predefined fixture states and independent explicit read expectations (not derived from SQL policies).
export const FIXTURE_STATES = Object.freeze([
  Object.freeze({
    id: "initial",
    memberships: [
      { org: "org_a", actor: "alice", role: "admin" },
      { org: "org_a", actor: "bob", role: "member" },
      { org: "org_b", actor: "carol", role: "admin" },
    ],
    expected: { alice: A_ALL, bob: ["doc_a_shared"], carol: B_ALL, visitor: [] },
  }),
  Object.freeze({
    id: "member_removed",
    memberships: [
      { org: "org_a", actor: "alice", role: "admin" },
      { org: "org_b", actor: "carol", role: "admin" },
    ],
    expected: { alice: A_ALL, bob: [], carol: B_ALL, visitor: [] },
  }),
  Object.freeze({
    id: "member_promoted",
    memberships: [
      { org: "org_a", actor: "alice", role: "admin" },
      { org: "org_a", actor: "bob", role: "admin" },
      { org: "org_b", actor: "carol", role: "admin" },
    ],
    expected: { alice: A_ALL, bob: A_ALL, carol: B_ALL, visitor: [] },
  }),
  Object.freeze({
    id: "admin_demoted",
    memberships: [
      { org: "org_a", actor: "alice", role: "member" },
      { org: "org_a", actor: "bob", role: "admin" },
      { org: "org_b", actor: "carol", role: "admin" },
    ],
    expected: { alice: ["doc_a_shared"], bob: A_ALL, carol: B_ALL, visitor: [] },
  }),
]);

const SCENARIO_POLICIES = Object.freeze({
  clean: `EXISTS (
    SELECT 1 FROM public.memberships m
    WHERE m.org_id = documents.org_id
      AND m.user_id = auth.uid()
      AND (documents.visibility = 'org' OR m.role = 'admin')
  )`,
  "overly-permissive": "true",
  "overly-restrictive": "false",
});

export const SCENARIOS = Object.freeze(Object.keys(SCENARIO_POLICIES));

class EvidenceError extends Error {
  constructor(reason, message) {
    super(message);
    this.reason = reason;
  }
}

function buildSchemaSql(policyUsingSql) {
  return `CREATE SCHEMA auth;
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT nullif((nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub'), '')::uuid;
$$;
CREATE TABLE public.memberships (
  org_id uuid NOT NULL,
  user_id uuid NOT NULL,
  role text NOT NULL CHECK (role IN ('member', 'admin')),
  PRIMARY KEY (org_id, user_id)
);
CREATE TABLE public.documents (
  id text PRIMARY KEY,
  org_id uuid NOT NULL,
  visibility text NOT NULL CHECK (visibility IN ('org', 'admin'))
);
ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
CREATE POLICY memberships_self_read ON public.memberships FOR SELECT TO authenticated USING (user_id = auth.uid());
CREATE POLICY documents_read ON public.documents FOR SELECT TO authenticated USING (${policyUsingSql});
REVOKE ALL ON TABLE public.memberships, public.documents FROM PUBLIC, anon, authenticated;
GRANT USAGE ON SCHEMA public, auth TO anon, authenticated;
GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated;
GRANT SELECT ON TABLE public.memberships, public.documents TO anon, authenticated;
`;
}

function buildFixtureSql(state) {
  const docValues = DOCUMENTS.map((d) => `('${d.id}', '${ORGS[d.org]}'::uuid, '${d.visibility}')`).join(", ");
  const memValues = state.memberships.map((m) => `('${ORGS[m.org]}'::uuid, '${ACTORS[m.actor].sub}'::uuid, '${m.role}')`).join(", ");
  return `INSERT INTO public.documents (id, org_id, visibility) VALUES ${docValues};
INSERT INTO public.memberships (org_id, user_id, role) VALUES ${memValues};
DO $$
BEGIN
  IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relname IN ('documents', 'memberships') AND c.relrowsecurity) <> 2 THEN
    RAISE EXCEPTION 'LG_PREFLIGHT_RLS';
  END IF;
  IF (SELECT count(*) FROM pg_roles
      WHERE rolname IN ('anon', 'authenticated') AND NOT rolsuper AND NOT rolbypassrls) <> 2 THEN
    RAISE EXCEPTION 'LG_PREFLIGHT_ROLES';
  END IF;
  IF has_table_privilege('anon', 'public.documents', 'INSERT,UPDATE,DELETE')
     OR has_table_privilege('authenticated', 'public.documents', 'INSERT,UPDATE,DELETE')
     OR has_table_privilege('anon', 'public.memberships', 'INSERT,UPDATE,DELETE')
     OR has_table_privilege('authenticated', 'public.memberships', 'INSERT,UPDATE,DELETE') THEN
    RAISE EXCEPTION 'LG_PREFLIGHT_GRANTS';
  END IF;
  IF (SELECT count(*) FROM public.documents) <> ${DOCUMENTS.length}
     OR (SELECT count(*) FROM public.memberships) <> ${state.memberships.length} THEN
    RAISE EXCEPTION 'LG_PREFLIGHT_COUNTS';
  END IF;
END;
$$;
`;
}

function buildReadSql(actor) {
  const claimsLiteral = JSON.stringify(actor.claims).replace(/'/g, "''");
  return `BEGIN;
DO $$ BEGIN PERFORM set_config('request.jwt.claims', '${claimsLiteral}', true); END; $$;
SET LOCAL ROLE ${actor.role};
SELECT json_build_object(
  'current_user', current_user,
  'rolsuper', (SELECT rolsuper FROM pg_roles WHERE rolname = current_user),
  'rolbypassrls', (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user),
  'auth_uid', auth.uid()::text,
  'claims', current_setting('request.jwt.claims', true),
  'docs', coalesce((SELECT json_agg(id ORDER BY id) FROM public.documents), '[]'::json)
)::text;
ROLLBACK;
`;
}

export function parseReadResult(stdout, actor) {
  let payload;
  try { payload = JSON.parse(String(stdout ?? "").trim()); }
  catch { throw new EvidenceError("SESSION_VERIFICATION_FAILED", "Unreadable database read envelope."); }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new EvidenceError("SESSION_VERIFICATION_FAILED", "Invalid database read envelope.");
  }
  if (payload.current_user !== actor.role || payload.rolsuper !== false || payload.rolbypassrls !== false) {
    throw new EvidenceError("SESSION_VERIFICATION_FAILED", "Database role check failed.");
  }
  if (payload.auth_uid !== actor.sub || typeof payload.claims !== "string") {
    throw new EvidenceError("SESSION_VERIFICATION_FAILED", "Database identity check failed.");
  }
  let claims;
  try { claims = JSON.parse(payload.claims); }
  catch { throw new EvidenceError("SESSION_VERIFICATION_FAILED", "Invalid JWT claims payload."); }
  const keys = claims && typeof claims === "object" && !Array.isArray(claims) ? Object.keys(claims) : null;
  const claimsOk = actor.sub === null
    ? keys?.length === 0
    : keys?.length === 2 && claims.sub === actor.claims.sub && claims.role === actor.claims.role;
  if (!claimsOk) throw new EvidenceError("SESSION_VERIFICATION_FAILED", "JWT claims did not match expected actor.");
  if (!Array.isArray(payload.docs) || payload.docs.some((id) => typeof id !== "string" || !DOC_IDS.has(id))) {
    throw new EvidenceError("QUERY_FAILED", "Unexpected document identifiers in read output.");
  }
  return [...new Set(payload.docs)].sort();
}

function incomplete(scenario, reason, message) {
  return {
    schema: SCHEMA_VERSION, status: "incomplete", exitCode: 2,
    scenario: SCENARIOS.includes(scenario) ? scenario : "unknown",
    readOnly: true, reason, message,
    summary: { states: 0, checks: 0, passed: 0, failed: 0, extraRows: 0, missingRows: 0 },
    checks: [],
  };
}

function execStep(fn, reason, message) {
  try { return fn(); }
  catch (error) { throw error instanceof EvidenceError ? error : new EvidenceError(reason, message); }
}

export async function runTenantReadEvidence({ scenario = "clean", env = process.env } = {}) {
  if (typeof scenario !== "string" || !Object.hasOwn(SCENARIO_POLICIES, scenario)) {
    return incomplete(scenario, "INVALID_SCENARIO", "Unknown synthetic scenario.");
  }
  const bins = findPgBinaries(env);
  if (!bins.ok) return incomplete(scenario, "PG_BINARIES_MISSING", "Local PostgreSQL binaries are unavailable.");
  try {
    return await withDisposablePgCluster(bins, async ({ work, psql, isInterrupted }) => {
      const schemaFile = join(work, "schema.sql");
      writeFileSync(schemaFile, buildSchemaSql(SCENARIO_POLICIES[scenario]), "utf8");
      const checks = [];
      for (const state of FIXTURE_STATES) {
        if (isInterrupted()) throw new EvidenceError("CLUSTER_UNAVAILABLE", "Verification was interrupted.");
        const db = `tenants_${state.id}`;
        execStep(() => psql("postgres", "-c", `CREATE DATABASE ${db}`), "SCHEMA_SETUP_FAILED", "Failed to create fixture database.");
        execStep(() => psql(db, "-f", schemaFile), "SCHEMA_SETUP_FAILED", "Failed to apply fixture schema.");
        const fixtureFile = join(work, `${state.id}.sql`);
        writeFileSync(fixtureFile, buildFixtureSql(state), "utf8");
        execStep(() => psql(db, "-f", fixtureFile), "FIXTURE_SETUP_FAILED", "Failed to load fixture state or pass preflight.");
        for (const actor of Object.values(ACTORS)) {
          const readFile = join(work, `${state.id}-${actor.id}.sql`);
          writeFileSync(readFile, buildReadSql(actor), "utf8");
          const observed = parseReadResult(execStep(() => psql(db, "-f", readFile), "QUERY_FAILED", "Read query failed."), actor);
          const expected = [...state.expected[actor.id]].sort();
          const extra = observed.filter((id) => !expected.includes(id));
          const missing = expected.filter((id) => !observed.includes(id));
          checks.push({ state: state.id, actor: actor.id, role: actor.role, expected, observed, extra, missing, sessionVerified: true, ok: !extra.length && !missing.length });
        }
      }
      const failed = checks.filter((c) => !c.ok).length;
      return {
        schema: SCHEMA_VERSION, status: failed === 0 ? "pass" : "fail", exitCode: failed === 0 ? 0 : 1,
        scenario, readOnly: true,
        database: { engine: "postgresql-disposable-local", rlsEnabled: true, roleVerified: true },
        summary: {
          states: FIXTURE_STATES.length, checks: checks.length, passed: checks.length - failed, failed,
          extraRows: checks.reduce((s, c) => s + c.extra.length, 0),
          missingRows: checks.reduce((s, c) => s + c.missing.length, 0),
        },
        checks,
      };
    });
  } catch (error) {
    return error instanceof EvidenceError
      ? incomplete(scenario, error.reason, error.message)
      : incomplete(scenario, "CLUSTER_UNAVAILABLE", "Disposable local PostgreSQL cluster could not complete.");
  }
}

function formatSummary(result) {
  if (result.status === "incomplete") return `INCOMPLETE (${result.reason}): ${result.message}`;
  const lines = [`${result.status.toUpperCase()} — ${result.scenario}: ${result.summary.passed}/${result.summary.checks} checks passed`];
  for (const c of result.checks.filter((x) => !x.ok)) {
    lines.push(`  FAIL ${c.state}/${c.actor}: extra=[${c.extra.join(",")}] missing=[${c.missing.join(",")}]`);
  }
  return lines.join("\n");
}

if (process.argv[1] && resolve(process.argv[1]) === import.meta.filename) {
  const args = process.argv.slice(2);
  if (args.includes("--help") || args.includes("-h")) {
    console.log("Usage: node examples/demo-tenants/read.mjs [--json]\nSet PG_BIN_DIR to local PostgreSQL binaries (initdb, pg_ctl, psql).");
  } else if (args.some((arg) => arg !== "--json")) {
    const out = incomplete("clean", "INVALID_ARGS", "Only --json or --help is accepted.");
    console.log(JSON.stringify(out, null, 2));
    process.exitCode = out.exitCode;
  } else {
    const result = await runTenantReadEvidence();
    console.log(args.includes("--json") ? JSON.stringify(result, null, 2) : formatSummary(result));
    process.exitCode = result.exitCode;
  }
}
