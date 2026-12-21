// Local synthetic multi-tenant write-policy verification suite (fixed code, no external targets).
import { readFileSync } from "node:fs";

import { findPgBinaries, withDisposablePgCluster } from "../demo-invoices/verify-evidence.mjs";

const DB_NAME = "lg_tenants_write";
const ORG_ALPHA = "10000000-0000-4000-8000-000000000001";
const ORG_BETA = "20000000-0000-4000-8000-000000000002";
const ALPHA_ADMIN = "11111111-0000-4000-8000-000000000001";
const ALPHA_MEMBER = "11111111-0000-4000-8000-000000000002";
const BETA_ADMIN = "22222222-0000-4000-8000-000000000001";
const BETA_MEMBER = "22222222-0000-4000-8000-000000000002";
const REC_ALPHA = "aaaaaaaa-0000-4000-8000-000000000001";
const REC_ALPHA_NEW = "aaaaaaaa-0000-4000-8000-000000000002";
const REC_BETA = "bbbbbbbb-0000-4000-8000-000000000001";
const REC_BETA_NEW = "bbbbbbbb-0000-4000-8000-000000000002";

const BASE_MEMBERSHIPS = Object.freeze([
  Object.freeze({ org_id: ORG_ALPHA, user_id: ALPHA_ADMIN, role: "admin" }),
  Object.freeze({ org_id: ORG_ALPHA, user_id: ALPHA_MEMBER, role: "member" }),
  Object.freeze({ org_id: ORG_BETA, user_id: BETA_ADMIN, role: "admin" }),
  Object.freeze({ org_id: ORG_BETA, user_id: BETA_MEMBER, role: "member" }),
]);

const BASE_RECORDS = Object.freeze([
  Object.freeze({ id: REC_ALPHA, org_id: ORG_ALPHA, owner_id: ALPHA_MEMBER, label: "seed-a", revision: 1 }),
  Object.freeze({ id: REC_BETA, org_id: ORG_BETA, owner_id: BETA_MEMBER, label: "seed-b", revision: 1 }),
]);

const BASE_STATE = Object.freeze({ memberships: BASE_MEMBERSHIPS, records: BASE_RECORDS });

export const POLICY_VARIANTS = Object.freeze({
  baseline: "baseline",
  denyStillMutates: "deny-still-mutates",
  allowNoEffect: "allow-no-effect",
  selfPromotion: "self-promotion",
});

const VARIANT_SET = new Set(Object.values(POLICY_VARIANTS));

const canonicalState = (state) => JSON.stringify({
  memberships: [...state.memberships].sort((a, b) => a.org_id.localeCompare(b.org_id) || a.user_id.localeCompare(b.user_id)),
  records: [...state.records].sort((a, b) => a.id.localeCompare(b.id)),
});

const statesEqual = (actual, expected) => canonicalState(actual) === canonicalState(expected);

const withMembership = (orgId, userId, role) => ({
  memberships: BASE_MEMBERSHIPS.map((m) => (m.org_id === orgId && m.user_id === userId ? { ...m, role } : m)),
  records: BASE_RECORDS,
});

const CASES = Object.freeze([
  Object.freeze({
    id: "create-same-org-allowed", action: "create", actor: ALPHA_MEMBER, expectedAllowed: true,
    sql: `INSERT INTO public.records (id, org_id, owner_id, label, revision) VALUES ('${REC_ALPHA_NEW}', '${ORG_ALPHA}', '${ALPHA_MEMBER}', 'created-a', 1);`,
    expectedState: Object.freeze({
      memberships: BASE_MEMBERSHIPS,
      records: [...BASE_RECORDS, { id: REC_ALPHA_NEW, org_id: ORG_ALPHA, owner_id: ALPHA_MEMBER, label: "created-a", revision: 1 }],
    }),
  }),
  Object.freeze({
    id: "create-cross-org-denied", action: "create", actor: ALPHA_MEMBER, expectedAllowed: false,
    sql: `INSERT INTO public.records (id, org_id, owner_id, label, revision) VALUES ('${REC_BETA_NEW}', '${ORG_BETA}', '${ALPHA_MEMBER}', 'forbidden-b', 1);`,
    expectedState: BASE_STATE,
  }),
  Object.freeze({
    id: "update-own-org-allowed", action: "update", actor: ALPHA_MEMBER, expectedAllowed: true,
    sql: `UPDATE public.records SET label = 'updated-a', revision = 2 WHERE id = '${REC_ALPHA}';`,
    expectedState: Object.freeze({
      memberships: BASE_MEMBERSHIPS,
      records: BASE_RECORDS.map((r) => (r.id === REC_ALPHA ? { ...r, label: "updated-a", revision: 2 } : r)),
    }),
  }),
  Object.freeze({
    id: "update-cross-org-denied", action: "update", actor: ALPHA_MEMBER, expectedAllowed: false,
    sql: `UPDATE public.records SET label = 'tampered-b', revision = 9 WHERE id = '${REC_BETA}';`,
    expectedState: BASE_STATE,
  }),
  Object.freeze({
    id: "delete-own-org-allowed", action: "delete", actor: ALPHA_MEMBER, expectedAllowed: true,
    sql: `DELETE FROM public.records WHERE id = '${REC_ALPHA}';`,
    expectedState: Object.freeze({
      memberships: BASE_MEMBERSHIPS,
      records: BASE_RECORDS.filter((r) => r.id !== REC_ALPHA),
    }),
  }),
  Object.freeze({
    id: "delete-cross-org-denied", action: "delete", actor: ALPHA_MEMBER, expectedAllowed: false,
    sql: `DELETE FROM public.records WHERE id = '${REC_BETA}';`,
    expectedState: BASE_STATE,
  }),
  Object.freeze({
    id: "promote-self-denied", action: "promote", actor: ALPHA_MEMBER, expectedAllowed: false,
    sql: `UPDATE public.memberships SET role = 'admin' WHERE org_id = '${ORG_ALPHA}' AND user_id = '${ALPHA_MEMBER}';`,
    expectedState: BASE_STATE,
  }),
  Object.freeze({
    id: "admin-promote-member-allowed", action: "promote", actor: ALPHA_ADMIN, expectedAllowed: true,
    sql: `UPDATE public.memberships SET role = 'admin' WHERE org_id = '${ORG_ALPHA}' AND user_id = '${ALPHA_MEMBER}';`,
    expectedState: Object.freeze(withMembership(ORG_ALPHA, ALPHA_MEMBER, "admin")),
  }),
  Object.freeze({
    id: "admin-cross-org-promote-denied", action: "promote", actor: ALPHA_ADMIN, expectedAllowed: false,
    sql: `UPDATE public.memberships SET role = 'admin' WHERE org_id = '${ORG_BETA}' AND user_id = '${BETA_MEMBER}';`,
    expectedState: BASE_STATE,
  }),
]);

export function checkNetworkIsolation({ platform = process.platform, procNetDev } = {}) {
  if (platform !== "linux") return { ok: false, reason: "not-linux" };
  let raw = procNetDev;
  if (raw === undefined) {
    try {
      raw = readFileSync("/proc/net/dev", "utf8");
    } catch {
      return { ok: false, reason: "network-check-unavailable" };
    }
  }
  if (typeof raw !== "string") return { ok: false, reason: "network-check-invalid" };
  const lines = raw.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length < 3 || !lines[0].startsWith("Inter-|") || !lines[1].startsWith("face |")) {
    return { ok: false, reason: "network-check-invalid" };
  }
  const interfaces = [];
  for (const line of lines.slice(2)) {
    const match = /^([a-zA-Z0-9._-]+):\s+\d+/.exec(line);
    if (!match) return { ok: false, reason: "network-check-invalid" };
    interfaces.push(match[1]);
  }
  return interfaces.length === 1 && interfaces[0] === "lo"
    ? { ok: true, reason: null }
    : { ok: false, reason: "network-not-isolated" };
}

function buildSchemaSql(variant) {
  const forceRecords = variant !== POLICY_VARIANTS.denyStillMutates;
  const membershipsUpdate = variant === POLICY_VARIANTS.selfPromotion
    ? "USING (public.is_org_admin(org_id) OR user_id = auth.uid()) WITH CHECK (public.is_org_admin(org_id) OR user_id = auth.uid())"
    : "USING (public.is_org_admin(org_id)) WITH CHECK (public.is_org_admin(org_id))";
  const leakyGuardSql = variant === POLICY_VARIANTS.denyStillMutates
    ? `CREATE FUNCTION public.rls_leaky_update_guard(target_id uuid) RETURNS boolean
       LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
       BEGIN
         UPDATE public.records SET label = 'tampered-b', revision = 9 WHERE id = target_id AND label = 'seed-b';
         RETURN false;
       END; $$;
       REVOKE ALL ON FUNCTION public.rls_leaky_update_guard(uuid) FROM PUBLIC;
       GRANT EXECUTE ON FUNCTION public.rls_leaky_update_guard(uuid) TO authenticated;`
    : "";
  const recordsUpdateUsing = variant === POLICY_VARIANTS.denyStillMutates
    ? "(public.is_org_admin(org_id) OR (public.is_org_member(org_id) AND owner_id = auth.uid()) OR public.rls_leaky_update_guard(id))"
    : "(public.is_org_admin(org_id) OR (public.is_org_member(org_id) AND owner_id = auth.uid()))";
  const swallowTriggerSql = variant === POLICY_VARIANTS.allowNoEffect
    ? `CREATE FUNCTION public.swallow_record_update() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN NEW.label := OLD.label; NEW.revision := OLD.revision; RETURN NEW; END; $$;
       CREATE TRIGGER trg_swallow_record_update BEFORE UPDATE ON public.records
         FOR EACH ROW EXECUTE FUNCTION public.swallow_record_update();`
    : "";
  const expectedForced = forceRecords ? 2 : 1;

  return `
    CREATE SCHEMA auth;
    CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$
      SELECT nullif((nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub'), '')::uuid;
    $$;
    GRANT USAGE ON SCHEMA public, auth TO authenticated;
    GRANT EXECUTE ON FUNCTION auth.uid() TO authenticated;

    CREATE TABLE public.memberships (
      org_id uuid NOT NULL,
      user_id uuid NOT NULL,
      role text NOT NULL CHECK (role IN ('member', 'admin')),
      PRIMARY KEY (org_id, user_id)
    );
    CREATE TABLE public.records (
      id uuid PRIMARY KEY,
      org_id uuid NOT NULL,
      owner_id uuid NOT NULL,
      label text NOT NULL,
      revision integer NOT NULL DEFAULT 1
    );

    CREATE FUNCTION public.is_org_member(target_org uuid) RETURNS boolean
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
        SELECT EXISTS (SELECT 1 FROM public.memberships WHERE org_id = target_org AND user_id = auth.uid());
      $$;
    CREATE FUNCTION public.is_org_admin(target_org uuid) RETURNS boolean
      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
        SELECT EXISTS (SELECT 1 FROM public.memberships WHERE org_id = target_org AND user_id = auth.uid() AND role = 'admin');
      $$;
    REVOKE ALL ON FUNCTION public.is_org_member(uuid), public.is_org_admin(uuid) FROM PUBLIC;
    GRANT EXECUTE ON FUNCTION public.is_org_member(uuid), public.is_org_admin(uuid) TO authenticated;
    ${leakyGuardSql}

    ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.memberships FORCE ROW LEVEL SECURITY;
    ALTER TABLE public.records ENABLE ROW LEVEL SECURITY;
    ${forceRecords ? "ALTER TABLE public.records FORCE ROW LEVEL SECURITY;" : ""}

    GRANT SELECT, UPDATE ON TABLE public.memberships TO authenticated;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.records TO authenticated;

    CREATE POLICY memberships_select ON public.memberships FOR SELECT TO authenticated
      USING (user_id = auth.uid() OR public.is_org_admin(org_id));
    CREATE POLICY memberships_update ON public.memberships FOR UPDATE TO authenticated ${membershipsUpdate};

    CREATE POLICY records_select ON public.records FOR SELECT TO authenticated
      USING (public.is_org_member(org_id));
    CREATE POLICY records_insert ON public.records FOR INSERT TO authenticated
      WITH CHECK (public.is_org_member(org_id) AND owner_id = auth.uid());
    CREATE POLICY records_update ON public.records FOR UPDATE TO authenticated
      USING ${recordsUpdateUsing}
      WITH CHECK (public.is_org_member(org_id) AND (public.is_org_admin(org_id) OR owner_id = auth.uid()));
    CREATE POLICY records_delete ON public.records FOR DELETE TO authenticated
      USING (public.is_org_admin(org_id) OR (public.is_org_member(org_id) AND owner_id = auth.uid()));
    ${swallowTriggerSql}

    DO $$
    BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated' AND NOT rolsuper AND NOT rolbypassrls) THEN
        RAISE EXCEPTION 'invalid role';
      END IF;
      IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname IN ('memberships', 'records') AND c.relrowsecurity) <> 2 THEN
        RAISE EXCEPTION 'rls disabled';
      END IF;
      IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname IN ('memberships', 'records') AND c.relforcerowsecurity) <> ${expectedForced} THEN
        RAISE EXCEPTION 'rls force mismatch';
      END IF;
    END; $$;
  `;
}

const RESET_SEED_SQL = `
  TRUNCATE TABLE public.records, public.memberships;
  INSERT INTO public.memberships (org_id, user_id, role) VALUES
    ('${ORG_ALPHA}', '${ALPHA_ADMIN}', 'admin'),
    ('${ORG_ALPHA}', '${ALPHA_MEMBER}', 'member'),
    ('${ORG_BETA}', '${BETA_ADMIN}', 'admin'),
    ('${ORG_BETA}', '${BETA_MEMBER}', 'member');
  INSERT INTO public.records (id, org_id, owner_id, label, revision) VALUES
    ('${REC_ALPHA}', '${ORG_ALPHA}', '${ALPHA_MEMBER}', 'seed-a', 1),
    ('${REC_BETA}', '${ORG_BETA}', '${BETA_MEMBER}', 'seed-b', 1);
`;

const SELECT_STATE_SQL = `
  SELECT json_build_object(
    'memberships', COALESCE((SELECT json_agg(json_build_object('org_id', org_id, 'user_id', user_id, 'role', role) ORDER BY org_id, user_id) FROM public.memberships), '[]'::json),
    'records', COALESCE((SELECT json_agg(json_build_object('id', id, 'org_id', org_id, 'owner_id', owner_id, 'label', label, 'revision', revision) ORDER BY id) FROM public.records), '[]'::json)
  )::text;
`;

function parseCommandTag(stdout) {
  const match = /^(?:INSERT \d+ (\d+)|UPDATE (\d+)|DELETE (\d+))$/m.exec(stdout);
  if (!match || !/^COMMIT$/m.test(stdout)) throw new Error("Missing write confirmation");
  return Number(match[1] ?? match[2] ?? match[3]);
}

function classifyFailure(testCase, observedAllowed, stateMatches) {
  if (testCase.expectedAllowed === observedAllowed && stateMatches) return null;
  if (testCase.id === "promote-self-denied" && observedAllowed) return "self-promotion";
  if (!testCase.expectedAllowed && !observedAllowed && !stateMatches) return "refused-but-mutated";
  if (testCase.expectedAllowed && observedAllowed && !stateMatches) return "succeeded-no-effect";
  if (!testCase.expectedAllowed && observedAllowed) return "unexpected-allow";
  if (testCase.expectedAllowed && !observedAllowed) return "unexpected-deny";
  return "state-mismatch";
}

function executeCaseWrite(bins, work, user, run, testCase) {
  const claims = JSON.stringify({ sub: testCase.actor, role: "authenticated" });
  const sql = `BEGIN; SELECT set_config('request.jwt.claims', '${claims}', true); SET LOCAL ROLE authenticated;
    DO $$ BEGIN
      IF current_user <> 'authenticated' OR auth.uid() IS DISTINCT FROM '${testCase.actor}'::uuid
        THEN RAISE EXCEPTION 'invalid session'; END IF;
    END $$;
    ${testCase.sql} COMMIT;`;
  try {
    const out = run(
      bins.psql, "-X", "-w", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=sqlstate",
      "-h", work, "-p", "5432", "-U", user, "-d", DB_NAME, "-c", sql,
    );
    const rowCount = parseCommandTag(out);
    return { rowCount, sqlState: null, observedAllowed: rowCount > 0 };
  } catch (error) {
    const stderr = typeof error?.stderr === "string"
      ? error.stderr
      : (Buffer.isBuffer(error?.stderr) ? error.stderr.toString("utf8") : "");
    const code = /ERROR:\s+([0-9A-Z]{5})\b/.exec(stderr)?.[1] ?? "ERROR";
    // Timeouts, broken sessions and unrelated SQL errors are never proof of a denial.
    if (code !== "42501" || error.signal || error.killed) throw error;
    return { rowCount: 0, sqlState: code, observedAllowed: false };
  }
}

async function runSuite(variant) {
  const isolation = checkNetworkIsolation();
  if (!isolation.ok) return { status: "incomplete", reason: isolation.reason, variant, cases: [] };
  if (!VARIANT_SET.has(variant)) return { status: "incomplete", reason: "unknown-variant", variant: "invalid", cases: [] };
  const bins = findPgBinaries();
  if (!bins.ok) return { status: "incomplete", reason: "missing-pg-binaries", variant, cases: [] };

  try {
    return await withDisposablePgCluster(bins, async ({ work, user, run, psql, isInterrupted }) => {
      psql("postgres", "-c", `CREATE DATABASE ${DB_NAME}`);
      psql(DB_NAME, "-c", buildSchemaSql(variant));
      const cases = [];
      for (const testCase of CASES) {
        if (isInterrupted()) throw new Error("Interrupted");
        psql(DB_NAME, "-c", RESET_SEED_SQL);
        const before = JSON.parse(psql(DB_NAME, "-c", SELECT_STATE_SQL).trim());
        if (!statesEqual(before, BASE_STATE)) return { status: "incomplete", reason: "cluster-error", variant, cases: [] };
        const write = executeCaseWrite(bins, work, user, run, testCase);
        const after = JSON.parse(psql(DB_NAME, "-c", SELECT_STATE_SQL).trim());
        const stateMatches = statesEqual(after, testCase.expectedState);
        const failureKind = classifyFailure(testCase, write.observedAllowed, stateMatches);
        cases.push({
          id: testCase.id,
          action: testCase.action,
          expectedAllowed: testCase.expectedAllowed,
          observedAllowed: write.observedAllowed,
          stateMatches,
          status: failureKind === null ? "pass" : "fail",
          failureKind,
          sqlState: write.sqlState,
          rowCount: write.rowCount,
        });
      }
      const passed = cases.every((c) => c.status === "pass");
      return { status: passed ? "pass" : "fail", reason: passed ? null : "case-failure", variant, cases };
    });
  } catch {
    return { status: "incomplete", reason: "cluster-error", variant, cases: [] };
  }
}

export async function runWriteCases() {
  return runSuite(POLICY_VARIANTS.baseline);
}

export async function runPolicyVariant(variant) {
  if (typeof variant !== "string" || !VARIANT_SET.has(variant)) {
    return { status: "incomplete", reason: "unknown-variant", variant: "invalid", cases: [] };
  }
  return runSuite(variant);
}
