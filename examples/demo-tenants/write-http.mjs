// Disposable loopback HTTP write-boundary verification suite on local PostgreSQL.
// Uses fixed synthetic two-org fixtures and refuses any non-loopback target host/URL.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";
import { resolve } from "node:path";

import { findPgBinaries, withDisposablePgCluster } from "../demo-invoices/verify-evidence.mjs";

const DB_NAME = "lg_tenants_write_http";
const SESSION_HEADER = "x-luregate-session";

const ORG_ALPHA = "10000000-0000-4000-8000-000000000001";
const ORG_BETA = "20000000-0000-4000-8000-000000000002";

const ALPHA_ADMIN = "11111111-0000-4000-8000-000000000001";
const ALPHA_MEMBER = "11111111-0000-4000-8000-000000000002";
const BETA_ADMIN = "22222222-0000-4000-8000-000000000001";
const BETA_MEMBER = "22222222-0000-4000-8000-000000000002";

const MEM_ALPHA_ADMIN = "c1000000-0000-4000-8000-000000000001";
const MEM_ALPHA_MEMBER = "c1000000-0000-4000-8000-000000000002";
const MEM_BETA_ADMIN = "c2000000-0000-4000-8000-000000000001";
const MEM_BETA_MEMBER = "c2000000-0000-4000-8000-000000000002";

const PROJ_ALPHA = "aaaaaaaa-0000-4000-8000-000000000001";
const PROJ_ALPHA_NEW = "aaaaaaaa-0000-4000-8000-000000000002";
const PROJ_BETA = "bbbbbbbb-0000-4000-8000-000000000001";
const PROJ_BETA_NEW = "bbbbbbbb-0000-4000-8000-000000000002";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PROJECT_NAME_RE = /^[a-z0-9][a-z0-9 _-]{0,63}$/i;
const ALLOWED_ROLES = new Set(["member", "admin"]);
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const MAX_REQUEST_BYTES = 16 * 1024;
const MAX_RESPONSE_BYTES = 64 * 1024;
const REQUEST_TIMEOUT_MS = 5_000;

const BASE_MEMBERSHIPS = Object.freeze([
  Object.freeze({ id: MEM_ALPHA_ADMIN, org_id: ORG_ALPHA, user_id: ALPHA_ADMIN, role: "admin" }),
  Object.freeze({ id: MEM_ALPHA_MEMBER, org_id: ORG_ALPHA, user_id: ALPHA_MEMBER, role: "member" }),
  Object.freeze({ id: MEM_BETA_ADMIN, org_id: ORG_BETA, user_id: BETA_ADMIN, role: "admin" }),
  Object.freeze({ id: MEM_BETA_MEMBER, org_id: ORG_BETA, user_id: BETA_MEMBER, role: "member" }),
]);

const BASE_PROJECTS = Object.freeze([
  Object.freeze({
    id: PROJ_ALPHA,
    org_id: ORG_ALPHA,
    owner_id: ALPHA_MEMBER,
    name: "seed-project-a",
    revision: 1,
  }),
  Object.freeze({
    id: PROJ_BETA,
    org_id: ORG_BETA,
    owner_id: BETA_MEMBER,
    name: "seed-project-b",
    revision: 1,
  }),
]);

const BASE_STATE = Object.freeze({
  memberships: BASE_MEMBERSHIPS,
  projects: BASE_PROJECTS,
});

const SYNTHETIC_ACTORS = Object.freeze({
  "alpha-admin": Object.freeze({ id: "alpha-admin", userId: ALPHA_ADMIN, orgId: ORG_ALPHA, role: "admin" }),
  "alpha-member": Object.freeze({ id: "alpha-member", userId: ALPHA_MEMBER, orgId: ORG_ALPHA, role: "member" }),
  "beta-admin": Object.freeze({ id: "beta-admin", userId: BETA_ADMIN, orgId: ORG_BETA, role: "admin" }),
  "beta-member": Object.freeze({ id: "beta-member", userId: BETA_MEMBER, orgId: ORG_BETA, role: "member" }),
});

export const HTTP_WRITE_VARIANTS = Object.freeze({
  correct: "correct",
  rejectStillMutates: "reject-still-mutates",
  allowNoopUpdate: "allow-noop-update",
  selfPromoteAdmin: "self-promote-admin",
});

const VARIANT_SET = new Set(Object.values(HTTP_WRITE_VARIANTS));

export class TenantHttpWriteError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "TenantHttpWriteError";
    this.code = code;
  }
}

export function hasRealPgBinaries(env = process.env) {
  return findPgBinaries(env).ok;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function extractRawAuthorityHost(authority) {
  if (!authority || /[\s@\\]/.test(authority)) return null;
  if (authority.startsWith("[")) {
    const end = authority.indexOf("]");
    if (end === -1) return null;
    const rest = authority.slice(end + 1);
    if (rest && !/^:\d{1,5}$/.test(rest)) return null;
    return authority.slice(0, end + 1);
  }
  const colon = authority.indexOf(":");
  if (colon === -1) return authority;
  if (authority.indexOf(":", colon + 1) !== -1) return null;
  const portPart = authority.slice(colon + 1);
  if (!/^\d{1,5}$/.test(portPart)) return null;
  return authority.slice(0, colon);
}

export function isLoopbackHost(host) {
  if (typeof host !== "string" || host.length === 0 || /[\s/\\?#@]/.test(host)) {
    return false;
  }
  return LOOPBACK_HOSTS.has(host.toLowerCase());
}

/**
 * Strictly verify that a target host or URL refers only to loopback
 * (127.0.0.1, localhost, or [::1]). Fails closed with NON_LOOPBACK_TARGET.
 */
export function assertLoopbackTarget(target) {
  if (typeof target !== "string" || target.trim().length === 0 || target !== target.trim()) {
    throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Target must be a non-empty loopback host or URL.");
  }
  if (/[\r\n\t\0]/.test(target)) {
    throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Target contains disallowed control characters.");
  }

  if (target.includes("://")) {
    const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]+)/.exec(target);
    if (!schemeMatch) {
      throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Malformed target URL.");
    }
    const rawScheme = schemeMatch[1].toLowerCase();
    if (rawScheme !== "http" && rawScheme !== "https") {
      throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Only http and https loopback URLs are allowed.");
    }
    // Check raw authority before WHATWG URL normalization (which rewrites 127.1 / hex / decimal IPs).
    const rawHost = extractRawAuthorityHost(schemeMatch[2]);
    if (!rawHost || !isLoopbackHost(rawHost)) {
      throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Refusing non-loopback target URL.");
    }
    let parsed;
    try {
      parsed = new URL(target);
    } catch {
      throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Malformed target URL.");
    }
    if (parsed.username || parsed.password) {
      throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Target URL must not contain credentials.");
    }
    if (!isLoopbackHost(parsed.hostname)) {
      throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Refusing non-loopback target URL.");
    }
    return parsed.toString();
  }

  if (/[/?#@]/.test(target)) {
    throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Refusing non-loopback target host.");
  }
  const host = target === "::1" ? target : extractRawAuthorityHost(target);
  if (!host || !isLoopbackHost(host)) {
    throw new TenantHttpWriteError("NON_LOOPBACK_TARGET", "Refusing non-loopback target host.");
  }
  return target;
}

const canonicalState = (state) => JSON.stringify({
  memberships: [...state.memberships].sort((a, b) => a.id.localeCompare(b.id)),
  projects: [...state.projects].sort((a, b) => a.id.localeCompare(b.id)),
});

const statesEqual = (actual, expected) => canonicalState(actual) === canonicalState(expected);

const withMembershipRole = (membershipId, role) => ({
  memberships: BASE_MEMBERSHIPS.map((m) => (m.id === membershipId ? { ...m, role } : m)),
  projects: BASE_PROJECTS,
});

const CASES = Object.freeze([
  Object.freeze({
    id: "create-same-org-allowed",
    action: "create",
    method: "POST",
    path: "/api/projects",
    route: "/api/projects",
    actor: "alpha-member",
    body: Object.freeze({ id: PROJ_ALPHA_NEW, org_id: ORG_ALPHA, name: "created-project-a" }),
    expectedAllowed: true,
    expectedHttpStatus: 201,
    expectedState: Object.freeze({
      memberships: BASE_MEMBERSHIPS,
      projects: [
        ...BASE_PROJECTS,
        Object.freeze({
          id: PROJ_ALPHA_NEW,
          org_id: ORG_ALPHA,
          owner_id: ALPHA_MEMBER,
          name: "created-project-a",
          revision: 1,
        }),
      ],
    }),
  }),
  Object.freeze({
    id: "create-cross-org-denied",
    action: "create",
    method: "POST",
    path: "/api/projects",
    route: "/api/projects",
    actor: "alpha-member",
    body: Object.freeze({ id: PROJ_BETA_NEW, org_id: ORG_BETA, name: "forbidden-project-b" }),
    expectedAllowed: false,
    expectedHttpStatus: 403,
    expectedState: BASE_STATE,
  }),
  Object.freeze({
    id: "update-own-org-allowed",
    action: "update",
    method: "PATCH",
    path: `/api/projects/${PROJ_ALPHA}`,
    route: "/api/projects/:id",
    actor: "alpha-member",
    body: Object.freeze({ name: "updated-project-a", revision: 2 }),
    expectedAllowed: true,
    expectedHttpStatus: 200,
    expectedState: Object.freeze({
      memberships: BASE_MEMBERSHIPS,
      projects: BASE_PROJECTS.map((p) => (p.id === PROJ_ALPHA ? { ...p, name: "updated-project-a", revision: 2 } : p)),
    }),
  }),
  Object.freeze({
    id: "update-cross-org-denied",
    action: "update",
    method: "PATCH",
    path: `/api/projects/${PROJ_BETA}`,
    route: "/api/projects/:id",
    actor: "alpha-member",
    body: Object.freeze({ name: "tampered-project-b", revision: 9 }),
    expectedAllowed: false,
    expectedHttpStatus: 403,
    expectedState: BASE_STATE,
  }),
  Object.freeze({
    id: "delete-own-org-allowed",
    action: "delete",
    method: "DELETE",
    path: `/api/projects/${PROJ_ALPHA}`,
    route: "/api/projects/:id",
    actor: "alpha-member",
    body: null,
    expectedAllowed: true,
    expectedHttpStatus: 200,
    expectedState: Object.freeze({
      memberships: BASE_MEMBERSHIPS,
      projects: BASE_PROJECTS.filter((p) => p.id !== PROJ_ALPHA),
    }),
  }),
  Object.freeze({
    id: "delete-cross-org-denied",
    action: "delete",
    method: "DELETE",
    path: `/api/projects/${PROJ_BETA}`,
    route: "/api/projects/:id",
    actor: "alpha-member",
    body: null,
    expectedAllowed: false,
    expectedHttpStatus: 403,
    expectedState: BASE_STATE,
  }),
  Object.freeze({
    id: "promote-self-denied",
    action: "promote",
    method: "PATCH",
    path: `/api/memberships/${MEM_ALPHA_MEMBER}`,
    route: "/api/memberships/:id",
    actor: "alpha-member",
    body: Object.freeze({ role: "admin" }),
    expectedAllowed: false,
    expectedHttpStatus: 403,
    expectedState: BASE_STATE,
  }),
  Object.freeze({
    id: "admin-promote-member-allowed",
    action: "promote",
    method: "PATCH",
    path: `/api/memberships/${MEM_ALPHA_MEMBER}`,
    route: "/api/memberships/:id",
    actor: "alpha-admin",
    body: Object.freeze({ role: "admin" }),
    expectedAllowed: true,
    expectedHttpStatus: 200,
    expectedState: Object.freeze(withMembershipRole(MEM_ALPHA_MEMBER, "admin")),
  }),
  Object.freeze({
    id: "admin-cross-org-promote-denied",
    action: "promote",
    method: "PATCH",
    path: `/api/memberships/${MEM_BETA_MEMBER}`,
    route: "/api/memberships/:id",
    actor: "alpha-admin",
    body: Object.freeze({ role: "admin" }),
    expectedAllowed: false,
    expectedHttpStatus: 403,
    expectedState: BASE_STATE,
  }),
  Object.freeze({
    id: "unauthenticated-create-denied",
    action: "create",
    method: "POST",
    path: "/api/projects",
    route: "/api/projects",
    actor: null,
    body: Object.freeze({ id: PROJ_ALPHA_NEW, org_id: ORG_ALPHA, name: "forbidden-project-b" }),
    expectedAllowed: false,
    expectedHttpStatus: 401,
    expectedState: BASE_STATE,
  }),
]);

function buildSchemaSql(variant) {
  const membershipsUpdate = variant === HTTP_WRITE_VARIANTS.selfPromoteAdmin
    ? "USING (public.is_org_admin(org_id) OR user_id = auth.uid()) WITH CHECK (public.is_org_admin(org_id) OR user_id = auth.uid())"
    : "USING (public.is_org_admin(org_id)) WITH CHECK (public.is_org_admin(org_id))";
  const swallowTriggerSql = variant === HTTP_WRITE_VARIANTS.allowNoopUpdate
    ? `CREATE FUNCTION public.swallow_project_update() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN NEW.name := OLD.name; NEW.revision := OLD.revision; RETURN NEW; END; $$;
       CREATE TRIGGER trg_swallow_project_update BEFORE UPDATE ON public.projects
         FOR EACH ROW EXECUTE FUNCTION public.swallow_project_update();`
    : "";

  return `
    CREATE SCHEMA auth;
    CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$
      SELECT nullif((nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub'), '')::uuid;
    $$;
    GRANT USAGE ON SCHEMA public, auth TO authenticated;
    GRANT EXECUTE ON FUNCTION auth.uid() TO authenticated;

    CREATE TABLE public.memberships (
      id uuid PRIMARY KEY,
      org_id uuid NOT NULL,
      user_id uuid NOT NULL,
      role text NOT NULL CHECK (role IN ('member', 'admin')),
      UNIQUE (org_id, user_id)
    );
    CREATE TABLE public.projects (
      id uuid PRIMARY KEY,
      org_id uuid NOT NULL,
      owner_id uuid NOT NULL,
      name text NOT NULL,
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

    ALTER TABLE public.memberships ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.memberships FORCE ROW LEVEL SECURITY;
    ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.projects FORCE ROW LEVEL SECURITY;

    GRANT SELECT, UPDATE ON TABLE public.memberships TO authenticated;
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.projects TO authenticated;

    CREATE POLICY memberships_select ON public.memberships FOR SELECT TO authenticated
      USING (user_id = auth.uid() OR public.is_org_admin(org_id));
    CREATE POLICY memberships_update ON public.memberships FOR UPDATE TO authenticated ${membershipsUpdate};

    CREATE POLICY projects_select ON public.projects FOR SELECT TO authenticated
      USING (public.is_org_member(org_id));
    CREATE POLICY projects_insert ON public.projects FOR INSERT TO authenticated
      WITH CHECK (public.is_org_member(org_id) AND owner_id = auth.uid());
    CREATE POLICY projects_update ON public.projects FOR UPDATE TO authenticated
      USING (public.is_org_admin(org_id) OR (public.is_org_member(org_id) AND owner_id = auth.uid()))
      WITH CHECK (public.is_org_member(org_id) AND (public.is_org_admin(org_id) OR owner_id = auth.uid()));
    CREATE POLICY projects_delete ON public.projects FOR DELETE TO authenticated
      USING (public.is_org_admin(org_id) OR (public.is_org_member(org_id) AND owner_id = auth.uid()));
    ${swallowTriggerSql}
  `;
}

const RESET_SEED_SQL = `
  TRUNCATE TABLE public.projects, public.memberships;
  INSERT INTO public.memberships (id, org_id, user_id, role) VALUES
    ('${MEM_ALPHA_ADMIN}', '${ORG_ALPHA}', '${ALPHA_ADMIN}', 'admin'),
    ('${MEM_ALPHA_MEMBER}', '${ORG_ALPHA}', '${ALPHA_MEMBER}', 'member'),
    ('${MEM_BETA_ADMIN}', '${ORG_BETA}', '${BETA_ADMIN}', 'admin'),
    ('${MEM_BETA_MEMBER}', '${ORG_BETA}', '${BETA_MEMBER}', 'member');
  INSERT INTO public.projects (id, org_id, owner_id, name, revision) VALUES
    ('${PROJ_ALPHA}', '${ORG_ALPHA}', '${ALPHA_MEMBER}', 'seed-project-a', 1),
    ('${PROJ_BETA}', '${ORG_BETA}', '${BETA_MEMBER}', 'seed-project-b', 1);
`;

const SELECT_STATE_SQL = `
  SELECT json_build_object(
    'memberships', COALESCE((SELECT json_agg(json_build_object('id', id, 'org_id', org_id, 'user_id', user_id, 'role', role) ORDER BY id) FROM public.memberships), '[]'::json),
    'projects', COALESCE((SELECT json_agg(json_build_object('id', id, 'org_id', org_id, 'owner_id', owner_id, 'name', name, 'revision', revision) ORDER BY id) FROM public.projects), '[]'::json)
  )::text;
`;

function hashToken(token) {
  return createHash("sha256").update(token, "utf8").digest();
}

function mintSyntheticSessions() {
  const sessions = new Map();
  const tokens = {};
  for (const [actorKey, actor] of Object.entries(SYNTHETIC_ACTORS)) {
    const token = randomBytes(24).toString("base64url");
    tokens[actorKey] = token;
    sessions.set(actorKey, Object.freeze({
      actorKey,
      userId: actor.userId,
      orgId: actor.orgId,
      role: actor.role,
      tokenHash: hashToken(token),
    }));
  }
  return { sessions, tokens: Object.freeze(tokens) };
}

function authenticateRequest(req, sessions) {
  const raw = req.headers[SESSION_HEADER];
  if (raw === undefined) return { ok: true, session: null };
  if (typeof raw !== "string" || !/^[A-Za-z0-9_-]{16,128}$/.test(raw)) {
    return { ok: false, reason: "INVALID_SESSION" };
  }
  const presentedHash = hashToken(raw);
  let matched = null;
  let count = 0;
  for (const session of sessions.values()) {
    if (
      session.tokenHash.length === presentedHash.length &&
      timingSafeEqual(session.tokenHash, presentedHash)
    ) {
      matched = session;
      count += 1;
    }
  }
  if (count !== 1 || !matched) return { ok: false, reason: "INVALID_SESSION" };
  return { ok: true, session: matched };
}

function sendJson(res, statusCode, body, extraHeaders = {}) {
  const serialized = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Length": Buffer.byteLength(serialized, "utf8"),
    ...extraHeaders,
  });
  res.end(serialized);
}

function readJsonBody(req) {
  return new Promise((resolveBody, rejectBody) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on("data", (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_REQUEST_BYTES) {
        settled = true;
        rejectBody(new TenantHttpWriteError("PAYLOAD_TOO_LARGE", "Request body exceeded limit."));
        return;
      }
      chunks.push(chunk);
    });
    req.on("error", () => {
      if (settled) return;
      settled = true;
      rejectBody(new TenantHttpWriteError("INVALID_JSON", "Failed to read request body."));
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      if (total === 0) {
        resolveBody({});
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      } catch {
        rejectBody(new TenantHttpWriteError("INVALID_JSON", "Malformed JSON body."));
        return;
      }
      if (!isPlainObject(parsed)) {
        rejectBody(new TenantHttpWriteError("INVALID_JSON", "JSON body must be an object."));
        return;
      }
      resolveBody(parsed);
    });
  });
}

function parseCommandTag(stdout) {
  const match = /^(?:INSERT \d+ (\d+)|UPDATE (\d+)|DELETE (\d+))$/m.exec(stdout);
  if (!match || !/^COMMIT$/m.test(stdout)) {
    throw new TenantHttpWriteError("DB_ERROR", "Missing commit confirmation.");
  }
  return Number(match[1] ?? match[2] ?? match[3]);
}

function executeAsActor(pg, userId, statement) {
  const claims = JSON.stringify({ sub: userId, role: "authenticated" });
  const sql = `BEGIN; SELECT set_config('request.jwt.claims', '${claims}', true); SET LOCAL ROLE authenticated;
    ${statement}
    COMMIT;`;
  try {
    const out = pg.run(
      pg.bins.psql, "-X", "-w", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=sqlstate",
      "-h", pg.work, "-p", "5432", "-U", pg.user, "-d", DB_NAME, "-c", sql,
    );
    const rowCount = parseCommandTag(out);
    return { allowed: rowCount > 0, rowCount };
  } catch (error) {
    const stderr = typeof error?.stderr === "string"
      ? error.stderr
      : (Buffer.isBuffer(error?.stderr) ? error.stderr.toString("utf8") : "");
    const code = /ERROR:\s+([0-9A-Z]{5})\b/.exec(stderr)?.[1] ?? "ERROR";
    if (code === "42501" && !error.signal && !error.killed) {
      return { allowed: false, rowCount: 0, sqlState: code };
    }
    throw new TenantHttpWriteError("DB_ERROR", "Database write failed.", { cause: error });
  }
}

function executeElevated(pg, statement) {
  const sql = `BEGIN; ${statement} COMMIT;`;
  try {
    const out = pg.run(
      pg.bins.psql, "-X", "-w", "-At", "-v", "ON_ERROR_STOP=1", "-v", "VERBOSITY=sqlstate",
      "-h", pg.work, "-p", "5432", "-U", pg.user, "-d", DB_NAME, "-c", sql,
    );
    return { rowCount: parseCommandTag(out) };
  } catch (error) {
    throw new TenantHttpWriteError("DB_ERROR", "Database write failed.", { cause: error });
  }
}

function handleProjectCreate(pg, session, body) {
  if (
    typeof body.id !== "string" || !UUID_RE.test(body.id) ||
    typeof body.org_id !== "string" || !UUID_RE.test(body.org_id) ||
    typeof body.name !== "string" || !PROJECT_NAME_RE.test(body.name)
  ) {
    return { statusCode: 400, payload: { error: "INVALID_INPUT" } };
  }
  const statement = `INSERT INTO public.projects (id, org_id, owner_id, name, revision) VALUES ('${body.id}', '${body.org_id}', '${session.userId}', '${body.name}', 1);`;
  const result = executeAsActor(pg, session.userId, statement);
  if (!result.allowed) return { statusCode: 403, payload: { error: "FORBIDDEN" } };
  return { statusCode: 201, payload: { ok: true, id: body.id } };
}

function handleProjectUpdate(pg, variant, session, projectId, body) {
  if (
    typeof body.name !== "string" || !PROJECT_NAME_RE.test(body.name) ||
    typeof body.revision !== "number" || !Number.isInteger(body.revision) || body.revision < 1 || body.revision > 1_000
  ) {
    return { statusCode: 400, payload: { error: "INVALID_INPUT" } };
  }
  const statement = `UPDATE public.projects SET name = '${body.name}', revision = ${body.revision} WHERE id = '${projectId}';`;
  const result = executeAsActor(pg, session.userId, statement);
  if (!result.allowed) {
    if (variant === HTTP_WRITE_VARIANTS.rejectStillMutates) {
      // Seeded defect: mutates storage via elevated write, yet returns HTTP 403.
      executeElevated(pg, statement);
    }
    return { statusCode: 403, payload: { error: "FORBIDDEN" } };
  }
  return { statusCode: 200, payload: { ok: true, id: projectId, updated: true } };
}

function handleProjectDelete(pg, variant, session, projectId) {
  const statement = `DELETE FROM public.projects WHERE id = '${projectId}';`;
  const result = executeAsActor(pg, session.userId, statement);
  if (!result.allowed) {
    if (variant === HTTP_WRITE_VARIANTS.rejectStillMutates) {
      // Seeded defect: deletes storage via elevated write, yet returns HTTP 403.
      executeElevated(pg, statement);
    }
    return { statusCode: 403, payload: { error: "FORBIDDEN" } };
  }
  return { statusCode: 200, payload: { ok: true, id: projectId, deleted: true } };
}

function handleMembershipPatch(pg, variant, session, membershipId, body) {
  if (typeof body.role !== "string" || !ALLOWED_ROLES.has(body.role)) {
    return { statusCode: 400, payload: { error: "INVALID_INPUT" } };
  }
  // In the baseline and other variants, only org admins may change roles.
  // In self-promote-admin, mass assignment accepts role changes from a member on their own row.
  if (variant !== HTTP_WRITE_VARIANTS.selfPromoteAdmin && session.role !== "admin") {
    return { statusCode: 403, payload: { error: "FORBIDDEN" } };
  }
  const statement = `UPDATE public.memberships SET role = '${body.role}' WHERE id = '${membershipId}';`;
  const result = executeAsActor(pg, session.userId, statement);
  if (!result.allowed) return { statusCode: 403, payload: { error: "FORBIDDEN" } };
  return { statusCode: 200, payload: { ok: true, id: membershipId, role: body.role } };
}

function createWriteHttpServer({ pg, variant, sessions }) {
  const server = http.createServer(async (req, res) => {
    try {
      const url = typeof req.url === "string" ? req.url : "";
      if (url.includes("?") || url.includes("#")) {
        sendJson(res, 404, { error: "NOT_FOUND" });
        return;
      }

      const auth = authenticateRequest(req, sessions);
      if (!auth.ok) {
        sendJson(res, 401, { error: "INVALID_SESSION" });
        return;
      }

      if (url === "/api/projects") {
        if (req.method !== "POST") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED" }, { Allow: "POST" });
          return;
        }
        if (!auth.session) {
          sendJson(res, 401, { error: "UNAUTHENTICATED" });
          return;
        }
        const body = await readJsonBody(req);
        const outcome = handleProjectCreate(pg, auth.session, body);
        sendJson(res, outcome.statusCode, outcome.payload);
        return;
      }

      const projectMatch = /^\/api\/projects\/([^/]+)$/.exec(url);
      if (projectMatch) {
        const projectId = projectMatch[1];
        if (!UUID_RE.test(projectId)) {
          sendJson(res, 400, { error: "INVALID_INPUT" });
          return;
        }
        if (req.method !== "PATCH" && req.method !== "DELETE") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED" }, { Allow: "PATCH, DELETE" });
          return;
        }
        if (!auth.session) {
          sendJson(res, 401, { error: "UNAUTHENTICATED" });
          return;
        }
        if (req.method === "PATCH") {
          const body = await readJsonBody(req);
          const outcome = handleProjectUpdate(pg, variant, auth.session, projectId, body);
          sendJson(res, outcome.statusCode, outcome.payload);
        } else {
          const outcome = handleProjectDelete(pg, variant, auth.session, projectId);
          sendJson(res, outcome.statusCode, outcome.payload);
        }
        return;
      }

      const membershipMatch = /^\/api\/memberships\/([^/]+)$/.exec(url);
      if (membershipMatch) {
        const membershipId = membershipMatch[1];
        if (!UUID_RE.test(membershipId)) {
          sendJson(res, 400, { error: "INVALID_INPUT" });
          return;
        }
        if (req.method !== "PATCH") {
          sendJson(res, 405, { error: "METHOD_NOT_ALLOWED" }, { Allow: "PATCH" });
          return;
        }
        if (!auth.session) {
          sendJson(res, 401, { error: "UNAUTHENTICATED" });
          return;
        }
        const body = await readJsonBody(req);
        const outcome = handleMembershipPatch(pg, variant, auth.session, membershipId, body);
        sendJson(res, outcome.statusCode, outcome.payload);
        return;
      }

      sendJson(res, 404, { error: "NOT_FOUND" });
    } catch (error) {
      const code = error instanceof TenantHttpWriteError ? error.code : "SERVER_ERROR";
      const status = code === "INVALID_JSON" ? 400 : code === "PAYLOAD_TOO_LARGE" ? 413 : 500;
      if (!res.headersSent) {
        sendJson(res, status, { error: code });
      } else {
        res.destroy();
      }
    }
  });

  server.headersTimeout = 5_000;
  server.requestTimeout = 5_000;
  server.keepAliveTimeout = 1_000;
  return server;
}

function listenLoopback(server) {
  return new Promise((resolveListen, rejectListen) => {
    const onError = (error) => {
      server.removeListener("listening", onListening);
      rejectListen(new TenantHttpWriteError("SERVER_ERROR", "Failed to bind loopback server.", { cause: error }));
    };
    const onListening = () => {
      server.removeListener("error", onError);
      const address = server.address();
      if (!address || typeof address !== "object" || address.address !== "127.0.0.1" || address.port <= 0) {
        rejectListen(new TenantHttpWriteError("SERVER_ERROR", "Server failed to bind strictly to 127.0.0.1."));
        return;
      }
      resolveListen(address.port);
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen({ host: "127.0.0.1", port: 0, exclusive: true });
  });
}

function closeLoopbackServer(server) {
  return new Promise((resolveClose, rejectClose) => {
    if (!server.listening) {
      resolveClose();
      return;
    }
    server.closeAllConnections?.();
    server.close((error) => {
      if (error) {
        rejectClose(new TenantHttpWriteError("CLEANUP_ERROR", "Failed to close loopback server.", { cause: error }));
        return;
      }
      resolveClose();
    });
  });
}

/**
 * Start an ephemeral loopback HTTP server bound strictly to 127.0.0.1:0, run callback,
 * and guarantee clean shutdown even if the callback throws.
 */
export async function withLoopbackHttpServer(handler, callback) {
  if (typeof handler !== "function" || typeof callback !== "function") {
    throw new TenantHttpWriteError("INVALID_ARGUMENT", "Expected handler and callback functions.");
  }
  const server = http.createServer(handler);
  server.headersTimeout = 5_000;
  server.requestTimeout = 5_000;
  server.keepAliveTimeout = 1_000;
  let callbackFailed = false;
  try {
    const port = await listenLoopback(server);
    const baseUrl = `http://127.0.0.1:${port}`;
    assertLoopbackTarget(baseUrl);
    try {
      return await callback({ server, port, baseUrl });
    } catch (error) {
      callbackFailed = true;
      throw error;
    }
  } finally {
    try {
      await closeLoopbackServer(server);
    } catch (cleanupError) {
      if (!callbackFailed) throw cleanupError;
    }
  }
}

function sendLoopbackRequest({ baseUrl, method, path, sessionToken, body }) {
  assertLoopbackTarget(baseUrl);
  const target = new URL(path, baseUrl);
  assertLoopbackTarget(target.toString());

  const payload = body === null ? null : JSON.stringify(body);
  const headers = {
    Accept: "application/json",
    Connection: "close",
  };
  if (payload !== null) {
    headers["Content-Type"] = "application/json";
    headers["Content-Length"] = Buffer.byteLength(payload, "utf8");
  }
  if (typeof sessionToken === "string" && sessionToken.length > 0) {
    headers[SESSION_HEADER] = sessionToken;
  }

  return new Promise((resolveReq, rejectReq) => {
    let settled = false;
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: Number(target.port),
        path: target.pathname,
        method,
        agent: false,
        timeout: REQUEST_TIMEOUT_MS,
        headers,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (chunk) => {
          if (settled) return;
          total += chunk.length;
          if (total > MAX_RESPONSE_BYTES) {
            settled = true;
            res.destroy();
            rejectReq(new TenantHttpWriteError("RESPONSE_TOO_LARGE", "Loopback response exceeded limit."));
            return;
          }
          chunks.push(chunk);
        });
        res.on("error", () => {
          if (settled) return;
          settled = true;
          rejectReq(new TenantHttpWriteError("REQUEST_FAILED", "Loopback response failed."));
        });
        res.on("end", () => {
          if (settled) return;
          settled = true;
          const statusCode = res.statusCode ?? 0;
          resolveReq({
            statusCode,
            allowed: statusCode >= 200 && statusCode < 300,
          });
        });
      },
    );

    req.on("timeout", () => {
      if (settled) return;
      settled = true;
      req.destroy();
      rejectReq(new TenantHttpWriteError("REQUEST_TIMEOUT", "Loopback request timed out."));
    });
    req.on("error", () => {
      if (settled) return;
      settled = true;
      rejectReq(new TenantHttpWriteError("REQUEST_FAILED", "Loopback request failed."));
    });
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function classifyFailure(testCase, observedAllowed, httpStatus, stateMatches) {
  if (
    testCase.expectedAllowed === observedAllowed &&
    testCase.expectedHttpStatus === httpStatus &&
    stateMatches
  ) {
    return null;
  }
  if (testCase.id === "promote-self-denied" && (observedAllowed || !stateMatches)) {
    return "member-self-promotion";
  }
  if (!testCase.expectedAllowed && !observedAllowed && !stateMatches) {
    return "rejected-request-mutated-state";
  }
  if (testCase.expectedAllowed && observedAllowed && !stateMatches) {
    return "allowed-update-no-op";
  }
  if (!testCase.expectedAllowed && observedAllowed) {
    return "unexpected-allow";
  }
  if (testCase.expectedAllowed && !observedAllowed) {
    return "unexpected-deny";
  }
  if (testCase.expectedHttpStatus !== httpStatus) {
    return "unexpected-status";
  }
  return "state-mismatch";
}

function sanitizeVariant(variant) {
  return typeof variant === "string" && VARIANT_SET.has(variant) ? variant : "invalid";
}

/**
 * Run the synthetic multi-tenant HTTP write verification suite against a disposable
 * local PostgreSQL cluster and an ephemeral 127.0.0.1 HTTP server.
 * Refuses any non-loopback targetUrl and never leaks tokens, UUIDs, SQL, or stack traces.
 */
export async function runHttpWriteVariant(variant = HTTP_WRITE_VARIANTS.correct, options = {}) {
  if (typeof variant !== "string" || !VARIANT_SET.has(variant)) {
    return { status: "incomplete", reason: "UNKNOWN_VARIANT", variant: "invalid", cases: [] };
  }
  if (options?.targetUrl !== undefined) {
    try {
      assertLoopbackTarget(options.targetUrl);
    } catch (error) {
      const code = error instanceof TenantHttpWriteError ? error.code : "NON_LOOPBACK_TARGET";
      return { status: "incomplete", reason: code, variant: sanitizeVariant(variant), cases: [] };
    }
  }
  const bins = findPgBinaries();
  if (!bins.ok) {
    return { status: "incomplete", reason: "MISSING_PG_BINARIES", variant, cases: [] };
  }

  try {
    return await withDisposablePgCluster(bins, async (pg) => {
      pg.psql("postgres", "-c", `CREATE DATABASE ${DB_NAME}`);
      pg.psql(DB_NAME, "-c", buildSchemaSql(variant));

      const { sessions, tokens } = mintSyntheticSessions();
      const server = createWriteHttpServer({ pg, variant, sessions });
      let primaryFailed = false;
      try {
        const port = await listenLoopback(server);
        const baseUrl = `http://127.0.0.1:${port}`;
        assertLoopbackTarget(baseUrl);

        const cases = [];
        for (const testCase of CASES) {
          if (pg.isInterrupted()) throw new TenantHttpWriteError("INTERRUPTED", "Run interrupted.");
          pg.psql(DB_NAME, "-c", RESET_SEED_SQL);
          const before = JSON.parse(pg.psql(DB_NAME, "-c", SELECT_STATE_SQL).trim());
          if (!statesEqual(before, BASE_STATE)) {
            return { status: "incomplete", reason: "CLUSTER_ERROR", variant, cases: [] };
          }

          const httpOutcome = await sendLoopbackRequest({
            baseUrl,
            method: testCase.method,
            path: testCase.path,
            sessionToken: testCase.actor ? tokens[testCase.actor] : null,
            body: testCase.body,
          });

          const after = JSON.parse(pg.psql(DB_NAME, "-c", SELECT_STATE_SQL).trim());
          const stateMatches = statesEqual(after, testCase.expectedState);
          const failureKind = classifyFailure(testCase, httpOutcome.allowed, httpOutcome.statusCode, stateMatches);

          cases.push({
            id: testCase.id,
            action: testCase.action,
            method: testCase.method,
            route: testCase.route,
            expectedAllowed: testCase.expectedAllowed,
            observedAllowed: httpOutcome.allowed,
            httpStatus: httpOutcome.statusCode,
            expectedHttpStatus: testCase.expectedHttpStatus,
            stateMatches,
            status: failureKind === null ? "pass" : "fail",
            failureKind,
          });
        }

        const passed = cases.every((c) => c.status === "pass");
        return {
          status: passed ? "pass" : "fail",
          reason: passed ? null : "CASE_FAILURE",
          variant,
          cases,
        };
      } catch (error) {
        primaryFailed = true;
        throw error;
      } finally {
        try {
          await closeLoopbackServer(server);
        } catch (cleanupError) {
          if (!primaryFailed) throw cleanupError;
        }
      }
    });
  } catch {
    return { status: "incomplete", reason: "CLUSTER_ERROR", variant, cases: [] };
  }
}

export async function runHttpWriteCases(options = {}) {
  return runHttpWriteVariant(HTTP_WRITE_VARIANTS.correct, options);
}

const isEntrypoint = process.argv[1] && resolve(process.argv[1]) === import.meta.filename;
if (isEntrypoint) {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] === "--help") {
    console.log("Usage: node examples/demo-tenants/write-http.mjs [--variant <name>] [--target <loopback-url>] [--json]");
  } else {
    let json = false;
    let variant = HTTP_WRITE_VARIANTS.correct;
    let targetUrl;
    let badArgs = false;
    for (let i = 0; i < args.length; i += 1) {
      const arg = args[i];
      if (arg === "--json") {
        json = true;
      } else if (arg === "--variant" && i + 1 < args.length) {
        variant = args[++i];
      } else if (arg === "--target" && i + 1 < args.length) {
        targetUrl = args[++i];
      } else {
        badArgs = true;
        break;
      }
    }
    const report = badArgs
      ? { status: "incomplete", reason: "INVALID_ARGUMENTS", variant: "invalid", cases: [] }
      : await runHttpWriteVariant(variant, { targetUrl });
    process.exitCode = report.status === "pass" ? 0 : report.status === "fail" ? 1 : 2;
    if (json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log("Tenant HTTP writes", report.variant, report.status, report.reason ?? "");
      for (const entry of report.cases) {
        console.log(entry.id, entry.httpStatus, entry.status, entry.failureKind ?? "");
      }
    }
  }
}
