// Reusable local PostgreSQL adapter for reading synthetic invoices as alice, bob, or visitor.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import {
  DEMO_DIR,
  findPgBinaries,
  listRevisionMigrations,
  withDisposablePgCluster,
} from "./verify-evidence.mjs";

const REVISION_DB_NAMES = Object.freeze({
  "01-broken-rls": "rev_01_broken",
  "02-deny-all-rls": "rev_02_deny_all",
  "03-fixed-rls": "rev_03_fixed",
});

export const REVISION_IDS = Object.freeze(Object.keys(REVISION_DB_NAMES));

export const INVOICE_ACTORS = Object.freeze({
  alice: Object.freeze({
    id: "alice",
    role: "authenticated",
    sub: "11111111-1111-1111-1111-111111111111",
    claims: Object.freeze({
      sub: "11111111-1111-1111-1111-111111111111",
      role: "authenticated",
    }),
  }),
  bob: Object.freeze({
    id: "bob",
    role: "authenticated",
    sub: "22222222-2222-2222-2222-222222222222",
    claims: Object.freeze({
      sub: "22222222-2222-2222-2222-222222222222",
      role: "authenticated",
    }),
  }),
  visitor: Object.freeze({
    id: "visitor",
    role: "anon",
    sub: null,
    claims: Object.freeze({}),
  }),
});

export const SEEDED_INVOICES = Object.freeze([
  Object.freeze({
    id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    user_id: INVOICE_ACTORS.alice.sub,
    reference: "FAC-ALICE-001",
    amount_cents: 120000,
  }),
  Object.freeze({
    id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    user_id: INVOICE_ACTORS.bob.sub,
    reference: "FAC-BOB-001",
    amount_cents: 85000,
  }),
]);

const SEED_PATH = join(DEMO_DIR, "supabase/seed.sql");

// Minimal auth bootstrap without pgTAP so direct SELECT observation works on stock PostgreSQL.
const READ_BOOTSTRAP_SQL = `-- Pre-migration bootstrap for disposable local invoice reads (no pgTAP required).
CREATE SCHEMA auth;

CREATE FUNCTION auth.uid()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
  SELECT nullif(
    (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub'),
    ''
  )::uuid;
$$;

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT USAGE ON SCHEMA auth TO anon, authenticated;
GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated;
`;

const READ_PREFLIGHT_SQL = `-- Post-migration grants and setup verification for demo-invoices reads.
DO $$
BEGIN
  IF to_regclass('public.invoices') IS NULL THEN
    RAISE EXCEPTION 'LG_MISSING_PREREQUISITES: Table public.invoices does not exist';
  END IF;
END;
$$;

GRANT SELECT ON TABLE public.invoices TO anon, authenticated;

DO $$
DECLARE
  total_rows integer;
  alice_rows integer;
  bob_rows integer;
  non_bypass_roles integer;
BEGIN
  SELECT count(*)
    INTO non_bypass_roles
    FROM pg_roles
   WHERE rolname IN ('anon', 'authenticated')
     AND NOT rolsuper
     AND NOT rolbypassrls;

  IF non_bypass_roles <> 2 THEN
    RAISE EXCEPTION 'LG_INVALID_ROLE: Expected anon and authenticated roles without SUPERUSER or BYPASSRLS';
  END IF;

  SELECT count(*),
         count(*) FILTER (
           WHERE id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
             AND user_id = '11111111-1111-1111-1111-111111111111'
             AND reference = 'FAC-ALICE-001'
             AND amount_cents = 120000
         ),
         count(*) FILTER (
           WHERE id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
             AND user_id = '22222222-2222-2222-2222-222222222222'
             AND reference = 'FAC-BOB-001'
             AND amount_cents = 85000
         )
    INTO total_rows, alice_rows, bob_rows
    FROM public.invoices;

  IF total_rows <> 2 OR alice_rows <> 1 OR bob_rows <> 1 THEN
    RAISE EXCEPTION 'LG_MISSING_SEED: Expected 2 seeded rows in public.invoices (1 Alice, 1 Bob), got total=%, alice=%, bob=%',
      total_rows, alice_rows, bob_rows;
  END IF;

  PERFORM set_config(
    'request.jwt.claims',
    '${JSON.stringify(INVOICE_ACTORS.alice.claims)}',
    true
  );
  IF auth.uid() IS DISTINCT FROM '${INVOICE_ACTORS.alice.sub}'::uuid THEN
    RAISE EXCEPTION 'LG_INVALID_SESSION: auth.uid() failed to resolve Alice JWT sub claim';
  END IF;

  PERFORM set_config(
    'request.jwt.claims',
    '${JSON.stringify(INVOICE_ACTORS.bob.claims)}',
    true
  );
  IF auth.uid() IS DISTINCT FROM '${INVOICE_ACTORS.bob.sub}'::uuid THEN
    RAISE EXCEPTION 'LG_INVALID_SESSION: auth.uid() failed to resolve Bob JWT sub claim';
  END IF;

  PERFORM set_config('request.jwt.claims', '{}', true);
  IF auth.uid() IS NOT NULL THEN
    RAISE EXCEPTION 'LG_INVALID_SESSION: auth.uid() must return NULL when request.jwt.claims is empty';
  END IF;
END;
$$;
`;

export class InvoiceDatabaseError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "InvoiceDatabaseError";
    this.code = code;
  }
}

function summarizeSubprocessError(error, fallback) {
  const stderr = typeof error?.stderr === "string" ? error.stderr.trim() : "";
  const raw = stderr || (typeof error?.message === "string" ? error.message.trim() : "") || fallback;
  return raw.length > 500 ? `${raw.slice(0, 500)}...` : raw;
}

function classifyTaggedError(error, fallbackCode, fallbackMessage) {
  const detail = summarizeSubprocessError(error, fallbackMessage);
  if (detail.includes("LG_MISSING_PREREQUISITES:")) {
    return new InvoiceDatabaseError("MISSING_PREREQUISITES", detail, { cause: error });
  }
  if (detail.includes("LG_INVALID_ROLE:")) {
    return new InvoiceDatabaseError("INVALID_ROLE", detail, { cause: error });
  }
  if (detail.includes("LG_MISSING_SEED:")) {
    return new InvoiceDatabaseError("MISSING_SEED", detail, { cause: error });
  }
  if (detail.includes("LG_INVALID_SESSION:")) {
    return new InvoiceDatabaseError("INVALID_SESSION", detail, { cause: error });
  }
  return new InvoiceDatabaseError(fallbackCode, `${fallbackMessage}: ${detail}`, { cause: error });
}

function hasExecutableSql(sqlText) {
  const stripped = sqlText
    .replace(/--[^\r\n]*/g, "")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .trim();
  return stripped.length > 0;
}

function buildActorReadSql(actor) {
  const claimsLiteral = JSON.stringify(actor.claims).replace(/'/g, "''");
  return `BEGIN;
DO $$
BEGIN
  PERFORM set_config('request.jwt.claims', '${claimsLiteral}', true);
END;
$$;
SET LOCAL ROLE ${actor.role};
SELECT json_build_object(
  'session', json_build_object(
    'current_user', current_user,
    'rolsuper', (SELECT rolsuper FROM pg_roles WHERE rolname = current_user),
    'rolbypassrls', (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user),
    'auth_uid', auth.uid()::text,
    'claims', nullif(current_setting('request.jwt.claims', true), '')
  ),
  'rows', coalesce((
    SELECT json_agg(t)
    FROM (
      SELECT id::text, user_id::text, reference, amount_cents
      FROM public.invoices
      ORDER BY id
    ) AS t
  ), '[]'::json)
)::text;
ROLLBACK;
`;
}

function validateSession(session, actor) {
  if (!session || typeof session !== "object" || Array.isArray(session)) {
    throw new InvoiceDatabaseError("INVALID_SESSION", `Missing session verification metadata for actor "${actor.id}".`);
  }
  if (session.current_user !== actor.role) {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Unexpected database role for actor "${actor.id}": expected "${actor.role}".`,
    );
  }
  if (session.rolsuper !== false || session.rolbypassrls !== false) {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Database role "${actor.role}" for actor "${actor.id}" must not have SUPERUSER or BYPASSRLS.`,
    );
  }
  if (session.auth_uid !== actor.sub) {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Unexpected auth.uid() identity for actor "${actor.id}".`,
    );
  }
  if (typeof session.claims !== "string") {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Missing request.jwt.claims for actor "${actor.id}".`,
    );
  }
  let parsedClaims;
  try {
    parsedClaims = JSON.parse(session.claims);
  } catch (error) {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Unreadable request.jwt.claims JSON for actor "${actor.id}".`,
      { cause: error },
    );
  }
  if (!parsedClaims || typeof parsedClaims !== "object" || Array.isArray(parsedClaims)) {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Invalid request.jwt.claims object for actor "${actor.id}".`,
    );
  }
  const claimKeys = Object.keys(parsedClaims);
  if (actor.sub === null) {
    if (claimKeys.length !== 0) {
      throw new InvoiceDatabaseError(
        "INVALID_SESSION",
        `Expected empty request.jwt.claims for actor "${actor.id}".`,
      );
    }
  } else if (
    claimKeys.length !== 2 ||
    parsedClaims.sub !== actor.claims.sub ||
    parsedClaims.role !== actor.claims.role
  ) {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Unexpected request.jwt.claims payload for actor "${actor.id}".`,
    );
  }
}

function validateInvoiceRows(rows, actor) {
  if (!Array.isArray(rows)) {
    throw new InvoiceDatabaseError("QUERY_FAILED", `Expected an array of invoice rows for actor "${actor.id}".`);
  }
  return rows.map((row, index) => {
    if (
      !row ||
      typeof row !== "object" ||
      Array.isArray(row) ||
      typeof row.id !== "string" ||
      typeof row.user_id !== "string" ||
      typeof row.reference !== "string" ||
      typeof row.amount_cents !== "number" ||
      !Number.isInteger(row.amount_cents)
    ) {
      throw new InvoiceDatabaseError(
        "QUERY_FAILED",
        `Malformed invoice row at index ${index} for actor "${actor.id}".`,
      );
    }
    return {
      id: row.id,
      user_id: row.user_id,
      reference: row.reference,
      amount_cents: row.amount_cents,
    };
  });
}

function parseActorReadOutput(stdout, actor) {
  const raw = String(stdout ?? "").trim();
  if (!raw) {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Expected a JSON envelope for actor "${actor.id}", got empty output.`,
    );
  }
  let payload;
  try {
    // Parse the full trimmed output so multiline json_agg() output succeeds while
    // multiple concatenated JSON documents still fail with SyntaxError.
    payload = JSON.parse(raw);
  } catch (error) {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Unreadable JSON envelope for actor "${actor.id}".`,
      { cause: error },
    );
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new InvoiceDatabaseError(
      "INVALID_SESSION",
      `Invalid JSON envelope for actor "${actor.id}".`,
    );
  }
  validateSession(payload.session, actor);
  return validateInvoiceRows(payload.rows, actor);
}

/**
 * Start a disposable, Unix-socket-only local PostgreSQL cluster initialized from one of the
 * three bundled demo-invoices revisions, verify roles/seed/identities, and guarantee cleanup.
 *
 * The callback receives `{ revision, read }` where `read(actor)` synchronously returns the
 * invoice rows (`[{ id, user_id, reference, amount_cents }]`) visible to `"alice"`, `"bob"`,
 * or `"visitor"`. Prerequisite, seed, role, session, and query failures throw
 * `InvoiceDatabaseError` with a distinct `code` instead of returning an empty array.
 */
export async function withInvoiceDatabase(revision, callback) {
  if (typeof revision !== "string" || !Object.hasOwn(REVISION_DB_NAMES, revision)) {
    throw new InvoiceDatabaseError(
      "INVALID_REVISION",
      `Unknown revision "${String(revision)}". Expected one of: ${REVISION_IDS.join(", ")}.`,
    );
  }
  if (typeof callback !== "function") {
    throw new InvoiceDatabaseError("INVALID_CALLBACK", "Expected a callback function.");
  }

  const bins = findPgBinaries();
  if (!bins.ok) {
    throw new InvoiceDatabaseError("MISSING_PREREQUISITES", bins.reason);
  }

  const migrationPaths = listRevisionMigrations(revision);
  if (!migrationPaths.length) {
    throw new InvoiceDatabaseError("INVALID_REVISION", `No SQL migrations found for revision "${revision}".`);
  }
  if (!existsSync(SEED_PATH)) {
    throw new InvoiceDatabaseError("MISSING_SEED", `Seed file not found at ${SEED_PATH}.`);
  }
  const seedText = readFileSync(SEED_PATH, "utf8");
  if (!hasExecutableSql(seedText)) {
    throw new InvoiceDatabaseError("MISSING_SEED", `Seed file is empty at ${SEED_PATH}.`);
  }

  const dbName = REVISION_DB_NAMES[revision];
  let enteredCallback = false;
  let callbackFailed = false;

  try {
    return await withDisposablePgCluster(bins, async ({ work, psql, isInterrupted }) => {
      try {
        psql("postgres", "-c", `CREATE DATABASE ${dbName}`);
      } catch (error) {
        throw classifyTaggedError(error, "CLUSTER_ERROR", `Failed to create database "${dbName}"`);
      }

      const bootstrapPath = join(work, "read-bootstrap.sql");
      const preflightPath = join(work, "read-preflight.sql");
      writeFileSync(bootstrapPath, READ_BOOTSTRAP_SQL, "utf8");
      writeFileSync(preflightPath, READ_PREFLIGHT_SQL, "utf8");

      try {
        psql(dbName, "-f", bootstrapPath);
      } catch (error) {
        throw classifyTaggedError(error, "CLUSTER_ERROR", `Failed to bootstrap auth helpers for "${revision}"`);
      }

      for (const migrationPath of migrationPaths) {
        try {
          psql(dbName, "-f", migrationPath);
        } catch (error) {
          throw classifyTaggedError(error, "CLUSTER_ERROR", `Failed to apply migration for "${revision}"`);
        }
      }

      try {
        psql(dbName, "-f", SEED_PATH);
      } catch (error) {
        throw classifyTaggedError(error, "CLUSTER_ERROR", `Failed to load seed data for "${revision}"`);
      }

      try {
        psql(dbName, "-f", preflightPath);
      } catch (error) {
        throw classifyTaggedError(error, "CLUSTER_ERROR", `Preflight verification failed for "${revision}"`);
      }

      let closed = false;
      function read(actorId) {
        if (closed) {
          throw new InvoiceDatabaseError("DATABASE_CLOSED", `Invoice database for "${revision}" is already closed.`);
        }
        if (isInterrupted()) {
          throw new InvoiceDatabaseError("CLUSTER_ERROR", "Invoice database read interrupted.");
        }
        if (typeof actorId !== "string" || !Object.hasOwn(INVOICE_ACTORS, actorId)) {
          throw new InvoiceDatabaseError(
            "INVALID_ACTOR",
            `Unknown actor "${String(actorId)}". Expected one of: ${Object.keys(INVOICE_ACTORS).join(", ")}.`,
          );
        }
        const actor = INVOICE_ACTORS[actorId];
        const queryPath = join(work, `read-${actor.id}.sql`);
        writeFileSync(queryPath, buildActorReadSql(actor), "utf8");
        let stdout;
        try {
          stdout = psql(dbName, "-f", queryPath);
        } catch (error) {
          const detail = summarizeSubprocessError(error, `Read query failed for actor "${actor.id}"`);
          if (detail.includes("LG_INVALID_SESSION:")) {
            throw new InvoiceDatabaseError("INVALID_SESSION", detail, { cause: error });
          }
          throw new InvoiceDatabaseError(
            "QUERY_FAILED",
            `Failed to read invoices as "${actor.id}": ${detail}`,
            { cause: error },
          );
        }
        return parseActorReadOutput(stdout, actor);
      }

      enteredCallback = true;
      try {
        return await callback({ revision, read });
      } catch (error) {
        callbackFailed = true;
        throw error;
      } finally {
        closed = true;
      }
    });
  } catch (error) {
    if (error instanceof InvoiceDatabaseError) throw error;
    if (callbackFailed) throw error;
    const code = enteredCallback ? "CLEANUP_ERROR" : "CLUSTER_ERROR";
    const message = enteredCallback
      ? `Failed to stop disposable PostgreSQL cluster: ${summarizeSubprocessError(error, "cleanup failed")}`
      : `Failed to start disposable PostgreSQL cluster: ${summarizeSubprocessError(error, "cluster setup failed")}`;
    throw new InvoiceDatabaseError(code, message, { cause: error });
  }
}
