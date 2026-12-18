import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import type { Finding, PrivateTableRule } from "../types.js";

interface PolicyState {
  name: string;
  command: "all" | "select" | "insert" | "update" | "delete";
  roles: string[];
  usingExpr: string;
  file: string;
}

interface TableState {
  exists: boolean;
  rlsEnabled: boolean;
  policies: Map<string, PolicyState>;
  lastTouchedFile?: string;
}

function stripSqlComments(sql: string): string {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--[^\n]*/g, " ");
}

function normalizeIdentifier(raw: string): string {
  return raw.trim().replace(/^["`]|["`]$/g, "").toLowerCase();
}

function normalizeTableKey(rawTable: string, defaultSchema = "public"): string {
  const parts = rawTable
    .trim()
    .split(".")
    .map((p) => normalizeIdentifier(p))
    .filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  }
  return `${defaultSchema.toLowerCase()}.${parts[0] ?? ""}`;
}

function splitSqlStatements(sql: string): string[] {
  const cleaned = stripSqlComments(sql);
  return cleaned
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function extractParenExpr(statement: string, keyword: "USING" | "WITH CHECK"): string | null {
  const regex = new RegExp(`\\b${keyword.replace(" ", "\\s+")}\\s*\\(`, "i");
  const match = regex.exec(statement);
  if (!match) return null;

  let depth = 0;
  const start = match.index + match[0].length - 1;
  for (let i = start; i < statement.length; i++) {
    const ch = statement[i];
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) {
        return statement.slice(start + 1, i).trim();
      }
    }
  }
  return null;
}

function parseMigrations(targetDir: string, migrationsDir: string): {
  files: string[];
  tables: Map<string, TableState>;
  missingDir: boolean;
} {
  const absMigrationsDir = resolve(targetDir, migrationsDir);
  if (!existsSync(absMigrationsDir) || !statSync(absMigrationsDir).isDirectory()) {
    return { files: [], tables: new Map(), missingDir: true };
  }

  const files = readdirSync(absMigrationsDir)
    .filter((f) => f.toLowerCase().endsWith(".sql"))
    .sort((a, b) => a.localeCompare(b));

  const tables = new Map<string, TableState>();

  const getOrCreate = (key: string): TableState => {
    let state = tables.get(key);
    if (!state) {
      state = { exists: false, rlsEnabled: false, policies: new Map() };
      tables.set(key, state);
    }
    return state;
  };

  for (const filename of files) {
    const fullPath = join(absMigrationsDir, filename);
    const relPath = relative(targetDir, fullPath);
    const content = readFileSync(fullPath, "utf8");
    const statements = splitSqlStatements(content);

    for (const stmt of statements) {
      const createTableMatch = /^CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_".]+)/i.exec(stmt);
      if (createTableMatch?.[1]) {
        const key = normalizeTableKey(createTableMatch[1]);
        const state = getOrCreate(key);
        state.exists = true;
        state.lastTouchedFile = relPath;
        continue;
      }

      const alterRlsMatch =
        /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_".]+)\s+(ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY\b/i.exec(
          stmt,
        );
      if (alterRlsMatch?.[1] && alterRlsMatch[2]) {
        const key = normalizeTableKey(alterRlsMatch[1]);
        const state = getOrCreate(key);
        state.rlsEnabled = alterRlsMatch[2].toUpperCase() === "ENABLE";
        state.lastTouchedFile = relPath;
        continue;
      }

      const dropPolicyMatch =
        /^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_".]+)/i.exec(
          stmt,
        );
      if (dropPolicyMatch?.[3]) {
        const policyName = normalizeIdentifier(dropPolicyMatch[1] ?? dropPolicyMatch[2] ?? "");
        const key = normalizeTableKey(dropPolicyMatch[3]);
        const state = getOrCreate(key);
        state.policies.delete(policyName);
        state.lastTouchedFile = relPath;
        continue;
      }

      const createPolicyMatch =
        /^CREATE\s+POLICY\s+(?:"([^"]+)"|([a-zA-Z0-9_]+))\s+ON\s+([a-zA-Z0-9_".]+)([\s\S]*)$/i.exec(stmt);
      if (createPolicyMatch?.[3]) {
        const rawPolicyName = createPolicyMatch[1] ?? createPolicyMatch[2] ?? "";
        const policyName = normalizeIdentifier(rawPolicyName);
        const key = normalizeTableKey(createPolicyMatch[3]);
        const rest = createPolicyMatch[4] ?? "";

        const forMatch = /\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b/i.exec(rest);
        const command = (forMatch?.[1]?.toLowerCase() ?? "all") as PolicyState["command"];

        const toMatch = /\bTO\s+([a-zA-Z0-9_,\s"]+?)(?=\s+\b(?:USING|WITH\s+CHECK)\b|$)/i.exec(rest);
        const roles = toMatch?.[1]
          ? toMatch[1]
              .split(",")
              .map((r) => normalizeIdentifier(r))
              .filter(Boolean)
          : ["public"];

        const usingExpr = extractParenExpr(rest, "USING") ?? "";

        const state = getOrCreate(key);
        state.policies.set(policyName, {
          name: rawPolicyName,
          command,
          roles,
          usingExpr,
          file: relPath,
        });
        state.lastTouchedFile = relPath;
      }
    }
  }

  return { files, tables, missingDir: false };
}

function isAlwaysTrueExpr(expr: string): boolean {
  const compact = expr.replace(/\s+/g, " ").trim().toLowerCase();
  return (
    compact === "true" ||
    compact === "(true)" ||
    compact === "1 = 1" ||
    compact === "1=1"
  );
}

function isAlwaysFalseExpr(expr: string): boolean {
  const compact = expr.replace(/\s+/g, " ").trim().toLowerCase();
  return (
    compact === "" ||
    compact === "false" ||
    compact === "(false)" ||
    compact === "1 = 0" ||
    compact === "1=0"
  );
}

function hasOwnerEqualityCheck(expr: string, ownerColumn: string): boolean {
  const compact = expr.replace(/\s+/g, " ").trim().toLowerCase();
  const col = ownerColumn.toLowerCase();

  if (/\bor\s+(?:true|1\s*=\s*1)\b/i.test(compact)) {
    return false;
  }

  const authUid = `(?:\\(\\s*select\\s+auth\\.uid\\(\\)\\s*\\)|auth\\.uid\\(\\))`;
  const colRef = `(?:[a-z0-9_]+\\.)?"?${col.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"?`;

  const leftMatch = new RegExp(`${authUid}\\s*=\\s*${colRef}`, "i");
  const rightMatch = new RegExp(`${colRef}\\s*=\\s*${authUid}`, "i");

  return leftMatch.test(compact) || rightMatch.test(compact);
}

export function runRlsChecks(
  targetDir: string,
  migrationsDir: string,
  privateTables: PrivateTableRule[],
): Finding[] {
  const findings: Finding[] = [];
  if (privateTables.length === 0) {
    findings.push({
      ruleId: "RLS-00",
      category: "rls",
      status: "incomplete",
      severity: "high",
      title: "Incomplete static SQL RLS check",
      summary: "No private tables were declared for static SQL migration analysis.",
      evidence:
        "Static SQL migration analysis received 0 declared private tables; an empty table list never counts as passing.",
    });
    return findings;
  }

  const { files, tables, missingDir } = parseMigrations(targetDir, migrationsDir);

  if (missingDir || files.length === 0) {
    findings.push({
      ruleId: "RLS-00",
      category: "rls",
      status: "incomplete",
      severity: "high",
      title: "Incomplete static SQL RLS check",
      summary: missingDir
        ? `Static SQL migration analysis could not run because migrations directory "${migrationsDir}" was not found.`
        : `Static SQL migration analysis could not run because no SQL files were found in "${migrationsDir}".`,
      evidence: missingDir
        ? `Migrations directory "${migrationsDir}" does not exist; a missing directory never counts as passing.`
        : `0 SQL files found in "${migrationsDir}"; an empty migrations directory never counts as passing.`,
      assistantPrompt:
        `Check the migrationsDir path in luregate.config.json and ensure Supabase SQL migrations exist in "${migrationsDir}". Then re-run luregate check.`,
    });
    return findings;
  }

  for (const rule of privateTables) {
    const schema = rule.schema ?? "public";
    const key = normalizeTableKey(rule.table, schema);
    const label = rule.label ?? rule.table;
    const state = tables.get(key);

    if (!state || !state.exists) {
      findings.push({
        ruleId: "RLS-00",
        category: "rls",
        status: "incomplete",
        severity: "high",
        title: `Declared table "${label}" not found in SQL migrations`,
        summary: `Static SQL migration analysis found no CREATE TABLE statement for declared table "${key}".`,
        evidence: `Static SQL analysis scanned ${files.length} migration file(s) in "${migrationsDir}" and found no CREATE TABLE statement for "${key}".`,
        assistantPrompt:
          `Verify the table name "${rule.table}" in luregate.config.json or add its CREATE TABLE migration under ${migrationsDir}. Then re-run luregate check.`,
      });
      continue;
    }

    if (!state.rlsEnabled) {
      findings.push({
        ruleId: "RLS-01",
        category: "rls",
        status: "fail",
        severity: "critical",
        title: `RLS not enabled in SQL migrations for "${label}"`,
        summary: `Static SQL migration analysis found that Row Level Security (RLS) is not enabled on "${key}". Without ENABLE ROW LEVEL SECURITY, PostgreSQL does not enforce row-level policies on this table; no live database query was executed.`,
        evidence: `Static SQL analysis of ${files.length} migration file(s) found no active "ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY" statement in the final migration state.`,
        file: state.lastTouchedFile,
        assistantPrompt:
          `Enable Row Level Security (ENABLE ROW LEVEL SECURITY) on "${key}" and add a SELECT policy for the authenticated role using (select auth.uid()) = ${rule.ownerColumn}. Preserve owner access, keep all tests intact, and re-run luregate check.`,
      });
      continue;
    }

    const selectPolicies = [...state.policies.values()].filter(
      (p) => p.command === "select" || p.command === "all",
    );

    const anonPolicies = selectPolicies.filter(
      (p) => p.roles.includes("anon") || p.roles.includes("public"),
    );

    const authPolicies = selectPolicies.filter(
      (p) => p.roles.includes("authenticated") || p.roles.includes("public"),
    );

    if (!rule.allowAnonRead) {
      const leakyAnon = anonPolicies.find(
        (p) =>
          !isAlwaysFalseExpr(p.usingExpr) &&
          (isAlwaysTrueExpr(p.usingExpr) || !hasOwnerEqualityCheck(p.usingExpr, rule.ownerColumn)),
      );
      if (leakyAnon) {
        findings.push({
          ruleId: "RLS-04",
          category: "rls",
          status: "fail",
          severity: "critical",
          title: `Permissive anon/public SELECT policy in SQL migrations for "${label}"`,
          summary: `Static SQL migration analysis found active ${leakyAnon.command.toUpperCase()} policy "${leakyAnon.name}" on "${key}" targeting ${leakyAnon.roles.join(", ")} without an auth.uid() = ${rule.ownerColumn} owner predicate. No live database read was executed.`,
          evidence: `Static SQL analysis: policy "${leakyAnon.name}" (FOR ${leakyAnon.command.toUpperCase()}, TO ${leakyAnon.roles.join(", ")}) on "${key}" has USING (${leakyAnon.usingExpr || "<empty>"}) without auth.uid() = ${rule.ownerColumn} while allowAnonRead is not enabled.`,
          file: leakyAnon.file,
          assistantPrompt:
            `Restrict SELECT policy "${leakyAnon.name}" on "${key}" to the authenticated role only and enforce (select auth.uid()) = ${rule.ownerColumn}. Preserve owner access, keep all tests, and re-run luregate check.`,
        });
        continue;
      }
    }

    const leakyAuth = authPolicies.find(
      (p) =>
        !isAlwaysFalseExpr(p.usingExpr) &&
        !hasOwnerEqualityCheck(p.usingExpr, rule.ownerColumn),
    );
    if (leakyAuth) {
      findings.push({
        ruleId: "RLS-02",
        category: "rls",
        status: "fail",
        severity: "critical",
        title: `SELECT policy missing owner predicate in SQL migrations for "${label}"`,
        summary: `Static SQL migration analysis found active ${leakyAuth.command.toUpperCase()} policy "${leakyAuth.name}" on "${key}" targeting ${leakyAuth.roles.join(", ")} without an auth.uid() = ${rule.ownerColumn} owner predicate. No live database read was executed.`,
        evidence: `Static SQL analysis: policy "${leakyAuth.name}" (FOR ${leakyAuth.command.toUpperCase()}, TO ${leakyAuth.roles.join(", ")}) on "${key}" has USING (${leakyAuth.usingExpr || "<empty>"}) without auth.uid() = ${rule.ownerColumn}.`,
        file: leakyAuth.file,
        assistantPrompt:
          `Update the SELECT policy on "${key}" to require (select auth.uid()) = ${rule.ownerColumn} for the authenticated role. Preserve owner access, keep existing roles and tests, explain the change, and re-run luregate check.`,
      });
      continue;
    }

    const validOwnerPolicies = authPolicies.filter(
      (p) => !isAlwaysFalseExpr(p.usingExpr) && hasOwnerEqualityCheck(p.usingExpr, rule.ownerColumn),
    );
    if (validOwnerPolicies.length === 0) {
      findings.push({
        ruleId: "RLS-03",
        category: "rls",
        status: "fail",
        severity: "high",
        title: `No owner-scoped SELECT policy in SQL migrations for "${label}"`,
        summary: `Static SQL migration analysis found RLS enabled on "${key}", but no active SELECT/ALL policy for authenticated or public includes a non-false auth.uid() = ${rule.ownerColumn} predicate (no matching read policy in parsed migrations; no live database query was executed).`,
        evidence:
          authPolicies.length === 0
            ? `Static SQL analysis: RLS is enabled on "${key}" with 0 active SELECT/ALL policies for authenticated or public.`
            : `Static SQL analysis: RLS is enabled on "${key}", and active authenticated/public SELECT/ALL policy(ies) (${authPolicies.map((p) => `"${p.name}" USING (${p.usingExpr || "<empty>"})`).join(", ")}) use an empty or always-false USING expression.`,
        file: state.lastTouchedFile,
        assistantPrompt:
          `Add a SELECT policy on "${key}" for the authenticated role with USING ((select auth.uid()) = ${rule.ownerColumn}) so owners can query their own rows under RLS while preventing cross-tenant and anonymous access. Keep existing tests and re-run luregate check.`,
      });
      continue;
    }

    const activeNames = validOwnerPolicies.map((p) => `"${p.name}"`).join(", ");
    const policyDetails = validOwnerPolicies
      .map((p) => `"${p.name}" (FOR ${p.command.toUpperCase()}, TO ${p.roles.join(", ")}, USING (${p.usingExpr}))`)
      .join("; ");
    findings.push({
      ruleId: "RLS-OK",
      category: "rls",
      status: "pass",
      severity: "info",
      title: `Static SQL RLS policy check passed for "${label}"`,
      summary: `Static SQL migration analysis found RLS enabled on "${key}" with owner-scoped SELECT/ALL policy ${activeNames} matching auth.uid() = ${rule.ownerColumn} and no flagged permissive SELECT/ALL policies. No live database reads were executed.`,
      evidence: `Static SQL analysis of ${files.length} migration file(s): ENABLE ROW LEVEL SECURITY is active on "${key}" with policy ${policyDetails}.`,
      file: validOwnerPolicies[0]?.file,
    });
  }

  return findings;
}

/**
 * Generates a deterministic pgTAP SQL test script for a private table
 * testing all 6 matrix assertions: Alice->Alice, Alice->Bob, Bob->Bob, Bob->Alice, Anon->Alice, Anon->Bob.
 */
export function generatePgTapSql(rule: PrivateTableRule): string {
  const schema = rule.schema ?? "public";
  const qualified = `${schema}.${rule.table}`;
  const col = rule.ownerColumn;

  return `-- pgTAP RLS test generated by Luregate for ${qualified}
-- Verifies: Alice->Alice (1), Alice->Bob (0), Bob->Bob (1), Bob->Alice (0), Anon->Alice (0), Anon->Bob (0)
BEGIN;

SELECT plan(6);

CREATE TEMP TABLE _luregate_ids (
  alice_id uuid,
  bob_id uuid
);
INSERT INTO _luregate_ids VALUES (
  '11111111-1111-1111-1111-111111111111',
  '22222222-2222-2222-2222-222222222222'
);

-- Alice context (authenticated)
SET LOCAL ROLE authenticated;
SELECT set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);

SELECT results_eq(
  $$ SELECT count(*)::int FROM ${qualified} WHERE ${col} = '11111111-1111-1111-1111-111111111111' $$,
  ARRAY[1],
  'Alice can read her own row in ${qualified}'
);

SELECT results_eq(
  $$ SELECT count(*)::int FROM ${qualified} WHERE ${col} = '22222222-2222-2222-2222-222222222222' $$,
  ARRAY[0],
  'Alice cannot read Bob''s row in ${qualified}'
);

-- Bob context (authenticated)
SELECT set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);

SELECT results_eq(
  $$ SELECT count(*)::int FROM ${qualified} WHERE ${col} = '22222222-2222-2222-2222-222222222222' $$,
  ARRAY[1],
  'Bob can read his own row in ${qualified}'
);

SELECT results_eq(
  $$ SELECT count(*)::int FROM ${qualified} WHERE ${col} = '11111111-1111-1111-1111-111111111111' $$,
  ARRAY[0],
  'Bob cannot read Alice''s row in ${qualified}'
);

-- Anonymous context (anon)
RESET ROLE;
SET LOCAL ROLE anon;
SELECT set_config('request.jwt.claims', '{}', true);

SELECT results_eq(
  $$ SELECT count(*)::int FROM ${qualified} WHERE ${col} = '11111111-1111-1111-1111-111111111111' $$,
  ARRAY[0],
  'Anonymous visitor cannot read Alice''s row'
);

SELECT results_eq(
  $$ SELECT count(*)::int FROM ${qualified} WHERE ${col} = '22222222-2222-2222-2222-222222222222' $$,
  ARRAY[0],
  'Anonymous visitor cannot read Bob''s row'
);

SELECT * FROM finish();
ROLLBACK;
`;
}
