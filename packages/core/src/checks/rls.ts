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

const SQL_OP_CHAR = /[!<>=:+\-*/~@#^&|?%`]/;
const AUTH_UID_CALL = `auth\\s*\\.\\s*uid\\s*\\(\\s*\\)`;
const AUTH_UID_DIRECT_RE = new RegExp(`^${AUTH_UID_CALL}$`, "i");
const AUTH_UID_SUBSELECT_RE = new RegExp(
  `^select\\s+(?:${AUTH_UID_CALL}|\\(\\s*${AUTH_UID_CALL}\\s*\\))(?:\\s+(?:(as)\\s+)?([a-z_][a-z0-9_$]*|"(?:[^"]|"")+"))?$`,
  "i",
);
const SUBSELECT_CLAUSE_KEYWORDS = new Set([
  "from",
  "where",
  "group",
  "having",
  "order",
  "limit",
  "offset",
  "union",
  "intersect",
  "except",
  "for",
  "fetch",
  "window",
  "into",
]);

function isIdentChar(ch: string): boolean {
  return /[a-zA-Z0-9_$]/.test(ch);
}

function isPrecededByDot(input: string, index: number): boolean {
  let i = index - 1;
  while (i >= 0 && /\s/.test(input[i]!)) {
    i--;
  }
  return i >= 0 && input[i] === ".";
}

function advanceQuoted(input: string, index: number): number {
  const ch = input[index];
  if (ch === "'" || ch === '"') {
    const isEscapeString =
      ch === "'" &&
      index > 0 &&
      (input[index - 1] === "e" || input[index - 1] === "E") &&
      (index === 1 || !isIdentChar(input[index - 2]!));
    let i = index + 1;
    while (i < input.length) {
      if (isEscapeString && input[i] === "\\") {
        i += 2;
        continue;
      }
      if (input[i] === ch) {
        if (input[i + 1] === ch) {
          i += 2;
          continue;
        }
        return i + 1;
      }
      i++;
    }
    return -1;
  }

  if (ch === "$" && (index === 0 || !isIdentChar(input[index - 1]!))) {
    const tagMatch = /^\$(?:[a-zA-Z_][a-zA-Z0-9_]*)?\$/.exec(input.slice(index));
    if (tagMatch) {
      const tag = tagMatch[0];
      const end = input.indexOf(tag, index + tag.length);
      return end === -1 ? -1 : end + tag.length;
    }
  }

  return index;
}

function extractParenExpr(statement: string, keyword: "USING" | "WITH CHECK"): string | null {
  const regex = new RegExp(`\\b${keyword.replace(" ", "\\s+")}\\s*\\(`, "i");
  const match = regex.exec(statement);
  if (!match) return null;

  let depth = 0;
  const start = match.index + match[0].length - 1;
  for (let i = start; i < statement.length; i++) {
    const next = advanceQuoted(statement, i);
    if (next === -1) return null;
    if (next !== i) {
      i = next - 1;
      continue;
    }
    const ch = statement[i];
    // Bound the nesting handled by the recursive owner predicate check.
    if (ch === "(") {
      if (++depth > 128) return null;
    } else if (ch === ")") {
      depth--;
      if (depth === 0) {
        return statement.slice(start + 1, i).trim();
      }
    }
  }
  return null;
}

function parseMigrations(targetDir: string, migrationsDir: string, assertCheckPath?: (path: string) => void): {
  files: string[];
  tables: Map<string, TableState>;
  missingDir: boolean;
} {
  const absMigrationsDir = resolve(targetDir, migrationsDir);
  assertCheckPath?.(absMigrationsDir);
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
    assertCheckPath?.(fullPath);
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

function readIdentEnd(input: string, start: number): number {
  let end = start + 1;
  while (end < input.length && isIdentChar(input[end]!)) {
    end++;
  }
  return end;
}

function scanTopLevel(
  input: string,
  onWord?: (word: string, start: number, end: number) => boolean | void,
  onChar?: (ch: string, index: number) => boolean | void,
): boolean {
  let parenDepth = 0;
  let bracketDepth = 0;
  let caseDepth = 0;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    const next = advanceQuoted(input, i);
    if (next === -1) return false;
    if (next !== i) {
      i = next - 1;
      continue;
    }

    if (ch === "(") parenDepth++;
    else if (ch === ")") {
      if (parenDepth === 0) return false;
      parenDepth--;
    } else if (ch === "[") bracketDepth++;
    else if (ch === "]") {
      if (bracketDepth === 0) return false;
      bracketDepth--;
    } else if (isIdentChar(ch)) {
      const end = readIdentEnd(input, i);
      if (!isPrecededByDot(input, i)) {
        const word = input.slice(i, end).toUpperCase();
        if (word === "CASE") {
          caseDepth++;
        } else if (word === "END") {
          if (caseDepth === 0) return false;
          caseDepth--;
        } else if (parenDepth === 0 && bracketDepth === 0 && caseDepth === 0) {
          if (onWord?.(word, i, end) === false) return false;
        }
      }
      i = end - 1;
    } else if (parenDepth === 0 && bracketDepth === 0 && caseDepth === 0) {
      if (onChar?.(ch, i) === false) return false;
    }
  }

  return parenDepth === 0 && bracketDepth === 0 && caseDepth === 0;
}

function stripOuterParens(expr: string): string {
  let current = expr.trim();
  while (current.startsWith("(") && current.endsWith(")")) {
    let depth = 0;
    let wrapsWhole = true;
    for (let i = 0; i < current.length; i++) {
      const next = advanceQuoted(current, i);
      if (next === -1) return current;
      if (next !== i) {
        i = next - 1;
        continue;
      }
      const ch = current[i];
      if (ch === "(") depth++;
      else if (ch === ")") {
        depth--;
        if (depth === 0 && i < current.length - 1) {
          wrapsWhole = false;
          break;
        }
      }
    }
    if (!wrapsWhole || depth !== 0) break;
    current = current.slice(1, -1).trim();
  }
  return current;
}

function splitTopLevelLogical(expr: string, operator: "OR" | "AND"): string[] | null {
  let pendingBetween = false;
  const parts: string[] = [];
  let partStart = 0;

  const ok = scanTopLevel(expr, (word, start, end) => {
    if (word === "BETWEEN") {
      pendingBetween = true;
    } else if (word === "AND" && pendingBetween) {
      pendingBetween = false;
    } else if (word === operator) {
      const segment = expr.slice(partStart, start).trim();
      if (!segment) return false;
      parts.push(segment);
      partStart = end;
      pendingBetween = false;
    }
  });

  if (!ok) return null;
  const tail = expr.slice(partStart).trim();
  if (!tail) return null;
  parts.push(tail);
  return parts;
}

function splitSingleTopLevelEquals(expr: string): [string, string] | null {
  let eqIndex = -1;

  const ok = scanTopLevel(expr, undefined, (ch, index) => {
    if (ch !== "=") return;
    const prev = index > 0 ? expr[index - 1]! : "";
    const after = index + 1 < expr.length ? expr[index + 1]! : "";
    if (SQL_OP_CHAR.test(prev) || SQL_OP_CHAR.test(after)) return;
    if (eqIndex !== -1) return false;
    eqIndex = index;
  });

  if (!ok || eqIndex === -1) return null;
  const lhs = expr.slice(0, eqIndex).trim();
  const rhs = expr.slice(eqIndex + 1).trim();
  return lhs && rhs ? [lhs, rhs] : null;
}

function isAuthUidExpr(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  const unwrapped = stripOuterParens(trimmed);

  // Only strip quotes from exact lowercase names. "UID" can be a different function.
  const normalized = unwrapped.replace(/"(auth|uid)"/g, "$1");
  if (AUTH_UID_DIRECT_RE.test(normalized)) {
    return true;
  }

  if (unwrapped !== trimmed) {
    const match = AUTH_UID_SUBSELECT_RE.exec(normalized);
    if (match) {
      const asKeyword = match[1];
      const alias = match[2];
      if (!alias || asKeyword || alias.startsWith('"')) {
        return true;
      }
      return !SUBSELECT_CLAUSE_KEYWORDS.has(alias.toLowerCase());
    }
  }

  return false;
}

const OWNER_REF_RE = /^(?:(?:"(?:[^"]|"")+"|[a-z0-9_]+)\s*\.\s*){0,2}("(?:[^"]|"")+"|[a-z0-9_]+)$/i;

function isOwnerColumnRef(raw: string, ownerColumn: string): boolean {
  const name = OWNER_REF_RE.exec(stripOuterParens(raw))?.[1];
  if (!name) return false;
  return name.startsWith('"')
    ? name.slice(1, -1).replace(/""/g, '"') === ownerColumn
    : name.toLowerCase() === ownerColumn.toLowerCase();
}

function isAtomicOwnerEquality(expr: string, ownerColumn: string): boolean {
  const pair = splitSingleTopLevelEquals(expr);
  if (!pair) return false;
  const [lhs, rhs] = pair;
  return (
    (isAuthUidExpr(lhs) && isOwnerColumnRef(rhs, ownerColumn)) ||
    (isOwnerColumnRef(lhs, ownerColumn) && isAuthUidExpr(rhs))
  );
}

function hasOwnerEqualityCheck(expr: string, ownerColumn: string): boolean {
  const unwrapped = stripOuterParens(expr);
  if (!unwrapped) return false;

  // AND binds more tightly. Each alternative must enforce ownership, while
  // a single required conjunct can enforce it for the entire branch.
  const orBranches = splitTopLevelLogical(unwrapped, "OR");
  if (!orBranches) return false;
  if (orBranches.length > 1) {
    return orBranches.every((branch) => hasOwnerEqualityCheck(branch, ownerColumn));
  }

  const andBranches = splitTopLevelLogical(unwrapped, "AND");
  if (!andBranches) return false;
  if (andBranches.length > 1) {
    return andBranches.some((branch) => hasOwnerEqualityCheck(branch, ownerColumn));
  }

  return isAtomicOwnerEquality(unwrapped, ownerColumn);
}

export function runRlsChecks(
  targetDir: string,
  migrationsDir: string,
  privateTables: PrivateTableRule[],
  assertCheckPath?: (path: string) => void,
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
        "Static SQL analysis requires at least one table and owner column.",
    });
    return findings;
  }

  const { files, tables, missingDir } = parseMigrations(targetDir, migrationsDir, assertCheckPath);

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
        ? `No migrations directory at "${migrationsDir}".`
        : `0 SQL files found in "${migrationsDir}".`,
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
        summary: `Static SQL analysis found no active RLS setting for "${key}". No live database query was executed.`,
        evidence: `No active ALTER TABLE ${key} ENABLE ROW LEVEL SECURITY in ${files.length} migration file(s).`,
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
          summary: `Static SQL analysis could not match the owner rule auth.uid() = ${rule.ownerColumn} in policy "${leakyAnon.name}". No live database read was executed.`,
          evidence: `Policy "${leakyAnon.name}" on "${key}" (FOR ${leakyAnon.command.toUpperCase()}, TO ${leakyAnon.roles.join(", ")}) has USING (${leakyAnon.usingExpr || "<empty>"}).`,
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
        title: `SELECT policy does not match the owner rule for "${label}"`,
        summary: `Static SQL analysis could not match the owner rule auth.uid() = ${rule.ownerColumn} in policy "${leakyAuth.name}". No live database read was executed.`,
        evidence: `Policy "${leakyAuth.name}" on "${key}" (FOR ${leakyAuth.command.toUpperCase()}, TO ${leakyAuth.roles.join(", ")}) has USING (${leakyAuth.usingExpr || "<empty>"}).`,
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
        summary: `Static SQL analysis found RLS enabled on "${key}" without a matching owner policy for authenticated users. No live database query was executed.`,
        evidence:
          authPolicies.length === 0
            ? `0 active SELECT/ALL policies for authenticated or public on "${key}".`
            : `Empty or always-false USING expressions in ${authPolicies.map((p) => `"${p.name}" USING (${p.usingExpr || "<empty>"})`).join(", ")}.`,
        file: state.lastTouchedFile,
        assistantPrompt:
          `Add a SELECT policy on "${key}" for the authenticated role with USING ((select auth.uid()) = ${rule.ownerColumn}) so owners can query their own rows under RLS while preventing cross-tenant and anonymous access. Keep existing tests and re-run luregate check.`,
      });
      continue;
    }

    const policyDetails = validOwnerPolicies
      .map((p) => `"${p.name}" (FOR ${p.command.toUpperCase()}, TO ${p.roles.join(", ")})`)
      .join(", ");
    findings.push({
      ruleId: "RLS-OK",
      category: "rls",
      status: "pass",
      severity: "info",
      title: `Static SQL RLS policy check passed for "${label}"`,
      summary: `Static SQL analysis matched auth.uid() = ${rule.ownerColumn} on "${key}". No live database reads were executed.`,
      evidence: `ENABLE ROW LEVEL SECURITY on "${key}" with ${policyDetails}.`,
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
