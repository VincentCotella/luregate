import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { generatePgTapSql, runRlsChecks } from "./index.js";

function evalUsing(
  usingExpr: string,
  options?: {
    table?: string;
    ownerColumn?: string;
    roleClause?: string;
    command?: "SELECT" | "ALL";
    asPermissive?: boolean;
    allowAnonRead?: boolean;
  },
) {
  const dir = mkdtempSync(join(tmpdir(), "luregate-rls-owner-"));
  try {
    const table = options?.table ?? "records";
    const ownerColumn = options?.ownerColumn ?? "user_id";
    const roleClause = options?.roleClause ?? "TO authenticated";
    const command = options?.command ?? "SELECT";
    const permissive = options?.asPermissive ? "AS PERMISSIVE " : "";

    mkdirSync(join(dir, "migrations"), { recursive: true });
    writeFileSync(
      join(dir, "migrations/0001_init.sql"),
      [
        `CREATE TABLE public.${table} (id uuid PRIMARY KEY, ${ownerColumn} uuid NOT NULL, other_user_id uuid, status text, note text, is_shared boolean, deleted_at timestamptz, created_at date);`,
        `ALTER TABLE public.${table} ENABLE ROW LEVEL SECURITY;`,
        `CREATE POLICY "records_read" ON public.${table} ${permissive}FOR ${command} ${roleClause} USING (${usingExpr});`,
      ].join("\n"),
    );

    const findings = runRlsChecks(dir, "migrations", [
      { table, ownerColumn, allowAnonRead: options?.allowAnonRead },
    ]);
    assert.equal(findings.length, 1);
    return findings[0]!;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("accepts aliased subselect owner predicates and preserved owner forms (RLS-OK)", () => {
  const validExpressions: Array<[string, string, { ownerColumn?: string; asPermissive?: boolean; command?: "SELECT" | "ALL" }?]> = [
    ["pg_dump aliased subselect", "(SELECT auth.uid() AS uid) = user_id", { asPermissive: true }],
    ["double-parenthesized aliased subselect", "((SELECT auth.uid() AS uid) = user_id)", { asPermissive: true }],
    ["pg_dump spacing inside subselect", "(( SELECT auth.uid() AS uid) = user_id)"],
    ["quoted alias in subselect", '(SELECT auth.uid() AS "uid") = user_id'],
    ["implicit alias in subselect", "(SELECT auth.uid() uid) = user_id"],
    ["reversed aliased subselect", "user_id = (SELECT auth.uid() AS uid)"],
    ["unquoted names fold to lowercase", "AUTH.UID() = USER_ID"],
    ["direct auth.uid() on left", "auth.uid() = user_id"],
    ["direct auth.uid() on right", "user_id = auth.uid()"],
    ["unaliased subselect on left", "(select auth.uid()) = user_id"],
    ["unaliased subselect on right", "user_id = (select auth.uid())"],
    ["parenthesized operands", "((auth.uid()) = (user_id))"],
    ["table-qualified column", "records.user_id = (SELECT auth.uid() AS uid)"],
    ["schema-and-table-qualified column", "public.records.user_id = auth.uid()"],
    ["quoted table and column", '"records"."user_id" = (select auth.uid())'],
    ["quoted schema, table, and column", '"public"."records"."user_id" = (SELECT auth.uid() AS uid)'],
    ["quoted auth.uid() call", '"auth"."uid"() = "user_id"'],
    ["custom owner column", "(SELECT auth.uid() AS uid) = owner_id", { ownerColumn: "owner_id" }],
    ["mixed-case quoted owner column", '"ownerId" = (SELECT auth.uid() AS uid)', { ownerColumn: "ownerId" }],
    ["AND strengthening predicate on right", "(SELECT auth.uid() AS uid) = user_id AND deleted_at IS NULL"],
    ["AND strengthening predicate on left", "status = 'active' AND user_id = (SELECT auth.uid() AS uid)"],
    ["AND with grouped OR on secondary predicate", "(SELECT auth.uid() AS uid) = user_id AND (status = 'open' OR status = 'pending')"],
    ["AND with BETWEEN clause", "auth.uid() = user_id AND created_at BETWEEN '2026-01-01' AND '2026-12-31'"],
    ["AND with string literal containing OR and paren", "auth.uid() = user_id AND note = 'value ) OR true'"],
    [
      "OR where every branch guarantees owner equality",
      "((SELECT auth.uid() AS uid) = user_id AND status = 'draft') OR (user_id = auth.uid() AND status = 'published')",
    ],
    ["FOR ALL owner policy", "((SELECT auth.uid() AS uid) = user_id)", { command: "ALL" }],
  ];

  for (const [label, expr, opts] of validExpressions) {
    const finding = evalUsing(expr, opts);
    assert.equal(finding.ruleId, "RLS-OK", `${label}: ${expr}`);
    assert.equal(finding.status, "pass", `${label}: ${expr}`);
    assert.match(finding.summary, /No live database reads were executed/i);
  }
});

test("flags OR bypasses even when grouped, nested, or reversed (RLS-02)", () => {
  const leakyOrExpressions: Array<[string, string]> = [
    ["OR with IS NOT NULL", "(select auth.uid()) = user_id OR user_id IS NOT NULL"],
    ["OR with aliased subselect and boolean flag", "(SELECT auth.uid() AS uid) = user_id OR is_shared = true"],
    ["reversed OR with flag first", "is_shared = true OR (SELECT auth.uid() AS uid) = user_id"],
    ["grouped OR branches", "((select auth.uid()) = user_id) OR (is_shared = true)"],
    ["grouped and reversed OR branches", "((is_shared = true) OR ((SELECT auth.uid() AS uid) = user_id))"],
    ["OR bypass wrapped inside AND", "((select auth.uid()) = user_id OR is_shared = true) AND deleted_at IS NULL"],
    ["OR where only one branch checks owner", "(auth.uid() = user_id AND status = 'open') OR (status = 'public')"],
    ["OR without spaces around parens", "(auth.uid() = user_id)OR(is_shared = true)"],
    ["OR with different column in second branch", "auth.uid() = user_id OR auth.uid() = other_user_id"],
    ["OR with EXISTS bypass", "auth.uid() = user_id OR EXISTS (SELECT 1 FROM public.members)"],
    ["OR after quoted paren literal", "note = 'x)' OR (SELECT auth.uid() AS uid) = user_id"],
  ];

  for (const [label, expr] of leakyOrExpressions) {
    const finding = evalUsing(expr);
    assert.equal(finding.ruleId, "RLS-02", `${label}: ${expr}`);
    assert.equal(finding.status, "fail", `${label}: ${expr}`);
    assert.equal(finding.severity, "critical", `${label}: ${expr}`);
    assert.match(finding.summary, /No live database read was executed/i);
  }
});

test("rejects substring matches, prefixed columns, wrappers, negations, and unrecognized SQL (RLS-02)", () => {
  const nonOwnerExpressions: Array<[string, string]> = [
    ["different quoted column", 'auth.uid() = "USER_ID"'],
    ["different quoted function", '(SELECT auth."UID"() AS uid) = user_id'],
    ["different quoted schema", '"AUTH".uid() = user_id'],
    ["prefixed column on left", "other_user_id = auth.uid()"],
    ["prefixed column on right", "auth.uid() = other_user_id"],
    ["qualified prefixed column", "records.other_user_id = (SELECT auth.uid() AS uid)"],
    ["suffixed column", "auth.uid() = user_id_copy"],
    ["string literal substring", "note = 'auth.uid() = user_id'"],
    ["dollar-quoted literal substring", "note = $$auth.uid() = user_id$$"],
    ["string literal instead of column", "auth.uid() = 'user_id'"],
    ["COALESCE wrapper", "COALESCE(auth.uid() = user_id, true)"],
    ["EXISTS subquery only", "EXISTS (SELECT 1 FROM public.members WHERE members.user_id = auth.uid())"],
    ["negated parenthesized equality", "NOT (auth.uid() = user_id)"],
    ["negated equality without parens", "NOT auth.uid() = user_id"],
    ["IS NOT TRUE suffix", "(auth.uid() = user_id) IS NOT TRUE"],
    ["equals false suffix", "(auth.uid() = user_id) = false"],
    ["not-equal operator !=", "auth.uid() != user_id"],
    ["not-equal operator <>", "auth.uid() <> user_id"],
    ["AND inside CASE expression", "CASE WHEN true AND auth.uid() = user_id AND true THEN false ELSE true END"],
    ["auth.uid() compared to itself", "(SELECT auth.uid() AS uid) = auth.uid()"],
    ["owner column compared to itself", "user_id = user_id"],
    ["subselect with FROM clause", "(SELECT auth.uid() FROM public.members) = user_id"],
    ["subselect with WHERE clause", "(SELECT auth.uid() WHERE false) = user_id"],
    ["unparenthesized SELECT", "SELECT auth.uid() = user_id"],
    ["dangling AND", "auth.uid() = user_id AND"],
    ["unbalanced brackets", "auth.uid() = user_id AND status = ARRAY['open'"],
    ["unclosed CASE", "auth.uid() = user_id AND CASE WHEN true THEN true"],
  ];

  for (const [label, expr] of nonOwnerExpressions) {
    const finding = evalUsing(expr);
    assert.equal(finding.ruleId, "RLS-02", `${label}: ${expr}`);
    assert.equal(finding.status, "fail", `${label}: ${expr}`);
  }

  for (const [label, expr] of [
    ["excessive nesting", "(".repeat(2000) + "auth.uid() = user_id" + ")".repeat(2000)],
    ["unbalanced parentheses in USING", "auth.uid() = user_id AND (status = 'open'"],
    ["unterminated quote in USING", 'auth.uid() = "user_id'],
  ] as const) {
    const finding = evalUsing(expr);
    assert.equal(finding.status, "fail", `${label}: ${expr}`);
    assert.notEqual(finding.ruleId, "RLS-OK", `${label}: ${expr}`);
  }
});

test("preserves non-target RLS verdicts (RLS-03, RLS-04) and pgTAP generation", () => {
  const denyAll = evalUsing("false");
  assert.equal(denyAll.ruleId, "RLS-03");
  assert.equal(denyAll.status, "fail");

  const leakyPublic = evalUsing("(SELECT auth.uid() AS uid) = user_id OR is_shared = true", {
    roleClause: "TO public",
  });
  assert.equal(leakyPublic.ruleId, "RLS-04");
  assert.equal(leakyPublic.status, "fail");

  const validPublic = evalUsing("((SELECT auth.uid() AS uid) = user_id)", {
    roleClause: "TO public",
  });
  assert.equal(validPublic.ruleId, "RLS-OK");
  assert.equal(validPublic.status, "pass");

  const pgTap = generatePgTapSql({ table: "records", ownerColumn: "user_id" });
  assert.match(pgTap, /SELECT plan\(6\);/);
  assert.match(pgTap, /FROM public\.records WHERE user_id = /);
});
