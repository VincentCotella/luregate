import assert from "node:assert/strict";
import test from "node:test";
import { buildFindingInsight } from "./ui-insights.js";

test("buildFindingInsight extracts structured RLS-02 policy facts and current vs expected diff", () => {
  const insight = buildFindingInsight({
    ruleId: "RLS-02",
    category: "rls",
    status: "fail",
    severity: "critical",
    title: 'SELECT policy does not match the owner rule for "invoices"',
    summary: 'Static SQL analysis could not match the owner rule auth.uid() = user_id in policy "allow_authenticated_read_invoices". No live database read was executed.',
    evidence: 'Policy "allow_authenticated_read_invoices" on "public.invoices" (FOR SELECT, TO authenticated) has USING (true).',
    file: "supabase/migrations/001_invoices.sql",
    evidenceKind: "static-sql",
  });

  assert.equal(insight.verification.staticOnly, true);
  assert.match(insight.impact, /authenticated user/i);
  assert.deepEqual(insight.facts.map(f => [f.label, f.value]), [
    ["Table", "public.invoices"],
    ["Policy", "allow_authenticated_read_invoices"],
    ["Command", "SELECT"],
    ["Roles", "authenticated"],
    ["Risk pattern", "Always-true predicate"],
  ]);
  assert.equal(insight.diff?.currentValue, "USING (true)");
  assert.equal(insight.diff?.expectedValue, "USING ((select auth.uid()) = user_id)");
  assert.equal(insight.verifyCommand, "luregate check");
});

test("buildFindingInsight flags anon/public roles on RLS-04 without claiming live execution", () => {
  const insight = buildFindingInsight({
    ruleId: "RLS-04",
    category: "rls",
    status: "fail",
    severity: "critical",
    title: 'Permissive anon/public SELECT policy in SQL migrations for "invoices"',
    summary: 'Static SQL analysis could not match the owner rule auth.uid() = owner_id in policy "public_read". No live database read was executed.',
    evidence: 'Policy "public_read" on "public.invoices" (FOR SELECT, TO anon, public) has USING (true).',
    file: "supabase/migrations/001_invoices.sql",
  });

  assert.equal(insight.verification.staticOnly, true);
  assert.equal(insight.facts.find(f => f.label === "Roles")?.tone, "danger");
  assert.match(insight.diff?.expectedValue ?? "", /owner_id/);
});

test("buildFindingInsight parses SEC-01 browser prefix and redacted value safely", () => {
  const insight = buildFindingInsight({
    ruleId: "SEC-01",
    category: "secrets",
    status: "fail",
    severity: "critical",
    sourceTool: "luregate-secrets",
    title: "Server secret exposed to browser (NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY)",
    summary: "Variable will be bundled into client-side code.",
    evidence: ".env.example:3 -> NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=sb_secre***901",
    file: ".env.example",
    line: 3,
    evidenceKind: "secret-scan",
  });

  assert.equal(insight.facts.find(f => f.label === "Variable")?.value, "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY");
  assert.equal(insight.facts.find(f => f.label === "Exposure vector")?.value, "Public prefix NEXT_PUBLIC_");
  assert.equal(insight.facts.find(f => f.label === "Redacted value")?.value, "sb_secre***901");
  assert.equal(insight.diff?.currentValue, "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY");
  assert.equal(insight.diff?.expectedValue, "SUPABASE_SERVICE_ROLE_KEY");
});

test("buildFindingInsight provides config and incomplete fallbacks without fabricating evidence", () => {
  const configInsight = buildFindingInsight({
    ruleId: "CFG-01",
    category: "config",
    status: "incomplete",
    severity: "high",
    needsConfiguration: true,
    title: "Missing or invalid Luregate configuration",
    summary: "Missing luregate.config.json",
    evidence: "Expected path: luregate.config.json",
  });
  assert.equal(configInsight.verifyCommand, "luregate config validate");
  assert.equal(configInsight.diff, undefined);
  assert.equal(configInsight.facts.find(f => f.label === "Action needed")?.value, "Configuration required");
});
