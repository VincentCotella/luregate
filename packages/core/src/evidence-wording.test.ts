import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { runApiAuthChecks, runChecks, runRlsChecks, type FetchLike, type Finding } from "./index.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");

const FORBIDDEN_STATIC_RLS_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  { label: "claims a persona read or access", pattern: /\b(?:alice|bob)\b/i },
  { label: "claims a live read capability", pattern: /\bcan read\b/i },
  { label: "claims a live read happened", pattern: /\breads (?:her|his|their|own) rows?\b/i },
  { label: "claims anonymous read allowed live", pattern: /\banonymous reads? allowed\b/i },
  { label: "claims live cross-tenant reads allowed", pattern: /\ballows cross-tenant reads?\b/i },
  { label: "claims live reads are blocked", pattern: /\b(?:legitimate reads blocked|reads are blocked|blocks all reads)\b/i },
  { label: "claims live owner isolation verification", pattern: /\bowner isolation verified\b/i },
];

const FORBIDDEN_HTTP_STATUS_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  { label: "claims resource access was proven", pattern: /\baccessed\b/i },
  { label: "claims confirmed BOLA/IDOR", pattern: /\bBOLA\/IDOR\b/i },
  { label: "claims unauthenticated access allowed", pattern: /\bunauthenticated access allowed\b/i },
  { label: "claims legitimate owner blocked", pattern: /\blegitimate owner blocked\b/i },
  { label: "claims full API authorization verified", pattern: /\bAPI authorization verified\b/i },
  { label: "claims response content or payload was proven", pattern: /\b(?:leaked|returned) (?:private|owner|alice|bob|sensitive) (?:data|content|resource|rows?)\b/i },
  { label: "claims denial beyond HTTP status", pattern: /\bare denied\b/i },
];

function findingCopy(finding: Finding): string {
  return `${finding.title}\n${finding.summary}\n${finding.evidence}`;
}

function assertFactualStaticRlsFinding(finding: Finding, context: string): void {
  const combined = findingCopy(finding);
  assert.match(
    combined,
    /static SQL/i,
    `${context}: expected finding copy to explicitly identify static SQL analysis`,
  );
  for (const { label, pattern } of FORBIDDEN_STATIC_RLS_PATTERNS) {
    assert.doesNotMatch(
      combined,
      pattern,
      `${context}: finding text must not ${label}: ${JSON.stringify(combined)}`,
    );
  }
  if (finding.status === "fail" || finding.status === "pass") {
    assert.match(
      finding.summary,
      /no live database (?:query|queries|read|reads) (?:was|were) executed/i,
      `${context}: expected summary to clarify that no live database read/query was executed`,
    );
  }
}

function assertFactualHttpStatusFinding(finding: Finding, context: string): void {
  const combined = findingCopy(finding);
  assert.match(
    combined,
    /HTTP status/i,
    `${context}: expected finding copy to explicitly identify HTTP status check`,
  );
  for (const { label, pattern } of FORBIDDEN_HTTP_STATUS_PATTERNS) {
    assert.doesNotMatch(
      combined,
      pattern,
      `${context}: finding text must not ${label}: ${JSON.stringify(combined)}`,
    );
  }
  if (finding.status === "fail" || finding.status === "pass") {
    assert.match(
      finding.summary,
      /response bod(?:y|ies) (?:was|were) not inspected/i,
      `${context}: expected summary to clarify that response body/bodies were not inspected`,
    );
    assert.match(
      finding.evidence,
      /response bod(?:y|ies) not inspected/i,
      `${context}: expected evidence to clarify that response body/bodies were not inspected`,
    );
  }
}

function withTempDir(prefix: string, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("demo-invoices revisions 01, 02, and 03 emit factual static SQL RLS findings without live-read claims", () => {
  const rev01 = runChecks({
    targetDir: resolve(REPO_ROOT, "examples/demo-invoices/revisions/01-broken-rls"),
  });
  const rls02 = rev01.findings.find((f) => f.ruleId === "RLS-02");
  assert.ok(rls02, "Expected RLS-02 finding on 01-broken-rls");
  assert.equal(rls02.status, "fail");
  assert.equal(rls02.severity, "critical");
  assert.equal(rls02.category, "rls");
  assertFactualStaticRlsFinding(rls02, "demo-invoices/01-broken-rls (RLS-02)");
  assert.match(rls02.evidence, /allow_authenticated_read_invoices/);
  assert.match(rls02.evidence, /USING \(true\)/);
  assert.match(rls02.evidence, /auth\.uid\(\) = user_id/);
  assert.ok(rls02.assistantPrompt && rls02.assistantPrompt.includes("auth.uid()"));

  const rev02 = runChecks({
    targetDir: resolve(REPO_ROOT, "examples/demo-invoices/revisions/02-deny-all-rls"),
  });
  const rls03 = rev02.findings.find((f) => f.ruleId === "RLS-03");
  assert.ok(rls03, "Expected RLS-03 finding on 02-deny-all-rls");
  assert.equal(rls03.status, "fail");
  assert.equal(rls03.severity, "high");
  assert.equal(rls03.category, "rls");
  assertFactualStaticRlsFinding(rls03, "demo-invoices/02-deny-all-rls (RLS-03)");
  assert.match(rls03.evidence, /0 active SELECT\/ALL policies/);
  assert.ok(rls03.assistantPrompt && rls03.assistantPrompt.includes("user_id"));

  const rev03 = runChecks({
    targetDir: resolve(REPO_ROOT, "examples/demo-invoices/revisions/03-fixed-rls"),
  });
  const rlsOk = rev03.findings.find((f) => f.ruleId === "RLS-OK");
  assert.ok(rlsOk, "Expected RLS-OK finding on 03-fixed-rls");
  assert.equal(rlsOk.status, "pass");
  assert.equal(rlsOk.severity, "info");
  assert.equal(rlsOk.category, "rls");
  assertFactualStaticRlsFinding(rlsOk, "demo-invoices/03-fixed-rls (RLS-OK)");
  assert.match(rlsOk.evidence, /ENABLE ROW LEVEL SECURITY/);
  assert.match(rlsOk.evidence, /owner_read_own_invoices/);
  assert.match(rlsOk.evidence, /USING \(\(select auth\.uid\(\)\) = user_id\)/);
});

test("all runRlsChecks outcomes (RLS-00, RLS-01, RLS-02, RLS-03, RLS-04, RLS-OK) use factual static SQL language", () => {
  // RLS-00: empty privateTables
  const emptyTables = runRlsChecks("/tmp/unused", "supabase/migrations", []);
  assert.equal(emptyTables.length, 1);
  assert.equal(emptyTables[0]?.ruleId, "RLS-00");
  assert.equal(emptyTables[0]?.status, "incomplete");
  assertFactualStaticRlsFinding(emptyTables[0]!, "RLS-00 empty privateTables");

  withTempDir("luregate-rls-wording-", (dir) => {
    // RLS-00: missing migrationsDir
    const missingDir = runRlsChecks(dir, "supabase/migrations", [
      { table: "invoices", ownerColumn: "user_id" },
    ]);
    assert.equal(missingDir.length, 1);
    assert.equal(missingDir[0]?.ruleId, "RLS-00");
    assert.equal(missingDir[0]?.status, "incomplete");
    assertFactualStaticRlsFinding(missingDir[0]!, "RLS-00 missing migrationsDir");
    assert.ok(missingDir[0]?.assistantPrompt);

    // RLS-00: empty migrationsDir
    const migDir = join(dir, "supabase/migrations");
    mkdirSync(migDir, { recursive: true });
    const emptyDir = runRlsChecks(dir, "supabase/migrations", [
      { table: "invoices", ownerColumn: "user_id" },
    ]);
    assert.equal(emptyDir.length, 1);
    assert.equal(emptyDir[0]?.ruleId, "RLS-00");
    assert.equal(emptyDir[0]?.status, "incomplete");
    assertFactualStaticRlsFinding(emptyDir[0]!, "RLS-00 empty migrationsDir");

    // Populate migrations covering:
    // - missing_tbl -> RLS-00
    // - no_rls -> RLS-01 (never enabled)
    // - disabled_rls -> RLS-01 (enabled then disabled)
    // - anon_open -> RLS-04 (anon USING true)
    // - auth_open -> RLS-02 (authenticated USING user_id IS NOT NULL)
    // - deny_zero -> RLS-03 (0 active policies)
    // - deny_false -> RLS-03 (USING false)
    // - ok_owner -> RLS-OK (valid authenticated owner policy)
    writeFileSync(
      join(migDir, "001_tables.sql"),
      `
      CREATE TABLE public.no_rls (id uuid, user_id uuid);

      CREATE TABLE public.disabled_rls (id uuid, user_id uuid);
      ALTER TABLE public.disabled_rls ENABLE ROW LEVEL SECURITY;

      CREATE TABLE public.anon_open (id uuid, user_id uuid);
      ALTER TABLE public.anon_open ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "anon_can_select" ON public.anon_open FOR SELECT TO anon USING (true);

      CREATE TABLE public.auth_open (id uuid, user_id uuid);
      ALTER TABLE public.auth_open ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "auth_broad" ON public.auth_open FOR SELECT TO authenticated USING (user_id IS NOT NULL);

      CREATE TABLE public.deny_zero (id uuid, user_id uuid);
      ALTER TABLE public.deny_zero ENABLE ROW LEVEL SECURITY;

      CREATE TABLE public.deny_false (id uuid, user_id uuid);
      ALTER TABLE public.deny_false ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "deny_all_select" ON public.deny_false FOR SELECT TO authenticated USING (false);

      CREATE TABLE public.ok_owner (id uuid, user_id uuid);
      ALTER TABLE public.ok_owner ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "owner_select" ON public.ok_owner FOR ALL TO authenticated USING ((select auth.uid()) = user_id);

      CREATE TABLE public.anon_allowed (id uuid, user_id uuid);
      ALTER TABLE public.anon_allowed ENABLE ROW LEVEL SECURITY;
      CREATE POLICY "anon_public_catalog" ON public.anon_allowed FOR SELECT TO anon USING (true);
      CREATE POLICY "owner_catalog" ON public.anon_allowed FOR SELECT TO authenticated USING ((select auth.uid()) = user_id);
      `,
      "utf8",
    );

    writeFileSync(
      join(migDir, "002_override.sql"),
      `ALTER TABLE public.disabled_rls DISABLE ROW LEVEL SECURITY;\n`,
      "utf8",
    );

    const findings = runRlsChecks(dir, "supabase/migrations", [
      { table: "missing_tbl", ownerColumn: "user_id" },
      { table: "no_rls", ownerColumn: "user_id" },
      { table: "disabled_rls", ownerColumn: "user_id" },
      { table: "anon_open", ownerColumn: "user_id" },
      { table: "auth_open", ownerColumn: "user_id" },
      { table: "deny_zero", ownerColumn: "user_id" },
      { table: "deny_false", ownerColumn: "user_id" },
      { table: "ok_owner", ownerColumn: "user_id" },
      { table: "anon_allowed", ownerColumn: "user_id", allowAnonRead: true },
    ]);

    assert.equal(findings.length, 9);
    assert.deepEqual(
      findings.map((f) => [f.ruleId, f.status, f.severity]),
      [
        ["RLS-00", "incomplete", "high"],
        ["RLS-01", "fail", "critical"],
        ["RLS-01", "fail", "critical"],
        ["RLS-04", "fail", "critical"],
        ["RLS-02", "fail", "critical"],
        ["RLS-03", "fail", "high"],
        ["RLS-03", "fail", "high"],
        ["RLS-OK", "pass", "info"],
        ["RLS-OK", "pass", "info"],
      ],
    );

    for (const f of findings) {
      assertFactualStaticRlsFinding(f, `${f.ruleId} (${f.title})`);
    }

    // Specific factual evidence assertions
    assert.match(findings[1]!.evidence, /ENABLE ROW LEVEL SECURITY/);
    assert.match(findings[2]!.evidence, /ENABLE ROW LEVEL SECURITY/);
    assert.match(findings[3]!.evidence, /anon_can_select/);
    assert.match(findings[3]!.evidence, /TO anon/);
    assert.match(findings[4]!.evidence, /auth_broad/);
    assert.match(findings[4]!.evidence, /USING \(user_id IS NOT NULL\)/);
    assert.match(findings[5]!.evidence, /0 active SELECT\/ALL policies/);
    assert.match(findings[6]!.evidence, /deny_all_select/);
    assert.match(findings[6]!.evidence, /USING \(false\)/);
    assert.match(findings[6]!.evidence, /always-false/);
    assert.match(findings[7]!.evidence, /owner_select/);
    assert.match(findings[7]!.evidence, /FOR ALL, TO authenticated/);
  });
});

test("runApiAuthChecks reports observed HTTP statuses without claiming response content is proven", async () => {
  // AUTH-00: missing staging config
  const missingCfg = await runApiAuthChecks(
    { routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }] },
    { env: {} },
  );
  assert.equal(missingCfg.length, 1);
  assert.equal(missingCfg[0]?.ruleId, "AUTH-00");
  assert.equal(missingCfg[0]?.status, "incomplete");
  assertFactualHttpStatusFinding(missingCfg[0]!, "AUTH-00 missing config");
  assert.ok(missingCfg[0]?.assistantPrompt);

  // AUTH-00: empty routes
  const emptyRoutes = await runApiAuthChecks({
    baseUrl: "https://staging.example.test",
    aliceToken: "alice-token",
    bobToken: "bob-token",
    routes: [],
  });
  assert.equal(emptyRoutes.length, 1);
  assert.equal(emptyRoutes[0]?.ruleId, "AUTH-00");
  assert.equal(emptyRoutes[0]?.status, "incomplete");
  assertFactualHttpStatusFinding(emptyRoutes[0]!, "AUTH-00 empty routes");

  // Simulated HTTP status responses covering AUTH-00 (network error & timeout),
  // AUTH-01 (200 and 302 redirect), AUTH-02 (200 with empty/error body and 500),
  // AUTH-03 (403 and 500), and AUTH-OK (standard GET 200/403/401 and custom HEAD 204/404/401).
  const simulatedFetch: FetchLike = async (input, init) => {
    const url = typeof input === "string" ? input : input.toString();
    const path = new URL(url).pathname;
    const headers = (init?.headers ?? {}) as Record<string, string>;
    const auth = headers.authorization ?? "";

    if (path === "/timeout") {
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      });
    }
    if (path === "/unreachable") {
      throw new Error("ECONNREFUSED");
    }
    if (path === "/invalid-status") {
      return { status: 999 } as Response;
    }
    if (path === "/anon-redirect") {
      // Unauthenticated request redirected to login (302), owner gets 200, other gets 403
      if (!auth) return new Response("", { status: 302 });
      return new Response("{}", { status: auth === "Bearer alice-token" ? 200 : 403 });
    }
    if (path === "/other-200-empty") {
      // Other user gets HTTP 200 with an empty JSON object (body is not inspected)
      if (!auth) return new Response("", { status: 401 });
      return new Response("{}", { status: 200 });
    }
    if (path === "/owner-500") {
      // Server error on owner request (500, not a 403 block)
      if (!auth) return new Response("", { status: 401 });
      if (auth === "Bearer alice-token") return new Response("error", { status: 500 });
      return new Response("", { status: 403 });
    }
    if (path === "/ok-get") {
      if (!auth) return new Response("", { status: 401 });
      return new Response("{}", { status: auth === "Bearer alice-token" ? 200 : 403 });
    }
    if (path === "/ok-head") {
      if (!auth) return new Response(null, { status: 401 });
      return new Response(null, { status: auth === "Bearer bob-token" ? 204 : 404 });
    }
    return new Response(null, { status: 404 });
  };

  const findings = await runApiAuthChecks(
    {
      baseUrl: "https://staging.example.test",
      aliceToken: "alice-token",
      bobToken: "bob-token",
      timeoutMs: 25,
      routes: [
        { name: "slow-invoice", path: "/timeout", owner: "alice" },
        { name: "down-invoice", path: "/unreachable", owner: "alice" },
        { name: "bad-status-invoice", path: "/invalid-status", owner: "alice" },
        { name: "anon-redirect-route", path: "/anon-redirect", owner: "alice" },
        { name: "other-200-route", path: "/other-200-empty", owner: "alice" },
        { name: "owner-500-route", path: "/owner-500", owner: "alice" },
        { name: "ok-get-route", path: "/ok-get", owner: "alice" },
        {
          name: "ok-head-route",
          method: "HEAD",
          path: "/ok-head",
          owner: "bob",
          expectedOwnerStatus: 204,
          allowedDenyStatuses: [401, 404],
        },
      ],
    },
    { fetchFn: simulatedFetch },
  );

  assert.deepEqual(
    findings.map((f) => [f.ruleId, f.status, f.severity]),
    [
      ["AUTH-00", "incomplete", "high"],
      ["AUTH-00", "incomplete", "high"],
      ["AUTH-00", "incomplete", "high"],
      ["AUTH-01", "fail", "critical"],
      ["AUTH-02", "fail", "critical"],
      ["AUTH-03", "fail", "high"],
      ["AUTH-OK", "pass", "info"],
      ["AUTH-OK", "pass", "info"],
    ],
  );

  for (const f of findings) {
    assert.equal(f.category, "api-auth");
    assert.equal(f.sourceTool, "luregate-api-auth");
    assertFactualHttpStatusFinding(f, `${f.ruleId} (${f.title})`);
  }

  // AUTH-00 timeout, unreachable & invalid status details
  assert.match(findings[0]!.title, /Timed out/);
  assert.match(findings[0]!.evidence, /timed out after 25ms/);
  assert.match(findings[1]!.evidence, /ECONNREFUSED/);
  assert.match(findings[2]!.evidence, /Invalid HTTP status returned: 999/);

  // AUTH-01 observed 302 instead of 401/403/404
  assert.match(findings[3]!.summary, /HTTP 302/);
  assert.match(findings[3]!.evidence, /anon=302 \(expected 401\/403\/404\)/);
  assert.ok(findings[3]!.assistantPrompt?.includes("401/403/404"));

  // AUTH-02 observed Bob=200 without claiming Bob accessed Alice's resource content
  assert.match(findings[4]!.summary, /Bob's token returned HTTP 200/);
  assert.match(findings[4]!.evidence, /Bob=200 \(expected 401\/403\/404\), Alice=200, anon=401/);
  assert.ok(findings[4]!.assistantPrompt?.includes("Bob"));

  // AUTH-03 observed Alice=500 instead of 200 without claiming she was blocked
  assert.match(findings[5]!.summary, /Alice's token returned HTTP 500 instead of the expected HTTP 200/);
  assert.match(findings[5]!.evidence, /Alice=500 \(expected 200\)/);
  assert.ok(findings[5]!.assistantPrompt?.includes("HTTP 200"));

  // AUTH-OK GET and HEAD cases
  assert.match(findings[6]!.summary, /Alice=200 \(expected 200\), Bob=403, and anon=401/);
  assert.match(findings[6]!.evidence, /GET \/ok-get -> Alice=200, Bob=403, anon=401/);
  assert.match(findings[7]!.summary, /HEAD \/ok-head returned expected HTTP statuses: Bob=204 \(expected 204\), Alice=404, and anon=401 \(in 401\/404\)/);
  assert.match(findings[7]!.evidence, /HEAD \/ok-head -> Bob=204, Alice=404, anon=401/);
});
