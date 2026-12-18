import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { runApiAuthChecks, runChecks, runRlsChecks, type FetchLike, type Finding } from "./index.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");

function assertStaticSql(finding: Finding): void {
  const text = [finding.title, finding.summary, finding.evidence].join("\n");
  assert.match(text, /static SQL/i);
  assert.doesNotMatch(text, /\b(Alice|Bob|can read|anonymous reads? allowed|allows cross-tenant reads?|legitimate reads blocked|reads are blocked|blocks all reads|owner isolation verified)\b/i);
  if (finding.status !== "incomplete") {
    assert.match(finding.summary, /no live database (query|reads?) (was|were) executed/i);
  }
}

function assertHttpStatus(finding: Finding): void {
  const text = [finding.title, finding.summary, finding.evidence].join("\n");
  assert.match(text, /HTTP status/i);
  assert.doesNotMatch(text, /accessed|BOLA\/IDOR|access allowed|owner blocked|authorization verified|are denied/i);
  assert.doesNotMatch(text, /(?:leaked|returned) (?:private|owner|alice|bob|sensitive) (?:data|content|resource|rows?)/i);
  if (finding.status !== "incomplete") {
    assert.match(finding.summary, /response bod(y|ies) (was|were) not inspected/i);
  }
}

test("invoice results identify the parsed policies without claiming live reads", () => {
  for (const [revision, ruleId, evidence] of [
    ["01-broken-rls", "RLS-02", /allow_authenticated_read_invoices.*USING \(true\)/],
    ["02-deny-all-rls", "RLS-03", /0 active SELECT\/ALL policies/],
    ["03-fixed-rls", "RLS-OK", /ENABLE ROW LEVEL SECURITY.*owner_read_own_invoices/],
  ] as const) {
    const targetDir = resolve(REPO_ROOT, "examples/demo-invoices/revisions", revision);
    const finding = runChecks({ targetDir }).findings.find((f) => f.ruleId === ruleId);
    assert.ok(finding, revision);
    assertStaticSql(finding);
    assert.match(finding.evidence, evidence);
    assert.match(finding.assistantPrompt ?? finding.summary, /user_id/);
  }
});

test("incomplete and completed RLS checks describe static evidence only", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "luregate-rls-wording-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const rule = { table: "documents", ownerColumn: "user_id" };
  const check = () => runRlsChecks(dir, "migrations", [rule])[0]!;
  const missingDir = check();
  mkdirSync(join(dir, "migrations"));
  for (const finding of [runRlsChecks(dir, "migrations", [])[0]!, missingDir, check()]) {
    assert.equal(finding.ruleId, "RLS-00");
    assert.equal(finding.status, "incomplete");
    assertStaticSql(finding);
  }

  const create = "CREATE TABLE documents (user_id uuid);";
  const enable = "ALTER TABLE documents ENABLE ROW LEVEL SECURITY;";
  const owner = "CREATE POLICY own ON documents FOR ALL TO authenticated USING ((select auth.uid()) = user_id);";
  const anon = "CREATE POLICY guest ON documents FOR SELECT TO anon USING (true);";
  for (const [sql, ruleId, evidence, allowAnonRead] of [
    ["SELECT 1;", "RLS-00", /CREATE TABLE/],
    [create, "RLS-01", /ENABLE ROW LEVEL SECURITY/],
    [create + enable + "ALTER TABLE documents DISABLE ROW LEVEL SECURITY;", "RLS-01", /ENABLE ROW LEVEL SECURITY/],
    [create + enable + anon, "RLS-04", /guest.*TO anon/],
    [create + enable + owner.replace("(select auth.uid()) = user_id", "user_id IS NOT NULL"), "RLS-02", /user_id IS NOT NULL/],
    [create + enable, "RLS-03", /0 active SELECT/],
    [create + enable + owner.replace("(select auth.uid()) = user_id", "false"), "RLS-03", /USING \(false\)/],
    [create + enable + owner, "RLS-OK", /own.*FOR ALL, TO authenticated/],
    [create + enable + owner + anon, "RLS-OK", /own/, true],
  ] as const) {
    writeFileSync(join(dir, "migrations/001.sql"), sql);
    const [finding] = runRlsChecks(dir, "migrations", [{ ...rule, allowAnonRead }]);
    assert.ok(finding);
    assert.equal(finding.ruleId, ruleId, sql);
    assert.match(finding.evidence, evidence);
    assertStaticSql(finding);
  }
});

test("HTTP results describe status codes without claiming access to response content", async () => {
  const missing = await runApiAuthChecks(
    { routes: [{ name: "invoice", path: "/invoice", owner: "alice" }] },
    { env: {} },
  );
  const noRoutes = await runApiAuthChecks({
    baseUrl: "https://staging.example.test", aliceToken: "a", bobToken: "b", routes: [],
  });
  for (const finding of [missing[0]!, noRoutes[0]!]) {
    assert.equal(finding.ruleId, "AUTH-00");
    assert.equal(finding.status, "incomplete");
    assertHttpStatus(finding);
  }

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
    assertHttpStatus(f);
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
  assert.match(findings[7]!.summary, /HEAD \/ok-head returned the expected HTTP status codes\. Bob=204 \(expected 204\), Alice=404, and anon=401 \(in 401\/404\)/);
  assert.match(findings[7]!.evidence, /HEAD \/ok-head -> Bob=204, Alice=404, anon=401/);
});
