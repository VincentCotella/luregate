import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { runSecretChecks, scanSecretContent } from "./index.js";

// Build strictly synthetic non-live values at runtime so raw patterns are not checked into source.
function syntheticSupabaseSecret(suffix: string): string {
  return ["sb_secret_", suffix].join("");
}

function syntheticStripeSecret(suffix: string): string {
  return ["sk_test_", suffix].join("");
}

function syntheticDbUri(
  scheme: string,
  user: string,
  password: string,
  host: string,
  path = "/app_dev",
): string {
  return `${scheme}://${user}:${password}@${host}${path}`;
}

test("detects SEC-01 for import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY and sensitive Vite equivalents", () => {
  const cases = [
    ["export const key = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;", "VITE_SUPABASE_SERVICE_ROLE_KEY", "import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY"],
    ["export const key = import.meta.env.VITE_STRIPE_SECRET_KEY;", "VITE_STRIPE_SECRET_KEY", "import.meta.env.VITE_STRIPE_SECRET_KEY"],
    ["export const key = import.meta.env.VITE_API_SECRET;", "VITE_API_SECRET", "import.meta.env.VITE_API_SECRET"],
    ["export const key = import.meta.env.VITE_PRIVATE_KEY;", "VITE_PRIVATE_KEY", "import.meta.env.VITE_PRIVATE_KEY"],
    ["export const url = import.meta.env.VITE_DATABASE_URL;", "VITE_DATABASE_URL", "import.meta.env.VITE_DATABASE_URL"],
    ["export const pwd = import.meta.env.VITE_DB_PASSWORD;", "VITE_DB_PASSWORD", "import.meta.env.VITE_DB_PASSWORD"],
    ["export const key = import.meta.env.VITE_OPENAI_API_KEY;", "VITE_OPENAI_API_KEY", "import.meta.env.VITE_OPENAI_API_KEY"],
    ["export const key = import.meta.env.VITE_ANTHROPIC_API_KEY;", "VITE_ANTHROPIC_API_KEY", "import.meta.env.VITE_ANTHROPIC_API_KEY"],
    ["export const key = import.meta.env?.VITE_SUPABASE_SERVICE_ROLE_KEY;", "VITE_SUPABASE_SERVICE_ROLE_KEY", "import.meta.env?.VITE_SUPABASE_SERVICE_ROLE_KEY"],
    ['export const key = import.meta.env["VITE_SUPABASE_SERVICE_ROLE_KEY"];', "VITE_SUPABASE_SERVICE_ROLE_KEY", 'import.meta.env["VITE_SUPABASE_SERVICE_ROLE_KEY"]'],
    ["export const key = import.meta.env['VITE_STRIPE_SECRET_KEY'];", "VITE_STRIPE_SECRET_KEY", "import.meta.env['VITE_STRIPE_SECRET_KEY']"],
    ["const { VITE_SUPABASE_URL, VITE_SUPABASE_SERVICE_ROLE_KEY } = import.meta.env;", "VITE_SUPABASE_SERVICE_ROLE_KEY", "import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY"],
    ["const { VITE_STRIPE_SECRET_KEY: stripeKey } = import.meta.env;", "VITE_STRIPE_SECRET_KEY", "import.meta.env.VITE_STRIPE_SECRET_KEY"],
  ] as const;

  for (const [line, expectedVar, expectedExpr] of cases) {
    const findings = scanSecretContent("src/client.ts", `${line}\n`);
    assert.equal(findings.length, 1, line);
    const [finding] = findings;
    assert.ok(finding);
    assert.equal(finding.ruleId, "SEC-01");
    assert.equal(finding.category, "secrets");
    assert.equal(finding.status, "fail");
    assert.equal(finding.severity, "critical");
    assert.equal(finding.file, "src/client.ts");
    assert.equal(finding.line, 1);
    assert.match(finding.title, new RegExp(expectedVar));
    assert.ok(finding.summary.includes(expectedExpr), `Expected summary to mention ${expectedExpr}: ${finding.summary}`);
    assert.doesNotMatch(finding.summary, /process\.env/, `Vite reference must not claim process.env: ${finding.summary}`);
    assert.ok(finding.evidence.includes(expectedExpr), `Expected evidence to mention ${expectedExpr}: ${finding.evidence}`);
  }
});

test("detects dangerous Vite ref when preceded by allowlisted ref or comparison on the same line", () => {
  const lines = [
    "export const client = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);",
    'export const key = import.meta.env.VITE_SUPABASE_URL === "https://app.invalid" ? import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY : "";',
    "const VITE_SUPABASE_URL = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;",
  ];

  for (const line of lines) {
    const findings = scanSecretContent("src/client.ts", `${line}\n`);
    assert.equal(findings.length, 1, line);
    assert.equal(findings[0]?.ruleId, "SEC-01", line);
    assert.match(findings[0]?.title ?? "", /VITE_SUPABASE_SERVICE_ROLE_KEY/);
  }
});

test("respects publishable allowlist, benign Vite vars, server-only import.meta.env, and comments", () => {
  const cleanSource = [
    "// export const commented = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;",
    "export const url = import.meta.env.VITE_SUPABASE_URL;",
    "export const anon = import.meta.env.VITE_SUPABASE_ANON_KEY;",
    "export const pub = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY;",
    "export const title = import.meta.env.VITE_APP_TITLE;",
    "export const apiBase = import.meta.env.VITE_API_BASE_URL;",
    "export const mode = import.meta.env.MODE;",
    "export const serverRole = import.meta.env.SUPABASE_SERVICE_ROLE_KEY;",
    "export const serverDb = import.meta.env.DATABASE_URL;",
    "const { VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY } = import.meta.env;",
    "export const nextAnon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;",
    "export const nextUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;",
    "export const serverSecret = process.env.SUPABASE_SERVICE_ROLE_KEY;",
    "",
  ].join("\n");

  const findings = scanSecretContent("src/client.ts", cleanSource);
  assert.deepEqual(findings, []);
});

test("preserves process.env client reference detection with factual wording", () => {
  const cases = [
    ["export const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;", "process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"],
    ["export const k = process.env.VITE_STRIPE_SECRET_KEY;", "process.env.VITE_STRIPE_SECRET_KEY"],
    ['export const k = process.env["REACT_APP_OPENAI_API_KEY"];', 'process.env["REACT_APP_OPENAI_API_KEY"]'],
    ["const { NUXT_PUBLIC_DB_PASSWORD } = process.env;", "process.env.NUXT_PUBLIC_DB_PASSWORD"],
  ] as const;

  for (const [line, expectedExpr] of cases) {
    const findings = scanSecretContent("src/client.ts", `${line}\n`);
    assert.equal(findings.length, 1, line);
    assert.equal(findings[0]?.ruleId, "SEC-01");
    assert.ok(findings[0]?.summary.includes(expectedExpr), findings[0]?.summary);
    assert.doesNotMatch(findings[0]?.summary ?? "", /import\.meta\.env/);
  }
});

test("avoids duplicate SEC-01 findings on one line and redacts secret values", () => {
  const noDuplicateLines = [
    "export const a = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY || import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;",
    "export const b = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY || process.env.VITE_SUPABASE_SERVICE_ROLE_KEY;",
    "export const c = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY || import.meta.env.VITE_STRIPE_SECRET_KEY;",
    "const VITE_SUPABASE_SERVICE_ROLE_KEY = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;",
  ];

  for (const line of noDuplicateLines) {
    const findings = scanSecretContent("src/client.ts", `${line}\n`);
    const sec01 = findings.filter((f) => f.ruleId === "SEC-01");
    assert.equal(sec01.length, 1, line);
  }

  const fakeSecret = syntheticSupabaseSecret("synthetic_redaction_check_9991");
  const envFindings = scanSecretContent(".env.local", `VITE_SUPABASE_SERVICE_ROLE_KEY=${fakeSecret}\n`);
  assert.equal(envFindings.length, 1);
  assert.equal(envFindings[0]?.ruleId, "SEC-01");
  assert.ok(!JSON.stringify(envFindings).includes(fakeSecret), "SEC-01 assignment must redact value");

  const fallbackFindings = scanSecretContent(
    "src/client.ts",
    `export const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY ?? "${fakeSecret}";\n`,
  );
  assert.deepEqual(
    fallbackFindings.map((f) => f.ruleId),
    ["SEC-01", "SEC-02"],
  );
  assert.ok(!JSON.stringify(fallbackFindings).includes(fakeSecret), "Hardcoded fallback must be redacted");
});

test("accepts the DUMMY_LOCAL_ONLY marker only for local DB URIs in .env.example", () => {
  const dummyLocalPg = syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "localhost:5432");
  const validLines = [
    `DATABASE_URL=${dummyLocalPg}`,
    `DATABASE_URL=${syntheticDbUri("postgres", "dev", "DUMMY_LOCAL_ONLY", "127.0.0.1:5432")}`,
    `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "[::1]:5432")}`,
    `REDIS_URL=${syntheticDbUri("redis", "default", "DUMMY_LOCAL_ONLY", "localhost:6379", "/0")}`,
    `MYSQL_URL=${syntheticDbUri("mysql", "dev", "DUMMY_LOCAL_ONLY", "localhost:3306", "/app_dev?ssl=false")}`,
    `DATABASE_URL="${dummyLocalPg}"`,
    `DATABASE_URL='${dummyLocalPg}'`,
    `DATABASE_URL=${dummyLocalPg} # local dev template`,
  ];

  for (const line of validLines) {
    assert.deepEqual(scanSecretContent(".env.example", `${line}\n`), [], line);
    assert.deepEqual(scanSecretContent("apps/web/.env.example", `${line}\n`), [], line);
    assert.deepEqual(scanSecretContent("apps\\web\\.env.example", `${line}\n`), [], line);
  }

  const dir = mkdtempSync(join(tmpdir(), "luregate-secrets-dummy-"));
  try {
    mkdirSync(join(dir, "apps/web"), { recursive: true });
    writeFileSync(join(dir, "apps/web/.env.example"), `DATABASE_URL=${dummyLocalPg}\n`);
    const findings = runSecretChecks(dir, ["apps/web/.env.example"]);
    assert.equal(findings.length, 1);
    assert.equal(findings[0]?.ruleId, "SEC-OK");
    assert.equal(findings[0]?.status, "pass");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("does not relax localhost, .env.example, DUMMY*, partial password, remote host, or deployment env files", () => {
  const dummyLocalPg = syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "localhost:5432");

  const rejectedCases: Array<[string, string, "SEC-01" | "SEC-02"]> = [
    // Real local password in .env.example (must NOT ignore all localhost or all .env.example)
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "synthetic_local_pass_01", "localhost:5432")}`, "SEC-02"],
    // Other DUMMY* values or wrong case in .env.example (must NOT ignore DUMMY*)
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_PASSWORD", "localhost:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL", "localhost:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_SECRET_123", "localhost:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "dummy_local_only", "localhost:5432")}`, "SEC-02"],
    // Partial password containing DUMMY_LOCAL_ONLY
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY_real", "localhost:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "prefix_DUMMY_LOCAL_ONLY", "localhost:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY:extra", "localhost:5432")}`, "SEC-02"],
    // Remote hosts or deceptive hostnames in .env.example
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "db.staging.invalid:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "localhost.prod.invalid:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "10.0.0.12:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "localhost:5432,db.staging.invalid:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "localhost@db.staging.invalid:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "2130706433:5432")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "db.example.invalid")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${syntheticDbUri("postgresql", "dev", "synthetic_local_pass_01", "localhost", "/example")}`, "SEC-02"],
    [".env.example", `DATABASE_URL=${dummyLocalPg}?host=db.invalid`, "SEC-02"],
    [".env.example", `DATABASE_URL=${dummyLocalPg}?password=synthetic_override`, "SEC-02"],
    // Non-.env.example deployment/config/source files
    [".env", `DATABASE_URL=${dummyLocalPg}`, "SEC-02"],
    [".env.local", `DATABASE_URL=${dummyLocalPg}`, "SEC-02"],
    [".env.production", `DATABASE_URL=${dummyLocalPg}`, "SEC-02"],
    [".env.staging", `DATABASE_URL=${dummyLocalPg}`, "SEC-02"],
    [".env.example.local", `DATABASE_URL=${dummyLocalPg}`, "SEC-02"],
    ["src/db.ts", `export const db = "${dummyLocalPg}";`, "SEC-02"],
    // Non-DB secret containing DUMMY_LOCAL_ONLY in .env.example
    [".env.example", `SUPABASE_SECRET_KEY=${syntheticSupabaseSecret("DUMMY_LOCAL_ONLY")}`, "SEC-02"],
    // Browser-exposed prefix in .env.example still triggers SEC-01
    [".env.example", `VITE_DATABASE_URL=${dummyLocalPg}`, "SEC-01"],
  ];

  for (const [filePath, line, expectedRule] of rejectedCases) {
    const findings = scanSecretContent(filePath, `${line}\n`);
    assert.equal(findings.length, 1, `${filePath} :: ${line}`);
    assert.equal(findings[0]?.ruleId, expectedRule, `${filePath} :: ${line}`);
  }
});

test("preserves other alerts on the same line as an allowed DUMMY_LOCAL_ONLY local DB URI", () => {
  const dummyLocalPg = syntheticDbUri("postgresql", "dev", "DUMMY_LOCAL_ONLY", "localhost:5432");
  const remotePgPass = "synthetic_remote_pass_99";
  const remotePg = syntheticDbUri("postgresql", "prod", remotePgPass, "db.prod.invalid:5432", "/app");
  const fakeStripe = syntheticStripeSecret("syntheticSameLine0001");
  const fakeSupabase = syntheticSupabaseSecret("syntheticSameLine0002");

  const sameLineCases: Array<[string, "SEC-01" | "SEC-02", string]> = [
    [`DATABASE_URL=${dummyLocalPg} STRIPE_KEY=${fakeStripe}`, "SEC-02", fakeStripe],
    [`DATABASE_URL=${dummyLocalPg};SUPABASE_KEY=${fakeSupabase}`, "SEC-02", fakeSupabase],
    [`DATABASE_URL=${dummyLocalPg} REPLICA_URL=${remotePg}`, "SEC-02", remotePgPass],
    [`DATABASE_URL=${dummyLocalPg};REPLICA_URL=${remotePg}`, "SEC-02", remotePgPass],
    [`DATABASE_URL=${dummyLocalPg},${remotePg}`, "SEC-02", remotePgPass],
    [`DATABASE_URL=${dummyLocalPg} // import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY`, "SEC-01", "VITE_SUPABASE_SERVICE_ROLE_KEY"],
  ];

  for (const [line, expectedRule, sensitiveFragment] of sameLineCases) {
    const findings = scanSecretContent(".env.example", `${line}\n`);
    assert.ok(
      findings.some((f) => f.ruleId === expectedRule),
      `Expected ${expectedRule} for line: ${line}, got: ${JSON.stringify(findings)}`,
    );
    if (expectedRule === "SEC-02") {
      assert.ok(
        !JSON.stringify(findings).includes(sensitiveFragment),
        `Expected ${sensitiveFragment} to be redacted in: ${JSON.stringify(findings)}`,
      );
    }
  }
});
