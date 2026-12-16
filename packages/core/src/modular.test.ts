import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  formatSarifReport,
  parseGitleaksJson,
  parseNucleiJsonl,
  parseOpengrepJson,
  parseTrivyJson,
  planInit,
  runApiAuthChecks,
  runChecks,
  runChecksAsync,
} from "./index.js";

test("stack-agnostic repo (no Supabase) runs secrets + MCP checks cleanly", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-generic-"));
  try {
    writeFileSync(
      join(tmp, "luregate.config.json"),
      JSON.stringify({ schemaVersion: "0.1.0", projectName: "fastapi-backend" }),
    );
    writeFileSync(
      join(tmp, "mcp.json"),
      JSON.stringify({ mcpServers: { demo: { env: { OPENAI_API_KEY: "sk-proj-1234567890abcdef1234567890abcdef" } } } }),
    );

    const report = runChecks({ targetDir: tmp });
    assert.equal(report.overallStatus, "fail");
    assert.ok(report.findings.some((f) => f.ruleId === "SEC-03" && f.file === "mcp.json"));

    const sarif = JSON.parse(formatSarifReport(report)) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0]?.results[0]?.ruleId, "SEC-03");
    assert.equal(sarif.runs[0]?.results[0]?.level, "error");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("api-auth detects unauthenticated access (AUTH-01), BOLA/IDOR (AUTH-02), deny-all (AUTH-03), and valid isolation (AUTH-OK)", async () => {
  const server = createServer((req, res) => {
    const auth = req.headers.authorization ?? "";
    if (req.url === "/open") {
      res.writeHead(200).end();
    } else if (req.url === "/bola") {
      res.writeHead(auth ? 200 : 401).end();
    } else if (req.url === "/deny-all") {
      res.writeHead(403).end();
    } else if (req.url === "/secure") {
      res.writeHead(auth === "Bearer alice" ? 200 : 403).end();
    } else {
      res.writeHead(404).end();
    }
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  try {
    const addr = server.address() as AddressInfo;
    const findings = await runApiAuthChecks({
      baseUrl: `http://127.0.0.1:${addr.port}`,
      aliceToken: "alice",
      bobToken: "bob",
      routes: [
        { name: "open", path: "/open", owner: "alice" },
        { name: "bola", path: "/bola", owner: "alice" },
        { name: "deny-all", path: "/deny-all", owner: "alice" },
        { name: "secure", path: "/secure", owner: "alice" },
      ],
    });

    assert.ok(findings.some((f) => f.ruleId === "AUTH-01" && f.title.includes("open")));
    assert.ok(findings.some((f) => f.ruleId === "AUTH-02" && f.title.includes("bola")));
    assert.ok(findings.some((f) => f.ruleId === "AUTH-03" && f.title.includes("deny-all")));
    assert.ok(findings.some((f) => f.ruleId === "AUTH-OK" && f.title.includes("secure")));
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("missing api-auth env returns incomplete (never pass)", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-apiauth-missing-"));
  try {
    writeFileSync(
      join(tmp, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "api-only",
        apiAuth: {
          routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
        },
      }),
    );

    const report = await runChecksAsync({ targetDir: tmp, env: {} });
    assert.equal(report.overallStatus, "incomplete");
    assert.ok(report.findings.some((f) => f.ruleId === "AUTH-00" && f.status === "incomplete"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("external OSS scanner parsers normalize gitleaks, trivy, opengrep, and nuclei outputs", () => {
  const gl = parseGitleaksJson(
    JSON.stringify([
      { RuleID: "aws-key", Description: "AWS Key", File: "deploy.sh", StartLine: 4, Secret: "AKIAIOSFODNN7EXAMPLE" },
    ]),
  );
  assert.equal(gl.length, 1);
  assert.equal(gl[0]?.ruleId, "EXT-GITLEAKS-aws-key");
  assert.doesNotMatch(gl[0]?.evidence ?? "", /AKIAIOSFODNN7EXAMPLE/);

  const trivy = parseTrivyJson(
    JSON.stringify({
      Results: [
        {
          Target: "package-lock.json",
          Vulnerabilities: [
            { VulnerabilityID: "CVE-2025-29927", PkgName: "next", InstalledVersion: "14.2.0", FixedVersion: "14.2.25", Severity: "CRITICAL" },
            { VulnerabilityID: "CVE-2024-0001", PkgName: "low-pkg", InstalledVersion: "1.0.0", Severity: "LOW" },
          ],
        },
      ],
    }),
    "high",
  );
  assert.equal(trivy.length, 1);
  assert.equal(trivy[0]?.ruleId, "EXT-TRIVY-CVE-2025-29927");

  const og = parseOpengrepJson(
    JSON.stringify({
      results: [
        { check_id: "sql-injection", path: "src/db.ts", start: { line: 19 }, extra: { severity: "ERROR", message: "Raw SQL concat" } },
      ],
    }),
  );
  assert.equal(og.length, 1);
  assert.equal(og[0]?.ruleId, "EXT-OPENGREP-sql-injection");

  const nuc = parseNucleiJsonl(
    JSON.stringify({
      "template-id": "exposed-env",
      "matched-at": "https://staging.example.test/.env",
      info: { name: "Exposed .env", severity: "high" },
    }),
  );
  assert.equal(nuc.length, 1);
  assert.equal(nuc[0]?.ruleId, "EXT-NUCLEI-exposed-env");
});

test("generic init works without Supabase and supports optional Cursor rules", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-init-generic-"));
  try {
    const plan = planInit({ targetDir: tmp, stack: "generic", includeCursorRule: true });
    assert.ok(plan.changes.some((c) => c.relativePath === "luregate.config.json"));
    assert.ok(plan.changes.some((c) => c.relativePath === ".cursor/rules/luregate.mdc"));
    assert.equal(plan.changes.some((c) => c.relativePath.includes("supabase/tests")), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
