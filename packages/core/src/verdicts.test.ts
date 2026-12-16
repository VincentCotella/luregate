import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  buildReport,
  computeOverallStatus,
  formatMarkdownReport,
  formatSarifReport,
  formatTerminalReport,
  isScannerBinaryAvailable,
  loadConfig,
  parseGitleaksJson,
  parseNucleiJsonl,
  parseOpengrepJson,
  parseTrivyJson,
  runApiAuthChecks,
  runChecks,
  runChecksAsync,
  runExternalScanners,
  runRlsChecks,
  runSecretChecks,
  type FetchLike,
  type Finding,
  type ScannerCommandResult,
  type ScannerCommandRunner,
} from "./index.js";

function withTempDir(prefix: string, fn: (dir: string) => void | Promise<void>): Promise<void> | void {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  let isAsync = false;
  try {
    const result = fn(dir);
    if (result && typeof (result as Promise<void>).then === "function") {
      isAsync = true;
      return (result as Promise<void>).finally(() => {
        rmSync(dir, { recursive: true, force: true });
      });
    }
    return result;
  } finally {
    if (!isAsync) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}

function findOutputPath(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--report-path" || arg === "--output" || arg === "-o") {
      return args[i + 1];
    }
  }
  return undefined;
}

function makeErrnoError(message: string, code: string): NodeJS.ErrnoException {
  const err = new Error(message) as NodeJS.ErrnoException;
  err.code = code;
  return err;
}

interface SarifDoc {
  version: string;
  runs: Array<{
    invocations?: Array<{
      executionSuccessful: boolean;
      toolExecutionNotifications?: Array<{
        descriptor?: { id?: string };
        level?: string;
        message?: { text?: string };
        properties?: { status?: string; sourceTool?: string };
      }>;
    }>;
    properties?: {
      overallStatus?: string;
      summary?: {
        totalChecks: number;
        passed: number;
        failed: number;
        incomplete: number;
        skipped: number;
      };
    };
    results: Array<{
      ruleId: string;
      level: string;
      properties?: { status?: string; sourceTool?: string };
    }>;
  }>;
}

test("missing optional vs required scanners: skipped is distinguished from pass across JSON, Markdown, Terminal, and SARIF", () => {
  withTempDir("luregate-missing-tools-", (dir) => {
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "missing-scanners-fixture",
        secrets: { enabled: true },
        scanners: [
          { tool: "gitleaks", required: false },
          { tool: "trivy", required: false },
        ],
      }),
    );
    writeFileSync(join(dir, "app.ts"), "export const ok = true;\n");

    const runner: ScannerCommandRunner = (command) => ({
      status: null,
      error: makeErrnoError(`spawnSync ${command} ENOENT`, "ENOENT"),
    });

    assert.equal(isScannerBinaryAvailable("gitleaks", { runCommand: runner }), false);

    const report = runChecks({ targetDir: dir, scannerCommandRunner: runner });

    assert.equal(report.overallStatus, "pass");
    assert.deepEqual(report.summary, {
      totalChecks: 3,
      passed: 1,
      failed: 0,
      incomplete: 0,
      skipped: 2,
    });
    assert.ok(report.findings.some((f) => f.ruleId === "SEC-OK" && f.status === "pass"));
    assert.ok(report.findings.some((f) => f.ruleId === "EXT-GITLEAKS-MISSING" && f.status === "skipped"));
    assert.ok(report.findings.some((f) => f.ruleId === "EXT-TRIVY-MISSING" && f.status === "skipped"));
    assert.ok(
      report.coverageLimits.some((line) => line.includes("2 optional check(s) were skipped")),
    );

    const md = formatMarkdownReport(report);
    assert.match(md, /1 passed · 0 failed · 0 incomplete · 2 skipped/);
    assert.match(md, /○ \[SKIPPED\] EXT-GITLEAKS-MISSING/);
    assert.match(md, /✓ \[OK\] SEC-OK/);

    const term = formatTerminalReport(report, false);
    assert.match(term, /Checks: 1 ok \| 0 failed \| 0 incomplete \| 2 skipped/);
    assert.match(term, /○ \[SKIPPED\] EXT-GITLEAKS-MISSING/);

    const sarif = JSON.parse(formatSarifReport(report)) as SarifDoc;
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0]?.results.length, 0);
    assert.equal(sarif.runs[0]?.invocations?.[0]?.executionSuccessful, true);
    assert.equal(sarif.runs[0]?.invocations?.[0]?.toolExecutionNotifications?.length, 2);
    assert.equal(
      sarif.runs[0]?.invocations?.[0]?.toolExecutionNotifications?.[0]?.properties?.status,
      "skipped",
    );
    assert.equal(sarif.runs[0]?.properties?.summary?.skipped, 2);

    // Required missing scanner must block with incomplete (never pass)
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "missing-required-scanner",
        secrets: { enabled: true },
        scanners: [{ tool: "trivy", required: true }],
      }),
    );

    const requiredReport = runChecks({ targetDir: dir, scannerCommandRunner: runner });
    assert.equal(requiredReport.overallStatus, "incomplete");
    assert.equal(requiredReport.summary.passed, 1);
    assert.equal(requiredReport.summary.incomplete, 1);
    assert.equal(requiredReport.summary.skipped, 0);
    assert.ok(
      requiredReport.findings.some(
        (f) => f.ruleId === "EXT-TRIVY-MISSING" && f.status === "incomplete",
      ),
    );

    const requiredSarif = JSON.parse(formatSarifReport(requiredReport)) as SarifDoc;
    assert.equal(requiredSarif.runs[0]?.invocations?.[0]?.executionSuccessful, false);
    assert.ok(
      requiredSarif.runs[0]?.results.some(
        (r) => r.ruleId === "EXT-TRIVY-MISSING" && r.level === "warning",
      ),
    );
  });
});

test("nuclei without staging URL marks optional as skipped and required as incomplete using injected env", () => {
  withTempDir("luregate-nuclei-url-", (dir) => {
    const availableRunner: ScannerCommandRunner = (_cmd, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "nuclei v3.0.0" };
      throw new Error("Nuclei scan command should not run when target URL is missing");
    };

    const optionalFindings = runExternalScanners(
      dir,
      [{ tool: "nuclei", required: false, targetUrlEnv: "STAGING_URL" }],
      { runCommand: availableRunner, env: { STAGING_URL: "   " } },
    );
    assert.equal(optionalFindings.length, 1);
    assert.equal(optionalFindings[0]?.ruleId, "EXT-NUCLEI-NOURL");
    assert.equal(optionalFindings[0]?.status, "skipped");

    const requiredFindings = runExternalScanners(
      dir,
      [{ tool: "nuclei", required: true, targetUrlEnv: "STAGING_URL" }],
      { runCommand: availableRunner, env: {} },
    );
    assert.equal(requiredFindings.length, 1);
    assert.equal(requiredFindings[0]?.ruleId, "EXT-NUCLEI-NOURL");
    assert.equal(requiredFindings[0]?.status, "incomplete");
  });
});

test("timeouts (scanner execution with partial output, scanner probe, and apiAuth HTTP) always produce incomplete, never pass", async () => {
  await withTempDir("luregate-timeouts-", async (dir) => {
    const observedTimeouts: Array<{ cmd: string; timeout: number }> = [];

    const timeoutRunner: ScannerCommandRunner = (command, args, options) => {
      if (args[0] === "--version") {
        if (command === "opengrep") {
          return {
            status: null,
            signal: "SIGTERM",
            error: makeErrnoError("spawnSync opengrep ETIMEDOUT", "ETIMEDOUT"),
          };
        }
        return { status: 0, stdout: `${command} 1.0.0` };
      }

      observedTimeouts.push({ cmd: command, timeout: options.timeout });
      // Simulate a partial/empty report written before the scanner timed out
      const outPath = findOutputPath(args);
      if (outPath) {
        writeFileSync(outPath, command === "trivy" ? "" : "[]", "utf8");
      }
      return {
        status: null,
        signal: "SIGTERM",
        error: makeErrnoError(`spawnSync ${command} ETIMEDOUT`, "ETIMEDOUT"),
      };
    };

    const scannerFindings = runExternalScanners(
      dir,
      [
        { tool: "gitleaks", required: false, timeoutMs: 2500 },
        { tool: "trivy", required: true, timeoutMs: 4000 },
        { tool: "opengrep", required: false },
      ],
      { runCommand: timeoutRunner },
    );

    assert.deepEqual(observedTimeouts, [
      { cmd: "gitleaks", timeout: 2500 },
      { cmd: "trivy", timeout: 4000 },
    ]);
    assert.equal(scannerFindings.length, 3);
    assert.ok(
      scannerFindings.some((f) => f.ruleId === "EXT-GITLEAKS-TIMEOUT" && f.status === "incomplete"),
    );
    assert.ok(
      scannerFindings.some((f) => f.ruleId === "EXT-TRIVY-TIMEOUT" && f.status === "incomplete"),
    );
    assert.ok(
      scannerFindings.some((f) => f.ruleId === "EXT-OPENGREP-TIMEOUT" && f.status === "incomplete"),
    );
    assert.equal(computeOverallStatus(scannerFindings), "incomplete");

    // HTTP apiAuth timeout using a slow fetch double honoring AbortSignal
    const slowFetch: FetchLike = (_input, init) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new Error("The operation was aborted"));
        });
      });

    const apiFindings = await runApiAuthChecks(
      {
        baseUrl: "https://staging.example.test",
        aliceToken: "alice",
        bobToken: "bob",
        timeoutMs: 25,
        routes: [{ name: "slow-route", path: "/api/invoices/1", owner: "alice" }],
      },
      { fetchFn: slowFetch },
    );

    assert.equal(apiFindings.length, 1);
    assert.equal(apiFindings[0]?.ruleId, "AUTH-00");
    assert.equal(apiFindings[0]?.status, "incomplete");
    assert.match(apiFindings[0]?.title ?? "", /Timed out/);
    assert.match(apiFindings[0]?.evidence ?? "", /timed out after 25ms/);
  });
});

test("malformed or missing scanner reports and invalid exits never produce a false pass", () => {
  // 1. Direct parser contract tests
  for (const invalid of ["", "   ", "{bad", "{}", "123", '"text"', "[null]", '["bad"]']) {
    assert.throws(
      () => parseGitleaksJson(invalid),
      /gitleaks report/,
      `Expected parseGitleaksJson(${JSON.stringify(invalid)}) to throw`,
    );
  }
  assert.deepEqual(parseGitleaksJson("[]"), []);
  assert.deepEqual(parseGitleaksJson("null"), []);

  for (const invalid of [
    "",
    "{bad",
    "null",
    "[]",
    "{}",
    '{"unexpected":true}',
    '{"Results":"bad"}',
    '{"Results":[null]}',
    '{"Results":[{"Vulnerabilities":"bad"}]}',
    '{"Results":[{"Misconfigurations":[123]}]}',
  ]) {
    assert.throws(
      () => parseTrivyJson(invalid),
      /trivy report/,
      `Expected parseTrivyJson(${JSON.stringify(invalid)}) to throw`,
    );
  }
  assert.deepEqual(parseTrivyJson(JSON.stringify({ Results: [] })), []);
  assert.deepEqual(parseTrivyJson(JSON.stringify({ SchemaVersion: 2 })), []);

  for (const invalid of [
    "",
    "{bad",
    "null",
    "[]",
    "{}",
    '{"results":"bad"}',
    '{"results":[42]}',
    '{"results":[],"errors":"bad"}',
  ]) {
    assert.throws(
      () => parseOpengrepJson(invalid),
      /opengrep report/,
      `Expected parseOpengrepJson(${JSON.stringify(invalid)}) to throw`,
    );
  }
  assert.deepEqual(parseOpengrepJson(JSON.stringify({ results: [] })), []);

  for (const invalid of ["{bad", "123", "[]", "null", "{}"]) {
    assert.throws(
      () => parseNucleiJsonl(invalid),
      /nuclei JSONL line 1/,
      `Expected parseNucleiJsonl(${JSON.stringify(invalid)}) to throw`,
    );
  }
  assert.deepEqual(parseNucleiJsonl(""), []);

  // 2. End-to-end runner doubles for missing file, malformed content, contradictory exit 1, fatal exit 2, signal
  withTempDir("luregate-invalid-reports-", (dir) => {
    const cases: Array<{
      name: string;
      tool: "gitleaks" | "trivy" | "opengrep" | "nuclei";
      targetUrl?: string;
      writeContent?: string;
      result: ScannerCommandResult;
      expectedRuleId: string;
    }> = [
      {
        name: "gitleaks exits 0 without writing report file",
        tool: "gitleaks",
        result: { status: 0 },
        expectedRuleId: "EXT-GITLEAKS-INVALID-REPORT",
      },
      {
        name: "gitleaks exits 1 (leaks found) with empty array report",
        tool: "gitleaks",
        writeContent: "[]",
        result: { status: 1 },
        expectedRuleId: "EXT-GITLEAKS-INVALID-REPORT",
      },
      {
        name: "gitleaks exits 2 (fatal error) even if a valid empty report file exists",
        tool: "gitleaks",
        writeContent: "[]",
        result: { status: 2, stderr: "invalid rule config" },
        expectedRuleId: "EXT-GITLEAKS-ERR",
      },
      {
        name: "trivy exits 0 with empty file",
        tool: "trivy",
        writeContent: "",
        result: { status: 0 },
        expectedRuleId: "EXT-TRIVY-INVALID-REPORT",
      },
      {
        name: "trivy exits 0 with unexpected JSON object",
        tool: "trivy",
        writeContent: '{"foo":"bar"}',
        result: { status: 0 },
        expectedRuleId: "EXT-TRIVY-INVALID-REPORT",
      },
      {
        name: "trivy exits 1 with 0 findings",
        tool: "trivy",
        writeContent: '{"Results":[]}',
        result: { status: 1, stderr: "db download failed" },
        expectedRuleId: "EXT-TRIVY-ERR",
      },
      {
        name: "opengrep exits 0 with truncated JSON",
        tool: "opengrep",
        writeContent: '{"results":[{',
        result: { status: 0 },
        expectedRuleId: "EXT-OPENGREP-INVALID-REPORT",
      },
      {
        name: "opengrep killed by SIGKILL after writing empty results",
        tool: "opengrep",
        writeContent: '{"results":[]}',
        result: { status: null, signal: "SIGKILL" },
        expectedRuleId: "EXT-OPENGREP-ERR",
      },
      {
        name: "nuclei exits 0 without creating output file",
        tool: "nuclei",
        targetUrl: "https://staging.example.test",
        result: { status: 0 },
        expectedRuleId: "EXT-NUCLEI-INVALID-REPORT",
      },
      {
        name: "nuclei exits 0 with invalid JSONL line",
        tool: "nuclei",
        targetUrl: "https://staging.example.test",
        writeContent: '{"not-nuclei":true}\n',
        result: { status: 0 },
        expectedRuleId: "EXT-NUCLEI-INVALID-REPORT",
      },
    ];

    for (const tc of cases) {
      const runner: ScannerCommandRunner = (_command, args) => {
        if (args[0] === "--version") return { status: 0, stdout: "v1.0.0" };
        if (tc.writeContent !== undefined) {
          const outPath = findOutputPath(args);
          assert.ok(outPath, `Expected output path flag for ${tc.tool}`);
          writeFileSync(outPath, tc.writeContent, "utf8");
        }
        return tc.result;
      };

      const findings = runExternalScanners(
        dir,
        [{ tool: tc.tool, required: false, targetUrl: tc.targetUrl }],
        { runCommand: runner },
      );
      assert.equal(findings.length, 1, tc.name);
      assert.equal(findings[0]?.status, "incomplete", tc.name);
      assert.equal(findings[0]?.ruleId, tc.expectedRuleId, tc.name);
      assert.equal(computeOverallStatus(findings), "incomplete", tc.name);
    }
  });
});

test("empty plans and all-skipped plans always evaluate as incomplete, never pass", async () => {
  // Direct verdict / report builder guarantees
  assert.equal(computeOverallStatus([]), "incomplete");
  const skippedOnly: Finding = {
    ruleId: "EXT-TRIVY-MISSING",
    category: "scanner",
    status: "skipped",
    severity: "info",
    title: "Optional scanner skipped",
    summary: "trivy not installed",
    evidence: "trivy unavailable",
  };
  assert.equal(computeOverallStatus([skippedOnly]), "incomplete");

  const emptyDirect = buildReport({
    targetDir: "/tmp/empty",
    projectName: "empty-direct",
    findings: [],
  });
  assert.equal(emptyDirect.overallStatus, "incomplete");
  assert.deepEqual(emptyDirect.summary, {
    totalChecks: 0,
    passed: 0,
    failed: 0,
    incomplete: 0,
    skipped: 0,
  });

  // Direct native module empty-input guards
  assert.equal(runRlsChecks("/tmp/nonexistent", "migrations", [])[0]?.status, "incomplete");
  const emptyRoutes = await runApiAuthChecks({
    baseUrl: "https://staging.example.test",
    aliceToken: "alice",
    bobToken: "bob",
    routes: [],
  });
  assert.equal(emptyRoutes[0]?.status, "incomplete");

  // Missing explicit secret scan path cannot pass
  await withTempDir("luregate-empty-plan-", async (dir) => {
    const missingScanFindings = runSecretChecks(dir, ["does-not-exist"]);
    assert.equal(missingScanFindings.length, 1);
    assert.equal(missingScanFindings[0]?.ruleId, "SEC-00");
    assert.equal(missingScanFindings[0]?.status, "incomplete");

    // 1. Config with 0 enabled checks (secrets disabled, no RLS, no scanners, no apiAuth)
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "empty-plan-project",
        secrets: { enabled: false },
      }),
    );

    const syncEmpty = runChecks({ targetDir: dir });
    assert.equal(syncEmpty.overallStatus, "incomplete");
    assert.ok(syncEmpty.findings.some((f) => f.ruleId === "CFG-02" && f.status === "incomplete"));

    const asyncEmpty = await runChecksAsync({ targetDir: dir });
    assert.equal(asyncEmpty.overallStatus, "incomplete");
    assert.ok(asyncEmpty.findings.some((f) => f.ruleId === "CFG-02" && f.status === "incomplete"));

    const emptySarif = JSON.parse(formatSarifReport(asyncEmpty)) as SarifDoc;
    assert.equal(emptySarif.runs[0]?.invocations?.[0]?.executionSuccessful, false);
    assert.ok(
      emptySarif.runs[0]?.results.some((r) => r.ruleId === "CFG-02" && r.level === "warning"),
    );

    // 2. Config with secrets disabled + only optional missing scanners -> all skipped -> incomplete
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "all-skipped-project",
        secrets: { enabled: false },
        scanners: [
          { tool: "gitleaks", required: false },
          { tool: "trivy", required: false },
        ],
      }),
    );
    const missingRunner: ScannerCommandRunner = (cmd) => ({
      status: null,
      error: makeErrnoError(`spawnSync ${cmd} ENOENT`, "ENOENT"),
    });

    const allSkipped = runChecks({ targetDir: dir, scannerCommandRunner: missingRunner });
    assert.equal(allSkipped.overallStatus, "incomplete");
    assert.equal(allSkipped.summary.passed, 0);
    assert.equal(allSkipped.summary.skipped, 2);
    assert.equal(allSkipped.summary.incomplete, 1);
    assert.ok(allSkipped.findings.some((f) => f.ruleId === "CFG-02" && f.status === "incomplete"));

    // 3. Config with secrets disabled + apiAuth only: sync runChecks is incomplete, async runChecksAsync passes
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "api-only-project",
        secrets: { enabled: false },
        apiAuth: {
          baseUrl: "https://staging.example.test",
          aliceToken: "alice-token",
          bobToken: "bob-token",
          routes: [{ name: "alice-invoice", path: "/api/invoices/1", owner: "alice" }],
        },
      }),
    );

    const syncApiOnly = runChecks({ targetDir: dir });
    assert.equal(syncApiOnly.overallStatus, "incomplete");
    assert.ok(
      syncApiOnly.findings.some(
        (f) => f.ruleId === "CFG-02" && f.summary.includes("runChecksAsync"),
      ),
    );

    const okFetch: FetchLike = async (_input, init) => {
      const headers = init?.headers as Record<string, string> | undefined;
      const auth = headers?.authorization ?? "";
      return new Response(null, { status: auth === "Bearer alice-token" ? 200 : 403 });
    };

    const asyncApiOnly = await runChecksAsync({ targetDir: dir, fetchFn: okFetch });
    assert.equal(asyncApiOnly.overallStatus, "pass");
    assert.equal(asyncApiOnly.summary.passed, 1);
    assert.equal(asyncApiOnly.summary.incomplete, 0);
    assert.ok(asyncApiOnly.findings.some((f) => f.ruleId === "AUTH-OK" && f.status === "pass"));
    assert.equal(
      asyncApiOnly.findings.some((f) => f.ruleId === "CFG-02"),
      false,
    );

    const configPath = join(dir, "luregate.config.json");
    const mixed = JSON.parse(readFileSync(configPath, "utf8"));
    mixed.secrets.enabled = true;
    writeFileSync(configPath, JSON.stringify(mixed));
    writeFileSync(join(dir, "index.ts"), "export const clean = 42;");
    const syncMixed = runChecks({ targetDir: dir });
    assert.ok(syncMixed.summary.passed > 0);
    assert.equal(syncMixed.overallStatus, "incomplete");
    const asyncMixed = await runChecksAsync({ targetDir: dir, fetchFn: okFetch });
    assert.equal(asyncMixed.overallStatus, "pass");
  });
});

test("real successful execution across all scanner adapters and native checks produces pass with exact counts", async () => {
  await withTempDir("luregate-real-pass-", async (dir) => {
    writeFileSync(join(dir, "index.ts"), "export const clean = 42;\n");
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "all-pass-fixture",
        secrets: { enabled: true },
        scanners: [
          { tool: "gitleaks", required: true },
          { tool: "trivy", required: true, minSeverity: "high" },
          { tool: "opengrep", required: true, minSeverity: "high" },
          { tool: "nuclei", required: true, targetUrlEnv: "TEST_STAGING_URL" },
        ],
        apiAuth: {
          baseUrl: "https://staging.example.test",
          aliceToken: "alice",
          bobToken: "bob",
          routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
        },
      }),
    );

    const cleanScannerRunner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: `${command} 1.2.3` };
      const outPath = findOutputPath(args);
      assert.ok(outPath, `Expected output path for ${command}`);
      if (command === "gitleaks") {
        writeFileSync(outPath, "[]", "utf8");
      } else if (command === "trivy") {
        writeFileSync(
          outPath,
          JSON.stringify({
            SchemaVersion: 2,
            Results: [
              {
                Target: "package-lock.json",
                Vulnerabilities: [
                  { VulnerabilityID: "CVE-2024-9999", PkgName: "low", Severity: "LOW" },
                ],
              },
            ],
          }),
          "utf8",
        );
      } else if (command === "opengrep") {
        writeFileSync(outPath, JSON.stringify({ results: [], errors: [] }), "utf8");
      } else if (command === "nuclei") {
        writeFileSync(outPath, "", "utf8");
      }
      return { status: 0 };
    };

    const okFetch: FetchLike = async (_input, init) => {
      const headers = init?.headers as Record<string, string> | undefined;
      return new Response(null, { status: headers?.authorization === "Bearer alice" ? 200 : 403 });
    };

    const report = await runChecksAsync({
      targetDir: dir,
      env: { TEST_STAGING_URL: "https://staging.example.test" },
      scannerCommandRunner: cleanScannerRunner,
      fetchFn: okFetch,
    });

    assert.equal(report.overallStatus, "pass");
    assert.deepEqual(report.summary, {
      totalChecks: 6,
      passed: 6,
      failed: 0,
      incomplete: 0,
      skipped: 0,
    });
    assert.ok(report.findings.some((f) => f.ruleId === "SEC-OK" && f.status === "pass"));
    assert.ok(report.findings.some((f) => f.ruleId === "EXT-GITLEAKS-OK" && f.status === "pass"));
    assert.ok(report.findings.some((f) => f.ruleId === "EXT-TRIVY-OK" && f.status === "pass"));
    assert.ok(report.findings.some((f) => f.ruleId === "EXT-OPENGREP-OK" && f.status === "pass"));
    assert.ok(report.findings.some((f) => f.ruleId === "EXT-NUCLEI-OK" && f.status === "pass"));
    assert.ok(report.findings.some((f) => f.ruleId === "AUTH-OK" && f.status === "pass"));

    const sarif = JSON.parse(formatSarifReport(report)) as SarifDoc;
    assert.equal(sarif.runs[0]?.results.length, 0);
    assert.equal(sarif.runs[0]?.invocations?.[0]?.executionSuccessful, true);
    assert.equal(sarif.runs[0]?.invocations?.[0]?.toolExecutionNotifications?.length, 0);
  });
});

test("confirmed failure always takes priority over incomplete, skipped, and passing checks", async () => {
  await withTempDir("luregate-fail-priority-", async (dir) => {
    // Confirmed secret violation (SEC-02)
    writeFileSync(join(dir, ".env"), "OPENAI_API_KEY=sk-proj-1234567890abcdef1234567890abcdef\n");
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "priority-fixture",
        secrets: { enabled: true },
        scanners: [
          // Required missing -> incomplete
          { tool: "trivy", required: true },
          // Optional missing -> skipped
          { tool: "betterleaks", required: false },
          // Timeout -> incomplete
          { tool: "opengrep", required: true, timeoutMs: 1000 },
          // Confirmed finding -> fail (gitleaks exit 1 with valid finding)
          { tool: "gitleaks", required: true },
        ],
        apiAuth: {
          baseUrl: "https://staging.example.test",
          aliceToken: "alice",
          bobToken: "bob",
          timeoutMs: 25,
          routes: [
            { name: "ok-route", path: "/ok", owner: "alice" },
            { name: "timeout-route", path: "/slow", owner: "alice" },
          ],
        },
      }),
    );

    const mixedRunner: ScannerCommandRunner = (command, args) => {
      if (command === "trivy" || command === "betterleaks") {
        return { status: null, error: makeErrnoError(`spawnSync ${command} ENOENT`, "ENOENT") };
      }
      if (args[0] === "--version") {
        return { status: 0, stdout: `${command} 1.0.0` };
      }
      if (command === "opengrep") {
        return {
          status: null,
          signal: "SIGTERM",
          error: makeErrnoError("spawnSync opengrep ETIMEDOUT", "ETIMEDOUT"),
        };
      }
      if (command === "gitleaks") {
        const outPath = findOutputPath(args);
        assert.ok(outPath);
        writeFileSync(
          outPath,
          JSON.stringify([
            {
              RuleID: "generic-api-key",
              Description: "Generic API Key",
              File: ".env",
              StartLine: 1,
              Secret: "sk-proj-1234567890abcdef1234567890abcdef",
            },
          ]),
          "utf8",
        );
        return { status: 1 };
      }
      return { status: 0 };
    };

    const mixedFetch: FetchLike = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/slow")) {
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
        });
      }
      const headers = init?.headers as Record<string, string> | undefined;
      return new Response(null, { status: headers?.authorization === "Bearer alice" ? 200 : 403 });
    };

    const report = await runChecksAsync({
      targetDir: dir,
      scannerCommandRunner: mixedRunner,
      fetchFn: mixedFetch,
    });

    assert.equal(report.overallStatus, "fail");
    assert.equal(report.summary.failed, 2); // SEC-02 + EXT-GITLEAKS-generic-api-key
    assert.equal(report.summary.incomplete, 3); // EXT-TRIVY-MISSING + EXT-OPENGREP-TIMEOUT + AUTH-00
    assert.equal(report.summary.skipped, 1); // EXT-BETTERLEAKS-MISSING
    assert.equal(report.summary.passed, 1); // AUTH-OK
    assert.equal(report.summary.totalChecks, 7);

    const md = formatMarkdownReport(report);
    assert.match(md, /DELIVERY BLOCKED/);
    assert.match(md, /1 passed · 2 failed · 3 incomplete · 1 skipped/);
    assert.match(md, /○ \[SKIPPED\] EXT-BETTERLEAKS-MISSING/);
    assert.match(md, /! \[INCOMPLETE\] EXT-OPENGREP-TIMEOUT/);
    assert.match(md, /✕ \[FAIL\] EXT-GITLEAKS-generic-api-key/);

    const sarif = JSON.parse(formatSarifReport(report)) as SarifDoc;
    assert.equal(sarif.runs[0]?.properties?.overallStatus, "fail");
    // executionSuccessful is false because incomplete checks occurred alongside failures
    assert.equal(sarif.runs[0]?.invocations?.[0]?.executionSuccessful, false);
    assert.equal(sarif.runs[0]?.results.length, 5); // 2 fail + 3 incomplete
    assert.equal(sarif.runs[0]?.invocations?.[0]?.toolExecutionNotifications?.length, 1);
    assert.ok(
      sarif.runs[0]?.results.some(
        (r) => r.ruleId === "EXT-GITLEAKS-generic-api-key" && r.level === "error",
      ),
    );
    assert.ok(
      sarif.runs[0]?.results.some(
        (r) => r.ruleId === "EXT-OPENGREP-TIMEOUT" && r.level === "warning",
      ),
    );
  });
});

test("config validation rejects invalid scanner timeoutMs, required flag, and apiAuth timeoutMs", () => {
  withTempDir("luregate-config-validation-", (dir) => {
    const badConfigs = [
      {
        schemaVersion: "0.1.0",
        projectName: "bad-scanner-timeout",
        scanners: [{ tool: "trivy", timeoutMs: 0 }],
      },
      {
        schemaVersion: "0.1.0",
        projectName: "bad-scanner-required",
        scanners: [{ tool: "trivy", required: "yes" }],
      },
      {
        schemaVersion: "0.1.0",
        projectName: "bad-secrets-flag",
        secrets: { enabled: "true" },
      },
      {
        schemaVersion: "0.1.0",
        projectName: "bad-api-timeout",
        apiAuth: {
          timeoutMs: -10,
          routes: [{ name: "r", path: "/r", owner: "alice" }],
        },
      },
    ];

    for (const cfg of badConfigs) {
      writeFileSync(join(dir, "luregate.config.json"), JSON.stringify(cfg));
      const loaded = loadConfig(dir);
      assert.equal(loaded.config, undefined);
      assert.ok(loaded.error);

      const report = runChecks({ targetDir: dir });
      assert.equal(report.overallStatus, "incomplete");
      assert.ok(report.findings.some((f) => f.ruleId === "CFG-01" && f.status === "incomplete"));
    }
  });
});
