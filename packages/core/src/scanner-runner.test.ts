import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import {
  buildReport,
  formatMarkdownReport,
  formatSarifReport,
  formatTerminalReport,
  isScannerBinaryAvailable,
  runExternalScanners,
  type ExternalScannerConfig,
  type ExternalScannerTool,
  type ScannerCommandOptions,
  type ScannerCommandRunner,
} from "./index.js";

const FIXTURES_DIR = resolve(import.meta.dirname, "../test-fixtures/scanners");

const ALL_SIX_TOOLS: readonly ExternalScannerTool[] = [
  "gitleaks",
  "betterleaks",
  "trivy",
  "opengrep",
  "semgrep",
  "nuclei",
];

function readFixture(relPath: string): string {
  return readFileSync(resolve(FIXTURES_DIR, relPath), "utf8");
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

function withTempDir(prefix: string, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("runExternalScanners executes all six tools cleanly via injected runner with valid empty fixtures and exact CLI arguments", () => {
  withTempDir("luregate-six-clean-", (dir) => {
    const emptyFixtures: Record<ExternalScannerTool, string> = {
      gitleaks: readFixture("gitleaks/empty-null.json"),
      betterleaks: readFixture("betterleaks/empty-array.json"),
      trivy: readFixture("trivy/empty-no-results.json"),
      opengrep: readFixture("opengrep/empty.json"),
      semgrep: readFixture("semgrep/empty.json"),
      nuclei: readFixture("nuclei/empty.jsonl"),
    };

    const recordedCalls: Array<{
      command: string;
      args: string[];
      options: ScannerCommandOptions;
    }> = [];

    const runner: ScannerCommandRunner = (command, args, options) => {
      recordedCalls.push({ command, args, options });
      if (args[0] === "--version") {
        return { status: 0, stdout: `${command} 0.0.0-stub` };
      }
      const outPath = findOutputPath(args);
      assert.ok(outPath, `Expected output file path argument for ${command}`);
      writeFileSync(outPath, emptyFixtures[command as ExternalScannerTool], "utf8");
      return { status: 0 };
    };

    const configs: ExternalScannerConfig[] = [
      { tool: "gitleaks", required: true, extraArgs: ["--redact"] },
      { tool: "betterleaks", required: true, timeoutMs: 30_000 },
      { tool: "trivy", required: true, minSeverity: "medium", extraArgs: ["--offline-scan"] },
      { tool: "opengrep", required: true, extraArgs: ["--config", "local-rules.yml"] },
      { tool: "semgrep", required: true, extraArgs: ["--metrics=off"] },
      { tool: "nuclei", required: true, targetUrlEnv: "STAGING_TARGET", extraArgs: ["-duc"] },
    ];

    const findings = runExternalScanners(dir, configs, {
      runCommand: runner,
      env: { STAGING_TARGET: "https://staging.example.invalid" },
    });

    assert.deepEqual(
      findings.map((f) => [f.ruleId, f.status, f.sourceTool]),
      ALL_SIX_TOOLS.map((tool) => [`EXT-${tool.toUpperCase()}-OK`, "pass", tool]),
    );

    const execCalls = recordedCalls.filter((c) => c.args[0] !== "--version");
    assert.equal(execCalls.length, 6);

    const byTool = new Map(execCalls.map((c) => [c.command, c]));
    assert.ok(byTool.get("gitleaks")?.args.includes("--no-git"));
    assert.ok(byTool.get("gitleaks")?.args.includes("--redact"));
    assert.equal(byTool.get("gitleaks")?.options.timeout, 120_000);

    assert.equal(byTool.get("betterleaks")?.options.timeout, 30_000);
    assert.ok(byTool.get("trivy")?.args.includes("--offline-scan"));
    assert.ok(byTool.get("trivy")?.args.includes("vuln,misconfig"));
    assert.equal(byTool.get("trivy")?.options.timeout, 180_000);

    assert.ok(byTool.get("opengrep")?.args.includes("local-rules.yml"));
    assert.ok(byTool.get("semgrep")?.args.includes("--metrics=off"));

    const nucleiArgs = byTool.get("nuclei")?.args ?? [];
    assert.ok(nucleiArgs.includes("https://staging.example.invalid"));
    assert.ok(nucleiArgs.includes("-jsonl"));
    assert.ok(nucleiArgs.includes("dos,fuzz,intrusive"));
    assert.ok(nucleiArgs.includes("-duc"));

    const report = buildReport({ targetDir: dir, projectName: "six-scanners-pass", findings });
    assert.equal(report.overallStatus, "pass");
    assert.equal(report.summary.passed, 6);
    assert.deepEqual(
      report.coverage?.map((c) => [c.kind, c.tool, c.status]),
      ALL_SIX_TOOLS.map((tool) => ["external-scanner", tool, "ran"]),
    );
  });
});

test("runExternalScanners maps findings fixtures across all six tools with correct attribution, thresholds, and redaction", () => {
  withTempDir("luregate-six-findings-", (dir) => {
    const fixtureByTool: Record<ExternalScannerTool, { content: string; exitCode: number }> = {
      gitleaks: { content: readFixture("gitleaks/findings.json"), exitCode: 1 },
      betterleaks: { content: readFixture("betterleaks/findings.json"), exitCode: 1 },
      trivy: { content: readFixture("trivy/findings.json"), exitCode: 1 },
      opengrep: { content: readFixture("opengrep/findings.json"), exitCode: 1 },
      semgrep: { content: readFixture("semgrep/findings.json"), exitCode: 1 },
      nuclei: { content: readFixture("nuclei/findings.jsonl"), exitCode: 0 },
    };

    const runner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      const entry = fixtureByTool[command as ExternalScannerTool];
      writeFileSync(outPath, entry.content, "utf8");
      return { status: entry.exitCode };
    };

    const findings = runExternalScanners(
      dir,
      [
        { tool: "gitleaks" },
        { tool: "betterleaks" },
        { tool: "trivy", minSeverity: "high" },
        { tool: "opengrep", minSeverity: "high" },
        { tool: "semgrep", minSeverity: "medium" },
        { tool: "nuclei", targetUrl: "https://staging.example.invalid", minSeverity: "high" },
      ],
      { runCommand: runner },
    );

    assert.deepEqual(
      findings.map((f) => [f.sourceTool, f.ruleId, f.severity, f.status]),
      [
        ["gitleaks", "EXT-GITLEAKS-generic-api-key", "critical", "fail"],
        ["gitleaks", "EXT-GITLEAKS-short-token", "critical", "fail"],
        ["betterleaks", "EXT-BETTERLEAKS-webhook-signing-secret", "critical", "fail"],
        ["trivy", "EXT-TRIVY-CVE-2026-0001", "critical", "fail"],
        ["trivy", "EXT-TRIVY-CVE-2026-0002", "high", "fail"],
        ["trivy", "EXT-TRIVY-DS002", "high", "fail"],
        ["opengrep", "EXT-OPENGREP-synthetic.auth.jwt-none-alg", "critical", "fail"],
        ["opengrep", "EXT-OPENGREP-synthetic.sql.raw-concat", "high", "fail"],
        ["semgrep", "EXT-SEMGREP-synthetic.express.ssrf-fetch", "high", "fail"],
        ["semgrep", "EXT-SEMGREP-synthetic.cors.wildcard-origin", "medium", "fail"],
        ["nuclei", "EXT-NUCLEI-exposed-env", "critical", "fail"],
        ["nuclei", "EXT-NUCLEI-debug-profiler-exposure", "high", "fail"],
      ],
    );

    const report = buildReport({ targetDir: dir, projectName: "six-scanners-fail", findings });
    assert.equal(report.overallStatus, "fail");
    const serialized = JSON.stringify(report) + formatSarifReport(report);
    for (const sentinel of [
      "lgt-sentinel-gitleaks-secret-0123456789",
      "lgt-sentinel-gitleaks-match-9876543210",
      "lgt-sentinel-betterleaks-secret-0123456789",
      "lgt-sentinel-betterleaks-match-9876543210",
      "lgt-sentinel-trivy-code-line-9876543210",
      "lgt-sentinel-opengrep-source-line-9876543210",
      "lgt-sentinel-semgrep-source-line-9876543210",
      "lgt-sentinel-nuclei-extracted-9876543210",
      "lgt-sentinel-nuclei-resp-9876543210",
      "lgt-sentinel-nuclei-url-pass",
      "lgt-sentinel-nuclei-query-tok",
    ]) {
      assert.equal(serialized.includes(sentinel), false, `Report leaked sentinel "${sentinel}"`);
    }
  });
});

test("missing binaries distinguish required (incomplete) from optional (skipped) for all six tools", () => {
  withTempDir("luregate-six-missing-", (dir) => {
    const missingRunner: ScannerCommandRunner = (command) => ({
      status: null,
      error: makeErrnoError(`spawnSync ${command} ENOENT`, "ENOENT"),
    });

    for (const tool of ALL_SIX_TOOLS) {
      assert.equal(isScannerBinaryAvailable(tool, { runCommand: missingRunner }), false);
    }

    const optionalFindings = runExternalScanners(
      dir,
      ALL_SIX_TOOLS.map((tool) => ({ tool, required: false })),
      { runCommand: missingRunner },
    );
    assert.deepEqual(
      optionalFindings.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool]),
      ALL_SIX_TOOLS.map((tool) => [`EXT-${tool.toUpperCase()}-MISSING`, "skipped", "info", tool]),
    );

    // Default required is true
    const requiredFindings = runExternalScanners(
      dir,
      ALL_SIX_TOOLS.map((tool) => ({ tool })),
      { runCommand: missingRunner },
    );
    assert.deepEqual(
      requiredFindings.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool]),
      ALL_SIX_TOOLS.map((tool) => [
        `EXT-${tool.toUpperCase()}-MISSING`,
        "incomplete",
        "high",
        tool,
      ]),
    );
  });
});

test("malformed reports, missing report files, and contradictory exit codes fail explicitly across all six tools", () => {
  withTempDir("luregate-six-errors-", (dir) => {
    const malformedFixtures: Record<ExternalScannerTool, string> = {
      gitleaks: readFixture("gitleaks/malformed.json"),
      betterleaks: readFixture("betterleaks/malformed.json"),
      trivy: readFixture("trivy/malformed.json"),
      opengrep: readFixture("opengrep/malformed.json"),
      semgrep: readFixture("semgrep/malformed.json"),
      nuclei: readFixture("nuclei/malformed.jsonl"),
    };

    // 1. Malformed fixture written on exit 0 -> EXT-<TOOL>-INVALID-REPORT
    for (const tool of ALL_SIX_TOOLS) {
      const runner: ScannerCommandRunner = (_cmd, args) => {
        if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
        const outPath = findOutputPath(args);
        assert.ok(outPath);
        writeFileSync(outPath, malformedFixtures[tool], "utf8");
        return { status: 0 };
      };
      const findings = runExternalScanners(
        dir,
        [{ tool, required: false, targetUrl: "https://staging.example.invalid" }],
        { runCommand: runner },
      );
      assert.equal(findings.length, 1, `malformed ${tool}`);
      assert.equal(findings[0]?.ruleId, `EXT-${tool.toUpperCase()}-INVALID-REPORT`);
      assert.equal(findings[0]?.status, "incomplete");
      assert.equal(findings[0]?.sourceTool, tool);
      assert.doesNotMatch(findings[0]?.summary ?? "", /lgt-sentinel-gitleaks-malformed-999999/);
    }

    // 2. Exit 0 without producing report file -> EXT-<TOOL>-INVALID-REPORT
    for (const tool of ALL_SIX_TOOLS) {
      const runner: ScannerCommandRunner = (_cmd, args) => {
        if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
        return { status: 0 };
      };
      const findings = runExternalScanners(
        dir,
        [{ tool, required: false, targetUrl: "https://staging.example.invalid" }],
        { runCommand: runner },
      );
      assert.equal(findings.length, 1, `missing file ${tool}`);
      assert.equal(findings[0]?.ruleId, `EXT-${tool.toUpperCase()}-INVALID-REPORT`);
      assert.equal(findings[0]?.status, "incomplete");
    }

    // 3. Contradictory exit 1 with zero parsed findings
    const exitOneCases: Array<{
      tool: ExternalScannerTool;
      emptyBody: string;
      expectedRuleId: string;
    }> = [
      { tool: "gitleaks", emptyBody: "[]", expectedRuleId: "EXT-GITLEAKS-INVALID-REPORT" },
      { tool: "betterleaks", emptyBody: "null", expectedRuleId: "EXT-BETTERLEAKS-INVALID-REPORT" },
      { tool: "trivy", emptyBody: '{"Results":[]}', expectedRuleId: "EXT-TRIVY-ERR" },
      { tool: "opengrep", emptyBody: '{"results":[]}', expectedRuleId: "EXT-OPENGREP-ERR" },
      { tool: "semgrep", emptyBody: '{"results":[]}', expectedRuleId: "EXT-SEMGREP-ERR" },
      { tool: "nuclei", emptyBody: "", expectedRuleId: "EXT-NUCLEI-ERR" },
    ];
    for (const tc of exitOneCases) {
      const runner: ScannerCommandRunner = (_cmd, args) => {
        if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
        const outPath = findOutputPath(args);
        if (outPath) writeFileSync(outPath, tc.emptyBody, "utf8");
        return { status: 1, stderr: "" };
      };
      const findings = runExternalScanners(
        dir,
        [{ tool: tc.tool, targetUrl: "https://staging.example.invalid" }],
        { runCommand: runner },
      );
      assert.equal(findings.length, 1, `exit 1 empty ${tc.tool}`);
      assert.equal(findings[0]?.ruleId, tc.expectedRuleId);
      assert.equal(findings[0]?.status, "incomplete");
    }
  });
});

test("timeouts, signals, spawn errors, and stderr credentials are handled safely across all six tools", () => {
  withTempDir("luregate-six-failures-", (dir) => {
    const syntheticToken = ["sk-proj-", "SENTINEL_STDERR_LEAK_1234567890abcdef"].join("");
    const credentialedUrl = "https://alice:SENTINEL_STDERR_PASS@staging.example.invalid/api";

    // 1. Execution timeout with valid empty file already written must still be EXT-<TOOL>-TIMEOUT
    for (const tool of ALL_SIX_TOOLS) {
      const runner: ScannerCommandRunner = (command, args) => {
        if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
        const outPath = findOutputPath(args);
        if (outPath) writeFileSync(outPath, tool === "nuclei" ? "" : "[]", "utf8");
        return {
          status: null,
          signal: "SIGTERM",
          error: makeErrnoError(`spawnSync ${command} ETIMEDOUT`, "ETIMEDOUT"),
        };
      };

      const findings = runExternalScanners(
        dir,
        [{ tool, timeoutMs: 1234, targetUrl: "https://staging.example.invalid" }],
        { runCommand: runner },
      );
      assert.equal(findings.length, 1);
      assert.equal(findings[0]?.ruleId, `EXT-${tool.toUpperCase()}-TIMEOUT`);
      assert.equal(findings[0]?.status, "incomplete");
      assert.match(findings[0]?.summary ?? "", /timed out after 1234ms/);
    }

    // 2. Probe timeout -> EXT-<TOOL>-TIMEOUT (even when optional)
    const probeTimeoutRunner: ScannerCommandRunner = (command) => ({
      status: null,
      signal: "SIGTERM",
      error: makeErrnoError(`spawnSync ${command} ETIMEDOUT`, "ETIMEDOUT"),
    });
    const probeFindings = runExternalScanners(
      dir,
      [{ tool: "betterleaks", required: false }, { tool: "semgrep", required: false }],
      { runCommand: probeTimeoutRunner },
    );
    assert.deepEqual(
      probeFindings.map((f) => [f.ruleId, f.status]),
      [
        ["EXT-BETTERLEAKS-TIMEOUT", "incomplete"],
        ["EXT-SEMGREP-TIMEOUT", "incomplete"],
      ],
    );

    // 3. Fatal stderr with sensitive credentials is redacted in EXT-<TOOL>-ERR summary
    const stderrLeakRunner: ScannerCommandRunner = (_cmd, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      return {
        status: 2,
        stderr: `fatal: request to ${credentialedUrl} failed with Bearer ${syntheticToken}`,
      };
    };
    const errFindings = runExternalScanners(
      dir,
      [{ tool: "nuclei", targetUrl: "https://staging.example.invalid" }, { tool: "semgrep" }],
      { runCommand: stderrLeakRunner },
    );
    assert.equal(errFindings.length, 2);
    for (const f of errFindings) {
      assert.equal(f.status, "incomplete");
      assert.match(f.ruleId, /^EXT-(?:NUCLEI|SEMGREP)-ERR$/);
      assert.equal(f.summary.includes(syntheticToken), false);
      assert.equal(f.summary.includes("SENTINEL_STDERR_PASS"), false);
      assert.match(f.summary, /\[REDACTED\]/);
    }

    // 4. Signal termination and spawn error -> EXT-<TOOL>-ERR
    const signalRunner: ScannerCommandRunner = (_cmd, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      return { status: null, signal: "SIGKILL" };
    };
    const sigFindings = runExternalScanners(dir, [{ tool: "betterleaks" }], {
      runCommand: signalRunner,
    });
    assert.equal(sigFindings[0]?.ruleId, "EXT-BETTERLEAKS-ERR");
    assert.match(sigFindings[0]?.summary ?? "", /SIGKILL/);

    const spawnErrRunner: ScannerCommandRunner = (_cmd, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      return { status: null, error: makeErrnoError("permission denied", "EACCES") };
    };
    const spawnFindings = runExternalScanners(dir, [{ tool: "trivy" }], {
      runCommand: spawnErrRunner,
    });
    assert.equal(spawnFindings[0]?.ruleId, "EXT-TRIVY-ERR");
    assert.match(spawnFindings[0]?.summary ?? "", /failed to execute/);
  });
});

test("temporary report directories are always removed after both clean runs and failures, and nuclei enforces target URL configuration", () => {
  withTempDir("luregate-cleanup-", (dir) => {
    const createdDirs: string[] = [];
    const runner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      createdDirs.push(dirname(outPath));
      if (command === "gitleaks") {
        writeFileSync(outPath, "[]", "utf8");
        return { status: 0 };
      }
      writeFileSync(outPath, "{truncated", "utf8");
      return { status: 0 };
    };

    const findings = runExternalScanners(
      dir,
      [
        { tool: "gitleaks" },
        { tool: "trivy" },
        { tool: "nuclei", required: true, targetUrlEnv: "MISSING_URL" },
        { tool: "nuclei", required: false, targetUrlEnv: "MISSING_URL" },
      ],
      { runCommand: runner, env: {} },
    );

    assert.equal(createdDirs.length, 2);
    for (const tmpDir of createdDirs) {
      assert.equal(existsSync(tmpDir), false, `Expected temp dir ${tmpDir} to be cleaned up`);
    }

    assert.equal(findings[0]?.ruleId, "EXT-GITLEAKS-OK");
    assert.equal(findings[1]?.ruleId, "EXT-TRIVY-INVALID-REPORT");
    assert.equal(findings[2]?.ruleId, "EXT-NUCLEI-NOURL");
    assert.equal(findings[2]?.status, "incomplete");
    assert.equal(findings[2]?.needsConfiguration, true);
    assert.equal(findings[3]?.ruleId, "EXT-NUCLEI-NOURL");
    assert.equal(findings[3]?.status, "skipped");
    assert.equal(findings[3]?.needsConfiguration, true);
  });
});

test("partial scanner reports on exit 0 never emit EXT-<TOOL>-OK and block a passing verdict across thresholds", () => {
  withTempDir("luregate-partial-no-false-pass-", (dir) => {
    const trivyArgsSeen: string[][] = [];
    const runner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      if (command === "semgrep") {
        writeFileSync(outPath, readFixture("semgrep/partial-errors.json"), "utf8");
      } else if (command === "opengrep") {
        writeFileSync(outPath, readFixture("opengrep/partial-errors.json"), "utf8");
      } else if (command === "trivy") {
        trivyArgsSeen.push(args);
        writeFileSync(outPath, readFixture("trivy/partial-secrets.json"), "utf8");
      }
      return { status: 0 };
    };

    // With minSeverity: "critical", all valid fail findings are filtered out,
    // yet every partial report MUST remain incomplete and never emit EXT-<TOOL>-OK.
    const findings = runExternalScanners(
      dir,
      [
        { tool: "semgrep", minSeverity: "high" },
        { tool: "opengrep", minSeverity: "critical" },
        { tool: "trivy", minSeverity: "critical" },
      ],
      { runCommand: runner },
    );

    assert.deepEqual(
      findings.map((f) => [f.sourceTool, f.ruleId, f.status, f.severity]),
      [
        ["semgrep", "EXT-SEMGREP-PARTIAL-REPORT", "incomplete", "high"],
        ["opengrep", "EXT-OPENGREP-PARTIAL-REPORT", "incomplete", "high"],
        ["trivy", "EXT-TRIVY-PARTIAL-REPORT", "incomplete", "high"],
      ],
    );
    assert.equal(
      findings.some((f) => f.status === "pass"),
      false,
      "Partial reports must never produce a passing check",
    );

    // Trivy invocation stays strictly scoped to vuln,misconfig (no expanded scan options)
    assert.equal(trivyArgsSeen.length, 1);
    const scannerFlagIdx = trivyArgsSeen[0]?.indexOf("--scanners") ?? -1;
    assert.ok(scannerFlagIdx >= 0);
    assert.equal(trivyArgsSeen[0]?.[scannerFlagIdx + 1], "vuln,misconfig");

    const report = buildReport({ targetDir: dir, projectName: "partial-only", findings });
    assert.equal(report.overallStatus, "incomplete");
    assert.deepEqual(report.summary, {
      totalChecks: 3,
      passed: 0,
      failed: 0,
      incomplete: 3,
      skipped: 0,
    });

    const sarifRaw = formatSarifReport(report);
    const sarif = JSON.parse(sarifRaw) as {
      runs: Array<{
        invocations: Array<{ executionSuccessful: boolean }>;
        results: Array<{ ruleId: string; level: string }>;
      }>;
    };
    assert.equal(sarif.runs[0]?.invocations[0]?.executionSuccessful, false);
    assert.deepEqual(
      sarif.runs[0]?.results.map((r) => [r.ruleId, r.level]),
      [
        ["EXT-SEMGREP-PARTIAL-REPORT", "warning"],
        ["EXT-OPENGREP-PARTIAL-REPORT", "warning"],
        ["EXT-TRIVY-PARTIAL-REPORT", "warning"],
      ],
    );

    const rendered =
      JSON.stringify(report) +
      sarifRaw +
      formatMarkdownReport(report) +
      formatTerminalReport(report, false);
    for (const sentinel of [
      "lgt-sentinel-semgrep-partial-secret-9876543210",
      "lgt-sentinel-semgrep-url-pass",
      "lgt-sentinel-opengrep-benign-msg-9876543210",
      "lgt-sentinel-opengrep-err-pass",
      "lgt-sentinel-opengrep-err-secret-9876543210",
      "lgt-sentinel-opengrep-timeout-msg-9876543210",
      "lgt-sentinel-trivy-secret-section-9876543210",
      "lgt-sentinel-trivy-secret-title-9876543210",
      "lgt-sentinel-trivy-secret-pass",
      "lgt-sentinel-trivy-secret-second-9876543210",
    ]) {
      assert.equal(rendered.includes(sentinel), false, `Rendered partial report leaked "${sentinel}"`);
    }
  });
});

test("mixed partial and valid scanner reports preserve findings, enforce fail > incomplete > pass precedence, and maintain exit-code compatibility", () => {
  withTempDir("luregate-partial-mixed-", (dir) => {
    const runner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      if (command === "gitleaks") {
        writeFileSync(outPath, "[]", "utf8");
        return { status: 0 };
      }
      if (command === "opengrep") {
        writeFileSync(outPath, readFixture("opengrep/partial-errors.json"), "utf8");
        return { status: 1 };
      }
      if (command === "trivy") {
        writeFileSync(outPath, readFixture("trivy/partial-secrets.json"), "utf8");
        return { status: 0 };
      }
      return { status: 0 };
    };

    const findings = runExternalScanners(
      dir,
      [
        { tool: "gitleaks" },
        { tool: "opengrep", minSeverity: "high" },
        { tool: "trivy", minSeverity: "high" },
      ],
      { runCommand: runner },
    );

    assert.deepEqual(
      findings.map((f) => [f.sourceTool, f.ruleId, f.status, f.severity]),
      [
        ["gitleaks", "EXT-GITLEAKS-OK", "pass", "info"],
        ["opengrep", "EXT-OPENGREP-synthetic.sql.raw-concat", "fail", "high"],
        ["opengrep", "EXT-OPENGREP-PARTIAL-REPORT", "incomplete", "high"],
        ["trivy", "EXT-TRIVY-CVE-2026-0100", "fail", "high"],
        ["trivy", "EXT-TRIVY-PARTIAL-REPORT", "incomplete", "high"],
      ],
    );

    const report = buildReport({ targetDir: dir, projectName: "mixed-partial-fail", findings });
    assert.equal(report.overallStatus, "fail");
    assert.deepEqual(report.summary, {
      totalChecks: 5,
      passed: 1,
      failed: 2,
      incomplete: 2,
      skipped: 0,
    });
    assert.deepEqual(
      report.coverage?.map((c) => [c.tool, c.status]),
      [
        ["gitleaks", "ran"],
        ["opengrep", "ran"],
        ["opengrep", "incomplete"],
        ["trivy", "ran"],
        ["trivy", "incomplete"],
      ],
    );

    const sarif = JSON.parse(formatSarifReport(report)) as {
      runs: Array<{
        invocations: Array<{ executionSuccessful: boolean }>;
        results: Array<{ ruleId: string; level: string }>;
      }>;
    };
    assert.equal(sarif.runs[0]?.invocations[0]?.executionSuccessful, false);
    assert.deepEqual(
      sarif.runs[0]?.results.map((r) => [r.ruleId, r.level]),
      [
        ["EXT-OPENGREP-synthetic.sql.raw-concat", "error"],
        ["EXT-OPENGREP-PARTIAL-REPORT", "warning"],
        ["EXT-TRIVY-CVE-2026-0100", "error"],
        ["EXT-TRIVY-PARTIAL-REPORT", "warning"],
      ],
    );
  });
});

test("explicitly benign warnings and PASS/EXCEPTION Trivy misconfigs pass on exit 0, reject contradictory exit 1, and fail closed on invalid status/error entries", () => {
  withTempDir("luregate-benign-and-status-", (dir) => {
    const trivyPassOnly = JSON.stringify({
      SchemaVersion: 2,
      Results: [
        {
          Target: "Dockerfile",
          Misconfigurations: [
            { ID: "DS001", Severity: "CRITICAL", Status: "PASS" },
            { ID: "DS002", Severity: "HIGH", Status: "EXCEPTION" },
          ],
          Secrets: [],
        },
      ],
    });
    const benignRaw = readFixture("opengrep/benign-warnings.json");

    // 1. Clean exit 0 with benign warnings & PASS/EXCEPTION misconfigs -> EXT-<TOOL>-OK (pass)
    const cleanRunner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      if (command === "trivy") writeFileSync(outPath, trivyPassOnly, "utf8");
      else writeFileSync(outPath, benignRaw, "utf8");
      return { status: 0 };
    };

    const cleanFindings = runExternalScanners(
      dir,
      [
        { tool: "opengrep", minSeverity: "medium" },
        { tool: "semgrep", minSeverity: "medium" },
        { tool: "trivy", minSeverity: "medium" },
      ],
      { runCommand: cleanRunner },
    );
    assert.deepEqual(
      cleanFindings.map((f) => [f.ruleId, f.status]),
      [
        ["EXT-OPENGREP-OK", "pass"],
        ["EXT-SEMGREP-OK", "pass"],
        ["EXT-TRIVY-OK", "pass"],
      ],
    );
    assert.equal(buildReport({ targetDir: dir, projectName: "benign-pass", findings: cleanFindings }).overallStatus, "pass");

    // 2. Contradictory exit 1 with only benign warnings or PASS/EXCEPTION -> EXT-<TOOL>-ERR (incomplete)
    //    whereas exit 1 with a partial report (0 blocking fails, non-benign errors or Results[].Secrets)
    //    surfaces the explicit EXT-<TOOL>-PARTIAL-REPORT (incomplete) without silent pass.
    const exitOneRunner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      if (command === "trivy") writeFileSync(outPath, trivyPassOnly, "utf8");
      else if (command === "semgrep") writeFileSync(outPath, readFixture("semgrep/partial-errors.json"), "utf8");
      else writeFileSync(outPath, benignRaw, "utf8");
      return { status: 1, stderr: "" };
    };

    const exitOneFindings = runExternalScanners(
      dir,
      [{ tool: "opengrep" }, { tool: "trivy" }, { tool: "semgrep" }],
      { runCommand: exitOneRunner },
    );
    assert.deepEqual(
      exitOneFindings.map((f) => [f.ruleId, f.status]),
      [
        ["EXT-OPENGREP-ERR", "incomplete"],
        ["EXT-TRIVY-ERR", "incomplete"],
        ["EXT-SEMGREP-PARTIAL-REPORT", "incomplete"],
      ],
    );

    // 3. Invalid Trivy Misconfigurations[].Status and malformed Opengrep errors[] entry -> INVALID-REPORT with zero leakage
    const synthToken = ["sk-proj-", "SENTINEL_RUNNER_BAD_1234567890abcdef"].join("");
    const synthUrl = "https://ops:SENTINEL_RUNNER_PASS@internal.example.invalid/check";
    const invalidRunner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "0.0.0-stub" };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      if (command === "trivy") {
        writeFileSync(
          outPath,
          JSON.stringify({
            SchemaVersion: 2,
            Results: [
              {
                Target: "Dockerfile",
                Misconfigurations: [{ ID: "DS900", Severity: "LOW", Status: `${synthToken} ${synthUrl}` }],
              },
            ],
          }),
          "utf8",
        );
      } else {
        writeFileSync(
          outPath,
          JSON.stringify({ results: [], errors: [`${synthToken} ${synthUrl}`] }),
          "utf8",
        );
      }
      return { status: 0 };
    };

    const invalidFindings = runExternalScanners(
      dir,
      [{ tool: "trivy" }, { tool: "opengrep" }],
      { runCommand: invalidRunner },
    );
    assert.deepEqual(
      invalidFindings.map((f) => [f.ruleId, f.status]),
      [
        ["EXT-TRIVY-INVALID-REPORT", "incomplete"],
        ["EXT-OPENGREP-INVALID-REPORT", "incomplete"],
      ],
    );
    const invalidSerialized = JSON.stringify(invalidFindings);
    assert.equal(invalidSerialized.includes(synthToken), false);
    assert.equal(invalidSerialized.includes("SENTINEL_RUNNER_PASS"), false);
  });
});

test("betterleaks adapter selects CLI arguments and report reader by probed version without retries or fallback", () => {
  withTempDir("luregate-betterleaks-versions-", (dir) => {
    const v2Empty = JSON.stringify({
      schema_version: "1",
      findings: [],
      scan: { state: "complete", betterleaks_version: "2.0.3", num_findings: 0 },
    });
    const v2PartialEmpty = JSON.stringify({
      schema_version: "1",
      findings: [],
      scan: { state: "partial", betterleaks_version: "2.0.3", num_findings: 0 },
    });
    const legacyEmpty = "[]";

    // 1. All recognized Betterleaks v2 version formats (stdout or stderr) use v2 CLI args and forward extraArgs before targetDir.
    for (const probeResult of [
      { status: 0, stdout: "2.0.3\n" },
      { status: 0, stdout: "v2.0.3\n" },
      { status: 0, stdout: "betterleaks 2.0.3\n" },
      { status: 0, stdout: "betterleaks version 2.0.3\n" },
      { status: 0, stdout: "", stderr: "2.0.3\n" },
    ]) {
      const calls: string[][] = [];
      const runner: ScannerCommandRunner = (_cmd, args) => {
        calls.push(args);
        if (args[0] === "--version") return probeResult;
        const outPath = findOutputPath(args);
        assert.ok(outPath);
        writeFileSync(outPath, v2Empty, "utf8");
        return { status: 0 };
      };

      const findings = runExternalScanners(
        dir,
        [{ tool: "betterleaks", extraArgs: ["--config", "local.toml"] }],
        { runCommand: runner },
      );
      assert.deepEqual(
        findings.map((f) => [f.ruleId, f.status, f.sourceTool]),
        [["EXT-BETTERLEAKS-OK", "pass", "betterleaks"]],
      );
      assert.equal(calls.length, 2);
      assert.deepEqual(calls[0], ["--version"]);
      assert.equal(calls[1]?.[0], "--output");
      assert.deepEqual(calls[1]?.slice(2), ["--config", "local.toml", dir]);
      for (const forbiddenFlag of ["detect", "--source", "--no-git", "--report-format", "--report-path"]) {
        assert.equal(calls[1]?.includes(forbiddenFlag), false, `v2 args must not contain ${forbiddenFlag}`);
      }
    }

    // 2. Under a v2 probe, legacy array payloads fail closed as INVALID-REPORT, and partial scan.state never passes.
    for (const tc of [
      { body: "[]", exit: 0, expectedRuleId: "EXT-BETTERLEAKS-INVALID-REPORT" },
      { body: "null", exit: 0, expectedRuleId: "EXT-BETTERLEAKS-INVALID-REPORT" },
      { body: v2Empty.replace("2.0.3", "2.0.2"), exit: 0, expectedRuleId: "EXT-BETTERLEAKS-INVALID-REPORT" },
      { body: v2Empty.replace("2.0.3", "1.10.1"), exit: 0, expectedRuleId: "EXT-BETTERLEAKS-INVALID-REPORT" },
      { body: v2PartialEmpty, exit: 0, expectedRuleId: "EXT-BETTERLEAKS-PARTIAL-REPORT" },
      { body: v2PartialEmpty, exit: 1, expectedRuleId: "EXT-BETTERLEAKS-PARTIAL-REPORT" },
      { body: v2Empty, exit: 1, expectedRuleId: "EXT-BETTERLEAKS-INVALID-REPORT" },
    ]) {
      const calls: string[][] = [];
      const runner: ScannerCommandRunner = (_cmd, args) => {
        calls.push(args);
        if (args[0] === "--version") return { status: 0, stdout: "2.0.3\n" };
        const outPath = findOutputPath(args);
        assert.ok(outPath);
        writeFileSync(outPath, tc.body, "utf8");
        return { status: tc.exit };
      };

      const findings = runExternalScanners(dir, [{ tool: "betterleaks" }], { runCommand: runner });
      assert.deepEqual(
        findings.map((f) => [f.ruleId, f.status]),
        [[tc.expectedRuleId, "incomplete"]],
      );
      assert.equal(calls.length, 2);
    }

    // 3. Under a legacy v1 probe, legacy args are used and a v2 envelope fails closed as INVALID-REPORT.
    const legacyCalls: string[][] = [];
    const legacyOkRunner: ScannerCommandRunner = (_cmd, args) => {
      legacyCalls.push(args);
      if (args[0] === "--version") return { status: 0, stdout: "betterleaks version 1.10.1\n" };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      writeFileSync(outPath, legacyEmpty, "utf8");
      return { status: 0 };
    };
    const legacyOk = runExternalScanners(
      dir,
      [{ tool: "betterleaks", extraArgs: ["--redact"] }],
      { runCommand: legacyOkRunner },
    );
    assert.deepEqual(
      legacyOk.map((f) => [f.ruleId, f.status]),
      [["EXT-BETTERLEAKS-OK", "pass"]],
    );
    assert.equal(legacyCalls.length, 2);
    assert.equal(legacyCalls[1]?.[0], "detect");
    assert.ok(legacyCalls[1]?.includes("--source"));
    assert.ok(legacyCalls[1]?.includes("--no-git"));
    assert.ok(legacyCalls[1]?.includes("--report-format"));
    assert.ok(legacyCalls[1]?.includes("--report-path"));
    assert.equal(legacyCalls[1]?.at(-1), "--redact");

    const legacyMismatchRunner: ScannerCommandRunner = (_cmd, args) => {
      if (args[0] === "--version") return { status: 0, stdout: "1.10.1\n" };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      writeFileSync(outPath, v2Empty, "utf8");
      return { status: 0 };
    };
    const legacyMismatch = runExternalScanners(dir, [{ tool: "betterleaks" }], {
      runCommand: legacyMismatchRunner,
    });
    assert.deepEqual(
      legacyMismatch.map((f) => [f.ruleId, f.status]),
      [["EXT-BETTERLEAKS-INVALID-REPORT", "incomplete"]],
    );

    // 4. Unsupported major version or unrecognized version string fails closed without executing a scan or echoing raw output.
    const synthToken = ["sk-proj-", "SENTINEL_BL_PROBE_1234567890abcdef"].join("");
    for (const badProbe of ["3.0.0\n", "", "betterleaks dev\n", "2.0.3\nextra\n", `${synthToken}\n`]) {
      const calls: string[][] = [];
      const badProbeRunner: ScannerCommandRunner = (_cmd, args) => {
        calls.push(args);
        return { status: 0, stdout: badProbe };
      };
      const findings = runExternalScanners(dir, [{ tool: "betterleaks", required: false }], {
        runCommand: badProbeRunner,
      });
      assert.deepEqual(
        findings.map((f) => [f.ruleId, f.status, f.sourceTool]),
        [["EXT-BETTERLEAKS-ERR", "incomplete", "betterleaks"]],
      );
      assert.equal(calls.length, 1, `Expected probe-only execution for version ${JSON.stringify(badProbe)}`);
      assert.equal(JSON.stringify(findings).includes(synthToken), false);
    }

    // 5. Errors on v2 (exit 126, exit 2, timeout) never retry or fall back to legacy CLI arguments, and clean up temp dir.
    const createdDirs: string[] = [];
    for (const failure of [
      { result: { status: 126, stderr: "unknown flag" }, expectedRuleId: "EXT-BETTERLEAKS-ERR" },
      { result: { status: 2, stderr: "config error" }, expectedRuleId: "EXT-BETTERLEAKS-ERR" },
      {
        result: { status: null, signal: "SIGTERM" as const, error: makeErrnoError("timed out", "ETIMEDOUT") },
        expectedRuleId: "EXT-BETTERLEAKS-TIMEOUT",
      },
    ]) {
      const calls: string[][] = [];
      const failRunner: ScannerCommandRunner = (_cmd, args) => {
        calls.push(args);
        if (args[0] === "--version") return { status: 0, stdout: "2.0.3\n" };
        const outPath = findOutputPath(args);
        assert.ok(outPath);
        createdDirs.push(dirname(outPath));
        return failure.result;
      };
      const findings = runExternalScanners(dir, [{ tool: "betterleaks", timeoutMs: 2500 }], {
        runCommand: failRunner,
      });
      assert.deepEqual(
        findings.map((f) => [f.ruleId, f.status]),
        [[failure.expectedRuleId, "incomplete"]],
      );
      assert.equal(calls.length, 2);
      assert.equal(calls[1]?.[0], "--output");
      assert.equal(calls[1]?.includes("--source"), false);
    }
    for (const tmpDir of createdDirs) {
      assert.equal(existsSync(tmpDir), false, `Expected temp dir ${tmpDir} to be cleaned up`);
    }
  });
});
