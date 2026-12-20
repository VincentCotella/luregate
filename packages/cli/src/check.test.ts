import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  compareDefectDojoReimport,
  createReporterRegistry,
  formatGitLabSecurityReport,
  formatMarkdownReport,
  runChecksAsync,
  validateGitLabSecurityReport,
  type CheckReport,
  type GitLabSecurityReport,
} from "@luregate/core";
import { parseCheckArgs, runCheckCommand } from "./check.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const CLI_BIN = resolve(import.meta.dirname, "bin.js");
const DEMO_FIXED_DIR = resolve(REPO_ROOT, "examples/demo-invoices/revisions/03-fixed-rls");
const DEMO_BROKEN_DIR = resolve(REPO_ROOT, "examples/demo-invoices/revisions/01-broken-rls");
const GITLAB_TEMPLATE_PATH = resolve(REPO_ROOT, "kits/gitlab-ci/.gitlab-ci.luregate.yml");

test("check generates json, markdown, and sarif files from a single execution while preserving default terminal stdout", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-pass-"));
  try {
    let executionCount = 0;
    let capturedReport: CheckReport | undefined;
    const stdoutLines: string[] = [];
    const stderrLines: string[] = [];

    const exitCode = await runCheckCommand(
      [
        DEMO_FIXED_DIR,
        "--json-out",
        "artifacts/report.json",
        "--markdown-out",
        "artifacts/report.md",
        "--sarif-out",
        "artifacts/nested/report.sarif",
      ],
      {
        cwd: workDir,
        runChecks: async (options) => {
          executionCount += 1;
          capturedReport = await runChecksAsync(options);
          return capturedReport;
        },
        writeStdout: (line) => stdoutLines.push(line),
        writeStderr: (line) => stderrLines.push(line),
      },
    );

    assert.equal(exitCode, 0);
    assert.equal(executionCount, 1);
    assert.deepEqual(stderrLines, []);
    assert.equal(stdoutLines.length, 1);
    assert.match(stdoutLines[0]!, /LUREGATE/);
    assert.match(stdoutLines[0]!, /EXECUTED CHECKS PASSED/);

    const jsonReport = JSON.parse(
      readFileSync(join(workDir, "artifacts/report.json"), "utf8"),
    ) as CheckReport;
    assert.equal(jsonReport.overallStatus, "pass");
    assert.equal(jsonReport.generatedAt, capturedReport?.generatedAt);
    assert.equal(jsonReport.summary.failed, 0);

    const mdReport = readFileSync(join(workDir, "artifacts/report.md"), "utf8");
    assert.equal(mdReport, `${formatMarkdownReport(capturedReport!)}\n`);

    const sarif = JSON.parse(
      readFileSync(join(workDir, "artifacts/nested/report.sarif"), "utf8"),
    ) as { version: string; runs: Array<{ tool: { driver: { name: string } }; results: unknown[] }> };
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0]?.tool.driver.name, "Luregate");
    assert.equal(sarif.runs[0]?.results.length, 0);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("check propagates failure verdict (exit 1) and writes all requested formats from one execution", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-fail-"));
  try {
    let executionCount = 0;
    const stdoutLines: string[] = [];
    const stderrLines: string[] = [];

    const exitCode = await runCheckCommand(
      [
        DEMO_BROKEN_DIR,
        "--markdown",
        "--sarif-out=luregate.sarif",
        "--md-out=luregate-report.md",
        "--json-out=luregate.json",
      ],
      {
        cwd: workDir,
        runChecks: async (options) => {
          executionCount += 1;
          return runChecksAsync(options);
        },
        writeStdout: (line) => stdoutLines.push(line),
        writeStderr: (line) => stderrLines.push(line),
      },
    );

    assert.equal(exitCode, 1);
    assert.equal(executionCount, 1);
    assert.deepEqual(stderrLines, []);
    assert.equal(stdoutLines.length, 1);

    const mdFile = readFileSync(join(workDir, "luregate-report.md"), "utf8");
    assert.equal(mdFile, `${stdoutLines[0]!}\n`);
    assert.match(mdFile, /DELIVERY BLOCKED/);
    assert.match(mdFile, /RLS-02/);
    assert.match(mdFile, /SEC-01/);
    assert.doesNotMatch(mdFile, /sb_secret_DEMO_FAKE_KEY_DO_NOT_EXPOSE_987654/);

    const jsonFile = JSON.parse(readFileSync(join(workDir, "luregate.json"), "utf8")) as CheckReport;
    assert.equal(jsonFile.overallStatus, "fail");
    assert.ok(jsonFile.findings.some((f) => f.ruleId === "RLS-02" && f.status === "fail"));
    assert.ok(jsonFile.findings.some((f) => f.ruleId === "SEC-01" && f.status === "fail"));

    const sarif = JSON.parse(readFileSync(join(workDir, "luregate.sarif"), "utf8")) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0]?.results.some((r) => r.ruleId === "RLS-02" && r.level === "error"));
    assert.ok(sarif.runs[0]?.results.some((r) => r.ruleId === "SEC-01" && r.level === "error"));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("check propagates incomplete verdict (exit 2) and writes all requested formats from one execution", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-incomplete-"));
  const emptyProject = join(workDir, "empty-repo");
  mkdirSync(emptyProject, { recursive: true });
  try {
    let executionCount = 0;
    const stdoutLines: string[] = [];
    const stderrLines: string[] = [];

    const exitCode = await runCheckCommand(
      [
        emptyProject,
        "--json-out",
        "incomplete.json",
        "--markdown-out",
        "incomplete.md",
        "--sarif-out",
        "incomplete.sarif",
      ],
      {
        cwd: workDir,
        runChecks: async (options) => {
          executionCount += 1;
          return runChecksAsync(options);
        },
        writeStdout: (line) => stdoutLines.push(line),
        writeStderr: (line) => stderrLines.push(line),
      },
    );

    assert.equal(exitCode, 2);
    assert.equal(executionCount, 1);
    assert.deepEqual(stderrLines, []);
    assert.match(stdoutLines[0]!, /INCOMPLETE CHECK/);

    const jsonReport = JSON.parse(readFileSync(join(workDir, "incomplete.json"), "utf8")) as CheckReport;
    assert.equal(jsonReport.overallStatus, "incomplete");
    assert.ok(jsonReport.findings.some((f) => f.ruleId === "CFG-01"));

    const mdReport = readFileSync(join(workDir, "incomplete.md"), "utf8");
    assert.match(mdReport, /INCOMPLETE CHECK/);
    assert.match(mdReport, /CFG-01/);

    const sarif = JSON.parse(readFileSync(join(workDir, "incomplete.sarif"), "utf8")) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0]?.results.some((r) => r.ruleId === "CFG-01" && r.level === "warning"));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("check preserves historic stdout formats (--json, --markdown, --md, --sarif, default)", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-stdout-"));
  try {
    const cases: Array<{
      args: string[];
      assertStdout: (out: string) => void;
    }> = [
      {
        args: [DEMO_FIXED_DIR],
        assertStdout: (out) => {
          assert.match(out, /LUREGATE/);
          assert.match(out, /EXECUTED CHECKS PASSED/);
        },
      },
      {
        args: [DEMO_FIXED_DIR, "--json", "--sarif-out", "side.sarif"],
        assertStdout: (out) => {
          const parsed = JSON.parse(out) as CheckReport;
          assert.equal(parsed.overallStatus, "pass");
          assert.equal(parsed.projectName, "demo-invoices (fixed)");
        },
      },
      {
        args: [DEMO_FIXED_DIR, "--markdown"],
        assertStdout: (out) => {
          assert.match(out, /^## Luregate Security Report · demo-invoices \(fixed\)/);
        },
      },
      {
        args: [DEMO_FIXED_DIR, "--md"],
        assertStdout: (out) => {
          assert.match(out, /^## Luregate Security Report · demo-invoices \(fixed\)/);
        },
      },
      {
        args: [DEMO_FIXED_DIR, "--sarif"],
        assertStdout: (out) => {
          const parsed = JSON.parse(out) as { version: string };
          assert.equal(parsed.version, "2.1.0");
        },
      },
    ];

    for (const tc of cases) {
      const stdoutLines: string[] = [];
      const stderrLines: string[] = [];
      const code = await runCheckCommand(tc.args, {
        cwd: workDir,
        writeStdout: (line) => stdoutLines.push(line),
        writeStderr: (line) => stderrLines.push(line),
      });
      assert.equal(code, 0);
      assert.deepEqual(stderrLines, []);
      assert.equal(stdoutLines.length, 1);
      tc.assertStdout(stdoutLines[0]!);
    }

    assert.ok(existsSync(join(workDir, "side.sarif")));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("GitLab CI template executes check once, writes all three artifacts, prints markdown, and propagates failure exit code", async () => {
  const template = readFileSync(GITLAB_TEMPLATE_PATH, "utf8");
  const gateSectionMatch = template.match(/luregate_gate:\n([\s\S]*?)(?:\n\S|$)/);
  assert.ok(gateSectionMatch, "Expected luregate_gate job in GitLab CI template");
  const gateSection = gateSectionMatch[1]!;

  assert.match(template, /LUREGATE_CLI_VERSION:\s*"0\.1\.0"/);
  assert.doesNotMatch(template, /^\s*-?\s*npx\s+--yes\b/m);
  assert.match(gateSection, /image:\s*node:22\.24\.0-bookworm-slim@sha256:[0-9a-f]{64}/);

  const checkCommands = [...gateSection.matchAll(/run_luregate\s+check\s+([^\n]+)/g)];
  assert.equal(checkCommands.length, 1, "GitLab CI job must run luregate check only once");
  assert.doesNotMatch(gateSection, /\|\|\s*true\b/, "GitLab CI job must not swallow check failures");
  assert.match(gateSection, /when:\s*always/);
  assert.match(gateSection, /-\s*luregate\.sarif/);
  assert.match(gateSection, /-\s*luregate-report\.md/);

  const helperLines: string[] = [];
  const templateLines = template.split(/\r?\n/);
  for (let i = 0; i < templateLines.length; i += 1) {
    const m = templateLines[i]!.match(/^(\s*)-\s+&luregate_cli_helper\s*\|\s*$/);
    if (!m) continue;
    const baseIndent = m[1]!.length;
    let blockIndent: number | undefined;
    for (let j = i + 1; j < templateLines.length; j += 1) {
      const line = templateLines[j]!;
      if (line.trim() === "") {
        helperLines.push("");
        continue;
      }
      const indent = line.match(/^(\s*)/)![1]!.length;
      if (indent <= baseIndent) break;
      if (blockIndent === undefined) blockIndent = indent;
      helperLines.push(line.slice(blockIndent));
    }
    break;
  }
  assert.ok(helperLines.length > 0, "Expected &luregate_cli_helper shell helper in GitLab CI template");

  const rawArgs = checkCommands[0]![1]!.trim().split(/\s+/);
  assert.equal(rawArgs[0], ".");
  const fullJobScript = `set -e\n${helperLines.join("\n")}\nrun_luregate check ${checkCommands[0]![1]!.trim()}\n`;

  const workDir = mkdtempSync(join(tmpdir(), "luregate-gitlab-e2e-"));
  let httpRequestCount = 0;

  const server = createServer((req, res) => {
    httpRequestCount += 1;
    const auth = req.headers.authorization ?? "";
    if (req.url === "/api/invoices/alice") {
      // Simulate cross-tenant BOLA bug: any Bearer token succeeds -> AUTH-02 fail
      if (!auth.startsWith("Bearer ")) {
        res.writeHead(401).end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ id: "alice" }));
      return;
    }
    res.writeHead(404).end();
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const addr = server.address() as AddressInfo;
    writeFileSync(
      join(workDir, "luregate.config.json"),
      JSON.stringify(
        {
          schemaVersion: "0.1.0",
          projectName: "gitlab-single-run-fixture",
          secrets: { enabled: true },
          apiAuth: {
            baseUrl: `http://127.0.0.1:${addr.port}`,
            aliceToken: "token-alice",
            bobToken: "token-bob",
            routes: [
              {
                name: "GET /api/invoices/alice",
                path: "/api/invoices/alice",
                owner: "alice",
              },
            ],
          },
        },
        null,
        2,
      ),
    );

    const res = await new Promise<{ status: number | null; stdout: string; stderr: string }>(
      (resolvePromise, rejectPromise) => {
        const child = spawn("sh", ["-c", fullJobScript], {
          cwd: workDir,
          env: {
            ...process.env,
            LUREGATE_CLI_VERSION: "0.1.0",
            LUREGATE_CLI_BIN: CLI_BIN,
          },
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        child.stdout.setEncoding("utf8");
        child.stderr.setEncoding("utf8");
        child.stdout.on("data", (chunk: string) => {
          stdout += chunk;
        });
        child.stderr.on("data", (chunk: string) => {
          stderr += chunk;
        });
        child.on("error", rejectPromise);
        child.on("close", (code) => {
          resolvePromise({ status: code, stdout, stderr });
        });
      },
    );

    // 1 route -> 3 probes (anon, other, owner) proves exactly one execution of runChecksAsync
    assert.equal(httpRequestCount, 3, "Expected exactly 3 HTTP probes from a single check execution");
    assert.equal(res.status, 1, "Expected rule failure exit code 1 to be propagated");
    assert.equal(res.stderr, "");

    const sarifPath = join(workDir, "luregate.sarif");
    const mdPath = join(workDir, "luregate-report.md");
    assert.ok(existsSync(sarifPath), "Expected luregate.sarif to be generated on failure");
    assert.ok(existsSync(mdPath), "Expected luregate-report.md to be generated on failure");

    const sarif = JSON.parse(readFileSync(sarifPath, "utf8")) as {
      version: string;
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0]?.results.some((r) => r.ruleId === "AUTH-02" && r.level === "error"));

    const sast = readFileSync(join(workDir, "gl-sast-report.json"), "utf8");
    assert.equal(validateGitLabSecurityReport(sast).valid, true);
    assert.equal(compareDefectDojoReimport(sarif, sast).stable, true);

    const md = readFileSync(mdPath, "utf8");
    assert.equal(res.stdout, md, "Stdout should print the exact generated Markdown report");
    assert.match(md, /DELIVERY BLOCKED/);
    assert.match(md, /AUTH-02/);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("export write failure returns exit 2 on passing check without hiding exit 1 on failing check", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-write-err-"));
  const occupiedDir = join(workDir, "cannot-overwrite-dir");
  mkdirSync(occupiedDir, { recursive: true });
  try {
    const passStderr: string[] = [];
    const passStdout: string[] = [];
    const passCode = await runCheckCommand(
      [DEMO_FIXED_DIR, "--sarif-out", occupiedDir, "--markdown-out", "still-written.md"],
      {
        cwd: workDir,
        writeStdout: (line) => passStdout.push(line),
        writeStderr: (line) => passStderr.push(line),
      },
    );
    assert.equal(passCode, 2);
    assert.equal(passStdout.length, 1);
    assert.ok(passStderr.some((line) => line.includes("Failed to write sarif report")));
    assert.ok(existsSync(join(workDir, "still-written.md")));

    const failStderr: string[] = [];
    const failCode = await runCheckCommand(
      [DEMO_BROKEN_DIR, "--sarif-out", occupiedDir],
      {
        cwd: workDir,
        writeStdout: () => {},
        writeStderr: (line) => failStderr.push(line),
      },
    );
    assert.equal(failCode, 1);
    assert.ok(failStderr.some((line) => line.includes("Failed to write sarif report")));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("parseCheckArgs rejects missing option values, unknown options, and conflicting output paths without running checks", async () => {
  const invalidCases = [
    ["--sarif-out"],
    ["--sarif-out", "--markdown"],
    ["--json-out="],
    ["--gitlab-sast"],
    ["--gitlab-sast-out"],
    ["--gitlab-sast-out", "--json"],
    ["--gitlab-sast-out="],
    ["--unknown-flag"],
    ["--json-out", "report.out", "--sarif-out", "report.out"],
    ["--json-out", "report.out", "--gitlab-sast-out", "report.out"],
    ["--markdown-out", "report.out", "--gitlab-sast-out", "./report.out"],
    ["--md-out", "report.out", "--gitlab-sast-out", "report.out"],
    ["--sarif-out", "report.out", "--gitlab-sast-out", "report.out"],
  ];

  for (const args of invalidCases) {
    const parsed = parseCheckArgs(args);
    assert.equal(parsed.ok, false, `Expected parseCheckArgs(${JSON.stringify(args)}) to fail`);

    let executionCount = 0;
    const stdoutLines: string[] = [];
    const stderrLines: string[] = [];
    const code = await runCheckCommand(args, {
      runChecks: async (options) => {
        executionCount += 1;
        return runChecksAsync(options);
      },
      writeStdout: (line) => stdoutLines.push(line),
      writeStderr: (line) => stderrLines.push(line),
    });

    assert.equal(code, 2);
    assert.equal(executionCount, 0);
    if (args.includes("--json")) {
      assert.equal(stdoutLines.length, 1);
      const envelope = JSON.parse(stdoutLines[0]!) as {
        outcome: string;
        exitCode: number;
        error: { code: string };
      };
      assert.equal(envelope.outcome, "error");
      assert.equal(envelope.exitCode, 2);
      assert.equal(envelope.error.code, "CLI_USAGE_ERROR");
      assert.deepEqual(stderrLines, []);
    } else {
      assert.equal(stderrLines.length, 1);
    }
  }

  const deduped = parseCheckArgs([
    "--gitlab-sast-out",
    "artifacts/gl-sast-report.json",
    "--gitlab-sast-out",
    "./artifacts/gl-sast-report.json",
  ]);
  assert.equal(deduped.ok, true);
  if (deduped.ok) {
    assert.deepEqual(deduped.value.outputs, [
      { format: "gitlab-sast", path: "artifacts/gl-sast-report.json" },
    ]);
  }
});

test("check writes --gitlab-sast-out alongside json, markdown, and sarif from a single execution (pass, fail, incomplete)", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-gitlab-multi-"));
  try {
    // 1. Passing check with multi-format output including nested --gitlab-sast-out
    let passRuns = 0;
    let passReport: CheckReport | undefined;
    const passStdout: string[] = [];
    const passStderr: string[] = [];
    const passCode = await runCheckCommand(
      [
        DEMO_FIXED_DIR,
        "--json-out",
        "pass/report.json",
        "--markdown-out",
        "pass/report.md",
        "--sarif-out",
        "pass/report.sarif",
        "--gitlab-sast-out",
        "pass/nested/gl-sast-report.json",
      ],
      {
        cwd: workDir,
        runChecks: async (options) => {
          passRuns += 1;
          passReport = await runChecksAsync(options);
          return passReport;
        },
        writeStdout: (line) => passStdout.push(line),
        writeStderr: (line) => passStderr.push(line),
      },
    );
    assert.equal(passCode, 0);
    assert.equal(passRuns, 1);
    assert.deepEqual(passStderr, []);
    assert.equal(passStdout.length, 1);
    assert.match(passStdout[0]!, /EXECUTED CHECKS PASSED/);

    const passGlRaw = readFileSync(join(workDir, "pass/nested/gl-sast-report.json"), "utf8");
    assert.equal(passGlRaw, `${formatGitLabSecurityReport(passReport!)}\n`);
    assert.equal(validateGitLabSecurityReport(passGlRaw).valid, true);
    const passGl = JSON.parse(passGlRaw) as GitLabSecurityReport;
    assert.equal(passGl.scan.type, "sast");
    assert.equal(passGl.scan.status, "success");
    assert.equal(passGl.vulnerabilities.length, 0);
    assert.ok(existsSync(join(workDir, "pass/report.json")));
    assert.ok(existsSync(join(workDir, "pass/report.md")));
    assert.ok(existsSync(join(workDir, "pass/report.sarif")));

    // 2. Failing check (exit 1) with inline --gitlab-sast-out= and SARIF fingerprint parity
    let failRuns = 0;
    const failStdout: string[] = [];
    const failStderr: string[] = [];
    const failCode = await runCheckCommand(
      [
        DEMO_BROKEN_DIR,
        "--markdown",
        "--json-out=fail/report.json",
        "--md-out=fail/report.md",
        "--sarif-out=fail/report.sarif",
        "--gitlab-sast-out=fail/gl-sast-report.json",
        "--gitlab-sast-out=./fail/gl-sast-report.json",
      ],
      {
        cwd: workDir,
        runChecks: async (options) => {
          failRuns += 1;
          return runChecksAsync(options);
        },
        writeStdout: (line) => failStdout.push(line),
        writeStderr: (line) => failStderr.push(line),
      },
    );
    assert.equal(failCode, 1);
    assert.equal(failRuns, 1);
    assert.deepEqual(failStderr, []);
    assert.equal(failStdout.length, 1);
    assert.match(failStdout[0]!, /DELIVERY BLOCKED/);

    const failGlRaw = readFileSync(join(workDir, "fail/gl-sast-report.json"), "utf8");
    const failSarifRaw = readFileSync(join(workDir, "fail/report.sarif"), "utf8");
    assert.equal(validateGitLabSecurityReport(failGlRaw).valid, true);
    assert.doesNotMatch(failGlRaw, /sb_secret_DEMO_FAKE_KEY_DO_NOT_EXPOSE_987654/);
    const failGl = JSON.parse(failGlRaw) as GitLabSecurityReport;
    assert.ok(
      failGl.vulnerabilities.some((v) => v.identifiers.some((id) => id.value === "RLS-02")),
    );
    assert.ok(
      failGl.vulnerabilities.some((v) => v.identifiers.some((id) => id.value === "SEC-01")),
    );
    assert.equal(compareDefectDojoReimport(failSarifRaw, failGlRaw).stable, true);

    // 3. Incomplete check (exit 2) fails closed in GitLab SAST output
    const emptyProject = join(workDir, "empty-repo");
    mkdirSync(emptyProject, { recursive: true });
    let incRuns = 0;
    const incCode = await runCheckCommand(
      [emptyProject, "--gitlab-sast-out", "incomplete/gl-sast-report.json"],
      {
        cwd: workDir,
        runChecks: async (options) => {
          incRuns += 1;
          return runChecksAsync(options);
        },
        writeStdout: () => {},
        writeStderr: () => {},
      },
    );
    assert.equal(incCode, 2);
    assert.equal(incRuns, 1);
    const incGlRaw = readFileSync(join(workDir, "incomplete/gl-sast-report.json"), "utf8");
    assert.equal(validateGitLabSecurityReport(incGlRaw).valid, true);
    const incGl = JSON.parse(incGlRaw) as GitLabSecurityReport;
    assert.equal(incGl.scan.status, "failure");
    assert.equal(incGl.vulnerabilities.length, 0);
    assert.ok(
      incGl.scan.messages?.some((m) => m.level === "fatal" && m.value.includes("CFG-01")),
    );
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("check enforces CLI_EXPORT_ERROR contract when gitlab-sast rendering is refused or write fails", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-gitlab-err-"));
  const occupiedDir = join(workDir, "cannot-overwrite-dir");
  mkdirSync(occupiedDir, { recursive: true });
  const sentinel = ["sk_live_", "cliGitLabRefusalSentinel987654"].join("");

  try {
    // 1. Missing gitlab-sast reporter on passing check: exit 2, CLI_EXPORT_ERROR in JSON stdout and --json-out, no orphan dir
    const emptyRegistry = createReporterRegistry([]);
    const missingParentDir = join(workDir, "missing-adapter-dir");
    const missingOutPath = join(missingParentDir, "gl-sast-report.json");
    const missingJsonOut = join(workDir, "missing-adapter.json");
    const missingStdout: string[] = [];
    const missingStderr: string[] = [];
    const missingCode = await runCheckCommand(
      [
        DEMO_FIXED_DIR,
        "--json",
        "--json-out",
        missingJsonOut,
        "--markdown-out",
        "missing-adapter.md",
        "--gitlab-sast-out",
        missingOutPath,
      ],
      {
        cwd: workDir,
        reporterRegistry: emptyRegistry,
        writeStdout: (line) => missingStdout.push(line),
        writeStderr: (line) => missingStderr.push(line),
      },
    );
    assert.equal(missingCode, 2);
    assert.deepEqual(missingStderr, []);
    assert.equal(existsSync(missingParentDir), false);
    assert.equal(existsSync(missingOutPath), false);
    assert.ok(existsSync(join(workDir, "missing-adapter.md")));
    assert.equal(missingStdout.length, 1);
    const missingEnvelope = JSON.parse(missingStdout[0]!) as {
      outcome: string;
      exitCode: number;
      overallStatus: string;
      diagnostics: Array<{
        code: string;
        kind: string;
        severity: string;
        message: string;
        file?: string;
        remediation?: string;
      }>;
    };
    assert.equal(missingEnvelope.outcome, "error");
    assert.equal(missingEnvelope.exitCode, 2);
    assert.equal(missingEnvelope.overallStatus, "pass");
    assert.equal(readFileSync(missingJsonOut, "utf8"), `${missingStdout[0]!}\n`);
    assert.ok(
      missingEnvelope.diagnostics.some(
        (d) =>
          d.code === "CLI_EXPORT_ERROR" &&
          d.kind === "error" &&
          d.severity === "error" &&
          d.message.includes('Unsupported report format "gitlab-sast"') &&
          Boolean(d.file) &&
          Boolean(d.remediation),
      ),
    );

    // 2. Throwing gitlab-sast reporter on failing check: exit 1 preserved, secret redacted, other exports written
    const refusingRegistry = createReporterRegistry([
      {
        id: "gitlab-sast",
        version: "1.0.0",
        apiVersion: 1,
        kind: "reporter",
        format: "gitlab-sast",
        contentType: "application/json",
        capabilities: { filesystem: "none", network: false, subprocess: false },
        render: () => {
          throw new Error(`Render refused due to invalid payload (${sentinel})`);
        },
      },
    ]);
    const refusedParentDir = join(workDir, "refused-render-dir");
    const refusedOutPath = join(refusedParentDir, "gl-sast-report.json");
    const refusedStderr: string[] = [];
    const refusedStdout: string[] = [];
    const refusedCode = await runCheckCommand(
      [
        DEMO_BROKEN_DIR,
        "--markdown-out",
        "refused.md",
        "--gitlab-sast-out",
        refusedOutPath,
      ],
      {
        cwd: workDir,
        reporterRegistry: refusingRegistry,
        writeStdout: (line) => refusedStdout.push(line),
        writeStderr: (line) => refusedStderr.push(line),
      },
    );
    assert.equal(refusedCode, 1);
    assert.equal(existsSync(refusedParentDir), false);
    assert.equal(existsSync(refusedOutPath), false);
    assert.ok(existsSync(join(workDir, "refused.md")));
    assert.equal(refusedStdout.length, 1);
    assert.equal(refusedStderr.length, 1);
    assert.match(refusedStderr[0]!, /Failed to write gitlab-sast report/);
    assert.match(refusedStderr[0]!, /\[REDACTED\]/);
    assert.equal(refusedStderr[0]!.includes(sentinel), false);

    // 3. Write failure when --gitlab-sast-out targets an existing directory
    const passWriteStderr: string[] = [];
    const passWriteCode = await runCheckCommand(
      [DEMO_FIXED_DIR, "--gitlab-sast-out", occupiedDir],
      {
        cwd: workDir,
        writeStdout: () => {},
        writeStderr: (line) => passWriteStderr.push(line),
      },
    );
    assert.equal(passWriteCode, 2);
    assert.ok(passWriteStderr.some((line) => line.includes("Failed to write gitlab-sast report")));

    const failWriteStderr: string[] = [];
    const failWriteCode = await runCheckCommand(
      [DEMO_BROKEN_DIR, "--gitlab-sast-out", occupiedDir],
      {
        cwd: workDir,
        writeStdout: () => {},
        writeStderr: (line) => failWriteStderr.push(line),
      },
    );
    assert.equal(failWriteCode, 1);
    assert.ok(failWriteStderr.some((line) => line.includes("Failed to write gitlab-sast report")));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
