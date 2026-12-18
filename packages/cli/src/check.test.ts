import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { formatMarkdownReport, runChecksAsync, type CheckReport } from "@luregate/core";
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

test("GitLab CI template executes check once, writes both artifacts, prints markdown, and propagates failure exit code", async () => {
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
    ["--unknown-flag"],
    ["--json-out", "report.out", "--sarif-out", "report.out"],
  ];

  for (const args of invalidCases) {
    const parsed = parseCheckArgs(args);
    assert.equal(parsed.ok, false, `Expected parseCheckArgs(${JSON.stringify(args)}) to fail`);

    let executionCount = 0;
    const stderrLines: string[] = [];
    const code = await runCheckCommand(args, {
      runChecks: async (options) => {
        executionCount += 1;
        return runChecksAsync(options);
      },
      writeStdout: () => {},
      writeStderr: (line) => stderrLines.push(line),
    });

    assert.equal(code, 2);
    assert.equal(executionCount, 0);
    assert.equal(stderrLines.length, 1);
  }
});
