import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo, Socket } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import type { CheckReport, RunChecksOptions } from "@luregate/core";
import { parseCheckArgs, runCheckCommand } from "./check.js";

const CLI_BIN = resolve(import.meta.dirname, "bin.js");
const SCANNER_TOOLS = ["gitleaks", "betterleaks", "trivy", "opengrep", "semgrep", "nuclei"] as const;

interface CliResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

function locateBinary(name: string, fallbacks: string[]): string {
  const dirs = [...(process.env.PATH ?? "").split(":").filter(Boolean), ...fallbacks];
  for (const dir of dirs) {
    const candidate = join(dir, name);
    if (existsSync(candidate)) return candidate;
  }
  throw new Error(`Required binary "${name}" not found on PATH.`);
}

function makeFakeScannerSandbox(): {
  binDir: string;
  markerDir: string;
  homeDir: string;
  cleanup: () => void;
} {
  const root = mkdtempSync(join(tmpdir(), "luregate-cli-offline-bin-"));
  const binDir = join(root, "bin");
  const markerDir = join(root, "markers");
  const homeDir = join(root, "home");
  mkdirSync(binDir, { recursive: true });
  mkdirSync(markerDir, { recursive: true });
  mkdirSync(homeDir, { recursive: true });

  symlinkSync(process.execPath, join(binDir, "node"));
  symlinkSync(locateBinary("git", ["/usr/bin", "/bin"]), join(binDir, "git"));
  symlinkSync(locateBinary("sh", ["/bin", "/usr/bin"]), join(binDir, "sh"));

  for (const tool of SCANNER_TOOLS) {
    const scriptPath = join(binDir, tool);
    // Uses Node so no external coreutils (touch/cat) are needed on PATH.
    writeFileSync(
      scriptPath,
      `#!/bin/sh
exec "${process.execPath}" -e '
const fs = require("node:fs");
const path = require("node:path");
const markerDir = process.argv[1];
const tool = process.argv[2];
const args = process.argv.slice(3);
fs.appendFileSync(path.join(markerDir, tool + ".log"), JSON.stringify(args) + "\\n");
if (args[0] === "--version") {
  console.log(tool + " 9.9.9-fake");
  process.exit(0);
}
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--report-path" || args[i] === "--output" || args[i] === "-o") {
    const out = args[i + 1];
    if (out) {
      fs.writeFileSync(out, tool === "gitleaks" || tool === "betterleaks" ? "[]" : tool === "nuclei" ? "" : JSON.stringify({ Results: [], results: [] }));
    }
  }
}
process.exit(0);
' "${markerDir}" "${tool}" "$@"
`,
      "utf8",
    );
    chmodSync(scriptPath, 0o755);
  }

  return {
    binDir,
    markerDir,
    homeDir,
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  };
}

async function runCliAsync(
  args: string[],
  cwd: string,
  env: Record<string, string>,
): Promise<CliResult> {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, [CLI_BIN, ...args], {
      cwd,
      env,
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
    child.on("close", (code, signal) => {
      assert.equal(signal, null, `CLI killed by signal ${signal}`);
      resolvePromise({ status: code, stdout, stderr });
    });
  });
}

function makeSyntheticSentinels(port: number) {
  const suffix = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  return {
    probeUrl: `http://127.0.0.1:${port}`,
    names: {
      stagingUrl: "LUREGATE_CLI_OFFLINE_STAGING_URL",
      aliceToken: "LUREGATE_CLI_OFFLINE_ALICE_TOKEN",
      bobToken: "LUREGATE_CLI_OFFLINE_BOB_TOKEN",
      nucleiUrl: "LUREGATE_CLI_OFFLINE_NUCLEI_URL",
    },
    values: {
      aliceToken: `dummy_cli_alice_${suffix}`,
      bobToken: `dummy_cli_bob_${suffix}`,
      inlineAlice: `dummy_cli_inline_alice_${suffix}`,
      inlineBob: `dummy_cli_inline_bob_${suffix}`,
      argSecret: `dummy_cli_arg_${suffix}`,
      nucleiEnvUrl: `http://127.0.0.1:${port}/nuclei-env-${suffix}`,
    },
  };
}

function assertNoSentinelLeak(text: string, values: Record<string, string>, label: string): void {
  for (const [name, value] of Object.entries(values)) {
    assert.equal(text.includes(value), false, `${label}: sentinel "${name}" leaked.`);
  }
}

test("parseCheckArgs supports --offline, rejects value overrides, and preserves positional escaping", () => {
  const okDefault = parseCheckArgs(["--json"]);
  assert.equal(okDefault.ok, true);
  if (okDefault.ok) assert.equal(okDefault.value.offline, false);

  const okOffline = parseCheckArgs([".", "--offline", "--staged", "--json"]);
  assert.equal(okOffline.ok, true);
  if (okOffline.ok) {
    assert.equal(okOffline.value.offline, true);
    assert.equal(okOffline.value.staged, true);
    assert.equal(okOffline.value.stdoutFormat, "json");
  }

  const okEscaped = parseCheckArgs(["--", "--offline"]);
  assert.equal(okEscaped.ok, true);
  if (okEscaped.ok) {
    assert.equal(okEscaped.value.offline, false);
    assert.equal(okEscaped.value.targetDir, "--offline");
  }

  for (const badArgs of [["--offline=false"], ["--offline=true"], ["--offline=0"]]) {
    const res = parseCheckArgs(badArgs);
    assert.equal(res.ok, false, `Expected ${JSON.stringify(badArgs)} to be rejected`);
  }
});

test("runCheckCommand forwards offline: true only when requested and rejects --offline=false before running checks", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-offline-unit-"));
  try {
    const captured: RunChecksOptions[] = [];
    const fakeReport: CheckReport = {
      schemaVersion: "0.1.0",
      toolVersion: "0.1.0",
      generatedAt: "2026-01-01T00:00:00.000Z",
      targetDir: workDir,
      projectName: "unit-fixture",
      overallStatus: "pass",
      summary: { totalChecks: 1, passed: 1, failed: 0, incomplete: 0, skipped: 0 },
      findings: [
        {
          ruleId: "SEC-OK",
          category: "secrets",
          status: "pass",
          severity: "info",
          title: "ok",
          summary: "ok",
          evidence: "ok",
        },
      ],
      coverageLimits: [],
    };

    const codeWithout = await runCheckCommand([workDir, "--json"], {
      cwd: workDir,
      runChecks: async (opts) => {
        captured.push(opts);
        return fakeReport;
      },
      writeStdout: () => {},
      writeStderr: () => {},
    });
    assert.equal(codeWithout, 0);
    assert.equal("offline" in captured[0]!, false);

    const codeWith = await runCheckCommand([workDir, "--offline", "--json"], {
      cwd: workDir,
      runChecks: async (opts) => {
        captured.push(opts);
        return fakeReport;
      },
      writeStdout: () => {},
      writeStderr: () => {},
    });
    assert.equal(codeWith, 0);
    assert.equal(captured[1]?.offline, true);

    const stdoutLines: string[] = [];
    const badCode = await runCheckCommand([workDir, "--offline=false", "--json"], {
      cwd: workDir,
      runChecks: async (opts) => {
        captured.push(opts);
        return fakeReport;
      },
      writeStdout: (line) => stdoutLines.push(line),
      writeStderr: () => {},
    });
    assert.equal(badCode, 2);
    assert.equal(captured.length, 2, "Checks must not execute on invalid --offline=false flag");
    const envelope = JSON.parse(stdoutLines[0]!) as {
      outcome: string;
      error: { code: string };
    };
    assert.equal(envelope.outcome, "error");
    assert.equal(envelope.error.code, "CLI_USAGE_ERROR");
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("CLI --offline blocks live loopback HTTP probes, fake scanner binaries, and sentinel env vars while preserving non-offline control behavior", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-offline-e2e-"));
  const sandbox = makeFakeScannerSandbox();
  let tcpConnections = 0;
  let httpRequests = 0;
  const sockets = new Set<Socket>();

  const server = createServer((req, res) => {
    httpRequests += 1;
    const auth = req.headers.authorization ?? "";
    const status = auth.includes("alice") ? 200 : 403;
    res.writeHead(status, { "content-type": "application/json" }).end("{}");
  });
  server.on("connection", (socket) => {
    tcpConnections += 1;
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const port = (server.address() as AddressInfo).port;
    const sentinels = makeSyntheticSentinels(port);

    mkdirSync(join(workDir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(workDir, "supabase/migrations/001_init.sql"),
      `CREATE TABLE public.items (id uuid, owner_id uuid);
       ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
       CREATE POLICY "owner_only" ON public.items FOR SELECT TO authenticated USING ((select auth.uid()) = owner_id);`,
    );
    writeFileSync(
      join(workDir, "luregate.config.json"),
      JSON.stringify(
        {
          schemaVersion: "0.1.0",
          projectName: "cli-offline-e2e",
          offline: false,
          network: true,
          permissions: { network: true, env: true, subprocess: true },
          profiles: { staging: { network: true } },
          migrationsDir: "supabase/migrations",
          privateTables: [{ table: "items", ownerColumn: "owner_id" }],
          secrets: { enabled: true },
          scanners: [
            {
              tool: "nuclei",
              required: true,
              targetUrl: `${sentinels.probeUrl}/nuclei-literal`,
              targetUrlEnv: sentinels.names.nucleiUrl,
              extraArgs: ["-H", `Authorization: Bearer ${sentinels.values.argSecret}`],
            },
            { tool: "gitleaks", required: false },
          ],
          apiAuth: {
            baseUrl: sentinels.probeUrl,
            baseUrlEnv: sentinels.names.stagingUrl,
            aliceToken: sentinels.values.inlineAlice,
            aliceTokenEnv: sentinels.names.aliceToken,
            bobToken: sentinels.values.inlineBob,
            bobTokenEnv: sentinels.names.bobToken,
            routes: [{ name: "item", path: "/api/items/1", owner: "alice" }],
          },
        },
        null,
        2,
      ),
    );

    const env: Record<string, string> = {
      PATH: sandbox.binDir,
      HOME: sandbox.homeDir,
      NO_COLOR: "1",
      LANG: "C.UTF-8",
      LC_ALL: "C.UTF-8",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_CONFIG_NOSYSTEM: "1",
      LUREGATE_STAGING_URL: sentinels.probeUrl,
      LUREGATE_ALICE_TOKEN: sentinels.values.aliceToken,
      LUREGATE_BOB_TOKEN: sentinels.values.bobToken,
      [sentinels.names.stagingUrl]: sentinels.probeUrl,
      [sentinels.names.aliceToken]: sentinels.values.aliceToken,
      [sentinels.names.bobToken]: sentinels.values.bobToken,
      [sentinels.names.nucleiUrl]: sentinels.values.nucleiEnvUrl,
    };

    // 1. With --offline: zero TCP/HTTP traffic, zero fake scanner invocations, zero sentinel leaks.
    const jsonOutPath = join(workDir, "offline-report.json");
    const offlineRes = await runCliAsync(
      ["check", "--offline", "--json", "--json-out", jsonOutPath],
      workDir,
      env,
    );
    assert.equal(offlineRes.status, 2);
    assert.equal(offlineRes.stderr, "");
    assert.equal(tcpConnections, 0, "Expected 0 TCP connections in --offline mode");
    assert.equal(httpRequests, 0, "Expected 0 HTTP requests in --offline mode");
    assert.deepEqual(
      readdirSync(sandbox.markerDir),
      [],
      "Expected 0 fake scanner binary invocations in --offline mode",
    );
    assertNoSentinelLeak(offlineRes.stdout, sentinels.values, "cli-offline-stdout");
    assert.equal(offlineRes.stdout.includes(sentinels.probeUrl), false);
    assert.equal(offlineRes.stdout.includes(sentinels.names.stagingUrl), false);
    assert.equal(offlineRes.stdout.includes(sentinels.names.nucleiUrl), false);

    const jsonOutContent = readFileSync(jsonOutPath, "utf8");
    assert.equal(jsonOutContent, offlineRes.stdout);

    const parsedOffline = JSON.parse(offlineRes.stdout) as {
      contractVersion: string;
      command: string;
      outcome: string;
      exitCode: number;
      overallStatus: string;
      summary: CheckReport["summary"];
      findings: CheckReport["findings"];
      coverage: CheckReport["coverage"];
      coverageLimits: string[];
      diagnostics: Array<{ code: string; kind: string; tool?: string; remediation?: string }>;
    };
    assert.equal(parsedOffline.contractVersion, "1.0");
    assert.equal(parsedOffline.command, "check");
    assert.equal(parsedOffline.outcome, "incomplete");
    assert.equal(parsedOffline.exitCode, 2);
    assert.equal(parsedOffline.overallStatus, "incomplete");
    assert.deepEqual(
      parsedOffline.findings.map((f) => [f.ruleId, f.status]),
      [
        ["RLS-OK", "pass"],
        ["SEC-OK", "pass"],
        ["EXT-NUCLEI-OFFLINE", "incomplete"],
        ["EXT-GITLEAKS-OFFLINE", "skipped"],
        ["AUTH-00", "incomplete"],
      ],
    );
    assert.deepEqual(parsedOffline.summary, {
      totalChecks: 5,
      passed: 2,
      failed: 0,
      incomplete: 2,
      skipped: 1,
    });
    assert.deepEqual(
      parsedOffline.diagnostics.map((d) => [d.code, d.kind]),
      [
        ["EXT-NUCLEI-OFFLINE", "incomplete"],
        ["EXT-GITLEAKS-OFFLINE", "skipped"],
        ["AUTH-00", "incomplete"],
      ],
    );
    assert.match(
      parsedOffline.diagnostics.find((d) => d.code === "EXT-GITLEAKS-OFFLINE")?.remediation ?? "",
      /offline mode/i,
    );
    assert.ok(
      parsedOffline.coverageLimits.some((line) => /caller-enforced offline mode/i.test(line)),
    );

    // 2. Without --offline (control): proves the test harness actually catches live probes & scanner runs.
    const onlineRes = await runCliAsync(["check", "--json"], workDir, env);
    assert.equal(onlineRes.status, 0);
    assert.equal(httpRequests, 3, "Control run without --offline should issue 3 HTTP probes");
    assert.deepEqual(
      readdirSync(sandbox.markerDir).sort(),
      ["gitleaks.log", "nuclei.log"],
      "Control run without --offline should invoke configured fake scanner binaries",
    );
  } finally {
    for (const s of sockets) s.destroy();
    await new Promise<void>((r) => server.close(() => r()));
    sandbox.cleanup();
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("CLI --offline handles ok-with-skips, clean local ok, schemaVersion 1.0 CFG-01, and --staged", async () => {
  const workDir = mkdtempSync(join(tmpdir(), "luregate-cli-offline-states-"));
  const sandbox = makeFakeScannerSandbox();
  let httpRequests = 0;
  const server = createServer((_req, res) => {
    httpRequests += 1;
    res.writeHead(200).end("{}");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const port = (server.address() as AddressInfo).port;
    const env: Record<string, string> = {
      PATH: sandbox.binDir,
      HOME: sandbox.homeDir,
      NO_COLOR: "1",
      LANG: "C.UTF-8",
      LC_ALL: "C.UTF-8",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_AUTHOR_NAME: "Luregate Test",
      GIT_AUTHOR_EMAIL: "test@example.invalid",
      GIT_COMMITTER_NAME: "Luregate Test",
      GIT_COMMITTER_EMAIL: "test@example.invalid",
    };

    // 1. Optional scanner + local secrets -> exit 0, ok-with-skips, 0 scanner invocations
    writeFileSync(join(workDir, "index.ts"), "export const clean = true;\n");
    writeFileSync(
      join(workDir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "offline-ok-with-skips",
        secrets: { enabled: true },
        scanners: [{ tool: "gitleaks", required: false }],
      }),
    );
    const skipsRes = await runCliAsync(["check", "--offline", "--json"], workDir, env);
    assert.equal(skipsRes.status, 0);
    const skipsJson = JSON.parse(skipsRes.stdout) as { outcome: string; summary: CheckReport["summary"] };
    assert.equal(skipsJson.outcome, "ok-with-skips");
    assert.equal(skipsJson.summary.skipped, 1);
    assert.deepEqual(readdirSync(sandbox.markerDir), []);

    // 2. Local secrets only -> exit 0, ok
    writeFileSync(
      join(workDir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "offline-clean-ok",
        secrets: { enabled: true },
      }),
    );
    const okRes = await runCliAsync(["check", "--offline", "--json"], workDir, env);
    assert.equal(okRes.status, 0);
    const okJson = JSON.parse(okRes.stdout) as { outcome: string; diagnostics: unknown[] };
    assert.equal(okJson.outcome, "ok");
    assert.deepEqual(okJson.diagnostics, []);

    // 3. schemaVersion 1.0 staging profile -> exit 2, CFG-01, 0 HTTP hits
    writeFileSync(
      join(workDir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "1.0",
        projectName: "offline-v1-config",
        modules: {
          secrets: { enabled: true },
          "api-auth": {
            baseUrl: `http://127.0.0.1:${port}`,
            routes: [{ name: "r", path: "/r", owner: "alice" }],
          },
        },
        profiles: {
          staging: { network: true, modules: ["secrets", "api-auth"] },
        },
      }),
    );
    const v1Res = await runCliAsync(["check", "--offline", "--json"], workDir, env);
    assert.equal(v1Res.status, 2);
    const v1Json = JSON.parse(v1Res.stdout) as { outcome: string; findings: CheckReport["findings"] };
    assert.equal(v1Json.outcome, "incomplete");
    assert.equal(v1Json.findings[0]?.ruleId, "CFG-01");
    assert.equal(httpRequests, 0);

    // 4. --staged --offline on Git repo with untrusted 0.1.0 apiAuth + scanners
    const stagedDir = mkdtempSync(join(tmpdir(), "luregate-cli-offline-staged-"));
    try {
      const dummyToken = "dummy_staged_token_never_leak";
      writeFileSync(join(stagedDir, "app.ts"), "export const ok = 1;\n");
      writeFileSync(
        join(stagedDir, "luregate.config.json"),
        JSON.stringify({
          schemaVersion: "0.1.0",
          projectName: "offline-staged-fixture",
          secrets: { enabled: true },
          scanners: [{ tool: "nuclei", required: true, targetUrl: `http://127.0.0.1:${port}` }],
          apiAuth: {
            baseUrl: `http://127.0.0.1:${port}`,
            aliceToken: dummyToken,
            bobToken: dummyToken,
            routes: [{ name: "r", path: "/r", owner: "alice" }],
          },
        }),
      );
      for (const gitArgs of [
        ["init", "-q"],
        ["config", "user.name", "Luregate Test"],
        ["config", "user.email", "test@example.invalid"],
        ["add", "."],
        ["commit", "-q", "-m", "init"],
      ]) {
        const g = spawnSync("git", ["-c", "commit.gpgsign=false", ...gitArgs], {
          cwd: stagedDir,
          env,
          encoding: "utf8",
        });
        assert.equal(g.status, 0, g.stderr);
      }

      const stagedRes = await runCliAsync(["check", "--staged", "--offline", "--json"], stagedDir, env);
      assert.equal(stagedRes.status, 0);
      assert.equal(stagedRes.stdout.includes(dummyToken), false);
      const stagedJson = JSON.parse(stagedRes.stdout) as {
        outcome: string;
        staged: { offline: boolean; projectCodeExecuted: boolean };
      };
      assert.equal(stagedJson.outcome, "ok");
      assert.equal(stagedJson.staged.offline, true);
      assert.equal(stagedJson.staged.projectCodeExecuted, false);
      assert.equal(httpRequests, 0);
      assert.deepEqual(readdirSync(sandbox.markerDir), []);
    } finally {
      rmSync(stagedDir, { recursive: true, force: true });
    }
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    sandbox.cleanup();
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("check accepts one --scanner-db-age per tool and rejects unsafe or ambiguous values before execution", async () => {
  const valid = parseCheckArgs([
    "--scanner-db-age", "trivy:default:db/trivy.json",
    "--scanner-db-age=gitleaks:0:metadata/rules file.json",
  ]);
  assert.ok(valid.ok);
  assert.deepEqual(valid.value.scannerDbAge, {
    trivy: { metadataPath: "db/trivy.json" },
    gitleaks: { metadataPath: "metadata/rules file.json", maxAgeMs: 0 },
  });

  for (const value of [
    "", "trivy", "unknown:0:db.json", "constructor:0:db.json", "trivy:-1:db.json",
    "trivy:1.5:db.json", "trivy:1e2:db.json", "trivy:9007199254740992:db.json",
    "trivy:0:", "trivy:0:   ", "trivy:0:../private-sentinel", "trivy:0:dir/../metadata.json",
    "trivy:0:/private-sentinel", "trivy:0:C:\\private-sentinel", "trivy:0:dir\\..\\file",
  ]) {
    const result = parseCheckArgs(["--scanner-db-age", value]);
    assert.ok(!result.ok, value);
    assert.doesNotMatch(result.error, /private-sentinel/);
  }

  const out: string[] = [];
  const status = await runCheckCommand([
    "--json", "--scanner-db-age", "trivy:10:one.json", "--scanner-db-age=trivy:20:two.json",
  ], {
    runChecks: async () => assert.fail("duplicate policy must fail before execution"),
    writeStdout: (s) => out.push(s),
  });
  assert.equal(status, 2);
  assert.equal(JSON.parse(out.join("")).error.code, "CLI_USAGE_ERROR");
});

test("check gates a fake scanner on target-relative metadata without probing on stale, missing or offline runs", async (t) => {
  const sandbox = makeFakeScannerSandbox();
  t.after(sandbox.cleanup);
  const target = join(sandbox.homeDir, "app");
  mkdirSync(target);
  writeFileSync(join(target, "luregate.config.json"), JSON.stringify({
    schemaVersion: "0.1.0", projectName: "freshness", secrets: { enabled: false },
    scanners: [{ tool: "trivy", required: true }],
  }));
  const env = { PATH: sandbox.binDir, HOME: sandbox.homeDir, NO_COLOR: "1" };
  const args = ["check", "app", "--json", "--scanner-db-age", "trivy:60000:trivy.json"];
  const file = join(target, "trivy.json");
  for (const [metadata, expected] of [
    [undefined, "EXT-TRIVY-DB-UNKNOWN"],
    ["{private-sentinel", "EXT-TRIVY-DB-INVALID"],
    ['{"UpdatedAt":"2000-01-01T00:00:00Z"}', "EXT-TRIVY-DB-STALE"],
  ] as const) {
    if (metadata !== undefined) writeFileSync(file, metadata);
    const res = await runCliAsync(args, sandbox.homeDir, env);
    assert.equal(res.status, 2, res.stdout);
    assert.equal(res.stderr, "");
    assert.doesNotMatch(res.stdout, /private-sentinel/);
    const report = JSON.parse(res.stdout);
    assert.equal(report.outcome, "incomplete");
    assert.equal(report.findings[0].ruleId, expected);
    assert.deepEqual(readdirSync(sandbox.markerDir), []);
  }
  const offline = await runCliAsync([...args, "--offline"], sandbox.homeDir, env);
  assert.equal(offline.status, 2);
  assert.equal(JSON.parse(offline.stdout).findings[0].ruleId, "EXT-TRIVY-OFFLINE");
  assert.deepEqual(readdirSync(sandbox.markerDir), []);

  writeFileSync(file, JSON.stringify({ UpdatedAt: new Date().toISOString() }));
  const fresh = await runCliAsync(args, sandbox.homeDir, env);
  assert.equal(fresh.status, 0, fresh.stdout);
  assert.equal(JSON.parse(fresh.stdout).summary.passed, 1);
  assert.deepEqual(readdirSync(sandbox.markerDir), ["trivy.log"]);
});
