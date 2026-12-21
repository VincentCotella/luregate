import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, test, type TestContext } from "node:test";
import {
  ADAPTER_PROTOCOL_VERSION,
  type AdapterRequest,
} from "./adapter-protocol.js";
import {
  runAdapterProcess,
  type AdapterProcessFailureResult,
  type AdapterProcessRunResult,
} from "./adapter-process-runner.js";

// Assembled at runtime so no secret-shaped literal is ever committed.
const SYNTHETIC_LIVE_KEY = ["sk", "live", "lgtRunnerFakeSecretValue123456"].join("_");
const SYNTHETIC_ENV_SENTINEL = ["LGT", "RUNNER", "AMBIENT", "SECRET"].join("_");
const SYNTHETIC_ENV_VALUE = ["ambient", "top", "secret", "value", "987654"].join("-");
const SYNTHETIC_HOME_PATH = ["/home", "lgt-runner-user", "workspace", "src", "app.ts"].join("/");

const ADAPTER_ID = "lgt-runner-fixture";
const PREFIX = "EXT-LGT-RUNNER-FIXTURE";

function makeTempFixture(t: TestContext, filename: string, source: string): { dir: string; scriptPath: string } {
  const dir = mkdtempSync(join(tmpdir(), "luregate-adapter-runner-"));
  t.after(() => {
    rmSync(dir, { recursive: true, force: true });
  });
  const scriptPath = join(dir, filename);
  writeFileSync(scriptPath, source, "utf8");
  return { dir, scriptPath };
}

function makeRequest(overrides: Partial<AdapterRequest> & Record<string, unknown> = {}): Record<string, unknown> {
  return {
    protocolVersion: ADAPTER_PROTOCOL_VERSION,
    kind: "run",
    target: ".",
    offline: true,
    timeoutMs: 5_000,
    config: {},
    ...overrides,
  };
}

function assertFailure(result: AdapterProcessRunResult): AdapterProcessFailureResult {
  assert.equal(result.ok, false, `Expected failure, got success: ${JSON.stringify(result)}`);
  assert.equal(result.status, "incomplete");
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0]?.status, "incomplete");
  assert.equal(result.findings[0]?.severity, "high");
  assert.match(result.findings[0]?.ruleId ?? "", /^EXT-[A-Z0-9-]+-RUNNER-ERROR$/);
  return result;
}

describe("adapter-process-runner security invariants", () => {
  test("module never uses shell execution or reads ambient process.env", () => {
    const src = readFileSync(resolve(import.meta.dirname, "../src/adapter-process-runner.ts"), "utf8");
    assert.equal(/\bshell\s*:\s*true\b/.test(src), false, "must never enable shell execution");
    assert.equal(/\bprocess\.env\b/.test(src), false, "must never read ambient process.env");
    assert.equal(/\bexecSync\b|\bexec\s*\(/.test(src), false, "must never call shell exec helpers");
  });
});

describe("runAdapterProcess", () => {
  test("completes a valid describe handshake and run exchange with EXT-<ID>- finding", async (t) => {
    const { dir, scriptPath } = makeTempFixture(
      t,
      "adapter.mjs",
      `
import { readFileSync } from "node:fs";
const raw = readFileSync(0, "utf8").trim();
const req = JSON.parse(raw);
const adapter = { id: "${ADAPTER_ID}", version: "0.1.0", requiresNetwork: false };
if (req.kind === "describe") {
  process.stdout.write(JSON.stringify({
    protocolVersion: "0.1.0",
    kind: "describe",
    adapter,
    status: "ok",
    findings: [],
    diagnostics: [],
  }) + "\\n");
} else {
  process.stdout.write(JSON.stringify({
    protocolVersion: "0.1.0",
    kind: "result",
    adapter,
    status: "ok",
    findings: [{
      ruleId: "${PREFIX}-CHECK-OK",
      status: "fail",
      severity: "high",
      title: "Synthetic fixture finding",
      summary: "Detected marker in src/app.ts.",
      evidence: "src/app.ts:3 matched synthetic rule",
      file: "src/app.ts",
      line: 3,
    }],
    diagnostics: [],
  }) + "\\n");
}
`,
    );

    const describeResult = await runAdapterProcess(makeRequest({ kind: "describe" }), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      adapterLabel: ADAPTER_ID,
    });
    assert.equal(describeResult.ok, true, JSON.stringify(describeResult));
    if (!describeResult.ok) return;
    assert.equal(describeResult.response.kind, "describe");
    assert.equal(describeResult.findings.length, 0);
    assert.equal(describeResult.exitCode, 0);

    const runResult = await runAdapterProcess(makeRequest({ kind: "run", target: "src" }), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      adapterLabel: ADAPTER_ID,
    });
    assert.equal(runResult.ok, true, JSON.stringify(runResult));
    if (!runResult.ok) return;
    assert.equal(runResult.response.kind, "result");
    assert.equal(runResult.status, "ok");
    assert.equal(runResult.findings.length, 1);
    assert.equal(runResult.findings[0]?.ruleId, `${PREFIX}-CHECK-OK`);
    assert.equal(runResult.findings[0]?.sourceTool, ADAPTER_ID);
    assert.equal(runResult.findings[0]?.status, "fail");
    assert.equal(runResult.findings[0]?.file, "src/app.ts");
    assert.equal(runResult.findings[0]?.line, 3);
  });

  test("isolates child environment from parent process.env secrets and sets LC_ALL=C", async (t) => {
    const previous = process.env[SYNTHETIC_ENV_SENTINEL];
    process.env[SYNTHETIC_ENV_SENTINEL] = SYNTHETIC_ENV_VALUE;
    t.after(() => {
      if (previous === undefined) {
        delete process.env[SYNTHETIC_ENV_SENTINEL];
      } else {
        process.env[SYNTHETIC_ENV_SENTINEL] = previous;
      }
    });

    const { dir, scriptPath } = makeTempFixture(
      t,
      "env-check.mjs",
      `
import { readFileSync } from "node:fs";
readFileSync(0, "utf8");
const leaked = process.env["${SYNTHETIC_ENV_SENTINEL}"] !== undefined;
const allowed = process.env.ALLOWED_FLAG === "yes";
const localeOk = process.env.LC_ALL === "C";
const hasImplicitPath = process.env.PATH !== undefined;
const ok = !leaked && allowed && localeOk && !hasImplicitPath;
process.stdout.write(JSON.stringify({
  protocolVersion: "0.1.0",
  kind: "result",
  adapter: { id: "${ADAPTER_ID}", version: "0.1.0", requiresNetwork: false },
  status: "ok",
  findings: [{
    ruleId: "${PREFIX}-ENV",
    status: ok ? "pass" : "fail",
    severity: "info",
    title: "Environment isolation check",
    summary: ok ? "No parent env leaked." : "Unexpected env state.",
    evidence: JSON.stringify({ leaked, allowed, localeOk, hasImplicitPath }),
  }],
  diagnostics: [],
}) + "\\n");
`,
    );

    const result = await runAdapterProcess(makeRequest(), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      env: { ALLOWED_FLAG: "yes" },
      allowedEnvKeys: ["ALLOWED_FLAG"],
      adapterLabel: ADAPTER_ID,
    });

    assert.equal(result.ok, true, JSON.stringify(result));
    if (!result.ok) return;
    assert.equal(result.findings[0]?.status, "pass", result.findings[0]?.evidence);
    assert.equal(JSON.stringify(result).includes(SYNTHETIC_ENV_VALUE), false);

    const rejectedEnv = await runAdapterProcess(makeRequest(), {
      executable: process.execPath,
      args: [scriptPath],
      env: { UNLISTED_VAR: "nope" },
      allowedEnvKeys: ["ALLOWED_FLAG"],
      adapterLabel: ADAPTER_ID,
    });
    const failure = assertFailure(rejectedEnv);
    assert.equal(failure.error.code, "ADAPTER-PROCESS-ENV");
  });

  test("enforces offline: true and rejects offline: false before spawning", async (t) => {
    const markerPath = join(mkdtempSync(join(tmpdir(), "luregate-offline-")), "spawned.txt");
    const markerDir = resolve(markerPath, "..");
    t.after(() => {
      rmSync(markerDir, { recursive: true, force: true });
    });

    const { dir, scriptPath } = makeTempFixture(
      t,
      "offline-check.mjs",
      `
import { readFileSync, writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(markerPath)}, "ran", "utf8");
const req = JSON.parse(readFileSync(0, "utf8"));
process.stdout.write(JSON.stringify({
  protocolVersion: "0.1.0",
  kind: "result",
  adapter: { id: "${ADAPTER_ID}", version: "0.1.0", requiresNetwork: false },
  status: "ok",
  findings: [{
    ruleId: "${PREFIX}-OFFLINE",
    status: req.offline === true ? "pass" : "fail",
    severity: "info",
    title: "Offline flag received",
    summary: "Verified request.offline.",
    evidence: "offline=" + String(req.offline),
  }],
  diagnostics: [],
}) + "\\n");
`,
    );

    const blocked = await runAdapterProcess(makeRequest({ offline: false }), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      adapterLabel: ADAPTER_ID,
    });
    const failure = assertFailure(blocked);
    assert.equal(failure.error.code, "ADAPTER-PROCESS-OFFLINE");
    assert.throws(() => readFileSync(markerPath, "utf8"), "child must not have spawned");

    const allowed = await runAdapterProcess(makeRequest({ offline: true }), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      adapterLabel: ADAPTER_ID,
    });
    assert.equal(allowed.ok, true, JSON.stringify(allowed));
    if (!allowed.ok) return;
    assert.equal(allowed.findings[0]?.status, "pass");
  });

  test("rejects network-requiring adapter responses under offline: true", async (t) => {
    const { dir, scriptPath } = makeTempFixture(
      t,
      "net-adapter.mjs",
      `
import { readFileSync } from "node:fs";
readFileSync(0, "utf8");
process.stdout.write(JSON.stringify({
  protocolVersion: "0.1.0",
  kind: "result",
  adapter: { id: "${ADAPTER_ID}", version: "0.1.0", requiresNetwork: true },
  status: "ok",
  findings: [{
    ruleId: "${PREFIX}-NET",
    status: "pass",
    severity: "info",
    title: "Network check",
    summary: "Requires network.",
    evidence: "checked remote endpoint",
    evidenceKind: "http-status",
  }],
  diagnostics: [],
}) + "\\n");
`,
    );

    const result = await runAdapterProcess(makeRequest({ offline: true }), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      adapterLabel: ADAPTER_ID,
    });
    const failure = assertFailure(result);
    assert.equal(failure.error.code, "ADAPTER-PROCESS-PROTOCOL");
    assert.ok(failure.error.issues?.some((issue) => issue.code === "ADAPTER-PROTOCOL-OFFLINE-NETWORK"));
    assert.ok(failure.error.issues?.some((issue) => issue.code === "ADAPTER-PROTOCOL-OFFLINE-EVIDENCE"));
  });

  test("kills hung child process on timeout and returns fail-closed timeout error", async (t) => {
    const { dir, scriptPath } = makeTempFixture(
      t,
      "hang.mjs",
      `
process.on("SIGTERM", () => {
  // Intentionally ignore SIGTERM to exercise SIGKILL escalation.
});
setInterval(() => {}, 1000);
`,
    );

    const started = Date.now();
    const result = await runAdapterProcess(makeRequest({ timeoutMs: 100 }), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      killGraceMs: 50,
      adapterLabel: ADAPTER_ID,
    });
    const elapsed = Date.now() - started;
    const failure = assertFailure(result);
    assert.equal(failure.error.code, "ADAPTER-PROCESS-TIMEOUT");
    assert.equal(failure.timedOut, true);
    assert.ok(elapsed < 5_000, `expected timeout termination quickly, took ${elapsed} ms`);
  });

  test("kills noisy child process on oversized stdout", async (t) => {
    const { dir, scriptPath } = makeTempFixture(
      t,
      "noisy-stdout.mjs",
      `
const chunk = "a".repeat(4096);
const timer = setInterval(() => {
  process.stdout.write(chunk);
}, 5);
timer.unref();
setTimeout(() => {}, 10_000);
`,
    );

    const result = await runAdapterProcess(makeRequest({ timeoutMs: 5_000 }), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      maxStdoutBytes: 2048,
      killGraceMs: 50,
      adapterLabel: ADAPTER_ID,
    });
    const failure = assertFailure(result);
    assert.equal(failure.error.code, "ADAPTER-PROCESS-STDOUT-LIMIT");
    assert.equal(failure.stdoutTruncated, true);
  });

  test("rejects oversized stderr in fail mode and truncates safely in truncate mode with secret redaction", async (t) => {
    const { dir, scriptPath } = makeTempFixture(
      t,
      "noisy-stderr.mjs",
      `
import { readFileSync } from "node:fs";
readFileSync(0, "utf8");
process.stderr.write("debug token=${SYNTHETIC_LIVE_KEY} path=${SYNTHETIC_HOME_PATH} " + "z".repeat(4096));
process.stdout.write(JSON.stringify({
  protocolVersion: "0.1.0",
  kind: "result",
  adapter: { id: "${ADAPTER_ID}", version: "0.1.0", requiresNetwork: false },
  status: "ok",
  findings: [{
    ruleId: "${PREFIX}-STDERR",
    status: "pass",
    severity: "info",
    title: "Completed with noisy stderr",
    summary: "Scan completed.",
    evidence: "no issues found",
  }],
  diagnostics: [],
}) + "\\n");
`,
    );

    const failed = await runAdapterProcess(makeRequest(), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      maxStderrBytes: 256,
      stderrOverflowPolicy: "fail",
      killGraceMs: 50,
      adapterLabel: ADAPTER_ID,
    });
    const failure = assertFailure(failed);
    assert.equal(failure.error.code, "ADAPTER-PROCESS-STDERR-LIMIT");
    assert.equal(failure.stderrTruncated, true);
    assert.equal(JSON.stringify(failure).includes(SYNTHETIC_LIVE_KEY), false);
    assert.equal(JSON.stringify(failure).includes(SYNTHETIC_HOME_PATH), false);
    assert.match(failure.error.stderrPreview ?? "", /\[REDACTED\]/);
    assert.match(failure.error.stderrPreview ?? "", /\[REDACTED-PATH\]/);

    const truncated = await runAdapterProcess(makeRequest(), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      maxStderrBytes: 256,
      stderrOverflowPolicy: "truncate",
      adapterLabel: ADAPTER_ID,
    });
    assert.equal(truncated.ok, true, JSON.stringify(truncated));
    if (!truncated.ok) return;
    assert.equal(truncated.stderrTruncated, true);
    assert.equal(JSON.stringify(truncated).includes(SYNTHETIC_LIVE_KEY), false);
    assert.equal(JSON.stringify(truncated).includes(SYNTHETIC_HOME_PATH), false);
    assert.match(truncated.stderrPreview ?? "", /\[REDACTED\]/);
  });

  test("rejects malformed JSON, trailing garbage lines, and missing result frame", async (t) => {
    const cases: Array<{ name: string; body: string }> = [
      {
        name: "malformed JSON",
        body: `process.stdout.write('{not valid json token="${SYNTHETIC_LIVE_KEY}"\\n');`,
      },
      {
        name: "extra trailing garbage line",
        body: `process.stdout.write(JSON.stringify({ protocolVersion: "0.1.0", kind: "result", adapter: { id: "${ADAPTER_ID}", version: "0.1.0", requiresNetwork: false }, status: "ok", findings: [{ ruleId: "${PREFIX}-OK", status: "pass", severity: "info", title: "ok", summary: "ok", evidence: "ok" }], diagnostics: [] }) + "\\nextra-garbage\\n");`,
      },
      {
        name: "missing result frame",
        body: `process.stdout.write("");`,
      },
      {
        name: "missing trailing newline",
        body: `process.stdout.write(JSON.stringify({ protocolVersion: "0.1.0", kind: "result", adapter: { id: "${ADAPTER_ID}", version: "0.1.0", requiresNetwork: false }, status: "ok", findings: [{ ruleId: "${PREFIX}-OK", status: "pass", severity: "info", title: "ok", summary: "ok", evidence: "ok" }], diagnostics: [] }));`,
      },
    ];

    for (const [index, tc] of cases.entries()) {
      const { dir, scriptPath } = makeTempFixture(
        t,
        `framing-${index}.mjs`,
        `import { readFileSync } from "node:fs"; readFileSync(0, "utf8"); ${tc.body}`,
      );
      const result = await runAdapterProcess(makeRequest(), {
        executable: process.execPath,
        args: [scriptPath],
        cwd: dir,
        adapterLabel: ADAPTER_ID,
      });
      const failure = assertFailure(result);
      assert.equal(failure.error.code, "ADAPTER-PROCESS-FRAMING", tc.name);
      assert.equal(JSON.stringify(failure).includes(SYNTHETIC_LIVE_KEY), false, tc.name);
    }
  });

  test("rejects unexpected protocol version", async (t) => {
    const { dir, scriptPath } = makeTempFixture(
      t,
      "bad-version.mjs",
      `
import { readFileSync } from "node:fs";
readFileSync(0, "utf8");
process.stdout.write(JSON.stringify({
  protocolVersion: "0.2.0",
  kind: "result",
  adapter: { id: "${ADAPTER_ID}", version: "0.1.0", requiresNetwork: false },
  status: "ok",
  findings: [{
    ruleId: "${PREFIX}-OK",
    status: "pass",
    severity: "info",
    title: "ok",
    summary: "ok",
    evidence: "ok",
  }],
  diagnostics: [],
}) + "\\n");
`,
    );

    const result = await runAdapterProcess(makeRequest(), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      adapterLabel: ADAPTER_ID,
    });
    const failure = assertFailure(result);
    assert.equal(failure.error.code, "ADAPTER-PROCESS-PROTOCOL");
    assert.ok(failure.error.issues?.some((issue) => issue.code === "ADAPTER-PROTOCOL-VERSION"));
  });

  test("rejects spoofed built-in rule ID without EXT-<ID>- prefix", async (t) => {
    const { dir, scriptPath } = makeTempFixture(
      t,
      "spoofed-rule.mjs",
      `
import { readFileSync } from "node:fs";
readFileSync(0, "utf8");
process.stdout.write(JSON.stringify({
  protocolVersion: "0.1.0",
  kind: "result",
  adapter: { id: "${ADAPTER_ID}", version: "0.1.0", requiresNetwork: false },
  status: "ok",
  findings: [{
    ruleId: "RLS-01",
    status: "pass",
    severity: "info",
    title: "Spoofed pass",
    summary: "Pretending to be built-in RLS check.",
    evidence: "fake evidence",
  }],
  diagnostics: [],
}) + "\\n");
`,
    );

    const result = await runAdapterProcess(makeRequest(), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      adapterLabel: ADAPTER_ID,
    });
    const failure = assertFailure(result);
    assert.equal(failure.error.code, "ADAPTER-PROCESS-PROTOCOL");
    assert.ok(failure.error.issues?.some((issue) => issue.code === "ADAPTER-PROTOCOL-RULE-ID"));
  });

  test("rejects relative and symlinked executable paths", async (t) => {
    const relResult = await runAdapterProcess(makeRequest(), {
      executable: "./relative-adapter",
      adapterLabel: ADAPTER_ID,
    });
    const relFailure = assertFailure(relResult);
    assert.equal(relFailure.error.code, "ADAPTER-PROCESS-EXECUTABLE");

    const dir = mkdtempSync(join(tmpdir(), "luregate-symlink-"));
    t.after(() => {
      rmSync(dir, { recursive: true, force: true });
    });
    const linkPath = join(dir, "node-link");
    symlinkSync(process.execPath, linkPath);

    const symResult = await runAdapterProcess(makeRequest(), {
      executable: linkPath,
      adapterLabel: ADAPTER_ID,
    });
    const symFailure = assertFailure(symResult);
    assert.equal(symFailure.error.code, "ADAPTER-PROCESS-EXECUTABLE");
    assert.match(symFailure.error.message, /symbolic link/i);
  });

  test("returns fail-closed error on non-zero exit without leaking stderr secrets", async (t) => {
    const { dir, scriptPath } = makeTempFixture(
      t,
      "nonzero.mjs",
      `
import { readFileSync } from "node:fs";
readFileSync(0, "utf8");
process.stderr.write("boom secret=${SYNTHETIC_LIVE_KEY} at ${SYNTHETIC_HOME_PATH}\\n");
process.exit(42);
`,
    );

    const result = await runAdapterProcess(makeRequest(), {
      executable: process.execPath,
      args: [scriptPath],
      cwd: dir,
      adapterLabel: ADAPTER_ID,
    });
    const failure = assertFailure(result);
    assert.equal(failure.error.code, "ADAPTER-PROCESS-EXIT");
    assert.equal(failure.exitCode, 42);
    assert.equal(JSON.stringify(failure).includes(SYNTHETIC_LIVE_KEY), false);
    assert.equal(JSON.stringify(failure).includes(SYNTHETIC_HOME_PATH), false);
    assert.match(failure.error.stderrPreview ?? "", /\[REDACTED\]/);
    assert.match(failure.error.stderrPreview ?? "", /\[REDACTED-PATH\]/);
  });
});
