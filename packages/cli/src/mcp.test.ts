import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  JSON_RPC_ERROR_CODES,
  LOCAL_MCP_TOOL_NAMES,
  MCP_PROTOCOL_VERSION,
  MCP_SERVER_NAME,
  type JsonRpcErrorResponse,
  type JsonRpcResponse,
  type JsonRpcSuccessResponse,
} from "@luregate/core";
import { parseMcpArgs } from "./mcp.js";

const CLI_BIN = resolve(import.meta.dirname, "bin.js");
const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const FIXED_DEMO_DIR = resolve(REPO_ROOT, "examples/demo-invoices/revisions/03-fixed-rls");

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function runCliSync(args: string[], options?: { cwd?: string; env?: NodeJS.ProcessEnv }) {
  return spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd: options?.cwd,
    env: options?.env,
    encoding: "utf8",
    timeout: 10_000,
  });
}

function frameContentLength(obj: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  return Buffer.concat([
    Buffer.from(`Content-Length: ${body.byteLength}\r\n\r\n`, "ascii"),
    body,
  ]);
}

function parseContentLengthFrames(raw: Buffer): JsonRpcResponse[] {
  const messages: JsonRpcResponse[] = [];
  let offset = 0;
  while (offset < raw.byteLength) {
    const sepIdx = raw.indexOf("\r\n\r\n", offset);
    assert.notEqual(sepIdx, -1, `Expected Content-Length header separator in: ${raw.toString("utf8")}`);
    const header = raw.subarray(offset, sepIdx).toString("ascii");
    const match = /^Content-Length:\s*(\d+)$/i.exec(header.trim());
    assert.ok(match, `Invalid Content-Length header: ${header}`);
    const length = Number.parseInt(match[1]!, 10);
    const start = sepIdx + 4;
    const end = start + length;
    assert.ok(end <= raw.byteLength, "Truncated Content-Length frame");
    messages.push(JSON.parse(raw.subarray(start, end).toString("utf8")) as JsonRpcResponse);
    offset = end;
  }
  return messages;
}

function asSuccess(res: JsonRpcResponse | undefined): JsonRpcSuccessResponse {
  assert.ok(res !== undefined, "Expected JSON-RPC response");
  assert.ok("result" in res, `Expected success response, got: ${JSON.stringify(res)}`);
  return res;
}

function asError(res: JsonRpcResponse | undefined): JsonRpcErrorResponse {
  assert.ok(res !== undefined, "Expected JSON-RPC error response");
  assert.ok("error" in res, `Expected error response, got: ${JSON.stringify(res)}`);
  return res;
}

function startMcpChild(args: string[], options?: { cwd?: string; env?: NodeJS.ProcessEnv }) {
  const child = spawn(process.execPath, [CLI_BIN, "mcp", ...args], {
    cwd: options?.cwd,
    env: options?.env,
    stdio: ["pipe", "pipe", "pipe"],
    timeout: 15_000,
    killSignal: "SIGKILL",
  });

  const stdoutChunks: Buffer[] = [];
  const stderrChunks: Buffer[] = [];
  let lineBuffer = "";
  const waiters: Array<{
    predicate: () => boolean;
    resolve: () => void;
    timer: NodeJS.Timeout;
  }> = [];

  const checkWaiters = () => {
    for (let i = waiters.length - 1; i >= 0; i--) {
      const w = waiters[i]!;
      if (w.predicate()) {
        clearTimeout(w.timer);
        waiters.splice(i, 1);
        w.resolve();
      }
    }
  };

  child.stdout.on("data", (chunk: Buffer) => {
    stdoutChunks.push(chunk);
    lineBuffer += chunk.toString("utf8");
    checkWaiters();
  });

  child.stderr.on("data", (chunk: Buffer) => {
    stderrChunks.push(chunk);
  });

  const exitPromise = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolveExit, rejectExit) => {
    child.once("error", rejectExit);
    child.once("close", (code, signal) => resolveExit({ code, signal }));
  });

  const readJsonLines = (): JsonRpcResponse[] => {
    const raw = Buffer.concat(stdoutChunks).toString("utf8");
    return raw
      .split(/\r?\n/)
      .filter((line) => line.length > 0)
      .map((line) => JSON.parse(line) as JsonRpcResponse);
  };

  const waitForLineCount = (count: number, timeoutMs = 5_000): Promise<JsonRpcResponse[]> =>
    new Promise((resolveWait, rejectWait) => {
      const pred = () => lineBuffer.split("\n").length > count;
      if (pred()) {
        resolveWait(readJsonLines());
        return;
      }
      const timer = setTimeout(() => {
        rejectWait(
          new Error(
            `Timed out waiting for ${count} JSON-RPC lines. stdout=${Buffer.concat(stdoutChunks).toString("utf8")} stderr=${Buffer.concat(stderrChunks).toString("utf8")}`,
          ),
        );
      }, timeoutMs);
      waiters.push({
        predicate: pred,
        resolve: () => resolveWait(readJsonLines()),
        timer,
      });
    });

  const sendLine = (msg: unknown) => {
    child.stdin.write(`${JSON.stringify(msg)}\n`);
  };

  return {
    child,
    sendLine,
    waitForLineCount,
    readJsonLines,
    getStdoutBuffer: () => Buffer.concat(stdoutChunks),
    getStderr: () => Buffer.concat(stderrChunks).toString("utf8"),
    exitPromise,
  };
}

test("parseMcpArgs accepts only explicit --root or standalone help flags", () => {
  assert.deepEqual(parseMcpArgs(["--help"]), { ok: true, value: { mode: "help" } });
  assert.deepEqual(parseMcpArgs(["-h"]), { ok: true, value: { mode: "help" } });
  assert.deepEqual(parseMcpArgs(["help"]), { ok: true, value: { mode: "help" } });
  assert.deepEqual(parseMcpArgs(["--root", "./proj"]), { ok: true, value: { mode: "serve", root: "./proj" } });
  assert.deepEqual(parseMcpArgs(["--root=./proj"]), { ok: true, value: { mode: "serve", root: "./proj" } });

  const invalidCases: string[][] = [
    [],
    ["."],
    ["--root"],
    ["--root="],
    ["--root", "   "],
    ["--root", "--help"],
    ["--root", "-h"],
    ["--root", "a\0b"],
    ["--root", "a", "--root", "b"],
    ["--root", "a", "--help"],
    ["--help", "--extra"],
    ["help", "extra"],
    ["--root", "a", "extra"],
    ["--root", "a", "--offline=false"],
    ["--port", "3000"],
    ["--"],
  ];

  for (const args of invalidCases) {
    const parsed = parseMcpArgs(args);
    assert.equal(parsed.ok, false, `Expected rejection for args: ${JSON.stringify(args)}`);
  }
});

test("luregate help and luregate mcp --help describe offline stdio server cleanly", () => {
  const topHelp = runCliSync(["help"]);
  assert.equal(topHelp.status, 0);
  assert.match(topHelp.stdout, /luregate mcp --root <dir>/);
  assert.equal(topHelp.stderr, "");

  for (const flag of ["--help", "-h", "help"]) {
    const res = runCliSync(["mcp", flag]);
    assert.equal(res.status, 0, `Expected exit 0 for luregate mcp ${flag}`);
    assert.match(res.stdout, /luregate mcp --root <dir>/);
    assert.match(res.stdout, /offline/i);
    assert.match(res.stdout, /read-only/i);
    assert.match(res.stdout, /luregate_check_offline/);
    assert.equal(res.stderr, "");
  }
});

test("luregate mcp strictly rejects invalid arguments and bad --root paths with zero stdout noise", () => {
  const tmp = makeTempDir("luregate-mcp-cli-bad-");
  try {
    const dirA = join(tmp, "dir-a");
    const dirB = join(tmp, "dir-b");
    const filePath = join(tmp, "not-a-dir.txt");
    const danglingLink = join(tmp, "dangling");
    mkdirSync(dirA);
    mkdirSync(dirB);
    writeFileSync(filePath, "hello", "utf8");
    symlinkSync(join(tmp, "does-not-exist"), danglingLink);

    const cases: Array<{ args: string[]; pattern: RegExp }> = [
      { args: ["mcp"], pattern: /Missing required --root/ },
      { args: ["mcp", dirA], pattern: /Unexpected argument/ },
      { args: ["mcp", "--root"], pattern: /Missing value for --root/ },
      { args: ["mcp", "--root="], pattern: /Missing value for --root/ },
      { args: ["mcp", "--root", "--help"], pattern: /Missing value for --root/ },
      { args: ["mcp", "--root", dirA, "--root", dirB], pattern: /Duplicate --root/ },
      { args: ["mcp", "--root", dirA, "--offline=false"], pattern: /Unknown option/ },
      { args: ["mcp", "--root", dirA, "--port", "3000"], pattern: /Unknown option/ },
      { args: ["mcp", "--root", dirA, "--help"], pattern: /cannot be combined/ },
      { args: ["mcp", "--root", dirA, "extra"], pattern: /Unexpected argument/ },
      { args: ["mcp", "--help", "--bogus"], pattern: /cannot be combined/ },
      { args: ["mcp", "--root", join(tmp, "missing")], pattern: /does not exist/ },
      { args: ["mcp", "--root", filePath], pattern: /not a directory/ },
      { args: ["mcp", "--root", danglingLink], pattern: /does not exist/ },
    ];

    for (const c of cases) {
      const res = runCliSync(c.args);
      assert.equal(res.status, 2, `Expected exit 2 for ${JSON.stringify(c.args)}, got ${res.status}`);
      assert.equal(res.stdout, "", `Expected empty stdout for ${JSON.stringify(c.args)}, got ${JSON.stringify(res.stdout)}`);
      assert.match(res.stderr, c.pattern, `Unexpected stderr for ${JSON.stringify(c.args)}: ${res.stderr}`);
    }

    const secretToken = "sk_test_1234567890abcdef";
    const secretFlagRes = runCliSync(["mcp", "--root", dirA, `--token=${secretToken}`]);
    assert.equal(secretFlagRes.status, 2);
    assert.equal(secretFlagRes.stdout, "");
    assert.equal(secretFlagRes.stderr.includes(secretToken), false);
    assert.match(secretFlagRes.stderr, /\[REDACTED\]/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("luregate mcp e2e over stdio: initialize, list, offline calls, root escape rejection, and clean EOF", async () => {
  const tmp = makeTempDir("luregate-mcp-cli-e2e-");
  try {
    const allowedRoot = join(tmp, "allowed");
    const outsideDir = join(tmp, "outside");
    mkdirSync(allowedRoot);
    mkdirSync(outsideDir);

    writeFileSync(
      join(allowedRoot, "luregate.config.json"),
      JSON.stringify(
        {
          projectName: "cli-mcp-e2e",
          privateTables: [],
          migrationsDir: "migrations",
          apiAuth: {
            baseUrl: "http://127.0.0.1:9",
            aliceTokenEnv: "ALICE_TOKEN",
            bobTokenEnv: "BOB_TOKEN",
            routes: [{ name: "GET /api/private", path: "/api/private", owner: "alice" }],
          },
          scanners: [{ tool: "gitleaks", required: true }],
        },
        null,
        2,
      ),
      "utf8",
    );
    mkdirSync(join(allowedRoot, "migrations"));
    writeFileSync(join(allowedRoot, "index.ts"), "export const ok = true;\n", "utf8");
    writeFileSync(join(outsideDir, "secret.txt"), "outside-only\n", "utf8");
    symlinkSync(outsideDir, join(allowedRoot, "escape-link"));

    const beforeEntries = readdirSync(allowedRoot).sort();

    const session = startMcpChild(["--root", allowedRoot], {
      env: {
        ...process.env,
        ALICE_TOKEN: "ambient-alice-secret-never-read",
        BOB_TOKEN: "ambient-bob-secret-never-read",
      },
    });

    try {
      // Confirm zero startup stdout/stderr banner before sending any request.
      await new Promise((r) => setTimeout(r, 100));
      assert.equal(session.getStdoutBuffer().byteLength, 0, "Expected zero startup stdout bytes");
      assert.equal(session.getStderr(), "", "Expected zero startup stderr output");

      // 1. Initialize
      session.sendLine({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {},
          clientInfo: { name: "cli-e2e-test", version: "1.0.0" },
        },
      });
      // Notification produces no reply.
      session.sendLine({ jsonrpc: "2.0", method: "notifications/initialized" });
      // 2. List tools
      session.sendLine({ jsonrpc: "2.0", id: 2, method: "tools/list" });
      // 3. Offline check tool call
      session.sendLine({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "luregate_check_offline", arguments: {} },
      });
      // 4. Detect tool call
      session.sendLine({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "luregate_detect", arguments: {} },
      });
      // 5. Reject traversal '..'
      session.sendLine({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "luregate_detect", arguments: { targetDir: "../outside" } },
      });
      // 6. Reject absolute path outside --root
      session.sendLine({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "luregate_check_offline", arguments: { targetDir: outsideDir } },
      });
      // 7. Reject symlink escape outside --root
      session.sendLine({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "luregate_detect", arguments: { targetDir: "escape-link" } },
      });
      // 8. Reject unexpected offline override argument
      session.sendLine({
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: { name: "luregate_check_offline", arguments: { offline: false } },
      });

      const responses = await session.waitForLineCount(8);
      assert.equal(responses.length, 8);
      assert.deepEqual(
        responses.map((r) => r.id),
        [1, 2, 3, 4, 5, 6, 7, 8],
      );

      // Assert initialize
      const initResult = asSuccess(responses[0]).result as {
        protocolVersion: string;
        capabilities: { tools: Record<string, unknown> };
        serverInfo: { name: string };
      };
      assert.equal(initResult.protocolVersion, MCP_PROTOCOL_VERSION);
      assert.deepEqual(initResult.capabilities, { tools: {} });
      assert.equal(initResult.serverInfo.name, MCP_SERVER_NAME);

      // Assert tools/list
      const listResult = asSuccess(responses[1]).result as {
        tools: Array<{
          name: string;
          inputSchema: { additionalProperties: boolean };
          annotations: {
            readOnlyHint: boolean;
            destructiveHint: boolean;
            idempotentHint: boolean;
            openWorldHint: boolean;
          };
        }>;
      };
      assert.deepEqual(
        listResult.tools.map((t) => t.name),
        [...LOCAL_MCP_TOOL_NAMES],
      );
      for (const tool of listResult.tools) {
        assert.equal(tool.inputSchema.additionalProperties, false);
        assert.equal(tool.annotations.readOnlyHint, true);
        assert.equal(tool.annotations.destructiveHint, false);
        assert.equal(tool.annotations.idempotentHint, true);
        assert.equal(tool.annotations.openWorldHint, false);
      }

      // Assert offline check result
      const checkCall = asSuccess(responses[2]).result as {
        content: Array<{ type: string; text: string }>;
        isError: boolean;
      };
      assert.equal(checkCall.isError, false);
      assert.equal(checkCall.content[0]?.text.includes(allowedRoot), false);
      assert.equal(checkCall.content[0]?.text.includes("ambient-alice-secret-never-read"), false);
      assert.equal(checkCall.content[0]?.text.includes("ambient-bob-secret-never-read"), false);
      const checkPayload = JSON.parse(checkCall.content[0]!.text) as {
        tool: string;
        target: string;
        guarantees: Record<string, boolean>;
        report: { overallStatus: string };
      };
      assert.equal(checkPayload.tool, "luregate_check_offline");
      assert.equal(checkPayload.target, ".");
      assert.equal(checkPayload.guarantees.offline, true);
      assert.equal(checkPayload.guarantees.readOnly, true);
      assert.equal(checkPayload.guarantees.filesWritten, false);
      assert.equal(checkPayload.guarantees.subprocessesExecuted, false);
      assert.equal(checkPayload.guarantees.networkAccessed, false);
      assert.equal(checkPayload.guarantees.ambientEnvRead, false);

      // Assert detect result
      const detectCall = asSuccess(responses[3]).result as {
        content: Array<{ type: string; text: string }>;
        isError: boolean;
      };
      assert.equal(detectCall.isError, false);
      const detectPayload = JSON.parse(detectCall.content[0]!.text) as {
        tool: string;
        target: string;
        guarantees: { offline: boolean; readOnly: boolean };
      };
      assert.equal(detectPayload.tool, "luregate_detect");
      assert.equal(detectPayload.target, ".");
      assert.equal(detectPayload.guarantees.offline, true);
      assert.equal(detectPayload.guarantees.readOnly, true);

      // Assert root escape & invalid param rejections
      for (const idx of [4, 5, 6, 7]) {
        const err = asError(responses[idx]);
        assert.equal(err.error.code, JSON_RPC_ERROR_CODES.INVALID_PARAMS);
        assert.equal(err.error.message.includes(outsideDir), false);
        assert.equal(err.error.message.includes(allowedRoot), false);
      }

      // Close stdin for clean EOF shutdown.
      session.child.stdin.end();
      const exit = await session.exitPromise;
      assert.equal(exit.code, 0);
      assert.equal(exit.signal, null);
      assert.equal(session.getStderr(), "");

      // Ensure read-only execution wrote no files into --root.
      const afterEntries = readdirSync(allowedRoot).sort();
      assert.deepEqual(afterEntries, beforeEntries);
    } finally {
      if (session.child.exitCode === null) {
        session.child.kill("SIGKILL");
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("luregate mcp supports Content-Length framing and trailing newline-less JSON on EOF", async () => {
  // 1. Content-Length framing using --root=<dir> form
  const clSession = startMcpChild([`--root=${FIXED_DEMO_DIR}`]);
  try {
    clSession.child.stdin.write(
      Buffer.concat([
        frameContentLength({ jsonrpc: "2.0", id: "init", method: "initialize", params: {} }),
        frameContentLength({ jsonrpc: "2.0", id: "ping", method: "ping" }),
      ]),
    );
    clSession.child.stdin.end();
    const exit = await clSession.exitPromise;
    assert.equal(exit.code, 0);
    assert.equal(clSession.getStderr(), "");

    const frames = parseContentLengthFrames(clSession.getStdoutBuffer());
    assert.equal(frames.length, 2);
    assert.equal(asSuccess(frames[0]).id, "init");
    assert.deepEqual(asSuccess(frames[1]).result, {});
  } finally {
    if (clSession.child.exitCode === null) {
      clSession.child.kill("SIGKILL");
    }
  }

  // 2. Trailing JSON line without final '\n' flushed on EOF
  const eofSession = startMcpChild(["--root", FIXED_DEMO_DIR]);
  try {
    eofSession.child.stdin.end(JSON.stringify({ jsonrpc: "2.0", id: 99, method: "ping" }));
    const exit = await eofSession.exitPromise;
    assert.equal(exit.code, 0);
    assert.equal(eofSession.getStderr(), "");

    const lines = eofSession.readJsonLines();
    assert.equal(lines.length, 1);
    assert.equal(asSuccess(lines[0]).id, 99);
    assert.deepEqual(asSuccess(lines[0]).result, {});
  } finally {
    if (eofSession.child.exitCode === null) {
      eofSession.child.kill("SIGKILL");
    }
  }
});

test("luregate mcp exits after a terminal framing error even when stdin stays open", async () => {
  const session = startMcpChild(["--root", FIXED_DEMO_DIR]);
  try {
    session.child.stdin.write("Content-Length: 1\r\nContent-Length: 1\r\n\r\n0");
    const exit = await session.exitPromise;
    assert.equal(exit.code, 0);
    const frames = parseContentLengthFrames(session.getStdoutBuffer());
    assert.equal(frames.length, 1);
    assert.equal(asError(frames[0]).error.code, JSON_RPC_ERROR_CODES.INVALID_REQUEST);
    assert.equal(session.getStderr(), "");
  } finally {
    if (session.child.exitCode === null) session.child.kill("SIGKILL");
  }
});

test("luregate mcp shuts down cleanly on SIGTERM with zero extra stdout/stderr noise", async () => {
  const session = startMcpChild(["--root", FIXED_DEMO_DIR]);
  try {
    // Wait for a ping response so the server and SIGTERM handler are definitely registered.
    session.sendLine({ jsonrpc: "2.0", id: "ready", method: "ping" });
    const lines = await session.waitForLineCount(1);
    assert.equal(asSuccess(lines[0]).id, "ready");
    assert.deepEqual(asSuccess(lines[0]).result, {});

    session.child.kill("SIGTERM");
    const exit = await session.exitPromise;
    assert.equal(exit.code, 0);
    assert.equal(exit.signal, null);
    assert.equal(session.readJsonLines().length, 1);
    assert.equal(session.getStderr(), "");
  } finally {
    if (session.child.exitCode === null) {
      session.child.kill("SIGKILL");
    }
  }
});
