import assert from "node:assert/strict";
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import {
  createLocalMcpHandler,
  JSON_RPC_ERROR_CODES,
  LOCAL_MCP_TOOL_NAMES,
  MCP_PROTOCOL_VERSION,
  serveLocalMcpStdio,
  type JsonRpcErrorResponse,
  type JsonRpcResponse,
  type JsonRpcSuccessResponse,
} from "./mcp-server.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const NEXTJS_FIXTURE = resolve(REPO_ROOT, "fixtures/nextjs-supabase");

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function asSuccess(res: JsonRpcResponse | null): JsonRpcSuccessResponse {
  assert.ok(res !== null, "Expected JSON-RPC response, got null");
  assert.ok("result" in res, `Expected success response, got error: ${JSON.stringify(res)}`);
  return res;
}

function asError(res: JsonRpcResponse | null): JsonRpcErrorResponse {
  assert.ok(res !== null, "Expected JSON-RPC error response, got null");
  assert.ok("error" in res, `Expected error response, got success: ${JSON.stringify(res)}`);
  return res;
}

function parseToolPayload<T = Record<string, unknown>>(res: JsonRpcResponse | null): T {
  const ok = asSuccess(res);
  const body = ok.result as { content: Array<{ type: string; text: string }>; isError: boolean };
  assert.equal(body.isError, false);
  assert.equal(body.content.length, 1);
  assert.equal(body.content[0]?.type, "text");
  return JSON.parse(body.content[0]!.text) as T;
}

function frameContentLength(obj: unknown): Buffer {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  return Buffer.concat([
    Buffer.from(`Content-Length: ${body.byteLength}\r\n\r\n`, "ascii"),
    body,
  ]);
}

function parseContentLengthFrames(raw: Buffer): unknown[] {
  const messages: unknown[] = [];
  let offset = 0;
  while (offset < raw.byteLength) {
    const sepIdx = raw.indexOf("\r\n\r\n", offset);
    assert.notEqual(sepIdx, -1, "Expected Content-Length header separator");
    const header = raw.subarray(offset, sepIdx).toString("ascii");
    const match = /^Content-Length:\s*(\d+)$/i.exec(header.trim());
    assert.ok(match, `Invalid header: ${header}`);
    const length = Number.parseInt(match[1]!, 10);
    const start = sepIdx + 4;
    const end = start + length;
    assert.ok(end <= raw.byteLength, "Truncated Content-Length frame");
    messages.push(JSON.parse(raw.subarray(start, end).toString("utf8")));
    offset = end;
  }
  return messages;
}

async function waitForOutput(
  stream: PassThrough,
  predicate: (buf: Buffer) => boolean,
  timeoutMs = 2000,
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  return new Promise<Buffer>((resolvePromise, rejectPromise) => {
    const timer = setTimeout(() => {
      stream.off("data", onData);
      rejectPromise(
        new Error(`Timed out waiting for MCP stdio output. Got: ${Buffer.concat(chunks).toString("utf8")}`),
      );
    }, timeoutMs);

    const onData = (chunk: Buffer) => {
      chunks.push(chunk);
      const full = Buffer.concat(chunks);
      if (predicate(full)) {
        clearTimeout(timer);
        stream.off("data", onData);
        resolvePromise(full);
      }
    };

    stream.on("data", onData);
  });
}

test("constructor requires valid existing allowedRoots directories and valid size limits", () => {
  assert.throws(() => createLocalMcpHandler({ allowedRoots: [] }), /allowedRoots/);

  const missing = join(tmpdir(), `luregate-missing-${Date.now()}`);
  assert.throws(() => createLocalMcpHandler({ allowedRoots: [missing] }), /does not exist/);

  const tmp = makeTempDir("luregate-mcp-ctor-");
  try {
    const filePath = join(tmp, "file.txt");
    writeFileSync(filePath, "hi");
    assert.throws(() => createLocalMcpHandler({ allowedRoots: [filePath] }), /not a directory/);
    assert.throws(
      () => createLocalMcpHandler({ allowedRoots: [tmp], maxMessageBytes: 10 }),
      /maxMessageBytes/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("MCP handshake: initialize, notifications/initialized, ping, and tools/list", () => {
  const handler = createLocalMcpHandler({ allowedRoots: [NEXTJS_FIXTURE] });

  const init = asSuccess(
    handler.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "test-client", version: "1.0.0" },
      },
    }),
  );
  assert.equal(init.id, 1);
  assert.deepEqual(init.result, {
    protocolVersion: MCP_PROTOCOL_VERSION,
    capabilities: { tools: {} },
    serverInfo: {
      name: "luregate-local-mcp",
      version: "0.1.0",
    },
  });

  // Notifications without id must not produce a response.
  const notified = handler.handleMessage({
    jsonrpc: "2.0",
    method: "notifications/initialized",
  });
  assert.equal(notified, null);

  // Sending notifications/initialized WITH an id is treated as an unknown request method.
  const badNotification = asError(
    handler.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "notifications/initialized",
    }),
  );
  assert.equal(badNotification.error.code, JSON_RPC_ERROR_CODES.METHOD_NOT_FOUND);

  const ping = asSuccess(
    handler.handleMessage({ jsonrpc: "2.0", id: "ping-1", method: "ping" }),
  );
  assert.equal(ping.id, "ping-1");
  assert.deepEqual(ping.result, {});

  const listed = asSuccess(
    handler.handleMessage({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
  );
  const tools = (listed.result as { tools: Array<{ name: string; annotations: Record<string, unknown>; inputSchema: Record<string, unknown> }> }).tools;
  assert.deepEqual(
    tools.map((t) => t.name),
    [...LOCAL_MCP_TOOL_NAMES],
  );
  for (const tool of tools) {
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.destructiveHint, false);
    assert.equal(tool.annotations.openWorldHint, false);
    assert.equal(tool.inputSchema.additionalProperties, false);
  }
});

test("luregate_detect runs locally and offline on fixtures/nextjs-supabase", () => {
  const handler = createLocalMcpHandler({ allowedRoots: [REPO_ROOT] });

  const payload = parseToolPayload<{
    tool: string;
    target: string;
    report: {
      workspaceKind: string;
      roots: Array<{ root: string; capabilities: Array<{ id: string }> }>;
      guarantees: { offline: boolean; projectCodeExecuted: boolean; secretsRead: boolean };
    };
    guarantees: { offline: boolean; readOnly: boolean; subprocessesExecuted: boolean; networkAccessed: boolean };
  }>(
    handler.handleMessage({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: {
        name: "luregate_detect",
        arguments: {
          targetDir: "fixtures/nextjs-supabase",
          limits: { maxDepth: 4, maxFiles: 100 },
        },
      },
    }),
  );

  assert.equal(payload.tool, "luregate_detect");
  assert.equal(payload.target, "fixtures/nextjs-supabase");
  assert.equal(payload.report.workspaceKind, "single-root");
  assert.equal(payload.report.guarantees.offline, true);
  assert.equal(payload.report.guarantees.projectCodeExecuted, false);
  assert.equal(payload.report.guarantees.secretsRead, false);
  assert.equal(payload.guarantees.subprocessesExecuted, false);
  assert.equal(payload.guarantees.networkAccessed, false);

  const capIds = payload.report.roots[0]!.capabilities.map((c) => c.id);
  assert.ok(capIds.includes("nextjs"));
  assert.ok(capIds.includes("supabase"));

  // Absolute host path must never leak.
  assert.doesNotMatch(JSON.stringify(payload), new RegExp(REPO_ROOT.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));

  // Reject limits above built-in defaults.
  const tooHigh = asError(
    handler.handleMessage({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "luregate_detect",
        arguments: { targetDir: "fixtures/nextjs-supabase", limits: { maxDepth: 999 } },
      },
    }),
  );
  assert.equal(tooHigh.error.code, JSON_RPC_ERROR_CODES.INVALID_PARAMS);
});

test("luregate_check_offline enforces offline=true, disables scanners, blocks network, and redacts secrets", () => {
  const tmp = makeTempDir("luregate-mcp-check-");
  const prevEnv = process.env.LUREGATE_MCP_AMBIENT_SENTINEL;
  const ambientSentinel = "AMBIENT_SENTINEL_NEVER_READ_554433";
  const inlineSecret = "sb_secret_SYNTHETIC_TOKEN_DO_NOT_LEAK_12345";
  const urlCred = "supersecretpass999";
  const originalFetch = globalThis.fetch;
  let fetchCalled = false;

  process.env.LUREGATE_MCP_AMBIENT_SENTINEL = ambientSentinel;
  globalThis.fetch = (() => {
    fetchCalled = true;
    throw new Error("Network must never be called by local MCP server!");
  }) as typeof fetch;

  try {
    mkdirSync(join(tmp, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(tmp, "supabase/migrations/001_init.sql"),
      `CREATE TABLE public.items (id uuid, user_id uuid);
       ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;
       CREATE POLICY "owner_select" ON public.items FOR SELECT TO authenticated USING ((select auth.uid()) = user_id);`,
    );
    writeFileSync(join(tmp, "app.ts"), `export const key = "${inlineSecret}";\n`);
    writeFileSync(
      join(tmp, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "mcp-offline-test",
        migrationsDir: "supabase/migrations",
        privateTables: [{ table: "items", ownerColumn: "user_id" }],
        apiAuth: {
          baseUrl: `https://alice:${urlCred}@example.invalid`,
          aliceToken: "Bearer synthetic-alice-token-xyz",
          bobTokenEnv: "LUREGATE_MCP_AMBIENT_SENTINEL",
          routes: [{ name: "items", path: "/api/items", owner: "alice" }],
        },
        scanners: [
          { tool: "gitleaks", required: true },
          { tool: "trivy", required: false },
        ],
      }),
    );

    const handler = createLocalMcpHandler({ allowedRoots: [tmp] });
    const rawRes = handler.handleMessage({
      jsonrpc: "2.0",
      id: 20,
      method: "tools/call",
      params: { name: "luregate_check_offline", arguments: { targetDir: "." } },
    });
    const payload = parseToolPayload<{
      tool: string;
      report: {
        overallStatus: string;
        targetDir: string;
        findings: Array<{ ruleId: string; status: string }>;
      };
      guarantees: { offline: boolean; subprocessesExecuted: boolean; ambientEnvRead: boolean };
    }>(rawRes);

    assert.equal(fetchCalled, false);
    assert.equal(payload.tool, "luregate_check_offline");
    assert.equal(payload.report.overallStatus, "fail");
    assert.equal(payload.report.targetDir, "<allowed-root>");
    assert.equal(payload.guarantees.offline, true);
    assert.equal(payload.guarantees.subprocessesExecuted, false);
    assert.equal(payload.guarantees.ambientEnvRead, false);

    const ruleIds = new Map(payload.report.findings.map((f) => [f.ruleId, f.status]));
    assert.equal(ruleIds.get("RLS-OK"), "pass");
    assert.equal(ruleIds.get("SEC-02"), "fail");
    assert.equal(ruleIds.get("AUTH-00"), "incomplete");
    assert.equal(ruleIds.get("EXT-GITLEAKS-OFFLINE"), "incomplete");
    assert.equal(ruleIds.get("EXT-TRIVY-OFFLINE"), "skipped");

    const serialized = JSON.stringify(payload);
    assert.ok(!serialized.includes(inlineSecret), "inline secret leaked");
    assert.ok(!serialized.includes(urlCred), "URL password leaked");
    assert.ok(!serialized.includes(ambientSentinel), "ambient env sentinel leaked");
    assert.ok(!serialized.includes("synthetic-alice-token-xyz"), "inline alice token leaked");
    assert.ok(!serialized.includes(tmp), "raw host path leaked");

    // Caller must not be allowed to pass offline: false or disableExternalScanners: false.
    const overrideOffline = asError(
      handler.handleMessage({
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: {
          name: "luregate_check_offline",
          arguments: { targetDir: ".", offline: false },
        },
      }),
    );
    assert.equal(overrideOffline.error.code, JSON_RPC_ERROR_CODES.INVALID_PARAMS);
  } finally {
    globalThis.fetch = originalFetch;
    if (prevEnv === undefined) {
      delete process.env.LUREGATE_MCP_AMBIENT_SENTINEL;
    } else {
      process.env.LUREGATE_MCP_AMBIENT_SENTINEL = prevEnv;
    }
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("luregate_validate_config and luregate_explain_config work on files and inline objects with redaction", () => {
  const tmp = makeTempDir("luregate-mcp-cfg-");
  const legacyToken = "sk_live_LEGACY_INLINE_TOKEN_999888777";
  try {
    const configPath = join(tmp, "luregate.config.json");
    writeFileSync(
      configPath,
      JSON.stringify({
        schemaVersion: "1.0",
        projectName: "cfg-test",
        modules: {
          secrets: { enabled: true, scanPaths: ["src"] },
          "api-auth": {
            enabled: true,
            baseUrl: "https://staging.example.invalid",
            aliceTokenEnv: "LUREGATE_ALICE_TOKEN",
            bobTokenEnv: "LUREGATE_BOB_TOKEN",
            routes: [{ name: "docs", path: "/api/docs", owner: "alice" }],
          },
        },
        profiles: {
          offline: { modules: ["secrets"], network: false },
          staging: { modules: ["secrets", "api-auth"], network: true },
        },
      }),
    );

    const handler = createLocalMcpHandler({ allowedRoots: [tmp] });

    const validatedFile = parseToolPayload<{
      valid: boolean;
      schemaVersion: string;
      projectName: string;
      configPath: string;
      errors: unknown[];
      guarantees: { offline: boolean; filesWritten: boolean; secretsRedacted: boolean };
    }>(
      handler.handleMessage({
        jsonrpc: "2.0",
        id: 30,
        method: "tools/call",
        params: {
          name: "luregate_validate_config",
          arguments: { targetDir: ".", configPath: "luregate.config.json" },
        },
      }),
    );
    assert.equal(validatedFile.valid, true);
    assert.equal(validatedFile.schemaVersion, "1.0");
    assert.equal(validatedFile.projectName, "cfg-test");
    assert.equal(validatedFile.errors.length, 0);
    assert.ok(!validatedFile.configPath.includes(tmp), "raw config path leaked");
    assert.equal(validatedFile.guarantees.filesWritten, false);

    // Inline legacy 0.1.0 config with secret must validate with warning and never echo the secret.
    const validatedInline = parseToolPayload<{
      valid: boolean;
      schemaVersion: string;
      warnings: Array<{ code: string }>;
    }>(
      handler.handleMessage({
        jsonrpc: "2.0",
        id: 31,
        method: "tools/call",
        params: {
          name: "luregate_validate_config",
          arguments: {
            config: {
              schemaVersion: "0.1.0",
              projectName: "inline-legacy",
              apiAuth: {
                baseUrl: "https://example.invalid",
                aliceToken: legacyToken,
                routes: [{ name: "me", path: "/me", owner: "alice" }],
              },
            },
          },
        },
      }),
    );
    assert.equal(validatedInline.valid, true);
    assert.ok(validatedInline.warnings.some((w) => w.code === "CFG_INLINE_SECRET_DEPRECATED"));
    assert.ok(!JSON.stringify(validatedInline).includes(legacyToken));
    assert.ok(!("config" in validatedInline));

    // Explain file config with profile selector.
    const explainedFile = parseToolPayload<{
      result: {
        ok: boolean;
        selectedProfile: string;
        roots: Array<{
          root: string;
          activeModules: string[];
          network: { requested: boolean };
        }>;
      };
    }>(
      handler.handleMessage({
        jsonrpc: "2.0",
        id: 32,
        method: "tools/call",
        params: {
          name: "luregate_explain_config",
          arguments: { targetDir: ".", profile: "offline" },
        },
      }),
    );
    assert.equal(explainedFile.result.ok, true);
    assert.equal(explainedFile.result.selectedProfile, "offline");
    assert.deepEqual(explainedFile.result.roots[0]!.activeModules, ["secrets"]);
    assert.equal(explainedFile.result.roots[0]!.network.requested, false);
    assert.ok(!JSON.stringify(explainedFile).includes(tmp));

    // Explain inline legacy config redacts inline secret.
    const explainedInline = parseToolPayload<{
      result: {
        ok: boolean;
        roots: Array<{
          modules: Array<{ id: string; settings: Array<{ key: string; value: unknown }> }>;
        }>;
      };
    }>(
      handler.handleMessage({
        jsonrpc: "2.0",
        id: 33,
        method: "tools/call",
        params: {
          name: "luregate_explain_config",
          arguments: {
            config: {
              schemaVersion: "0.1.0",
              projectName: "inline-explain",
              apiAuth: {
                baseUrl: "https://example.invalid",
                aliceToken: legacyToken,
                routes: [{ name: "me", path: "/me", owner: "alice" }],
              },
            },
          },
        },
      }),
    );
    assert.equal(explainedInline.result.ok, true);
    const apiMod = explainedInline.result.roots[0]!.modules.find((m) => m.id === "api-auth");
    assert.ok(apiMod);
    const aliceSetting = apiMod.settings.find((s) => s.key === "aliceToken");
    assert.equal(aliceSetting?.value, "[REDACTED]");
    assert.ok(!JSON.stringify(explainedInline).includes(legacyToken));

    // Reject mixing inline config and path arguments.
    const mixed = asError(
      handler.handleMessage({
        jsonrpc: "2.0",
        id: 34,
        method: "tools/call",
        params: {
          name: "luregate_validate_config",
          arguments: { config: { schemaVersion: "1.0", projectName: "x" }, targetDir: "." },
        },
      }),
    );
    assert.equal(mixed.error.code, JSON_RPC_ERROR_CODES.INVALID_PARAMS);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("JSON-RPC error codes cover parse, invalid request, method not found, invalid params, size limit, and internal error", () => {
  const handler = createLocalMcpHandler({
    allowedRoots: [NEXTJS_FIXTURE],
    maxMessageBytes: 256,
  });

  // -32700 parse error
  const parseErr = asError(handler.handleRawMessage("{not json"));
  assert.equal(parseErr.error.code, JSON_RPC_ERROR_CODES.PARSE_ERROR);

  // -32600 oversized raw message
  const huge = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", pad: "x".repeat(400) });
  const sizeErr = asError(handler.handleRawMessage(huge));
  assert.equal(sizeErr.error.code, JSON_RPC_ERROR_CODES.INVALID_REQUEST);
  assert.match(sizeErr.error.message, /maximum allowed size/i);

  // -32600 invalid envelopes
  assert.equal(asError(handler.handleMessage([])).error.code, JSON_RPC_ERROR_CODES.INVALID_REQUEST);
  assert.equal(
    asError(handler.handleMessage({ jsonrpc: "1.0", id: 1, method: "ping" })).error.code,
    JSON_RPC_ERROR_CODES.INVALID_REQUEST,
  );
  assert.equal(
    asError(handler.handleMessage({ jsonrpc: "2.0", id: { bad: true }, method: "ping" })).error.code,
    JSON_RPC_ERROR_CODES.INVALID_REQUEST,
  );

  // -32601 method not found
  const noMethod = asError(
    handler.handleMessage({ jsonrpc: "2.0", id: 5, method: "resources/list" }),
  );
  assert.equal(noMethod.error.code, JSON_RPC_ERROR_CODES.METHOD_NOT_FOUND);

  // -32602 invalid params
  assert.equal(
    asError(handler.handleMessage({ jsonrpc: "2.0", id: 6, method: "tools/call", params: {} })).error.code,
    JSON_RPC_ERROR_CODES.INVALID_PARAMS,
  );
  assert.equal(
    asError(
      handler.handleMessage({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "luregate_nonexistent", arguments: {} },
      }),
    ).error.code,
    JSON_RPC_ERROR_CODES.INVALID_PARAMS,
  );
  assert.equal(
    asError(
      handler.handleMessage({
        jsonrpc: "2.0",
        id: 8,
        method: "initialize",
        params: "bad",
      }),
    ).error.code,
    JSON_RPC_ERROR_CODES.INVALID_PARAMS,
  );

  // -32603 internal error via throwing getter on inline object
  const explodingConfig: Record<string, unknown> = {};
  Object.defineProperty(explodingConfig, "schemaVersion", {
    enumerable: true,
    get() {
      throw new Error(`boom with sb_secret_SHOULD_REDACT_000111222 at ${NEXTJS_FIXTURE}`);
    },
  });
  const internalErr = asError(
    handler.handleMessage({
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: { name: "luregate_validate_config", arguments: { config: explodingConfig } },
    }),
  );
  assert.equal(internalErr.error.code, JSON_RPC_ERROR_CODES.INTERNAL_ERROR);
  assert.ok(!internalErr.error.message.includes("sb_secret_SHOULD_REDACT_000111222"));
  assert.ok(!internalErr.error.message.includes(NEXTJS_FIXTURE));
});

test("offline MCP checks confine configured scan roots, migration directories and SQL files", () => {
  const tmp = makeTempDir("luregate-mcp-static-");
  try {
    const root = join(tmp, "workspace");
    const outside = join(tmp, "other");
    mkdirSync(join(root, "sql"), { recursive: true });
    mkdirSync(outside);
    writeFileSync(join(outside, "private.sql"), "CREATE TABLE accounts (id int);");
    symlinkSync(outside, join(root, "link"), "dir");
    symlinkSync(join(outside, "private.sql"), join(root, "sql", "schema.sql"), "file");
    const handler = createLocalMcpHandler({ allowedRoots: [root] });
    const check = (settings: object) => {
      writeFileSync(join(root, "luregate.config.json"), JSON.stringify({ projectName: "local", ...settings }));
      return handler.handleMessage({
        jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "luregate_check_offline", arguments: {} },
      });
    };
    const privateTables = [{ table: "accounts", ownerColumn: "id" }];
    for (const settings of [
      { scanPaths: ["../other"] },
      { secrets: { scanPaths: [outside] } },
      { secrets: { scanPaths: ["link"] } },
      { secrets: { scanPaths: ["link/private.sql"] } },
      { privateTables, migrationsDir: "link" },
      { privateTables, migrationsDir: "sql" },
    ]) {
      const { error } = asError(check(settings));
      assert.equal(error.code, JSON_RPC_ERROR_CODES.INVALID_PARAMS);
      assert.ok(!error.message.includes(tmp));
    }
    const missing = parseToolPayload<{ report: { overallStatus: string } }>(check({ scanPaths: ["missing"] }));
    assert.equal(missing.report.overallStatus, "incomplete");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("allowedRoots strictly blocks ../ traversal, outside absolute paths, and escaping symlinks", () => {
  const allowed = makeTempDir("luregate-mcp-allowed-");
  const outside = makeTempDir("luregate-mcp-outside-");
  try {
    const outsideConfig = join(outside, "luregate.config.json");
    writeFileSync(
      outsideConfig,
      JSON.stringify({ schemaVersion: "1.0", projectName: "outside-secret" }),
    );

    const escapeDirLink = join(allowed, "escape-dir");
    symlinkSync(outside, escapeDirLink, "dir");

    const escapeConfigLink = join(allowed, "escape.json");
    symlinkSync(outsideConfig, escapeConfigLink, "file");

    const sub = join(allowed, "sub");
    mkdirSync(sub);
    symlinkSync(outsideConfig, join(sub, "luregate.config.json"), "file");

    const danglingLink = join(allowed, "dangling.json");
    symlinkSync(join(outside, "missing.json"), danglingLink, "file");

    const handler = createLocalMcpHandler({ allowedRoots: [allowed] });

    const cases: Array<{ name: string; args: Record<string, unknown> }> = [
      { name: "luregate_detect", args: { targetDir: "../outside" } },
      { name: "luregate_detect", args: { targetDir: "..\\outside" } },
      { name: "luregate_detect", args: { targetDir: outside } },
      { name: "luregate_detect", args: { targetDir: "escape-dir" } },
      { name: "luregate_detect", args: { targetDir: ".", ignorePaths: ["../secret"] } },
      { name: "luregate_check_offline", args: { targetDir: "escape-dir" } },
      { name: "luregate_check_offline", args: { targetDir: ".", configPath: "../outside/luregate.config.json" } },
      { name: "luregate_check_offline", args: { targetDir: ".", configPath: "escape.json" } },
      { name: "luregate_check_offline", args: { targetDir: "sub" } },
      { name: "luregate_check_offline", args: { targetDir: ".", configPath: "dangling.json" } },
      { name: "luregate_validate_config", args: { targetDir: ".", configPath: "escape.json" } },
      { name: "luregate_validate_config", args: { targetDir: "sub" } },
      { name: "luregate_validate_config", args: { targetDir: ".", configPath: outsideConfig } },
      { name: "luregate_explain_config", args: { targetDir: ".", configPath: "escape.json" } },
      { name: "luregate_explain_config", args: { targetDir: "sub" } },
    ];

    for (const [idx, c] of cases.entries()) {
      const res = asError(
        handler.handleMessage({
          jsonrpc: "2.0",
          id: 100 + idx,
          method: "tools/call",
          params: { name: c.name, arguments: c.args },
        }),
      );
      assert.equal(
        res.error.code,
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        `Case ${idx} (${c.name} ${JSON.stringify(c.args)}) should be rejected with -32602`,
      );
    }
  } finally {
    rmSync(allowed, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test("serveLocalMcpStdio supports chunked newline-delimited JSON-RPC and recovers from oversized lines", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const controller = serveLocalMcpStdio({
    allowedRoots: [REPO_ROOT],
    input,
    output,
    maxMessageBytes: 512,
  });

  const expected = waitForOutput(output, (buf) => {
    const lines = buf.toString("utf8").split("\n").filter(Boolean);
    return lines.length >= 4;
  });

  const initLine = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: MCP_PROTOCOL_VERSION } }) + "\n";
  // Split initialize across two chunks to verify buffering.
  input.write(initLine.slice(0, 20));
  input.write(initLine.slice(20));

  // Notification produces no reply.
  input.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");

  // Oversized line triggers -32600 error, then recovers for the next message.
  input.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping", pad: "a".repeat(700) }) + "\n");

  input.write(JSON.stringify({ jsonrpc: "2.0", id: 3, method: "ping" }) + "\n");

  input.write(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "luregate_detect", arguments: { targetDir: "fixtures/nextjs-supabase" } },
    }) + "\n",
  );

  const raw = await expected;
  const lines = raw.toString("utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as JsonRpcResponse);
  assert.equal(lines.length, 4);
  assert.equal(asSuccess(lines[0]!).id, 1);
  assert.equal(asError(lines[1]!).error.code, JSON_RPC_ERROR_CODES.INVALID_REQUEST);
  assert.equal(asSuccess(lines[2]!).id, 3);
  const detectPayload = parseToolPayload<{ target: string }>(lines[3]!);
  assert.equal(detectPayload.target, "fixtures/nextjs-supabase");

  input.end();
  await controller.closed;
});

test("serveLocalMcpStdio supports Content-Length framing (UTF-8) and recovers from oversized bodies", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const controller = serveLocalMcpStdio({
    allowedRoots: [NEXTJS_FIXTURE],
    input,
    output,
    maxMessageBytes: 256,
  });

  const expected = waitForOutput(output, (buf) => {
    try {
      return parseContentLengthFrames(buf).length >= 3;
    } catch {
      return false;
    }
  });

  // Multi-byte UTF-8 character in clientInfo tests byte-accurate framing.
  const initFrame = frameContentLength({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: MCP_PROTOCOL_VERSION, clientInfo: { name: "café-🚀" } },
  });
  input.write(initFrame.subarray(0, 10));
  input.write(initFrame.subarray(10, 28));
  input.write(initFrame.subarray(28));

  // Oversized body must be rejected and discarded without losing sync.
  const bigBody = Buffer.from(
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping", pad: "z".repeat(400) }),
    "utf8",
  );
  input.write(Buffer.from(`Content-Length: ${bigBody.byteLength}\r\n\r\n`, "ascii"));
  input.write(bigBody.subarray(0, 150));
  input.write(bigBody.subarray(150));

  // Trailing valid ping verifies clean recovery.
  input.write(frameContentLength({ jsonrpc: "2.0", id: 3, method: "ping" }));

  const raw = await expected;
  const frames = parseContentLengthFrames(raw) as JsonRpcResponse[];
  assert.equal(frames.length, 3);
  assert.equal(asSuccess(frames[0]!).id, 1);
  assert.equal(asError(frames[1]!).error.code, JSON_RPC_ERROR_CODES.INVALID_REQUEST);
  assert.equal(asSuccess(frames[2]!).id, 3);

  input.end();
  await controller.closed;
});

test("serveLocalMcpStdio fails closed on duplicate Content-Length headers", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks: Buffer[] = [];
  output.on("data", (chunk: Buffer) => chunks.push(chunk));

  const controller = serveLocalMcpStdio({
    allowedRoots: [NEXTJS_FIXTURE],
    input,
    output,
  });

  input.write(Buffer.from("Content-Length: 2\r\nContent-Length: 4\r\n\r\n{}", "ascii"));
  await controller.closed;

  const frames = parseContentLengthFrames(Buffer.concat(chunks)) as JsonRpcResponse[];
  assert.equal(frames.length, 1);
  assert.equal(asError(frames[0]!).error.code, JSON_RPC_ERROR_CODES.INVALID_REQUEST);
  assert.match(asError(frames[0]!).error.message, /Content-Length/i);
});

test("serveLocalMcpStdio processes trailing newline-less message on EOF", async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks: Buffer[] = [];
  output.on("data", (chunk: Buffer) => chunks.push(chunk));

  const controller = serveLocalMcpStdio({
    allowedRoots: [NEXTJS_FIXTURE],
    input,
    output,
  });

  input.end(JSON.stringify({ jsonrpc: "2.0", id: 99, method: "ping" }));
  await controller.closed;

  const lines = Buffer.concat(chunks).toString("utf8").split("\n").filter(Boolean);
  assert.equal(lines.length, 1);
  assert.equal(asSuccess(JSON.parse(lines[0]!) as JsonRpcResponse).id, 99);
});

test("mcp-server module imports no subprocess or network built-ins and performs no writes", () => {
  const source = readFileSync(resolve(import.meta.dirname, "../src/mcp-server.ts"), "utf8");
  assert.doesNotMatch(source, /node:child_process/);
  assert.doesNotMatch(source, /node:(?:http|https|net|tls|dns)\b/);
  assert.doesNotMatch(source, /\bfetch\s*\(/);
  assert.doesNotMatch(source, /\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\s*\(/);
  assert.doesNotMatch(source, /\b(?:writeFile|writeFileSync|appendFile|appendFileSync|unlinkSync|rmSync|mkdirSync|renameSync)\b/);
});
