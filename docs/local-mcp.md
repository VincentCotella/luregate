# Local MCP Server Module (Optional, Offline, Read-Only)

**Milestone 6 · Extension ecosystem core module** · [Offline Isolation](offline-isolation.md) · [Configuration](configuration.md) · [Agent Guide](agent-guide.md)

Luregate provides an **optional**, zero-dependency local Model Context Protocol (MCP) server module in [`packages/core/src/mcp-server.ts`](../packages/core/src/mcp-server.ts). It uses Node.js built-ins only (`node:fs`, `node:path`) and requires no `@modelcontextprotocol/*` SDK or hosted account.

**CLI remains canonical.** Luregate's primary interface is still the `luregate` CLI. This module is strictly opt-in for local editor or agent integrations that prefer speaking MCP over stdio.

## Current Integration Status

This milestone lands the core module and unit tests as a standalone file (`packages/core/src/mcp-server.ts`). It is **not yet re-exported** from `packages/core/src/index.ts` and **no CLI command** (`luregate mcp`) is wired yet.

- Pure request handler: `createLocalMcpHandler(options)` (transport-agnostic, testable without stdio)
- Stdio stream adapter: `serveLocalMcpStdio(options)` (defaults to `process.stdin` / `process.stdout`, or accepts injected `input` / `output` streams)

## Exposed Tools

Every exposed tool is **local, offline, and read-only**, with MCP tool annotations `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, and `openWorldHint: false`. Every tool input schema sets `additionalProperties: false` so unexpected flags (such as attempting to pass `offline: false`) are rejected with JSON-RPC `-32602`.

| Tool | Purpose | Arguments |
| --- | --- | --- |
| `luregate_detect` | Run local workspace stack and capability detection (`detectWorkspace`). | `targetDir?`, `ignorePaths?`, `limits?` (capped at built-in defaults) |
| `luregate_check_offline` | Run static local checks via `executeChecks` with hardcoded `offline: true`, `disableExternalScanners: true`, and an empty frozen `env`. | `targetDir?`, `configPath?` |
| `luregate_validate_config` | Validate a `0.1.0` or `1.0` config from an inline JSON object or a file inside `allowedRoots`. Never echoes raw inline config values. | `config?` *or* (`targetDir?`, `configPath?`) |
| `luregate_explain_config` | Explain effective configuration settings with redacted values from an inline JSON object or a file inside `allowedRoots`. | `config?` *or* (`targetDir?`, `configPath?`), `root?`, `profile?` |

All relative `targetDir` paths resolve against `allowedRoots[0]`; relative `configPath` values resolve against the validated `targetDir`. Both `config` and `targetDir`/`configPath` cannot be combined in the same call.

## Security and Isolation Guarantees

- **Mandatory `allowedRoots` boundary**: `createLocalMcpHandler` and `serveLocalMcpStdio` require at least one existing directory in `allowedRoots`. Every `targetDir`, `configPath`, and default `luregate.config.json` path is checked to reject:
  - `..` path traversal segments (`/` or `\`)
  - NUL bytes
  - absolute paths outside `allowedRoots`
  - symlinks (including dangling symlinks) whose `realpathSync` target resolves outside `allowedRoots`
- **Hardcoded offline execution**: `luregate_check_offline` always passes `offline: true`, `disableExternalScanners: true`, and `env: Object.freeze({})` to `executeChecks`. Project configuration cannot lift this boundary, invoke external scanners, probe binaries, perform HTTP requests, or read ambient environment variables.
- **No write, subprocess, or network APIs**: the module imports no `node:child_process`, `node:http`, `node:https`, `node:net`, `node:tls`, or `node:dns`, calls no `fetch`, and performs no filesystem writes.
- **Secret and path redaction**: responses and error messages run through `redactSecretText`, `isSensitiveFieldName` checks (including `config-explain` setting pairs), and path sanitization that replaces `allowedRoots` prefixes with `<allowed-root>` (or `<allowed-root:N>` for multiple roots) and masks user home prefixes (`/home/<user>`, `/Users/<user>`, `/root`). `luregate_validate_config` omits the raw validated `config` object so legacy inline `0.1.0` tokens cannot be echoed back.
- **Bounded message framing**: `maxMessageBytes` defaults to `262144` bytes (256 KiB) and `MAX_HEADER_BYTES` is capped at `16384` bytes (16 KiB). Oversized frames emit `-32600` and are discarded in bounded memory without buffering the full payload.

> **Application-level boundary.** Just like `luregate check --offline` (see [Offline Isolation](offline-isolation.md)), this module enforces application-level guards rather than an OS sandbox. `allowedRoots` validation covers `targetDir`, `configPath`, and the default `luregate.config.json`; run untrusted workloads inside a restricted OS runner or container when strict kernel-level isolation is required.

## JSON-RPC 2.0 & MCP Stdio Protocol

- **Protocol version**: `2024-11-05`
- **Supported methods**:
  - `initialize` — returns `protocolVersion`, `capabilities: { tools: {} }`, and `serverInfo`
  - `notifications/initialized` (without `id`) — acknowledged silently with no response (per JSON-RPC 2.0)
  - `ping` — returns `{}`
  - `tools/list` — returns the 4 read-only tool definitions
  - `tools/call` — validates arguments, enforces `allowedRoots`, executes the requested tool, and returns `{ content: [{ type: "text", text }], isError: false }`
- **Error codes**:
  - `-32700` Parse error — malformed JSON
  - `-32600` Invalid Request — invalid JSON-RPC envelope, oversized message/header, invalid or duplicate `Content-Length` header
  - `-32601` Method not found — unsupported method (including notifications sent with an `id`)
  - `-32602` Invalid params — invalid/unknown arguments, unknown tool name, `..` traversal, path or symlink outside `allowedRoots`, limits above defaults
  - `-32603` Internal error — unexpected runtime failure (redacted message, no stack trace)
- **Stdio framing (`framing: "auto" | "newline" | "content-length"`)**:
  - `auto` (default) accepts both standard MCP **newline-delimited JSON-RPC** (`\n`-terminated UTF-8 lines) and LSP-style **`Content-Length: <bytes>\r\n\r\n<body>`** frames, replying in the same framing detected on the incoming request.
  - Oversized newline lines and oversized unambiguous `Content-Length` bodies return `-32600` and resynchronize cleanly for subsequent messages.
  - Invalid, missing, or duplicate `Content-Length` headers emit `-32600` and close the stream handler immediately (fail-closed against frame smuggling).
  - Clean EOF with a trailing newline-less JSON line still processes that final message before resolving `controller.closed`.

## Example Usage

Programmatic stdio entry point (after `npm run build`):

```ts
import { serveLocalMcpStdio } from "./packages/core/dist/mcp-server.js";

const server = serveLocalMcpStdio({
  allowedRoots: [process.cwd()],
  maxMessageBytes: 256 * 1024,
});

await server.closed;
```

Example MCP client configuration pointing at a local wrapper script:

```json
{
  "mcpServers": {
    "luregate": {
      "command": "node",
      "args": ["/absolute/path/to/start-luregate-mcp.mjs"]
    }
  }
}
```

## Verification

```bash
npm run build && npm run typecheck && node --test packages/core/dist/mcp-server.test.js
```

## Remaining Work (Out of Scope for This Module)

- Export `mcp-server.js` from `packages/core/src/index.ts` once the public API shape is finalized.
- Add an optional `luregate mcp --root <dir>` CLI subcommand in `packages/cli` (strictly opt-in; CLI check workflows remain canonical).
- Verify interoperability against live external MCP clients (e.g., editor extensions and CLI agent hosts).
- Enforce `allowedRoots` symlink containment inside every sub-file read performed by `runRlsChecks` and `runSecretChecks` if scanning untrusted repositories outside an OS sandbox.
