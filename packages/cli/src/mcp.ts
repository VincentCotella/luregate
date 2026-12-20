import { existsSync, realpathSync, statSync } from "node:fs";
import { resolve } from "node:path";
import {
  LOCAL_MCP_TOOL_NAMES,
  MCP_PROTOCOL_VERSION,
  serveLocalMcpStdio,
  type LocalMcpStdioController,
} from "@luregate/core";
import { redactCliText } from "./agent-json.js";

export type ParsedMcpArgs =
  | { mode: "help" }
  | { mode: "serve"; root: string };

export type ParseMcpArgsResult =
  | { ok: true; value: ParsedMcpArgs }
  | { ok: false; error: string };

export interface RunMcpCommandDeps {
  cwd?: string;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  writeStdout?: (text: string) => void;
  writeStderr?: (text: string) => void;
}

export function formatMcpHelp(): string {
  return `Usage:
  luregate mcp --root <dir>
  luregate mcp --help

Starts an optional, strictly offline, read-only local MCP server over stdio
(JSON-RPC 2.0, protocol ${MCP_PROTOCOL_VERSION}).

Options:
  --root <dir>  Mandatory explicit directory allowlist (exactly one directory).
                Relative paths resolve against the current working directory.
                No default directory is assumed.
  --help, -h    Show this help text and exit.

Transport and safety guarantees:
  - Stdio only: accepts newline-delimited JSON-RPC and Content-Length framing.
  - Zero stdout noise: stdout carries JSON-RPC responses only; errors go to stderr.
  - Offline and read-only: no network calls, no external scanners, no file writes,
    and no ambient environment variable reads.
  - Path containment: all tool paths and symlinks must stay inside --root.
  - Exposed tools: ${LOCAL_MCP_TOOL_NAMES.join(", ")}.

Exit codes:
  0  Help printed, or stdio server exited cleanly after EOF/signal
  2  Invalid arguments, missing/duplicate --root, or invalid --root directory`;
}

export function parseMcpArgs(args: string[]): ParseMcpArgsResult {
  if (args.length === 0) {
    return {
      ok: false,
      error: 'Missing required --root <dir> option. Run "luregate mcp --help" for usage.',
    };
  }

  if (
    args.length === 1 &&
    (args[0] === "help" || args[0] === "--help" || args[0] === "-h")
  ) {
    return { ok: true, value: { mode: "help" } };
  }

  let root: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;

    if (arg === "--root" || arg.startsWith("--root=")) {
      if (root !== undefined) {
        return {
          ok: false,
          error: 'Duplicate --root option. Provide exactly one --root <dir>.',
        };
      }

      let value: string;
      if (arg === "--root") {
        const next = args[i + 1];
        if (next === undefined || next.trim() === "" || next.startsWith("-")) {
          return {
            ok: false,
            error: "Missing value for --root.",
          };
        }
        value = next;
        i += 1;
      } else {
        value = arg.slice("--root=".length);
        if (value.trim() === "") {
          return {
            ok: false,
            error: "Missing value for --root.",
          };
        }
      }

      if (value.includes("\0")) {
        return {
          ok: false,
          error: "--root must not contain NUL bytes.",
        };
      }

      root = value;
      continue;
    }

    if (arg === "--help" || arg === "-h") {
      return {
        ok: false,
        error: 'Help flag cannot be combined with other arguments. Run "luregate mcp --help".',
      };
    }

    if (arg.startsWith("-")) {
      return {
        ok: false,
        error: `Unknown option for "luregate mcp": ${redactCliText(arg)}. Run "luregate mcp --help" for usage.`,
      };
    }

    return {
      ok: false,
      error: `Unexpected argument for "luregate mcp": ${redactCliText(arg)}. Pass --root <dir> explicitly.`,
    };
  }

  if (root === undefined) {
    return {
      ok: false,
      error: 'Missing required --root <dir> option. Run "luregate mcp --help" for usage.',
    };
  }

  return { ok: true, value: { mode: "serve", root } };
}

function resolveValidatedRoot(rawRoot: string, cwd: string): { ok: true; realRoot: string } | { ok: false; error: string } {
  const candidate = resolve(cwd, rawRoot);
  try {
    if (!existsSync(candidate)) {
      return {
        ok: false,
        error: `--root directory does not exist: ${redactCliText(rawRoot)}`,
      };
    }
    const st = statSync(candidate);
    if (!st.isDirectory()) {
      return {
        ok: false,
        error: `--root path is not a directory: ${redactCliText(rawRoot)}`,
      };
    }
    return { ok: true, realRoot: realpathSync(candidate) };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      error: `Unable to access --root directory: ${redactCliText(detail)}`,
    };
  }
}

export async function runMcpCommand(
  args: string[],
  deps: RunMcpCommandDeps = {},
): Promise<number> {
  const writeStdout =
    deps.writeStdout ??
    ((text: string) => {
      process.stdout.write(text);
    });
  const writeStderr =
    deps.writeStderr ??
    ((text: string) => {
      process.stderr.write(text);
    });

  const parsed = parseMcpArgs(args);
  if (!parsed.ok) {
    writeStderr(`luregate mcp: ${redactCliText(parsed.error)}\n`);
    return 2;
  }

  if (parsed.value.mode === "help") {
    writeStdout(`${formatMcpHelp()}\n`);
    return 0;
  }

  const rootResult = resolveValidatedRoot(parsed.value.root, deps.cwd ?? process.cwd());
  if (!rootResult.ok) {
    writeStderr(`luregate mcp: ${redactCliText(rootResult.error)}\n`);
    return 2;
  }

  let controller: LocalMcpStdioController;
  try {
    controller = serveLocalMcpStdio({
      allowedRoots: [rootResult.realRoot],
      input: deps.input,
      output: deps.output,
    });
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    writeStderr(`luregate mcp: ${redactCliText(detail)}\n`);
    return 2;
  }

  const onSignal = (): void => {
    controller.close();
  };

  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  try {
    await controller.closed;
  } finally {
    // A client may keep its pipe open after a signal or a terminal framing error.
    if (!deps.input) process.stdin.pause();
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
  }

  return 0;
}
