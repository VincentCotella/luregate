import { closeSync, existsSync, fstatSync, openSync, readSync } from "node:fs";
import { resolve } from "node:path";
import {
  applyInitPlan,
  formatInitJson,
  formatInitPlan,
  HOOK_INTEGRATIONS,
  parseRootOverrideSpec,
  planInit,
  sanitizeJsonParseError,
  type HookIntegration,
  type InitStack,
  type RootDetectionOverride,
} from "@luregate/core";
import {
  AGENT_JSON_CONTRACT_VERSION,
  buildCliErrorEnvelope,
  buildInitDiagnostics,
  hasJsonFlag,
  redactCliText,
  toDiagnosticFile,
} from "./agent-json.js";

const MAX_OVERRIDES_FILE_BYTES = 256 * 1024;

export interface ParsedInitArgs {
  targetDir: string;
  stack?: InitStack;
  table?: string;
  ownerColumn?: string;
  migrationsDir?: string;
  projectName?: string;
  apply: boolean;
  asJson: boolean;
  includeWorkflow: boolean;
  includeCursorRule: boolean;
  includeClaudeMd: boolean;
  hooks: HookIntegration[];
  overrides: RootDetectionOverride[];
  overridesFile?: string;
}

export interface RunInitCommandDeps {
  cwd?: string;
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
}

function splitFlagAndInlineValue(arg: string): { flag: string; inlineValue?: string } {
  const eqIdx = arg.indexOf("=");
  if (eqIdx === -1) return { flag: arg };
  return {
    flag: arg.slice(0, eqIdx),
    inlineValue: arg.slice(eqIdx + 1),
  };
}

function readRequiredValue(
  args: string[],
  index: number,
  flag: string,
  inlineValue: string | undefined,
): { value: string; nextIndex: number } {
  if (inlineValue !== undefined) {
    if (inlineValue === "") {
      throw new Error(`Missing value for ${flag}`);
    }
    return { value: inlineValue, nextIndex: index };
  }
  const value = args[index + 1];
  if (!value || value.startsWith("--")) {
    throw new Error(`Missing value for ${flag}`);
  }
  return { value, nextIndex: index + 1 };
}

function loadOverridesFile(filePath: string): RootDetectionOverride[] {
  const safePath = redactCliText(filePath);
  const absPath = resolve(filePath);
  if (!existsSync(absPath)) {
    throw new Error(`Overrides file not found: ${safePath}`);
  }

  let fd: number | undefined;
  let raw: string;
  try {
    fd = openSync(absPath, "r");
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new Error(`Overrides path is not a regular file: ${safePath}`);
    }
    if (st.size > MAX_OVERRIDES_FILE_BYTES) {
      throw new Error(
        `Overrides file "${safePath}" exceeds maximum allowed size (${MAX_OVERRIDES_FILE_BYTES} bytes).`,
      );
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    raw = buf.subarray(0, offset).toString("utf8");
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid JSON in overrides file "${safePath}": ${sanitizeJsonParseError(err)}`,
    );
  }

  if (Array.isArray(parsed)) {
    return parsed as RootDetectionOverride[];
  }
  if (
    parsed &&
    typeof parsed === "object" &&
    Array.isArray((parsed as { overrides?: unknown }).overrides)
  ) {
    return (parsed as { overrides: RootDetectionOverride[] }).overrides;
  }

  throw new Error(
    `Overrides file "${safePath}" must contain a JSON array or an object with an "overrides" array.`,
  );
}

export function parseInitArgs(args: string[]): ParsedInitArgs {
  let targetDir = ".";
  let hasTargetDir = false;
  let stack: InitStack | undefined;
  let table: string | undefined;
  let ownerColumn: string | undefined;
  let migrationsDir: string | undefined;
  let projectName: string | undefined;
  let apply = false;
  let asJson = false;
  let includeWorkflow = true;
  let includeCursorRule = false;
  let includeClaudeMd = false;
  const hooks: HookIntegration[] = [];
  let overridesFile: string | undefined;
  const overrides: RootDetectionOverride[] = [];
  let positionalOnly = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg) continue;

    if (!positionalOnly && arg === "--") {
      positionalOnly = true;
      continue;
    }

    if (!positionalOnly && arg.startsWith("-")) {
      const { flag, inlineValue } = splitFlagAndInlineValue(arg);

      if (flag === "--apply" && inlineValue === undefined) {
        apply = true;
        continue;
      }
      if (flag === "--json" && inlineValue === undefined) {
        asJson = true;
        continue;
      }
      if (flag === "--no-workflow" && inlineValue === undefined) {
        includeWorkflow = false;
        continue;
      }
      if (flag === "--cursor" && inlineValue === undefined) {
        includeCursorRule = true;
        continue;
      }
      if (flag === "--claude" && inlineValue === undefined) {
        includeClaudeMd = true;
        continue;
      }

      if (flag === "--hook" || flag === "--hooks") {
        const read = readRequiredValue(args, i, flag, inlineValue);
        i = read.nextIndex;
        const parts = read.value.split(",").map((s) => s.trim()).filter(Boolean);
        if (parts.length === 0) {
          throw new Error(`Missing hook integration name for ${flag}. Supported: ${HOOK_INTEGRATIONS.join(", ")}.`);
        }
        for (const part of parts) {
          if (!(HOOK_INTEGRATIONS as readonly string[]).includes(part)) {
            throw new Error(
              `Invalid hook integration "${redactCliText(part)}" for ${flag}. Supported: ${HOOK_INTEGRATIONS.join(", ")}.`,
            );
          }
          hooks.push(part as HookIntegration);
        }
        continue;
      }

      if (flag === "--stack") {
        const read = readRequiredValue(args, i, flag, inlineValue);
        i = read.nextIndex;
        if (read.value !== "generic" && read.value !== "supabase") {
          throw new Error(
            `Invalid value "${redactCliText(read.value)}" for --stack. Supported values: generic, supabase.`,
          );
        }
        stack = read.value;
        continue;
      }

      if (flag === "--table" || flag === "--owner") {
        const read = readRequiredValue(args, i, flag, inlineValue);
        i = read.nextIndex;
        if (flag === "--table") table = read.value;
        else ownerColumn = read.value;
        continue;
      }

      if (flag === "--migrations") {
        const read = readRequiredValue(args, i, flag, inlineValue);
        i = read.nextIndex;
        migrationsDir = read.value;
        continue;
      }

      if (flag === "--name") {
        const read = readRequiredValue(args, i, flag, inlineValue);
        i = read.nextIndex;
        projectName = read.value;
        continue;
      }

      if (flag === "--override") {
        const read = readRequiredValue(args, i, flag, inlineValue);
        i = read.nextIndex;
        overrides.push(parseRootOverrideSpec(read.value));
        continue;
      }

      if (flag === "--overrides-file") {
        const read = readRequiredValue(args, i, flag, inlineValue);
        i = read.nextIndex;
        overridesFile = read.value;
        continue;
      }

      throw new Error(`Unknown option for "luregate init": ${redactCliText(arg)}`);
    }

    if (hasTargetDir) {
      throw new Error(`Unexpected positional argument for "luregate init": ${redactCliText(arg)}`);
    }
    targetDir = arg;
    hasTargetDir = true;
  }

  return {
    targetDir,
    stack,
    table,
    ownerColumn,
    migrationsDir,
    projectName,
    apply,
    asJson,
    includeWorkflow,
    includeCursorRule,
    includeClaudeMd,
    hooks,
    overrides,
    overridesFile,
  };
}

function classifyInitError(
  message: string,
  stage: "parse" | "overrides-file" | "execute",
  targetDir: string,
  overridesFile?: string,
): { code: string; file?: string; remediation: string } {
  if (
    message.includes("Incomplete ownership") ||
    message.includes('require the "supabase" stack') ||
    message.includes('"table" must be') ||
    message.includes('"ownerColumn" must be')
  ) {
    return {
      code: "CLI_INCOMPLETE_OWNERSHIP",
      remediation:
        "Provide both `--table <name>` and `--owner <column>` together for Supabase projects, or omit both.",
    };
  }
  if (stage === "overrides-file" || message.includes("Overrides file") || message.includes("Overrides path")) {
    return {
      code: "CLI_OVERRIDES_FILE_ERROR",
      file: toDiagnosticFile(targetDir, overridesFile),
      remediation:
        'Provide a readable JSON file under 256 KiB containing an override array or `{"overrides": [...]}`.',
    };
  }
  if (
    message.includes("Unknown capability") ||
    message.includes("escapes the workspace") ||
    message.includes("cannot be both enabled and disabled") ||
    message.includes("Invalid override") ||
    message.includes("Root override")
  ) {
    return {
      code: "CLI_INVALID_OVERRIDE",
      remediation:
        "Use `--override <root>:enable|disable:<caps>|<root>:ignore` with valid workspace-relative roots and capabilities.",
    };
  }
  if (
    message.includes("Refusing to") ||
    message.includes("outside the repository") ||
    message.includes("unsafe")
  ) {
    return {
      code: "CLI_UNSAFE_PATH",
      remediation:
        "Ensure the target directory and Git hooks path stay within the repository workspace.",
    };
  }
  if (stage === "parse") {
    return {
      code: "CLI_USAGE_ERROR",
      remediation: "Check `luregate help` for supported `luregate init` flags and values.",
    };
  }
  return {
    code: "CLI_EXECUTION_ERROR",
    remediation: "Verify the target directory exists and is accessible, then retry `luregate init --json`.",
  };
}

export function runInitCommand(
  args: string[],
  deps: RunInitCommandDeps = {},
): number {
  const cwd = deps.cwd ?? process.cwd();
  const writeStdout = deps.writeStdout ?? ((line: string) => console.log(line));
  const writeStderr = deps.writeStderr ?? ((line: string) => console.error(line));
  const wantsJson = hasJsonFlag(args);

  let stage: "parse" | "overrides-file" | "execute" = "parse";
  let parsed: ParsedInitArgs | undefined;

  try {
    parsed = parseInitArgs(args);

    stage = "overrides-file";
    const fileOverrides = parsed.overridesFile
      ? loadOverridesFile(resolve(cwd, parsed.overridesFile))
      : [];
    const allOverrides = [...fileOverrides, ...parsed.overrides];

    stage = "execute";
    const plan = planInit({
      targetDir: resolve(cwd, parsed.targetDir),
      stack: parsed.stack,
      projectName: parsed.projectName,
      table: parsed.table,
      ownerColumn: parsed.ownerColumn,
      migrationsDir: parsed.migrationsDir,
      includeWorkflow: parsed.includeWorkflow,
      includeCursorRule: parsed.includeCursorRule,
      includeClaudeMd: parsed.includeClaudeMd || undefined,
      hooks: parsed.hooks.length > 0 ? parsed.hooks : undefined,
      overrides: allOverrides.length > 0 ? allOverrides : undefined,
    });

    if (parsed.apply) {
      applyInitPlan(plan);
    }

    if (parsed.asJson) {
      const payload = {
        contractVersion: AGENT_JSON_CONTRACT_VERSION,
        command: "init" as const,
        outcome: "ok" as const,
        exitCode: 0 as const,
        ...formatInitJson(plan, parsed.apply),
        diagnostics: buildInitDiagnostics(plan),
      };
      writeStdout(JSON.stringify(payload, null, 2));
    } else {
      writeStdout(formatInitPlan(plan, parsed.apply));
    }

    return 0;
  } catch (error) {
    const rawMessage = error instanceof Error ? error.message : String(error);
    const safeMessage = redactCliText(rawMessage);
    const asJson = parsed?.asJson ?? wantsJson;

    if (asJson) {
      const targetDir = parsed ? resolve(cwd, parsed.targetDir) : cwd;
      const classified = classifyInitError(safeMessage, stage, targetDir, parsed?.overridesFile);
      const envelope = buildCliErrorEnvelope({
        command: "init",
        code: classified.code,
        message: safeMessage,
        file: classified.file,
        remediation: classified.remediation,
      });
      writeStdout(JSON.stringify(envelope, null, 2));
    } else {
      writeStderr(`luregate init: ${safeMessage}`);
    }

    return 2;
  }
}
