import { resolve } from "node:path";
import {
  explainConfigFile,
  formatConfigExplainTerminal,
  formatConfigJsonSchema,
  formatConfigMigrationTerminal,
  formatConfigValidationTerminal,
  previewConfigMigrationFile,
  redactSecretText,
  validateConfigFile,
  type ConfigJsonSchemaTarget,
} from "@luregate/core";

export type ConfigSubcommand = "validate" | "schema" | "explain" | "migrate" | "help";

export type ParsedConfigArgs =
  | {
      subcommand: "help";
    }
  | {
      subcommand: "schema";
      version: ConfigJsonSchemaTarget;
    }
  | {
      subcommand: "validate";
      targetDir: string;
      configPath?: string;
      asJson: boolean;
    }
  | {
      subcommand: "explain";
      targetDir: string;
      configPath?: string;
      root?: string;
      profile?: string;
      asJson: boolean;
    }
  | {
      subcommand: "migrate";
      targetDir: string;
      configPath?: string;
      asJson: boolean;
    };

export type ParseConfigArgsResult =
  | { ok: true; value: ParsedConfigArgs }
  | { ok: false; error: string };

export interface RunConfigCommandDeps {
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

function readOptionValue(
  args: string[],
  index: number,
  flag: string,
  inlineValue: string | undefined,
): { ok: true; value: string; nextIndex: number } | { ok: false; error: string } {
  if (inlineValue !== undefined) {
    if (inlineValue.trim() === "") {
      return { ok: false, error: `Missing value for ${flag}.` };
    }
    return { ok: true, value: inlineValue, nextIndex: index };
  }
  const next = args[index + 1];
  if (next === undefined || next.startsWith("--")) {
    return { ok: false, error: `Missing value for ${flag}.` };
  }
  return { ok: true, value: next, nextIndex: index + 1 };
}

export function formatConfigHelp(): string {
  return `Usage:
  luregate config validate [dir] [--config <path>] [--json]
  luregate config schema [--version all|0.1.0|1.0]
  luregate config explain [dir] [--config <path>] [--root <path>] [--profile <name>] [--json]
  luregate config migrate [dir] [--config <path>] [--json]

Notes:
  - All config commands run strictly offline without executing scanners or modifying files.
  - "config migrate" is a deterministic dry-run preview (0.1.0 -> 1.0) and never writes to disk.

Exit codes:
  0  Success (valid config, schema emitted, explanation or dry-run preview generated)
  1  Invalid configuration, unknown root, or unknown profile
  2  CLI usage error or missing/unreadable configuration file`;
}

export function parseConfigArgs(args: string[]): ParseConfigArgsResult {
  const rawSub = args[0];
  if (!rawSub || rawSub === "help" || rawSub === "--help" || rawSub === "-h") {
    return { ok: true, value: { subcommand: "help" } };
  }

  if (
    rawSub !== "validate" &&
    rawSub !== "schema" &&
    rawSub !== "explain" &&
    rawSub !== "migrate"
  ) {
    return {
      ok: false,
      error: `Unknown config subcommand "${redactSecretText(rawSub)}". Supported: validate, schema, explain, migrate.`,
    };
  }

  const rest = args.slice(1);

  if (rawSub === "schema") {
    let version: ConfigJsonSchemaTarget = "all";
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (!arg) continue;
      if (arg === "--help" || arg === "-h") {
        return { ok: true, value: { subcommand: "help" } };
      }
      const { flag, inlineValue } = splitFlagAndInlineValue(arg);
      if (flag === "--version") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        if (read.value !== "all" && read.value !== "0.1.0" && read.value !== "1.0") {
          return {
            ok: false,
            error: `Invalid value "${redactSecretText(read.value)}" for --version (supported: all, 0.1.0, 1.0).`,
          };
        }
        version = read.value;
        continue;
      }
      return {
        ok: false,
        error: `Unknown argument for "luregate config schema": ${redactSecretText(arg)}`,
      };
    }
    return { ok: true, value: { subcommand: "schema", version } };
  }

  let targetDir = ".";
  let hasTargetDir = false;
  let configPath: string | undefined;
  let root: string | undefined;
  let profile: string | undefined;
  let asJson = false;
  let positionalOnly = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (!arg) continue;

    if (!positionalOnly && arg === "--") {
      positionalOnly = true;
      continue;
    }

    if (!positionalOnly && (arg === "--help" || arg === "-h")) {
      return { ok: true, value: { subcommand: "help" } };
    }

    if (!positionalOnly && arg.startsWith("-")) {
      const { flag, inlineValue } = splitFlagAndInlineValue(arg);

      if (flag === "--json" && inlineValue === undefined) {
        asJson = true;
        continue;
      }

      if (flag === "--config") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        configPath = read.value;
        continue;
      }

      if (rawSub === "explain" && flag === "--root") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        root = read.value;
        continue;
      }

      if (rawSub === "explain" && flag === "--profile") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        profile = read.value;
        continue;
      }

      return {
        ok: false,
        error: `Unknown option for "luregate config ${rawSub}": ${redactSecretText(arg)}`,
      };
    }

    if (hasTargetDir) {
      return {
        ok: false,
        error: `Unexpected positional argument for "luregate config ${rawSub}": ${redactSecretText(arg)}`,
      };
    }
    targetDir = arg;
    hasTargetDir = true;
  }

  if (rawSub === "validate") {
    return {
      ok: true,
      value: { subcommand: "validate", targetDir, configPath, asJson },
    };
  }

  if (rawSub === "explain") {
    return {
      ok: true,
      value: { subcommand: "explain", targetDir, configPath, root, profile, asJson },
    };
  }

  return {
    ok: true,
    value: { subcommand: "migrate", targetDir, configPath, asJson },
  };
}

export function runConfigCommand(args: string[], deps: RunConfigCommandDeps = {}): number {
  const cwd = deps.cwd ?? process.cwd();
  const writeStdout = deps.writeStdout ?? ((line: string) => console.log(line));
  const writeStderr = deps.writeStderr ?? ((line: string) => console.error(line));

  const parsed = parseConfigArgs(args);
  if (!parsed.ok) {
    writeStderr(parsed.error);
    return 2;
  }

  const cmd = parsed.value;

  if (cmd.subcommand === "help") {
    writeStdout(formatConfigHelp());
    return 0;
  }

  if (cmd.subcommand === "schema") {
    writeStdout(formatConfigJsonSchema(cmd.version).trimEnd());
    return 0;
  }

  const targetDir = resolve(cwd, cmd.targetDir);
  const configPath = cmd.configPath ? resolve(cwd, cmd.configPath) : undefined;

  if (cmd.subcommand === "validate") {
    const result = validateConfigFile(targetDir, configPath);
    if (cmd.asJson) {
      writeStdout(JSON.stringify(result, null, 2));
    } else {
      writeStdout(formatConfigValidationTerminal(result));
    }
    if (result.valid) return 0;
    return result.fileMissing ? 2 : 1;
  }

  if (cmd.subcommand === "explain") {
    const result = explainConfigFile({
      targetDir,
      configPath,
      root: cmd.root,
      profile: cmd.profile,
    });
    if (cmd.asJson) {
      writeStdout(JSON.stringify(result, null, 2));
    } else {
      writeStdout(formatConfigExplainTerminal(result));
    }
    if (result.ok) return 0;
    return result.fileMissing ? 2 : 1;
  }

  // migrate (strictly dry-run preview without writing any file)
  const result = previewConfigMigrationFile(targetDir, configPath);
  if (cmd.asJson) {
    writeStdout(JSON.stringify(result, null, 2));
  } else {
    writeStdout(formatConfigMigrationTerminal(result));
  }
  if (result.ok) return 0;
  return result.fileMissing ? 2 : 1;
}
