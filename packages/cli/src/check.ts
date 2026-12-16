import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import {
  formatMarkdownReport,
  formatSarifReport,
  formatTerminalReport,
  runChecksAsync,
  runStagedChecks,
  type CheckReport,
  type RunChecksOptions,
  type RunStagedChecksOptions,
} from "@luregate/core";

export type CheckStdoutFormat = "terminal" | "json" | "markdown" | "sarif";
export type CheckExportFormat = "json" | "markdown" | "sarif";

export interface CheckOutputTarget {
  format: CheckExportFormat;
  path: string;
}

export interface ParsedCheckArgs {
  targetDir: string;
  staged: boolean;
  stdoutFormat: CheckStdoutFormat;
  configPath?: string;
  outputs: CheckOutputTarget[];
}

export type ParseCheckArgsResult =
  | { ok: true; value: ParsedCheckArgs }
  | { ok: false; error: string };

export interface RunCheckCommandDeps {
  runChecks?: (options: RunChecksOptions) => Promise<CheckReport>;
  runStaged?: (options: RunStagedChecksOptions) => CheckReport;
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
  cwd?: string;
}

const VALUE_OPTION_PREFIXES = [
  "--config",
  "--json-out",
  "--markdown-out",
  "--md-out",
  "--sarif-out",
] as const;

type ValueOptionFlag = (typeof VALUE_OPTION_PREFIXES)[number];

function splitFlagAndInlineValue(arg: string): { flag: string; inlineValue?: string } {
  const eqIdx = arg.indexOf("=");
  if (eqIdx === -1) {
    return { flag: arg };
  }
  return {
    flag: arg.slice(0, eqIdx),
    inlineValue: arg.slice(eqIdx + 1),
  };
}

function isValueOptionFlag(flag: string): flag is ValueOptionFlag {
  return (VALUE_OPTION_PREFIXES as readonly string[]).includes(flag);
}

function readOptionValue(
  args: string[],
  index: number,
  flag: ValueOptionFlag,
  inlineValue: string | undefined,
): { ok: true; value: string; nextIndex: number } | { ok: false; error: string } {
  if (inlineValue !== undefined) {
    if (inlineValue.trim() === "") {
      return { ok: false, error: `Missing path value for ${flag}.` };
    }
    return { ok: true, value: inlineValue, nextIndex: index };
  }

  const next = args[index + 1];
  if (!next || next.startsWith("-")) {
    return { ok: false, error: `Missing path value for ${flag}.` };
  }
  return { ok: true, value: next, nextIndex: index + 1 };
}

export function parseCheckArgs(args: string[], cwd = process.cwd()): ParseCheckArgsResult {
  let targetDir = ".";
  let hasTargetDir = false;
  let staged = false;
  let stdoutFormat: CheckStdoutFormat = "terminal";
  let configPath: string | undefined;
  const outputs: CheckOutputTarget[] = [];
  const outputFormatByResolvedPath = new Map<string, CheckExportFormat>();
  let positionalOnly = false;

  const registerOutput = (format: CheckExportFormat, rawPath: string): string | null => {
    const resolvedPath = resolve(cwd, rawPath);
    const existing = outputFormatByResolvedPath.get(resolvedPath);
    if (existing && existing !== format) {
      return `Conflicting output formats (${existing} and ${format}) for path "${rawPath}".`;
    }
    if (!existing) {
      outputFormatByResolvedPath.set(resolvedPath, format);
      outputs.push({ format, path: rawPath });
    }
    return null;
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg) continue;

    if (!positionalOnly && arg === "--") {
      positionalOnly = true;
      continue;
    }

    if (!positionalOnly && arg.startsWith("-")) {
      const { flag, inlineValue } = splitFlagAndInlineValue(arg);

      if (flag === "--staged" && inlineValue === undefined) {
        staged = true;
        continue;
      }
      if (flag === "--json" && inlineValue === undefined) {
        stdoutFormat = "json";
        continue;
      }
      if ((flag === "--markdown" || flag === "--md") && inlineValue === undefined) {
        stdoutFormat = "markdown";
        continue;
      }
      if (flag === "--sarif" && inlineValue === undefined) {
        stdoutFormat = "sarif";
        continue;
      }

      if (isValueOptionFlag(flag)) {
        const read = readOptionValue(args, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;

        if (flag === "--config") {
          configPath = read.value;
        } else if (flag === "--json-out") {
          const err = registerOutput("json", read.value);
          if (err) return { ok: false, error: err };
        } else if (flag === "--markdown-out" || flag === "--md-out") {
          const err = registerOutput("markdown", read.value);
          if (err) return { ok: false, error: err };
        } else if (flag === "--sarif-out") {
          const err = registerOutput("sarif", read.value);
          if (err) return { ok: false, error: err };
        }
        continue;
      }

      return { ok: false, error: `Unknown option for "luregate check": ${arg}` };
    }

    if (hasTargetDir) {
      return { ok: false, error: `Unexpected positional argument for "luregate check": ${arg}` };
    }
    targetDir = arg;
    hasTargetDir = true;
  }

  return {
    ok: true,
    value: {
      targetDir,
      staged,
      stdoutFormat,
      configPath,
      outputs,
    },
  };
}

export function renderCheckReport(report: CheckReport, format: CheckStdoutFormat): string {
  if (format === "json") {
    return JSON.stringify(report, null, 2);
  }
  if (format === "markdown") {
    return formatMarkdownReport(report);
  }
  if (format === "sarif") {
    return formatSarifReport(report);
  }
  return formatTerminalReport(report);
}

export async function runCheckCommand(
  args: string[],
  deps: RunCheckCommandDeps = {},
): Promise<number> {
  const cwd = deps.cwd ?? process.cwd();
  const writeStdout = deps.writeStdout ?? ((line: string) => console.log(line));
  const writeStderr = deps.writeStderr ?? ((line: string) => console.error(line));
  const executeChecks = deps.runChecks ?? runChecksAsync;
  const executeStaged = deps.runStaged ?? runStagedChecks;

  const parsed = parseCheckArgs(args, cwd);
  if (!parsed.ok) {
    writeStderr(parsed.error);
    return 2;
  }

  const targetDir = resolve(cwd, parsed.value.targetDir);
  const configPath = parsed.value.configPath ? resolve(cwd, parsed.value.configPath) : undefined;

  const report = parsed.value.staged
    ? executeStaged({ targetDir, configPath })
    : await executeChecks({ targetDir, configPath });

  const renderedCache = new Map<CheckStdoutFormat, string>();
  const getRendered = (format: CheckStdoutFormat): string => {
    const cached = renderedCache.get(format);
    if (cached !== undefined) return cached;
    const rendered = renderCheckReport(report, format);
    renderedCache.set(format, rendered);
    return rendered;
  };

  let hadExportFailure = false;
  for (const output of parsed.value.outputs) {
    const outputPath = resolve(cwd, output.path);
    try {
      mkdirSync(dirname(outputPath), { recursive: true });
      const content = getRendered(output.format);
      writeFileSync(outputPath, content.endsWith("\n") ? content : `${content}\n`, "utf8");
    } catch (err) {
      hadExportFailure = true;
      const detail = err instanceof Error ? err.message : String(err);
      writeStderr(`Failed to write ${output.format} report to "${output.path}": ${detail}`);
    }
  }

  writeStdout(getRendered(parsed.value.stdoutFormat));

  const verdictExitCode =
    report.overallStatus === "pass"
      ? 0
      : report.overallStatus === "fail"
        ? 1
        : 2;

  if (hadExportFailure && verdictExitCode === 0) {
    return 2;
  }
  return verdictExitCode;
}
