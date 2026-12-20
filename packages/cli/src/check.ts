import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import {
  BUILTIN_REPORTER_REGISTRY,
  formatMarkdownReport,
  formatSarifReport,
  formatTerminalReport,
  isExternalScannerTool,
  renderReport,
  runChecksAsync,
  runStagedChecks,
  validateSafeRelativePath,
  type CheckReport,
  type ReporterRegistry,
  type ScannerDbAgeMap,
  type RunChecksOptions,
  type RunStagedChecksOptions,
} from "@luregate/core";
import {
  AGENT_JSON_CONTRACT_VERSION,
  buildCheckDiagnostics,
  buildCliErrorEnvelope,
  computeCheckOutcome,
  hasJsonFlag,
  redactCliText,
  toDiagnosticFile,
  type AgentDiagnostic,
} from "./agent-json.js";

export type CheckStdoutFormat = "terminal" | "json" | "markdown" | "sarif";
export type CheckExportFormat = "json" | "markdown" | "sarif" | "gitlab-sast";
type CheckNonJsonFormat = Exclude<CheckStdoutFormat, "json"> | "gitlab-sast";

export interface CheckOutputTarget {
  format: CheckExportFormat;
  path: string;
}

export interface ParsedCheckArgs {
  targetDir: string;
  staged: boolean;
  offline: boolean;
  stdoutFormat: CheckStdoutFormat;
  scannerDbAge?: ScannerDbAgeMap;
  configPath?: string;
  outputs: CheckOutputTarget[];
}

export type ParseCheckArgsResult =
  | { ok: true; value: ParsedCheckArgs }
  | { ok: false; error: string };

export interface RunCheckCommandDeps {
  runChecks?: (options: RunChecksOptions) => Promise<CheckReport>;
  runStaged?: (options: RunStagedChecksOptions) => CheckReport;
  reporterRegistry?: ReporterRegistry;
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
  cwd?: string;
  commandName?: "check" | "hooks run";
}

export interface RenderCheckReportOptions {
  command?: "check" | "hooks run";
  configPath?: string;
  exportDiagnostics?: AgentDiagnostic[];
}

const VALUE_OPTION_PREFIXES = [
  "--config",
  "--scanner-db-age",
  "--json-out",
  "--markdown-out",
  "--md-out",
  "--sarif-out",
  "--gitlab-sast-out",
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
  let offline = false;
  let stdoutFormat: CheckStdoutFormat = "terminal";
  let configPath: string | undefined;
  let scannerDbAge: ScannerDbAgeMap | undefined;
  const outputs: CheckOutputTarget[] = [];
  const outputFormatByResolvedPath = new Map<string, CheckExportFormat>();
  let positionalOnly = false;

  const registerOutput = (format: CheckExportFormat, rawPath: string): string | null => {
    const resolvedPath = resolve(cwd, rawPath);
    const existing = outputFormatByResolvedPath.get(resolvedPath);
    if (existing && existing !== format) {
      return `Conflicting output formats (${existing} and ${format}) for path "${redactCliText(rawPath)}".`;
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
      if (flag === "--offline" && inlineValue === undefined) {
        offline = true;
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
        } else if (flag === "--scanner-db-age") {
          const [, tool, limit, path] = /^([^:]+):(default|[0-9]+):(.+)$/.exec(read.value) ?? [];
          const safePath = validateSafeRelativePath(path ?? "");
          if (!tool || !isExternalScannerTool(tool) || !safePath.ok || safePath.value === "." ||
              (limit !== "default" && !Number.isSafeInteger(Number(limit)))) {
            return { ok: false, error: "Expected --scanner-db-age <tool>:<max-ms|default>:<relative-metadata-path>." };
          }
          scannerDbAge ??= {};
          if (scannerDbAge[tool]) {
            return { ok: false, error: "Specify --scanner-db-age only once per scanner." };
          }
          const metadataPath = safePath.value;
          scannerDbAge[tool] = limit === "default" ? { metadataPath } : { metadataPath, maxAgeMs: Number(limit) };
        } else if (flag === "--json-out") {
          const err = registerOutput("json", read.value);
          if (err) return { ok: false, error: err };
        } else if (flag === "--markdown-out" || flag === "--md-out") {
          const err = registerOutput("markdown", read.value);
          if (err) return { ok: false, error: err };
        } else if (flag === "--sarif-out") {
          const err = registerOutput("sarif", read.value);
          if (err) return { ok: false, error: err };
        } else if (flag === "--gitlab-sast-out") {
          const err = registerOutput("gitlab-sast", read.value);
          if (err) return { ok: false, error: err };
        }
        continue;
      }

      return { ok: false, error: `Unknown option for "luregate check": ${redactCliText(arg)}` };
    }

    if (hasTargetDir) {
      return { ok: false, error: `Unexpected positional argument for "luregate check": ${redactCliText(arg)}` };
    }
    targetDir = arg;
    hasTargetDir = true;
  }

  return {
    ok: true,
    value: {
      targetDir,
      staged,
      offline,
      ...(scannerDbAge && { scannerDbAge }),
      stdoutFormat,
      configPath,
      outputs,
    },
  };
}

export function renderCheckReport(
  report: CheckReport,
  format: CheckStdoutFormat,
  options: RenderCheckReportOptions = {},
): string {
  if (format === "json") {
    const exportDiagnostics = options.exportDiagnostics ?? [];
    const { outcome, exitCode } = computeCheckOutcome(report, exportDiagnostics.length);
    const diagnostics = buildCheckDiagnostics(report, {
      configPath: options.configPath,
      exportDiagnostics,
    });
    return JSON.stringify(
      {
        contractVersion: AGENT_JSON_CONTRACT_VERSION,
        command: options.command ?? "check",
        outcome,
        exitCode,
        ...report,
        diagnostics,
      },
      null,
      2,
    );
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
  const reporterRegistry = deps.reporterRegistry ?? BUILTIN_REPORTER_REGISTRY;
  const command = deps.commandName ?? "check";
  const wantsJson = hasJsonFlag(args);

  const parsed = parseCheckArgs(args, cwd);
  if (!parsed.ok) {
    const safeError = redactCliText(parsed.error);
    if (wantsJson) {
      const envelope = buildCliErrorEnvelope({
        command,
        code: "CLI_USAGE_ERROR",
        message: safeError,
        remediation:
          command === "hooks run"
            ? "Run `luregate help` for supported `luregate hooks run` options."
            : "Run `luregate help` for supported `luregate check` flags and export options.",
      });
      writeStdout(JSON.stringify(envelope, null, 2));
    } else {
      writeStderr(safeError);
    }
    return 2;
  }

  const targetDir = resolve(cwd, parsed.value.targetDir);
  const configPath = parsed.value.configPath ? resolve(cwd, parsed.value.configPath) : undefined;

  let report: CheckReport;
  try {
    const checkOptions: RunChecksOptions = parsed.value.offline
      ? { targetDir, configPath, offline: true }
      : { targetDir, configPath, ...(parsed.value.scannerDbAge && { scannerDbAge: parsed.value.scannerDbAge }) };
    report = parsed.value.staged
      ? executeStaged({ targetDir, configPath })
      : await executeChecks(checkOptions);
  } catch (err) {
    const safeMessage = redactCliText(err instanceof Error ? err.message : String(err));
    if (parsed.value.stdoutFormat === "json") {
      const envelope = buildCliErrorEnvelope({
        command,
        code: "CLI_EXECUTION_ERROR",
        message: safeMessage,
        remediation:
          "Verify the target directory and configuration file are accessible, then re-run the check.",
      });
      writeStdout(JSON.stringify(envelope, null, 2));
    } else {
      writeStderr(`luregate ${command}: ${safeMessage}`);
    }
    return 2;
  }

  const exportDiagnostics: AgentDiagnostic[] = [];
  const nonJsonCache = new Map<CheckNonJsonFormat, string>();
  const getNonJsonRendered = (format: CheckNonJsonFormat): string => {
    const cached = nonJsonCache.get(format);
    if (cached !== undefined) return cached;
    const rendered =
      format === "gitlab-sast"
        ? renderReport(report, "gitlab-sast", reporterRegistry)
        : renderCheckReport(report, format);
    nonJsonCache.set(format, rendered);
    return rendered;
  };
  const renderJson = (): string =>
    renderCheckReport(report, "json", {
      command,
      configPath,
      exportDiagnostics,
    });

  const nonJsonOutputs = parsed.value.outputs.filter((o) => o.format !== "json");
  const jsonOutputs = parsed.value.outputs.filter((o) => o.format === "json");

  const recordExportFailure = (output: CheckOutputTarget, err: unknown): void => {
    const detail = redactCliText(err instanceof Error ? err.message : String(err));
    const safePath = redactCliText(output.path);
    const message = `Failed to write ${output.format} report to "${safePath}": ${detail}`;
    exportDiagnostics.push({
      code: "CLI_EXPORT_ERROR",
      kind: "error",
      severity: "error",
      message,
      file: toDiagnosticFile(cwd, resolve(cwd, output.path)),
      remediation:
        "Ensure the export path points to a writable file path (not an existing directory) and re-run the command.",
    });
    if (parsed.value.stdoutFormat !== "json") {
      writeStderr(message);
    }
  };

  // Write non-JSON exports first so any export failure is reflected consistently in `--json-out` and `--json` stdout.
  for (const output of nonJsonOutputs) {
    const outputPath = resolve(cwd, output.path);
    try {
      const content = getNonJsonRendered(output.format as CheckNonJsonFormat);
      mkdirSync(dirname(outputPath), { recursive: true });
      writeFileSync(outputPath, content.endsWith("\n") ? content : `${content}\n`, "utf8");
    } catch (err) {
      recordExportFailure(output, err);
    }
  }

  let jsonContent: string | undefined;
  const writtenJsonPaths: string[] = [];
  let hadJsonExportFailure = false;

  for (const output of jsonOutputs) {
    const outputPath = resolve(cwd, output.path);
    try {
      mkdirSync(dirname(outputPath), { recursive: true });
      jsonContent ??= renderJson();
      writeFileSync(outputPath, jsonContent.endsWith("\n") ? jsonContent : `${jsonContent}\n`, "utf8");
      writtenJsonPaths.push(outputPath);
    } catch (err) {
      hadJsonExportFailure = true;
      recordExportFailure(output, err);
    }
  }

  // If one `--json-out` target failed after an earlier `--json-out` succeeded, re-sync written files with final JSON.
  if (hadJsonExportFailure) {
    jsonContent = renderJson();
    for (const writtenPath of writtenJsonPaths) {
      try {
        writeFileSync(writtenPath, jsonContent.endsWith("\n") ? jsonContent : `${jsonContent}\n`, "utf8");
      } catch {
        // Already recorded failure context; leave best-effort sync non-fatal.
      }
    }
  }

  if (parsed.value.stdoutFormat === "json") {
    jsonContent ??= renderJson();
    writeStdout(jsonContent);
  } else {
    writeStdout(getNonJsonRendered(parsed.value.stdoutFormat));
  }

  return computeCheckOutcome(report, exportDiagnostics.length).exitCode;
}
