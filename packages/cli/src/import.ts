import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import {
  EXTERNAL_SCANNER_TOOLS,
  importExternalReports,
  isExternalScannerTool,
  renderReport,
  type CheckReport,
  type ExternalReportInput,
  type ExternalScannerTool,
  type ReportFormat,
  type SeverityThreshold,
} from "@luregate/core";
import { hasJsonFlag, redactCliText } from "./agent-json.js";

export const MAX_IMPORT_REPORT_BYTES = 16 * 1024 * 1024; // 16 MiB

export type ImportExportFormat = "json" | "markdown" | "sarif";

export interface ImportReportSource {
  tool: ExternalScannerTool;
  inputPath: string;
}

export interface ImportOutputTarget {
  format: ImportExportFormat;
  path: string;
}

export interface ParsedImportArgs {
  sources: ImportReportSource[];
  minSeverity?: SeverityThreshold;
  projectName?: string;
  stdoutFormat: ReportFormat;
  outputs: ImportOutputTarget[];
}

export type ParseImportArgsResult =
  | { ok: true; value: ParsedImportArgs }
  | { ok: false; error: string };

export interface RunImportCommandDeps {
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
  cwd?: string;
}

const SEVERITY_THRESHOLDS: readonly SeverityThreshold[] = ["critical", "high", "medium"];

const VALUE_OPTION_FLAGS = [
  "--tool",
  "--input",
  "--from",
  "--min-severity",
  "--project",
  "--json-out",
  "--markdown-out",
  "--md-out",
  "--sarif-out",
] as const;

type ValueOptionFlag = (typeof VALUE_OPTION_FLAGS)[number];

function splitFlagAndInlineValue(arg: string): { flag: string; inlineValue?: string } {
  const eqIdx = arg.indexOf("=");
  if (eqIdx === -1) return { flag: arg };
  return { flag: arg.slice(0, eqIdx), inlineValue: arg.slice(eqIdx + 1) };
}

function isValueOptionFlag(flag: string): flag is ValueOptionFlag {
  return (VALUE_OPTION_FLAGS as readonly string[]).includes(flag);
}

function readOptionValue(
  args: string[],
  index: number,
  flag: ValueOptionFlag,
  inlineValue: string | undefined,
): { ok: true; value: string; nextIndex: number } | { ok: false; error: string } {
  if (inlineValue !== undefined) {
    if (inlineValue.trim() === "") {
      return { ok: false, error: `Missing value for ${flag}.` };
    }
    return { ok: true, value: inlineValue, nextIndex: index };
  }
  const next = args[index + 1];
  if (!next || next.startsWith("-")) {
    return { ok: false, error: `Missing value for ${flag}.` };
  }
  return { ok: true, value: next, nextIndex: index + 1 };
}

function parseScannerToolValue(raw: string): ExternalScannerTool | null {
  const normalized = raw.trim().toLowerCase();
  return isExternalScannerTool(normalized) ? normalized : null;
}

export function parseImportArgs(args: string[], cwd = process.cwd()): ParseImportArgsResult {
  let singleTool: ExternalScannerTool | undefined;
  let singleInput: string | undefined;
  const fromSources: ImportReportSource[] = [];
  let minSeverity: SeverityThreshold | undefined;
  let projectName: string | undefined;
  let stdoutFormat: ReportFormat = "terminal";
  const outputs: ImportOutputTarget[] = [];
  const outputFormatByResolvedPath = new Map<string, ImportExportFormat>();

  const registerOutput = (format: ImportExportFormat, rawPath: string): string | null => {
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

    if (!arg.startsWith("-")) {
      return {
        ok: false,
        error: `Unexpected positional argument for "luregate import": ${redactCliText(arg)}`,
      };
    }

    const { flag, inlineValue } = splitFlagAndInlineValue(arg);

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

      if (flag === "--tool") {
        if (singleTool !== undefined) {
          return {
            ok: false,
            error: "Option --tool may only be specified once. Use repeatable --from <tool>:<file> for multiple reports.",
          };
        }
        const tool = parseScannerToolValue(read.value);
        if (!tool) {
          return {
            ok: false,
            error: `Unsupported scanner tool "${redactCliText(read.value)}". Expected one of: ${EXTERNAL_SCANNER_TOOLS.join(", ")}.`,
          };
        }
        singleTool = tool;
      } else if (flag === "--input") {
        if (singleInput !== undefined) {
          return {
            ok: false,
            error: "Option --input may only be specified once. Use repeatable --from <tool>:<file> for multiple reports.",
          };
        }
        singleInput = read.value;
      } else if (flag === "--from") {
        const colonIdx = read.value.indexOf(":");
        if (colonIdx === -1) {
          return {
            ok: false,
            error: `Invalid --from value "${redactCliText(read.value)}". Expected <tool>:<file>.`,
          };
        }
        const rawTool = read.value.slice(0, colonIdx);
        const rawFile = read.value.slice(colonIdx + 1);
        const tool = parseScannerToolValue(rawTool);
        if (!tool) {
          return {
            ok: false,
            error: `Unsupported scanner tool "${redactCliText(rawTool)}" in --from. Expected one of: ${EXTERNAL_SCANNER_TOOLS.join(", ")}.`,
          };
        }
        if (rawFile.trim() === "") {
          return {
            ok: false,
            error: `Missing file path in --from "${redactCliText(read.value)}". Expected <tool>:<file>.`,
          };
        }
        fromSources.push({ tool, inputPath: rawFile });
      } else if (flag === "--min-severity") {
        const normalized = read.value.trim().toLowerCase() as SeverityThreshold;
        if (!SEVERITY_THRESHOLDS.includes(normalized)) {
          return {
            ok: false,
            error: `Invalid --min-severity "${redactCliText(read.value)}". Expected one of: ${SEVERITY_THRESHOLDS.join(", ")}.`,
          };
        }
        minSeverity = normalized;
      } else if (flag === "--project") {
        if (read.value.trim() === "") {
          return { ok: false, error: "Option --project must be a non-empty string." };
        }
        projectName = read.value.trim();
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

    return { ok: false, error: `Unknown option for "luregate import": ${redactCliText(arg)}` };
  }

  const hasSinglePair = singleTool !== undefined || singleInput !== undefined;
  if (hasSinglePair && fromSources.length > 0) {
    return {
      ok: false,
      error: "Cannot combine --tool/--input with --from. Use either --tool <tool> --input <file> or repeatable --from <tool>:<file>.",
    };
  }

  let sources: ImportReportSource[];
  if (hasSinglePair) {
    if (!singleTool || !singleInput) {
      return {
        ok: false,
        error: "Both --tool <tool> and --input <file> are required together.",
      };
    }
    sources = [{ tool: singleTool, inputPath: singleInput }];
  } else {
    sources = fromSources;
  }

  if (sources.length === 0) {
    return {
      ok: false,
      error: "No report specified. Pass --tool <tool> --input <file> or --from <tool>:<file>.",
    };
  }

  return {
    ok: true,
    value: {
      sources,
      minSeverity,
      projectName,
      stdoutFormat,
      outputs,
    },
  };
}

function formatErrorOutput(
  code: string,
  message: string,
  wantsJson: boolean,
  writeStdout: (line: string) => void,
  writeStderr: (line: string) => void,
): void {
  const safeMessage = redactCliText(message);
  if (wantsJson) {
    writeStdout(
      JSON.stringify(
        {
          ok: false,
          error: {
            code,
            message: safeMessage,
          },
        },
        null,
        2,
      ),
    );
  } else {
    writeStderr(safeMessage);
  }
}

function readReportFileSafe(
  rawPath: string,
  cwd: string,
): { ok: true; content: string } | { ok: false; error: string } {
  const absPath = resolve(cwd, rawPath);
  const safePath = redactCliText(rawPath);

  let preStat;
  try {
    preStat = lstatSync(absPath);
  } catch (err) {
    const detail = redactCliText(err instanceof Error ? err.message : String(err));
    return { ok: false, error: `Cannot read report file "${safePath}": ${detail}` };
  }

  if (preStat.isSymbolicLink()) {
    return { ok: false, error: `Refusing to read symbolic link report path "${safePath}".` };
  }
  if (!preStat.isFile()) {
    return { ok: false, error: `Report path "${safePath}" is not a regular file.` };
  }
  if (preStat.size > MAX_IMPORT_REPORT_BYTES) {
    return {
      ok: false,
      error: `Report file "${safePath}" exceeds maximum size (${MAX_IMPORT_REPORT_BYTES} bytes).`,
    };
  }

  const openFlags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  let fd: number | undefined;
  try {
    fd = openSync(absPath, openFlags);
    const fdStat = fstatSync(fd);
    if (!fdStat.isFile()) {
      return { ok: false, error: `Report path "${safePath}" is not a regular file.` };
    }
    if (fdStat.size > MAX_IMPORT_REPORT_BYTES) {
      return {
        ok: false,
        error: `Report file "${safePath}" exceeds maximum size (${MAX_IMPORT_REPORT_BYTES} bytes).`,
      };
    }

    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(64 * 1024);
    let totalBytes = 0;
    while (true) {
      const bytesRead = readSync(fd, buf, 0, buf.length, null);
      if (bytesRead === 0) break;
      totalBytes += bytesRead;
      if (totalBytes > MAX_IMPORT_REPORT_BYTES) {
        return {
          ok: false,
          error: `Report file "${safePath}" exceeds maximum size (${MAX_IMPORT_REPORT_BYTES} bytes).`,
        };
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }
    return { ok: true, content: Buffer.concat(chunks, totalBytes).toString("utf8") };
  } catch (err) {
    const detail = redactCliText(err instanceof Error ? err.message : String(err));
    return { ok: false, error: `Cannot read report file "${safePath}": ${detail}` };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors after read completion.
      }
    }
  }
}

export function runImportCommand(
  args: string[],
  deps: RunImportCommandDeps = {},
): number {
  const cwd = deps.cwd ?? process.cwd();
  const writeStdout = deps.writeStdout ?? ((line: string) => console.log(line));
  const writeStderr = deps.writeStderr ?? ((line: string) => console.error(line));
  const wantsJson = hasJsonFlag(args);

  const parsed = parseImportArgs(args, cwd);
  if (!parsed.ok) {
    formatErrorOutput("CLI_USAGE_ERROR", parsed.error, wantsJson, writeStdout, writeStderr);
    return 2;
  }

  const inputs: ExternalReportInput[] = [];
  for (const source of parsed.value.sources) {
    const fileRead = readReportFileSafe(source.inputPath, cwd);
    if (!fileRead.ok) {
      formatErrorOutput("IMPORT_FILE_ERROR", fileRead.error, wantsJson, writeStdout, writeStderr);
      return 2;
    }
    inputs.push({
      tool: source.tool,
      content: fileRead.content,
      sourcePath: source.inputPath,
      minSeverity: parsed.value.minSeverity,
    });
  }

  const defaultProjectName =
    parsed.value.sources.length === 1
      ? `imported-${parsed.value.sources[0]!.tool}`
      : "imported-reports";

  const report: CheckReport = importExternalReports({
    projectName: parsed.value.projectName ?? defaultProjectName,
    targetDir: cwd,
    reports: inputs,
  });

  const renderCache = new Map<ReportFormat, string>();
  const getRendered = (format: ReportFormat): string => {
    const cached = renderCache.get(format);
    if (cached !== undefined) return cached;
    const rendered = renderReport(report, format);
    renderCache.set(format, rendered);
    return rendered;
  };

  let hadExportError = false;
  for (const output of parsed.value.outputs) {
    const outputPath = resolve(cwd, output.path);
    try {
      mkdirSync(dirname(outputPath), { recursive: true });
      const content = getRendered(output.format);
      writeFileSync(outputPath, content.endsWith("\n") ? content : `${content}\n`, "utf8");
    } catch (err) {
      hadExportError = true;
      const detail = redactCliText(err instanceof Error ? err.message : String(err));
      const safePath = redactCliText(output.path);
      writeStderr(`Failed to write ${output.format} report to "${safePath}": ${detail}`);
    }
  }

  writeStdout(getRendered(parsed.value.stdoutFormat));

  if (report.overallStatus === "fail") return 1;
  if (report.overallStatus === "incomplete") return 2;
  if (hadExportError) return 2;
  return 0;
}
