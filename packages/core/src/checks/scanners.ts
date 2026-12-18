import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { redactSecretText } from "../config-redact.js";
import type { ExternalScannerConfig, ExternalScannerTool, Finding } from "../types.js";
import {
  buildInvalidScannerReportFinding,
  buildPartialScannerReportFinding,
  meetsSeverityThreshold,
  normalizeScannerSeverity,
  parseBetterleaksJson,
  parseGitleaksJson,
  parseNucleiJsonl,
  parseOpengrepJson,
  parseScannerReport,
  parseScannerReportSafe,
  parseSemgrepJson,
  parseTrivyJson,
  redactScannerSecret,
  SCANNER_REPORT_SPECS,
  ScannerInvalidReportError,
  type ParseScannerReportOptions,
  type ParseScannerReportResult,
  type ScannerReportFormat,
  type ScannerReportSpec,
} from "./scanner-reports.js";

export {
  buildInvalidScannerReportFinding,
  buildPartialScannerReportFinding,
  meetsSeverityThreshold,
  normalizeScannerSeverity,
  parseBetterleaksJson,
  parseGitleaksJson,
  parseNucleiJsonl,
  parseOpengrepJson,
  parseScannerReport,
  parseScannerReportSafe,
  parseSemgrepJson,
  parseTrivyJson,
  redactScannerSecret,
  SCANNER_REPORT_SPECS,
  ScannerInvalidReportError,
  type ParseScannerReportOptions,
  type ParseScannerReportResult,
  type ScannerReportFormat,
  type ScannerReportSpec,
};

const PROBE_TIMEOUT_MS = 10_000;
const DEFAULT_SECRET_SCANNER_TIMEOUT_MS = 120_000;
const DEFAULT_SCANNER_TIMEOUT_MS = 180_000;

export interface ScannerCommandResult {
  status: number | null;
  signal?: NodeJS.Signals | null;
  stdout?: string;
  stderr?: string;
  error?: NodeJS.ErrnoException;
}

export interface ScannerCommandOptions {
  encoding: "utf8";
  timeout: number;
}

export type ScannerCommandRunner = (
  command: string,
  args: string[],
  options: ScannerCommandOptions,
) => ScannerCommandResult;

export interface ExternalScannerDeps {
  runCommand?: ScannerCommandRunner;
  env?: Record<string, string | undefined>;
}

const defaultScannerCommandRunner: ScannerCommandRunner = (command, args, options) => {
  const res = spawnSync(command, args, options);
  return {
    status: res.status,
    signal: res.signal,
    stdout: res.stdout,
    stderr: res.stderr,
    error: res.error as NodeJS.ErrnoException | undefined,
  };
};

class ScannerTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScannerTimeoutError";
  }
}

class ScannerExecutionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScannerExecutionError";
  }
}

function isTimeoutResult(res: ScannerCommandResult): boolean {
  if (!res.error) return false;
  return res.error.code === "ETIMEDOUT" || /\bETIMEDOUT\b/i.test(res.error.message);
}

function formatExecutionDetail(stderr: string | undefined, fallback: string): string {
  const trimmed = stderr?.trim();
  return redactSecretText(trimmed || fallback);
}

function probeScannerBinary(
  tool: ExternalScannerTool,
  runCommand: ScannerCommandRunner,
): { available: true } | { available: false; timedOut: boolean; detail: string } {
  const probe = runCommand(tool, ["--version"], {
    encoding: "utf8",
    timeout: PROBE_TIMEOUT_MS,
  });
  if (!probe.error && !probe.signal && probe.status === 0) {
    return { available: true };
  }
  if (isTimeoutResult(probe)) {
    return {
      available: false,
      timedOut: true,
      detail: `Command "${tool} --version" timed out after ${PROBE_TIMEOUT_MS}ms.`,
    };
  }
  return {
    available: false,
    timedOut: false,
    detail: `Command "${tool} --version" unavailable on PATH.`,
  };
}

export function isScannerBinaryAvailable(
  tool: ExternalScannerTool,
  deps?: { runCommand?: ScannerCommandRunner },
): boolean {
  const runCommand = deps?.runCommand ?? defaultScannerCommandRunner;
  return probeScannerBinary(tool, runCommand).available;
}

function assertNoProcessErrorOrTimeout(
  tool: ExternalScannerTool,
  res: ScannerCommandResult,
  timeoutMs: number,
): void {
  if (isTimeoutResult(res)) {
    throw new ScannerTimeoutError(`Scanner "${tool}" timed out after ${timeoutMs}ms.`);
  }
  if (res.error) {
    throw new ScannerExecutionError(
      `Scanner "${tool}" failed to execute: ${redactSecretText(res.error.message)}`,
    );
  }
  if (res.signal) {
    throw new ScannerExecutionError(`Scanner "${tool}" terminated by signal ${res.signal}.`);
  }
}

function readRequiredReportFile(tool: ExternalScannerTool, outPath: string): string {
  if (!existsSync(outPath)) {
    throw new ScannerInvalidReportError(
      `Scanner "${tool}" did not produce the expected report file.`,
      tool,
    );
  }
  return readFileSync(outPath, "utf8");
}

/**
 * Runs configured external OSS scanners with strict fail-safe semantics:
 * - Missing optional binary (or missing optional Nuclei URL) -> "skipped" (never "pass").
 * - Missing required binary (or missing required Nuclei URL) -> "incomplete".
 * - Timeouts, signals, non-zero errors, missing report files, or malformed reports -> "incomplete".
 * - Partial reports (non-benign Opengrep/Semgrep `errors[]`, non-empty Trivy `Results[].Secrets`)
 *   preserve valid findings and emit explicit `EXT-<TOOL>-PARTIAL-REPORT` ("incomplete") diagnostics.
 * - Only a clean run with a valid, complete parsed report and zero blocking findings emits "pass".
 */
export function runExternalScanners(
  targetDir: string,
  scanners: ExternalScannerConfig[],
  deps?: ExternalScannerDeps,
): Finding[] {
  const runCommand = deps?.runCommand ?? defaultScannerCommandRunner;
  const env = deps?.env ?? process.env;
  const findings: Finding[] = [];

  for (const sc of scanners) {
    const minSeverity = sc.minSeverity ?? "high";
    const required = sc.required ?? true;
    const upperTool = sc.tool.toUpperCase();

    const probe = probeScannerBinary(sc.tool, runCommand);
    if (!probe.available) {
      if (probe.timedOut) {
        findings.push({
          ruleId: `EXT-${upperTool}-TIMEOUT`,
          category: "scanner",
          status: "incomplete",
          severity: "high",
          sourceTool: sc.tool,
          title: `Scanner "${sc.tool}" availability check timed out`,
          summary: probe.detail,
          evidence: "A timed-out scanner check never counts as passing or skipped.",
        });
      } else {
        findings.push({
          ruleId: `EXT-${upperTool}-MISSING`,
          category: "scanner",
          status: required ? "incomplete" : "skipped",
          severity: required ? "high" : "info",
          sourceTool: sc.tool,
          title: required
            ? `Required scanner "${sc.tool}" is not installed`
            : `Optional scanner "${sc.tool}" skipped (not installed)`,
          summary: required
            ? `Scanner "${sc.tool}" is configured as required in luregate.config.json, so the check cannot pass without it.`
            : `Scanner "${sc.tool}" is not available on PATH and is marked optional (skipped, not counted as passed).`,
          evidence: probe.detail,
          assistantPrompt: required
            ? `Install "${sc.tool}" in your local environment / CI runner, or set "required": false in luregate.config.json if optional.`
            : undefined,
        });
      }
      continue;
    }

    let nucleiTargetUrl: string | undefined;
    if (sc.tool === "nuclei") {
      const rawUrl =
        sc.targetUrl ?? (sc.targetUrlEnv ? env[sc.targetUrlEnv] : undefined);
      nucleiTargetUrl = rawUrl?.trim() ? rawUrl.trim() : undefined;
      if (!nucleiTargetUrl) {
        findings.push({
          ruleId: "EXT-NUCLEI-NOURL",
          needsConfiguration: true,
          category: "scanner",
          status: required ? "incomplete" : "skipped",
          severity: required ? "high" : "info",
          sourceTool: "nuclei",
          title: required
            ? "Nuclei target staging URL not configured"
            : "Optional scanner \"nuclei\" skipped (staging URL not configured)",
          summary: required
            ? `Set "${sc.targetUrlEnv ?? "targetUrl"}" to run Nuclei non-destructive checks against staging.`
            : `Staging URL ("${sc.targetUrlEnv ?? "targetUrl"}") is not configured for optional Nuclei scanner (skipped, not counted as passed).`,
          evidence: "Missing staging URL for Nuclei adapter.",
        });
        continue;
      }
    }

    const tmp = mkdtempSync(join(tmpdir(), `luregate-${sc.tool}-`));
    try {
      let parsed: Finding[] = [];

      if (sc.tool === "gitleaks" || sc.tool === "betterleaks") {
        const timeoutMs = sc.timeoutMs ?? DEFAULT_SECRET_SCANNER_TIMEOUT_MS;
        const outPath = join(tmp, "report.json");
        const args = [
          "detect",
          "--source",
          targetDir,
          "--no-git",
          "--report-format",
          "json",
          "--report-path",
          outPath,
          ...(sc.extraArgs ?? []),
        ];
        const res = runCommand(sc.tool, args, { encoding: "utf8", timeout: timeoutMs });
        assertNoProcessErrorOrTimeout(sc.tool, res, timeoutMs);
        if (res.status !== 0 && res.status !== 1) {
          throw new ScannerExecutionError(
            formatExecutionDetail(res.stderr, `${sc.tool} exited with code ${res.status}`),
          );
        }
        const raw = readRequiredReportFile(sc.tool, outPath);
        parsed = parseScannerReport(sc.tool, raw);
        if (res.status === 1 && parsed.length === 0) {
          throw new ScannerInvalidReportError(
            `${sc.tool} exited with code 1 (leaks detected) but the report contained 0 findings.`,
            sc.tool,
          );
        }
      } else if (sc.tool === "trivy") {
        const timeoutMs = sc.timeoutMs ?? DEFAULT_SCANNER_TIMEOUT_MS;
        const outPath = join(tmp, "trivy.json");
        const res = runCommand(
          "trivy",
          [
            "fs",
            "--scanners",
            "vuln,misconfig",
            "--format",
            "json",
            "--output",
            outPath,
            ...(sc.extraArgs ?? []),
            targetDir,
          ],
          { encoding: "utf8", timeout: timeoutMs },
        );
        assertNoProcessErrorOrTimeout("trivy", res, timeoutMs);
        if (res.status !== 0 && res.status !== 1) {
          throw new ScannerExecutionError(
            formatExecutionDetail(res.stderr, `trivy exited with code ${res.status}`),
          );
        }
        if (!existsSync(outPath)) {
          if (res.status !== 0) {
            throw new ScannerExecutionError(
              formatExecutionDetail(res.stderr, `trivy exited with code ${res.status}`),
            );
          }
          throw new ScannerInvalidReportError(
            'Scanner "trivy" exited with code 0 but did not produce the expected report file.',
            "trivy",
          );
        }
        parsed = parseScannerReport("trivy", readFileSync(outPath, "utf8"), { minSeverity });
        if (res.status === 1 && parsed.length === 0) {
          throw new ScannerExecutionError(
            formatExecutionDetail(
              res.stderr,
              "trivy exited with code 1 without any blocking findings.",
            ),
          );
        }
      } else if (sc.tool === "opengrep" || sc.tool === "semgrep") {
        const timeoutMs = sc.timeoutMs ?? DEFAULT_SCANNER_TIMEOUT_MS;
        const outPath = join(tmp, "sast.json");
        const res = runCommand(
          sc.tool,
          ["scan", "--json", "--output", outPath, ...(sc.extraArgs ?? []), targetDir],
          { encoding: "utf8", timeout: timeoutMs },
        );
        assertNoProcessErrorOrTimeout(sc.tool, res, timeoutMs);
        if (res.status !== 0 && res.status !== 1) {
          throw new ScannerExecutionError(
            formatExecutionDetail(res.stderr, `${sc.tool} exited with code ${res.status}`),
          );
        }
        if (!existsSync(outPath)) {
          if (res.status !== 0) {
            throw new ScannerExecutionError(
              formatExecutionDetail(res.stderr, `${sc.tool} exited with code ${res.status}`),
            );
          }
          throw new ScannerInvalidReportError(
            `Scanner "${sc.tool}" exited with code 0 but did not produce the expected report file.`,
            sc.tool,
          );
        }
        parsed = parseScannerReport(sc.tool, readFileSync(outPath, "utf8"), { minSeverity });
        if (res.status === 1 && parsed.length === 0) {
          throw new ScannerExecutionError(
            formatExecutionDetail(
              res.stderr,
              `${sc.tool} exited with code 1 without any blocking findings.`,
            ),
          );
        }
      } else if (sc.tool === "nuclei") {
        const timeoutMs = sc.timeoutMs ?? DEFAULT_SCANNER_TIMEOUT_MS;
        const outPath = join(tmp, "nuclei.jsonl");
        const res = runCommand(
          "nuclei",
          [
            "-u",
            nucleiTargetUrl!,
            "-jsonl",
            "-o",
            outPath,
            "-rl",
            "10",
            "-etags",
            "dos,fuzz,intrusive",
            ...(sc.extraArgs ?? []),
          ],
          { encoding: "utf8", timeout: timeoutMs },
        );
        assertNoProcessErrorOrTimeout("nuclei", res, timeoutMs);
        if (res.status !== 0) {
          throw new ScannerExecutionError(
            formatExecutionDetail(res.stderr, `nuclei exited with code ${res.status}`),
          );
        }
        const raw = readRequiredReportFile("nuclei", outPath);
        parsed = parseScannerReport("nuclei", raw, { minSeverity });
      }

      if (parsed.length === 0) {
        findings.push({
          ruleId: `EXT-${upperTool}-OK`,
          category: "scanner",
          status: "pass",
          severity: "info",
          sourceTool: sc.tool,
          title: `${sc.tool}: no blocking findings`,
          summary: `External scanner "${sc.tool}" completed with 0 findings at or above "${minSeverity}".`,
          evidence: `Executed "${sc.tool}" against target and verified its report output.`,
        });
      } else {
        findings.push(...parsed);
      }
    } catch (err) {
      if (err instanceof ScannerTimeoutError) {
        findings.push({
          ruleId: `EXT-${upperTool}-TIMEOUT`,
          category: "scanner",
          status: "incomplete",
          severity: "high",
          sourceTool: sc.tool,
          title: `Scanner "${sc.tool}" timed out`,
          summary: err.message,
          evidence: "A timed-out scanner execution never counts as passing.",
        });
      } else if (err instanceof ScannerInvalidReportError) {
        findings.push(buildInvalidScannerReportFinding(sc.tool, err.message));
      } else {
        findings.push({
          ruleId: `EXT-${upperTool}-ERR`,
          category: "scanner",
          status: "incomplete",
          severity: "high",
          sourceTool: sc.tool,
          title: `Scanner "${sc.tool}" execution failed`,
          summary: redactSecretText(err instanceof Error ? err.message : String(err)),
          evidence: "A failed scanner execution never counts as passing.",
        });
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  return findings;
}
