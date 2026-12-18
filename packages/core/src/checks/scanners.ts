import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExternalScannerConfig, ExternalScannerTool, Finding, Severity } from "../types.js";
import { redactValue } from "./secrets.js";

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

class ScannerInvalidReportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScannerInvalidReportError";
  }
}

class ScannerExecutionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScannerExecutionError";
  }
}

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isTimeoutResult(res: ScannerCommandResult): boolean {
  if (!res.error) return false;
  return res.error.code === "ETIMEDOUT" || /\bETIMEDOUT\b/i.test(res.error.message);
}

function normalizeSeverity(raw?: string): Severity {
  const s = (raw ?? "").toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high" || s === "error") return "high";
  if (s === "medium" || s === "warning" || s === "moderate") return "medium";
  return "info";
}

function meetsThreshold(sev: Severity, minSeverity: "critical" | "high" | "medium"): boolean {
  return SEVERITY_RANK[sev] >= SEVERITY_RANK[minSeverity];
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
    throw new ScannerExecutionError(`Scanner "${tool}" failed to execute: ${res.error.message}`);
  }
  if (res.signal) {
    throw new ScannerExecutionError(`Scanner "${tool}" terminated by signal ${res.signal}.`);
  }
}

function readRequiredReportFile(tool: ExternalScannerTool, outPath: string): string {
  if (!existsSync(outPath)) {
    throw new ScannerInvalidReportError(
      `Scanner "${tool}" did not produce the expected report file.`,
    );
  }
  return readFileSync(outPath, "utf8");
}

function parseJsonStrict(rawJson: string, label: string): unknown {
  try {
    return JSON.parse(rawJson);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new ScannerInvalidReportError(`${label} is not valid JSON: ${detail}`);
  }
}

/**
 * Parses a Gitleaks / Betterleaks JSON report.
 * Accepts `[]` and Go's nil-slice `"null"` as valid zero-finding reports.
 * Rejects empty strings, invalid JSON, non-array payloads, and non-object entries.
 */
export function parseGitleaksJson(rawJson: string, toolName: "gitleaks" | "betterleaks" = "gitleaks"): Finding[] {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    throw new ScannerInvalidReportError(`${toolName} report is empty (expected JSON array).`);
  }
  if (trimmed === "null") return [];

  const parsed = parseJsonStrict(trimmed, `${toolName} report`);
  if (!Array.isArray(parsed)) {
    throw new ScannerInvalidReportError(`${toolName} report must be a JSON array.`);
  }

  const findings: Finding[] = [];
  for (const [idx, rawItem] of parsed.entries()) {
    if (!isPlainObject(rawItem)) {
      throw new ScannerInvalidReportError(`${toolName} report entry at index ${idx} must be an object.`);
    }
    const item = rawItem as {
      RuleID?: string;
      Description?: string;
      File?: string;
      StartLine?: number;
      Secret?: string;
    };
    findings.push({
      ruleId: `EXT-${toolName.toUpperCase()}-${item.RuleID ?? "SECRET"}`,
      category: "scanner",
      status: "fail",
      severity: "critical",
      sourceTool: toolName,
      title: `${toolName}: ${item.Description ?? item.RuleID ?? "Secret detected"}`,
      summary: `External secret scanner (${toolName}) flagged a potential credential leak.`,
      evidence: `${item.File ?? "unknown"}:${item.StartLine ?? 1} -> redacted ${redactValue(item.Secret ?? "secret")}`,
      file: item.File,
      line: item.StartLine,
      assistantPrompt: `Remove the secret flagged by ${toolName} in "${item.File ?? "the repository"}" (line ${item.StartLine ?? 1}), move it to a server environment variable, and revoke it if live.`,
    });
  }

  return findings;
}

/**
 * Parses a Trivy JSON report (`trivy fs --format json`).
 * Requires a JSON object containing a `Results` array (or a numeric `SchemaVersion` when
 * Trivy omits/nulls `Results` on an empty target). Rejects empty or malformed payloads.
 */
export function parseTrivyJson(rawJson: string, minSeverity: "critical" | "high" | "medium" = "high"): Finding[] {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    throw new ScannerInvalidReportError("trivy report is empty (expected JSON object).");
  }

  const parsed = parseJsonStrict(trimmed, "trivy report");
  if (!isPlainObject(parsed)) {
    throw new ScannerInvalidReportError("trivy report must be a JSON object.");
  }

  const rawResults = parsed.Results;
  if (rawResults === undefined || rawResults === null) {
    if (typeof parsed.SchemaVersion !== "number") {
      throw new ScannerInvalidReportError('trivy report is missing a valid "Results" array.');
    }
    return [];
  }
  if (!Array.isArray(rawResults)) {
    throw new ScannerInvalidReportError('trivy report field "Results" must be an array.');
  }

  const findings: Finding[] = [];
  for (const [resIdx, rawRes] of rawResults.entries()) {
    if (!isPlainObject(rawRes)) {
      throw new ScannerInvalidReportError(`trivy report Results[${resIdx}] must be an object.`);
    }

    const res = rawRes as {
      Target?: string;
      Vulnerabilities?: unknown;
      Misconfigurations?: unknown;
    };

    if (res.Vulnerabilities !== undefined && res.Vulnerabilities !== null) {
      if (!Array.isArray(res.Vulnerabilities)) {
        throw new ScannerInvalidReportError(
          `trivy report Results[${resIdx}].Vulnerabilities must be an array.`,
        );
      }
      for (const [vIdx, rawVuln] of res.Vulnerabilities.entries()) {
        if (!isPlainObject(rawVuln)) {
          throw new ScannerInvalidReportError(
            `trivy report Results[${resIdx}].Vulnerabilities[${vIdx}] must be an object.`,
          );
        }
        const v = rawVuln as {
          VulnerabilityID?: string;
          PkgName?: string;
          InstalledVersion?: string;
          FixedVersion?: string;
          Severity?: string;
          Title?: string;
        };
        const sev = normalizeSeverity(v.Severity);
        if (!meetsThreshold(sev, minSeverity)) continue;
        findings.push({
          ruleId: `EXT-TRIVY-${v.VulnerabilityID ?? "CVE"}`,
          category: "scanner",
          status: "fail",
          severity: sev,
          sourceTool: "trivy",
          title: `trivy: ${v.VulnerabilityID ?? "Vulnerability"} in ${v.PkgName ?? "dependency"}`,
          summary: v.Title ?? `Vulnerable dependency ${v.PkgName ?? ""} (${v.InstalledVersion ?? "?"}).`,
          evidence: `${res.Target ?? "repo"} -> ${v.PkgName ?? "?"}@${v.InstalledVersion ?? "?"}${v.FixedVersion ? ` (fix: ${v.FixedVersion})` : ""}`,
          file: res.Target,
          assistantPrompt: v.FixedVersion
            ? `Upgrade "${v.PkgName}" from ${v.InstalledVersion ?? "current"} to ${v.FixedVersion} to resolve ${v.VulnerabilityID}, run tests, and re-run luregate check.`
            : `Review ${v.VulnerabilityID} in "${v.PkgName}" (${res.Target ?? "repo"}) and apply a mitigation or replacement dependency.`,
        });
      }
    }

    if (res.Misconfigurations !== undefined && res.Misconfigurations !== null) {
      if (!Array.isArray(res.Misconfigurations)) {
        throw new ScannerInvalidReportError(
          `trivy report Results[${resIdx}].Misconfigurations must be an array.`,
        );
      }
      for (const [mIdx, rawMisconfig] of res.Misconfigurations.entries()) {
        if (!isPlainObject(rawMisconfig)) {
          throw new ScannerInvalidReportError(
            `trivy report Results[${resIdx}].Misconfigurations[${mIdx}] must be an object.`,
          );
        }
        const m = rawMisconfig as {
          ID?: string;
          Title?: string;
          Severity?: string;
          Message?: string;
          CauseMetadata?: { StartLine?: number };
        };
        const sev = normalizeSeverity(m.Severity);
        if (!meetsThreshold(sev, minSeverity)) continue;
        findings.push({
          ruleId: `EXT-TRIVY-${m.ID ?? "MISCONFIG"}`,
          category: "scanner",
          status: "fail",
          severity: sev,
          sourceTool: "trivy",
          title: `trivy IaC: ${m.Title ?? m.ID ?? "Misconfiguration"}`,
          summary: m.Message ?? "Infrastructure or container misconfiguration detected by Trivy.",
          evidence: `${res.Target ?? "iac"}:${m.CauseMetadata?.StartLine ?? 1} -> ${m.ID ?? "MISCONFIG"}`,
          file: res.Target,
          line: m.CauseMetadata?.StartLine,
          assistantPrompt: `Fix Trivy misconfiguration ${m.ID ?? ""} in "${res.Target ?? "your IaC file"}" (${m.Title ?? ""}), then re-run luregate check.`,
        });
      }
    }
  }

  return findings;
}

/**
 * Parses an Opengrep / Semgrep JSON report (`scan --json`).
 * Requires a JSON object with a `results` array of objects.
 */
export function parseOpengrepJson(
  rawJson: string,
  toolName: "opengrep" | "semgrep" = "opengrep",
  minSeverity: "critical" | "high" | "medium" = "high",
): Finding[] {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    throw new ScannerInvalidReportError(`${toolName} report is empty (expected JSON object).`);
  }

  const parsed = parseJsonStrict(trimmed, `${toolName} report`);
  if (!isPlainObject(parsed)) {
    throw new ScannerInvalidReportError(`${toolName} report must be a JSON object.`);
  }
  if (!Array.isArray(parsed.results)) {
    throw new ScannerInvalidReportError(`${toolName} report must contain a "results" array.`);
  }
  if (parsed.errors !== undefined && !Array.isArray(parsed.errors)) {
    throw new ScannerInvalidReportError(`${toolName} report field "errors" must be an array.`);
  }

  const findings: Finding[] = [];
  for (const [idx, rawEntry] of parsed.results.entries()) {
    if (!isPlainObject(rawEntry)) {
      throw new ScannerInvalidReportError(`${toolName} report results[${idx}] must be an object.`);
    }
    const r = rawEntry as {
      check_id?: string;
      path?: string;
      start?: { line?: number };
      extra?: { severity?: string; message?: string };
    };
    const sev = normalizeSeverity(r.extra?.severity);
    if (!meetsThreshold(sev, minSeverity)) continue;
    findings.push({
      ruleId: `EXT-${toolName.toUpperCase()}-${r.check_id ?? "RULE"}`,
      category: "scanner",
      status: "fail",
      severity: sev,
      sourceTool: toolName,
      title: `${toolName}: ${r.check_id ?? "SAST finding"}`,
      summary: r.extra?.message ?? `Static analysis finding reported by ${toolName}.`,
      evidence: `${r.path ?? "unknown"}:${r.start?.line ?? 1} -> ${r.check_id ?? "rule"}`,
      file: r.path,
      line: r.start?.line,
      assistantPrompt: `Inspect and fix the ${toolName} finding (${r.check_id ?? "rule"}) at "${r.path ?? "file"}:${r.start?.line ?? 1}". Preserve existing behavior and re-run luregate check.`,
    });
  }
  return findings;
}

/**
 * Parses a Nuclei JSONL report (`-jsonl`).
 * An empty file represents zero matches when Nuclei exits cleanly; every non-empty line
 * must be a valid JSON object containing a non-empty `template-id` or an `info` object.
 */
export function parseNucleiJsonl(
  rawJsonl: string,
  minSeverity: "critical" | "high" | "medium" = "high",
): Finding[] {
  const findings: Finding[] = [];
  const lines = rawJsonl.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = (lines[i] ?? "").trim();
    if (!trimmed) continue;
    const lineNum = i + 1;
    const parsed = parseJsonStrict(trimmed, `nuclei JSONL line ${lineNum}`);
    if (!isPlainObject(parsed)) {
      throw new ScannerInvalidReportError(`nuclei JSONL line ${lineNum} must be a JSON object.`);
    }
    const hasTemplateId =
      typeof parsed["template-id"] === "string" && parsed["template-id"].trim() !== "";
    const hasInfoObj = isPlainObject(parsed.info);
    if (!hasTemplateId && !hasInfoObj) {
      throw new ScannerInvalidReportError(
        `nuclei JSONL line ${lineNum} is missing required "template-id" or "info" object.`,
      );
    }

    const item = parsed as {
      "template-id"?: string;
      "matched-at"?: string;
      info?: { name?: string; severity?: string; description?: string };
    };
    const sev = normalizeSeverity(item.info?.severity);
    if (!meetsThreshold(sev, minSeverity)) continue;
    findings.push({
      ruleId: `EXT-NUCLEI-${item["template-id"] ?? "TEMPLATE"}`,
      category: "scanner",
      status: "fail",
      severity: sev,
      sourceTool: "nuclei",
      title: `nuclei: ${item.info?.name ?? item["template-id"] ?? "Finding"}`,
      summary: item.info?.description ?? `Staging endpoint matched Nuclei template ${item["template-id"] ?? ""}.`,
      evidence: `${item["matched-at"] ?? "staging"} -> template ${item["template-id"] ?? "unknown"}`,
      assistantPrompt: `Investigate the staging finding "${item.info?.name ?? item["template-id"]}" at ${item["matched-at"] ?? "staging"}, fix the root cause in code/config, and re-run luregate check.`,
    });
  }
  return findings;
}

/**
 * Runs configured external OSS scanners with strict fail-safe semantics:
 * - Missing optional binary (or missing optional Nuclei URL) -> "skipped" (never "pass").
 * - Missing required binary (or missing required Nuclei URL) -> "incomplete".
 * - Timeouts, signals, non-zero errors, missing report files, or malformed reports -> "incomplete".
 * - Only a clean run with a valid, parsed report and zero blocking findings emits "pass".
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
            res.stderr?.trim() || `${sc.tool} exited with code ${res.status}`,
          );
        }
        const raw = readRequiredReportFile(sc.tool, outPath);
        parsed = parseGitleaksJson(raw, sc.tool);
        if (res.status === 1 && parsed.length === 0) {
          throw new ScannerInvalidReportError(
            `${sc.tool} exited with code 1 (leaks detected) but the report contained 0 findings.`,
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
            res.stderr?.trim() || `trivy exited with code ${res.status}`,
          );
        }
        if (!existsSync(outPath)) {
          if (res.status !== 0) {
            throw new ScannerExecutionError(
              res.stderr?.trim() || `trivy exited with code ${res.status}`,
            );
          }
          throw new ScannerInvalidReportError(
            'Scanner "trivy" exited with code 0 but did not produce the expected report file.',
          );
        }
        parsed = parseTrivyJson(readFileSync(outPath, "utf8"), minSeverity);
        if (res.status === 1 && parsed.length === 0) {
          throw new ScannerExecutionError(
            res.stderr?.trim() || "trivy exited with code 1 without any blocking findings.",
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
            res.stderr?.trim() || `${sc.tool} exited with code ${res.status}`,
          );
        }
        if (!existsSync(outPath)) {
          if (res.status !== 0) {
            throw new ScannerExecutionError(
              res.stderr?.trim() || `${sc.tool} exited with code ${res.status}`,
            );
          }
          throw new ScannerInvalidReportError(
            `Scanner "${sc.tool}" exited with code 0 but did not produce the expected report file.`,
          );
        }
        parsed = parseOpengrepJson(readFileSync(outPath, "utf8"), sc.tool, minSeverity);
        if (res.status === 1 && parsed.length === 0) {
          throw new ScannerExecutionError(
            res.stderr?.trim() || `${sc.tool} exited with code 1 without any blocking findings.`,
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
            res.stderr?.trim() || `nuclei exited with code ${res.status}`,
          );
        }
        const raw = readRequiredReportFile("nuclei", outPath);
        parsed = parseNucleiJsonl(raw, minSeverity);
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
        findings.push({
          ruleId: `EXT-${upperTool}-INVALID-REPORT`,
          category: "scanner",
          status: "incomplete",
          severity: "high",
          sourceTool: sc.tool,
          title: `Scanner "${sc.tool}" produced a missing or invalid report`,
          summary: err.message,
          evidence: "A missing or malformed scanner report never counts as passing.",
        });
      } else {
        findings.push({
          ruleId: `EXT-${upperTool}-ERR`,
          category: "scanner",
          status: "incomplete",
          severity: "high",
          sourceTool: sc.tool,
          title: `Scanner "${sc.tool}" execution failed`,
          summary: err instanceof Error ? err.message : String(err),
          evidence: "A failed scanner execution never counts as passing.",
        });
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  return findings;
}
