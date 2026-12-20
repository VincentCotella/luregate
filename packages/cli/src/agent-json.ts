import { isAbsolute, relative } from "node:path";
import {
  DEFAULT_CONFIG_FILENAME,
  inspectUrlSafety,
  isSensitiveFieldName,
  redactSecretText,
  type CheckReport,
  type ConfigDiagnostic,
  type Finding,
  type HooksStatusReport,
  type InitPlan,
} from "@luregate/core";

export const AGENT_JSON_CONTRACT_VERSION = "1.0" as const;

export type AgentJsonCommand =
  | "init"
  | "hooks"
  | "hooks status"
  | "hooks install"
  | "hooks uninstall"
  | "hooks run"
  | "config"
  | "config validate"
  | "config explain"
  | "config migrate"
  | "check"
  | "release"
  | "release attest"
  | "release verify";

export type AgentJsonOutcome =
  | "ok"
  | "ok-with-skips"
  | "finding"
  | "incomplete"
  | "error";

export type AgentDiagnosticKind =
  | "finding"
  | "skipped"
  | "incomplete"
  | "error"
  | "warning";

export type AgentDiagnosticSeverity =
  | "critical"
  | "high"
  | "medium"
  | "warning"
  | "info"
  | "error";

export interface AgentDiagnostic {
  code: string;
  kind: AgentDiagnosticKind;
  severity: AgentDiagnosticSeverity;
  message: string;
  file?: string;
  line?: number;
  path?: string;
  tool?: string;
  remediation?: string;
}

export interface AgentJsonContractFields {
  contractVersion: typeof AGENT_JSON_CONTRACT_VERSION;
  command: AgentJsonCommand;
  outcome: AgentJsonOutcome;
  exitCode: 0 | 1 | 2;
  diagnostics: AgentDiagnostic[];
}

export interface AgentJsonErrorEnvelope extends AgentJsonContractFields {
  outcome: "error";
  exitCode: 2;
  ok: false;
  error: {
    code: string;
    message: string;
    file?: string;
    remediation?: string;
  };
}

/**
 * Detects whether `--json` was supplied as an option flag before any `--` positional separator.
 */
export function hasJsonFlag(args: string[]): boolean {
  for (const arg of args) {
    if (arg === "--") break;
    if (arg === "--json") return true;
  }
  return false;
}

/**
 * Redacts secrets, inline credentials, and sensitive CLI flag values from text.
 */
export function redactCliText(input: string): string {
  let out = redactSecretText(input);
  out = out.replace(
    /(--?(?:api-?key|auth-?token|access-?token|secret-?key|client-?secret|signing-?secret|private-?key|passwd|password|secret|token)\s*=\s*)([^\s,;&"'}\]]+)/gi,
    "$1[REDACTED]",
  );
  return out;
}

/**
 * Recursively clones and redacts sensitive fields, URL credentials, and secret patterns
 * from a JSON-serializable value.
 */
export function sanitizeJsonValue<T>(value: T, key?: string): T {
  if (typeof value === "string") {
    if (key && isSensitiveFieldName(key)) {
      return "[REDACTED]" as T;
    }
    if (key) {
      const lower = key.trim().toLowerCase();
      if (lower === "baseurl" || lower === "targeturl") {
        const checked = inspectUrlSafety(value);
        return redactCliText(checked.sanitized ?? value) as T;
      }
    }
    return redactCliText(value) as T;
  }

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeJsonValue(item)) as T;
  }

  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = sanitizeJsonValue(v, k);
    }
    return out as T;
  }

  return value;
}

/**
 * Converts a file path into a compact, redacted POSIX reference relative to targetDir when inside it.
 */
export function toDiagnosticFile(targetDir: string, filePath: string | undefined): string | undefined {
  if (!filePath || filePath.trim() === "") return undefined;
  let candidate = filePath;
  if (isAbsolute(filePath)) {
    const rel = relative(targetDir, filePath);
    if (rel && !rel.startsWith("..") && !isAbsolute(rel)) {
      candidate = rel;
    }
  }
  return redactCliText(candidate.replace(/\\/g, "/"));
}

function compactDiagnostic(diag: AgentDiagnostic): AgentDiagnostic {
  const out: AgentDiagnostic = {
    code: diag.code,
    kind: diag.kind,
    severity: diag.severity,
    message: redactCliText(diag.message),
  };
  if (diag.file !== undefined && diag.file !== "") {
    out.file = redactCliText(diag.file);
  }
  if (diag.line !== undefined) {
    out.line = diag.line;
  }
  if (diag.path !== undefined && diag.path !== "") {
    out.path = redactCliText(diag.path);
  }
  if (diag.tool !== undefined && diag.tool !== "") {
    out.tool = diag.tool;
  }
  if (diag.remediation !== undefined && diag.remediation !== "") {
    out.remediation = redactCliText(diag.remediation);
  }
  return out;
}

export function buildCliErrorEnvelope(params: {
  command: AgentJsonCommand;
  code: string;
  message: string;
  file?: string;
  remediation?: string;
}): AgentJsonErrorEnvelope {
  const diag = compactDiagnostic({
    code: params.code,
    kind: "error",
    severity: "error",
    message: params.message,
    file: params.file,
    remediation: params.remediation,
  });

  const errorObj: AgentJsonErrorEnvelope["error"] = {
    code: diag.code,
    message: diag.message,
  };
  if (diag.file !== undefined) errorObj.file = diag.file;
  if (diag.remediation !== undefined) errorObj.remediation = diag.remediation;

  return {
    contractVersion: AGENT_JSON_CONTRACT_VERSION,
    command: params.command,
    outcome: "error",
    exitCode: 2,
    ok: false,
    error: errorObj,
    diagnostics: [diag],
  };
}

export function computeCheckOutcome(
  report: CheckReport,
  exportErrorCount: number,
): { outcome: AgentJsonOutcome; exitCode: 0 | 1 | 2 } {
  if (report.overallStatus === "fail") {
    return { outcome: "finding", exitCode: 1 };
  }
  if (report.overallStatus === "incomplete") {
    return { outcome: "incomplete", exitCode: 2 };
  }
  if (exportErrorCount > 0) {
    return { outcome: "error", exitCode: 2 };
  }
  if (report.summary.skipped > 0) {
    return { outcome: "ok-with-skips", exitCode: 0 };
  }
  return { outcome: "ok", exitCode: 0 };
}

function inferFindingFile(
  finding: Finding,
  targetDir: string,
  configPath?: string,
): string | undefined {
  if (finding.file) {
    return toDiagnosticFile(targetDir, finding.file);
  }
  if (finding.ruleId === "CFG-01") {
    const match = /^Expected path:\s*(.+)$/.exec(finding.evidence);
    return toDiagnosticFile(targetDir, match?.[1] ?? configPath ?? DEFAULT_CONFIG_FILENAME);
  }
  if (finding.ruleId === "CFG-02") {
    return toDiagnosticFile(targetDir, configPath ?? DEFAULT_CONFIG_FILENAME);
  }
  if (finding.ruleId === "HOOK-01" || finding.ruleId === "HOOK-02") {
    const stagedMatch = /^Staged path:\s*(.+)$/.exec(finding.evidence);
    if (stagedMatch?.[1]) {
      return toDiagnosticFile(targetDir, stagedMatch[1]);
    }
  }
  return undefined;
}

function defaultCheckRemediation(finding: Finding): string | undefined {
  if (finding.assistantPrompt && finding.assistantPrompt.trim() !== "") {
    return finding.assistantPrompt;
  }
  if (finding.status === "skipped" && finding.sourceTool) {
    return `Install "${finding.sourceTool}" on PATH to execute this optional scanner, or keep it optional for offline runs.`;
  }
  if (finding.ruleId === "HOOK-01") {
    return "Run `luregate check --staged` inside an existing Git repository, or run `luregate check` for non-Git directories.";
  }
  if (finding.ruleId === "HOOK-02") {
    return "Verify Git index integrity (`git status`) and re-run `luregate check --staged --json`.";
  }
  return undefined;
}

export function buildCheckDiagnostics(
  report: CheckReport,
  options: {
    configPath?: string;
    exportDiagnostics?: AgentDiagnostic[];
  } = {},
): AgentDiagnostic[] {
  const diagnostics: AgentDiagnostic[] = [];

  for (const finding of report.findings) {
    if (finding.status === "pass") continue;
    const kind: AgentDiagnosticKind =
      finding.status === "fail"
        ? "finding"
        : finding.status === "skipped"
          ? "skipped"
          : "incomplete";
    diagnostics.push(
      compactDiagnostic({
        code: finding.ruleId,
        kind,
        severity: finding.severity,
        message: finding.summary,
        file: inferFindingFile(finding, report.targetDir, options.configPath),
        line: finding.line,
        tool: finding.sourceTool,
        remediation: defaultCheckRemediation(finding),
      }),
    );
  }

  if (options.exportDiagnostics) {
    for (const exportDiag of options.exportDiagnostics) {
      diagnostics.push(compactDiagnostic(exportDiag));
    }
  }

  return diagnostics;
}

function defaultConfigRemediation(code: string): string {
  switch (code) {
    case "CFG_FILE_NOT_FOUND":
      return "Run `luregate init --apply --json` to create luregate.config.json, or pass `--config <path>`.";
    case "CFG_FILE_READ_ERROR":
      return "Ensure the configuration path points to a readable regular file under 512 KiB and retry.";
    case "CFG_INVALID_JSON":
      return "Fix the JSON syntax error in the configuration file and re-run `luregate config validate --json`.";
    case "CFG_INLINE_SECRET_FORBIDDEN":
    case "CFG_DEPRECATED_INLINE_SECRET":
      return "Replace inline credentials with environment variable references (`*Env`) or run `luregate config migrate --json` to preview the 1.0 layout.";
    case "CFG_NETWORK_MODULE_IN_OFFLINE_PROFILE":
      return "Remove network modules from the offline profile or declare a separate profile with `network: true`.";
    case "CFG_UNKNOWN_ROOT":
      return "Pass a workspace root listed in `availableRoots` (or omit `--root` to explain all roots).";
    case "CFG_UNKNOWN_PROFILE":
      return "Pass a profile listed in `availableProfiles` (or omit `--profile`).";
    case "CFG_INVALID_ROOT":
      return "Use a clean workspace-relative POSIX root path without `..` traversal or leading slashes.";
    default:
      return "Fix the configuration field reported at `path` and re-run `luregate config validate --json`.";
  }
}

export function buildConfigDiagnostics(
  targetDir: string,
  configPath: string,
  errors: ConfigDiagnostic[],
  warnings: ConfigDiagnostic[],
): AgentDiagnostic[] {
  const file = toDiagnosticFile(targetDir, configPath);
  const diagnostics: AgentDiagnostic[] = [];

  for (const err of errors) {
    const isIoError = err.code === "CFG_FILE_NOT_FOUND" || err.code === "CFG_FILE_READ_ERROR";
    diagnostics.push(
      compactDiagnostic({
        code: err.code,
        kind: isIoError ? "error" : "finding",
        severity: "error",
        message: err.message,
        file,
        path: err.path,
        remediation: defaultConfigRemediation(err.code),
      }),
    );
  }

  for (const warn of warnings) {
    diagnostics.push(
      compactDiagnostic({
        code: warn.code,
        kind: "warning",
        severity: "warning",
        message: warn.message,
        file,
        path: warn.path,
        remediation: defaultConfigRemediation(warn.code),
      }),
    );
  }

  return diagnostics;
}

export function buildInitDiagnostics(plan: InitPlan): AgentDiagnostic[] {
  return plan.detection.ambiguities.map((ambiguity) =>
    compactDiagnostic({
      code: ambiguity.code,
      kind: "warning",
      severity: "warning",
      message: ambiguity.reason,
      file: ambiguity.evidencePaths[0],
      path: ambiguity.root,
      remediation: ambiguity.resolutionHint,
    }),
  );
}

export function buildHooksStatusDiagnostics(status: HooksStatusReport): AgentDiagnostic[] {
  const diagnostics: AgentDiagnostic[] = [];

  for (const hook of status.hooks) {
    if (hook.status === "malformed" || hook.status === "unavailable") {
      diagnostics.push(
        compactDiagnostic({
          code: hook.status === "malformed" ? "HOOK_MALFORMED" : "HOOK_UNAVAILABLE",
          kind: "warning",
          severity: "warning",
          message: hook.reason,
          file: hook.relativePath ?? undefined,
          tool: hook.integration,
          remediation:
            hook.status === "malformed"
              ? "Inspect the hook file for unbalanced Luregate markers before installing or uninstalling."
              : "Run inside a Git repository with a repository-local hooks directory to enable native hooks.",
        }),
      );
    }
  }

  for (const guide of status.guidance) {
    if (guide.status === "malformed") {
      diagnostics.push(
        compactDiagnostic({
          code: "GUIDANCE_MALFORMED",
          kind: "warning",
          severity: "warning",
          message: guide.reason,
          file: guide.relativePath,
          tool: guide.target,
          remediation:
            "Inspect the guidance file for unbalanced Luregate HTML comment markers before modifying it.",
        }),
      );
    }
  }

  return diagnostics;
}

export function buildHooksMutationDiagnostics(
  changes: Array<{
    kind: "hook" | "guidance";
    target: string;
    relativePath: string;
    action: string;
    reason: string;
  }>,
): AgentDiagnostic[] {
  const diagnostics: AgentDiagnostic[] = [];
  for (const change of changes) {
    if (change.action !== "preserved") continue;
    diagnostics.push(
      compactDiagnostic({
        code: change.kind === "hook" ? "HOOK_PRESERVED" : "GUIDANCE_PRESERVED",
        kind: "warning",
        severity: "warning",
        message: change.reason,
        file: change.relativePath,
        tool: change.target,
        remediation:
          "Review the preserved file manually; Luregate leaves customized or unsupported files untouched.",
      }),
    );
  }
  return diagnostics;
}

function flushSingleStream(stream: NodeJS.WriteStream): Promise<void> {
  return new Promise((resolveFlush) => {
    if (stream.destroyed || !stream.writable) {
      resolveFlush();
      return;
    }
    const done = (): void => {
      stream.off("error", done);
      resolveFlush();
    };
    stream.once("error", done);
    stream.write("", done);
  });
}

/**
 * Waits for buffered stdout/stderr chunks to flush to the OS pipe before process exit
 * so large JSON payloads are never truncated when stdout is piped.
 */
export async function flushOutputStreams(): Promise<void> {
  await Promise.all([flushSingleStream(process.stdout), flushSingleStream(process.stderr)]);
}
