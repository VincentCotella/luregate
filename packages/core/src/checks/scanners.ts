import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { redactSecretText, validateSafeRelativePath } from "../config-redact.js";
import type {
  ExternalScannerConfig,
  ExternalScannerTool,
  Finding,
  SeverityThreshold,
} from "../types.js";
import {
  formatDatabaseAgeFinding,
  getDefaultScannerDatabasePolicy,
  inspectLocalDatabaseFileAge,
  type ScannerDatabaseAgeEvaluation,
} from "./scanner-db-age.js";
import {
  buildInvalidScannerReportFinding,
  buildPartialScannerReportFinding,
  meetsSeverityThreshold,
  normalizeScannerSeverity,
  parseBetterleaksJson,
  parseBetterleaksV2Json,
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

const EXTERNAL_SCANNER_ID_RE = /^[a-z][a-z0-9-]*$/;
const SAFE_BASENAME_RE = /^[a-zA-Z0-9._-]+$/;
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

export interface ScannerDbAgeConfig {
  /** Workspace-relative POSIX path to a JSON metadata file under targetDir. */
  metadataPath: string;
  /** Optional override for maximum allowed age in milliseconds (finite, >= 0). */
  maxAgeMs?: number;
}

export type ScannerDbAgeMap = Partial<Record<ExternalScannerTool, ScannerDbAgeConfig>>;

export interface ExternalScannerDeps {
  runCommand?: ScannerCommandRunner;
  env?: Record<string, string | undefined>;
  /**
   * Optional per-scanner database/ruleset freshness checks.
   * When omitted (or no entry exists for a scanner), no metadata file is read.
   */
  scannerDbAge?: ScannerDbAgeMap;
  /**
   * Injectable reference clock for scannerDbAge checks (Date, finite Unix epoch ms,
   * or strict RFC 3339 string). Defaults to Date.now() only when a scannerDbAge check runs.
   */
  now?: Date | number | string;
}

export interface ExternalScannerCapabilities {
  readonly filesystem: "none" | "read";
  /** True when the subprocess may access the network. This is metadata, not a sandbox. */
  readonly network: boolean;
  readonly subprocess: true;
  readonly env: boolean;
}

export type ExternalScannerPrepareContext<C extends ExternalScannerCapabilities> = Readonly<
  (C["filesystem"] extends "read" ? { readonly targetDir: string } : Record<never, never>) &
  (C["env"] extends true ? { readonly env: Readonly<Record<string, string | undefined>> } : Record<never, never>)
>;

export type ExternalScannerBuildArgsContext<
  TPrepared,
  C extends ExternalScannerCapabilities,
> = Readonly<
  {
    readonly config: Readonly<ExternalScannerConfig>;
    readonly prepared: TPrepared;
    readonly outPath: string;
  } &
  (C["filesystem"] extends "read" ? { readonly targetDir: string } : Record<never, never>)
>;

export type ExternalScannerPrepareResult<TPrepared> =
  | { readonly ok: true; readonly value: TPrepared }
  | { readonly ok: false; readonly findings: Finding[] };

export interface ExternalScannerParseContext<TPrepared = unknown> {
  readonly minSeverity?: SeverityThreshold;
  readonly prepared: TPrepared;
}

export type ExternalScannerMissingReportPolicy =
  | "invalid-report"
  | "execution-error-on-nonzero";

export type ExternalScannerEmptyExitOnePolicy =
  | "invalid-report"
  | "execution-error";

export interface ExternalScannerAdapterDefinition<
  TPrepared = unknown,
  TCaps extends ExternalScannerCapabilities = ExternalScannerCapabilities,
> {
  readonly id: string;
  readonly kind: "external-scanner";
  readonly mode: "sync";
  readonly command?: string;
  readonly capabilities: TCaps;
  readonly defaultTimeoutMs: number;
  readonly reportFileName: string;
  readonly allowedExitCodes: readonly number[];
  readonly usesMinSeverity: boolean;
  readonly missingReportPolicy: ExternalScannerMissingReportPolicy;
  readonly emptyExitOnePolicy?: ExternalScannerEmptyExitOnePolicy;
  readonly emptyExitOneMessage?: string;
  prepare?(
    config: Readonly<ExternalScannerConfig>,
    context: ExternalScannerPrepareContext<TCaps>,
    versionOutput: string,
  ): ExternalScannerPrepareResult<TPrepared>;
  buildArgs(
    context: ExternalScannerBuildArgsContext<TPrepared, TCaps>,
  ): string[];
  parseReport(
    rawReport: string,
    context: ExternalScannerParseContext<TPrepared>,
  ): Finding[];
}

// Type-erased collection element for heterogeneous registries.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyExternalScannerAdapterDefinition = ExternalScannerAdapterDefinition<any, any>;

export interface ExternalScannerRegistry {
  readonly size: number;
  ids(): readonly string[];
  list(): readonly AnyExternalScannerAdapterDefinition[];
  get(id: string): AnyExternalScannerAdapterDefinition | undefined;
  has(id: string): boolean;
}

export function defineExternalScannerAdapter<
  const TCaps extends ExternalScannerCapabilities,
  TPrepared = undefined,
>(
  definition: ExternalScannerAdapterDefinition<TPrepared, TCaps>,
): ExternalScannerAdapterDefinition<TPrepared, TCaps> {
  return definition;
}

function isSafeBasename(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value !== "." &&
    value !== ".." &&
    SAFE_BASENAME_RE.test(value)
  );
}

function isThenable(value: unknown): boolean {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

function validateAndFreezeAdapter(
  raw: AnyExternalScannerAdapterDefinition,
): AnyExternalScannerAdapterDefinition {
  if (!raw || typeof raw !== "object") {
    throw new Error("External scanner adapter definition must be an object.");
  }
  const id = raw.id;
  if (typeof id !== "string" || !EXTERNAL_SCANNER_ID_RE.test(id)) {
    throw new Error(
      `Invalid external scanner adapter id "${String(id)}": expected lowercase alphanumeric slug matching ${EXTERNAL_SCANNER_ID_RE.source}.`,
    );
  }
  if (raw.kind !== "external-scanner") {
    throw new Error(
      `Invalid kind for external scanner adapter "${id}": expected "external-scanner".`,
    );
  }
  if (raw.mode !== "sync") {
    throw new Error(
      `Invalid mode for external scanner adapter "${id}": expected "sync".`,
    );
  }
  const command = raw.command ?? id;
  if (!isSafeBasename(command)) {
    throw new Error(
      `Invalid command for external scanner adapter "${id}": expected a safe executable name.`,
    );
  }
  if (!raw.capabilities || typeof raw.capabilities !== "object") {
    throw new Error(`Missing capabilities for external scanner adapter "${id}".`);
  }

  const { filesystem, network, subprocess, env } = raw.capabilities as Record<string, unknown>;
  if (filesystem !== "none" && filesystem !== "read") {
    throw new Error(
      `Invalid filesystem capability for external scanner adapter "${id}": expected "none" or "read".`,
    );
  }
  if (typeof network !== "boolean") {
    throw new Error(
      `Invalid network capability for external scanner adapter "${id}": expected boolean.`,
    );
  }
  if (subprocess !== true) {
    throw new Error(
      `External scanner adapter "${id}" must declare subprocess: true; native checks belong in createNativeCheckRegistry.`,
    );
  }
  if (typeof env !== "boolean") {
    throw new Error(
      `Invalid env capability for external scanner adapter "${id}": expected boolean.`,
    );
  }
  if (
    typeof raw.defaultTimeoutMs !== "number" ||
    !Number.isFinite(raw.defaultTimeoutMs) ||
    raw.defaultTimeoutMs <= 0
  ) {
    throw new Error(
      `Invalid defaultTimeoutMs for external scanner adapter "${id}": expected a positive finite number.`,
    );
  }
  if (!isSafeBasename(raw.reportFileName)) {
    throw new Error(
      `Invalid reportFileName for external scanner adapter "${id}": expected a safe filename without path separators.`,
    );
  }
  if (
    !Array.isArray(raw.allowedExitCodes) ||
    raw.allowedExitCodes.length === 0 ||
    !raw.allowedExitCodes.every((code) => Number.isInteger(code))
  ) {
    throw new Error(
      `Invalid allowedExitCodes for external scanner adapter "${id}": expected a non-empty array of integers.`,
    );
  }
  if (typeof raw.usesMinSeverity !== "boolean") {
    throw new Error(
      `Invalid usesMinSeverity for external scanner adapter "${id}": expected boolean.`,
    );
  }
  if (
    raw.missingReportPolicy !== "invalid-report" &&
    raw.missingReportPolicy !== "execution-error-on-nonzero"
  ) {
    throw new Error(
      `Invalid missingReportPolicy for external scanner adapter "${id}": expected "invalid-report" or "execution-error-on-nonzero".`,
    );
  }
  if (
    raw.emptyExitOnePolicy !== undefined &&
    raw.emptyExitOnePolicy !== "invalid-report" &&
    raw.emptyExitOnePolicy !== "execution-error"
  ) {
    throw new Error(
      `Invalid emptyExitOnePolicy for external scanner adapter "${id}": expected "invalid-report" or "execution-error".`,
    );
  }
  if (raw.allowedExitCodes.includes(1) && raw.emptyExitOnePolicy === undefined) {
    throw new Error(
      `External scanner adapter "${id}" allows exit code 1 and must declare emptyExitOnePolicy.`,
    );
  }
  if (
    raw.emptyExitOneMessage !== undefined &&
    (typeof raw.emptyExitOneMessage !== "string" || raw.emptyExitOneMessage.trim() === "")
  ) {
    throw new Error(
      `Invalid emptyExitOneMessage for external scanner adapter "${id}": expected a non-empty string.`,
    );
  }
  if (raw.prepare !== undefined && typeof raw.prepare !== "function") {
    throw new Error(
      `Invalid prepare hook for external scanner adapter "${id}": expected a function.`,
    );
  }
  if (typeof raw.buildArgs !== "function") {
    throw new Error(
      `External scanner adapter "${id}" must provide a buildArgs(context) function.`,
    );
  }
  if (typeof raw.parseReport !== "function") {
    throw new Error(
      `External scanner adapter "${id}" must provide a parseReport(rawReport, context) function.`,
    );
  }

  const frozenCapabilities: ExternalScannerCapabilities = Object.freeze({
    filesystem,
    network,
    subprocess: true as const,
    env,
  });
  const frozenAllowedExitCodes = Object.freeze([...raw.allowedExitCodes]);

  return Object.freeze({
    id,
    kind: "external-scanner" as const,
    mode: "sync" as const,
    command,
    capabilities: frozenCapabilities,
    defaultTimeoutMs: raw.defaultTimeoutMs,
    reportFileName: raw.reportFileName,
    allowedExitCodes: frozenAllowedExitCodes,
    usesMinSeverity: raw.usesMinSeverity,
    missingReportPolicy: raw.missingReportPolicy,
    ...(raw.emptyExitOnePolicy !== undefined
      ? { emptyExitOnePolicy: raw.emptyExitOnePolicy }
      : {}),
    ...(raw.emptyExitOneMessage !== undefined
      ? { emptyExitOneMessage: raw.emptyExitOneMessage }
      : {}),
    ...(raw.prepare !== undefined ? { prepare: raw.prepare } : {}),
    buildArgs: raw.buildArgs,
    parseReport: raw.parseReport,
  });
}

export function createExternalScannerRegistry(
  definitions: readonly AnyExternalScannerAdapterDefinition[],
): ExternalScannerRegistry {
  if (!Array.isArray(definitions)) {
    throw new Error("External scanner adapter definitions must be an array.");
  }

  const ordered: AnyExternalScannerAdapterDefinition[] = [];
  const byId = new Map<string, AnyExternalScannerAdapterDefinition>();

  for (const raw of definitions) {
    const entry = validateAndFreezeAdapter(raw);
    if (byId.has(entry.id)) {
      throw new Error(`Duplicate external scanner adapter id: "${entry.id}".`);
    }
    byId.set(entry.id, entry);
    ordered.push(entry);
  }

  const frozenEntries = Object.freeze(ordered);
  const frozenIds = Object.freeze(ordered.map((entry) => entry.id));

  return Object.freeze({
    size: frozenEntries.length,
    ids: () => frozenIds,
    list: () => frozenEntries,
    get: (id: string) => byId.get(id),
    has: (id: string) => byId.has(id),
  });
}

// Betterleaks changed both its arguments and its report format in v2.
// Select the pair from the existing probe and never retry with a different CLI.
function prepareBetterleaks(
  _config: Readonly<ExternalScannerConfig>,
  _context: unknown,
  versionOutput: string,
): ExternalScannerPrepareResult<string> {
  const match = /^(?:betterleaks(?:[ \t]+version)?[ \t]+)?v?([012]\.\d+\.\d+(?:-[\w.-]+)?(?:\+[\w.-]+)?)$/i.exec(versionOutput);
  if (!match?.[1]) {
    throw new Error("Unrecognized or unsupported Betterleaks version. Expected major version 0, 1 or 2.");
  }
  return { ok: true, value: match[1] };
}

function createSecretScannerAdapter(tool: "gitleaks" | "betterleaks") {
  return defineExternalScannerAdapter({
    id: tool,
    kind: "external-scanner",
    mode: "sync",
    capabilities: {
      filesystem: "read",
      network: true,
      subprocess: true,
      env: false,
    },
    defaultTimeoutMs: DEFAULT_SECRET_SCANNER_TIMEOUT_MS,
    reportFileName: "report.json",
    allowedExitCodes: [0, 1],
    usesMinSeverity: false,
    missingReportPolicy: "invalid-report",
    emptyExitOnePolicy: "invalid-report",
    emptyExitOneMessage: `${tool} exited with code 1 (leaks detected) but the report contained 0 findings.`,
    prepare: tool === "betterleaks" ? prepareBetterleaks : undefined,
    buildArgs({ config, outPath, targetDir, prepared }) {
      if (prepared?.startsWith("2.")) {
        return ["--output", outPath, ...(config.extraArgs ?? []), targetDir];
      }
      return [
        "detect",
        "--source",
        targetDir,
        "--no-git",
        "--report-format",
        "json",
        "--report-path",
        outPath,
        ...(config.extraArgs ?? []),
      ];
    },
    parseReport(rawReport, { prepared }) {
      return prepared?.startsWith("2.")
        ? parseBetterleaksV2Json(rawReport, prepared)
        : parseGitleaksJson(rawReport, tool);
    },
  });
}

function createSastScannerAdapter(tool: "opengrep" | "semgrep") {
  return defineExternalScannerAdapter({
    id: tool,
    kind: "external-scanner",
    mode: "sync",
    capabilities: {
      filesystem: "read",
      network: true,
      subprocess: true,
      env: false,
    },
    defaultTimeoutMs: DEFAULT_SCANNER_TIMEOUT_MS,
    reportFileName: "sast.json",
    allowedExitCodes: [0, 1],
    usesMinSeverity: true,
    missingReportPolicy: "execution-error-on-nonzero",
    emptyExitOnePolicy: "execution-error",
    emptyExitOneMessage: `${tool} exited with code 1 without any blocking findings.`,
    buildArgs({ config, outPath, targetDir }) {
      return [
        "scan",
        "--json",
        "--output",
        outPath,
        ...(config.extraArgs ?? []),
        targetDir,
      ];
    },
    parseReport(rawReport, context) {
      return parseScannerReport(tool, rawReport, { minSeverity: context.minSeverity });
    },
  });
}

export const gitleaksScannerAdapter = createSecretScannerAdapter("gitleaks");
export const betterleaksScannerAdapter = createSecretScannerAdapter("betterleaks");

export const trivyScannerAdapter = defineExternalScannerAdapter({
  id: "trivy",
  kind: "external-scanner",
  mode: "sync",
  capabilities: {
    filesystem: "read",
    network: true,
    subprocess: true,
    env: false,
  },
  defaultTimeoutMs: DEFAULT_SCANNER_TIMEOUT_MS,
  reportFileName: "trivy.json",
  allowedExitCodes: [0, 1],
  usesMinSeverity: true,
  missingReportPolicy: "execution-error-on-nonzero",
  emptyExitOnePolicy: "execution-error",
  emptyExitOneMessage: "trivy exited with code 1 without any blocking findings.",
  buildArgs({ config, outPath, targetDir }) {
    return [
      "fs",
      "--scanners",
      "vuln,misconfig",
      "--format",
      "json",
      "--output",
      outPath,
      ...(config.extraArgs ?? []),
      targetDir,
    ];
  },
  parseReport(rawReport, context) {
    return parseScannerReport("trivy", rawReport, { minSeverity: context.minSeverity });
  },
});

export const opengrepScannerAdapter = createSastScannerAdapter("opengrep");
export const semgrepScannerAdapter = createSastScannerAdapter("semgrep");

export const nucleiScannerAdapter = defineExternalScannerAdapter({
  id: "nuclei",
  kind: "external-scanner",
  mode: "sync",
  capabilities: {
    filesystem: "none",
    network: true,
    subprocess: true,
    env: true,
  },
  defaultTimeoutMs: DEFAULT_SCANNER_TIMEOUT_MS,
  reportFileName: "nuclei.jsonl",
  allowedExitCodes: [0],
  usesMinSeverity: true,
  missingReportPolicy: "invalid-report",
  prepare(config, context) {
    const required = config.required ?? true;
    const rawUrl =
      config.targetUrl ?? (config.targetUrlEnv ? context.env[config.targetUrlEnv] : undefined);
    const targetUrl = rawUrl?.trim() ? rawUrl.trim() : undefined;
    if (!targetUrl) {
      return {
        ok: false,
        findings: [
          {
            ruleId: "EXT-NUCLEI-NOURL",
            needsConfiguration: true,
            category: "scanner",
            status: required ? "incomplete" : "skipped",
            severity: required ? "high" : "info",
            sourceTool: "nuclei",
            title: required
              ? "Nuclei target staging URL not configured"
              : 'Optional scanner "nuclei" skipped (staging URL not configured)',
            summary: required
              ? `Set "${config.targetUrlEnv ?? "targetUrl"}" to run Nuclei non-destructive checks against staging.`
              : `Staging URL ("${config.targetUrlEnv ?? "targetUrl"}") is not configured for optional Nuclei scanner (skipped, not counted as passed).`,
            evidence: "Missing staging URL for Nuclei adapter.",
          },
        ],
      };
    }
    return { ok: true, value: { targetUrl } };
  },
  buildArgs({ config, prepared, outPath }) {
    return [
      "-u",
      prepared.targetUrl,
      "-jsonl",
      "-o",
      outPath,
      "-rl",
      "10",
      "-etags",
      "dos,fuzz,intrusive",
      ...(config.extraArgs ?? []),
    ];
  },
  parseReport(rawReport, context) {
    return parseScannerReport("nuclei", rawReport, { minSeverity: context.minSeverity });
  },
});

export const BUILTIN_EXTERNAL_SCANNER_ADAPTERS = Object.freeze([
  gitleaksScannerAdapter,
  betterleaksScannerAdapter,
  trivyScannerAdapter,
  opengrepScannerAdapter,
  semgrepScannerAdapter,
  nucleiScannerAdapter,
] as const);

export const BUILTIN_EXTERNAL_SCANNER_REGISTRY: ExternalScannerRegistry =
  createExternalScannerRegistry(BUILTIN_EXTERNAL_SCANNER_ADAPTERS);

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

class ScannerAdapterContractError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScannerAdapterContractError";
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

function buildInvalidReportFinding(tool: string, summary: string): Finding {
  return buildInvalidScannerReportFinding(tool as ExternalScannerTool, summary);
}

export function formatUnregisteredScannerFinding(rawTool: unknown): Finding {
  // A redacted credential can also match the slug grammar. Never derive IDs from raw input.
  const safeTool =
    typeof rawTool === "string" && EXTERNAL_SCANNER_ID_RE.test(rawTool) &&
    redactSecretText(rawTool) === rawTool
      ? rawTool
      : "unknown";
  return {
    ruleId: `EXT-${safeTool.toUpperCase()}-ERR`,
    category: "scanner",
    status: "incomplete",
    severity: "high",
    sourceTool: safeTool,
    title: `Scanner "${safeTool}" adapter is not registered`,
    summary: `No external scanner adapter is registered for "${safeTool}".`,
    evidence: "An unregistered scanner never counts as passing or skipped.",
  };
}

function formatScannerErrorFinding(toolId: string, err: unknown): Finding {
  const upperTool = toolId.toUpperCase();
  if (err instanceof ScannerTimeoutError) {
    return {
      ruleId: `EXT-${upperTool}-TIMEOUT`,
      category: "scanner",
      status: "incomplete",
      severity: "high",
      sourceTool: toolId,
      title: `Scanner "${toolId}" timed out`,
      summary: err.message,
      evidence: "A timed-out scanner execution never counts as passing.",
    };
  }
  if (err instanceof ScannerInvalidReportError) {
    return buildInvalidReportFinding(toolId, err.message);
  }
  return {
    ruleId: `EXT-${upperTool}-ERR`,
    category: "scanner",
    status: "incomplete",
    severity: "high",
    sourceTool: toolId,
    title: `Scanner "${toolId}" execution failed`,
    summary: redactSecretText(err instanceof Error ? err.message : String(err)),
    evidence: "A failed scanner execution never counts as passing.",
  };
}

function probeScannerBinary(
  command: string,
  runCommand: ScannerCommandRunner,
):
  | { available: true; versionOutput: string }
  | { available: false; timedOut: boolean; detail: string } {
  const probe = runCommand(command, ["--version"], {
    encoding: "utf8",
    timeout: PROBE_TIMEOUT_MS,
  });
  if (!probe.error && !probe.signal && probe.status === 0) {
    const stdoutText = (probe.stdout ?? "").trim();
    const stderrText = (probe.stderr ?? "").trim();
    return { available: true, versionOutput: stdoutText || stderrText };
  }
  if (isTimeoutResult(probe)) {
    return {
      available: false,
      timedOut: true,
      detail: `Command "${command} --version" timed out after ${PROBE_TIMEOUT_MS}ms.`,
    };
  }
  return {
    available: false,
    timedOut: false,
    detail: `Command "${command} --version" unavailable on PATH.`,
  };
}

export function isScannerBinaryAvailable(
  tool: ExternalScannerTool,
  deps?: { runCommand?: ScannerCommandRunner },
): boolean {
  const adapter = BUILTIN_EXTERNAL_SCANNER_REGISTRY.get(tool);
  if (!adapter) {
    return false;
  }
  const runCommand = deps?.runCommand ?? defaultScannerCommandRunner;
  return probeScannerBinary(adapter.command ?? adapter.id, runCommand).available;
}

function assertNoProcessErrorOrTimeout(
  toolId: string,
  res: ScannerCommandResult,
  timeoutMs: number,
): void {
  if (isTimeoutResult(res)) {
    throw new ScannerTimeoutError(`Scanner "${toolId}" timed out after ${timeoutMs}ms.`);
  }
  if (res.error) {
    throw new ScannerExecutionError(
      `Scanner "${toolId}" failed to execute: ${redactSecretText(res.error.message)}`,
    );
  }
  if (res.signal) {
    throw new ScannerExecutionError(`Scanner "${toolId}" terminated by signal ${res.signal}.`);
  }
}

function freezeScannerConfig(sc: ExternalScannerConfig): Readonly<ExternalScannerConfig> {
  return Object.freeze({
    ...sc,
    ...(sc.extraArgs !== undefined
      ? { extraArgs: Object.freeze([...sc.extraArgs]) as unknown as string[] }
      : {}),
  });
}

function buildPrepareContext(
  capabilities: ExternalScannerCapabilities,
  targetDir: string,
  env?: Record<string, string | undefined>,
): Readonly<{
  targetDir?: string;
  env?: Readonly<Record<string, string | undefined>>;
}> {
  const context: {
    targetDir?: string;
    env?: Readonly<Record<string, string | undefined>>;
  } = {};
  if (capabilities.filesystem === "read") {
    context.targetDir = targetDir;
  }
  if (capabilities.env) {
    context.env = Object.freeze({ ...(env ?? process.env) });
  }
  return Object.freeze(context);
}

function buildArgsContext(
  capabilities: ExternalScannerCapabilities,
  config: Readonly<ExternalScannerConfig>,
  prepared: unknown,
  outPath: string,
  targetDir: string,
): Readonly<{
  config: Readonly<ExternalScannerConfig>;
  prepared: unknown;
  outPath: string;
  targetDir?: string;
}> {
  const context: {
    config: Readonly<ExternalScannerConfig>;
    prepared: unknown;
    outPath: string;
    targetDir?: string;
  } = {
    config,
    prepared,
    outPath,
  };
  if (capabilities.filesystem === "read") {
    context.targetDir = targetDir;
  }
  return Object.freeze(context);
}

function readReportOutput(
  adapter: AnyExternalScannerAdapterDefinition,
  res: ScannerCommandResult,
  outPath: string,
): string {
  const toolId = adapter.id;
  if (!existsSync(outPath)) {
    if (adapter.missingReportPolicy === "execution-error-on-nonzero") {
      if (res.status !== 0) {
        throw new ScannerExecutionError(
          formatExecutionDetail(res.stderr, `${toolId} exited with code ${res.status}`),
        );
      }
      throw new ScannerInvalidReportError(
        `Scanner "${toolId}" exited with code 0 but did not produce the expected report file.`,
      );
    }
    throw new ScannerInvalidReportError(
      `Scanner "${toolId}" did not produce the expected report file.`,
    );
  }
  return readFileSync(outPath, "utf8");
}

function buildInvalidDbAgeOptionFinding(
  toolId: string,
  required: boolean,
  reason: "path-traversal-rejected" | "invalid-metadata-json",
  diagnostic: string,
): Finding {
  const policy = getDefaultScannerDatabasePolicy(toolId);
  const evaluation: ScannerDatabaseAgeEvaluation = Object.freeze({
    tool: toolId,
    artifact: policy?.artifact ?? `${toolId}-database`,
    status: "invalid",
    reason,
    enforceMaxAge: true,
    blocking: true,
    decision: "block",
    source: "metadata-json",
    updatedAt: null,
    evaluatedAt: null,
    ageMs: null,
    maxAgeMs: policy?.defaultMaxAgeMs ?? null,
    futureSkewMs: null,
    diagnostic,
  });
  return formatDatabaseAgeFinding(evaluation, { required });
}

function checkScannerDbAgeGate(
  targetDir: string,
  toolId: string,
  required: boolean,
  deps: ExternalScannerDeps | undefined,
): Finding | null {
  const scannerDbAge = deps?.scannerDbAge;
  if (scannerDbAge === undefined) {
    return null;
  }
  if (!scannerDbAge || typeof scannerDbAge !== "object" || Array.isArray(scannerDbAge)) {
    return buildInvalidDbAgeOptionFinding(
      toolId,
      required,
      "invalid-metadata-json",
      `Scanner "${toolId}" database age configuration map must be a plain object.`,
    );
  }
  if (!Object.prototype.hasOwnProperty.call(scannerDbAge, toolId)) {
    return null;
  }
  const entry = (scannerDbAge as Record<string, unknown>)[toolId];
  if (entry === undefined) {
    return null;
  }
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
    return buildInvalidDbAgeOptionFinding(
      toolId,
      required,
      "invalid-metadata-json",
      `Scanner "${toolId}" database age entry must be an object with a relative metadataPath.`,
    );
  }

  const record = entry as Record<string, unknown>;
  const rawMetadataPath = record.metadataPath;
  const safePath = validateSafeRelativePath(rawMetadataPath as string);
  if (!safePath.ok || safePath.value === ".") {
    return buildInvalidDbAgeOptionFinding(
      toolId,
      required,
      "path-traversal-rejected",
      `Scanner "${toolId}" database metadataPath must be a safe file path relative to targetDir.`,
    );
  }

  const nowValue = deps?.now !== undefined ? deps.now : Date.now();
  const evaluation = inspectLocalDatabaseFileAge(safePath.value, {
    tool: toolId,
    baseDir: targetDir,
    mode: "json-metadata",
    rejectSymlinks: true,
    enforceMaxAge: true,
    maxAgeMs: record.maxAgeMs as number | undefined,
    now: nowValue,
  });

  if (evaluation.status !== "fresh") {
    return formatDatabaseAgeFinding(evaluation, {
      required,
      file: safePath.value,
    });
  }

  return null;
}

/**
 * Executes configured external OSS scanner adapters from an internal typed registry,
 * preserving the caller's exact configured order and strict fail-safe semantics:
 * - Missing optional binary (or unsatisfied optional prepare check) -> "skipped" (never "pass").
 * - Missing required binary (or unsatisfied required prepare check) -> "incomplete".
 * - Unregistered scanner IDs -> "incomplete" (never "pass" or "skipped").
 * - When caller supplies scannerDbAge for a tool, stale/unknown/invalid JSON metadata
 *   relative to targetDir returns "incomplete" without running the version probe or scanner.
 *   Fresh metadata authorizes execution without counting as a passing check on its own.
 * - Timeouts, signals, non-allowed exit codes, missing report files, or malformed reports -> "incomplete".
 * - Partial reports preserve valid findings and emit explicit `EXT-<TOOL>-PARTIAL-REPORT` ("incomplete") diagnostics.
 * - Only a clean run with a valid, complete parsed report and zero blocking findings emits "pass".
 */
export function executeExternalScanners(
  targetDir: string,
  scanners: ExternalScannerConfig[],
  deps?: ExternalScannerDeps,
  registry: ExternalScannerRegistry = BUILTIN_EXTERNAL_SCANNER_REGISTRY,
): Finding[] {
  const runCommand = deps?.runCommand ?? defaultScannerCommandRunner;
  const findings: Finding[] = [];

  for (const sc of scanners) {
    const adapter = registry.get(sc.tool);
    if (!adapter) {
      findings.push(formatUnregisteredScannerFinding(sc.tool));
      continue;
    }

    const frozenConfig = freezeScannerConfig(sc);
    const minSeverity = frozenConfig.minSeverity ?? "high";
    const required = frozenConfig.required ?? true;
    const toolId = adapter.id;
    const command = adapter.command ?? adapter.id;
    const upperTool = toolId.toUpperCase();

    const dbAgeFailure = checkScannerDbAgeGate(targetDir, toolId, required, deps);
    if (dbAgeFailure) {
      findings.push(dbAgeFailure);
      continue;
    }

    const probe = probeScannerBinary(command, runCommand);
    if (!probe.available) {
      if (probe.timedOut) {
        findings.push({
          ruleId: `EXT-${upperTool}-TIMEOUT`,
          category: "scanner",
          status: "incomplete",
          severity: "high",
          sourceTool: toolId,
          title: `Scanner "${toolId}" availability check timed out`,
          summary: probe.detail,
          evidence: "A timed-out scanner check never counts as passing or skipped.",
        });
      } else {
        findings.push({
          ruleId: `EXT-${upperTool}-MISSING`,
          category: "scanner",
          status: required ? "incomplete" : "skipped",
          severity: required ? "high" : "info",
          sourceTool: toolId,
          title: required
            ? `Required scanner "${toolId}" is not installed`
            : `Optional scanner "${toolId}" skipped (not installed)`,
          summary: required
            ? `Scanner "${toolId}" is configured as required in luregate.config.json, so the check cannot pass without it.`
            : `Scanner "${toolId}" is not available on PATH and is marked optional (skipped, not counted as passed).`,
          evidence: probe.detail,
          assistantPrompt: required
            ? `Install "${toolId}" in your local environment / CI runner, or set "required": false in luregate.config.json if optional.`
            : undefined,
        });
      }
      continue;
    }

    let prepared: unknown = undefined;
    if (adapter.prepare) {
      const prepareContext = buildPrepareContext(adapter.capabilities, targetDir, deps?.env);
      let prepareResult: ExternalScannerPrepareResult<unknown>;
      try {
        prepareResult = adapter.prepare(frozenConfig, prepareContext, probe.versionOutput);
      } catch (err) {
        findings.push(formatScannerErrorFinding(toolId, err));
        continue;
      }
      if (isThenable(prepareResult)) {
        throw new ScannerAdapterContractError(
          `External scanner adapter "${toolId}" prepare() returned a Promise; scanner adapters must be synchronous.`,
        );
      }
      if (
        !prepareResult ||
        typeof prepareResult !== "object" ||
        typeof prepareResult.ok !== "boolean"
      ) {
        throw new ScannerAdapterContractError(
          `External scanner adapter "${toolId}" prepare() must return { ok: true, value } or { ok: false, findings }.`,
        );
      }
      if (!prepareResult.ok) {
        if (!Array.isArray(prepareResult.findings) || prepareResult.findings.length === 0) {
          throw new ScannerAdapterContractError(
            `External scanner adapter "${toolId}" prepare() failure must return a non-empty findings array.`,
          );
        }
        findings.push(...prepareResult.findings);
        continue;
      }
      prepared = prepareResult.value;
    }

    const tmp = mkdtempSync(join(tmpdir(), `luregate-${toolId}-`));
    try {
      const timeoutMs = frozenConfig.timeoutMs ?? adapter.defaultTimeoutMs;
      const outPath = join(tmp, adapter.reportFileName);
      const argsContext = buildArgsContext(
        adapter.capabilities,
        frozenConfig,
        prepared,
        outPath,
        targetDir,
      );
      const args = adapter.buildArgs(argsContext);
      if (isThenable(args)) {
        throw new ScannerAdapterContractError(
          `External scanner adapter "${toolId}" buildArgs() returned a Promise; scanner adapters must be synchronous.`,
        );
      }
      if (!Array.isArray(args) || !args.every((arg) => typeof arg === "string")) {
        throw new ScannerAdapterContractError(
          `External scanner adapter "${toolId}" buildArgs() must return an array of strings.`,
        );
      }

      const res = runCommand(command, [...args], { encoding: "utf8", timeout: timeoutMs });
      assertNoProcessErrorOrTimeout(toolId, res, timeoutMs);
      if (res.status === null || !adapter.allowedExitCodes.includes(res.status)) {
        throw new ScannerExecutionError(
          formatExecutionDetail(res.stderr, `${toolId} exited with code ${res.status}`),
        );
      }

      const rawReport = readReportOutput(adapter, res, outPath);
      const parseContext: Readonly<ExternalScannerParseContext<unknown>> = Object.freeze(
        adapter.usesMinSeverity ? { minSeverity, prepared } : { prepared },
      );
      const parsed = adapter.parseReport(rawReport, parseContext);
      if (isThenable(parsed)) {
        throw new ScannerAdapterContractError(
          `External scanner adapter "${toolId}" parseReport() returned a Promise; scanner adapters must be synchronous.`,
        );
      }
      if (!Array.isArray(parsed)) {
        throw new ScannerAdapterContractError(
          `External scanner adapter "${toolId}" parseReport() must return an array of findings.`,
        );
      }

      if (res.status === 1 && parsed.length === 0 && adapter.emptyExitOnePolicy) {
        if (adapter.emptyExitOnePolicy === "invalid-report") {
          throw new ScannerInvalidReportError(
            adapter.emptyExitOneMessage ??
              `${toolId} exited with code 1 but the report contained 0 findings.`,
          );
        }
        throw new ScannerExecutionError(
          formatExecutionDetail(
            res.stderr,
            adapter.emptyExitOneMessage ??
              `${toolId} exited with code 1 without any blocking findings.`,
          ),
        );
      }

      if (parsed.length === 0) {
        findings.push({
          ruleId: `EXT-${upperTool}-OK`,
          category: "scanner",
          status: "pass",
          severity: "info",
          sourceTool: toolId,
          title: `${toolId}: no blocking findings`,
          summary: `External scanner "${toolId}" completed with 0 findings at or above "${minSeverity}".`,
          evidence: `Executed "${toolId}" against target and verified its report output.`,
        });
      } else {
        findings.push(...parsed);
      }
    } catch (err) {
      if (err instanceof ScannerAdapterContractError) {
        throw err;
      }
      findings.push(formatScannerErrorFinding(toolId, err));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  return findings;
}

/**
 * Runs configured external OSS scanners using the built-in internal external scanner registry.
 * Public API wrapper preserving the existing signature and strict fail-safe semantics.
 */
export function runExternalScanners(
  targetDir: string,
  scanners: ExternalScannerConfig[],
  deps?: ExternalScannerDeps,
): Finding[] {
  return executeExternalScanners(targetDir, scanners, deps, BUILTIN_EXTERNAL_SCANNER_REGISTRY);
}
