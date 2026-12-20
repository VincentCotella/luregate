import { resolve } from "node:path";
import { loadConfig } from "../config.js";
import { redactSecretText } from "../config-redact.js";
import { buildReport, DEFAULT_COVERAGE_LIMITS } from "../report.js";
import type { CheckReport, ExternalScannerConfig, Finding, LuregateConfig } from "../types.js";
import { runApiAuthChecks, type FetchLike } from "./api-auth.js";
import { runRlsChecks } from "./rls.js";
import {
  BUILTIN_EXTERNAL_SCANNER_REGISTRY,
  executeExternalScanners,
  type ExternalScannerRegistry,
  type ScannerCommandRunner,
} from "./scanners.js";
import { runSecretChecks } from "./secrets.js";

const NATIVE_CHECK_ID_RE = /^[a-z][a-z0-9-]*$/;
const EXTERNAL_SCANNER_ID_RE = /^[a-z][a-z0-9-]*$/;
const OFFLINE_COVERAGE_LIMIT =
  "Caller-enforced offline mode was active: network access, api-auth checks, external scanner binary probes, external scanner subprocesses, and protected environment variable reads were disabled.";

export type NativeCheckMode = "sync" | "async";

export interface NativeCheckCapabilities {
  readonly filesystem: "none" | "read";
  readonly network: boolean;
  readonly subprocess: false;
  readonly env: boolean;
}

export interface SyncNativeCheckCapabilities extends NativeCheckCapabilities {
  readonly network: false;
  readonly subprocess: false;
  readonly env: false;
}

export type ContextForCapabilities<C extends NativeCheckCapabilities> = Readonly<
  (C["filesystem"] extends "read" ? { readonly targetDir: string } : Record<never, never>) &
  (C["network"] extends true ? { readonly fetchFn: FetchLike } : Record<never, never>) &
  (C["env"] extends true ? { readonly env: Readonly<Record<string, string | undefined>> } : Record<never, never>)
>;

export interface SyncNativeCheckDefinition<
  TSelection = unknown,
  TCaps extends SyncNativeCheckCapabilities = SyncNativeCheckCapabilities,
> {
  readonly id: string;
  readonly mode: "sync";
  readonly capabilities: TCaps;
  select(config: Readonly<LuregateConfig>): TSelection | null;
  run(selection: TSelection, context: ContextForCapabilities<TCaps>): Finding[];
}

export interface AsyncNativeCheckDefinition<
  TSelection = unknown,
  TCaps extends NativeCheckCapabilities = NativeCheckCapabilities,
> {
  readonly id: string;
  readonly mode: "async";
  readonly capabilities: TCaps;
  select(config: Readonly<LuregateConfig>): TSelection | null;
  run(selection: TSelection, context: ContextForCapabilities<TCaps>): Promise<Finding[]>;
}

// Type-erased collection element for heterogeneous registries.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type AnyNativeCheckDefinition =
  | SyncNativeCheckDefinition<any, any>
  | AsyncNativeCheckDefinition<any, any>;

export interface NativeCheckRegistry {
  readonly size: number;
  ids(): readonly string[];
  list(): readonly AnyNativeCheckDefinition[];
  get(id: string): AnyNativeCheckDefinition | undefined;
  has(id: string): boolean;
}

export interface CheckExecutionOptions {
  targetDir: string;
  configPath?: string;
  env?: Record<string, string | undefined>;
  fetchFn?: FetchLike;
  scannerCommandRunner?: ScannerCommandRunner;
  /**
   * Caller-enforced offline boundary. When true, project configuration cannot
   * enable network access, api-auth checks, binary probes, external scanner
   * subprocesses, or reading/forwarding of ambient or injected environment variables.
   */
  offline?: boolean;
}

interface ScopedContextBag {
  targetDir?: string;
  fetchFn?: FetchLike;
  env?: Readonly<Record<string, string | undefined>>;
}

interface SelectedAsyncCheck {
  entry: AsyncNativeCheckDefinition<unknown, NativeCheckCapabilities>;
  selection: unknown;
}

export function defineSyncNativeCheck<
  TSelection,
  const TCaps extends SyncNativeCheckCapabilities,
>(
  definition: SyncNativeCheckDefinition<TSelection, TCaps>,
): SyncNativeCheckDefinition<TSelection, TCaps> {
  return definition;
}

export function defineAsyncNativeCheck<
  TSelection,
  const TCaps extends NativeCheckCapabilities,
>(
  definition: AsyncNativeCheckDefinition<TSelection, TCaps>,
): AsyncNativeCheckDefinition<TSelection, TCaps> {
  return definition;
}

function validateAndFreezeEntry(raw: AnyNativeCheckDefinition): AnyNativeCheckDefinition {
  if (!raw || typeof raw !== "object") {
    throw new Error("Native check definition must be an object.");
  }
  const id = raw.id;
  if (typeof id !== "string" || !NATIVE_CHECK_ID_RE.test(id)) {
    throw new Error(
      `Invalid native check id "${String(id)}": expected lowercase alphanumeric slug matching ${NATIVE_CHECK_ID_RE.source}.`,
    );
  }
  if (raw.mode !== "sync" && raw.mode !== "async") {
    throw new Error(`Invalid mode for native check "${id}": expected "sync" or "async".`);
  }
  if (!raw.capabilities || typeof raw.capabilities !== "object") {
    throw new Error(`Missing capabilities for native check "${id}".`);
  }

  const { filesystem, network, subprocess, env } = raw.capabilities as Record<string, unknown>;
  if (filesystem !== "none" && filesystem !== "read") {
    throw new Error(
      `Invalid filesystem capability for native check "${id}": expected "none" or "read".`,
    );
  }
  if (typeof network !== "boolean") {
    throw new Error(`Invalid network capability for native check "${id}": expected boolean.`);
  }
  if (subprocess !== false) {
    throw new Error(
      `Native check "${id}" cannot declare subprocess capability; external tools must use runExternalScanners.`,
    );
  }
  if (typeof env !== "boolean") {
    throw new Error(`Invalid env capability for native check "${id}": expected boolean.`);
  }
  if (raw.mode === "sync" && network) {
    throw new Error(`Synchronous native check "${id}" cannot declare network capability.`);
  }
  if (raw.mode === "sync" && env) {
    throw new Error(`Synchronous native check "${id}" cannot declare env capability.`);
  }
  if (typeof raw.select !== "function") {
    throw new Error(`Native check "${id}" must provide a select(config) function.`);
  }
  if (typeof raw.run !== "function") {
    throw new Error(`Native check "${id}" must provide a run(selection, context) function.`);
  }

  const frozenCapabilities = Object.freeze({
    filesystem,
    network,
    subprocess: false as const,
    env,
  });

  if (raw.mode === "sync") {
    return Object.freeze({
      id,
      mode: "sync" as const,
      capabilities: frozenCapabilities as SyncNativeCheckCapabilities,
      select: raw.select,
      run: raw.run,
    });
  }

  return Object.freeze({
    id,
    mode: "async" as const,
    capabilities: frozenCapabilities,
    select: raw.select,
    run: raw.run,
  });
}

export function createNativeCheckRegistry(
  definitions: readonly AnyNativeCheckDefinition[],
): NativeCheckRegistry {
  if (!Array.isArray(definitions)) {
    throw new Error("Native check definitions must be an array.");
  }

  const ordered: AnyNativeCheckDefinition[] = [];
  const byId = new Map<string, AnyNativeCheckDefinition>();

  for (const raw of definitions) {
    const entry = validateAndFreezeEntry(raw);
    if (byId.has(entry.id)) {
      throw new Error(`Duplicate native check id: "${entry.id}".`);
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

export const rlsNativeCheck = defineSyncNativeCheck({
  id: "rls",
  mode: "sync",
  capabilities: {
    filesystem: "read",
    network: false,
    subprocess: false,
    env: false,
  },
  select(config) {
    if (config.privateTables && config.privateTables.length > 0 && config.migrationsDir) {
      return {
        migrationsDir: config.migrationsDir,
        privateTables: config.privateTables,
      };
    }
    return null;
  },
  run(selection, context) {
    return runRlsChecks(context.targetDir, selection.migrationsDir, selection.privateTables);
  },
});

export const secretsNativeCheck = defineSyncNativeCheck({
  id: "secrets",
  mode: "sync",
  capabilities: {
    filesystem: "read",
    network: false,
    subprocess: false,
    env: false,
  },
  select(config) {
    const enabled = config.secrets?.enabled ?? true;
    if (!enabled) {
      return null;
    }
    return {
      scanPaths: config.secrets?.scanPaths ?? config.scanPaths,
      ignorePaths: config.secrets?.ignorePaths ?? config.ignorePaths,
    };
  },
  run(selection, context) {
    return runSecretChecks(context.targetDir, selection.scanPaths, selection.ignorePaths);
  },
});

export const apiAuthNativeCheck = defineAsyncNativeCheck({
  id: "api-auth",
  mode: "async",
  capabilities: {
    filesystem: "none",
    network: true,
    subprocess: false,
    env: true,
  },
  select(config) {
    return config.apiAuth ?? null;
  },
  run(selection, context) {
    return runApiAuthChecks(selection, {
      env: context.env,
      fetchFn: context.fetchFn,
    });
  },
});

export const BUILTIN_NATIVE_CHECKS = Object.freeze([
  rlsNativeCheck,
  secretsNativeCheck,
  apiAuthNativeCheck,
] as const);

export const BUILTIN_NATIVE_CHECK_REGISTRY: NativeCheckRegistry =
  createNativeCheckRegistry(BUILTIN_NATIVE_CHECKS);

function buildScopedContext(
  capabilities: NativeCheckCapabilities,
  targetDir: string,
  options?: CheckExecutionOptions,
): Readonly<ScopedContextBag> {
  const context: ScopedContextBag = {};
  if (capabilities.filesystem === "read") {
    context.targetDir = targetDir;
  }
  if (options?.offline === true && (capabilities.network || capabilities.env)) {
    throw new Error(
      "Cannot expose network or environment capabilities while offline mode is enforced.",
    );
  }
  if (capabilities.network) {
    context.fetchFn = options?.fetchFn ?? globalThis.fetch;
  }
  if (capabilities.env) {
    context.env = Object.freeze({ ...(options?.env ?? process.env) });
  }
  return Object.freeze(context);
}

function isBlockedInOfflineMode(entry: AnyNativeCheckDefinition): boolean {
  return entry.capabilities.network || entry.capabilities.env;
}

function getSafeUnregisteredScannerTool(rawTool: unknown): string {
  // A redacted credential can also match the slug grammar. Never derive IDs from raw input.
  return typeof rawTool === "string" &&
    EXTERNAL_SCANNER_ID_RE.test(rawTool) &&
    redactSecretText(rawTool) === rawTool
    ? rawTool
    : "unknown";
}

function buildOfflineBlockedNativeFinding(entry: AnyNativeCheckDefinition): Finding {
  if (entry.id === "api-auth") {
    return {
      ruleId: "AUTH-00",
      category: "api-auth",
      status: "incomplete",
      severity: "high",
      sourceTool: "luregate-api-auth",
      title: "HTTP status checks blocked in offline mode",
      summary:
        "Configured apiAuth probes were not executed because the caller enforced offline mode; no URLs, tokens, or environment variables were read or sent.",
      evidence:
        "Blocked by caller-enforced offline mode (no network request or environment read performed).",
      assistantPrompt:
        "Run luregate check without --offline from a trusted runner with staging credentials to execute apiAuth probes, or remove apiAuth if this check must remain strictly offline.",
    };
  }

  const disallowed = [
    ...(entry.capabilities.network ? ["network"] : []),
    ...(entry.capabilities.env ? ["env"] : []),
  ].join(", ");

  return {
    ruleId: "CFG-OFFLINE",
    category: "config",
    status: "incomplete",
    severity: "high",
    sourceTool: entry.id,
    title: `Check "${entry.id}" blocked in offline mode`,
    summary: `Native check "${entry.id}" requires disallowed capabilities (${disallowed}) and was blocked by caller-enforced offline mode.`,
    evidence:
      "Blocked by caller-enforced offline mode (no network request or environment read performed).",
    assistantPrompt: `Run without offline mode from a trusted runner to execute "${entry.id}".`,
  };
}

function buildOfflineBlockedScannerFinding(
  sc: ExternalScannerConfig,
  scannerRegistry: ExternalScannerRegistry,
): Finding {
  const adapter = scannerRegistry.get(sc.tool);
  if (!adapter) {
    const safeTool = getSafeUnregisteredScannerTool(sc.tool);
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

  const toolId = adapter.id;
  const upperTool = toolId.toUpperCase();
  const required = sc.required !== false;

  if (required) {
    return {
      ruleId: `EXT-${upperTool}-OFFLINE`,
      category: "scanner",
      status: "incomplete",
      severity: "high",
      sourceTool: toolId,
      title: `Required scanner "${toolId}" blocked in offline mode`,
      summary: `Scanner "${toolId}" was not probed or executed because the caller enforced offline mode.`,
      evidence:
        "Blocked by caller-enforced offline mode (no binary probe, subprocess, or environment read performed).",
      assistantPrompt: `Run luregate check without --offline from a trusted runner if "${toolId}" is required, or mark it optional ("required": false) only if skipping it in offline runs is acceptable.`,
    };
  }

  return {
    ruleId: `EXT-${upperTool}-OFFLINE`,
    category: "scanner",
    status: "skipped",
    severity: "info",
    sourceTool: toolId,
    title: `Optional scanner "${toolId}" skipped in offline mode`,
    summary: `Optional scanner "${toolId}" was not probed or executed because the caller enforced offline mode (skipped, not counted as passed).`,
    evidence:
      "Blocked by caller-enforced offline mode (no binary probe, subprocess, or environment read performed).",
    assistantPrompt: `Keep offline mode enabled to skip optional scanner "${toolId}", or run without --offline from a trusted runner to execute it.`,
  };
}

function buildCoverageLimits(offline: boolean): string[] | undefined {
  return offline ? [...DEFAULT_COVERAGE_LIMITS, OFFLINE_COVERAGE_LIMIT] : undefined;
}

function isThenable(value: unknown): boolean {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

function buildInvalidConfigReport(
  targetDir: string,
  configPath: string,
  error?: string,
): CheckReport {
  const configFinding: Finding = {
    ruleId: "CFG-01",
    needsConfiguration: true,
    category: "config",
    status: "incomplete",
    severity: "high",
    title: "Missing or invalid Luregate configuration",
    summary: error ?? "Unable to load luregate.config.json.",
    evidence: `Expected path: ${configPath}`,
    assistantPrompt:
      "Create a luregate.config.json at the repository root declaring projectName and the modules you want (secrets, privateTables for Supabase RLS, apiAuth for any HTTP backend, or scanners like trivy/gitleaks/opengrep/nuclei), then re-run luregate check.",
  };
  return buildReport({
    targetDir,
    projectName: "unconfigured-project",
    findings: [configFinding],
  });
}

function runSyncNativePhase(
  registry: NativeCheckRegistry,
  targetDir: string,
  config: LuregateConfig,
): { findings: Finding[]; selectedAsync: SelectedAsyncCheck[] } {
  const readonlyConfig = Object.freeze({ ...config });
  const findings: Finding[] = [];
  const selectedAsync: SelectedAsyncCheck[] = [];

  for (const entry of registry.list()) {
    const selection = entry.select(readonlyConfig);
    if (selection === null || selection === undefined) {
      continue;
    }

    if (entry.mode === "async") {
      selectedAsync.push({ entry, selection });
      continue;
    }

    const context = buildScopedContext(entry.capabilities, targetDir);
    const result = entry.run(selection, context);
    if (isThenable(result)) {
      throw new Error(
        `Synchronous native check "${entry.id}" returned a Promise; register async checks with mode: "async".`,
      );
    }
    if (!Array.isArray(result)) {
      throw new Error(`Native check "${entry.id}" must return an array of findings.`);
    }
    findings.push(...result);
  }

  return { findings, selectedAsync };
}

function assertDisjointRegistries(
  nativeRegistry: NativeCheckRegistry,
  scannerRegistry: ExternalScannerRegistry,
): void {
  for (const id of scannerRegistry.ids()) {
    if (nativeRegistry.has(id)) {
      throw new Error(
        `Duplicate check id "${id}" across native and external scanner registries.`,
      );
    }
  }
}

function runExternalPhase(
  targetDir: string,
  config: LuregateConfig,
  options: CheckExecutionOptions,
  scannerRegistry: ExternalScannerRegistry,
): Finding[] {
  if (!config.scanners || config.scanners.length === 0) {
    return [];
  }
  if (options.offline === true) {
    return config.scanners.map((sc) =>
      buildOfflineBlockedScannerFinding(sc, scannerRegistry),
    );
  }
  return executeExternalScanners(
    targetDir,
    config.scanners,
    {
      runCommand: options.scannerCommandRunner,
      env: options.env,
    },
    scannerRegistry,
  );
}

function ensureExecutedChecks(
  findings: Finding[],
  context: { unrunAsyncCheckIds: readonly string[] },
): Finding[] {
  const hasUnrunAsync = context.unrunAsyncCheckIds.length > 0;
  const onlyApiAuthUnrun =
    context.unrunAsyncCheckIds.length === 1 && context.unrunAsyncCheckIds[0] === "api-auth";

  if (findings.length === 0) {
    return [
      {
        ruleId: "CFG-02",
        category: "config",
        status: "incomplete",
        severity: "high",
        title: "No checks were executed (empty check plan)",
        summary: onlyApiAuthUnrun
          ? "No offline checks were enabled in luregate.config.json; apiAuth routes require the async runner (runChecksAsync)."
          : hasUnrunAsync
            ? `No offline checks were enabled in luregate.config.json; async check(s) (${context.unrunAsyncCheckIds.join(", ")}) require the async runner (runChecksAsync).`
            : "No checks were enabled in luregate.config.json. An empty execution plan cannot produce a passing verdict.",
        evidence: "0 checks executed in this run.",
        assistantPrompt:
          "Enable at least one check module (secrets.enabled: true, privateTables with migrationsDir, apiAuth routes, or scanners) in luregate.config.json and re-run luregate check.",
      },
    ];
  }

  if (findings.every((f) => f.status === "skipped")) {
    return [
      ...findings,
      {
        ruleId: "CFG-02",
        category: "config",
        status: "incomplete",
        severity: "high",
        title: "No checks were executed (all checks skipped)",
        summary: onlyApiAuthUnrun
          ? `All ${findings.length} offline check(s) were skipped; apiAuth routes require the async runner (runChecksAsync).`
          : hasUnrunAsync
            ? `All ${findings.length} offline check(s) were skipped; async check(s) (${context.unrunAsyncCheckIds.join(", ")}) require the async runner (runChecksAsync).`
            : `All ${findings.length} configured check(s) were skipped. A run with zero executed checks cannot pass.`,
        evidence: `${findings.length} skipped, 0 executed.`,
        assistantPrompt:
          "Install at least one configured scanner or enable built-in checks (such as secrets.enabled: true) so the gate executes at least one verified check.",
      },
    ];
  }

  if (hasUnrunAsync) {
    return [
      ...findings,
      onlyApiAuthUnrun
        ? {
            ruleId: "CFG-02",
            category: "config",
            status: "incomplete",
            severity: "high",
            title: "Configured HTTP checks were not executed",
            summary: "The synchronous runner cannot execute apiAuth routes.",
            evidence: "No HTTP checks executed.",
            assistantPrompt: "Use runChecksAsync to run all configured checks.",
          }
        : {
            ruleId: "CFG-02",
            category: "config",
            status: "incomplete",
            severity: "high",
            title: "Configured async checks were not executed",
            summary: `The synchronous runner cannot execute async check(s): ${context.unrunAsyncCheckIds.join(", ")}.`,
            evidence: `Unrun async check(s): ${context.unrunAsyncCheckIds.join(", ")}.`,
            assistantPrompt: "Use runChecksAsync to run all configured checks.",
          },
    ];
  }

  return findings;
}

export function executeChecks(
  options: CheckExecutionOptions,
  registry: NativeCheckRegistry = BUILTIN_NATIVE_CHECK_REGISTRY,
  scannerRegistry: ExternalScannerRegistry = BUILTIN_EXTERNAL_SCANNER_REGISTRY,
): CheckReport {
  assertDisjointRegistries(registry, scannerRegistry);
  const offline = options.offline === true;
  const targetDir = resolve(options.targetDir);
  const loaded = loadConfig(targetDir, options.configPath);

  if (!loaded.config) {
    return buildInvalidConfigReport(targetDir, loaded.configPath, loaded.error);
  }

  const { findings: syncFindings, selectedAsync } = runSyncNativePhase(
    registry,
    targetDir,
    loaded.config,
  );
  const externalFindings = runExternalPhase(targetDir, loaded.config, options, scannerRegistry);
  const blockedAsyncFindings: Finding[] = [];
  const unrunAsyncCheckIds: string[] = [];

  for (const { entry } of selectedAsync) {
    if (offline && isBlockedInOfflineMode(entry)) {
      blockedAsyncFindings.push(buildOfflineBlockedNativeFinding(entry));
    } else {
      unrunAsyncCheckIds.push(entry.id);
    }
  }

  const findings = ensureExecutedChecks(
    [...syncFindings, ...externalFindings, ...blockedAsyncFindings],
    { unrunAsyncCheckIds },
  );

  return buildReport({
    targetDir,
    projectName: loaded.config.projectName,
    config: loaded.config,
    findings,
    coverageLimits: buildCoverageLimits(offline),
  });
}

export async function executeChecksAsync(
  options: CheckExecutionOptions,
  registry: NativeCheckRegistry = BUILTIN_NATIVE_CHECK_REGISTRY,
  scannerRegistry: ExternalScannerRegistry = BUILTIN_EXTERNAL_SCANNER_REGISTRY,
): Promise<CheckReport> {
  assertDisjointRegistries(registry, scannerRegistry);
  const offline = options.offline === true;
  const targetDir = resolve(options.targetDir);
  const loaded = loadConfig(targetDir, options.configPath);

  if (!loaded.config) {
    return buildInvalidConfigReport(targetDir, loaded.configPath, loaded.error);
  }

  const { findings: syncFindings, selectedAsync } = runSyncNativePhase(
    registry,
    targetDir,
    loaded.config,
  );
  const externalFindings = runExternalPhase(targetDir, loaded.config, options, scannerRegistry);
  const asyncFindings: Finding[] = [];

  for (const { entry, selection } of selectedAsync) {
    if (offline && isBlockedInOfflineMode(entry)) {
      asyncFindings.push(buildOfflineBlockedNativeFinding(entry));
      continue;
    }
    const context = buildScopedContext(entry.capabilities, targetDir, options);
    const result = await entry.run(selection, context);
    if (!Array.isArray(result)) {
      throw new Error(`Native check "${entry.id}" must return an array of findings.`);
    }
    asyncFindings.push(...result);
  }

  const findings = ensureExecutedChecks(
    [...syncFindings, ...externalFindings, ...asyncFindings],
    { unrunAsyncCheckIds: [] },
  );

  return buildReport({
    targetDir,
    projectName: loaded.config.projectName,
    config: loaded.config,
    findings,
    coverageLimits: buildCoverageLimits(offline),
  });
}
