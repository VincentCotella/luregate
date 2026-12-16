import {
  compareCodePoint,
  CONFIG_COMMAND_GUARANTEES,
  inspectUrlSafety,
  normalizeWorkspaceRoot,
  redactSecretText,
} from "./config-redact.js";
import { MODULE_METADATA, PROGRESSIVE_MODULE_IDS } from "./config-schema.js";
import { validateConfigFile, validateConfigObject } from "./config-validate.js";
import type {
  AnyLuregateConfig,
  ApiAuthModuleConfig,
  ConfigDiagnostic,
  ConfigExplainResult,
  ConfigLayerSource,
  DecoySelfTestModuleConfig,
  ExplainedLayerValue,
  ExplainedModule,
  ExplainedRoot,
  ExplainedSetting,
  LuregateConfig,
  LuregateDecoyBlockConfig,
  NucleiModuleConfig,
  ProgressiveLuregateConfig,
  ProgressiveModuleId,
  ProgressiveModulesConfig,
  ProgressiveProfileConfig,
  RlsModuleConfig,
  SecretScannerModuleConfig,
  SecretsModuleConfig,
  SeverityScannerModuleConfig,
} from "./types.js";

export interface ExplainConfigOptions {
  targetDir: string;
  configPath?: string;
  root?: string;
  profile?: string;
}

const PRECEDENCE_ORDER: ["defaults", "project", "root", "profile"] = [
  "defaults",
  "project",
  "root",
  "profile",
];

type ModuleSettingsMap = Record<string, unknown>;

interface NormalizedInternalConfig {
  schemaVersion: "0.1.0" | "1.0";
  projectName: string;
  projectModules: ProgressiveModulesConfig;
  roots: Map<string, ProgressiveModulesConfig>;
  profiles: Map<string, ProgressiveProfileConfig>;
  inlineLegacySecrets: {
    aliceToken: boolean;
    bobToken: boolean;
  };
}

function cloneSafe<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function normalizeV010ToInternal(cfg: LuregateConfig): NormalizedInternalConfig {
  const projectModules: ProgressiveModulesConfig = {};

  const secretsScanPaths = cfg.secrets?.scanPaths ?? cfg.scanPaths;
  const secretsIgnorePaths = cfg.secrets?.ignorePaths ?? cfg.ignorePaths;
  if (
    cfg.secrets !== undefined ||
    secretsScanPaths !== undefined ||
    secretsIgnorePaths !== undefined
  ) {
    const sec: SecretsModuleConfig = {};
    if (cfg.secrets?.enabled !== undefined) sec.enabled = cfg.secrets.enabled;
    if (secretsScanPaths !== undefined) sec.scanPaths = [...secretsScanPaths];
    if (secretsIgnorePaths !== undefined) sec.ignorePaths = [...secretsIgnorePaths];
    projectModules.secrets = sec;
  }

  if (cfg.migrationsDir !== undefined || cfg.privateTables !== undefined) {
    const rls: RlsModuleConfig = {};
    if (cfg.migrationsDir !== undefined) rls.migrationsDir = cfg.migrationsDir;
    if (cfg.privateTables !== undefined) rls.privateTables = cloneSafe(cfg.privateTables);
    rls.enabled = Boolean(cfg.migrationsDir && cfg.privateTables && cfg.privateTables.length > 0);
    projectModules.rls = rls;
  }

  let inlineAlice = false;
  let inlineBob = false;
  if (cfg.apiAuth !== undefined) {
    const api: ApiAuthModuleConfig = {
      enabled: true,
      routes: cloneSafe(cfg.apiAuth.routes),
    };
    if (cfg.apiAuth.baseUrl !== undefined) api.baseUrl = cfg.apiAuth.baseUrl;
    if (cfg.apiAuth.baseUrlEnv !== undefined) api.baseUrlEnv = cfg.apiAuth.baseUrlEnv;
    if (cfg.apiAuth.aliceTokenEnv !== undefined) api.aliceTokenEnv = cfg.apiAuth.aliceTokenEnv;
    if (cfg.apiAuth.bobTokenEnv !== undefined) api.bobTokenEnv = cfg.apiAuth.bobTokenEnv;
    if (cfg.apiAuth.authHeader !== undefined) api.authHeader = cfg.apiAuth.authHeader;
    if (cfg.apiAuth.authScheme !== undefined) api.authScheme = cfg.apiAuth.authScheme;
    if (cfg.apiAuth.timeoutMs !== undefined) api.timeoutMs = cfg.apiAuth.timeoutMs;
    if (cfg.apiAuth.aliceToken !== undefined) inlineAlice = true;
    if (cfg.apiAuth.bobToken !== undefined) inlineBob = true;
    projectModules["api-auth"] = api;
  }

  if (cfg.scanners) {
    for (const sc of cfg.scanners) {
      if (sc.tool === "gitleaks" || sc.tool === "betterleaks") {
        const mod: SecretScannerModuleConfig = { enabled: true };
        if (sc.required !== undefined) mod.required = sc.required;
        if (sc.extraArgs !== undefined) mod.extraArgs = [...sc.extraArgs];
        if (sc.timeoutMs !== undefined) mod.timeoutMs = sc.timeoutMs;
        projectModules[sc.tool] = mod;
      } else if (sc.tool === "trivy" || sc.tool === "opengrep" || sc.tool === "semgrep") {
        const mod: SeverityScannerModuleConfig = { enabled: true };
        if (sc.required !== undefined) mod.required = sc.required;
        if (sc.minSeverity !== undefined) mod.minSeverity = sc.minSeverity;
        if (sc.extraArgs !== undefined) mod.extraArgs = [...sc.extraArgs];
        if (sc.timeoutMs !== undefined) mod.timeoutMs = sc.timeoutMs;
        projectModules[sc.tool] = mod;
      } else if (sc.tool === "nuclei") {
        const mod: NucleiModuleConfig = { enabled: true };
        if (sc.required !== undefined) mod.required = sc.required;
        if (sc.minSeverity !== undefined) mod.minSeverity = sc.minSeverity;
        if (sc.targetUrl !== undefined) mod.targetUrl = sc.targetUrl;
        if (sc.targetUrlEnv !== undefined) mod.targetUrlEnv = sc.targetUrlEnv;
        if (sc.extraArgs !== undefined) mod.extraArgs = [...sc.extraArgs];
        if (sc.timeoutMs !== undefined) mod.timeoutMs = sc.timeoutMs;
        projectModules.nuclei = mod;
      }
    }
  }

  if (cfg.decoy !== undefined) {
    const decoy: LuregateDecoyBlockConfig = cloneSafe(cfg.decoy);
    if (decoy.enabled === undefined) decoy.enabled = true;
    projectModules.decoy = decoy;
  }

  return {
    schemaVersion: "0.1.0",
    projectName: cfg.projectName,
    projectModules,
    roots: new Map(),
    profiles: new Map(),
    inlineLegacySecrets: {
      aliceToken: inlineAlice,
      bobToken: inlineBob,
    },
  };
}

function normalizeV10ToInternal(cfg: ProgressiveLuregateConfig): NormalizedInternalConfig {
  const roots = new Map<string, ProgressiveModulesConfig>();
  if (cfg.roots) {
    for (const rawKey of Object.keys(cfg.roots).sort(compareCodePoint)) {
      const norm = normalizeWorkspaceRoot(rawKey);
      if (norm.ok) {
        roots.set(norm.value, cloneSafe(cfg.roots[rawKey]?.modules ?? {}));
      }
    }
  }

  const profiles = new Map<string, ProgressiveProfileConfig>();
  if (cfg.profiles) {
    for (const key of Object.keys(cfg.profiles).sort(compareCodePoint)) {
      const p = cfg.profiles[key];
      if (p) profiles.set(key, cloneSafe(p));
    }
  }

  return {
    schemaVersion: "1.0",
    projectName: cfg.projectName,
    projectModules: cloneSafe(cfg.modules ?? {}),
    roots,
    profiles,
    inlineLegacySecrets: {
      aliceToken: false,
      bobToken: false,
    },
  };
}

function normalizeInternal(cfg: AnyLuregateConfig): NormalizedInternalConfig {
  if (cfg.schemaVersion === "1.0") {
    return normalizeV10ToInternal(cfg);
  }
  return normalizeV010ToInternal(cfg);
}

class SettingTracker {
  private readonly entries = new Map<
    string,
    { value: unknown; source: ConfigLayerSource; overriddenLayers: ExplainedLayerValue[] }
  >();

  set(key: string, value: unknown, source: ConfigLayerSource): void {
    const existing = this.entries.get(key);
    if (!existing) {
      this.entries.set(key, { value, source, overriddenLayers: [] });
      return;
    }
    existing.overriddenLayers.push({ source: existing.source, value: existing.value });
    existing.value = value;
    existing.source = source;
  }

  get(key: string): unknown {
    return this.entries.get(key)?.value;
  }

  has(key: string): boolean {
    return this.entries.has(key);
  }

  toArray(): ExplainedSetting[] {
    const keys = [...this.entries.keys()].sort((a, b) => {
      if (a === "enabled") return -1;
      if (b === "enabled") return 1;
      return compareCodePoint(a, b);
    });
    return keys.map((key) => {
      const entry = this.entries.get(key)!;
      return {
        key,
        value: entry.value,
        source: entry.source,
        overriddenLayers: entry.overriddenLayers,
      };
    });
  }
}

function sanitizeSettingValue(key: string, value: unknown): unknown {
  if (key === "baseUrl" || key === "targetUrl") {
    if (typeof value === "string") {
      const checked = inspectUrlSafety(value);
      return checked.sanitized ?? "[REDACTED]";
    }
  }
  return cloneSafe(value);
}

function getDefaultModuleSettings(moduleId: ProgressiveModuleId): ModuleSettingsMap {
  switch (moduleId) {
    case "secrets":
      return {
        enabled: true,
        scanPaths: ["."],
        ignorePaths: [],
      };
    case "rls":
      return {
        enabled: false,
      };
    case "api-auth":
      return {
        enabled: false,
        baseUrlEnv: "LUREGATE_STAGING_URL",
        aliceTokenEnv: "LUREGATE_ALICE_TOKEN",
        bobTokenEnv: "LUREGATE_BOB_TOKEN",
        authHeader: "authorization",
        authScheme: "Bearer",
        timeoutMs: 5000,
      };
    case "gitleaks":
    case "betterleaks":
      return {
        enabled: false,
        required: true,
        timeoutMs: 120_000,
        extraArgs: [],
      };
    case "trivy":
    case "opengrep":
    case "semgrep":
      return {
        enabled: false,
        required: true,
        minSeverity: "high",
        timeoutMs: 180_000,
        extraArgs: [],
      };
    case "nuclei":
      return {
        enabled: false,
        required: true,
        minSeverity: "high",
        timeoutMs: 180_000,
        extraArgs: [],
      };
    case "decoy":
      return {
        enabled: false,
      };
    case "decoy-self-test":
      return {
        enabled: false,
        urlEnv: "LUREGATE_DECOY_URL",
        secretEnv: "LUREGATE_TEST_SECRET",
      };
  }
}

function applyLayerObject(
  tracker: SettingTracker,
  moduleId: ProgressiveModuleId,
  layerObj: Record<string, unknown> | undefined,
  source: ConfigLayerSource,
  options?: { implicitEnableWhenConfigured?: boolean },
): void {
  if (!layerObj) return;
  const keys = Object.keys(layerObj).sort(compareCodePoint);
  const hasExplicitEnabled = layerObj.enabled !== undefined;

  if (!hasExplicitEnabled && options?.implicitEnableWhenConfigured) {
    if (moduleId === "rls") {
      // RLS only auto-enables when privateTables is non-empty and migrationsDir exists after merge.
      const tables = layerObj.privateTables ?? tracker.get("privateTables");
      const mig = layerObj.migrationsDir ?? tracker.get("migrationsDir");
      if (Array.isArray(tables) && tables.length > 0 && typeof mig === "string" && mig.trim() !== "") {
        tracker.set("enabled", true, source);
      }
    } else if (moduleId === "api-auth") {
      const routes = layerObj.routes ?? tracker.get("routes");
      if (Array.isArray(routes) && routes.length > 0) {
        tracker.set("enabled", true, source);
      }
    } else {
      tracker.set("enabled", true, source);
    }
  }

  for (const key of keys) {
    const val = layerObj[key];
    if (val === undefined) continue;
    tracker.set(key, sanitizeSettingValue(key, val), source);
  }
}

function computeModuleEnvVars(moduleId: ProgressiveModuleId, tracker: SettingTracker): string[] {
  const vars = new Set<string>();
  if (moduleId === "api-auth") {
    if (!tracker.has("baseUrl")) {
      const env = tracker.get("baseUrlEnv");
      if (typeof env === "string" && env) vars.add(env);
    }
    const aliceEnv = tracker.get("aliceTokenEnv");
    if (typeof aliceEnv === "string" && aliceEnv) vars.add(aliceEnv);
    const bobEnv = tracker.get("bobTokenEnv");
    if (typeof bobEnv === "string" && bobEnv) vars.add(bobEnv);
  } else if (moduleId === "nuclei") {
    if (!tracker.has("targetUrl")) {
      const env = tracker.get("targetUrlEnv");
      if (typeof env === "string" && env) vars.add(env);
    }
  } else if (moduleId === "decoy-self-test") {
    const urlEnv = tracker.get("urlEnv");
    if (typeof urlEnv === "string" && urlEnv) vars.add(urlEnv);
    const secretEnv = tracker.get("secretEnv");
    if (typeof secretEnv === "string" && secretEnv) vars.add(secretEnv);
  }
  return [...vars].sort(compareCodePoint);
}

function explainSingleRoot(
  internal: NormalizedInternalConfig,
  rootName: string,
  profileName: string | null,
): ExplainedRoot {
  const rootModules = internal.roots.get(rootName);
  const profile = profileName !== null ? internal.profiles.get(profileName) : undefined;
  const profileModuleSet = profile ? new Set<ProgressiveModuleId>(profile.modules) : undefined;
  const rootWarnings: ConfigDiagnostic[] = [];

  const explainedModules: ExplainedModule[] = [];

  for (const moduleId of PROGRESSIVE_MODULE_IDS) {
    const projectMod = internal.projectModules[moduleId] as Record<string, unknown> | undefined;
    const rootMod = rootModules?.[moduleId] as Record<string, unknown> | undefined;
    const profileOv = profile?.overrides?.[moduleId] as Record<string, unknown> | undefined;
    const listedInProfile = profileModuleSet ? profileModuleSet.has(moduleId) : false;

    const relevant =
      moduleId === "secrets" ||
      projectMod !== undefined ||
      rootMod !== undefined ||
      listedInProfile;

    if (!relevant) continue;

    const tracker = new SettingTracker();

    // 1. Defaults layer
    const defaults = getDefaultModuleSettings(moduleId);
    for (const key of Object.keys(defaults).sort(compareCodePoint)) {
      tracker.set(key, cloneSafe(defaults[key]), "defaults");
    }

    // 2. Project layer
    applyLayerObject(tracker, moduleId, projectMod, "project", {
      implicitEnableWhenConfigured: true,
    });
    if (moduleId === "api-auth" && internal.inlineLegacySecrets.aliceToken) {
      tracker.set("aliceToken", "[REDACTED]", "project");
    }
    if (moduleId === "api-auth" && internal.inlineLegacySecrets.bobToken) {
      tracker.set("bobToken", "[REDACTED]", "project");
    }

    // 3. Root layer
    applyLayerObject(tracker, moduleId, rootMod, `root:${rootName}`, {
      implicitEnableWhenConfigured: true,
    });

    // Check completeness after project + root (+ profile overrides if applicable)
    let statusReason: string;
    let configured =
      moduleId === "secrets" ||
      projectMod !== undefined ||
      rootMod !== undefined ||
      profileOv !== undefined;

    if (profile && profileName !== null) {
      const profileSource: ConfigLayerSource = `profile:${profileName}`;
      if (!listedInProfile) {
        if (tracker.get("enabled") === true) {
          tracker.set("enabled", false, profileSource);
          statusReason = `Excluded by profile "${profileName}".`;
        } else {
          statusReason = `Not selected by profile "${profileName}".`;
        }
      } else {
        // Apply profile overrides first so overrides can provide module settings
        applyLayerObject(tracker, moduleId, profileOv, profileSource, {
          implicitEnableWhenConfigured: false,
        });

        const missingMandatoryConfig =
          (moduleId === "rls" &&
            (!Array.isArray(tracker.get("privateTables")) ||
              (tracker.get("privateTables") as unknown[]).length === 0 ||
              typeof tracker.get("migrationsDir") !== "string")) ||
          (moduleId === "api-auth" &&
            (!Array.isArray(tracker.get("routes")) ||
              (tracker.get("routes") as unknown[]).length === 0));

        if (missingMandatoryConfig) {
          configured = false;
          if (tracker.get("enabled") !== false) {
            tracker.set("enabled", false, profileSource);
          }
          statusReason = `Selected by profile "${profileName}" but missing required configuration on root "${rootName}".`;
          rootWarnings.push({
            code: "CFG_PROFILE_MODULE_UNCONFIGURED",
            path: `roots.${rootName}.modules.${moduleId}`,
            message: statusReason,
            severity: "warning",
          });
        } else {
          configured = true;
          if (tracker.get("enabled") !== true) {
            tracker.set("enabled", true, profileSource);
          }
          statusReason = `Active in profile "${profileName}".`;
        }
      }
    } else {
      const enabledNow = tracker.get("enabled") === true;
      if (moduleId === "rls") {
        const hasTables =
          Array.isArray(tracker.get("privateTables")) &&
          (tracker.get("privateTables") as unknown[]).length > 0;
        const hasMig = typeof tracker.get("migrationsDir") === "string";
        configured = hasTables && hasMig;
        statusReason = enabledNow
          ? "Active from project/root configuration."
          : hasMig && !hasTables
            ? "Configured migrationsDir without declared privateTables (inactive; no assumed ownership)."
            : "Disabled.";
      } else {
        statusReason = enabledNow
          ? "Active from defaults/project/root configuration."
          : "Disabled by configuration.";
      }
    }

    const enabled = tracker.get("enabled") === true;
    const meta = MODULE_METADATA[moduleId];
    const envVars = computeModuleEnvVars(moduleId, tracker);

    explainedModules.push({
      id: moduleId,
      executionSurface: meta.executionSurface,
      enabled,
      configured,
      statusReason,
      capabilities: {
        filesystem: meta.filesystem,
        network: meta.network,
        subprocess: meta.subprocess,
        envVars,
      },
      settings: tracker.toArray(),
    });
  }

  const activeModules = explainedModules.filter((m) => m.enabled).map((m) => m.id);
  const reqFilesystem: "none" | "read" = explainedModules.some(
    (m) => m.enabled && m.capabilities.filesystem === "read",
  )
    ? "read"
    : "none";
  const reqNetwork = explainedModules.some((m) => m.enabled && m.capabilities.network);
  const reqSubprocess = explainedModules.some((m) => m.enabled && m.capabilities.subprocess);
  const reqEnvVars = [
    ...new Set(
      explainedModules.filter((m) => m.enabled).flatMap((m) => m.capabilities.envVars),
    ),
  ].sort(compareCodePoint);

  let networkRequested = false;
  let networkSource: ConfigLayerSource = "defaults";
  let runnerBoundRequired = reqSubprocess || reqEnvVars.length > 0;
  let networkNote = "Offline execution (network: false).";

  if (profile && profileName !== null) {
    networkRequested = profile.network === true;
    networkSource = profile.network !== undefined ? `profile:${profileName}` : "defaults";
    if (networkRequested) {
      runnerBoundRequired = true;
      networkNote = `Profile "${profileName}" requests network: true. The trusted runner sets the upper bound and must explicitly authorize network access and protected environment variables.`;
    }
  } else if (reqNetwork) {
    runnerBoundRequired = true;
    networkNote =
      "Offline by default (network: false). Active network-capable module(s) require an explicit profile with network: true and a trusted runner permitting outbound access.";
    rootWarnings.push({
      code: "CFG_NETWORK_REQUIRES_PROFILE",
      path: `roots.${rootName}`,
      message:
        `Root "${rootName}" has network-capable module(s) enabled without a network-authorized profile; no permission elevation is granted automatically.`,
      severity: "warning",
    });
  }

  return {
    root: rootName,
    profile: profileName,
    precedenceOrder: [...PRECEDENCE_ORDER] as ["defaults", "project", "root", "profile"],
    network: {
      requested: networkRequested,
      source: networkSource,
      runnerBoundRequired,
      note: networkNote,
    },
    requiredCapabilities: {
      filesystem: reqFilesystem,
      network: reqNetwork,
      subprocess: reqSubprocess,
      envVars: reqEnvVars,
    },
    activeModules,
    modules: explainedModules,
    warnings: rootWarnings,
  };
}

function buildExplainFromValidated(
  validation: ReturnType<typeof validateConfigObject>,
  options: { root?: string; profile?: string },
): ConfigExplainResult {
  if (!validation.valid || !validation.config || !validation.schemaVersion) {
    return {
      ok: false,
      configPath: validation.configPath,
      fileMissing: validation.fileMissing,
      schemaVersion: validation.schemaVersion,
      precedenceOrder: [...PRECEDENCE_ORDER] as ["defaults", "project", "root", "profile"],
      availableRoots: [],
      availableProfiles: [],
      selectedRoot: options.root ?? null,
      selectedProfile: options.profile ?? null,
      roots: [],
      errors: validation.errors,
      warnings: validation.warnings,
      guarantees: CONFIG_COMMAND_GUARANTEES,
    };
  }

  const internal = normalizeInternal(validation.config);
  const extraRoots = [...internal.roots.keys()]
    .filter((r) => r !== ".")
    .sort(compareCodePoint);
  const availableRoots = [".", ...extraRoots];
  const availableProfiles = [...internal.profiles.keys()].sort(compareCodePoint);

  const selectionErrors: ConfigDiagnostic[] = [];

  let resolvedRoot: string | null = null;
  if (options.root !== undefined) {
    const norm = normalizeWorkspaceRoot(options.root);
    if (!norm.ok) {
      selectionErrors.push({
        code: "CFG_INVALID_ROOT",
        path: "root",
        message: redactSecretText(`Invalid root "${options.root}": ${norm.error}`),
        severity: "error",
      });
    } else if (!availableRoots.includes(norm.value)) {
      selectionErrors.push({
        code: "CFG_UNKNOWN_ROOT",
        path: "root",
        message: `Unknown root "${norm.value}". Available roots: ${availableRoots.join(", ")}.`,
        severity: "error",
      });
    } else {
      resolvedRoot = norm.value;
    }
  }

  let resolvedProfile: string | null = null;
  if (options.profile !== undefined) {
    if (options.profile.trim() === "") {
      selectionErrors.push({
        code: "CFG_UNKNOWN_PROFILE",
        path: "profile",
        message: "Profile name must be a non-empty string.",
        severity: "error",
      });
    } else if (!availableProfiles.includes(options.profile)) {
      const hint =
        availableProfiles.length > 0
          ? `Available profiles: ${availableProfiles.join(", ")}.`
          : internal.schemaVersion === "0.1.0"
            ? 'No profiles are declared in this 0.1.0 configuration (run "luregate config migrate" to preview 1.0 profiles).'
            : 'No profiles are declared in this configuration (add a "profiles" object to define them).';
      selectionErrors.push({
        code: "CFG_UNKNOWN_PROFILE",
        path: "profile",
        message: redactSecretText(`Unknown profile "${options.profile}". ${hint}`),
        severity: "error",
      });
    } else {
      resolvedProfile = options.profile;
    }
  }

  if (selectionErrors.length > 0) {
    return {
      ok: false,
      configPath: validation.configPath,
      schemaVersion: internal.schemaVersion,
      projectName: internal.projectName,
      precedenceOrder: [...PRECEDENCE_ORDER] as ["defaults", "project", "root", "profile"],
      availableRoots,
      availableProfiles,
      selectedRoot: options.root ?? null,
      selectedProfile: options.profile ?? null,
      roots: [],
      errors: selectionErrors,
      warnings: validation.warnings,
      guarantees: CONFIG_COMMAND_GUARANTEES,
    };
  }

  const targetRoots = resolvedRoot !== null ? [resolvedRoot] : availableRoots;
  const explainedRoots = targetRoots.map((rootName) =>
    explainSingleRoot(internal, rootName, resolvedProfile),
  );

  const combinedWarnings = [
    ...validation.warnings,
    ...explainedRoots.flatMap((r) => r.warnings),
  ];

  return {
    ok: true,
    configPath: validation.configPath,
    schemaVersion: internal.schemaVersion,
    projectName: internal.projectName,
    precedenceOrder: [...PRECEDENCE_ORDER] as ["defaults", "project", "root", "profile"],
    availableRoots,
    availableProfiles,
    selectedRoot: resolvedRoot,
    selectedProfile: resolvedProfile,
    roots: explainedRoots,
    errors: [],
    warnings: combinedWarnings,
    guarantees: CONFIG_COMMAND_GUARANTEES,
  };
}

/**
 * Explains effective settings for an in-memory parsed configuration object.
 */
export function explainConfigObject(
  parsed: unknown,
  options: { configPath?: string; root?: string; profile?: string } = {},
): ConfigExplainResult {
  const validation = validateConfigObject(parsed, options.configPath);
  return buildExplainFromValidated(validation, options);
}

/**
 * Reads, validates, and explains effective settings per root and optional profile offline.
 * Enforces defaults -> project -> root -> profile precedence with zero permission elevation.
 */
export function explainConfigFile(options: ExplainConfigOptions): ConfigExplainResult {
  const validation = validateConfigFile(options.targetDir, options.configPath);
  return buildExplainFromValidated(validation, {
    root: options.root,
    profile: options.profile,
  });
}

function formatCompactValue(value: unknown): string {
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    if (value.every((v) => typeof v === "string" || typeof v === "number")) {
      return JSON.stringify(value);
    }
    return `[${value.length} item(s)]`;
  }
  return JSON.stringify(value);
}

export function formatConfigExplainTerminal(result: ConfigExplainResult): string {
  const lines: string[] = [];

  if (!result.ok) {
    lines.push(`✕ [FAIL] Unable to explain configuration · ${result.configPath}`);
    for (const err of result.errors) {
      lines.push(`  - [${err.code}] ${err.path}: ${err.message}`);
    }
    return lines.join("\n");
  }

  lines.push(
    `LUREGATE config explain · ${result.projectName} (schema ${result.schemaVersion}) · ${result.configPath}`,
  );
  lines.push(`Precedence : ${result.precedenceOrder.join(" -> ")}`);
  lines.push(`Roots      : ${result.availableRoots.join(", ")}`);
  lines.push(
    `Profiles   : ${result.availableProfiles.length > 0 ? result.availableProfiles.join(", ") : "(none declared)"}`,
  );
  lines.push(
    `Guarantees : offline=true, scannersExecuted=false, filesWritten=false, permissionElevation=false, secretsExposed=false`,
  );

  for (const r of result.roots) {
    lines.push("");
    lines.push(
      `Root "${r.root}"${r.profile ? ` · profile "${r.profile}"` : " · no profile selected"}`,
    );
    lines.push(`  Active modules : ${r.activeModules.length > 0 ? r.activeModules.join(", ") : "(none)"}`);
    lines.push(
      `  Network        : requested=${r.network.requested} (${r.network.source}) · ${r.network.note}`,
    );
    lines.push(
      `  Capabilities   : fs=${r.requiredCapabilities.filesystem}, network=${r.requiredCapabilities.network}, subprocess=${r.requiredCapabilities.subprocess}, envVars=${r.requiredCapabilities.envVars.length > 0 ? r.requiredCapabilities.envVars.join(", ") : "(none)"}`,
    );

    for (const mod of r.modules) {
      const badge = mod.enabled ? "✓" : "·";
      lines.push(`  ${badge} ${mod.id} [${mod.executionSurface}] — ${mod.statusReason}`);
      for (const setting of mod.settings) {
        const chain =
          setting.overriddenLayers.length > 0
            ? ` (overrode ${setting.overriddenLayers.map((l) => `${l.source}=${formatCompactValue(l.value)}`).join(" -> ")})`
            : "";
        lines.push(
          `      ${setting.key} = ${formatCompactValue(setting.value)}  [${setting.source}]${chain}`,
        );
      }
    }
  }

  if (result.warnings.length > 0) {
    lines.push("");
    lines.push(`! [WARN] ${result.warnings.length} warning(s):`);
    for (const warn of result.warnings) {
      lines.push(`  - [${warn.code}] ${warn.path}: ${warn.message}`);
    }
  }

  return lines.join("\n");
}
