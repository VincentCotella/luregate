import { compareCodePoint, CONFIG_COMMAND_GUARANTEES } from "./config-redact.js";
import { PROGRESSIVE_MODULE_IDS } from "./config-schema.js";
import { validateConfigFile, validateConfigObject } from "./config-validate.js";
import type {
  ApiAuthModuleConfig,
  ConfigDiagnostic,
  ConfigMigrationChange,
  ConfigMigrationPreviewResult,
  ExternalScannerConfig,
  LuregateConfig,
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

function canonicalizeValue<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item)) as unknown as T;
  }
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    const keys = Object.keys(obj).sort((a, b) => {
      if (a === "enabled") return -1;
      if (b === "enabled") return 1;
      return compareCodePoint(a, b);
    });
    for (const k of keys) {
      if (obj[k] !== undefined) {
        sorted[k] = canonicalizeValue(obj[k]);
      }
    }
    return sorted as T;
  }
  return value;
}

function canonicalizeModulesMap(
  modules: ProgressiveModulesConfig | undefined,
): ProgressiveModulesConfig | undefined {
  if (!modules) return undefined;
  const out: ProgressiveModulesConfig = {};
  let count = 0;
  for (const id of PROGRESSIVE_MODULE_IDS) {
    const val = modules[id];
    if (val !== undefined) {
      (out as Record<string, unknown>)[id] = canonicalizeValue(val);
      count += 1;
    }
  }
  return count > 0 ? out : undefined;
}

function canonicalizeV10Config(cfg: ProgressiveLuregateConfig): ProgressiveLuregateConfig {
  const out: ProgressiveLuregateConfig = {
    ...(cfg.$schema !== undefined ? { $schema: cfg.$schema } : {}),
    schemaVersion: "1.0",
    projectName: cfg.projectName,
  };

  const modules = canonicalizeModulesMap(cfg.modules);
  if (modules) out.modules = modules;

  if (cfg.roots && Object.keys(cfg.roots).length > 0) {
    const sortedRoots: ProgressiveLuregateConfig["roots"] = {};
    for (const rootKey of Object.keys(cfg.roots).sort(compareCodePoint)) {
      const rootCfg = cfg.roots[rootKey];
      if (!rootCfg) continue;
      const rootModules = canonicalizeModulesMap(rootCfg.modules);
      sortedRoots[rootKey] = rootModules ? { modules: rootModules } : {};
    }
    out.roots = sortedRoots;
  }

  if (cfg.profiles && Object.keys(cfg.profiles).length > 0) {
    const sortedProfiles: ProgressiveLuregateConfig["profiles"] = {};
    for (const profileKey of Object.keys(cfg.profiles).sort(compareCodePoint)) {
      const profileCfg = cfg.profiles[profileKey];
      if (!profileCfg) continue;
      const overrides = canonicalizeModulesMap(profileCfg.overrides);
      const next: ProgressiveProfileConfig = {
        modules: [...profileCfg.modules],
        ...(profileCfg.network !== undefined ? { network: profileCfg.network } : {}),
        ...(overrides ? { overrides } : {}),
      };
      sortedProfiles[profileKey] = next;
    }
    out.profiles = sortedProfiles;
  }

  return out;
}

function migrateV010ToV10(
  src: LuregateConfig,
  initialWarnings: ConfigDiagnostic[],
): {
  previewConfig: ProgressiveLuregateConfig;
  changes: ConfigMigrationChange[];
  warnings: ConfigDiagnostic[];
} {
  const changes: ConfigMigrationChange[] = [];
  const warnings: ConfigDiagnostic[] = [...initialWarnings];

  changes.push({
    kind: "version",
    from: "schemaVersion (0.1.0)",
    to: "schemaVersion (1.0)",
    summary: 'Upgrade schemaVersion from "0.1.0" to progressive "1.0" format.',
  });

  const modules: ProgressiveModulesConfig = {};

  // 1. Secrets module
  const secretsEnabled = src.secrets?.enabled ?? true;
  const scanPaths = src.secrets?.scanPaths ?? src.scanPaths;
  const ignorePaths = src.secrets?.ignorePaths ?? src.ignorePaths;
  const secretsMod: SecretsModuleConfig = { enabled: secretsEnabled };
  if (scanPaths !== undefined) secretsMod.scanPaths = [...scanPaths];
  if (ignorePaths !== undefined) secretsMod.ignorePaths = [...ignorePaths];
  modules.secrets = secretsMod;

  if (src.secrets !== undefined || src.scanPaths !== undefined || src.ignorePaths !== undefined) {
    changes.push({
      kind: "move",
      from: "secrets / scanPaths / ignorePaths",
      to: "modules.secrets",
      summary: "Move native secrets configuration under modules.secrets.",
    });
  } else {
    changes.push({
      kind: "add",
      to: "modules.secrets",
      summary: "Make default-enabled native secrets module explicit under modules.secrets.",
    });
  }

  // 2. RLS module
  const hasRlsTables = Boolean(src.privateTables && src.privateTables.length > 0 && src.migrationsDir);
  if (src.migrationsDir !== undefined || src.privateTables !== undefined) {
    const rlsMod: RlsModuleConfig = {
      enabled: hasRlsTables,
      ...(src.migrationsDir !== undefined ? { migrationsDir: src.migrationsDir } : {}),
      ...(src.privateTables !== undefined
        ? { privateTables: canonicalizeValue(src.privateTables) }
        : {}),
    };
    modules.rls = rlsMod;
    changes.push({
      kind: "move",
      from: "migrationsDir / privateTables",
      to: "modules.rls",
      summary: hasRlsTables
        ? `Move RLS configuration (${src.privateTables!.length} private table rule(s)) under modules.rls.`
        : "Move migrationsDir/privateTables under modules.rls with enabled=false (no private tables declared).",
    });
  }

  // 3. apiAuth -> modules["api-auth"] (strip & redact any inline tokens!)
  if (src.apiAuth !== undefined) {
    const apiMod: ApiAuthModuleConfig = {
      enabled: true,
      ...(src.apiAuth.baseUrl !== undefined ? { baseUrl: src.apiAuth.baseUrl } : {}),
      ...(src.apiAuth.baseUrlEnv !== undefined ? { baseUrlEnv: src.apiAuth.baseUrlEnv } : {}),
      ...(src.apiAuth.aliceTokenEnv !== undefined
        ? { aliceTokenEnv: src.apiAuth.aliceTokenEnv }
        : src.apiAuth.aliceToken !== undefined
          ? { aliceTokenEnv: "LUREGATE_ALICE_TOKEN" }
          : {}),
      ...(src.apiAuth.bobTokenEnv !== undefined
        ? { bobTokenEnv: src.apiAuth.bobTokenEnv }
        : src.apiAuth.bobToken !== undefined
          ? { bobTokenEnv: "LUREGATE_BOB_TOKEN" }
          : {}),
      ...(src.apiAuth.authHeader !== undefined ? { authHeader: src.apiAuth.authHeader } : {}),
      ...(src.apiAuth.authScheme !== undefined ? { authScheme: src.apiAuth.authScheme } : {}),
      ...(src.apiAuth.timeoutMs !== undefined ? { timeoutMs: src.apiAuth.timeoutMs } : {}),
      routes: canonicalizeValue(src.apiAuth.routes),
    };
    modules["api-auth"] = apiMod;

    changes.push({
      kind: "move",
      from: "apiAuth",
      to: "modules.api-auth",
      summary: `Move HTTP API authorization matrix (${src.apiAuth.routes.length} route(s)) under modules.api-auth.`,
    });

    if (src.apiAuth.aliceToken !== undefined) {
      const targetEnv = apiMod.aliceTokenEnv ?? "LUREGATE_ALICE_TOKEN";
      changes.push({
        kind: "redact-remove",
        from: "apiAuth.aliceToken",
        to: `modules.api-auth.aliceTokenEnv (${targetEnv})`,
        summary: `Removed inline apiAuth.aliceToken (value redacted) and mapped to environment variable "${targetEnv}".`,
      });
    }
    if (src.apiAuth.bobToken !== undefined) {
      const targetEnv = apiMod.bobTokenEnv ?? "LUREGATE_BOB_TOKEN";
      changes.push({
        kind: "redact-remove",
        from: "apiAuth.bobToken",
        to: `modules.api-auth.bobTokenEnv (${targetEnv})`,
        summary: `Removed inline apiAuth.bobToken (value redacted) and mapped to environment variable "${targetEnv}".`,
      });
    }
  }

  // 4. External scanners array -> individual module blocks (in canonical order)
  const scannersByTool = new Map<string, ExternalScannerConfig>();
  for (const sc of src.scanners ?? []) {
    scannersByTool.set(sc.tool, sc);
  }

  const orderedOfflineScanners: ProgressiveModuleId[] = [];
  const hasNuclei = scannersByTool.has("nuclei");

  for (const tool of ["gitleaks", "betterleaks", "trivy", "opengrep", "semgrep", "nuclei"] as const) {
    const sc = scannersByTool.get(tool);
    if (!sc) continue;

    if (tool === "gitleaks" || tool === "betterleaks") {
      const mod: SecretScannerModuleConfig = {
        enabled: true,
        ...(sc.required !== undefined ? { required: sc.required } : {}),
        ...(sc.extraArgs !== undefined ? { extraArgs: [...sc.extraArgs] } : {}),
        ...(sc.timeoutMs !== undefined ? { timeoutMs: sc.timeoutMs } : {}),
      };
      modules[tool] = mod;
      orderedOfflineScanners.push(tool);
    } else if (tool === "trivy" || tool === "opengrep" || tool === "semgrep") {
      const mod: SeverityScannerModuleConfig = {
        enabled: true,
        ...(sc.required !== undefined ? { required: sc.required } : {}),
        ...(sc.minSeverity !== undefined ? { minSeverity: sc.minSeverity } : {}),
        ...(sc.extraArgs !== undefined ? { extraArgs: [...sc.extraArgs] } : {}),
        ...(sc.timeoutMs !== undefined ? { timeoutMs: sc.timeoutMs } : {}),
      };
      modules[tool] = mod;
      orderedOfflineScanners.push(tool);
    } else if (tool === "nuclei") {
      const mod: NucleiModuleConfig = {
        enabled: true,
        ...(sc.required !== undefined ? { required: sc.required } : {}),
        ...(sc.minSeverity !== undefined ? { minSeverity: sc.minSeverity } : {}),
        ...(sc.targetUrl !== undefined ? { targetUrl: sc.targetUrl } : {}),
        ...(sc.targetUrlEnv !== undefined ? { targetUrlEnv: sc.targetUrlEnv } : {}),
        ...(sc.extraArgs !== undefined ? { extraArgs: [...sc.extraArgs] } : {}),
        ...(sc.timeoutMs !== undefined ? { timeoutMs: sc.timeoutMs } : {}),
      };
      modules.nuclei = mod;
    }

    changes.push({
      kind: "transform",
      from: `scanners[tool=${tool}]`,
      to: `modules.${tool}`,
      summary: `Convert external scanner "${tool}" array entry to modules.${tool}.`,
    });
  }

  // 5. Decoy block
  if (src.decoy !== undefined) {
    modules.decoy = canonicalizeValue(src.decoy);
    changes.push({
      kind: "move",
      from: "decoy",
      to: "modules.decoy",
      summary: "Move runtime decoy configuration under modules.decoy.",
    });
  }

  // 6. Synthesize deterministic profiles strictly from configured modules (no invented permissions)
  const offlineNative: ProgressiveModuleId[] = [];
  if (secretsEnabled) offlineNative.push("secrets");
  if (hasRlsTables) offlineNative.push("rls");

  const networkModules: ProgressiveModuleId[] = [];
  if (modules["api-auth"]) networkModules.push("api-auth");
  if (hasNuclei) networkModules.push("nuclei");

  const profiles: Record<string, ProgressiveProfileConfig> = {};

  if (offlineNative.length > 0) {
    profiles.local = {
      modules: [...offlineNative],
      network: false,
    };
  } else if (orderedOfflineScanners.length > 0) {
    profiles.local = {
      modules: [...orderedOfflineScanners],
      network: false,
    };
  }

  if (orderedOfflineScanners.length > 0) {
    profiles.ci = {
      modules: [...offlineNative, ...orderedOfflineScanners],
      network: false,
    };
  }

  if (networkModules.length > 0) {
    profiles.staging = {
      modules: [...networkModules],
      network: true,
    };
  }

  if (Object.keys(profiles).length > 0) {
    changes.push({
      kind: "add",
      to: "profiles",
      summary: `Add deterministic profile(s) (${Object.keys(profiles).join(", ")}) derived strictly from configured modules.`,
    });
  }

  warnings.push({
    code: "CFG_MIGRATE_DRY_RUN_ONLY",
    path: "$",
    message:
      'Dry-run preview only: no files were modified. Keep schemaVersion "0.1.0" on disk while running luregate check until the check runner executes 1.0 profiles directly.',
    severity: "warning",
  });

  const previewConfig = canonicalizeV10Config({
    ...(src.$schema !== undefined ? { $schema: src.$schema } : {}),
    schemaVersion: "1.0",
    projectName: src.projectName,
    modules,
    ...(Object.keys(profiles).length > 0 ? { profiles } : {}),
  });

  return { previewConfig, changes, warnings };
}

function buildMigrationFromValidated(
  validation: ReturnType<typeof validateConfigObject>,
): ConfigMigrationPreviewResult {
  if (!validation.valid || !validation.config || !validation.schemaVersion) {
    return {
      ok: false,
      configPath: validation.configPath,
      fileMissing: validation.fileMissing,
      fromVersion: validation.schemaVersion,
      toVersion: "1.0",
      mutated: false,
      changes: [],
      warnings: validation.warnings,
      errors: validation.errors,
      guarantees: CONFIG_COMMAND_GUARANTEES,
    };
  }

  if (validation.schemaVersion === "1.0") {
    const canonical = canonicalizeV10Config(validation.config as ProgressiveLuregateConfig);
    return {
      ok: true,
      configPath: validation.configPath,
      status: "up-to-date",
      fromVersion: "1.0",
      toVersion: "1.0",
      mutated: false,
      changes: [],
      warnings: validation.warnings,
      errors: [],
      previewConfig: canonical,
      previewJson: `${JSON.stringify(canonical, null, 2)}\n`,
      guarantees: CONFIG_COMMAND_GUARANTEES,
    };
  }

  const migrated = migrateV010ToV10(validation.config as LuregateConfig, validation.warnings);

  // Verify the generated 1.0 preview passes our own local validator with zero errors
  const recheck = validateConfigObject(migrated.previewConfig, validation.configPath);
  if (!recheck.valid) {
    return {
      ok: false,
      configPath: validation.configPath,
      fromVersion: "0.1.0",
      toVersion: "1.0",
      mutated: false,
      changes: migrated.changes,
      warnings: migrated.warnings,
      errors: recheck.errors,
      guarantees: CONFIG_COMMAND_GUARANTEES,
    };
  }

  return {
    ok: true,
    configPath: validation.configPath,
    status: "preview",
    fromVersion: "0.1.0",
    toVersion: "1.0",
    mutated: false,
    changes: migrated.changes,
    warnings: migrated.warnings,
    errors: [],
    previewConfig: migrated.previewConfig,
    previewJson: `${JSON.stringify(migrated.previewConfig, null, 2)}\n`,
    guarantees: CONFIG_COMMAND_GUARANTEES,
  };
}

/**
 * Generates a deterministic dry-run migration preview from an in-memory configuration object.
 */
export function previewConfigMigrationObject(
  parsed: unknown,
  configPath?: string,
): ConfigMigrationPreviewResult {
  const validation = validateConfigObject(parsed, configPath);
  return buildMigrationFromValidated(validation);
}

/**
 * Reads a configuration file strictly read-only and returns a deterministic dry-run migration
 * preview to progressive schemaVersion "1.0". Never writes or mutates any file.
 */
export function previewConfigMigrationFile(
  targetDir: string,
  explicitConfigPath?: string,
): ConfigMigrationPreviewResult {
  const validation = validateConfigFile(targetDir, explicitConfigPath);
  return buildMigrationFromValidated(validation);
}

export function formatConfigMigrationTerminal(result: ConfigMigrationPreviewResult): string {
  const lines: string[] = [];

  if (!result.ok) {
    lines.push(`✕ [FAIL] Cannot preview migration · ${result.configPath}`);
    for (const err of result.errors) {
      lines.push(`  - [${err.code}] ${err.path}: ${err.message}`);
    }
    return lines.join("\n");
  }

  if (result.status === "up-to-date") {
    lines.push(
      `✓ [OK] Configuration is already schemaVersion "1.0" (dry-run only; 0 files written) · ${result.configPath}`,
    );
  } else {
    lines.push(
      `◈ [DRY-RUN] Migration preview ${result.fromVersion} -> ${result.toVersion} (no files written) · ${result.configPath}`,
    );
    lines.push("");
    lines.push("Planned changes:");
    for (const ch of result.changes) {
      const target = ch.from && ch.to ? `${ch.from} -> ${ch.to}` : ch.to ?? ch.from ?? "$";
      lines.push(`  - [${ch.kind}] ${target}: ${ch.summary}`);
    }
  }

  if (result.warnings.length > 0) {
    lines.push("");
    lines.push(`! [WARN] ${result.warnings.length} warning(s):`);
    for (const warn of result.warnings) {
      lines.push(`  - [${warn.code}] ${warn.path}: ${warn.message}`);
    }
  }

  if (result.previewJson) {
    lines.push("");
    lines.push("Preview (1.0 JSON):");
    lines.push(result.previewJson.trimEnd());
  }

  return lines.join("\n");
}
