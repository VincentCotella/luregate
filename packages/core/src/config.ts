import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { redactSecretText, sanitizeJsonParseError } from "./config-redact.js";
import type { DecoyPackName, ExternalScannerTool, LuregateConfig } from "./types.js";

export const DEFAULT_CONFIG_FILENAME = "luregate.config.json";

const SUPPORTED_DECOY_PACKS = new Set<DecoyPackName>([
  "web-api",
  "ai-mcp",
  "canary-secrets",
  "infra-light",
]);

const SUPPORTED_SCANNERS = new Set<ExternalScannerTool>([
  "gitleaks",
  "betterleaks",
  "trivy",
  "opengrep",
  "semgrep",
  "nuclei",
]);

export interface LoadedConfigResult {
  config?: LuregateConfig;
  configPath: string;
  error?: string;
}

export function loadConfig(targetDir: string, explicitConfigPath?: string): LoadedConfigResult {
  const configPath = explicitConfigPath
    ? resolve(explicitConfigPath)
    : resolve(targetDir, DEFAULT_CONFIG_FILENAME);

  if (!existsSync(configPath)) {
    return {
      configPath,
      error: `Configuration file not found: ${configPath}`,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(configPath, "utf8"));
  } catch (err) {
    return {
      configPath,
      error: `Invalid JSON in ${configPath}: ${sanitizeJsonParseError(err)}`,
    };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { configPath, error: "Configuration must be a JSON object." };
  }

  const rawSchemaVersion = (parsed as { schemaVersion?: unknown }).schemaVersion;
  if (rawSchemaVersion !== undefined && rawSchemaVersion !== "0.1.0") {
    if (rawSchemaVersion === "1.0") {
      return {
        configPath,
        error:
          'Configuration uses schemaVersion "1.0", which is not yet executed directly by the 0.1.0 check runner. Use "luregate config validate|explain|migrate" to inspect progressive configs or keep schemaVersion "0.1.0" for luregate check.',
      };
    }
    return {
      configPath,
      error: redactSecretText(
        `Unsupported schemaVersion "${String(rawSchemaVersion)}" (0.1.0 reader expects "0.1.0").`,
      ),
    };
  }

  const candidate = parsed as Partial<LuregateConfig>;
  if (typeof candidate.projectName !== "string" || candidate.projectName.trim() === "") {
    return { configPath, error: "Missing required field: projectName." };
  }

  // Validate optional Supabase/Postgres RLS block only when declared
  if (candidate.privateTables !== undefined) {
    if (!Array.isArray(candidate.privateTables)) {
      return { configPath, error: "privateTables must be an array when provided." };
    }
    if (
      candidate.privateTables.length > 0 &&
      (typeof candidate.migrationsDir !== "string" || candidate.migrationsDir.trim() === "")
    ) {
      return {
        configPath,
        error: "migrationsDir is required when privateTables is non-empty.",
      };
    }
    for (const [idx, rule] of candidate.privateTables.entries()) {
      if (!rule || typeof rule.table !== "string" || rule.table.trim() === "") {
        return { configPath, error: `privateTables[${idx}].table is missing or empty.` };
      }
      if (typeof rule.ownerColumn !== "string" || rule.ownerColumn.trim() === "") {
        return { configPath, error: `privateTables[${idx}].ownerColumn is missing or empty.` };
      }
    }
  }

  // Validate optional secrets block
  if (candidate.secrets !== undefined) {
    if (!candidate.secrets || typeof candidate.secrets !== "object" || Array.isArray(candidate.secrets)) {
      return { configPath, error: "secrets must be a JSON object when provided." };
    }
    if (candidate.secrets.enabled !== undefined && typeof candidate.secrets.enabled !== "boolean") {
      return { configPath, error: "secrets.enabled must be a boolean when provided." };
    }
  }

  // Validate optional apiAuth block
  if (candidate.apiAuth !== undefined) {
    if (!candidate.apiAuth || !Array.isArray(candidate.apiAuth.routes) || candidate.apiAuth.routes.length === 0) {
      return { configPath, error: "apiAuth.routes must contain at least one route rule." };
    }
    if (
      candidate.apiAuth.timeoutMs !== undefined &&
      (typeof candidate.apiAuth.timeoutMs !== "number" ||
        !Number.isFinite(candidate.apiAuth.timeoutMs) ||
        candidate.apiAuth.timeoutMs <= 0)
    ) {
      return { configPath, error: "apiAuth.timeoutMs must be a positive number when provided." };
    }
    for (const [idx, r] of candidate.apiAuth.routes.entries()) {
      if (!r || typeof r.path !== "string" || !r.path.startsWith("/")) {
        return { configPath, error: `apiAuth.routes[${idx}].path must start with "/".` };
      }
      if (r.owner !== "alice" && r.owner !== "bob") {
        return { configPath, error: `apiAuth.routes[${idx}].owner must be "alice" or "bob".` };
      }
    }
  }

  // Validate optional external scanners
  if (candidate.scanners !== undefined) {
    if (!Array.isArray(candidate.scanners)) {
      return { configPath, error: "scanners must be an array." };
    }
    for (const [idx, sc] of candidate.scanners.entries()) {
      if (!sc || !SUPPORTED_SCANNERS.has(sc.tool)) {
        return {
          configPath,
          error: `scanners[${idx}].tool is unsupported (supported: ${[...SUPPORTED_SCANNERS].join(", ")}).`,
        };
      }
      if (sc.required !== undefined && typeof sc.required !== "boolean") {
        return { configPath, error: `scanners[${idx}].required must be a boolean when provided.` };
      }
      if (
        sc.timeoutMs !== undefined &&
        (typeof sc.timeoutMs !== "number" || !Number.isFinite(sc.timeoutMs) || sc.timeoutMs <= 0)
      ) {
        return { configPath, error: `scanners[${idx}].timeoutMs must be a positive number when provided.` };
      }
    }
  }

  // Validate optional decoy scenario pack block
  if (candidate.decoy !== undefined) {
    if (!candidate.decoy || typeof candidate.decoy !== "object") {
      return { configPath, error: "decoy must be a JSON object when provided." };
    }
    if (candidate.decoy.packs !== undefined) {
      if (!Array.isArray(candidate.decoy.packs)) {
        return { configPath, error: "decoy.packs must be an array." };
      }
      for (const [idx, p] of candidate.decoy.packs.entries()) {
        if (!SUPPORTED_DECOY_PACKS.has(p)) {
          return {
            configPath,
            error: `decoy.packs[${idx}] is unsupported (supported: ${[...SUPPORTED_DECOY_PACKS].join(", ")}).`,
          };
        }
      }
    }
    if (
      candidate.decoy.maxActiveScenarios !== undefined &&
      (!Number.isInteger(candidate.decoy.maxActiveScenarios) || candidate.decoy.maxActiveScenarios < 1)
    ) {
      return { configPath, error: "decoy.maxActiveScenarios must be a positive integer." };
    }
  }

  return {
    configPath,
    config: {
      ...(candidate.$schema !== undefined ? { $schema: candidate.$schema } : {}),
      schemaVersion: "0.1.0",
      projectName: candidate.projectName,
      migrationsDir: candidate.migrationsDir,
      privateTables: candidate.privateTables,
      secrets: candidate.secrets,
      scanPaths: candidate.scanPaths,
      ignorePaths: candidate.ignorePaths,
      apiAuth: candidate.apiAuth,
      scanners: candidate.scanners,
      decoy: candidate.decoy,
    },
  };
}
