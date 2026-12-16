import { closeSync, existsSync, fstatSync, openSync, readSync } from "node:fs";
import { resolve } from "node:path";
import { DEFAULT_CONFIG_FILENAME } from "./config.js";
import {
  compareCodePoint,
  CONFIG_COMMAND_GUARANTEES,
  inspectUrlSafety,
  isSensitiveFieldName,
  normalizeWorkspaceRoot,
  redactSecretText,
  sanitizeJsonParseError,
  validateSafeRelativePath,
} from "./config-redact.js";
import {
  ENV_VAR_NAME_PATTERN,
  MODULE_METADATA,
  PROFILE_NAME_PATTERN,
  PROGRESSIVE_MODULE_IDS,
  SEVERITY_SCANNERS,
  SUPPORTED_DECOY_PACK_LIST,
  SUPPORTED_EXTERNAL_SCANNERS,
  SUPPORTED_SEVERITY_THRESHOLDS,
} from "./config-schema.js";
import type {
  AnyLuregateConfig,
  ConfigDiagnostic,
  ConfigSchemaVersion,
  ConfigValidationResult,
  DecoyPackName,
  ExternalScannerTool,
  LuregateConfig,
  ProgressiveLuregateConfig,
  ProgressiveModuleId,
  ProgressiveModulesConfig,
  SeverityThreshold,
} from "./types.js";

export const MAX_CONFIG_FILE_BYTES = 512 * 1024;

const ENV_VAR_REGEX = new RegExp(ENV_VAR_NAME_PATTERN);
const PROFILE_NAME_REGEX = new RegExp(PROFILE_NAME_PATTERN);

const MODULE_ID_SET = new Set<string>(PROGRESSIVE_MODULE_IDS);
const SCANNER_SET = new Set<string>(SUPPORTED_EXTERNAL_SCANNERS);
const SEVERITY_SET = new Set<string>(SUPPORTED_SEVERITY_THRESHOLDS);
const DECOY_PACK_SET = new Set<string>(SUPPORTED_DECOY_PACK_LIST);

const V010_TOP_KEYS = new Set([
  "$schema",
  "schemaVersion",
  "projectName",
  "migrationsDir",
  "privateTables",
  "secrets",
  "scanPaths",
  "ignorePaths",
  "apiAuth",
  "scanners",
  "decoy",
]);

const V10_TOP_KEYS = new Set([
  "$schema",
  "schemaVersion",
  "projectName",
  "modules",
  "roots",
  "profiles",
]);

const PRIVATE_TABLE_KEYS = new Set(["table", "schema", "ownerColumn", "label", "allowAnonRead"]);
const API_ROUTE_KEYS = new Set([
  "name",
  "method",
  "path",
  "owner",
  "expectedOwnerStatus",
  "allowedDenyStatuses",
]);
const API_AUTH_V010_KEYS = new Set([
  "baseUrl",
  "baseUrlEnv",
  "aliceToken",
  "aliceTokenEnv",
  "bobToken",
  "bobTokenEnv",
  "authHeader",
  "authScheme",
  "timeoutMs",
  "routes",
]);
const API_AUTH_V10_KEYS = new Set([
  "enabled",
  "baseUrl",
  "baseUrlEnv",
  "aliceTokenEnv",
  "bobTokenEnv",
  "authHeader",
  "authScheme",
  "timeoutMs",
  "routes",
]);
const SECRETS_KEYS = new Set(["enabled", "scanPaths", "ignorePaths"]);
const RLS_KEYS = new Set(["enabled", "migrationsDir", "privateTables"]);
const SECRET_SCANNER_KEYS = new Set(["enabled", "required", "extraArgs", "timeoutMs"]);
const SEVERITY_SCANNER_KEYS = new Set([
  "enabled",
  "required",
  "minSeverity",
  "extraArgs",
  "timeoutMs",
]);
const NUCLEI_KEYS = new Set([
  "enabled",
  "required",
  "minSeverity",
  "targetUrl",
  "targetUrlEnv",
  "extraArgs",
  "timeoutMs",
]);
const DECOY_KEYS = new Set([
  "enabled",
  "environment",
  "killSwitchFile",
  "packs",
  "stacks",
  "scenarios",
  "disabledScenarios",
  "maxActiveScenarios",
  "customScenariosDir",
]);
const DECOY_SELF_TEST_KEYS = new Set(["enabled", "urlEnv", "secretEnv", "expectVersion"]);
const ROOT_KEYS = new Set(["modules"]);
const PROFILE_KEYS = new Set(["modules", "network", "overrides"]);

interface ValidationContext {
  errors: ConfigDiagnostic[];
  warnings: ConfigDiagnostic[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function addError(ctx: ValidationContext, code: string, path: string, message: string): void {
  ctx.errors.push({
    code,
    path,
    message: redactSecretText(message),
    severity: "error",
  });
}

function addWarning(ctx: ValidationContext, code: string, path: string, message: string): void {
  ctx.warnings.push({
    code,
    path,
    message: redactSecretText(message),
    severity: "warning",
  });
}

function formatSafeKeyLabel(key: string): string {
  return isSensitiveFieldName(key) ? redactSecretText(key) : redactSecretText(key);
}

function checkUnknownKeys(
  ctx: ValidationContext,
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  basePath: string,
  options?: { forbidInlineSecrets?: boolean; forbidPermissionElevation?: boolean },
): void {
  for (const key of Object.keys(obj).sort(compareCodePoint)) {
    if (allowed.has(key)) continue;
    const keyPath = basePath ? `${basePath}.${key}` : key;
    if (options?.forbidInlineSecrets && isSensitiveFieldName(key)) {
      addError(
        ctx,
        "CFG_INLINE_SECRET_FORBIDDEN",
        keyPath,
        `Inline secret field "${formatSafeKeyLabel(key)}" is forbidden in schemaVersion "1.0"; pass an environment variable name (*Env) instead.`,
      );
      continue;
    }
    if (
      options?.forbidPermissionElevation &&
      (key === "network" || key === "permissions" || key === "capabilities" || key === "secrets")
    ) {
      addError(
        ctx,
        "CFG_PERMISSION_ELEVATION",
        keyPath,
        `Property "${key}" is not allowed at "${basePath || "$"}"; roots cannot elevate permissions or enable network access.`,
      );
      continue;
    }
    addError(
      ctx,
      "CFG_UNKNOWN_PROPERTY",
      keyPath,
      `Unsupported property "${formatSafeKeyLabel(key)}" at "${basePath || "$"}".`,
    );
  }
}

function validateNonEmptyString(
  ctx: ValidationContext,
  value: unknown,
  path: string,
  label: string,
): value is string {
  if (typeof value !== "string" || value.trim() === "") {
    addError(ctx, "CFG_INVALID_TYPE", path, `${label} must be a non-empty string.`);
    return false;
  }
  if (value.includes("\0")) {
    addError(ctx, "CFG_INVALID_VALUE", path, `${label} must not contain NUL bytes.`);
    return false;
  }
  return true;
}

function validateEnvVarName(ctx: ValidationContext, value: unknown, path: string): void {
  if (typeof value !== "string" || value.trim() === "") {
    addError(
      ctx,
      "CFG_INVALID_ENV_VAR",
      path,
      `${path} must be a non-empty environment variable name (e.g. LUREGATE_STAGING_URL).`,
    );
    return;
  }
  if (!ENV_VAR_REGEX.test(value)) {
    addError(
      ctx,
      "CFG_INVALID_ENV_VAR",
      path,
      `${path} must be an environment variable identifier matching ${ENV_VAR_NAME_PATTERN} (never a raw secret or URL value).`,
    );
  }
}

function validateSafeUrl(ctx: ValidationContext, value: unknown, path: string): void {
  if (typeof value !== "string" || value.trim() === "") {
    addError(ctx, "CFG_INVALID_URL", path, `${path} must be a non-empty http:// or https:// URL.`);
    return;
  }
  const check = inspectUrlSafety(value);
  if (!check.valid) {
    addError(ctx, "CFG_INVALID_URL", path, `${path} ${check.reason ?? "is not a valid URL."}`);
    return;
  }
  if (check.hadCredentials) {
    addError(
      ctx,
      "CFG_URL_CREDENTIALS",
      path,
      `${path} must not embed username:password credentials in the URL (value redacted). Use environment variables instead.`,
    );
  }
  if (check.hadSensitiveQuery) {
    addError(
      ctx,
      "CFG_URL_CREDENTIALS",
      path,
      `${path} must not embed sensitive query parameters such as tokens or API keys (value redacted).`,
    );
  }
}

function validateRelativePathField(ctx: ValidationContext, value: unknown, path: string): void {
  if (typeof value !== "string") {
    addError(ctx, "CFG_INVALID_PATH", path, `${path} must be a workspace-relative POSIX path string.`);
    return;
  }
  const checked = validateSafeRelativePath(value);
  if (!checked.ok) {
    addError(ctx, "CFG_INVALID_PATH", path, `${path}: ${checked.error}`);
  }
}

function validateRelativePathArray(ctx: ValidationContext, value: unknown, path: string): void {
  if (!Array.isArray(value)) {
    addError(ctx, "CFG_INVALID_TYPE", path, `${path} must be an array of relative path strings.`);
    return;
  }
  for (const [idx, item] of value.entries()) {
    validateRelativePathField(ctx, item, `${path}[${idx}]`);
  }
}

function validateNonEmptyStringArray(ctx: ValidationContext, value: unknown, path: string): void {
  if (!Array.isArray(value)) {
    addError(ctx, "CFG_INVALID_TYPE", path, `${path} must be an array of non-empty strings.`);
    return;
  }
  for (const [idx, item] of value.entries()) {
    validateNonEmptyString(ctx, item, `${path}[${idx}]`, `${path}[${idx}]`);
  }
}

function validatePositiveNumber(ctx: ValidationContext, value: unknown, path: string): void {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    addError(ctx, "CFG_INVALID_TYPE", path, `${path} must be a positive finite number.`);
  }
}

function validatePrivateTablesArray(
  ctx: ValidationContext,
  value: unknown,
  path: string,
): number {
  if (!Array.isArray(value)) {
    addError(ctx, "CFG_INVALID_TYPE", path, `${path} must be an array.`);
    return 0;
  }
  for (const [idx, entry] of value.entries()) {
    const itemPath = `${path}[${idx}]`;
    if (!isPlainObject(entry)) {
      addError(ctx, "CFG_INVALID_TYPE", itemPath, `${itemPath} must be a JSON object.`);
      continue;
    }
    checkUnknownKeys(ctx, entry, PRIVATE_TABLE_KEYS, itemPath);
    validateNonEmptyString(ctx, entry.table, `${itemPath}.table`, `${itemPath}.table`);
    validateNonEmptyString(
      ctx,
      entry.ownerColumn,
      `${itemPath}.ownerColumn`,
      `${itemPath}.ownerColumn`,
    );
    if (entry.schema !== undefined) {
      validateNonEmptyString(ctx, entry.schema, `${itemPath}.schema`, `${itemPath}.schema`);
    }
    if (entry.label !== undefined) {
      validateNonEmptyString(ctx, entry.label, `${itemPath}.label`, `${itemPath}.label`);
    }
    if (entry.allowAnonRead !== undefined && typeof entry.allowAnonRead !== "boolean") {
      addError(
        ctx,
        "CFG_INVALID_TYPE",
        `${itemPath}.allowAnonRead`,
        `${itemPath}.allowAnonRead must be a boolean.`,
      );
    }
  }
  return value.length;
}

function validateApiAuthRoutes(ctx: ValidationContext, value: unknown, path: string): void {
  if (!Array.isArray(value) || value.length === 0) {
    addError(ctx, "CFG_INVALID_VALUE", path, `${path} must be a non-empty array of route rules.`);
    return;
  }
  for (const [idx, entry] of value.entries()) {
    const itemPath = `${path}[${idx}]`;
    if (!isPlainObject(entry)) {
      addError(ctx, "CFG_INVALID_TYPE", itemPath, `${itemPath} must be a JSON object.`);
      continue;
    }
    checkUnknownKeys(ctx, entry, API_ROUTE_KEYS, itemPath);
    validateNonEmptyString(ctx, entry.name, `${itemPath}.name`, `${itemPath}.name`);
    if (entry.method !== undefined && entry.method !== "GET" && entry.method !== "HEAD") {
      addError(
        ctx,
        "CFG_INVALID_ENUM",
        `${itemPath}.method`,
        `${itemPath}.method must be "GET" or "HEAD".`,
      );
    }
    if (typeof entry.path !== "string" || !entry.path.startsWith("/") || entry.path.includes("\0")) {
      addError(
        ctx,
        "CFG_INVALID_VALUE",
        `${itemPath}.path`,
        `${itemPath}.path must be a string starting with "/".`,
      );
    }
    if (entry.owner !== "alice" && entry.owner !== "bob") {
      addError(
        ctx,
        "CFG_INVALID_ENUM",
        `${itemPath}.owner`,
        `${itemPath}.owner must be "alice" or "bob".`,
      );
    }
    if (entry.expectedOwnerStatus !== undefined) {
      if (
        typeof entry.expectedOwnerStatus !== "number" ||
        !Number.isInteger(entry.expectedOwnerStatus) ||
        entry.expectedOwnerStatus < 100 ||
        entry.expectedOwnerStatus > 599
      ) {
        addError(
          ctx,
          "CFG_INVALID_VALUE",
          `${itemPath}.expectedOwnerStatus`,
          `${itemPath}.expectedOwnerStatus must be an HTTP status integer between 100 and 599.`,
        );
      }
    }
    if (entry.allowedDenyStatuses !== undefined) {
      if (!Array.isArray(entry.allowedDenyStatuses) || entry.allowedDenyStatuses.length === 0) {
        addError(
          ctx,
          "CFG_INVALID_VALUE",
          `${itemPath}.allowedDenyStatuses`,
          `${itemPath}.allowedDenyStatuses must be a non-empty array of HTTP status integers.`,
        );
      } else {
        for (const [sIdx, status] of entry.allowedDenyStatuses.entries()) {
          if (
            typeof status !== "number" ||
            !Number.isInteger(status) ||
            status < 100 ||
            status > 599
          ) {
            addError(
              ctx,
              "CFG_INVALID_VALUE",
              `${itemPath}.allowedDenyStatuses[${sIdx}]`,
              `${itemPath}.allowedDenyStatuses[${sIdx}] must be an integer between 100 and 599.`,
            );
          }
        }
      }
    }
  }
}

function validateSecretsBlock(ctx: ValidationContext, value: unknown, path: string): void {
  if (!isPlainObject(value)) {
    addError(ctx, "CFG_INVALID_TYPE", path, `${path} must be a JSON object.`);
    return;
  }
  checkUnknownKeys(ctx, value, SECRETS_KEYS, path, { forbidInlineSecrets: true });
  if (value.enabled !== undefined && typeof value.enabled !== "boolean") {
    addError(ctx, "CFG_INVALID_TYPE", `${path}.enabled`, `${path}.enabled must be a boolean.`);
  }
  if (value.scanPaths !== undefined) {
    validateRelativePathArray(ctx, value.scanPaths, `${path}.scanPaths`);
  }
  if (value.ignorePaths !== undefined) {
    validateRelativePathArray(ctx, value.ignorePaths, `${path}.ignorePaths`);
  }
}

function validateDecoyBlock(ctx: ValidationContext, value: unknown, path: string): void {
  if (!isPlainObject(value)) {
    addError(ctx, "CFG_INVALID_TYPE", path, `${path} must be a JSON object.`);
    return;
  }
  checkUnknownKeys(ctx, value, DECOY_KEYS, path, { forbidInlineSecrets: true });
  if (value.enabled !== undefined && typeof value.enabled !== "boolean") {
    addError(ctx, "CFG_INVALID_TYPE", `${path}.enabled`, `${path}.enabled must be a boolean.`);
  }
  if (value.environment !== undefined) {
    validateNonEmptyString(ctx, value.environment, `${path}.environment`, `${path}.environment`);
  }
  if (value.killSwitchFile !== undefined) {
    validateNonEmptyString(
      ctx,
      value.killSwitchFile,
      `${path}.killSwitchFile`,
      `${path}.killSwitchFile`,
    );
  }
  if (value.packs !== undefined) {
    if (!Array.isArray(value.packs)) {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.packs`, `${path}.packs must be an array.`);
    } else {
      const seen = new Set<string>();
      for (const [idx, pack] of value.packs.entries()) {
        if (typeof pack !== "string" || !DECOY_PACK_SET.has(pack)) {
          addError(
            ctx,
            "CFG_INVALID_ENUM",
            `${path}.packs[${idx}]`,
            `${path}.packs[${idx}] is unsupported (supported: ${SUPPORTED_DECOY_PACK_LIST.join(", ")}).`,
          );
          continue;
        }
        if (seen.has(pack)) {
          addError(
            ctx,
            "CFG_DUPLICATE_VALUE",
            `${path}.packs[${idx}]`,
            `Duplicate decoy pack "${pack}" in ${path}.packs.`,
          );
        }
        seen.add(pack);
      }
    }
  }
  if (value.stacks !== undefined) {
    validateNonEmptyStringArray(ctx, value.stacks, `${path}.stacks`);
  }
  if (value.scenarios !== undefined) {
    validateNonEmptyStringArray(ctx, value.scenarios, `${path}.scenarios`);
  }
  if (value.disabledScenarios !== undefined) {
    validateNonEmptyStringArray(ctx, value.disabledScenarios, `${path}.disabledScenarios`);
  }
  if (value.maxActiveScenarios !== undefined) {
    if (
      typeof value.maxActiveScenarios !== "number" ||
      !Number.isInteger(value.maxActiveScenarios) ||
      value.maxActiveScenarios < 1
    ) {
      addError(
        ctx,
        "CFG_INVALID_VALUE",
        `${path}.maxActiveScenarios`,
        `${path}.maxActiveScenarios must be a positive integer.`,
      );
    }
  }
  if (value.customScenariosDir !== undefined) {
    validateRelativePathField(ctx, value.customScenariosDir, `${path}.customScenariosDir`);
  }
}

function validateV010(ctx: ValidationContext, obj: Record<string, unknown>): void {
  checkUnknownKeys(ctx, obj, V010_TOP_KEYS, "");

  if (obj.$schema !== undefined) {
    validateNonEmptyString(ctx, obj.$schema, "$schema", "$schema");
  }
  validateNonEmptyString(ctx, obj.projectName, "projectName", "projectName");

  if (obj.migrationsDir !== undefined) {
    validateRelativePathField(ctx, obj.migrationsDir, "migrationsDir");
  }

  if (obj.privateTables !== undefined) {
    const count = validatePrivateTablesArray(ctx, obj.privateTables, "privateTables");
    if (
      count > 0 &&
      (typeof obj.migrationsDir !== "string" || obj.migrationsDir.trim() === "")
    ) {
      addError(
        ctx,
        "CFG_MISSING_REQUIRED",
        "migrationsDir",
        "migrationsDir is required when privateTables is non-empty.",
      );
    }
  }

  if (obj.secrets !== undefined) {
    validateSecretsBlock(ctx, obj.secrets, "secrets");
  }
  if (obj.scanPaths !== undefined) {
    validateRelativePathArray(ctx, obj.scanPaths, "scanPaths");
  }
  if (obj.ignorePaths !== undefined) {
    validateRelativePathArray(ctx, obj.ignorePaths, "ignorePaths");
  }

  if (obj.apiAuth !== undefined) {
    if (!isPlainObject(obj.apiAuth)) {
      addError(ctx, "CFG_INVALID_TYPE", "apiAuth", "apiAuth must be a JSON object.");
    } else {
      const api = obj.apiAuth;
      checkUnknownKeys(ctx, api, API_AUTH_V010_KEYS, "apiAuth");
      if (api.baseUrl !== undefined) validateSafeUrl(ctx, api.baseUrl, "apiAuth.baseUrl");
      if (api.baseUrlEnv !== undefined) validateEnvVarName(ctx, api.baseUrlEnv, "apiAuth.baseUrlEnv");
      if (api.aliceToken !== undefined) {
        if (typeof api.aliceToken !== "string" || api.aliceToken.trim() === "") {
          addError(
            ctx,
            "CFG_INVALID_TYPE",
            "apiAuth.aliceToken",
            "apiAuth.aliceToken must be a non-empty string (value redacted).",
          );
        } else {
          addWarning(
            ctx,
            "CFG_INLINE_SECRET_DEPRECATED",
            "apiAuth.aliceToken",
            "Inline apiAuth.aliceToken is deprecated and forbidden in schemaVersion 1.0 (value redacted). Use apiAuth.aliceTokenEnv instead.",
          );
        }
      }
      if (api.aliceTokenEnv !== undefined) {
        validateEnvVarName(ctx, api.aliceTokenEnv, "apiAuth.aliceTokenEnv");
      }
      if (api.bobToken !== undefined) {
        if (typeof api.bobToken !== "string" || api.bobToken.trim() === "") {
          addError(
            ctx,
            "CFG_INVALID_TYPE",
            "apiAuth.bobToken",
            "apiAuth.bobToken must be a non-empty string (value redacted).",
          );
        } else {
          addWarning(
            ctx,
            "CFG_INLINE_SECRET_DEPRECATED",
            "apiAuth.bobToken",
            "Inline apiAuth.bobToken is deprecated and forbidden in schemaVersion 1.0 (value redacted). Use apiAuth.bobTokenEnv instead.",
          );
        }
      }
      if (api.bobTokenEnv !== undefined) {
        validateEnvVarName(ctx, api.bobTokenEnv, "apiAuth.bobTokenEnv");
      }
      if (api.authHeader !== undefined) {
        validateNonEmptyString(ctx, api.authHeader, "apiAuth.authHeader", "apiAuth.authHeader");
      }
      if (api.authScheme !== undefined && typeof api.authScheme !== "string") {
        addError(ctx, "CFG_INVALID_TYPE", "apiAuth.authScheme", "apiAuth.authScheme must be a string.");
      }
      if (api.timeoutMs !== undefined) {
        validatePositiveNumber(ctx, api.timeoutMs, "apiAuth.timeoutMs");
      }
      validateApiAuthRoutes(ctx, api.routes, "apiAuth.routes");
    }
  }

  if (obj.scanners !== undefined) {
    if (!Array.isArray(obj.scanners)) {
      addError(ctx, "CFG_INVALID_TYPE", "scanners", "scanners must be an array.");
    } else {
      const seenTools = new Set<string>();
      for (const [idx, entry] of obj.scanners.entries()) {
        const itemPath = `scanners[${idx}]`;
        if (!isPlainObject(entry)) {
          addError(ctx, "CFG_INVALID_TYPE", itemPath, `${itemPath} must be a JSON object.`);
          continue;
        }
        const tool = entry.tool;
        if (typeof tool !== "string" || !SCANNER_SET.has(tool)) {
          addError(
            ctx,
            "CFG_INVALID_ENUM",
            `${itemPath}.tool`,
            `${itemPath}.tool is unsupported (supported: ${SUPPORTED_EXTERNAL_SCANNERS.join(", ")}).`,
          );
          continue;
        }
        const typedTool = tool as ExternalScannerTool;
        if (seenTools.has(typedTool)) {
          addError(
            ctx,
            "CFG_DUPLICATE_SCANNER",
            `${itemPath}.tool`,
            `Duplicate scanner "${typedTool}" in scanners array.`,
          );
        }
        seenTools.add(typedTool);

        const allowedKeys = new Set<string>(["tool", "required", "extraArgs", "timeoutMs"]);
        if (SEVERITY_SCANNERS.has(typedTool)) allowedKeys.add("minSeverity");
        if (typedTool === "nuclei") {
          allowedKeys.add("targetUrl");
          allowedKeys.add("targetUrlEnv");
        }
        checkUnknownKeys(ctx, entry, allowedKeys, itemPath);

        if (entry.required !== undefined && typeof entry.required !== "boolean") {
          addError(
            ctx,
            "CFG_INVALID_TYPE",
            `${itemPath}.required`,
            `${itemPath}.required must be a boolean.`,
          );
        }
        if (entry.minSeverity !== undefined) {
          if (typeof entry.minSeverity !== "string" || !SEVERITY_SET.has(entry.minSeverity)) {
            addError(
              ctx,
              "CFG_INVALID_ENUM",
              `${itemPath}.minSeverity`,
              `${itemPath}.minSeverity must be one of: ${SUPPORTED_SEVERITY_THRESHOLDS.join(", ")}.`,
            );
          }
        }
        if (entry.extraArgs !== undefined) {
          validateNonEmptyStringArray(ctx, entry.extraArgs, `${itemPath}.extraArgs`);
        }
        if (entry.timeoutMs !== undefined) {
          validatePositiveNumber(ctx, entry.timeoutMs, `${itemPath}.timeoutMs`);
        }
        if (typedTool === "nuclei") {
          if (entry.targetUrl !== undefined) {
            validateSafeUrl(ctx, entry.targetUrl, `${itemPath}.targetUrl`);
          }
          if (entry.targetUrlEnv !== undefined) {
            validateEnvVarName(ctx, entry.targetUrlEnv, `${itemPath}.targetUrlEnv`);
          }
        }
      }
    }
  }

  if (obj.decoy !== undefined) {
    validateDecoyBlock(ctx, obj.decoy, "decoy");
  }
}

function validateProgressiveModule(
  ctx: ValidationContext,
  moduleId: ProgressiveModuleId,
  value: unknown,
  path: string,
): void {
  if (!isPlainObject(value)) {
    addError(ctx, "CFG_INVALID_TYPE", path, `${path} must be a JSON object.`);
    return;
  }

  if (moduleId === "secrets") {
    validateSecretsBlock(ctx, value, path);
    return;
  }

  if (moduleId === "rls") {
    checkUnknownKeys(ctx, value, RLS_KEYS, path, { forbidInlineSecrets: true });
    if (value.enabled !== undefined && typeof value.enabled !== "boolean") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.enabled`, `${path}.enabled must be a boolean.`);
    }
    if (value.migrationsDir !== undefined) {
      validateRelativePathField(ctx, value.migrationsDir, `${path}.migrationsDir`);
    }
    if (value.privateTables !== undefined) {
      validatePrivateTablesArray(ctx, value.privateTables, `${path}.privateTables`);
    }
    return;
  }

  if (moduleId === "api-auth") {
    checkUnknownKeys(ctx, value, API_AUTH_V10_KEYS, path, { forbidInlineSecrets: true });
    if (value.enabled !== undefined && typeof value.enabled !== "boolean") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.enabled`, `${path}.enabled must be a boolean.`);
    }
    if (value.baseUrl !== undefined) validateSafeUrl(ctx, value.baseUrl, `${path}.baseUrl`);
    if (value.baseUrlEnv !== undefined) {
      validateEnvVarName(ctx, value.baseUrlEnv, `${path}.baseUrlEnv`);
    }
    if (value.aliceTokenEnv !== undefined) {
      validateEnvVarName(ctx, value.aliceTokenEnv, `${path}.aliceTokenEnv`);
    }
    if (value.bobTokenEnv !== undefined) {
      validateEnvVarName(ctx, value.bobTokenEnv, `${path}.bobTokenEnv`);
    }
    if (value.authHeader !== undefined) {
      validateNonEmptyString(ctx, value.authHeader, `${path}.authHeader`, `${path}.authHeader`);
    }
    if (value.authScheme !== undefined && typeof value.authScheme !== "string") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.authScheme`, `${path}.authScheme must be a string.`);
    }
    if (value.timeoutMs !== undefined) {
      validatePositiveNumber(ctx, value.timeoutMs, `${path}.timeoutMs`);
    }
    if (value.routes !== undefined) {
      validateApiAuthRoutes(ctx, value.routes, `${path}.routes`);
    }
    return;
  }

  if (moduleId === "gitleaks" || moduleId === "betterleaks") {
    checkUnknownKeys(ctx, value, SECRET_SCANNER_KEYS, path, { forbidInlineSecrets: true });
    if (value.enabled !== undefined && typeof value.enabled !== "boolean") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.enabled`, `${path}.enabled must be a boolean.`);
    }
    if (value.required !== undefined && typeof value.required !== "boolean") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.required`, `${path}.required must be a boolean.`);
    }
    if (value.extraArgs !== undefined) {
      validateNonEmptyStringArray(ctx, value.extraArgs, `${path}.extraArgs`);
    }
    if (value.timeoutMs !== undefined) {
      validatePositiveNumber(ctx, value.timeoutMs, `${path}.timeoutMs`);
    }
    return;
  }

  if (moduleId === "trivy" || moduleId === "opengrep" || moduleId === "semgrep") {
    checkUnknownKeys(ctx, value, SEVERITY_SCANNER_KEYS, path, { forbidInlineSecrets: true });
    if (value.enabled !== undefined && typeof value.enabled !== "boolean") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.enabled`, `${path}.enabled must be a boolean.`);
    }
    if (value.required !== undefined && typeof value.required !== "boolean") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.required`, `${path}.required must be a boolean.`);
    }
    if (value.minSeverity !== undefined) {
      if (typeof value.minSeverity !== "string" || !SEVERITY_SET.has(value.minSeverity)) {
        addError(
          ctx,
          "CFG_INVALID_ENUM",
          `${path}.minSeverity`,
          `${path}.minSeverity must be one of: ${SUPPORTED_SEVERITY_THRESHOLDS.join(", ")}.`,
        );
      }
    }
    if (value.extraArgs !== undefined) {
      validateNonEmptyStringArray(ctx, value.extraArgs, `${path}.extraArgs`);
    }
    if (value.timeoutMs !== undefined) {
      validatePositiveNumber(ctx, value.timeoutMs, `${path}.timeoutMs`);
    }
    return;
  }

  if (moduleId === "nuclei") {
    checkUnknownKeys(ctx, value, NUCLEI_KEYS, path, { forbidInlineSecrets: true });
    if (value.enabled !== undefined && typeof value.enabled !== "boolean") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.enabled`, `${path}.enabled must be a boolean.`);
    }
    if (value.required !== undefined && typeof value.required !== "boolean") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.required`, `${path}.required must be a boolean.`);
    }
    if (value.minSeverity !== undefined) {
      if (typeof value.minSeverity !== "string" || !SEVERITY_SET.has(value.minSeverity)) {
        addError(
          ctx,
          "CFG_INVALID_ENUM",
          `${path}.minSeverity`,
          `${path}.minSeverity must be one of: ${SUPPORTED_SEVERITY_THRESHOLDS.join(", ")}.`,
        );
      }
    }
    if (value.targetUrl !== undefined) {
      validateSafeUrl(ctx, value.targetUrl, `${path}.targetUrl`);
    }
    if (value.targetUrlEnv !== undefined) {
      validateEnvVarName(ctx, value.targetUrlEnv, `${path}.targetUrlEnv`);
    }
    if (value.extraArgs !== undefined) {
      validateNonEmptyStringArray(ctx, value.extraArgs, `${path}.extraArgs`);
    }
    if (value.timeoutMs !== undefined) {
      validatePositiveNumber(ctx, value.timeoutMs, `${path}.timeoutMs`);
    }
    return;
  }

  if (moduleId === "decoy") {
    validateDecoyBlock(ctx, value, path);
    return;
  }

  if (moduleId === "decoy-self-test") {
    checkUnknownKeys(ctx, value, DECOY_SELF_TEST_KEYS, path, { forbidInlineSecrets: true });
    if (value.enabled !== undefined && typeof value.enabled !== "boolean") {
      addError(ctx, "CFG_INVALID_TYPE", `${path}.enabled`, `${path}.enabled must be a boolean.`);
    }
    if (value.urlEnv !== undefined) {
      validateEnvVarName(ctx, value.urlEnv, `${path}.urlEnv`);
    }
    if (value.secretEnv !== undefined) {
      validateEnvVarName(ctx, value.secretEnv, `${path}.secretEnv`);
    }
    if (value.expectVersion !== undefined) {
      validateNonEmptyString(
        ctx,
        value.expectVersion,
        `${path}.expectVersion`,
        `${path}.expectVersion`,
      );
    }
  }
}

function validateProgressiveModulesMap(
  ctx: ValidationContext,
  value: unknown,
  path: string,
): void {
  if (!isPlainObject(value)) {
    addError(ctx, "CFG_INVALID_TYPE", path, `${path} must be a JSON object.`);
    return;
  }
  for (const key of Object.keys(value).sort(compareCodePoint)) {
    const modPath = `${path}.${key}`;
    if (!MODULE_ID_SET.has(key)) {
      addError(
        ctx,
        "CFG_UNSUPPORTED_MODULE",
        modPath,
        `Unsupported module "${formatSafeKeyLabel(key)}" (supported: ${PROGRESSIVE_MODULE_IDS.join(", ")}).`,
      );
      continue;
    }
    validateProgressiveModule(ctx, key as ProgressiveModuleId, value[key], modPath);
  }
}

function validateV10(ctx: ValidationContext, obj: Record<string, unknown>): void {
  checkUnknownKeys(ctx, obj, V10_TOP_KEYS, "", {
    forbidInlineSecrets: true,
    forbidPermissionElevation: true,
  });

  if (obj.$schema !== undefined) {
    validateNonEmptyString(ctx, obj.$schema, "$schema", "$schema");
  }
  validateNonEmptyString(ctx, obj.projectName, "projectName", "projectName");

  if (obj.modules !== undefined) {
    validateProgressiveModulesMap(ctx, obj.modules, "modules");
  }

  const normalizedRoots = new Map<string, { rawKey: string; modules?: ProgressiveModulesConfig }>();
  if (obj.roots !== undefined) {
    if (!isPlainObject(obj.roots)) {
      addError(ctx, "CFG_INVALID_TYPE", "roots", "roots must be a JSON object keyed by workspace-relative root paths.");
    } else {
      for (const rawRoot of Object.keys(obj.roots).sort(compareCodePoint)) {
        const rootPath = `roots.${rawRoot}`;
        const norm = normalizeWorkspaceRoot(rawRoot);
        if (!norm.ok) {
          addError(ctx, "CFG_INVALID_ROOT", rootPath, `Invalid root key "${rawRoot}": ${norm.error}`);
          continue;
        }
        const isDuplicate = normalizedRoots.has(norm.value);
        if (isDuplicate) {
          addError(
            ctx,
            "CFG_DUPLICATE_ROOT",
            rootPath,
            `Duplicate root "${norm.value}" (conflicts with "${normalizedRoots.get(norm.value)!.rawKey}").`,
          );
        }
        const entry = obj.roots[rawRoot];
        if (!isPlainObject(entry)) {
          addError(ctx, "CFG_INVALID_TYPE", rootPath, `${rootPath} must be a JSON object.`);
          continue;
        }
        checkUnknownKeys(ctx, entry, ROOT_KEYS, rootPath, {
          forbidInlineSecrets: true,
          forbidPermissionElevation: true,
        });
        if (entry.modules !== undefined) {
          validateProgressiveModulesMap(ctx, entry.modules, `${rootPath}.modules`);
        }
        if (!isDuplicate) {
          normalizedRoots.set(norm.value, {
            rawKey: rawRoot,
            modules: isPlainObject(entry.modules) ? (entry.modules as ProgressiveModulesConfig) : undefined,
          });
        }
      }
    }
  }

  if (obj.profiles !== undefined) {
    if (!isPlainObject(obj.profiles)) {
      addError(ctx, "CFG_INVALID_TYPE", "profiles", "profiles must be a JSON object.");
    } else {
      for (const profileName of Object.keys(obj.profiles).sort(compareCodePoint)) {
        const profilePath = `profiles.${profileName}`;
        if (!PROFILE_NAME_REGEX.test(profileName)) {
          addError(
            ctx,
            "CFG_INVALID_PROFILE_NAME",
            profilePath,
            `Invalid profile name "${profileName}" (must match ${PROFILE_NAME_PATTERN}).`,
          );
        }
        const entry = obj.profiles[profileName];
        if (!isPlainObject(entry)) {
          addError(ctx, "CFG_INVALID_TYPE", profilePath, `${profilePath} must be a JSON object.`);
          continue;
        }
        checkUnknownKeys(ctx, entry, PROFILE_KEYS, profilePath, { forbidInlineSecrets: true });

        if (entry.network !== undefined && typeof entry.network !== "boolean") {
          addError(
            ctx,
            "CFG_INVALID_TYPE",
            `${profilePath}.network`,
            `${profilePath}.network must be a boolean.`,
          );
        }

        const profileNetwork = entry.network === true;
        const listedModules = new Set<ProgressiveModuleId>();

        if (!Array.isArray(entry.modules)) {
          addError(
            ctx,
            "CFG_INVALID_TYPE",
            `${profilePath}.modules`,
            `${profilePath}.modules is required and must be an array of supported module IDs.`,
          );
        } else {
          if (entry.modules.length === 0) {
            addWarning(
              ctx,
              "CFG_EMPTY_PROFILE",
              `${profilePath}.modules`,
              `Profile "${profileName}" selects 0 modules; an empty execution plan evaluates as incomplete.`,
            );
          }
          for (const [idx, mod] of entry.modules.entries()) {
            const modPath = `${profilePath}.modules[${idx}]`;
            if (typeof mod !== "string" || !MODULE_ID_SET.has(mod)) {
              addError(
                ctx,
                "CFG_UNSUPPORTED_MODULE",
                modPath,
                `Unsupported module "${typeof mod === "string" ? formatSafeKeyLabel(mod) : String(mod)}" in ${profilePath}.modules (supported: ${PROGRESSIVE_MODULE_IDS.join(", ")}).`,
              );
              continue;
            }
            const typedMod = mod as ProgressiveModuleId;
            if (listedModules.has(typedMod)) {
              addError(
                ctx,
                "CFG_DUPLICATE_VALUE",
                modPath,
                `Duplicate module "${typedMod}" in ${profilePath}.modules.`,
              );
              continue;
            }
            listedModules.add(typedMod);

            if (MODULE_METADATA[typedMod].network && !profileNetwork) {
              addError(
                ctx,
                "CFG_NETWORK_MODULE_IN_OFFLINE_PROFILE",
                modPath,
                `Profile "${profileName}" has network=false and cannot enable network module "${typedMod}".`,
              );
            }
          }
        }

        if (entry.overrides !== undefined) {
          validateProgressiveModulesMap(ctx, entry.overrides, `${profilePath}.overrides`);
          if (isPlainObject(entry.overrides)) {
            for (const ovKey of Object.keys(entry.overrides).sort(compareCodePoint)) {
              if (!MODULE_ID_SET.has(ovKey)) continue;
              const typedMod = ovKey as ProgressiveModuleId;
              const ovPath = `${profilePath}.overrides.${ovKey}`;
              if (Array.isArray(entry.modules) && !listedModules.has(typedMod)) {
                addError(
                  ctx,
                  "CFG_PROFILE_OVERRIDE_UNLISTED_MODULE",
                  ovPath,
                  `Profile "${profileName}" defines overrides for "${ovKey}" which is not included in ${profilePath}.modules.`,
                );
              }
              const ovObj = entry.overrides[ovKey];
              if (isPlainObject(ovObj) && ovObj.enabled === false && listedModules.has(typedMod)) {
                addError(
                  ctx,
                  "CFG_PROFILE_CONFLICTING_ENABLE",
                  `${ovPath}.enabled`,
                  `Profile "${profileName}" lists "${ovKey}" in modules but sets enabled=false in overrides.`,
                );
              }
            }
          }
        }
      }
    }
  }

  // Cross-layer semantic checks for effective root combinations (without fabricating defaults)
  if (ctx.errors.length === 0) {
    const projectModules = isPlainObject(obj.modules)
      ? (obj.modules as ProgressiveModulesConfig)
      : undefined;

    const rootsToCheck = new Set<string>(["."]);
    for (const r of normalizedRoots.keys()) rootsToCheck.add(r);

    for (const rootName of [...rootsToCheck].sort(compareCodePoint)) {
      const rootModules = normalizedRoots.get(rootName)?.modules;

      // RLS: if privateTables is non-empty after merging project + root, migrationsDir is required.
      const effectiveTables = rootModules?.rls?.privateTables ?? projectModules?.rls?.privateTables;
      const effectiveMigrationsDir =
        rootModules?.rls?.migrationsDir ?? projectModules?.rls?.migrationsDir;
      if (
        Array.isArray(effectiveTables) &&
        effectiveTables.length > 0 &&
        (!effectiveMigrationsDir || effectiveMigrationsDir.trim() === "")
      ) {
        addError(
          ctx,
          "CFG_MISSING_REQUIRED",
          rootName === "." ? "modules.rls.migrationsDir" : `roots.${rootName}.modules.rls.migrationsDir`,
          `migrationsDir is required for root "${rootName}" when rls.privateTables is non-empty.`,
        );
      }

      // api-auth: if enabled on this root, routes must be present after merging project + root.
      const projectApi = projectModules?.["api-auth"];
      const rootApi = rootModules?.["api-auth"];
      if (projectApi !== undefined || rootApi !== undefined) {
        const effectiveEnabled = rootApi?.enabled ?? projectApi?.enabled ?? true;
        const effectiveRoutes = rootApi?.routes ?? projectApi?.routes;
        if (effectiveEnabled && (!Array.isArray(effectiveRoutes) || effectiveRoutes.length === 0)) {
          addError(
            ctx,
            "CFG_MISSING_REQUIRED",
            rootName === "."
              ? "modules.api-auth.routes"
              : `roots.${rootName}.modules.api-auth.routes`,
            `api-auth is enabled for root "${rootName}" without any declared routes.`,
          );
        }
      }
    }
  }
}

function sortDiagnostics(items: ConfigDiagnostic[]): ConfigDiagnostic[] {
  return [...items].sort((a, b) => {
    const byPath = compareCodePoint(a.path, b.path);
    if (byPath !== 0) return byPath;
    const byCode = compareCodePoint(a.code, b.code);
    if (byCode !== 0) return byCode;
    return compareCodePoint(a.message, b.message);
  });
}

function readConfigFileBounded(
  configPath: string,
): { ok: true; raw: string } | { ok: false; missing: boolean; error: string } {
  if (!existsSync(configPath)) {
    return {
      ok: false,
      missing: true,
      error: `Configuration file not found: ${configPath}`,
    };
  }

  let fd: number | undefined;
  try {
    fd = openSync(configPath, "r");
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return {
        ok: false,
        missing: false,
        error: `Configuration path is not a regular file: ${configPath}`,
      };
    }
    if (st.size > MAX_CONFIG_FILE_BYTES) {
      return {
        ok: false,
        missing: false,
        error: `Configuration file exceeds maximum allowed size (${MAX_CONFIG_FILE_BYTES} bytes).`,
      };
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    return { ok: true, raw: buf.subarray(0, offset).toString("utf8") };
  } catch (err) {
    return {
      ok: false,
      missing: false,
      error: redactSecretText(
        `Unable to read configuration file: ${err instanceof Error ? err.message : String(err)}`,
      ),
    };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }
}

/**
 * Validates an already-parsed configuration value offline against the local Luregate
 * 0.1.0 or progressive 1.0 schema and semantic rules.
 */
export function validateConfigObject(
  parsed: unknown,
  configPath = DEFAULT_CONFIG_FILENAME,
): ConfigValidationResult {
  const ctx: ValidationContext = { errors: [], warnings: [] };

  if (!isPlainObject(parsed)) {
    addError(ctx, "CFG_INVALID_TYPE", "$", "Configuration root must be a JSON object.");
    return {
      valid: false,
      configPath,
      errors: sortDiagnostics(ctx.errors),
      warnings: sortDiagnostics(ctx.warnings),
      guarantees: CONFIG_COMMAND_GUARANTEES,
    };
  }

  const rawVersion = parsed.schemaVersion;
  let schemaVersion: ConfigSchemaVersion | undefined;

  if (rawVersion === "0.1.0") {
    schemaVersion = "0.1.0";
    validateV010(ctx, parsed);
  } else if (rawVersion === "1.0") {
    schemaVersion = "1.0";
    validateV10(ctx, parsed);
  } else if (rawVersion === undefined) {
    addError(
      ctx,
      "CFG_MISSING_REQUIRED",
      "schemaVersion",
      'Missing required field "schemaVersion" (supported: "0.1.0", "1.0").',
    );
  } else {
    addError(
      ctx,
      "CFG_UNSUPPORTED_VERSION",
      "schemaVersion",
      `Unsupported schemaVersion "${redactSecretText(String(rawVersion))}" (supported: "0.1.0", "1.0").`,
    );
  }

  const errors = sortDiagnostics(ctx.errors);
  const warnings = sortDiagnostics(ctx.warnings);
  const valid = errors.length === 0 && schemaVersion !== undefined;

  return {
    valid,
    configPath,
    schemaVersion,
    config: valid ? (parsed as unknown as AnyLuregateConfig) : undefined,
    errors,
    warnings,
    guarantees: CONFIG_COMMAND_GUARANTEES,
  };
}

/**
 * Reads and validates a local Luregate configuration file offline with bounded I/O
 * and redacted diagnostics. Never executes scanners, touches the network, or writes files.
 */
export function validateConfigFile(
  targetDir: string,
  explicitConfigPath?: string,
): ConfigValidationResult {
  const configPath = explicitConfigPath
    ? resolve(explicitConfigPath)
    : resolve(targetDir, DEFAULT_CONFIG_FILENAME);

  const readRes = readConfigFileBounded(configPath);
  if (!readRes.ok) {
    return {
      valid: false,
      configPath,
      fileMissing: readRes.missing,
      errors: [
        {
          code: readRes.missing ? "CFG_FILE_NOT_FOUND" : "CFG_FILE_READ_ERROR",
          path: "$",
          message: readRes.error,
          severity: "error",
        },
      ],
      warnings: [],
      guarantees: CONFIG_COMMAND_GUARANTEES,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(readRes.raw);
  } catch (err) {
    return {
      valid: false,
      configPath,
      errors: [
        {
          code: "CFG_INVALID_JSON",
          path: "$",
          message: `Invalid JSON in configuration file: ${sanitizeJsonParseError(err)}`,
          severity: "error",
        },
      ],
      warnings: [],
      guarantees: CONFIG_COMMAND_GUARANTEES,
    };
  }

  return validateConfigObject(parsed, configPath);
}

export function formatConfigValidationTerminal(result: ConfigValidationResult): string {
  const lines: string[] = [];
  if (result.valid) {
    const project = result.config?.projectName ?? "unknown";
    lines.push(
      `✓ [OK] Configuration valid (${result.schemaVersion}) · project "${project}" · ${result.configPath}`,
    );
  } else {
    lines.push(
      `✕ [FAIL] Configuration validation failed (${result.errors.length} error(s)) · ${result.configPath}`,
    );
    for (const err of result.errors) {
      lines.push(`  - [${err.code}] ${err.path}: ${err.message}`);
    }
  }

  if (result.warnings.length > 0) {
    lines.push(`! [WARN] ${result.warnings.length} warning(s):`);
    for (const warn of result.warnings) {
      lines.push(`  - [${warn.code}] ${warn.path}: ${warn.message}`);
    }
  }

  return lines.join("\n");
}
