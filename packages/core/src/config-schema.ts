import type {
  ConfigSchemaVersion,
  DecoyPackName,
  ExternalScannerTool,
  ModuleExecutionSurface,
  ProgressiveModuleId,
  SeverityThreshold,
} from "./types.js";

export const CONFIG_JSON_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema";
export const CONFIG_JSON_SCHEMA_ID = "https://luregate.dev/schemas/luregate.config.schema.json";

export const SUPPORTED_CONFIG_SCHEMA_VERSIONS: readonly ConfigSchemaVersion[] = ["0.1.0", "1.0"];

export const SUPPORTED_SEVERITY_THRESHOLDS: readonly SeverityThreshold[] = [
  "critical",
  "high",
  "medium",
];

export const SUPPORTED_DECOY_PACK_LIST: readonly DecoyPackName[] = [
  "web-api",
  "ai-mcp",
  "canary-secrets",
  "infra-light",
];

export const SUPPORTED_EXTERNAL_SCANNERS: readonly ExternalScannerTool[] = [
  "gitleaks",
  "betterleaks",
  "trivy",
  "opengrep",
  "semgrep",
  "nuclei",
];

export const SEVERITY_SCANNERS: ReadonlySet<ExternalScannerTool> = new Set([
  "trivy",
  "opengrep",
  "semgrep",
  "nuclei",
]);

export const PROGRESSIVE_MODULE_IDS: readonly ProgressiveModuleId[] = [
  "secrets",
  "rls",
  "api-auth",
  "gitleaks",
  "betterleaks",
  "trivy",
  "opengrep",
  "semgrep",
  "nuclei",
  "decoy",
  "decoy-self-test",
];

export const ENV_VAR_NAME_PATTERN = "^[A-Z_][A-Z0-9_]*$";
export const PROFILE_NAME_PATTERN = "^[a-z0-9][a-z0-9_-]{0,63}$";

export interface ModuleMetadata {
  id: ProgressiveModuleId;
  executionSurface: ModuleExecutionSurface;
  filesystem: "none" | "read";
  network: boolean;
  subprocess: boolean;
  defaultTimeoutMs?: number;
  supportsMinSeverity?: boolean;
  supportsTargetUrl?: boolean;
  description: string;
}

export const MODULE_METADATA: Readonly<Record<ProgressiveModuleId, ModuleMetadata>> = {
  secrets: {
    id: "secrets",
    executionSurface: "gate-check",
    filesystem: "read",
    network: false,
    subprocess: false,
    description: "Built-in offline secret, browser variable, and MCP credential scanner.",
  },
  rls: {
    id: "rls",
    executionSurface: "gate-check",
    filesystem: "read",
    network: false,
    subprocess: false,
    description: "Static PostgreSQL / Supabase Row Level Security migration verifier.",
  },
  "api-auth": {
    id: "api-auth",
    executionSurface: "gate-check",
    filesystem: "none",
    network: true,
    subprocess: false,
    defaultTimeoutMs: 5000,
    description: "HTTP API authorization matrix (BOLA/IDOR) against explicit staging routes.",
  },
  gitleaks: {
    id: "gitleaks",
    executionSurface: "gate-check",
    filesystem: "read",
    network: false,
    subprocess: true,
    defaultTimeoutMs: 120_000,
    description: "External gitleaks secret scanner adapter.",
  },
  betterleaks: {
    id: "betterleaks",
    executionSurface: "gate-check",
    filesystem: "read",
    network: false,
    subprocess: true,
    defaultTimeoutMs: 120_000,
    description: "External betterleaks secret scanner adapter.",
  },
  trivy: {
    id: "trivy",
    executionSurface: "gate-check",
    filesystem: "read",
    network: false,
    subprocess: true,
    defaultTimeoutMs: 180_000,
    supportsMinSeverity: true,
    description: "External Trivy dependency vulnerability and IaC misconfiguration adapter.",
  },
  opengrep: {
    id: "opengrep",
    executionSurface: "gate-check",
    filesystem: "read",
    network: false,
    subprocess: true,
    defaultTimeoutMs: 180_000,
    supportsMinSeverity: true,
    description: "External Opengrep SAST adapter.",
  },
  semgrep: {
    id: "semgrep",
    executionSurface: "gate-check",
    filesystem: "read",
    network: false,
    subprocess: true,
    defaultTimeoutMs: 180_000,
    supportsMinSeverity: true,
    description: "External Semgrep SAST adapter.",
  },
  nuclei: {
    id: "nuclei",
    executionSurface: "gate-check",
    filesystem: "none",
    network: true,
    subprocess: true,
    defaultTimeoutMs: 180_000,
    supportsMinSeverity: true,
    supportsTargetUrl: true,
    description: "External Nuclei non-destructive staging scanner adapter.",
  },
  decoy: {
    id: "decoy",
    executionSurface: "runtime-decoy",
    filesystem: "read",
    network: false,
    subprocess: false,
    description: "Runtime decoy scenario pack and persona configuration for @luregate/decoy.",
  },
  "decoy-self-test": {
    id: "decoy-self-test",
    executionSurface: "cli-self-test",
    filesystem: "none",
    network: true,
    subprocess: false,
    description: "Staging decoy self-test target configuration for luregate self-test.",
  },
};

export type ConfigJsonSchemaTarget = "all" | ConfigSchemaVersion;

function buildSharedDefs(): Record<string, unknown> {
  return {
    NonEmptyString: {
      type: "string",
      minLength: 1,
      pattern: "\\S",
    },
    RelativePath: {
      type: "string",
      minLength: 1,
      pattern: "^(?:\\.|(?:\\./)?(?:[^\\u0000/\\\\]+(?:/[^\\u0000/\\\\]+)*)/?)$",
      not: {
        anyOf: [
          { pattern: "(^|/)\\.\\.(/|$)" },
          { pattern: "^[A-Za-z]:" },
        ],
      },
      description: "Workspace-relative POSIX path without '..' traversal or absolute prefixes.",
    },
    EnvVarName: {
      type: "string",
      pattern: ENV_VAR_NAME_PATTERN,
      description: "Environment variable name (never a raw secret value).",
    },
    HttpUrl: {
      type: "string",
      pattern: "^https?://[^\\s/@]+(?::[0-9]+)?(?:/[^\\s]*)?$",
      description: "HTTP or HTTPS URL without embedded username:password credentials.",
    },
    SeverityThreshold: {
      type: "string",
      enum: [...SUPPORTED_SEVERITY_THRESHOLDS],
    },
    DecoyPackName: {
      type: "string",
      enum: [...SUPPORTED_DECOY_PACK_LIST],
    },
    ModuleId: {
      type: "string",
      enum: [...PROGRESSIVE_MODULE_IDS],
    },
    PrivateTableRule: {
      type: "object",
      additionalProperties: false,
      required: ["table", "ownerColumn"],
      properties: {
        table: { $ref: "#/$defs/NonEmptyString" },
        schema: { $ref: "#/$defs/NonEmptyString" },
        ownerColumn: { $ref: "#/$defs/NonEmptyString" },
        label: { $ref: "#/$defs/NonEmptyString" },
        allowAnonRead: { type: "boolean" },
      },
    },
    ApiAuthRouteRule: {
      type: "object",
      additionalProperties: false,
      required: ["name", "path", "owner"],
      properties: {
        name: { $ref: "#/$defs/NonEmptyString" },
        method: { type: "string", enum: ["GET", "HEAD"] },
        path: {
          type: "string",
          pattern: "^/",
          description: "Request path starting with '/'.",
        },
        owner: { type: "string", enum: ["alice", "bob"] },
        expectedOwnerStatus: { type: "integer", minimum: 100, maximum: 599 },
        allowedDenyStatuses: {
          type: "array",
          minItems: 1,
          items: { type: "integer", minimum: 100, maximum: 599 },
        },
      },
    },
    ApiAuthV010: {
      type: "object",
      additionalProperties: false,
      required: ["routes"],
      properties: {
        baseUrl: { $ref: "#/$defs/HttpUrl" },
        baseUrlEnv: { $ref: "#/$defs/EnvVarName" },
        aliceToken: {
          $ref: "#/$defs/NonEmptyString",
          description: "Legacy 0.1.0 inline token (prefer aliceTokenEnv; disallowed in 1.0).",
        },
        aliceTokenEnv: { $ref: "#/$defs/EnvVarName" },
        bobToken: {
          $ref: "#/$defs/NonEmptyString",
          description: "Legacy 0.1.0 inline token (prefer bobTokenEnv; disallowed in 1.0).",
        },
        bobTokenEnv: { $ref: "#/$defs/EnvVarName" },
        authHeader: { $ref: "#/$defs/NonEmptyString" },
        authScheme: { type: "string" },
        timeoutMs: { type: "number", exclusiveMinimum: 0 },
        routes: {
          type: "array",
          minItems: 1,
          items: { $ref: "#/$defs/ApiAuthRouteRule" },
        },
      },
    },
    ExternalScannerV010: {
      oneOf: [
        {
          type: "object",
          additionalProperties: false,
          required: ["tool"],
          properties: {
            tool: { type: "string", enum: ["gitleaks", "betterleaks"] },
            required: { type: "boolean" },
            extraArgs: { type: "array", items: { $ref: "#/$defs/NonEmptyString" } },
            timeoutMs: { type: "number", exclusiveMinimum: 0 },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["tool"],
          properties: {
            tool: { type: "string", enum: ["trivy", "opengrep", "semgrep"] },
            required: { type: "boolean" },
            minSeverity: { $ref: "#/$defs/SeverityThreshold" },
            extraArgs: { type: "array", items: { $ref: "#/$defs/NonEmptyString" } },
            timeoutMs: { type: "number", exclusiveMinimum: 0 },
          },
        },
        {
          type: "object",
          additionalProperties: false,
          required: ["tool"],
          properties: {
            tool: { const: "nuclei" },
            required: { type: "boolean" },
            minSeverity: { $ref: "#/$defs/SeverityThreshold" },
            targetUrl: { $ref: "#/$defs/HttpUrl" },
            targetUrlEnv: { $ref: "#/$defs/EnvVarName" },
            extraArgs: { type: "array", items: { $ref: "#/$defs/NonEmptyString" } },
            timeoutMs: { type: "number", exclusiveMinimum: 0 },
          },
        },
      ],
    },
    DecoyModuleConfig: {
      type: "object",
      additionalProperties: false,
      properties: {
        enabled: { type: "boolean" },
        environment: { $ref: "#/$defs/NonEmptyString" },
        killSwitchFile: { $ref: "#/$defs/NonEmptyString" },
        packs: {
          type: "array",
          items: { $ref: "#/$defs/DecoyPackName" },
          uniqueItems: true,
        },
        stacks: {
          type: "array",
          items: { $ref: "#/$defs/NonEmptyString" },
        },
        scenarios: {
          type: "array",
          items: { $ref: "#/$defs/NonEmptyString" },
        },
        disabledScenarios: {
          type: "array",
          items: { $ref: "#/$defs/NonEmptyString" },
        },
        maxActiveScenarios: { type: "integer", minimum: 1 },
        customScenariosDir: { $ref: "#/$defs/RelativePath" },
      },
    },
    SecretsModuleConfig: {
      type: "object",
      additionalProperties: false,
      properties: {
        enabled: { type: "boolean" },
        scanPaths: { type: "array", items: { $ref: "#/$defs/RelativePath" } },
        ignorePaths: { type: "array", items: { $ref: "#/$defs/RelativePath" } },
      },
    },
    RlsModuleConfig: {
      type: "object",
      additionalProperties: false,
      properties: {
        enabled: { type: "boolean" },
        migrationsDir: { $ref: "#/$defs/RelativePath" },
        privateTables: {
          type: "array",
          items: { $ref: "#/$defs/PrivateTableRule" },
        },
      },
    },
    ApiAuthModuleConfig: {
      type: "object",
      additionalProperties: false,
      properties: {
        enabled: { type: "boolean" },
        baseUrl: { $ref: "#/$defs/HttpUrl" },
        baseUrlEnv: { $ref: "#/$defs/EnvVarName" },
        aliceTokenEnv: { $ref: "#/$defs/EnvVarName" },
        bobTokenEnv: { $ref: "#/$defs/EnvVarName" },
        authHeader: { $ref: "#/$defs/NonEmptyString" },
        authScheme: { type: "string" },
        timeoutMs: { type: "number", exclusiveMinimum: 0 },
        routes: {
          type: "array",
          minItems: 1,
          items: { $ref: "#/$defs/ApiAuthRouteRule" },
        },
      },
    },
    SecretScannerModuleConfig: {
      type: "object",
      additionalProperties: false,
      properties: {
        enabled: { type: "boolean" },
        required: { type: "boolean" },
        extraArgs: { type: "array", items: { $ref: "#/$defs/NonEmptyString" } },
        timeoutMs: { type: "number", exclusiveMinimum: 0 },
      },
    },
    SeverityScannerModuleConfig: {
      type: "object",
      additionalProperties: false,
      properties: {
        enabled: { type: "boolean" },
        required: { type: "boolean" },
        minSeverity: { $ref: "#/$defs/SeverityThreshold" },
        extraArgs: { type: "array", items: { $ref: "#/$defs/NonEmptyString" } },
        timeoutMs: { type: "number", exclusiveMinimum: 0 },
      },
    },
    NucleiModuleConfig: {
      type: "object",
      additionalProperties: false,
      properties: {
        enabled: { type: "boolean" },
        required: { type: "boolean" },
        minSeverity: { $ref: "#/$defs/SeverityThreshold" },
        targetUrl: { $ref: "#/$defs/HttpUrl" },
        targetUrlEnv: { $ref: "#/$defs/EnvVarName" },
        extraArgs: { type: "array", items: { $ref: "#/$defs/NonEmptyString" } },
        timeoutMs: { type: "number", exclusiveMinimum: 0 },
      },
    },
    DecoySelfTestModuleConfig: {
      type: "object",
      additionalProperties: false,
      properties: {
        enabled: { type: "boolean" },
        urlEnv: { $ref: "#/$defs/EnvVarName" },
        secretEnv: { $ref: "#/$defs/EnvVarName" },
        expectVersion: { $ref: "#/$defs/NonEmptyString" },
      },
    },
    ProgressiveModulesMap: {
      type: "object",
      additionalProperties: false,
      properties: {
        secrets: { $ref: "#/$defs/SecretsModuleConfig" },
        rls: { $ref: "#/$defs/RlsModuleConfig" },
        "api-auth": { $ref: "#/$defs/ApiAuthModuleConfig" },
        gitleaks: { $ref: "#/$defs/SecretScannerModuleConfig" },
        betterleaks: { $ref: "#/$defs/SecretScannerModuleConfig" },
        trivy: { $ref: "#/$defs/SeverityScannerModuleConfig" },
        opengrep: { $ref: "#/$defs/SeverityScannerModuleConfig" },
        semgrep: { $ref: "#/$defs/SeverityScannerModuleConfig" },
        nuclei: { $ref: "#/$defs/NucleiModuleConfig" },
        decoy: { $ref: "#/$defs/DecoyModuleConfig" },
        "decoy-self-test": { $ref: "#/$defs/DecoySelfTestModuleConfig" },
      },
    },
    ProgressiveRootConfig: {
      type: "object",
      additionalProperties: false,
      properties: {
        modules: { $ref: "#/$defs/ProgressiveModulesMap" },
      },
    },
    ProgressiveProfileConfig: {
      type: "object",
      additionalProperties: false,
      required: ["modules"],
      properties: {
        modules: {
          type: "array",
          items: { $ref: "#/$defs/ModuleId" },
          uniqueItems: true,
        },
        network: {
          type: "boolean",
          default: false,
          description: "Declares whether this profile requests network access. Enforced by the trusted runner.",
        },
        overrides: { $ref: "#/$defs/ProgressiveModulesMap" },
      },
    },
    ConfigV010: {
      type: "object",
      additionalProperties: false,
      required: ["schemaVersion", "projectName"],
      properties: {
        $schema: { $ref: "#/$defs/NonEmptyString" },
        schemaVersion: { const: "0.1.0" },
        projectName: { $ref: "#/$defs/NonEmptyString" },
        migrationsDir: { $ref: "#/$defs/RelativePath" },
        privateTables: {
          type: "array",
          items: { $ref: "#/$defs/PrivateTableRule" },
        },
        secrets: { $ref: "#/$defs/SecretsModuleConfig" },
        scanPaths: { type: "array", items: { $ref: "#/$defs/RelativePath" } },
        ignorePaths: { type: "array", items: { $ref: "#/$defs/RelativePath" } },
        apiAuth: { $ref: "#/$defs/ApiAuthV010" },
        scanners: {
          type: "array",
          items: { $ref: "#/$defs/ExternalScannerV010" },
        },
        decoy: { $ref: "#/$defs/DecoyModuleConfig" },
      },
      if: {
        properties: {
          privateTables: { type: "array", minItems: 1 },
        },
        required: ["privateTables"],
      },
      then: {
        required: ["migrationsDir"],
      },
    },
    ConfigV10: {
      type: "object",
      additionalProperties: false,
      required: ["schemaVersion", "projectName"],
      properties: {
        $schema: { $ref: "#/$defs/NonEmptyString" },
        schemaVersion: { const: "1.0" },
        projectName: { $ref: "#/$defs/NonEmptyString" },
        modules: { $ref: "#/$defs/ProgressiveModulesMap" },
        roots: {
          type: "object",
          propertyNames: { $ref: "#/$defs/RelativePath" },
          additionalProperties: { $ref: "#/$defs/ProgressiveRootConfig" },
        },
        profiles: {
          type: "object",
          propertyNames: {
            type: "string",
            pattern: PROFILE_NAME_PATTERN,
          },
          additionalProperties: { $ref: "#/$defs/ProgressiveProfileConfig" },
        },
      },
    },
  };
}

/**
 * Returns the local Draft 2020-12 JSON Schema for Luregate configuration files.
 * Purely offline and deterministic — no network access or repository files required.
 */
export function getConfigJsonSchema(
  target: ConfigJsonSchemaTarget = "all",
): Record<string, unknown> {
  const defs = buildSharedDefs();

  if (target === "0.1.0") {
    return {
      $schema: CONFIG_JSON_SCHEMA_DRAFT,
      $id: "https://luregate.dev/schemas/luregate.config.0.1.0.schema.json",
      title: "Luregate Configuration (0.1.0)",
      description: "Local JSON Schema for Luregate 0.1.0 configuration files.",
      $ref: "#/$defs/ConfigV010",
      $defs: defs,
    };
  }

  if (target === "1.0") {
    return {
      $schema: CONFIG_JSON_SCHEMA_DRAFT,
      $id: "https://luregate.dev/schemas/luregate.config.1.0.schema.json",
      title: "Luregate Configuration (1.0 Progressive)",
      description: "Local JSON Schema for Luregate 1.0 progressive configuration files.",
      $ref: "#/$defs/ConfigV10",
      $defs: defs,
    };
  }

  return {
    $schema: CONFIG_JSON_SCHEMA_DRAFT,
    $id: CONFIG_JSON_SCHEMA_ID,
    title: "Luregate Configuration",
    description:
      "Local JSON Schema for Luregate 0.1.0 and progressive 1.0 configuration files. Only settings supported by Luregate are accepted.",
    oneOf: [{ $ref: "#/$defs/ConfigV010" }, { $ref: "#/$defs/ConfigV10" }],
    $defs: defs,
  };
}

export function formatConfigJsonSchema(target: ConfigJsonSchemaTarget = "all"): string {
  return `${JSON.stringify(getConfigJsonSchema(target), null, 2)}\n`;
}
