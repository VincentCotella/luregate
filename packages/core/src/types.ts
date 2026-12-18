/**
 * Overall report verdict (maps directly to CLI exit codes: 0=pass, 1=fail, 2=incomplete).
 * Kept as a 3-way union for backwards compatibility with report consumers.
 */
export type CheckStatus = "pass" | "fail" | "incomplete";

/**
 * Per-check / per-finding execution status.
 * Distinguishes optional skipped checks ("skipped") from verified executions ("pass").
 */
export type FindingStatus = CheckStatus | "skipped";

export type Severity = "critical" | "high" | "medium" | "info";

export type FindingCategory = "rls" | "secrets" | "api-auth" | "scanner" | "config";

export interface PrivateTableRule {
  table: string;
  schema?: string;
  ownerColumn: string;
  label?: string;
  allowAnonRead?: boolean;
}

export interface ApiAuthRouteRule {
  name: string;
  method?: "GET" | "HEAD";
  path: string;
  owner: "alice" | "bob";
  expectedOwnerStatus?: number;
  allowedDenyStatuses?: number[];
}

export interface ApiAuthConfig {
  baseUrl?: string;
  baseUrlEnv?: string;
  aliceToken?: string;
  aliceTokenEnv?: string;
  bobToken?: string;
  bobTokenEnv?: string;
  authHeader?: string;
  authScheme?: string;
  timeoutMs?: number;
  routes: ApiAuthRouteRule[];
}

export type ExternalScannerTool =
  | "gitleaks"
  | "betterleaks"
  | "trivy"
  | "opengrep"
  | "semgrep"
  | "nuclei";

export interface ExternalScannerConfig {
  tool: ExternalScannerTool;
  required?: boolean;
  minSeverity?: "critical" | "high" | "medium";
  targetUrl?: string;
  targetUrlEnv?: string;
  extraArgs?: string[];
  timeoutMs?: number;
}

export type DecoyPackName = "web-api" | "ai-mcp" | "canary-secrets" | "infra-light";

export interface LuregateDecoyBlockConfig {
  enabled?: boolean;
  environment?: string;
  killSwitchFile?: string;
  packs?: DecoyPackName[];
  stacks?: string[];
  scenarios?: string[];
  disabledScenarios?: string[];
  maxActiveScenarios?: number;
  customScenariosDir?: string;
}

export interface LuregateConfig {
  $schema?: string;
  schemaVersion: "0.1.0";
  projectName: string;
  /** Optional Supabase/PostgreSQL RLS config (not required for non-Supabase stacks) */
  migrationsDir?: string;
  privateTables?: PrivateTableRule[];
  /** Optional offline secret scanning tuning (enabled by default) */
  secrets?: {
    enabled?: boolean;
    scanPaths?: string[];
    ignorePaths?: string[];
  };
  scanPaths?: string[];
  ignorePaths?: string[];
  /** Optional stack-agnostic HTTP API authorization matrix (BOLA/IDOR) */
  apiAuth?: ApiAuthConfig;
  /** Optional external OSS scanner adapters (gitleaks, trivy, opengrep, semgrep, nuclei) */
  scanners?: ExternalScannerConfig[];
  /** Optional runtime decoy scenario packs & stack persona configuration */
  decoy?: LuregateDecoyBlockConfig;
}

export type ConfigSchemaVersion = "0.1.0" | "1.0";

export type SeverityThreshold = "critical" | "high" | "medium";

export type ProgressiveModuleId =
  | "secrets"
  | "rls"
  | "api-auth"
  | "gitleaks"
  | "betterleaks"
  | "trivy"
  | "opengrep"
  | "semgrep"
  | "nuclei"
  | "decoy"
  | "decoy-self-test";

export type ModuleExecutionSurface = "gate-check" | "cli-self-test" | "runtime-decoy";

export interface SecretsModuleConfig {
  enabled?: boolean;
  scanPaths?: string[];
  ignorePaths?: string[];
}

export interface RlsModuleConfig {
  enabled?: boolean;
  migrationsDir?: string;
  privateTables?: PrivateTableRule[];
}

export interface ApiAuthModuleConfig {
  enabled?: boolean;
  baseUrl?: string;
  baseUrlEnv?: string;
  aliceTokenEnv?: string;
  bobTokenEnv?: string;
  authHeader?: string;
  authScheme?: string;
  timeoutMs?: number;
  routes?: ApiAuthRouteRule[];
}

export interface SecretScannerModuleConfig {
  enabled?: boolean;
  required?: boolean;
  extraArgs?: string[];
  timeoutMs?: number;
}

export interface SeverityScannerModuleConfig {
  enabled?: boolean;
  required?: boolean;
  minSeverity?: SeverityThreshold;
  extraArgs?: string[];
  timeoutMs?: number;
}

export interface NucleiModuleConfig {
  enabled?: boolean;
  required?: boolean;
  minSeverity?: SeverityThreshold;
  targetUrl?: string;
  targetUrlEnv?: string;
  extraArgs?: string[];
  timeoutMs?: number;
}

export interface DecoySelfTestModuleConfig {
  enabled?: boolean;
  urlEnv?: string;
  secretEnv?: string;
  expectVersion?: string;
}

export interface ProgressiveModulesConfig {
  secrets?: SecretsModuleConfig;
  rls?: RlsModuleConfig;
  "api-auth"?: ApiAuthModuleConfig;
  gitleaks?: SecretScannerModuleConfig;
  betterleaks?: SecretScannerModuleConfig;
  trivy?: SeverityScannerModuleConfig;
  opengrep?: SeverityScannerModuleConfig;
  semgrep?: SeverityScannerModuleConfig;
  nuclei?: NucleiModuleConfig;
  decoy?: LuregateDecoyBlockConfig;
  "decoy-self-test"?: DecoySelfTestModuleConfig;
}

export interface ProgressiveRootConfig {
  modules?: ProgressiveModulesConfig;
}

export interface ProgressiveProfileConfig {
  modules: ProgressiveModuleId[];
  network?: boolean;
  overrides?: ProgressiveModulesConfig;
}

export interface ProgressiveLuregateConfig {
  $schema?: string;
  schemaVersion: "1.0";
  projectName: string;
  modules?: ProgressiveModulesConfig;
  roots?: Record<string, ProgressiveRootConfig>;
  profiles?: Record<string, ProgressiveProfileConfig>;
}

export type AnyLuregateConfig = LuregateConfig | ProgressiveLuregateConfig;

export type ConfigDiagnosticSeverity = "error" | "warning";

export interface ConfigDiagnostic {
  code: string;
  path: string;
  message: string;
  severity: ConfigDiagnosticSeverity;
}

export interface ConfigCommandGuarantees {
  offline: true;
  filesWritten: false;
  scannersExecuted: false;
  permissionElevation: false;
  secretsExposed: false;
}

export interface ConfigValidationResult {
  valid: boolean;
  configPath: string;
  fileMissing?: boolean;
  schemaVersion?: ConfigSchemaVersion;
  config?: AnyLuregateConfig;
  errors: ConfigDiagnostic[];
  warnings: ConfigDiagnostic[];
  guarantees: ConfigCommandGuarantees;
}

export type ConfigLayerSource =
  | "defaults"
  | "project"
  | `root:${string}`
  | `profile:${string}`;

export interface ExplainedLayerValue {
  source: ConfigLayerSource;
  value: unknown;
}

export interface ExplainedSetting {
  key: string;
  value: unknown;
  source: ConfigLayerSource;
  overriddenLayers: ExplainedLayerValue[];
}

export interface ModuleCapabilities {
  filesystem: "none" | "read";
  network: boolean;
  subprocess: boolean;
  envVars: string[];
}

export interface ExplainedModule {
  id: ProgressiveModuleId;
  executionSurface: ModuleExecutionSurface;
  enabled: boolean;
  configured: boolean;
  statusReason: string;
  capabilities: ModuleCapabilities;
  settings: ExplainedSetting[];
}

export interface ExplainedRoot {
  root: string;
  profile: string | null;
  precedenceOrder: ["defaults", "project", "root", "profile"];
  network: {
    requested: boolean;
    source: ConfigLayerSource;
    runnerBoundRequired: boolean;
    note: string;
  };
  requiredCapabilities: {
    filesystem: "none" | "read";
    network: boolean;
    subprocess: boolean;
    envVars: string[];
  };
  activeModules: ProgressiveModuleId[];
  modules: ExplainedModule[];
  warnings: ConfigDiagnostic[];
}

export interface ConfigExplainResult {
  ok: boolean;
  configPath: string;
  fileMissing?: boolean;
  schemaVersion?: ConfigSchemaVersion;
  projectName?: string;
  precedenceOrder: ["defaults", "project", "root", "profile"];
  availableRoots: string[];
  availableProfiles: string[];
  selectedRoot: string | null;
  selectedProfile: string | null;
  roots: ExplainedRoot[];
  errors: ConfigDiagnostic[];
  warnings: ConfigDiagnostic[];
  guarantees: ConfigCommandGuarantees;
}

export interface ConfigMigrationChange {
  kind: "version" | "move" | "transform" | "add" | "redact-remove";
  from?: string;
  to?: string;
  summary: string;
}

export interface ConfigMigrationPreviewResult {
  ok: boolean;
  configPath: string;
  fileMissing?: boolean;
  status?: "preview" | "up-to-date";
  fromVersion?: ConfigSchemaVersion;
  toVersion?: "1.0";
  mutated: false;
  changes: ConfigMigrationChange[];
  warnings: ConfigDiagnostic[];
  errors: ConfigDiagnostic[];
  previewConfig?: ProgressiveLuregateConfig;
  previewJson?: string;
  guarantees: ConfigCommandGuarantees;
}

export type CheckEvidenceKind =
  | "static-sql"
  | "live-database"
  | "http-status"
  | "secret-scan"
  | "external-scanner"
  | "configuration";

/** Scope of a run, independent of the pass/fail verdict and finding counts. */
export interface CheckCoverage {
  kind: CheckEvidenceKind;
  status: "ran" | "skipped" | "incomplete" | "needs-configuration" | "not-run";
  tool?: string;
  detail?: string;
}

export interface Finding {
  ruleId: string;
  category: FindingCategory;
  status: FindingStatus;
  severity: Severity;
  title: string;
  summary: string;
  evidence: string;
  evidenceKind?: CheckEvidenceKind;
  needsConfiguration?: boolean;
  sourceTool?: string;
  file?: string;
  line?: number;
  assistantPrompt?: string;
}

export interface CheckReport {
  schemaVersion: "0.1.0";
  toolVersion: "0.1.0";
  generatedAt: string;
  targetDir: string;
  projectName: string;
  overallStatus: CheckStatus;
  summary: {
    totalChecks: number;
    passed: number;
    failed: number;
    incomplete: number;
    skipped: number;
  };
  findings: Finding[];
  /** Absent on reports saved before coverage was recorded. */
  coverage?: CheckCoverage[];
  coverageLimits: string[];
}
