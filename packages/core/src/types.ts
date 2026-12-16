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

export interface Finding {
  ruleId: string;
  category: FindingCategory;
  status: FindingStatus;
  severity: Severity;
  title: string;
  summary: string;
  evidence: string;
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
  coverageLimits: string[];
}
