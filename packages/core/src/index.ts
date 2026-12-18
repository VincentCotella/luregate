import { resolve } from "node:path";
import { loadConfig } from "./config.js";
import { runApiAuthChecks, type FetchLike } from "./checks/api-auth.js";
import { runRlsChecks } from "./checks/rls.js";
import {
  runExternalScanners,
  type ExternalScannerDeps,
  type ScannerCommandOptions,
  type ScannerCommandResult,
  type ScannerCommandRunner,
} from "./checks/scanners.js";
import { runSecretChecks } from "./checks/secrets.js";
import { buildReport } from "./report.js";
import type { CheckReport, Finding, LuregateConfig } from "./types.js";

export * from "./types.js";
export * from "./config.js";
export * from "./config-redact.js";
export * from "./config-schema.js";
export * from "./config-validate.js";
export * from "./config-explain.js";
export * from "./config-migrate.js";
export * from "./report.js";
export * from "./sarif.js";
export * from "./theme.js";
export * from "./workflows.js";
export * from "./detection.js";
export * from "./guidance.js";
export * from "./staged.js";
export * from "./hooks.js";
export * from "./init.js";
export { runRlsChecks, generatePgTapSql } from "./checks/rls.js";
export {
  runSecretChecks,
  scanSecretContent,
  isInspectableSecretFile,
  redactValue,
  DEFAULT_SECRET_IGNORE_DIRS,
  MAX_SECRET_FILE_BYTES,
} from "./checks/secrets.js";
export { runApiAuthChecks, type FetchLike } from "./checks/api-auth.js";
export {
  runExternalScanners,
  isScannerBinaryAvailable,
  parseGitleaksJson,
  parseTrivyJson,
  parseOpengrepJson,
  parseNucleiJsonl,
  type ExternalScannerDeps,
  type ScannerCommandOptions,
  type ScannerCommandResult,
  type ScannerCommandRunner,
} from "./checks/scanners.js";

export interface RunChecksOptions {
  targetDir: string;
  configPath?: string;
  env?: Record<string, string | undefined>;
  fetchFn?: FetchLike;
  scannerCommandRunner?: ScannerCommandRunner;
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

function collectOfflineFindings(
  targetDir: string,
  config: LuregateConfig,
  options: RunChecksOptions,
): Finding[] {
  const findings: Finding[] = [];

  if (config.privateTables && config.privateTables.length > 0 && config.migrationsDir) {
    findings.push(
      ...runRlsChecks(targetDir, config.migrationsDir, config.privateTables),
    );
  }

  const secretsEnabled = config.secrets?.enabled ?? true;
  if (secretsEnabled) {
    findings.push(
      ...runSecretChecks(
        targetDir,
        config.secrets?.scanPaths ?? config.scanPaths,
        config.secrets?.ignorePaths ?? config.ignorePaths,
      ),
    );
  }

  if (config.scanners && config.scanners.length > 0) {
    findings.push(
      ...runExternalScanners(targetDir, config.scanners, {
        runCommand: options.scannerCommandRunner,
        env: options.env,
      }),
    );
  }

  return findings;
}

function ensureExecutedChecks(
  findings: Finding[],
  context: { hasUnrunApiAuth: boolean },
): Finding[] {
  if (findings.length === 0) {
    return [
      {
        ruleId: "CFG-02",
        category: "config",
        status: "incomplete",
        severity: "high",
        title: "No checks were executed (empty check plan)",
        summary: context.hasUnrunApiAuth
          ? "No offline checks were enabled in luregate.config.json; apiAuth routes require the async runner (runChecksAsync)."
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
        summary: context.hasUnrunApiAuth
          ? `All ${findings.length} offline check(s) were skipped; apiAuth routes require the async runner (runChecksAsync).`
          : `All ${findings.length} configured check(s) were skipped. A run with zero executed checks cannot pass.`,
        evidence: `${findings.length} skipped, 0 executed.`,
        assistantPrompt:
          "Install at least one configured scanner or enable built-in checks (such as secrets.enabled: true) so the gate executes at least one verified check.",
      },
    ];
  }

  if (context.hasUnrunApiAuth) {
    return [...findings, {
      ruleId: "CFG-02",
      category: "config",
      status: "incomplete",
      severity: "high",
      title: "Configured HTTP checks were not executed",
      summary: "The synchronous runner cannot execute apiAuth routes.",
      evidence: "No HTTP checks executed.",
      assistantPrompt: "Use runChecksAsync to run all configured checks.",
    }];
  }

  return findings;
}

/**
 * Synchronous offline checks (secrets + optional Supabase RLS + optional external OSS scanners).
 * Kept synchronous for fast local checks when apiAuth HTTP probing is not configured.
 */
export function runChecks(options: RunChecksOptions): CheckReport {
  const targetDir = resolve(options.targetDir);
  const loaded = loadConfig(targetDir, options.configPath);

  if (!loaded.config) {
    return buildInvalidConfigReport(targetDir, loaded.configPath, loaded.error);
  }

  const offlineFindings = collectOfflineFindings(targetDir, loaded.config, options);
  const findings = ensureExecutedChecks(offlineFindings, {
    hasUnrunApiAuth: Boolean(loaded.config.apiAuth),
  });

  return buildReport({
    targetDir,
    projectName: loaded.config.projectName,
    config: loaded.config,
    findings,
  });
}

/**
 * Full async check runner (includes stack-agnostic HTTP apiAuth BOLA/IDOR matrix in addition to offline checks).
 */
export async function runChecksAsync(options: RunChecksOptions): Promise<CheckReport> {
  const targetDir = resolve(options.targetDir);
  const loaded = loadConfig(targetDir, options.configPath);

  if (!loaded.config) {
    return buildInvalidConfigReport(targetDir, loaded.configPath, loaded.error);
  }

  const offlineFindings = collectOfflineFindings(targetDir, loaded.config, options);
  const extraFindings: Finding[] = [];

  if (loaded.config.apiAuth) {
    const apiFindings = await runApiAuthChecks(loaded.config.apiAuth, {
      env: options.env,
      fetchFn: options.fetchFn,
    });
    extraFindings.push(...apiFindings);
  }

  const findings = ensureExecutedChecks([...offlineFindings, ...extraFindings], {
    hasUnrunApiAuth: false,
  });

  return buildReport({
    targetDir,
    projectName: loaded.config.projectName,
    config: loaded.config,
    findings,
  });
}
