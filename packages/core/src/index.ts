import type { FetchLike } from "./checks/api-auth.js";
import {
  BUILTIN_NATIVE_CHECK_REGISTRY,
  executeChecks,
  executeChecksAsync,
} from "./checks/registry.js";
import type { ScannerCommandRunner, ScannerDbAgeMap } from "./checks/scanners.js";
import type { CheckReport } from "./types.js";

export * from "./types.js";
export * from "./config.js";
export * from "./config-redact.js";
export * from "./config-schema.js";
export * from "./config-validate.js";
export * from "./config-explain.js";
export * from "./config-migrate.js";
export * from "./report.js";
export * from "./sarif.js";
export * from "./ci-ingestion.js";
export * from "./release-evidence.js";
export * from "./reporter.js";
export * from "./import-report.js";
export * from "./theme.js";
export * from "./workflows.js";
export * from "./detection.js";
export * from "./guidance.js";
export * from "./staged.js";
export * from "./hooks.js";
export * from "./init.js";
export * from "./access-rule.js";
export * from "./access-verdict.js";
export * from "./access-comparison.js";
export * from "./adapter-protocol.js";
export * from "./adapter-process-runner.js";
export * from "./mcp-server.js";
export * from "./checks/scanner-db-age.js";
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
  type ScannerDbAgeConfig,
  type ScannerDbAgeMap,
} from "./checks/scanners.js";

export interface RunChecksOptions {
  targetDir: string;
  disableExternalScanners?: boolean;
  configPath?: string;
  env?: Record<string, string | undefined>;
  fetchFn?: FetchLike;
  scannerCommandRunner?: ScannerCommandRunner;
  /**
   * Optional per-scanner database/ruleset freshness checks (ignored in offline mode
   * and when external scanners are disabled).
   */
  scannerDbAge?: ScannerDbAgeMap;
  /**
   * Injectable reference clock for scannerDbAge checks (Date, finite Unix epoch ms,
   * or strict RFC 3339 string).
   */
  now?: Date | number | string;
  /**
   * Caller-enforced offline boundary. When true, project configuration cannot
   * enable network access, api-auth checks, binary probes, external scanner
   * subprocesses, or reading/forwarding of ambient or injected environment variables.
   */
  offline?: boolean;
}

/**
 * Synchronous offline checks (registered sync native checks + optional external OSS scanners).
 * Kept synchronous for fast local checks when async HTTP probing is not executed.
 */
export function runChecks(options: RunChecksOptions): CheckReport {
  return executeChecks(options, BUILTIN_NATIVE_CHECK_REGISTRY);
}

/**
 * Full async check runner (registered sync native checks, external OSS scanners, and registered async native checks).
 */
export async function runChecksAsync(options: RunChecksOptions): Promise<CheckReport> {
  return executeChecksAsync(options, BUILTIN_NATIVE_CHECK_REGISTRY);
}
