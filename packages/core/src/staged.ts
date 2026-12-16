import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { basename, relative, resolve } from "node:path";
import {
  DEFAULT_SECRET_IGNORE_DIRS,
  isInspectableSecretFile,
  MAX_SECRET_FILE_BYTES,
  scanSecretContent,
} from "./checks/secrets.js";
import { DEFAULT_CONFIG_FILENAME } from "./config.js";
import { redactSecretText, sanitizeJsonParseError } from "./config-redact.js";
import { buildReport } from "./report.js";
import type { CheckReport, Finding, LuregateConfig, ProgressiveLuregateConfig } from "./types.js";

const GIT_TIMEOUT_MS = 15_000;
const GIT_MAX_BUFFER = 8 * 1024 * 1024;
const ZERO_OID_RE = /^0+$/;

export type StagedGitStatus = "A" | "M" | "D" | "R" | "C" | "T" | "U" | "X" | "B";

export interface StagedIndexEntry {
  oldMode: string;
  newMode: string;
  oldOid: string;
  newOid: string;
  status: string;
  statusCode: StagedGitStatus;
  path: string;
  oldPath?: string;
}

export interface StagedScanStats {
  totalStagedEntries: number;
  scannedFiles: number;
  deletedSkipped: number;
  renamedCount: number;
  binarySkipped: number;
  oversizedSkipped: number;
  nonInspectableSkipped: number;
  nonRegularSkipped: number;
  ignoredSkipped: number;
  unmergedSkipped: number;
}

export interface RunStagedChecksOptions {
  targetDir: string;
  configPath?: string;
  env?: Record<string, string | undefined>;
}

export interface StagedCheckReport extends CheckReport {
  staged: {
    repoRoot: string | null;
    offline: true;
    projectCodeExecuted: false;
    stats: StagedScanStats;
  };
}

interface GitResult {
  ok: boolean;
  status: number | null;
  stdout: Buffer;
  stderr: string;
  error?: string;
}

function runGitBytes(
  args: string[],
  cwd: string,
  env?: Record<string, string | undefined>,
): GitResult {
  const mergedEnv: NodeJS.ProcessEnv = {
    ...process.env,
    ...(env ?? {}),
    GIT_OPTIONAL_LOCKS: "0",
  };
  const res = spawnSync("git", ["-c", "core.fsmonitor=false", ...args], {
    cwd,
    env: mergedEnv,
    timeout: GIT_TIMEOUT_MS,
    maxBuffer: GIT_MAX_BUFFER,
  });

  if (res.error) {
    return {
      ok: false,
      status: res.status,
      stdout: Buffer.alloc(0),
      stderr: "",
      error: redactSecretText(res.error.message),
    };
  }

  const stdout = Buffer.isBuffer(res.stdout) ? res.stdout : Buffer.from(res.stdout ?? "", "utf8");
  const stderr = Buffer.isBuffer(res.stderr)
    ? res.stderr.toString("utf8").trim()
    : String(res.stderr ?? "").trim();

  return {
    ok: res.status === 0,
    status: res.status,
    stdout,
    stderr: redactSecretText(stderr),
    error: res.status === 0 ? undefined : redactSecretText(stderr || `git exited with status ${String(res.status)}`),
  };
}

function normalizePosix(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
}

function isUnderPathPrefix(relPosix: string, prefix: string): boolean {
  const normPrefix = normalizePosix(prefix);
  if (normPrefix === "" || normPrefix === ".") return true;
  return relPosix === normPrefix || relPosix.startsWith(`${normPrefix}/`);
}

function hasDefaultIgnoredSegment(relPosix: string): boolean {
  const segments = relPosix.split("/");
  // Ignore directories matching DEFAULT_SECRET_IGNORE_DIRS (not the file basename itself)
  for (let i = 0; i < segments.length - 1; i++) {
    if (DEFAULT_SECRET_IGNORE_DIRS.has(segments[i]!)) {
      return true;
    }
  }
  return false;
}

/**
 * Parses `git diff --cached --raw -z --no-abbrev --find-renames` NUL-delimited output.
 * Handles spaces, quotes, unicode, leading dashes, deletions, renames, and copies cleanly.
 */
export function parseGitRawDiffZ(rawBuffer: Buffer): StagedIndexEntry[] {
  if (rawBuffer.length === 0) return [];
  const tokens = rawBuffer.toString("utf8").split("\0");
  const entries: StagedIndexEntry[] = [];

  let i = 0;
  while (i < tokens.length) {
    const header = tokens[i];
    if (!header) {
      i += 1;
      continue;
    }

    const match = /^:([0-7]{6}) ([0-7]{6}) ([0-9a-f]{40,64}) ([0-9a-f]{40,64}) ([A-Z][0-9]*)$/.exec(
      header,
    );
    if (!match) {
      i += 1;
      continue;
    }

    const [, oldMode, newMode, oldOid, newOid, status] = match;
    const statusCode = status![0] as StagedGitStatus;

    if (statusCode === "R" || statusCode === "C") {
      const oldPath = tokens[i + 1];
      const newPath = tokens[i + 2];
      if (oldPath !== undefined && newPath !== undefined) {
        entries.push({
          oldMode: oldMode!,
          newMode: newMode!,
          oldOid: oldOid!,
          newOid: newOid!,
          status: status!,
          statusCode,
          oldPath,
          path: newPath,
        });
      }
      i += 3;
    } else {
      const filePath = tokens[i + 1];
      if (filePath !== undefined) {
        entries.push({
          oldMode: oldMode!,
          newMode: newMode!,
          oldOid: oldOid!,
          newOid: newOid!,
          status: status!,
          statusCode,
          path: filePath,
        });
      }
      i += 2;
    }
  }

  return entries;
}

interface ResolvedStagedConfig {
  projectName: string;
  secretsEnabled: boolean;
  scanPaths?: string[];
  ignorePaths: string[];
  error?: string;
  configPath?: string;
}

function loadOptionalStagedConfig(
  targetDir: string,
  repoRoot: string,
  explicitConfigPath?: string,
): ResolvedStagedConfig {
  const defaultProjectName = basename(repoRoot) || basename(targetDir) || "repository";
  const candidatePath = explicitConfigPath
    ? resolve(explicitConfigPath)
    : existsSync(resolve(targetDir, DEFAULT_CONFIG_FILENAME))
      ? resolve(targetDir, DEFAULT_CONFIG_FILENAME)
      : existsSync(resolve(repoRoot, DEFAULT_CONFIG_FILENAME))
        ? resolve(repoRoot, DEFAULT_CONFIG_FILENAME)
        : undefined;

  if (!candidatePath) {
    return {
      projectName: defaultProjectName,
      secretsEnabled: true,
      ignorePaths: [],
    };
  }

  if (!existsSync(candidatePath)) {
    return {
      projectName: defaultProjectName,
      secretsEnabled: true,
      ignorePaths: [],
      configPath: candidatePath,
      error: `Configuration file not found: ${candidatePath}`,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(candidatePath, "utf8"));
  } catch (err) {
    return {
      projectName: defaultProjectName,
      secretsEnabled: true,
      ignorePaths: [],
      configPath: candidatePath,
      error: `Invalid JSON in ${candidatePath}: ${sanitizeJsonParseError(err)}`,
    };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      projectName: defaultProjectName,
      secretsEnabled: true,
      ignorePaths: [],
      configPath: candidatePath,
      error: "Configuration must be a JSON object.",
    };
  }

  const raw = parsed as Partial<LuregateConfig> & Partial<ProgressiveLuregateConfig>;
  const projectName =
    typeof raw.projectName === "string" && raw.projectName.trim() !== ""
      ? raw.projectName.trim()
      : defaultProjectName;

  if (raw.schemaVersion === "1.0") {
    const secretsMod = raw.modules?.secrets;
    const enabled = secretsMod?.enabled ?? true;
    return {
      projectName,
      secretsEnabled: enabled,
      scanPaths: Array.isArray(secretsMod?.scanPaths)
        ? secretsMod.scanPaths.filter((p): p is string => typeof p === "string")
        : undefined,
      ignorePaths: Array.isArray(secretsMod?.ignorePaths)
        ? secretsMod.ignorePaths.filter((p): p is string => typeof p === "string")
        : [],
      configPath: candidatePath,
    };
  }

  if (raw.schemaVersion !== undefined && raw.schemaVersion !== "0.1.0") {
    return {
      projectName,
      secretsEnabled: true,
      ignorePaths: [],
      configPath: candidatePath,
      error: redactSecretText(
        `Unsupported schemaVersion "${String(raw.schemaVersion)}" in ${candidatePath}.`,
      ),
    };
  }

  const secretsEnabled = raw.secrets?.enabled ?? true;
  const rawScanPaths = raw.secrets?.scanPaths ?? raw.scanPaths;
  const rawIgnorePaths = raw.secrets?.ignorePaths ?? raw.ignorePaths;

  return {
    projectName,
    secretsEnabled,
    scanPaths: Array.isArray(rawScanPaths)
      ? rawScanPaths.filter((p): p is string => typeof p === "string")
      : undefined,
    ignorePaths: Array.isArray(rawIgnorePaths)
      ? rawIgnorePaths.filter((p): p is string => typeof p === "string")
      : [],
    configPath: candidatePath,
  };
}

function emptyStats(): StagedScanStats {
  return {
    totalStagedEntries: 0,
    scannedFiles: 0,
    deletedSkipped: 0,
    renamedCount: 0,
    binarySkipped: 0,
    oversizedSkipped: 0,
    nonInspectableSkipped: 0,
    nonRegularSkipped: 0,
    ignoredSkipped: 0,
    unmergedSkipped: 0,
  };
}

const STAGED_COVERAGE_LIMITS = [
  "Staged hook check inspected only staged Git index blobs offline; unstaged working-tree edits were not scanned.",
  "Fast local staged checks run native secret and browser-exposure rules only (no project code executed, no network calls, no external scanners or dynamic checks). Run full `luregate check` in CI.",
];

function buildStagedIncompleteReport(
  targetDir: string,
  repoRoot: string | null,
  projectName: string,
  finding: Finding,
  stats: StagedScanStats,
): StagedCheckReport {
  const base = buildReport({
    targetDir,
    projectName,
    findings: [finding],
    coverageLimits: STAGED_COVERAGE_LIMITS,
  });
  return {
    ...base,
    staged: {
      repoRoot,
      offline: true,
      projectCodeExecuted: false,
      stats,
    },
  };
}

/**
 * Fast, strictly offline security check over staged content read directly from the Git index.
 * Never reads working-tree files for scanned targets and never executes project code.
 */
export function runStagedChecks(options: RunStagedChecksOptions): StagedCheckReport {
  const targetDir = resolve(options.targetDir);
  const stats = emptyStats();

  if (!existsSync(targetDir)) {
    return buildStagedIncompleteReport(
      targetDir,
      null,
      basename(targetDir) || "repository",
      {
        ruleId: "HOOK-01",
        category: "config",
        status: "incomplete",
        severity: "high",
        sourceTool: "luregate-staged",
        title: "Staged check target directory not found",
        summary: `Target directory does not exist: ${targetDir}.`,
        evidence: "Cannot inspect Git index outside an existing directory.",
      },
      stats,
    );
  }

  const topLevelRes = runGitBytes(["rev-parse", "--show-toplevel"], targetDir, options.env);
  if (!topLevelRes.ok) {
    return buildStagedIncompleteReport(
      targetDir,
      null,
      basename(targetDir) || "repository",
      {
        ruleId: "HOOK-01",
        category: "config",
        status: "incomplete",
        severity: "high",
        sourceTool: "luregate-staged",
        title: "Staged check requires a Git repository",
        summary: topLevelRes.error ?? "Unable to resolve Git repository root.",
        evidence: `Target directory: ${targetDir}`,
        assistantPrompt:
          "Run `luregate check --staged` inside a Git repository, or run `luregate check` for non-Git directories.",
      },
      stats,
    );
  }

  const repoRoot = resolve(topLevelRes.stdout.toString("utf8").trim());
  const cfg = loadOptionalStagedConfig(targetDir, repoRoot, options.configPath);

  if (cfg.error) {
    return buildStagedIncompleteReport(
      targetDir,
      repoRoot,
      cfg.projectName,
      {
        ruleId: "CFG-01",
        category: "config",
        status: "incomplete",
        severity: "high",
        sourceTool: "luregate-staged",
        title: "Missing or invalid Luregate configuration",
        summary: cfg.error,
        evidence: cfg.configPath ? `Expected path: ${cfg.configPath}` : "Invalid configuration",
        assistantPrompt:
          "Fix luregate.config.json syntax or schemaVersion, then re-run `luregate check --staged`.",
      },
      stats,
    );
  }

  if (!cfg.secretsEnabled) {
    return buildStagedIncompleteReport(
      targetDir,
      repoRoot,
      cfg.projectName,
      {
        ruleId: "CFG-02",
        category: "config",
        status: "incomplete",
        severity: "high",
        sourceTool: "luregate-staged",
        title: "Staged offline secret checks are disabled in configuration",
        summary:
          "secrets.enabled is false in luregate.config.json; staged checks have no remaining offline check to run and cannot produce a clean pass.",
        evidence: "0 staged checks enabled.",
        assistantPrompt:
          "Enable secrets in luregate.config.json or uninstall the staged hook with `luregate hooks uninstall`.",
      },
      stats,
    );
  }

  const diffRes = runGitBytes(
    ["diff", "--cached", "--raw", "-z", "--no-abbrev", "--find-renames"],
    repoRoot,
    options.env,
  );
  if (!diffRes.ok) {
    return buildStagedIncompleteReport(
      targetDir,
      repoRoot,
      cfg.projectName,
      {
        ruleId: "HOOK-02",
        category: "config",
        status: "incomplete",
        severity: "high",
        sourceTool: "luregate-staged",
        title: "Failed to read staged changes from Git index",
        summary: diffRes.error ?? "git diff --cached failed.",
        evidence: `Repository root: ${repoRoot}`,
      },
      stats,
    );
  }

  const entries = parseGitRawDiffZ(diffRes.stdout);
  stats.totalStagedEntries = entries.length;

  const targetRelFromRepo = normalizePosix(relative(repoRoot, targetDir));
  const normalizedIgnores = cfg.ignorePaths.map(normalizePosix).filter(Boolean);
  const normalizedScanPaths = cfg.scanPaths?.map(normalizePosix).filter(Boolean);

  const findings: Finding[] = [];
  let issueCount = 0;

  for (const entry of entries) {
    if (entry.statusCode === "R") {
      stats.renamedCount += 1;
    }

    if (entry.statusCode === "D" || entry.newMode === "000000") {
      stats.deletedSkipped += 1;
      continue;
    }

    if (entry.statusCode === "U" || ZERO_OID_RE.test(entry.newOid)) {
      stats.unmergedSkipped += 1;
      continue;
    }

    if (entry.newMode !== "100644" && entry.newMode !== "100755") {
      // Submodules (160000) and symlinks (120000) are not scanned as regular file blobs
      stats.nonRegularSkipped += 1;
      continue;
    }

    const repoRelPosix = normalizePosix(entry.path);
    if (targetRelFromRepo && targetRelFromRepo !== "." && !isUnderPathPrefix(repoRelPosix, targetRelFromRepo)) {
      stats.ignoredSkipped += 1;
      continue;
    }

    const reportedRel =
      targetRelFromRepo && targetRelFromRepo !== "."
        ? repoRelPosix.slice(targetRelFromRepo.length + 1)
        : repoRelPosix;

    if (
      hasDefaultIgnoredSegment(reportedRel) ||
      normalizedIgnores.some(
        (ign) => isUnderPathPrefix(reportedRel, ign) || isUnderPathPrefix(repoRelPosix, ign),
      )
    ) {
      stats.ignoredSkipped += 1;
      continue;
    }

    if (
      normalizedScanPaths &&
      normalizedScanPaths.length > 0 &&
      !normalizedScanPaths.some(
        (sp) => isUnderPathPrefix(reportedRel, sp) || isUnderPathPrefix(repoRelPosix, sp),
      )
    ) {
      stats.ignoredSkipped += 1;
      continue;
    }

    if (!isInspectableSecretFile(reportedRel)) {
      stats.nonInspectableSkipped += 1;
      continue;
    }

    const sizeRes = runGitBytes(["cat-file", "-s", entry.newOid], repoRoot, options.env);
    if (!sizeRes.ok) {
      return buildStagedIncompleteReport(
        targetDir,
        repoRoot,
        cfg.projectName,
        {
          ruleId: "HOOK-02",
          category: "config",
          status: "incomplete",
          severity: "high",
          sourceTool: "luregate-staged",
          title: "Failed to inspect staged Git blob size",
          summary: sizeRes.error ?? `Unable to read blob size for staged path "${reportedRel}".`,
          evidence: `Staged path: ${reportedRel}`,
        },
        stats,
      );
    }

    const blobSize = Number.parseInt(sizeRes.stdout.toString("utf8").trim(), 10);
    if (!Number.isFinite(blobSize) || blobSize > MAX_SECRET_FILE_BYTES) {
      stats.oversizedSkipped += 1;
      continue;
    }

    const blobRes = runGitBytes(["cat-file", "blob", entry.newOid], repoRoot, options.env);
    if (!blobRes.ok) {
      return buildStagedIncompleteReport(
        targetDir,
        repoRoot,
        cfg.projectName,
        {
          ruleId: "HOOK-02",
          category: "config",
          status: "incomplete",
          severity: "high",
          sourceTool: "luregate-staged",
          title: "Failed to read staged Git blob content",
          summary: blobRes.error ?? `Unable to read staged blob for "${reportedRel}".`,
          evidence: `Staged path: ${reportedRel}`,
        },
        stats,
      );
    }

    if (blobRes.stdout.includes(0)) {
      stats.binarySkipped += 1;
      continue;
    }

    stats.scannedFiles += 1;
    const content = blobRes.stdout.toString("utf8");
    const fileFindings = scanSecretContent(reportedRel, content);
    issueCount += fileFindings.length;
    findings.push(...fileFindings);
  }

  if (issueCount === 0) {
    const skippedParts: string[] = [];
    if (stats.deletedSkipped > 0) skippedParts.push(`${stats.deletedSkipped} deleted`);
    if (stats.binarySkipped > 0) skippedParts.push(`${stats.binarySkipped} binary`);
    if (stats.oversizedSkipped > 0) skippedParts.push(`${stats.oversizedSkipped} oversized`);
    if (stats.nonInspectableSkipped > 0) skippedParts.push(`${stats.nonInspectableSkipped} non-text`);
    if (stats.nonRegularSkipped > 0) skippedParts.push(`${stats.nonRegularSkipped} symlink/submodule`);
    if (stats.ignoredSkipped > 0) skippedParts.push(`${stats.ignoredSkipped} ignored`);
    if (stats.unmergedSkipped > 0) skippedParts.push(`${stats.unmergedSkipped} unmerged`);

    const skipDetail = skippedParts.length > 0 ? ` (${skippedParts.join(", ")} skipped)` : "";
    findings.push({
      ruleId: "SEC-OK",
      category: "secrets",
      status: "pass",
      severity: "info",
      sourceTool: "luregate-staged",
      title: "No exposed server secrets found in staged content",
      summary: `Scanned ${stats.scannedFiles} staged file(s) from the Git index offline${skipDetail}: no recognized server secret or sensitive browser variable detected.`,
      evidence: `Git index entries inspected: ${stats.totalStagedEntries} (working tree untouched; publishable client keys allowed).`,
    });
  }

  const coverageLimits = [...STAGED_COVERAGE_LIMITS];
  if (stats.oversizedSkipped > 0) {
    coverageLimits.push(
      `${stats.oversizedSkipped} staged file(s) exceeded the ${MAX_SECRET_FILE_BYTES} byte limit and were skipped.`,
    );
  }
  if (stats.unmergedSkipped > 0) {
    coverageLimits.push(
      `${stats.unmergedSkipped} unmerged index entry/entries were skipped until conflicts are resolved.`,
    );
  }

  const baseReport = buildReport({
    targetDir,
    projectName: cfg.projectName,
    findings,
    coverageLimits,
  });

  return {
    ...baseReport,
    staged: {
      repoRoot,
      offline: true,
      projectCodeExecuted: false,
      stats,
    },
  };
}
