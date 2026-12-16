import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { generatePgTapSql } from "./checks/rls.js";
import { DEFAULT_CONFIG_FILENAME } from "./config.js";
import {
  DETECTION_SCHEMA_VERSION,
  detectWorkspace,
  formatDetectionReport,
  type DetectionLimits,
  type RootDetectionOverride,
  type WorkspaceDetectionReport,
} from "./detection.js";
import {
  buildGuidanceBlock,
  GUIDANCE_MARKER_END,
  GUIDANCE_MARKER_START,
  planGuidanceTargetInstall,
} from "./guidance.js";
import { assertSafeInstallPaths, planSingleHookInstall, type HookIntegration } from "./hooks.js";
import type { LuregateConfig, PrivateTableRule } from "./types.js";
import { buildPrWorkflowYaml } from "./workflows.js";

export const AGENTS_MARKER_START = GUIDANCE_MARKER_START;
export const AGENTS_MARKER_END = GUIDANCE_MARKER_END;

export {
  buildGithubPrWorkflowYaml,
  buildPrWorkflowYaml,
  CHECKOUT_SHA,
  CHECKOUT_VERSION,
  PINNED_CLI_VERSION,
  PINNED_GITLAB_NODE_IMAGE,
  PINNED_NODE_VERSION,
  PINNED_RUNNER_IMAGE,
  SETUP_NODE_SHA,
  SETUP_NODE_VERSION,
} from "./workflows.js";

export type InitStack = "generic" | "supabase";

export interface InitOptions {
  targetDir: string;
  stack?: InitStack;
  projectName?: string;
  migrationsDir?: string;
  table?: string;
  ownerColumn?: string;
  label?: string;
  includeWorkflow?: boolean;
  includeCursorRule?: boolean;
  /** Opt-in: create or append managed Luregate guardrails block in CLAUDE.md */
  includeClaudeMd?: boolean;
  /** Opt-in: reversible Git hook integrations to plan alongside init */
  hooks?: HookIntegration[];
  /** Explicit per-root capability overrides for local workspace detection */
  overrides?: RootDetectionOverride[];
  /** Additional workspace-relative paths to ignore during detection */
  ignorePaths?: string[];
  /** Optional custom bounds for offline detection */
  detectionLimits?: Partial<DetectionLimits>;
}

export interface PlannedFileChange {
  relativePath: string;
  absolutePath: string;
  action: "create" | "append" | "update" | "unchanged" | "preserved";
  reason: string;
  content: string;
  executable?: boolean;
}

export interface InitPlan {
  targetDir: string;
  changes: PlannedFileChange[];
  detection: WorkspaceDetectionReport;
}

export interface InitJsonOutput {
  schemaVersion: typeof DETECTION_SCHEMA_VERSION;
  mode: "dry-run" | "applied";
  targetDir: string;
  detection: WorkspaceDetectionReport;
  plan: {
    pendingChanges: number;
    changes: Array<{
      relativePath: string;
      action: "create" | "append" | "update" | "unchanged" | "preserved";
      reason: string;
    }>;
  };
}

export function buildAgentsBlock(tables: PrivateTableRule[]): string {
  return buildGuidanceBlock(tables);
}

export function planInit(options: InitOptions): InitPlan {
  const targetDir = resolve(options.targetDir);
  const hasTableOption = options.table !== undefined;
  const hasOwnerColumnOption = options.ownerColumn !== undefined;
  const table = options.table?.trim() || undefined;
  const ownerColumn = options.ownerColumn?.trim() || undefined;

  if (hasTableOption && !table) {
    throw new Error('Invalid init options: "table" must be a non-empty string when provided.');
  }
  if (hasOwnerColumnOption && !ownerColumn) {
    throw new Error('Invalid init options: "ownerColumn" must be a non-empty string when provided.');
  }
  if ((table && !ownerColumn) || (!table && ownerColumn)) {
    throw new Error(
      'Incomplete ownership declaration: provide both "table" and "ownerColumn" together, or omit both (Luregate does not assume default tables or owner columns).',
    );
  }

  const detection = detectWorkspace({
    targetDir,
    overrides: options.overrides,
    ignorePaths: options.ignorePaths,
    limits: options.detectionLimits,
  });

  const rootOverride = detection.overrides.find((ov) => ov.root === ".");
  const rootSupabaseSuppressed = Boolean(
    rootOverride && (rootOverride.ignore || rootOverride.disable.includes("supabase")),
  );

  const stack: InitStack =
    options.stack ??
    (table ||
    ownerColumn ||
    options.migrationsDir ||
    (!rootSupabaseSuppressed && existsSync(join(targetDir, "supabase")))
      ? "supabase"
      : "generic");

  if (stack === "generic" && table && ownerColumn) {
    throw new Error(
      'Invalid init options: "table" and "ownerColumn" require the "supabase" stack.',
    );
  }

  const projectName = options.projectName ?? (targetDir.split("/").pop() || "my-app");
  const migrationsDir = options.migrationsDir ?? "supabase/migrations";
  const includeWorkflow = options.includeWorkflow ?? true;

  const changes: PlannedFileChange[] = [];

  const explicitRule: PrivateTableRule | undefined =
    stack === "supabase" && table && ownerColumn
      ? {
          table,
          schema: "public",
          ownerColumn,
          label: options.label?.trim() || table,
        }
      : undefined;

  const configPath = join(targetDir, DEFAULT_CONFIG_FILENAME);
  let effectiveTables: PrivateTableRule[] = explicitRule ? [explicitRule] : [];

  if (existsSync(configPath)) {
    effectiveTables = [];
    try {
      const existing = JSON.parse(readFileSync(configPath, "utf8")) as Partial<LuregateConfig>;
      if (Array.isArray(existing.privateTables)) {
        effectiveTables = existing.privateTables.filter(
          (rule): rule is PrivateTableRule =>
            Boolean(
              rule &&
                typeof rule.table === "string" &&
                rule.table.trim() !== "" &&
                typeof rule.ownerColumn === "string" &&
                rule.ownerColumn.trim() !== "",
            ),
        );
      }
    } catch {
      // preserve existing file without assuming fallback ownership rules
    }
    changes.push({
      relativePath: DEFAULT_CONFIG_FILENAME,
      absolutePath: configPath,
      action: "unchanged",
      reason: "Already exists (local settings preserved)",
      content: readFileSync(configPath, "utf8"),
    });
  } else {
    const config: LuregateConfig =
      stack === "supabase"
        ? {
            schemaVersion: "0.1.0",
            projectName,
            migrationsDir,
            privateTables: effectiveTables,
            secrets: { enabled: true },
          }
        : {
            schemaVersion: "0.1.0",
            projectName,
            secrets: { enabled: true },
            scanners: [
              { tool: "gitleaks", required: false },
              { tool: "trivy", required: false, minSeverity: "high" },
            ],
          };
    changes.push({
      relativePath: DEFAULT_CONFIG_FILENAME,
      absolutePath: configPath,
      action: "create",
      reason:
        stack === "supabase"
          ? explicitRule
            ? `Declares Supabase private table "${explicitRule.table}" (owner: ${explicitRule.ownerColumn}) + secrets check`
            : `Creates Supabase config (migrationsDir: "${migrationsDir}", secrets check; no private tables assumed)`
          : "Creates stack-agnostic config (secrets + optional gitleaks/trivy adapters)",
      content: `${JSON.stringify(config, null, 2)}\n`,
    });
  }

  const agentsChange = planGuidanceTargetInstall(targetDir, "agents", effectiveTables);
  changes.push({
    relativePath: agentsChange.relativePath,
    absolutePath: agentsChange.absolutePath,
    action: agentsChange.action,
    reason: agentsChange.reason,
    content: agentsChange.content,
  });

  if (options.includeClaudeMd) {
    const claudeChange = planGuidanceTargetInstall(targetDir, "claude", effectiveTables);
    changes.push({
      relativePath: claudeChange.relativePath,
      absolutePath: claudeChange.absolutePath,
      action: claudeChange.action,
      reason: claudeChange.reason,
      content: claudeChange.content,
    });
  }

  if (options.includeCursorRule) {
    const cursorChange = planGuidanceTargetInstall(targetDir, "cursor", effectiveTables);
    changes.push({
      relativePath: cursorChange.relativePath,
      absolutePath: cursorChange.absolutePath,
      action: cursorChange.action,
      reason: cursorChange.reason,
      content: cursorChange.content,
    });
  }

  for (const rule of effectiveTables) {
    const relSql = `supabase/tests/rls_${rule.table}.sql`;
    const absSql = join(targetDir, relSql);
    if (existsSync(absSql)) {
      changes.push({
        relativePath: relSql,
        absolutePath: absSql,
        action: "unchanged",
        reason: "pgTAP test already exists (preserved)",
        content: readFileSync(absSql, "utf8"),
      });
    } else {
      changes.push({
        relativePath: relSql,
        absolutePath: absSql,
        action: "create",
        reason: `Generates 6 pgTAP assertions (Alice / Bob / Anon) for ${rule.table}`,
        content: generatePgTapSql(rule),
      });
    }
  }

  if (includeWorkflow) {
    const relWf = ".github/workflows/luregate.yml";
    const absWf = join(targetDir, relWf);
    if (existsSync(absWf)) {
      changes.push({
        relativePath: relWf,
        absolutePath: absWf,
        action: "unchanged",
        reason: "GitHub Actions workflow already exists (preserved)",
        content: readFileSync(absWf, "utf8"),
      });
    } else {
      changes.push({
        relativePath: relWf,
        absolutePath: absWf,
        action: "create",
        reason: "Adds pinned least-privilege CI workflow (blocks on failure or incomplete check)",
        content: buildPrWorkflowYaml(),
      });
    }
  }

  if (options.hooks && options.hooks.length > 0) {
    for (const integration of new Set(options.hooks)) {
      const hookChange = planSingleHookInstall(targetDir, integration);
      changes.push({
        relativePath: hookChange.relativePath,
        absolutePath: hookChange.absolutePath,
        action: hookChange.action,
        reason: hookChange.reason,
        content: hookChange.content,
        executable: hookChange.executable,
      });
    }
  }

  return { targetDir, changes, detection };
}

export function formatInitJson(plan: InitPlan, applied: boolean): InitJsonOutput {
  const pendingChanges = plan.changes.filter(
    (c) => c.action !== "unchanged" && c.action !== "preserved",
  ).length;
  return {
    schemaVersion: DETECTION_SCHEMA_VERSION,
    mode: applied ? "applied" : "dry-run",
    targetDir: plan.targetDir,
    detection: plan.detection,
    plan: {
      pendingChanges,
      changes: plan.changes.map((c) => ({
        relativePath: c.relativePath,
        action: c.action,
        reason: c.reason,
      })),
    },
  };
}

export function applyInitPlan(plan: InitPlan): PlannedFileChange[] {
  assertSafeInstallPaths(plan);
  const written: PlannedFileChange[] = [];
  for (const change of plan.changes) {
    if (change.action === "unchanged" || change.action === "preserved") continue;
    mkdirSync(dirname(change.absolutePath), { recursive: true });
    let existingMode: number | undefined;
    if (existsSync(change.absolutePath)) {
      try {
        existingMode = statSync(change.absolutePath).mode;
      } catch {
        // ignore stat errors
      }
    }
    writeFileSync(change.absolutePath, change.content, "utf8");
    if (change.executable) {
      const nextMode = existingMode !== undefined ? existingMode | 0o111 : 0o755;
      chmodSync(change.absolutePath, nextMode);
    }
    written.push(change);
  }
  return written;
}

export function formatInitPlan(plan: InitPlan, applied: boolean): string {
  const lines: string[] = [];
  const mode = applied ? "APPLIED" : "DRY-RUN (pass --apply to write files)";
  lines.push(`LUREGATE init · ${plan.targetDir} :: ${mode}`);
  lines.push("");
  lines.push(formatDetectionReport(plan.detection));
  lines.push("");
  lines.push("Planned file changes:");

  for (const c of plan.changes) {
    const tag =
      c.action === "create"
        ? "[CREATE]"
        : c.action === "append"
          ? "[APPEND]"
          : c.action === "update"
            ? "[UPDATE]"
            : c.action === "preserved"
              ? "[PRESERVED]"
              : "[UNCHANGED]";
    const rel = relative(plan.targetDir, c.absolutePath) || c.relativePath;
    lines.push(`${tag} ${rel}`);
    lines.push(`    ${c.reason}`);
  }

  const pendingCount = plan.changes.filter(
    (c) => c.action !== "unchanged" && c.action !== "preserved",
  ).length;
  lines.push("");
  if (pendingCount === 0) {
    lines.push("No files to modify (setup is already up to date).");
  } else if (applied) {
    lines.push(`Wrote ${pendingCount} file(s). Run "luregate doctor" then "luregate check".`);
  } else {
    lines.push(`${pendingCount} file(s) planned. Re-run with "--apply" to confirm.`);
  }

  return lines.join("\n");
}
