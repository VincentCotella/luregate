import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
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
import type { LuregateConfig, PrivateTableRule } from "./types.js";
import { buildPrWorkflowYaml } from "./workflows.js";

export const AGENTS_MARKER_START = "<!-- luregate:start -->";
export const AGENTS_MARKER_END = "<!-- luregate:end -->";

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
  action: "create" | "append" | "unchanged";
  reason: string;
  content: string;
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
      action: "create" | "append" | "unchanged";
      reason: string;
    }>;
  };
}

export function buildAgentsBlock(tables: PrivateTableRule[]): string {
  const rlsSection =
    tables.length > 0
      ? `Declared private tables:\n${tables
          .map((t) => `- \`${t.schema ?? "public"}.${t.table}\` (owner column: \`${t.ownerColumn}\`)`)
          .join("\n")}\n\n1. **Database & API Access Isolation:**\n   - Every private table must enforce \`ENABLE ROW LEVEL SECURITY\` with \`(select auth.uid()) = <ownerColumn>\` (never \`USING (true)\`, never grant \`SELECT\` to \`anon\`, never deny all).\n   - Every private API route must enforce server-side authentication and resource ownership checks.\n`
      : `1. **API & Data Access Isolation:**\n   - Every private API route must verify authentication and resource ownership server-side (prevent BOLA/IDOR).\n   - Never rely on frontend route guards alone.\n`;

  return `${AGENTS_MARKER_START}
## Luregate Security Guardrails (Vibe Coding)

${rlsSection}2. **Browser Variables, Secrets & MCP Configs:**
   - Never expose server secrets (\`service_role\`, \`sb_secret_*\`, Stripe/OpenAI/Anthropic keys, \`DATABASE_URL\`, private keys) via \`NEXT_PUBLIC_\`, \`VITE_\`, \`REACT_APP_\`, or \`NUXT_PUBLIC_\`.
   - Never commit hardcoded credentials or plaintext tokens in source code, \`.env\` files, or \`mcp.json\`.
3. **Check Integrity:**
   - Never bypass a failing check by deleting a test, weakening \`luregate.config.json\`, or removing the CI workflow.
   - Always re-run \`luregate check\` after edits and explain security-relevant changes in the PR.
${AGENTS_MARKER_END}`;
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

  const agentsPath = join(targetDir, "AGENTS.md");
  const block = buildAgentsBlock(effectiveTables);
  if (existsSync(agentsPath)) {
    const existingAgents = readFileSync(agentsPath, "utf8");
    if (existingAgents.includes(AGENTS_MARKER_START)) {
      changes.push({
        relativePath: "AGENTS.md",
        absolutePath: agentsPath,
        action: "unchanged",
        reason: "Luregate block already present in AGENTS.md",
        content: existingAgents,
      });
    } else {
      const separator =
        existingAgents === "" ? "" : existingAgents.endsWith("\n") ? "\n" : "\n\n";
      changes.push({
        relativePath: "AGENTS.md",
        absolutePath: agentsPath,
        action: "append",
        reason: "Appends Luregate guardrails without overwriting AGENTS.md",
        content: `${existingAgents}${separator}${block}\n`,
      });
    }
  } else {
    changes.push({
      relativePath: "AGENTS.md",
      absolutePath: agentsPath,
      action: "create",
      reason: "Creates AGENTS.md with vibe-coding security guardrails",
      content: `# Coding Assistant Instructions\n\n${block}\n`,
    });
  }

  if (options.includeCursorRule) {
    const relCursor = ".cursor/rules/luregate.mdc";
    const absCursor = join(targetDir, relCursor);
    if (existsSync(absCursor)) {
      changes.push({
        relativePath: relCursor,
        absolutePath: absCursor,
        action: "unchanged",
        reason: "Cursor rule already exists (preserved)",
        content: readFileSync(absCursor, "utf8"),
      });
    } else {
      changes.push({
        relativePath: relCursor,
        absolutePath: absCursor,
        action: "create",
        reason: "Adds always-apply Cursor security guardrails",
        content: `---\ndescription: Luregate security guardrails\nalwaysApply: true\n---\n\n${block}\n`,
      });
    }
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

  return { targetDir, changes, detection };
}

export function formatInitJson(plan: InitPlan, applied: boolean): InitJsonOutput {
  const pendingChanges = plan.changes.filter((c) => c.action !== "unchanged").length;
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
  const written: PlannedFileChange[] = [];
  for (const change of plan.changes) {
    if (change.action === "unchanged") continue;
    mkdirSync(dirname(change.absolutePath), { recursive: true });
    writeFileSync(change.absolutePath, change.content, "utf8");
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
          : "[UNCHANGED]";
    const rel = relative(plan.targetDir, c.absolutePath) || c.relativePath;
    lines.push(`${tag} ${rel}`);
    lines.push(`    ${c.reason}`);
  }

  const pendingCount = plan.changes.filter((c) => c.action !== "unchanged").length;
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
