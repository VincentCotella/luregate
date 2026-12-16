import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { DEFAULT_CONFIG_FILENAME } from "./config.js";
import type { LuregateConfig, PrivateTableRule } from "./types.js";

export const GUIDANCE_MARKER_START = "<!-- luregate:start -->";
export const GUIDANCE_MARKER_END = "<!-- luregate:end -->";

export const GUIDANCE_TARGETS = ["agents", "claude", "cursor"] as const;
export type GuidanceTarget = (typeof GUIDANCE_TARGETS)[number];

export type GuidanceInstallAction = "create" | "append" | "unchanged";
export type GuidanceUninstallAction = "delete" | "remove-block" | "unchanged" | "preserved";
export type GuidanceStatusKind =
  | "absent"
  | "managed"
  | "managed-with-user-content"
  | "unmanaged"
  | "malformed";

export interface GuidanceFileChange {
  target: GuidanceTarget;
  relativePath: string;
  absolutePath: string;
  action: GuidanceInstallAction;
  reason: string;
  content: string;
}

export interface GuidanceUninstallChange {
  target: GuidanceTarget;
  relativePath: string;
  absolutePath: string;
  action: GuidanceUninstallAction;
  reason: string;
  content?: string;
}

export interface GuidanceTargetStatus {
  target: GuidanceTarget;
  relativePath: string;
  status: GuidanceStatusKind;
  reason: string;
}

export interface DistributedGuidanceKit {
  relativePath: string;
  content: string;
}

export function getGuidanceRelativePath(target: GuidanceTarget): string {
  if (target === "agents") return "AGENTS.md";
  if (target === "claude") return "CLAUDE.md";
  return ".cursor/rules/luregate.mdc";
}

export function getGuidanceFreshHeader(target: GuidanceTarget): string {
  if (target === "agents") return "# Coding Assistant Instructions\n\n";
  if (target === "claude") return "# Claude Code Instructions\n\n";
  return "---\ndescription: Luregate security guardrails\nalwaysApply: true\n---\n\n";
}

/**
 * Single source of truth for the Luregate managed security guardrails block
 * shared across AGENTS.md, CLAUDE.md, and .cursor/rules/luregate.mdc.
 */
export function buildGuidanceBlock(tables: PrivateTableRule[] = []): string {
  const rlsSection =
    tables.length > 0
      ? `Declared private tables:\n${tables
          .map((t) => `- \`${t.schema ?? "public"}.${t.table}\` (owner column: \`${t.ownerColumn}\`)`)
          .join("\n")}\n\n1. **Database & API Access Isolation:**\n   - Every private table must enforce \`ENABLE ROW LEVEL SECURITY\` with \`(select auth.uid()) = <ownerColumn>\` (never \`USING (true)\`, never grant \`SELECT\` to \`anon\`, never deny all).\n   - Every private API route must enforce server-side authentication and resource ownership checks.\n`
      : `1. **API & Data Access Isolation:**\n   - Every private API route must verify authentication and resource ownership server-side (prevent BOLA/IDOR).\n   - Never rely on frontend route guards alone.\n`;

  return `${GUIDANCE_MARKER_START}
## Luregate Security Guardrails (Vibe Coding)

${rlsSection}2. **Browser Variables, Secrets & MCP Configs:**
   - Never expose server secrets (\`service_role\`, \`sb_secret_*\`, Stripe/OpenAI/Anthropic keys, \`DATABASE_URL\`, private keys) via \`NEXT_PUBLIC_\`, \`VITE_\`, \`REACT_APP_\`, or \`NUXT_PUBLIC_\`.
   - Never commit hardcoded credentials or plaintext tokens in source code, \`.env\` files, or \`mcp.json\`.
3. **Check Integrity:**
   - Never bypass a failing check by deleting a test, weakening \`luregate.config.json\`, or removing the CI workflow.
   - Always re-run \`luregate check\` after edits and explain security-relevant changes in the PR.
${GUIDANCE_MARKER_END}`;
}

export function renderFreshGuidanceFile(
  target: GuidanceTarget,
  tables: PrivateTableRule[] = [],
): string {
  return `${getGuidanceFreshHeader(target)}${buildGuidanceBlock(tables)}\n`;
}

export function renderDistributedGuidanceKits(): DistributedGuidanceKit[] {
  return [
    {
      relativePath: "kits/vibe-coding/AGENTS.snippet.md",
      content: `${buildGuidanceBlock([])}\n`,
    },
    {
      relativePath: "kits/vibe-coding/CLAUDE.snippet.md",
      content: `${buildGuidanceBlock([])}\n`,
    },
    {
      relativePath: "kits/vibe-coding/luregate.mdc",
      content: renderFreshGuidanceFile("cursor", []),
    },
  ];
}

export function readConfiguredPrivateTables(targetDir: string): PrivateTableRule[] {
  const configPath = join(resolve(targetDir), DEFAULT_CONFIG_FILENAME);
  if (!existsSync(configPath)) return [];
  try {
    const parsed = JSON.parse(readFileSync(configPath, "utf8")) as Partial<LuregateConfig> & {
      modules?: { rls?: { privateTables?: PrivateTableRule[] } };
    };
    const rawTables = Array.isArray(parsed.privateTables)
      ? parsed.privateTables
      : Array.isArray(parsed.modules?.rls?.privateTables)
        ? parsed.modules.rls.privateTables
        : [];
    return rawTables.filter(
      (rule): rule is PrivateTableRule =>
        Boolean(
          rule &&
            typeof rule.table === "string" &&
            rule.table.trim() !== "" &&
            typeof rule.ownerColumn === "string" &&
            rule.ownerColumn.trim() !== "",
        ),
    );
  } catch {
    return [];
  }
}

export interface ManagedBlockSpan {
  status: "found";
  startIndex: number;
  endIndex: number;
  block: string;
}

export type ManagedBlockMatch =
  | ManagedBlockSpan
  | { status: "missing" }
  | { status: "malformed"; reason: string };

export function findManagedGuidanceBlock(content: string): ManagedBlockMatch {
  const firstStart = content.indexOf(GUIDANCE_MARKER_START);
  const firstEnd = content.indexOf(GUIDANCE_MARKER_END);

  if (firstStart === -1 && firstEnd === -1) {
    return { status: "missing" };
  }
  if (firstStart === -1 || firstEnd === -1) {
    return { status: "malformed", reason: "Unpaired Luregate guidance marker." };
  }
  if (firstEnd < firstStart) {
    return { status: "malformed", reason: "Closing Luregate marker appears before opening marker." };
  }
  const secondStart = content.indexOf(GUIDANCE_MARKER_START, firstStart + GUIDANCE_MARKER_START.length);
  const secondEnd = content.indexOf(GUIDANCE_MARKER_END, firstEnd + GUIDANCE_MARKER_END.length);
  if (secondStart !== -1 || secondEnd !== -1) {
    return { status: "malformed", reason: "Multiple Luregate guidance markers found in file." };
  }

  const endIndex = firstEnd + GUIDANCE_MARKER_END.length;
  return {
    status: "found",
    startIndex: firstStart,
    endIndex,
    block: content.slice(firstStart, endIndex),
  };
}

export function planGuidanceTargetInstall(
  targetDir: string,
  target: GuidanceTarget,
  tables: PrivateTableRule[],
): GuidanceFileChange {
  const absRoot = resolve(targetDir);
  const relativePath = getGuidanceRelativePath(target);
  const absolutePath = join(absRoot, relativePath);
  const block = buildGuidanceBlock(tables);

  if (target === "cursor") {
    if (existsSync(absolutePath)) {
      return {
        target,
        relativePath,
        absolutePath,
        action: "unchanged",
        reason: "Cursor rule already exists (preserved)",
        content: readFileSync(absolutePath, "utf8"),
      };
    }
    return {
      target,
      relativePath,
      absolutePath,
      action: "create",
      reason: "Adds always-apply Cursor security guardrails",
      content: renderFreshGuidanceFile("cursor", tables),
    };
  }

  if (existsSync(absolutePath)) {
    const existing = readFileSync(absolutePath, "utf8");
    if (existing.includes(GUIDANCE_MARKER_START)) {
      return {
        target,
        relativePath,
        absolutePath,
        action: "unchanged",
        reason: `Luregate block already present in ${relativePath}`,
        content: existing,
      };
    }
    const separator = existing === "" ? "" : existing.endsWith("\n") ? "\n" : "\n\n";
    return {
      target,
      relativePath,
      absolutePath,
      action: "append",
      reason: `Appends Luregate guardrails without overwriting ${relativePath}`,
      content: `${existing}${separator}${block}\n`,
    };
  }

  return {
    target,
    relativePath,
    absolutePath,
    action: "create",
    reason: `Creates ${relativePath} with vibe-coding security guardrails`,
    content: renderFreshGuidanceFile(target, tables),
  };
}

export function removeManagedGuidanceBlock(content: string, span: ManagedBlockSpan): string {
  const before = content.slice(0, span.startIndex);
  const after = content.slice(span.endIndex);

  const afterLineBreakStripped = after.startsWith("\r\n")
    ? after.slice(2)
    : after.startsWith("\n")
      ? after.slice(1)
      : after;

  // Previously empty file where only the managed block + newline was appended
  if (before === "" && afterLineBreakStripped === "") {
    return "";
  }

  // Block at end of file (most common append layout)
  if (afterLineBreakStripped === "") {
    if (before.endsWith("\r\n\n")) {
      return before.slice(0, -1);
    }
    if (before.endsWith("\n\n")) {
      return before.slice(0, -1);
    }
    if (before.endsWith("\n")) {
      return before.slice(0, -1);
    }
    return before;
  }

  // User added content after the managed block: preserve both before and after cleanly
  if (before === "") {
    return afterLineBreakStripped.replace(/^\r?\n/, "");
  }

  if (before.endsWith("\n\n") && afterLineBreakStripped.startsWith("\n")) {
    return `${before.slice(0, -1)}${afterLineBreakStripped}`;
  }
  if (before.endsWith("\n") && afterLineBreakStripped.startsWith("\n")) {
    return `${before}${afterLineBreakStripped.slice(1)}`;
  }
  return `${before}${afterLineBreakStripped}`;
}

function isUnmodifiedFreshGuidanceFile(
  content: string,
  target: GuidanceTarget,
  tables: PrivateTableRule[],
): boolean {
  if (content === renderFreshGuidanceFile(target, tables)) return true;
  if (tables.length > 0 && content === renderFreshGuidanceFile(target, [])) return true;
  return false;
}

export function planGuidanceTargetUninstall(
  targetDir: string,
  target: GuidanceTarget,
  tables: PrivateTableRule[],
): GuidanceUninstallChange {
  const absRoot = resolve(targetDir);
  const relativePath = getGuidanceRelativePath(target);
  const absolutePath = join(absRoot, relativePath);

  if (!existsSync(absolutePath)) {
    return {
      target,
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: `${relativePath} does not exist`,
    };
  }

  const existing = readFileSync(absolutePath, "utf8");
  const match = findManagedGuidanceBlock(existing);

  if (match.status === "missing") {
    return {
      target,
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: `No Luregate markers in ${relativePath} (existing file preserved)`,
    };
  }

  if (match.status === "malformed") {
    return {
      target,
      relativePath,
      absolutePath,
      action: "preserved",
      reason: `${match.reason} Preserved ${relativePath} for manual review.`,
    };
  }

  if (isUnmodifiedFreshGuidanceFile(existing, target, tables)) {
    return {
      target,
      relativePath,
      absolutePath,
      action: "delete",
      reason: `Deletes unmodified Luregate-generated ${relativePath}`,
    };
  }

  // If the file only contains the default generated header + customized managed block (no user lines outside),
  // preserve custom edits made inside the block rather than silently deleting the file.
  const freshHeader = getGuidanceFreshHeader(target);
  const after = existing.slice(match.endIndex);
  if (
    existing.slice(0, match.startIndex) === freshHeader &&
    (after === "" || after === "\n" || after === "\r\n")
  ) {
    return {
      target,
      relativePath,
      absolutePath,
      action: "preserved",
      reason: `${relativePath} contains custom edits inside the Luregate block (preserved; remove manually if no longer needed)`,
    };
  }

  const nextContent = removeManagedGuidanceBlock(existing, match);
  return {
    target,
    relativePath,
    absolutePath,
    action: "remove-block",
    reason: `Removes only the Luregate managed block from ${relativePath} (preserves existing content and edits)`,
    content: nextContent,
  };
}

export function inspectGuidanceTargetStatus(
  targetDir: string,
  target: GuidanceTarget,
  tables: PrivateTableRule[],
): GuidanceTargetStatus {
  const absRoot = resolve(targetDir);
  const relativePath = getGuidanceRelativePath(target);
  const absolutePath = join(absRoot, relativePath);

  if (!existsSync(absolutePath)) {
    return {
      target,
      relativePath,
      status: "absent",
      reason: "File does not exist",
    };
  }

  const existing = readFileSync(absolutePath, "utf8");
  const match = findManagedGuidanceBlock(existing);
  if (match.status === "missing") {
    return {
      target,
      relativePath,
      status: "unmanaged",
      reason: "Exists without Luregate markers (preserved)",
    };
  }
  if (match.status === "malformed") {
    return {
      target,
      relativePath,
      status: "malformed",
      reason: match.reason,
    };
  }

  if (isUnmodifiedFreshGuidanceFile(existing, target, tables)) {
    return {
      target,
      relativePath,
      status: "managed",
      reason: "Managed by Luregate (generated file)",
    };
  }

  return {
    target,
    relativePath,
    status: "managed-with-user-content",
    reason: "Contains Luregate managed block alongside repository instructions",
  };
}
