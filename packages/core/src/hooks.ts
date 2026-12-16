import { spawnSync } from "node:child_process";
import {
  chmodSync,
  lstatSync,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import {
  GUIDANCE_TARGETS,
  inspectGuidanceTargetStatus,
  planGuidanceTargetInstall,
  planGuidanceTargetUninstall,
  readConfiguredPrivateTables,
  type GuidanceTarget,
  type GuidanceTargetStatus,
} from "./guidance.js";
import type { PrivateTableRule } from "./types.js";

export const HOOK_MARKER_START = "# luregate:hook:start";
export const HOOK_MARKER_END = "# luregate:hook:end";

export const HOOK_INTEGRATIONS = ["native", "pre-commit", "husky", "lefthook"] as const;
export type HookIntegration = (typeof HOOK_INTEGRATIONS)[number];

export type HookInstallAction = "create" | "update" | "append" | "unchanged" | "preserved";
export type HookUninstallAction = "delete" | "remove-block" | "unchanged" | "preserved";
export type HookStatusKind =
  | "absent"
  | "managed"
  | "managed-with-user-content"
  | "unmanaged"
  | "malformed"
  | "unavailable";

export interface HookPlannedChange {
  kind: "hook" | "guidance";
  target: HookIntegration | GuidanceTarget;
  relativePath: string;
  absolutePath: string;
  action: HookInstallAction;
  reason: string;
  content: string;
  executable?: boolean;
}

export interface HookUninstallPlannedChange {
  kind: "hook" | "guidance";
  target: HookIntegration | GuidanceTarget;
  relativePath: string;
  absolutePath: string;
  action: HookUninstallAction;
  reason: string;
  content?: string;
}

export interface HookIntegrationStatus {
  integration: HookIntegration;
  relativePath: string | null;
  status: HookStatusKind;
  reason: string;
}

export interface HooksInstallOptions {
  targetDir: string;
  hooks?: HookIntegration[];
  guidance?: GuidanceTarget[];
  tables?: PrivateTableRule[];
  env?: Record<string, string | undefined>;
}

export interface HooksUninstallOptions {
  targetDir: string;
  hooks?: HookIntegration[];
  guidance?: GuidanceTarget[];
  tables?: PrivateTableRule[];
  env?: Record<string, string | undefined>;
}

export interface HooksInstallPlan {
  targetDir: string;
  changes: HookPlannedChange[];
}

export interface HooksUninstallPlan {
  targetDir: string;
  changes: HookUninstallPlannedChange[];
}

export interface HooksStatusReport {
  targetDir: string;
  gitRepoRoot: string | null;
  hooks: HookIntegrationStatus[];
  guidance: GuidanceTargetStatus[];
}

export interface DistributedHookKit {
  relativePath: string;
  content: string;
}

const SHELL_SHEBANG_RE =
  /^#!\s*(?:\/usr\/bin\/env\s+(?:-S\s+)?(?:sh|bash|dash|ash|zsh)|\/(?:usr\/)?bin\/(?:sh|bash|dash|ash|zsh))(?:\s|$)/;

function runGitText(
  args: string[],
  cwd: string,
  env?: Record<string, string | undefined>,
): { ok: boolean; stdout: string; stderr: string } {
  const res = spawnSync("git", ["-c", "core.fsmonitor=false", ...args], {
    cwd,
    env: { ...process.env, ...(env ?? {}), GIT_OPTIONAL_LOCKS: "0" },
    encoding: "utf8",
    timeout: 10_000,
  });
  return {
    ok: !res.error && res.status === 0,
    stdout: (res.stdout ?? "").trim(),
    stderr: (res.stderr ?? "").trim(),
  };
}

function isPathWithin(childPath: string, parentPath: string): boolean {
  const rel = relative(resolve(parentPath), resolve(childPath));
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

export interface NativeHookPathResolution {
  ok: true;
  repoRoot: string;
  hooksDir: string;
  hookPath: string;
  relativePath: string;
}

export type NativeHookPathResult =
  | NativeHookPathResolution
  | { ok: false; code: "not-git-repo" | "hooks-outside-repo"; reason: string };

export function resolveNativeHookPath(
  targetDir: string,
  env?: Record<string, string | undefined>,
): NativeHookPathResult {
  const absDir = resolve(targetDir);
  if (!existsSync(absDir)) {
    return {
      ok: false,
      code: "not-git-repo",
      reason: `Directory does not exist: ${absDir}`,
    };
  }

  const topRes = runGitText(["rev-parse", "--show-toplevel"], absDir, env);
  if (!topRes.ok || !topRes.stdout) {
    return {
      ok: false,
      code: "not-git-repo",
      reason: `Not inside a Git repository: ${absDir}`,
    };
  }
  const repoRoot = resolve(topRes.stdout);

  const commonDirRes = runGitText(["rev-parse", "--git-common-dir"], repoRoot, env);
  const gitCommonDir = commonDirRes.ok && commonDirRes.stdout
    ? resolve(repoRoot, commonDirRes.stdout)
    : resolve(repoRoot, ".git");

  const hooksDirRes = runGitText(["rev-parse", "--git-path", "hooks"], repoRoot, env);
  const hooksDir = hooksDirRes.ok && hooksDirRes.stdout
    ? resolve(repoRoot, hooksDirRes.stdout)
    : resolve(gitCommonDir, "hooks");

  if (!isPathWithin(hooksDir, repoRoot) && !isPathWithin(hooksDir, gitCommonDir)) {
    return {
      ok: false,
      code: "hooks-outside-repo",
      reason:
        `Resolved Git hooks directory ("${hooksDir}") points outside the repository (core.hooksPath). ` +
        "Refusing to modify hooks outside the repository boundary.",
    };
  }

  const hookPath = join(hooksDir, "pre-commit");
  const relToTarget = relative(absDir, hookPath).replace(/\\/g, "/");
  return {
    ok: true,
    repoRoot,
    hooksDir,
    hookPath,
    relativePath: relToTarget,
  };
}

export function buildNativeHookBlock(): string {
  return [
    HOOK_MARKER_START,
    "if command -v luregate >/dev/null 2>&1; then",
    "  luregate check --staged || exit $?",
    "else",
    '  echo "luregate: CLI not found on PATH (install @luregate/cli or run: luregate hooks uninstall --native --apply)." >&2',
    "  exit 2",
    "fi",
    HOOK_MARKER_END,
  ].join("\n");
}

export function buildFreshNativeHookContent(): string {
  return `#!/bin/sh\n${buildNativeHookBlock()}\n`;
}

export function buildHuskyFreshBlock(): string {
  return [
    HOOK_MARKER_START,
    "if command -v luregate >/dev/null 2>&1; then",
    "  luregate check --staged || exit $?",
    "else",
    '  echo "luregate: CLI not found on PATH (install @luregate/cli or run: luregate hooks uninstall --husky --apply)." >&2',
    "  exit 2",
    "fi",
    HOOK_MARKER_END,
  ].join("\n");
}

export function buildHuskyAppendBlock(): string {
  return [
    HOOK_MARKER_START,
    "luregate_prev_status=$?",
    'if [ "$luregate_prev_status" -ne 0 ]; then exit "$luregate_prev_status"; fi',
    "if command -v luregate >/dev/null 2>&1; then",
    "  luregate check --staged || exit $?",
    "else",
    '  echo "luregate: CLI not found on PATH (install @luregate/cli or run: luregate hooks uninstall --husky --apply)." >&2',
    "  exit 2",
    "fi",
    HOOK_MARKER_END,
  ].join("\n");
}

export function buildFreshHuskyHookContent(): string {
  return `#!/bin/sh\n${buildHuskyFreshBlock()}\n`;
}

export function buildPreCommitRepoBlock(indent = "  "): string {
  return [
    `${indent}${HOOK_MARKER_START}`,
    `${indent}- repo: local`,
    `${indent}  hooks:`,
    `${indent}    - id: luregate-staged`,
    `${indent}      name: Luregate staged offline check`,
    `${indent}      entry: luregate check --staged`,
    `${indent}      language: system`,
    `${indent}      pass_filenames: false`,
    `${indent}      always_run: false`,
    `${indent}      stages: [pre-commit]`,
    `${indent}${HOOK_MARKER_END}`,
  ].join("\n");
}

export function buildFreshPreCommitConfigContent(): string {
  return `repos:\n${buildPreCommitRepoBlock("  ")}\n`;
}

export function buildLefthookCommandBlock(indent = "    "): string {
  return [
    `${indent}${HOOK_MARKER_START}`,
    `${indent}luregate-staged:`,
    `${indent}  run: luregate check --staged`,
    `${indent}${HOOK_MARKER_END}`,
  ].join("\n");
}

export function buildFreshLefthookConfigContent(): string {
  return `pre-commit:\n  commands:\n${buildLefthookCommandBlock("    ")}\n`;
}

export function renderDistributedHookKits(): DistributedHookKit[] {
  return [
    {
      relativePath: "kits/vibe-coding/pre-commit-config.yaml",
      content: buildFreshPreCommitConfigContent(),
    },
    {
      relativePath: "kits/vibe-coding/husky-pre-commit.sh",
      content: buildFreshHuskyHookContent(),
    },
    {
      relativePath: "kits/vibe-coding/lefthook.yml",
      content: buildFreshLefthookConfigContent(),
    },
  ];
}

interface LineBlockSpan {
  status: "found";
  startLine: number;
  endLine: number;
  lines: string[];
  hasTrailingNewline: boolean;
}

type LineBlockMatch =
  | LineBlockSpan
  | { status: "missing" }
  | { status: "malformed"; reason: string };

function findManagedHookBlockLines(content: string): LineBlockMatch {
  const hasTrailingNewline = content.endsWith("\n");
  const normalized = content;
  const rawLines = normalized.split("\n");
  const lines = hasTrailingNewline ? rawLines.slice(0, -1) : rawLines;

  const startLines: number[] = [];
  const endLines: number[] = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (trimmed === HOOK_MARKER_START) startLines.push(i);
    if (trimmed === HOOK_MARKER_END) endLines.push(i);
  }

  if (startLines.length === 0 && endLines.length === 0) {
    return { status: "missing" };
  }
  if (startLines.length !== 1 || endLines.length !== 1) {
    return { status: "malformed", reason: "Expected exactly one pair of Luregate hook markers." };
  }
  if (endLines[0]! < startLines[0]!) {
    return { status: "malformed", reason: "Closing Luregate hook marker appears before opening marker." };
  }

  return {
    status: "found",
    startLine: startLines[0]!,
    endLine: endLines[0]!,
    lines,
    hasTrailingNewline,
  };
}

function removeManagedHookBlockLines(content: string, span: LineBlockSpan): string {
  const remaining = [
    ...span.lines.slice(0, span.startLine),
    ...span.lines.slice(span.endLine + 1),
  ];
  if (remaining.length === 0) return "";
  return `${remaining.join("\n")}${span.hasTrailingNewline ? "\n" : ""}`;
}

function isPosixShellHookBuffer(buf: Buffer): boolean {
  if (buf.includes(0)) return false;
  const text = buf.toString("utf8");
  if (!text.startsWith("#!")) {
    return true;
  }
  const firstLine = text.split(/\r?\n/, 1)[0] ?? "";
  return SHELL_SHEBANG_RE.test(firstLine);
}

function planNativeInstall(
  targetDir: string,
  env?: Record<string, string | undefined>,
): HookPlannedChange {
  const resolved = resolveNativeHookPath(targetDir, env);
  if (!resolved.ok) {
    throw new Error(`Cannot install native Git hook: ${resolved.reason}`);
  }

  const { hookPath, relativePath } = resolved;

  if (!existsSync(hookPath)) {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "create",
      reason: "Creates executable native Git pre-commit hook running offline staged checks",
      content: buildFreshNativeHookContent(),
      executable: true,
    };
  }

  const rawBuf = readFileSync(hookPath);
  if (!isPosixShellHookBuffer(rawBuf)) {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "preserved",
      reason:
        "Existing native pre-commit hook uses a non-shell interpreter or binary format (preserved untouched). Invoke `luregate check --staged` from it manually or use pre-commit/husky/lefthook.",
      content: rawBuf.toString("utf8"),
    };
  }

  const existing = rawBuf.toString("utf8");
  const match = findManagedHookBlockLines(existing);
  if (match.status === "found") {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "unchanged",
      reason: "Luregate hook block already present in native pre-commit hook",
      content: existing,
      executable: true,
    };
  }
  if (match.status === "malformed") {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "preserved",
      reason: `${match.reason} Preserved existing native pre-commit hook untouched.`,
      content: existing,
    };
  }

  const block = buildNativeHookBlock();
  let updated: string;
  if (existing.startsWith("#!")) {
    const nlIdx = existing.indexOf("\n");
    if (nlIdx === -1) {
      updated = `${existing}\n${block}\n`;
    } else {
      const shebangLine = existing.slice(0, nlIdx + 1);
      const rest = existing.slice(nlIdx + 1);
      updated = `${shebangLine}${block}\n${rest}`;
    }
  } else {
    updated = existing === "" ? buildFreshNativeHookContent() : `${block}\n${existing}`;
  }

  return {
    kind: "hook",
    target: "native",
    relativePath,
    absolutePath: hookPath,
    action: "update",
    reason: "Inserts reversible Luregate staged check block into existing native shell pre-commit hook",
    content: updated,
    executable: true,
  };
}

function planNativeUninstall(
  targetDir: string,
  env?: Record<string, string | undefined>,
): HookUninstallPlannedChange {
  const resolved = resolveNativeHookPath(targetDir, env);
  if (!resolved.ok) {
    return {
      kind: "hook",
      target: "native",
      relativePath: ".git/hooks/pre-commit",
      absolutePath: join(resolve(targetDir), ".git/hooks/pre-commit"),
      action: "unchanged",
      reason: resolved.reason,
    };
  }

  const { hookPath, relativePath } = resolved;
  if (!existsSync(hookPath)) {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "unchanged",
      reason: "Native Git pre-commit hook does not exist",
    };
  }

  const rawBuf = readFileSync(hookPath);
  if (rawBuf.includes(0)) {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "unchanged",
      reason: "Existing binary native pre-commit hook has no Luregate markers (preserved)",
    };
  }

  const existing = rawBuf.toString("utf8");
  const match = findManagedHookBlockLines(existing);
  if (match.status === "missing") {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "unchanged",
      reason: "Existing native pre-commit hook has no Luregate markers (preserved)",
    };
  }
  if (match.status === "malformed") {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "preserved",
      reason: `${match.reason} Preserved native pre-commit hook for manual review.`,
    };
  }

  if (existing === buildFreshNativeHookContent()) {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "delete",
      reason: "Deletes unmodified Luregate-created native Git pre-commit hook",
    };
  }

  const nextContent = removeManagedHookBlockLines(existing, match);
  if (nextContent.trim() === "#!/bin/sh" && existing !== buildFreshNativeHookContent()) {
    return {
      kind: "hook",
      target: "native",
      relativePath,
      absolutePath: hookPath,
      action: "preserved",
      reason:
        "Native pre-commit hook contains custom edits inside the Luregate block (preserved; remove manually if no longer needed)",
    };
  }

  return {
    kind: "hook",
    target: "native",
    relativePath,
    absolutePath: hookPath,
    action: "remove-block",
    reason: "Removes only the Luregate managed block from native pre-commit hook (preserves existing hook)",
    content: nextContent,
  };
}

function planHuskyInstall(targetDir: string): HookPlannedChange {
  const absRoot = resolve(targetDir);
  const relativePath = ".husky/pre-commit";
  const absolutePath = join(absRoot, relativePath);

  if (!existsSync(absolutePath)) {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "create",
      reason: "Creates executable .husky/pre-commit running Luregate offline staged checks",
      content: buildFreshHuskyHookContent(),
      executable: true,
    };
  }

  const rawBuf = readFileSync(absolutePath);
  if (!isPosixShellHookBuffer(rawBuf)) {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "preserved",
      reason: "Existing .husky/pre-commit is not a POSIX shell script (preserved untouched)",
      content: rawBuf.toString("utf8"),
    };
  }

  const existing = rawBuf.toString("utf8");
  const match = findManagedHookBlockLines(existing);
  if (match.status === "found") {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: "Luregate hook block already present in .husky/pre-commit",
      content: existing,
      executable: true,
    };
  }
  if (match.status === "malformed") {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "preserved",
      reason: `${match.reason} Preserved existing .husky/pre-commit untouched.`,
      content: existing,
    };
  }

  const block = buildHuskyAppendBlock();
  const prefix = existing === "" ? "" : existing.endsWith("\n") ? existing : `${existing}\n`;
  return {
    kind: "hook",
    target: "husky",
    relativePath,
    absolutePath,
    action: "append",
    reason: "Appends reversible Luregate staged check block to existing .husky/pre-commit",
    content: `${prefix}${block}${existing.endsWith("\n") ? "\n" : ""}`,
    executable: true,
  };
}

function planHuskyUninstall(targetDir: string): HookUninstallPlannedChange {
  const absRoot = resolve(targetDir);
  const relativePath = ".husky/pre-commit";
  const absolutePath = join(absRoot, relativePath);

  if (!existsSync(absolutePath)) {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: ".husky/pre-commit does not exist",
    };
  }

  const rawBuf = readFileSync(absolutePath);
  if (rawBuf.includes(0)) {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: "Existing .husky/pre-commit has no Luregate markers (preserved)",
    };
  }

  const existing = rawBuf.toString("utf8");
  const match = findManagedHookBlockLines(existing);
  if (match.status === "missing") {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: "Existing .husky/pre-commit has no Luregate markers (preserved)",
    };
  }
  if (match.status === "malformed") {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "preserved",
      reason: `${match.reason} Preserved .husky/pre-commit for manual review.`,
    };
  }

  if (existing === buildFreshHuskyHookContent()) {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "delete",
      reason: "Deletes unmodified Luregate-created .husky/pre-commit",
    };
  }

  const nextContent = removeManagedHookBlockLines(existing, match);
  if (nextContent.trim() === "#!/bin/sh" && existing !== buildFreshHuskyHookContent()) {
    return {
      kind: "hook",
      target: "husky",
      relativePath,
      absolutePath,
      action: "preserved",
      reason:
        ".husky/pre-commit contains custom edits inside the Luregate block (preserved; remove manually if no longer needed)",
    };
  }

  return {
    kind: "hook",
    target: "husky",
    relativePath,
    absolutePath,
    action: "remove-block",
    reason: "Removes only the Luregate managed block from .husky/pre-commit (preserves existing commands)",
    content: nextContent,
  };
}

function leadingSpaces(line: string): number {
  let count = 0;
  while (count < line.length && line[count] === " ") count += 1;
  return count;
}

function findYamlSectionEnd(lines: string[], startIndex: number, parentIndent: number): number {
  let lastContentIdx = startIndex;
  for (let i = startIndex + 1; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) {
      continue;
    }
    const indent = leadingSpaces(line);
    const isSameLevelListItem = indent === parentIndent && trimmed.startsWith("- ");
    if (indent <= parentIndent && !isSameLevelListItem) {
      break;
    }
    lastContentIdx = i;
  }
  return lastContentIdx + 1;
}

function planPreCommitInstall(targetDir: string): HookPlannedChange {
  const absRoot = resolve(targetDir);
  const relativePath = ".pre-commit-config.yaml";
  const absolutePath = join(absRoot, relativePath);

  if (!existsSync(absolutePath)) {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "create",
      reason: "Creates offline local .pre-commit-config.yaml hook entry for Luregate",
      content: buildFreshPreCommitConfigContent(),
    };
  }

  const existing = readFileSync(absolutePath, "utf8");
  const match = findManagedHookBlockLines(existing);
  if (match.status === "found") {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: "Luregate hook block already present in .pre-commit-config.yaml",
      content: existing,
    };
  }
  if (match.status === "malformed") {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "preserved",
      reason: `${match.reason} Preserved existing .pre-commit-config.yaml untouched.`,
      content: existing,
    };
  }
  if (/^\s*-\s+id:\s*luregate-staged\b/m.test(existing)) {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: "Manual luregate-staged hook already configured in .pre-commit-config.yaml (preserved)",
      content: existing,
    };
  }

  const hasTrailingNewline = existing.endsWith("\n");
  const normalized = existing;
  const rawLines = normalized.split("\n");
  const lines = hasTrailingNewline ? rawLines.slice(0, -1) : rawLines;

  // Check for flow-style repos: [...] or repos: []
  const flowReposIdx = lines.findIndex((l) => /^repos:\s*\S/.test(l) && !/^repos:\s*#/.test(l));
  if (flowReposIdx !== -1) {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "preserved",
      reason:
        "Existing .pre-commit-config.yaml uses inline/flow-style repos syntax (preserved untouched). Add the local luregate-staged entry from kits/vibe-coding/pre-commit-config.yaml manually.",
      content: existing,
    };
  }

  const reposIdx = lines.findIndex((l) => /^repos:\s*(?:#.*)?$/.test(l));
  if (reposIdx === -1) {
    const wrappedBlock = [
      HOOK_MARKER_START,
      "repos:",
      ...buildPreCommitRepoBlock("  ")
        .split("\n")
        .filter((l) => l.trim() !== HOOK_MARKER_START && l.trim() !== HOOK_MARKER_END),
      HOOK_MARKER_END,
    ].join("\n");
    const prefix = existing === "" ? "" : existing.endsWith("\n") ? existing : `${existing}\n`;
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "append",
      reason: "Appends local Luregate repos block to existing .pre-commit-config.yaml",
      content: `${prefix}${wrappedBlock}${existing.endsWith("\n") ? "\n" : ""}`,
    };
  }

  const insertIdx = findYamlSectionEnd(lines, reposIdx, 0);
  // Detect indentation of existing repo list items under repos:
  let itemIndent = "  ";
  for (let i = reposIdx + 1; i < insertIdx; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    if (trimmed.startsWith("- ")) {
      itemIndent = " ".repeat(leadingSpaces(line));
      break;
    }
  }

  const blockLines = buildPreCommitRepoBlock(itemIndent).split("\n");
  const nextLines = [...lines.slice(0, insertIdx), ...blockLines, ...lines.slice(insertIdx)];
  return {
    kind: "hook",
    target: "pre-commit",
    relativePath,
    absolutePath,
    action: "update",
    reason: "Inserts reversible local Luregate hook into existing .pre-commit-config.yaml",
    content: `${nextLines.join("\n")}${existing.endsWith("\n") ? "\n" : ""}`,
  };
}

function planPreCommitUninstall(targetDir: string): HookUninstallPlannedChange {
  const absRoot = resolve(targetDir);
  const relativePath = ".pre-commit-config.yaml";
  const absolutePath = join(absRoot, relativePath);

  if (!existsSync(absolutePath)) {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: ".pre-commit-config.yaml does not exist",
    };
  }

  const existing = readFileSync(absolutePath, "utf8");
  const match = findManagedHookBlockLines(existing);
  if (match.status === "missing") {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: "Existing .pre-commit-config.yaml has no Luregate markers (preserved)",
    };
  }
  if (match.status === "malformed") {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "preserved",
      reason: `${match.reason} Preserved .pre-commit-config.yaml for manual review.`,
    };
  }

  if (existing === buildFreshPreCommitConfigContent()) {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "delete",
      reason: "Deletes unmodified Luregate-created .pre-commit-config.yaml",
    };
  }

  const nextContent = removeManagedHookBlockLines(existing, match);
  if (nextContent.trim() === "repos:") {
    return {
      kind: "hook",
      target: "pre-commit",
      relativePath,
      absolutePath,
      action: "preserved",
      reason:
        ".pre-commit-config.yaml contains custom edits inside the Luregate block (preserved; remove manually if no longer needed)",
    };
  }

  return {
    kind: "hook",
    target: "pre-commit",
    relativePath,
    absolutePath,
    action: "remove-block",
    reason: "Removes only the Luregate managed block from .pre-commit-config.yaml (preserves existing hooks)",
    content: nextContent,
  };
}

function resolveLefthookRelativePath(targetDir: string): string {
  const absRoot = resolve(targetDir);
  if (existsSync(join(absRoot, "lefthook.yml"))) return "lefthook.yml";
  if (existsSync(join(absRoot, ".lefthook.yml"))) return ".lefthook.yml";
  return "lefthook.yml";
}

function planLefthookInstall(targetDir: string): HookPlannedChange {
  const absRoot = resolve(targetDir);
  const relativePath = resolveLefthookRelativePath(absRoot);
  const absolutePath = join(absRoot, relativePath);

  if (!existsSync(absolutePath)) {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "create",
      reason: "Creates lefthook.yml with Luregate offline staged pre-commit command",
      content: buildFreshLefthookConfigContent(),
    };
  }

  const existing = readFileSync(absolutePath, "utf8");
  const match = findManagedHookBlockLines(existing);
  if (match.status === "found") {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: `Luregate hook block already present in ${relativePath}`,
      content: existing,
    };
  }
  if (match.status === "malformed") {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "preserved",
      reason: `${match.reason} Preserved existing ${relativePath} untouched.`,
      content: existing,
    };
  }
  if (/^\s+luregate-staged:\s*(?:#.*)?$/m.test(existing)) {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: `Manual luregate-staged command already configured in ${relativePath} (preserved)`,
      content: existing,
    };
  }

  const hasTrailingNewline = existing.endsWith("\n");
  const normalized = existing;
  const rawLines = normalized.split("\n");
  const lines = hasTrailingNewline ? rawLines.slice(0, -1) : rawLines;

  // Check flow-style pre-commit: { ... }
  const flowPreCommit = lines.findIndex((l) => /^pre-commit:\s*\S/.test(l) && !/^pre-commit:\s*#/.test(l));
  if (flowPreCommit !== -1) {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "preserved",
      reason:
        `Existing ${relativePath} uses inline/flow-style pre-commit syntax (preserved untouched). Add the luregate-staged command from kits/vibe-coding/lefthook.yml manually.`,
      content: existing,
    };
  }

  const preCommitIdx = lines.findIndex((l) => /^pre-commit:\s*(?:#.*)?$/.test(l));
  if (preCommitIdx === -1) {
    const wrappedBlock = [
      HOOK_MARKER_START,
      "pre-commit:",
      "  commands:",
      "    luregate-staged:",
      "      run: luregate check --staged",
      HOOK_MARKER_END,
    ].join("\n");
    const prefix = existing === "" ? "" : existing.endsWith("\n") ? existing : `${existing}\n`;
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "append",
      reason: `Appends reversible Luregate pre-commit section to existing ${relativePath}`,
      content: `${prefix}${wrappedBlock}${existing.endsWith("\n") ? "\n" : ""}`,
    };
  }

  const preCommitEnd = findYamlSectionEnd(lines, preCommitIdx, 0);

  // Detect pre-commit child indentation and look for commands:
  let preCommitChildIndent = 2;
  let commandsIdx = -1;
  let flowCommandsFound = false;

  for (let i = preCommitIdx + 1; i < preCommitEnd; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;
    const indent = leadingSpaces(line);
    if (indent > 0 && preCommitChildIndent === 2) {
      preCommitChildIndent = indent;
    }
    if (indent === preCommitChildIndent) {
      if (/^commands:\s*(?:#.*)?$/.test(trimmed)) {
        commandsIdx = i;
        break;
      }
      if (/^commands:\s*\S/.test(trimmed)) {
        flowCommandsFound = true;
        break;
      }
    }
  }

  if (flowCommandsFound) {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "preserved",
      reason:
        `Existing ${relativePath} uses inline/flow-style commands syntax (preserved untouched). Add the luregate-staged command from kits/vibe-coding/lefthook.yml manually.`,
      content: existing,
    };
  }

  if (commandsIdx !== -1) {
    const commandsEnd = findYamlSectionEnd(lines, commandsIdx, preCommitChildIndent);
    let cmdIndent = preCommitChildIndent + 2;
    for (let i = commandsIdx + 1; i < commandsEnd; i++) {
      const line = lines[i]!;
      const trimmed = line.trim();
      if (trimmed === "" || trimmed.startsWith("#")) continue;
      const indent = leadingSpaces(line);
      if (indent > preCommitChildIndent) {
        cmdIndent = indent;
        break;
      }
    }
    const blockLines = buildLefthookCommandBlock(" ".repeat(cmdIndent)).split("\n");
    const nextLines = [...lines.slice(0, commandsEnd), ...blockLines, ...lines.slice(commandsEnd)];
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "update",
      reason: `Inserts reversible Luregate command into existing ${relativePath} pre-commit.commands`,
      content: `${nextLines.join("\n")}${existing.endsWith("\n") ? "\n" : ""}`,
    };
  }

  // pre-commit exists without a commands: key
  const ind = " ".repeat(preCommitChildIndent);
  const blockLines = [
    `${ind}${HOOK_MARKER_START}`,
    `${ind}commands:`,
    `${ind}  luregate-staged:`,
    `${ind}    run: luregate check --staged`,
    `${ind}${HOOK_MARKER_END}`,
  ];
  const nextLines = [...lines.slice(0, preCommitEnd), ...blockLines, ...lines.slice(preCommitEnd)];
  return {
    kind: "hook",
    target: "lefthook",
    relativePath,
    absolutePath,
    action: "update",
    reason: `Adds reversible Luregate commands block under pre-commit in existing ${relativePath}`,
    content: `${nextLines.join("\n")}${existing.endsWith("\n") ? "\n" : ""}`,
  };
}

function planLefthookUninstall(targetDir: string): HookUninstallPlannedChange {
  const absRoot = resolve(targetDir);
  const relativePath = resolveLefthookRelativePath(absRoot);
  const absolutePath = join(absRoot, relativePath);

  if (!existsSync(absolutePath)) {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: `${relativePath} does not exist`,
    };
  }

  const existing = readFileSync(absolutePath, "utf8");
  const match = findManagedHookBlockLines(existing);
  if (match.status === "missing") {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "unchanged",
      reason: `Existing ${relativePath} has no Luregate markers (preserved)`,
    };
  }
  if (match.status === "malformed") {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "preserved",
      reason: `${match.reason} Preserved ${relativePath} for manual review.`,
    };
  }

  if (existing === buildFreshLefthookConfigContent()) {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "delete",
      reason: `Deletes unmodified Luregate-created ${relativePath}`,
    };
  }

  const nextContent = removeManagedHookBlockLines(existing, match);
  if (nextContent.replace(/\s+/g, "") === "pre-commit:commands:") {
    return {
      kind: "hook",
      target: "lefthook",
      relativePath,
      absolutePath,
      action: "preserved",
      reason:
        `${relativePath} contains custom edits inside the Luregate block (preserved; remove manually if no longer needed)`,
    };
  }

  return {
    kind: "hook",
    target: "lefthook",
    relativePath,
    absolutePath,
    action: "remove-block",
    reason: `Removes only the Luregate managed block from ${relativePath} (preserves existing hooks)`,
    content: nextContent,
  };
}

export function planSingleHookInstall(
  targetDir: string,
  integration: HookIntegration,
  env?: Record<string, string | undefined>,
): HookPlannedChange {
  if (integration === "native") return planNativeInstall(targetDir, env);
  if (integration === "husky") return planHuskyInstall(targetDir);
  if (integration === "pre-commit") return planPreCommitInstall(targetDir);
  return planLefthookInstall(targetDir);
}

export function planSingleHookUninstall(
  targetDir: string,
  integration: HookIntegration,
  env?: Record<string, string | undefined>,
): HookUninstallPlannedChange {
  if (integration === "native") return planNativeUninstall(targetDir, env);
  if (integration === "husky") return planHuskyUninstall(targetDir);
  if (integration === "pre-commit") return planPreCommitUninstall(targetDir);
  return planLefthookUninstall(targetDir);
}

export function planHooksInstall(options: HooksInstallOptions): HooksInstallPlan {
  const targetDir = resolve(options.targetDir);
  const hooks = [...new Set(options.hooks ?? [])];
  const guidance = [...new Set(options.guidance ?? [])];

  if (hooks.length === 0 && guidance.length === 0) {
    throw new Error(
      "No hook or guidance target selected. Pass at least one of --native, --pre-commit, --husky, --lefthook, --agents, --claude, --cursor, or --all-guidance.",
    );
  }

  const tables = options.tables ?? readConfiguredPrivateTables(targetDir);
  const changes: HookPlannedChange[] = [];

  for (const integration of hooks) {
    changes.push(planSingleHookInstall(targetDir, integration, options.env));
  }

  for (const target of guidance) {
    const gChange = planGuidanceTargetInstall(targetDir, target, tables);
    changes.push({
      kind: "guidance",
      target: gChange.target,
      relativePath: gChange.relativePath,
      absolutePath: gChange.absolutePath,
      action: gChange.action,
      reason: gChange.reason,
      content: gChange.content,
    });
  }

  return { targetDir, changes };
}

// Check the whole plan before changing any files, including dangling links.
export function assertSafeInstallPaths(plan: {
  targetDir: string;
  changes: readonly { action: string; absolutePath: string }[];
}): void {
  for (const change of plan.changes) {
    if (change.action === "unchanged" || change.action === "preserved") continue;
    let path = resolve(change.absolutePath);
    while (path !== resolve(plan.targetDir) && path !== dirname(path)) {
      const entry = lstatSync(path, { throwIfNoEntry: false });
      if (entry?.isSymbolicLink() || (entry?.isFile() && entry.nlink > 1)) {
        throw new Error("Refusing to modify a linked installation path: " + path);
      }
      path = dirname(path);
    }
  }
}

export function applyHooksInstallPlan(plan: HooksInstallPlan): HookPlannedChange[] {
  assertSafeInstallPaths(plan);
  const written: HookPlannedChange[] = [];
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

export function planHooksUninstall(options: HooksUninstallOptions): HooksUninstallPlan {
  const targetDir = resolve(options.targetDir);
  const hooks = [...new Set(options.hooks ?? [])];
  const guidance = [...new Set(options.guidance ?? [])];

  if (hooks.length === 0 && guidance.length === 0) {
    throw new Error(
      "No hook or guidance target selected for removal. Pass specific target flags (e.g. --native, --husky, --claude) or --all.",
    );
  }

  const tables = options.tables ?? readConfiguredPrivateTables(targetDir);
  const changes: HookUninstallPlannedChange[] = [];

  for (const integration of hooks) {
    changes.push(planSingleHookUninstall(targetDir, integration, options.env));
  }

  for (const target of guidance) {
    const gChange = planGuidanceTargetUninstall(targetDir, target, tables);
    changes.push({
      kind: "guidance",
      target: gChange.target,
      relativePath: gChange.relativePath,
      absolutePath: gChange.absolutePath,
      action: gChange.action,
      reason: gChange.reason,
      content: gChange.content,
    });
  }

  return { targetDir, changes };
}

export function applyHooksUninstallPlan(plan: HooksUninstallPlan): HookUninstallPlannedChange[] {
  assertSafeInstallPaths(plan);
  const applied: HookUninstallPlannedChange[] = [];
  for (const change of plan.changes) {
    if (change.action === "unchanged" || change.action === "preserved") continue;
    if (change.action === "delete") {
      if (existsSync(change.absolutePath)) {
        unlinkSync(change.absolutePath);
      }
      applied.push(change);
      continue;
    }
    if (change.action === "remove-block" && change.content !== undefined) {
      let existingMode: number | undefined;
      if (existsSync(change.absolutePath)) {
        try {
          existingMode = statSync(change.absolutePath).mode;
        } catch {
          // ignore
        }
      }
      writeFileSync(change.absolutePath, change.content, "utf8");
      if (existingMode !== undefined) {
        chmodSync(change.absolutePath, existingMode);
      }
      applied.push(change);
    }
  }
  return applied;
}

function inspectSingleHookStatus(
  targetDir: string,
  integration: HookIntegration,
  env?: Record<string, string | undefined>,
): HookIntegrationStatus {
  const absRoot = resolve(targetDir);

  if (integration === "native") {
    const resolved = resolveNativeHookPath(absRoot, env);
    if (!resolved.ok) {
      return {
        integration,
        relativePath: null,
        status: "unavailable",
        reason: resolved.reason,
      };
    }
    if (!existsSync(resolved.hookPath)) {
      return {
        integration,
        relativePath: resolved.relativePath,
        status: "absent",
        reason: "Native pre-commit hook not installed",
      };
    }
    const rawBuf = readFileSync(resolved.hookPath);
    if (rawBuf.includes(0)) {
      return {
        integration,
        relativePath: resolved.relativePath,
        status: "unmanaged",
        reason: "Binary pre-commit hook present without Luregate markers",
      };
    }
    const text = rawBuf.toString("utf8");
    const match = findManagedHookBlockLines(text);
    if (match.status === "missing") {
      return {
        integration,
        relativePath: resolved.relativePath,
        status: "unmanaged",
        reason: "Existing pre-commit hook without Luregate markers",
      };
    }
    if (match.status === "malformed") {
      return {
        integration,
        relativePath: resolved.relativePath,
        status: "malformed",
        reason: match.reason,
      };
    }
    return {
      integration,
      relativePath: resolved.relativePath,
      status: text === buildFreshNativeHookContent() ? "managed" : "managed-with-user-content",
      reason:
        text === buildFreshNativeHookContent()
          ? "Managed by Luregate (generated hook)"
          : "Contains Luregate managed block alongside existing hook logic",
    };
  }

  const relativePath =
    integration === "husky"
      ? ".husky/pre-commit"
      : integration === "pre-commit"
        ? ".pre-commit-config.yaml"
        : resolveLefthookRelativePath(absRoot);
  const absPath = join(absRoot, relativePath);

  if (!existsSync(absPath)) {
    return {
      integration,
      relativePath,
      status: "absent",
      reason: `${relativePath} not present`,
    };
  }

  const rawBuf = readFileSync(absPath);
  if (rawBuf.includes(0)) {
    return {
      integration,
      relativePath,
      status: "unmanaged",
      reason: `${relativePath} is binary (unmanaged)`,
    };
  }

  const text = rawBuf.toString("utf8");
  const match = findManagedHookBlockLines(text);
  if (match.status === "missing") {
    return {
      integration,
      relativePath,
      status: "unmanaged",
      reason: `${relativePath} exists without Luregate markers`,
    };
  }
  if (match.status === "malformed") {
    return {
      integration,
      relativePath,
      status: "malformed",
      reason: match.reason,
    };
  }

  const fresh =
    integration === "husky"
      ? buildFreshHuskyHookContent()
      : integration === "pre-commit"
        ? buildFreshPreCommitConfigContent()
        : buildFreshLefthookConfigContent();

  return {
    integration,
    relativePath,
    status: text === fresh ? "managed" : "managed-with-user-content",
    reason:
      text === fresh
        ? `Managed by Luregate (generated ${relativePath})`
        : `Contains Luregate managed block alongside existing ${relativePath} entries`,
  };
}

export function inspectHooksStatus(
  targetDir: string,
  env?: Record<string, string | undefined>,
): HooksStatusReport {
  const absDir = resolve(targetDir);
  const topRes = existsSync(absDir)
    ? runGitText(["rev-parse", "--show-toplevel"], absDir, env)
    : { ok: false, stdout: "", stderr: "" };
  const gitRepoRoot = topRes.ok && topRes.stdout ? resolve(topRes.stdout) : null;
  const tables = existsSync(absDir) ? readConfiguredPrivateTables(absDir) : [];

  return {
    targetDir: absDir,
    gitRepoRoot,
    hooks: HOOK_INTEGRATIONS.map((integration) => inspectSingleHookStatus(absDir, integration, env)),
    guidance: GUIDANCE_TARGETS.map((target) => inspectGuidanceTargetStatus(absDir, target, tables)),
  };
}

export function formatHooksInstallPlan(plan: HooksInstallPlan, applied: boolean): string {
  const lines: string[] = [];
  const mode = applied ? "APPLIED" : "DRY-RUN (pass --apply to write files)";
  lines.push(`LUREGATE hooks install · ${plan.targetDir} :: ${mode}`);
  lines.push("");

  for (const c of plan.changes) {
    const tag =
      c.action === "create"
        ? "[CREATE]"
        : c.action === "update"
          ? "[UPDATE]"
          : c.action === "append"
            ? "[APPEND]"
            : c.action === "preserved"
              ? "[PRESERVED]"
              : "[UNCHANGED]";
    lines.push(`${tag} ${c.relativePath} (${c.kind}:${c.target})`);
    lines.push(`    ${c.reason}`);
  }

  const pending = plan.changes.filter((c) => c.action !== "unchanged" && c.action !== "preserved").length;
  lines.push("");
  if (pending === 0) {
    lines.push("No files to modify.");
  } else if (applied) {
    lines.push(`Applied ${pending} change(s). Run "luregate check --staged" to test staged checks.`);
  } else {
    lines.push(`${pending} change(s) planned. Re-run with "--apply" to confirm.`);
  }

  return lines.join("\n");
}

export function formatHooksUninstallPlan(plan: HooksUninstallPlan, applied: boolean): string {
  const lines: string[] = [];
  const mode = applied ? "APPLIED" : "DRY-RUN (pass --apply to apply removals)";
  lines.push(`LUREGATE hooks uninstall · ${plan.targetDir} :: ${mode}`);
  lines.push("");

  for (const c of plan.changes) {
    const tag =
      c.action === "delete"
        ? "[DELETE]"
        : c.action === "remove-block"
          ? "[REMOVE-BLOCK]"
          : c.action === "preserved"
            ? "[PRESERVED]"
            : "[UNCHANGED]";
    lines.push(`${tag} ${c.relativePath} (${c.kind}:${c.target})`);
    lines.push(`    ${c.reason}`);
  }

  const pending = plan.changes.filter((c) => c.action !== "unchanged" && c.action !== "preserved").length;
  lines.push("");
  if (pending === 0) {
    lines.push("No Luregate-managed hooks or guidance blocks to remove.");
  } else if (applied) {
    lines.push(`Reverted ${pending} file(s) while preserving existing hooks, rules, and edits.`);
  } else {
    lines.push(`${pending} removal(s) planned. Re-run with "--apply" to confirm.`);
  }

  return lines.join("\n");
}

export function formatHooksStatus(report: HooksStatusReport): string {
  const lines: string[] = [];
  lines.push(`LUREGATE hooks status · ${report.targetDir}`);
  lines.push(`Git repository: ${report.gitRepoRoot ?? "not detected"}`);
  lines.push("");
  lines.push("Git hooks:");
  for (const h of report.hooks) {
    lines.push(`  [${h.status}] ${h.integration}${h.relativePath ? ` (${h.relativePath})` : ""}`);
    lines.push(`      ${h.reason}`);
  }
  lines.push("");
  lines.push("Shared assistant guidance:");
  for (const g of report.guidance) {
    lines.push(`  [${g.status}] ${g.target} (${g.relativePath})`);
    lines.push(`      ${g.reason}`);
  }
  return lines.join("\n");
}
