import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildGuidanceBlock,
  GUIDANCE_MARKER_END,
  GUIDANCE_MARKER_START,
  renderDistributedGuidanceKits,
  renderFreshGuidanceFile,
} from "./guidance.js";
import {
  applyHooksInstallPlan,
  applyHooksUninstallPlan,
  HOOK_MARKER_END,
  HOOK_MARKER_START,
  inspectHooksStatus,
  planHooksInstall,
  planHooksUninstall,
  renderDistributedHookKits,
} from "./hooks.js";
import { formatMarkdownReport, formatTerminalReport } from "./report.js";
import { formatSarifReport } from "./sarif.js";
import { MAX_SECRET_FILE_BYTES } from "./checks/secrets.js";
import { parseGitRawDiffZ, runStagedChecks } from "./staged.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");

function isolatedGitEnv(extra?: Record<string, string>): Record<string, string> {
  return {
    ...process.env as Record<string, string>,
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "Luregate Test",
    GIT_AUTHOR_EMAIL: "test@example.com",
    GIT_COMMITTER_NAME: "Luregate Test",
    GIT_COMMITTER_EMAIL: "test@example.com",
    ...(extra ?? {}),
  };
}

function git(cwd: string, args: string[], env?: Record<string, string>): string {
  const res = spawnSync("git", ["-c", "commit.gpgsign=false", ...args], {
    cwd,
    env: isolatedGitEnv(env),
    encoding: "utf8",
  });
  assert.equal(
    res.status,
    0,
    `git ${args.join(" ")} failed (status ${String(res.status)}):\nstdout: ${res.stdout}\nstderr: ${res.stderr}`,
  );
  return res.stdout;
}

function initTempGitRepo(prefix = "luregate-staged-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  git(dir, ["init", "-q"]);
  git(dir, ["config", "user.name", "Luregate Test"]);
  git(dir, ["config", "user.email", "test@example.com"]);
  return dir;
}

function writeRel(root: string, relPath: string, content: string | Buffer): void {
  const abs = join(root, relPath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content);
}

// Synthetic test secrets assembled dynamically so static scanners do not trip on source literals
const FAKE_STRIPE_SECRET = ["sk_live_", "99887766554433221100aabbcc"].join("");
const FAKE_SUPABASE_SECRET = ["sb_secret_", "1234567890abcdef123456"].join("");
const FAKE_OPENAI_SECRET = ["sk-proj-", "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"].join("");
const FAKE_DB_PASSWORD = ["Super", "Secret", "DbPass9988"].join("");
const FAKE_DB_URI = `postgres://admin:${FAKE_DB_PASSWORD}@db.internal.invalid/app`;

test("shared guidance and hook kits in kits/vibe-coding match single-source templates byte for byte", () => {
  const guidanceKits = renderDistributedGuidanceKits();
  const hookKits = renderDistributedHookKits();
  const allKits = [...guidanceKits, ...hookKits];

  assert.equal(allKits.length, 6);
  for (const kit of allKits) {
    const diskPath = resolve(REPO_ROOT, kit.relativePath);
    assert.equal(existsSync(diskPath), true, `Missing distributed kit: ${kit.relativePath}`);
    const actual = readFileSync(diskPath, "utf8");
    assert.equal(actual, kit.content, `Kit ${kit.relativePath} drifted from core template`);
  }

  // Verify AGENTS.md, CLAUDE.md, and Cursor share the exact same managed block body
  const tables = [{ table: "orders", schema: "public", ownerColumn: "account_id" }];
  const block = buildGuidanceBlock(tables);
  for (const target of ["agents", "claude", "cursor"] as const) {
    const rendered = renderFreshGuidanceFile(target, tables);
    assert.ok(rendered.includes(block), `${target} must contain the shared guidance block verbatim`);
    assert.ok(rendered.includes(GUIDANCE_MARKER_START));
    assert.ok(rendered.includes(GUIDANCE_MARKER_END));
  }
});

test("runStagedChecks handles partial staging in both directions using Git index blobs only", (t) => {
  const repo = initTempGitRepo("luregate-partial-");
  t.after(() => rmSync(repo, { recursive: true, force: true }));

  // Base clean commit
  writeRel(repo, "src/config.ts", "export const mode = 'clean';\n");
  writeRel(repo, ".env.local", "NEXT_PUBLIC_SUPABASE_ANON_KEY=anon_publishable_12345\n");
  git(repo, ["add", "."]);
  git(repo, ["commit", "-q", "-m", "initial clean"]);

  // Direction 1: secret STAGED in index, working tree CLEANED afterwards -> MUST FAIL
  writeRel(repo, "src/config.ts", `export const key = "${FAKE_STRIPE_SECRET}";\n`);
  git(repo, ["add", "src/config.ts"]);
  // Clean working tree without staging
  writeRel(repo, "src/config.ts", "export const key = process.env.STRIPE_KEY;\n");

  const failReport = runStagedChecks({ targetDir: repo, env: isolatedGitEnv() });
  assert.equal(failReport.overallStatus, "fail");
  assert.equal(failReport.staged.offline, true);
  assert.equal(failReport.staged.projectCodeExecuted, false);
  assert.equal(failReport.staged.stats.scannedFiles, 1);
  assert.ok(failReport.findings.some((f) => f.ruleId === "SEC-02" && f.file === "src/config.ts"));

  // Ensure raw secret never leaks in any rendered report format
  const serializedOutputs = [
    JSON.stringify(failReport),
    formatTerminalReport(failReport, false),
    formatMarkdownReport(failReport),
    formatSarifReport(failReport),
  ];
  for (const out of serializedOutputs) {
    assert.equal(out.includes(FAKE_STRIPE_SECRET), false, "Raw secret must never leak into output");
  }

  // Also test: secret STAGED in index, working tree file DELETED -> MUST STILL FAIL
  unlinkSync(join(repo, "src/config.ts"));
  const deletedWorktreeReport = runStagedChecks({ targetDir: repo, env: isolatedGitEnv() });
  assert.equal(deletedWorktreeReport.overallStatus, "fail");
  assert.ok(deletedWorktreeReport.findings.some((f) => f.ruleId === "SEC-02" && f.file === "src/config.ts"));

  // Direction 2: CLEAN content staged in index, secret ONLY in working tree -> MUST PASS
  writeRel(repo, "src/config.ts", "export const key = process.env.STRIPE_KEY;\n");
  git(repo, ["add", "src/config.ts"]);
  // Now inject secret in working tree WITHOUT staging it
  writeRel(
    repo,
    "src/config.ts",
    `export const key = "${FAKE_STRIPE_SECRET}";\nexport const db = "${FAKE_DB_URI}";\n`,
  );
  writeRel(
    repo,
    ".env.local",
    `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${FAKE_SUPABASE_SECRET}\n`,
  );

  const passReport = runStagedChecks({ targetDir: repo, env: isolatedGitEnv() });
  assert.equal(passReport.overallStatus, "pass");
  assert.equal(passReport.staged.stats.scannedFiles, 1);
  assert.ok(passReport.findings.every((f) => f.status === "pass"));
  assert.equal(JSON.stringify(passReport).includes(FAKE_STRIPE_SECRET), false);
  assert.equal(JSON.stringify(passReport).includes(FAKE_SUPABASE_SECRET), false);
});

test("runStagedChecks handles deletions, renames, spaces, special characters, binary and oversized files", (t) => {
  const repo = initTempGitRepo("luregate-edge-");
  t.after(() => rmSync(repo, { recursive: true, force: true }));

  // Commit initial files including one with spaces and one with a secret (simulating legacy history)
  writeRel(repo, "legacy secret.env", `STRIPE_KEY=${FAKE_STRIPE_SECRET}\n`);
  writeRel(repo, "folder with spaces/sub dir/app config.ts", "export const ok = true;\n");
  writeRel(repo, "plain.json", '{"name":"ok"}\n');
  git(repo, ["add", "."]);
  git(repo, ["commit", "-q", "-m", "base"]);

  // 1. Pure rename (R100) of a committed file with a secret -> MUST FAIL with new spaced path
  mkdirSync(join(repo, "moved dir"), { recursive: true });
  git(repo, ["mv", "legacy secret.env", "moved dir/renamed secret.env"]);
  const pureRenameReport = runStagedChecks({ targetDir: repo, env: isolatedGitEnv() });
  assert.equal(pureRenameReport.overallStatus, "fail");
  assert.equal(pureRenameReport.staged.stats.renamedCount, 1);
  assert.ok(
    pureRenameReport.findings.some(
      (f) => f.ruleId === "SEC-02" && f.file === "moved dir/renamed secret.env",
    ),
  );
  assert.equal(JSON.stringify(pureRenameReport).includes(FAKE_STRIPE_SECRET), false);
  git(repo, ["reset", "-q", "--hard", "HEAD"]);

  // 2. Staged deletion of a file with a secret -> MUST PASS (deleted file is skipped)
  git(repo, ["rm", "-q", "legacy secret.env"]);
  const delReport = runStagedChecks({ targetDir: repo, env: isolatedGitEnv() });
  assert.equal(delReport.overallStatus, "pass");
  assert.equal(delReport.staged.stats.deletedSkipped, 1);
  assert.equal(delReport.staged.stats.scannedFiles, 0);
  git(repo, ["commit", "-q", "-m", "remove legacy secret"]);

  // 3. Rename to a path with spaces & MCP filename + add secret -> MUST FAIL with SEC-03 and new path
  writeRel(repo, "plain.json", JSON.stringify({ env: { OPENAI_API_KEY: FAKE_OPENAI_SECRET } }));
  git(repo, ["add", "plain.json"]);
  mkdirSync(join(repo, "team folder (prod)"), { recursive: true });
  git(repo, ["mv", "plain.json", "team folder (prod)/mcp.json"]);

  const renameReport = runStagedChecks({ targetDir: repo, env: isolatedGitEnv() });
  assert.equal(renameReport.overallStatus, "fail");
  assert.ok(
    renameReport.findings.some(
      (f) => f.ruleId === "SEC-03" && f.file === "team folder (prod)/mcp.json",
    ),
    `Expected SEC-03 at renamed path, got: ${JSON.stringify(renameReport.findings)}`,
  );
  assert.equal(JSON.stringify(renameReport).includes(FAKE_OPENAI_SECRET), false);

  // Reset rename and test pure rename (R100) + leading-dash filename + spaces + binary + oversized
  git(repo, ["reset", "-q", "--hard", "HEAD"]);
  writeRel(repo, "dir with spaces/file 'quoted' (1).ts", `export const db = "${FAKE_DB_URI}";\n`);
  writeRel(repo, "-leading-dash.env", "NEXT_PUBLIC_SUPABASE_URL=https://example.supabase.co\n");
  writeRel(repo, "assets/image.bin", Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02]));
  writeRel(repo, "big.txt", "a".repeat(MAX_SECRET_FILE_BYTES + 1024));
  git(repo, ["add", "."]);

  const mixedReport = runStagedChecks({ targetDir: repo, env: isolatedGitEnv() });
  assert.equal(mixedReport.overallStatus, "fail");
  assert.ok(
    mixedReport.findings.some(
      (f) => f.ruleId === "SEC-02" && f.file === "dir with spaces/file 'quoted' (1).ts",
    ),
  );
  assert.equal(mixedReport.staged.stats.oversizedSkipped, 1);
  assert.equal(mixedReport.staged.stats.nonInspectableSkipped, 1);
  assert.equal(JSON.stringify(mixedReport).includes(FAKE_DB_PASSWORD), false);

  // Binary file with text extension (NUL byte) is skipped safely
  git(repo, ["reset", "-q", "--hard", "HEAD"]);
  writeRel(repo, "binary-disguised.ts", Buffer.from([0x61, 0x62, 0x00, 0x63]));
  git(repo, ["add", "binary-disguised.ts"]);
  const binReport = runStagedChecks({ targetDir: repo, env: isolatedGitEnv() });
  assert.equal(binReport.overallStatus, "pass");
  assert.equal(binReport.staged.stats.binarySkipped, 1);
});

test("runStagedChecks handles unborn HEAD, non-git directories, malformed config redaction, and config ignorePaths", (t) => {
  // 1. Unborn HEAD (brand-new git init with zero commits)
  const freshRepo = initTempGitRepo("luregate-unborn-");
  t.after(() => rmSync(freshRepo, { recursive: true, force: true }));
  writeRel(freshRepo, ".env", `NEXT_PUBLIC_STRIPE_SECRET=${FAKE_STRIPE_SECRET}\n`);
  git(freshRepo, ["add", ".env"]);
  const unbornFail = runStagedChecks({ targetDir: freshRepo, env: isolatedGitEnv() });
  assert.equal(unbornFail.overallStatus, "fail");
  assert.ok(unbornFail.findings.some((f) => f.ruleId === "SEC-01" && f.file === ".env"));
  assert.equal(JSON.stringify(unbornFail).includes(FAKE_STRIPE_SECRET), false);

  // 2. ignorePaths in luregate.config.json is respected
  writeRel(
    freshRepo,
    "luregate.config.json",
    JSON.stringify({
      schemaVersion: "0.1.0",
      projectName: "staged-ignore-demo",
      secrets: { enabled: true, ignorePaths: [".env"] },
    }),
  );
  const ignoredPass = runStagedChecks({ targetDir: freshRepo, env: isolatedGitEnv() });
  assert.equal(ignoredPass.overallStatus, "pass");
  assert.equal(ignoredPass.staged.stats.ignoredSkipped, 1);

  // 3. Malformed config with embedded secret returns incomplete and redacts secret
  writeRel(freshRepo, "luregate.config.json", `{ "bad": "${FAKE_STRIPE_SECRET}" `);
  const badCfg = runStagedChecks({ targetDir: freshRepo, env: isolatedGitEnv() });
  assert.equal(badCfg.overallStatus, "incomplete");
  assert.equal(JSON.stringify(badCfg).includes(FAKE_STRIPE_SECRET), false);

  // 4. Non-git directory returns incomplete (never pass)
  const nonGit = mkdtempSync(join(tmpdir(), "luregate-nongit-"));
  t.after(() => rmSync(nonGit, { recursive: true, force: true }));
  const nonGitReport = runStagedChecks({ targetDir: nonGit, env: isolatedGitEnv() });
  assert.equal(nonGitReport.overallStatus, "incomplete");
  assert.equal(nonGitReport.findings[0]?.ruleId, "HOOK-01");
});

test("parseGitRawDiffZ accurately parses additions, deletions, renames, copies, and spaced paths", () => {
  const oidA = "a".repeat(40);
  const oidB = "b".repeat(40);
  const zero = "0".repeat(40);
  const raw = Buffer.from(
    [
      `:000000 100644 ${zero} ${oidA} A\0my dir/file 1.ts\0`,
      `:100644 000000 ${oidA} ${zero} D\0old file.env\0`,
      `:100644 100644 ${oidA} ${oidB} R085\0old dir/a.ts\0new dir/b c.ts\0`,
      `:100644 100644 ${oidA} ${oidA} C100\0src/a.ts\0src/copy of a.ts\0`,
    ].join(""),
    "utf8",
  );
  const entries = parseGitRawDiffZ(raw);
  assert.equal(entries.length, 4);
  assert.equal(entries[0]?.path, "my dir/file 1.ts");
  assert.equal(entries[1]?.statusCode, "D");
  assert.equal(entries[2]?.statusCode, "R");
  assert.equal(entries[2]?.oldPath, "old dir/a.ts");
  assert.equal(entries[2]?.path, "new dir/b c.ts");
  assert.equal(entries[3]?.statusCode, "C");
  assert.equal(entries[3]?.path, "src/copy of a.ts");
});

test("hooks install and uninstall are reversible, idempotent, selective, and preserve existing hooks, configs, and edits", (t) => {
  const repo = initTempGitRepo("luregate-hooks-preserve-");
  t.after(() => rmSync(repo, { recursive: true, force: true }));
  const env = isolatedGitEnv();

  // Pre-populate existing hooks, configs, and assistant guidance files
  const origNative = "#!/bin/sh\necho 'custom native hook'\nexit 0\n";
  const origHusky = '#!/usr/bin/env sh\n. "$(dirname -- "$0")/_/husky.sh"\n\nnpm run lint\n';
  const origPreCommit = [
    "repos:",
    "  - repo: https://github.com/pre-commit/pre-commit-hooks",
    "    rev: v5.0.0",
    "    hooks:",
    "      - id: trailing-whitespace",
    "",
  ].join("\n");
  const origLefthook = [
    "pre-commit:",
    "  parallel: true",
    "  commands:",
    "    lint:",
    "      run: npm run lint",
    "pre-push:",
    "  commands:",
    "    test:",
    "      run: npm test",
    "",
  ].join("\n");
  const origAgents = "# Team AGENTS\n\nKeep PRs small.\n";
  const origClaude = "# Team CLAUDE\n\nFollow repository conventions.\n";
  const origCustomCursor =
    "---\ndescription: Custom team rule\nalwaysApply: true\n---\n\nNever modify migrations.\n";

  writeRel(repo, ".git/hooks/pre-commit", origNative);
  writeRel(repo, ".husky/pre-commit", origHusky);
  writeRel(repo, ".pre-commit-config.yaml", origPreCommit);
  writeRel(repo, "lefthook.yml", origLefthook);
  writeRel(repo, "AGENTS.md", origAgents);
  writeRel(repo, "CLAUDE.md", origClaude);
  writeRel(repo, ".cursor/rules/luregate.mdc", origCustomCursor);

  // Dry-run does not modify anything
  const dryPlan = planHooksInstall({
    targetDir: repo,
    hooks: ["native", "pre-commit", "husky", "lefthook"],
    guidance: ["agents", "claude", "cursor"],
    env,
  });
  assert.equal(readFileSync(join(repo, ".git/hooks/pre-commit"), "utf8"), origNative);
  assert.equal(readFileSync(join(repo, "CLAUDE.md"), "utf8"), origClaude);
  assert.equal(
    dryPlan.changes.find((c) => c.target === "cursor")?.action,
    "unchanged",
    "Pre-existing custom .cursor/rules/luregate.mdc must never be overwritten",
  );

  // Apply install
  const written = applyHooksInstallPlan(dryPlan);
  assert.equal(written.length, 6);
  assert.equal(readFileSync(join(repo, ".cursor/rules/luregate.mdc"), "utf8"), origCustomCursor);

  // Verify markers present and executable bits set on shell hooks
  assert.ok(readFileSync(join(repo, ".git/hooks/pre-commit"), "utf8").includes(HOOK_MARKER_START));
  assert.ok((statSync(join(repo, ".git/hooks/pre-commit")).mode & 0o111) !== 0);
  assert.ok(readFileSync(join(repo, ".husky/pre-commit"), "utf8").includes(HOOK_MARKER_START));
  assert.ok(readFileSync(join(repo, ".pre-commit-config.yaml"), "utf8").includes(HOOK_MARKER_START));
  assert.ok(readFileSync(join(repo, "lefthook.yml"), "utf8").includes(HOOK_MARKER_START));
  assert.ok(readFileSync(join(repo, "AGENTS.md"), "utf8").includes(GUIDANCE_MARKER_START));
  assert.ok(readFileSync(join(repo, "CLAUDE.md"), "utf8").includes(GUIDANCE_MARKER_START));

  // Idempotent second install produces 0 changes
  const secondPlan = planHooksInstall({
    targetDir: repo,
    hooks: ["native", "pre-commit", "husky", "lefthook"],
    guidance: ["agents", "claude", "cursor"],
    env,
  });
  assert.equal(applyHooksInstallPlan(secondPlan).length, 0);

  // Status reports managed-with-user-content for modified files and unmanaged for custom cursor
  const status = inspectHooksStatus(repo, env);
  assert.equal(status.hooks.find((h) => h.integration === "native")?.status, "managed-with-user-content");
  assert.equal(status.hooks.find((h) => h.integration === "pre-commit")?.status, "managed-with-user-content");
  assert.equal(status.hooks.find((h) => h.integration === "husky")?.status, "managed-with-user-content");
  assert.equal(status.hooks.find((h) => h.integration === "lefthook")?.status, "managed-with-user-content");
  assert.equal(status.guidance.find((g) => g.target === "agents")?.status, "managed-with-user-content");
  assert.equal(status.guidance.find((g) => g.target === "claude")?.status, "managed-with-user-content");
  assert.equal(status.guidance.find((g) => g.target === "cursor")?.status, "unmanaged");

  // Selective uninstall: remove ONLY husky and claude; everything else remains installed
  const partialUninstall = planHooksUninstall({
    targetDir: repo,
    hooks: ["husky"],
    guidance: ["claude"],
    env,
  });
  assert.equal(applyHooksUninstallPlan(partialUninstall).length, 2);
  assert.equal(readFileSync(join(repo, ".husky/pre-commit"), "utf8"), origHusky);
  assert.equal(readFileSync(join(repo, "CLAUDE.md"), "utf8"), origClaude);
  assert.ok(readFileSync(join(repo, ".git/hooks/pre-commit"), "utf8").includes(HOOK_MARKER_START));
  assert.ok(readFileSync(join(repo, "AGENTS.md"), "utf8").includes(GUIDANCE_MARKER_START));

  // Add a post-install user edit to AGENTS.md below the Luregate block before uninstalling the rest
  const agentsAfterEdit = `${readFileSync(join(repo, "AGENTS.md"), "utf8")}\n## Post-install team note\nKeep this note.\n`;
  writeRel(repo, "AGENTS.md", agentsAfterEdit);

  // Uninstall remaining targets
  const restUninstall = planHooksUninstall({
    targetDir: repo,
    hooks: ["native", "pre-commit", "husky", "lefthook"],
    guidance: ["agents", "claude", "cursor"],
    env,
  });
  applyHooksUninstallPlan(restUninstall);

  // Original hooks and configs restored byte-for-byte; custom Cursor rule untouched; post-install edit preserved!
  assert.equal(readFileSync(join(repo, ".git/hooks/pre-commit"), "utf8"), origNative);
  assert.equal(readFileSync(join(repo, ".husky/pre-commit"), "utf8"), origHusky);
  assert.equal(readFileSync(join(repo, ".pre-commit-config.yaml"), "utf8"), origPreCommit);
  assert.equal(readFileSync(join(repo, "lefthook.yml"), "utf8"), origLefthook);
  assert.equal(readFileSync(join(repo, "CLAUDE.md"), "utf8"), origClaude);
  assert.equal(readFileSync(join(repo, ".cursor/rules/luregate.mdc"), "utf8"), origCustomCursor);

  const restoredAgents = readFileSync(join(repo, "AGENTS.md"), "utf8");
  assert.ok(restoredAgents.includes("Keep PRs small."));
  assert.ok(restoredAgents.includes("## Post-install team note\nKeep this note."));
  assert.equal(restoredAgents.includes(GUIDANCE_MARKER_START), false);

  // Second uninstall is a no-op
  const repeatUninstall = planHooksUninstall({
    targetDir: repo,
    hooks: ["native", "pre-commit", "husky", "lefthook"],
    guidance: ["agents", "claude", "cursor"],
    env,
  });
  assert.equal(applyHooksUninstallPlan(repeatUninstall).length, 0);
});

test("fresh hook and guidance files are deleted cleanly on uninstall and non-shell/flow configs are preserved", (t) => {
  const repo = initTempGitRepo("luregate-hooks-fresh-");
  const outsideHooks = mkdtempSync(join(tmpdir(), "luregate-outside-hooks-"));
  t.after(() => {
    rmSync(repo, { recursive: true, force: true });
    rmSync(outsideHooks, { recursive: true, force: true });
  });
  const env = isolatedGitEnv();

  // Fresh install of all hooks + all guidance
  const plan = planHooksInstall({
    targetDir: repo,
    hooks: ["native", "pre-commit", "husky", "lefthook"],
    guidance: ["agents", "claude", "cursor"],
    env,
  });
  assert.equal(applyHooksInstallPlan(plan).length, 7);

  // Fresh uninstall deletes all 7 unmodified Luregate-created files
  const uninstall = planHooksUninstall({
    targetDir: repo,
    hooks: ["native", "pre-commit", "husky", "lefthook"],
    guidance: ["agents", "claude", "cursor"],
    env,
  });
  assert.equal(applyHooksUninstallPlan(uninstall).length, 7);
  for (const rel of [
    ".git/hooks/pre-commit",
    ".pre-commit-config.yaml",
    ".husky/pre-commit",
    "lefthook.yml",
    "AGENTS.md",
    "CLAUDE.md",
    ".cursor/rules/luregate.mdc",
  ]) {
    assert.equal(existsSync(join(repo, rel)), false, `${rel} should be deleted when unmodified`);
  }

  // Non-shell native hook and flow-style YAML configs are preserved untouched
  const pyHook = "#!/usr/bin/env python3\nprint('python hook')\n";
  const flowPreCommit = "repos: []\n";
  const flowLefthook = "pre-commit: { commands: {} }\n";
  writeRel(repo, ".git/hooks/pre-commit", pyHook);
  writeRel(repo, ".pre-commit-config.yaml", flowPreCommit);
  writeRel(repo, "lefthook.yml", flowLefthook);

  const preservedPlan = planHooksInstall({
    targetDir: repo,
    hooks: ["native", "pre-commit", "lefthook"],
    env,
  });
  assert.ok(preservedPlan.changes.every((c) => c.action === "preserved"));
  assert.equal(applyHooksInstallPlan(preservedPlan).length, 0);
  assert.equal(readFileSync(join(repo, ".git/hooks/pre-commit"), "utf8"), pyHook);
  assert.equal(readFileSync(join(repo, ".pre-commit-config.yaml"), "utf8"), flowPreCommit);
  assert.equal(readFileSync(join(repo, "lefthook.yml"), "utf8"), flowLefthook);

  // core.hooksPath outside the repository is rejected cleanly without writing outside repo
  git(repo, ["config", "core.hooksPath", outsideHooks]);
  assert.throws(
    () => planHooksInstall({ targetDir: repo, hooks: ["native"], env }),
    /outside the repository/,
  );
  assert.equal(existsSync(join(outsideHooks, "pre-commit")), false);
});

test("pre-commit, lefthook, and guidance handle alternative YAML layouts and preserve edits inside managed blocks", (t) => {
  const repoA = initTempGitRepo("luregate-yaml-a-");
  const repoB = initTempGitRepo("luregate-yaml-b-");
  t.after(() => {
    rmSync(repoA, { recursive: true, force: true });
    rmSync(repoB, { recursive: true, force: true });
  });
  const env = isolatedGitEnv();

  // repoA: 0-space indented pre-commit repos + .lefthook.yml with pre-commit but no commands:
  const zeroIndentPreCommit = [
    "repos:",
    "- repo: https://github.com/pre-commit/pre-commit-hooks",
    "  rev: v5.0.0",
    "  hooks:",
    "  - id: end-of-file-fixer",
    "",
  ].join("\n");
  const dotLefthookNoCommands = "pre-commit:\n  parallel: true\n";
  writeRel(repoA, ".pre-commit-config.yaml", zeroIndentPreCommit);
  writeRel(repoA, ".lefthook.yml", dotLefthookNoCommands);

  applyHooksInstallPlan(
    planHooksInstall({ targetDir: repoA, hooks: ["pre-commit", "lefthook"], env }),
  );
  const installedPreCommit = readFileSync(join(repoA, ".pre-commit-config.yaml"), "utf8");
  assert.ok(installedPreCommit.includes("\n- repo: local\n"), "Must match 0-space repo item indentation");
  assert.equal(existsSync(join(repoA, "lefthook.yml")), false, "Must update existing .lefthook.yml instead of creating duplicate");
  assert.ok(readFileSync(join(repoA, ".lefthook.yml"), "utf8").includes("luregate-staged:"));

  applyHooksUninstallPlan(
    planHooksUninstall({ targetDir: repoA, hooks: ["pre-commit", "lefthook"], env }),
  );
  assert.equal(readFileSync(join(repoA, ".pre-commit-config.yaml"), "utf8"), zeroIndentPreCommit);
  assert.equal(readFileSync(join(repoA, ".lefthook.yml"), "utf8"), dotLefthookNoCommands);

  // repoB: lefthook with only pre-push + customized guidance block inside generated CLAUDE.md
  const prePushOnly = "pre-push:\n  commands:\n    test:\n      run: npm test\n";
  writeRel(repoB, "lefthook.yml", prePushOnly);
  applyHooksInstallPlan(
    planHooksInstall({ targetDir: repoB, hooks: ["lefthook"], guidance: ["claude"], env }),
  );
  assert.ok(readFileSync(join(repoB, "lefthook.yml"), "utf8").includes("pre-commit:"));

  // User edits a line INSIDE the Luregate managed block of fresh CLAUDE.md
  const editedClaude = readFileSync(join(repoB, "CLAUDE.md"), "utf8").replace(
    "Check Integrity:",
    "Check Integrity (Custom Team Policy):",
  );
  writeRel(repoB, "CLAUDE.md", editedClaude);

  const uninstallB = planHooksUninstall({
    targetDir: repoB,
    hooks: ["lefthook"],
    guidance: ["claude"],
    env,
  });
  assert.equal(uninstallB.changes.find((c) => c.target === "claude")?.action, "preserved");
  applyHooksUninstallPlan(uninstallB);
  assert.equal(readFileSync(join(repoB, "lefthook.yml"), "utf8"), prePushOnly);
  assert.equal(readFileSync(join(repoB, "CLAUDE.md"), "utf8"), editedClaude);
});

test("removal preserves existing line endings and customized guidance", (t) => {
  const repo = initTempGitRepo("luregate-line-endings-");
  t.after(() => rmSync(repo, { recursive: true, force: true }));
  const files = {
    "AGENTS.md": "# Local\r\nLast line",
    "CLAUDE.md": "Existing guidance\n",
    ".husky/pre-commit": "echo first\r\necho last",
    ".pre-commit-config.yaml": "repos:\r\n  - repo: local\r\n    hooks: []",
    "lefthook.yml": "pre-push:\r\n  parallel: true",
  };
  for (const [path, content] of Object.entries(files)) writeRel(repo, path, content);
  const options = {
    targetDir: repo, env: isolatedGitEnv(),
    hooks: ["husky", "pre-commit", "lefthook"] as const,
    guidance: ["agents", "claude"] as const,
  };
  const targets = { ...options, hooks: [...options.hooks], guidance: [...options.guidance] };
  applyHooksInstallPlan(planHooksInstall(targets));
  for (const path of Object.keys(files)) assert.match(readFileSync(join(repo, path), "utf8"), /luregate:/);
  files["CLAUDE.md"] = readFileSync(join(repo, "CLAUDE.md"), "utf8")
    .replace("<!-- luregate:end -->", "Team note\n<!-- luregate:end -->");
  writeRel(repo, "CLAUDE.md", files["CLAUDE.md"]);
  applyHooksUninstallPlan(planHooksUninstall(targets));
  for (const [path, content] of Object.entries(files)) {
    assert.equal(readFileSync(join(repo, path), "utf8"), content, path);
  }
});

test("linked hook directories are refused before any installation writes", (t) => {
  const repo = initTempGitRepo("luregate-linked-");
  const outside = mkdtempSync(join(tmpdir(), "luregate-outside-"));
  t.after(() => {
    rmSync(repo, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });
  symlinkSync(outside, join(repo, ".husky"), "junction");
  const plan = planHooksInstall({ targetDir: repo, hooks: ["husky"], guidance: ["agents"] });
  assert.throws(() => applyHooksInstallPlan(plan), /linked installation path/);
  assert.ok(!existsSync(join(outside, "pre-commit")));
  assert.ok(!existsSync(join(repo, "AGENTS.md")));
});
