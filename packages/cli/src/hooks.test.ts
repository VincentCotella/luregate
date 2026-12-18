import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildGuidanceBlock,
  GUIDANCE_MARKER_END,
  GUIDANCE_MARKER_START,
  HOOK_MARKER_START,
} from "@luregate/core";

const CLI_PATH = fileURLToPath(new URL("./bin.js", import.meta.url));

const FAKE_STRIPE_KEY = ["sk_live_", "11223344556677889900aabbcc"].join("");
const FAKE_SUPABASE_KEY = ["sb_secret_", "fedcba9876543210fedcba"].join("");
const FAKE_ANTHROPIC_KEY = ["sk-ant-", "api03-1234567890abcdefghijklmnop"].join("");

function createLuregateShimBinDir(): string {
  const binDir = mkdtempSync(join(tmpdir(), "luregate-bin-shim-"));
  const shimPath = join(binDir, "luregate");
  const script = `#!/bin/sh\nexec "${process.execPath}" "${CLI_PATH}" "$@"\n`;
  writeFileSync(shimPath, script, "utf8");
  chmodSync(shimPath, 0o755);
  return binDir;
}

function isolatedEnv(binDir?: string): Record<string, string> {
  const basePath = process.env.PATH ?? "/usr/bin:/bin";
  return {
    ...(process.env as Record<string, string>),
    PATH: binDir ? `${binDir}:${basePath}` : basePath,
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "Luregate CLI Test",
    GIT_AUTHOR_EMAIL: "cli-test@example.com",
    GIT_COMMITTER_NAME: "Luregate CLI Test",
    GIT_COMMITTER_EMAIL: "cli-test@example.com",
  };
}

function runGit(cwd: string, args: string[], env: Record<string, string>) {
  return spawnSync("git", ["-c", "commit.gpgsign=false", ...args], {
    cwd,
    env,
    encoding: "utf8",
  });
}

function runCli(args: string[], cwd: string, env: Record<string, string>) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    env,
    encoding: "utf8",
  });
}

function initGitRepo(env: Record<string, string>, prefix = "luregate-cli-hooks-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  const initRes = runGit(dir, ["init", "-q"], env);
  assert.equal(initRes.status, 0, initRes.stderr);
  assert.equal(runGit(dir, ["config", "user.name", "Luregate CLI Test"], env).status, 0);
  assert.equal(runGit(dir, ["config", "user.email", "cli-test@example.com"], env).status, 0);
  return dir;
}

function writeRel(root: string, relPath: string, content: string): void {
  const abs = join(root, relPath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, "utf8");
}

test("full and staged checks agree on Vite references while only the full run evaluates RLS", (t) => {
  const env = isolatedEnv();
  const repo = initGitRepo(env);
  t.after(() => rmSync(repo, { recursive: true, force: true }));
  writeRel(repo, "luregate.config.json", JSON.stringify({
    projectName: "vite-app",
    migrationsDir: "migrations",
    privateTables: [{ table: "documents", ownerColumn: "owner_id" }],
  }));
  const localPassword = "DUMMY_LOCAL_ONLY";
  writeRel(repo, ".env.example", `DATABASE_URL=postgresql://dev:${localPassword}@localhost:5432/app_dev\n`);
  const writePolicy = (predicate: string) => writeRel(repo, "migrations/001.sql", `
    CREATE TABLE documents (owner_id uuid NOT NULL);
    ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
    CREATE POLICY read_own ON documents FOR SELECT TO authenticated USING (${predicate});
  `);
  const check = (staged: boolean, exit: number, rules: string[]) => {
    const args = staged ? ["check", "--staged", "--json"] : ["check", "--json"];
    const result = runCli(args, repo, env);
    assert.equal(result.status, exit, result.stderr || result.stdout);
    const report = JSON.parse(result.stdout) as { findings: { ruleId: string }[] };
    assert.deepEqual(report.findings.map((f) => f.ruleId).sort(), rules);
  };

  writeRel(repo, "client.ts", "export const key = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n");
  writePolicy("owner_id = auth.uid() OR owner_id IS NOT NULL");
  assert.equal(runGit(repo, ["add", "."], env).status, 0);
  check(false, 1, ["RLS-02", "SEC-01"]);

  writeRel(repo, "client.ts", "export const key = import.meta.env.VITE_SUPABASE_ANON_KEY;\n");
  writePolicy("(SELECT auth.uid() AS uid) = owner_id");
  check(false, 0, ["RLS-OK", "SEC-OK"]);
  check(true, 1, ["SEC-01"]);
  assert.equal(runGit(repo, ["add", "."], env).status, 0);
  check(true, 0, ["SEC-OK"]);
});

test("real git commit enforces installed native hook on staged index content, preserves existing hook, executes no project code, and uninstalls cleanly", (t) => {
  const binDir = createLuregateShimBinDir();
  const env = isolatedEnv(binDir);
  const repo = initGitRepo(env, "luregate-cli-native-commit-");
  const sentinelFile = join(repo, "PROJECT_CODE_EXECUTED");
  const existingHookLog = join(repo, "existing-hook.log");

  t.after(() => {
    rmSync(binDir, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
  });

  // Add a package.json with scripts that would leave a sentinel if executed
  writeRel(
    repo,
    "package.json",
    JSON.stringify({
      name: "untrusted-repo",
      scripts: {
        preinstall: `touch "${sentinelFile}"`,
        test: `touch "${sentinelFile}"`,
        lint: `touch "${sentinelFile}"`,
      },
    }),
  );
  writeRel(repo, "src/index.ts", "export const ok = 1;\n");
  assert.equal(runGit(repo, ["add", "."], env).status, 0);
  assert.equal(runGit(repo, ["commit", "-q", "-m", "initial"], env).status, 0);

  // Pre-existing native shell pre-commit hook that logs execution and exits 0
  const originalHook = `#!/bin/sh\necho "existing-ran" >> "${existingHookLog}"\nexit 0\n`;
  writeRel(repo, ".git/hooks/pre-commit", originalHook);
  chmodSync(join(repo, ".git/hooks/pre-commit"), 0o755);

  // Dry-run install does not touch existing hook
  const dryRes = runCli(["hooks", "install", repo, "--native", "--json"], repo, env);
  assert.equal(dryRes.status, 0, dryRes.stderr);
  assert.equal(readFileSync(join(repo, ".git/hooks/pre-commit"), "utf8"), originalHook);

  // Apply native hook install
  const applyRes = runCli(["hooks", "install", repo, "--native", "--apply", "--json"], repo, env);
  assert.equal(applyRes.status, 0, applyRes.stderr);
  const applyJson = JSON.parse(applyRes.stdout) as { mode: string; pendingChanges: number };
  assert.equal(applyJson.mode, "applied");
  assert.equal(applyJson.pendingChanges, 1);

  const headBefore = runGit(repo, ["rev-parse", "HEAD"], env).stdout.trim();

  // Case 1 (partial staging -> secret staged, working tree clean): git commit MUST FAIL
  writeRel(repo, "config with spaces/.env.local", `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${FAKE_SUPABASE_KEY}\n`);
  assert.equal(runGit(repo, ["add", "config with spaces/.env.local"], env).status, 0);
  // Clean working tree after staging
  writeRel(repo, "config with spaces/.env.local", "NEXT_PUBLIC_SUPABASE_ANON_KEY=publishable_anon_key\n");

  const blockedCommit = runGit(repo, ["commit", "-m", "should block staged secret"], env);
  assert.equal(blockedCommit.status, 1, `Expected commit to fail, got: ${blockedCommit.stdout}\n${blockedCommit.stderr}`);
  const combinedBlocked = `${blockedCommit.stdout}\n${blockedCommit.stderr}`;
  assert.match(combinedBlocked, /SEC-01/);
  assert.equal(combinedBlocked.includes(FAKE_SUPABASE_KEY), false, "Secret must be redacted in hook output");
  assert.equal(runGit(repo, ["rev-parse", "HEAD"], env).stdout.trim(), headBefore, "HEAD must not move when blocked");
  assert.equal(existsSync(sentinelFile), false, "No project code may execute during hook");

  // Case 2 (partial staging -> clean content staged, secret only in working tree): git commit MUST PASS
  assert.equal(runGit(repo, ["add", "config with spaces/.env.local"], env).status, 0);
  // Put secret back in working tree without staging
  writeRel(repo, "config with spaces/.env.local", `STRIPE_SECRET=${FAKE_STRIPE_KEY}\n`);

  const allowedCommit = runGit(repo, ["commit", "-m", "clean staged commit"], env);
  assert.equal(allowedCommit.status, 0, `Expected clean commit to succeed:\n${allowedCommit.stdout}\n${allowedCommit.stderr}`);
  assert.notEqual(runGit(repo, ["rev-parse", "HEAD"], env).stdout.trim(), headBefore);
  assert.equal(existsSync(existingHookLog), true, "Pre-existing native hook must still execute when Luregate passes");
  assert.equal(existsSync(sentinelFile), false, "No project code may execute during hook");

  // Uninstall native hook -> restores pre-existing hook byte-for-byte
  const uninstallRes = runCli(["hooks", "uninstall", repo, "--native", "--apply", "--json"], repo, env);
  assert.equal(uninstallRes.status, 0, uninstallRes.stderr);
  assert.equal(readFileSync(join(repo, ".git/hooks/pre-commit"), "utf8"), originalHook);
});

test("Husky pre-commit script preserves prior failure exit codes and blocks staged secrets", (t) => {
  const binDir = createLuregateShimBinDir();
  const env = isolatedEnv(binDir);
  const repo = initGitRepo(env, "luregate-cli-husky-");
  t.after(() => {
    rmSync(binDir, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
  });

  // Existing Husky hook controlled by TEST_PRIOR_FAIL env var
  const origHusky = '#!/bin/sh\nif [ "${TEST_PRIOR_FAIL:-0}" = "1" ]; then exit 42; fi\n';
  writeRel(repo, ".husky/pre-commit", origHusky);
  chmodSync(join(repo, ".husky/pre-commit"), 0o755);

  const installRes = runCli(["hooks", "install", repo, "--husky", "--apply"], repo, env);
  assert.equal(installRes.status, 0, installRes.stderr);

  // Clean staged file -> Husky hook passes
  writeRel(repo, "src/app.ts", "export const v = 1;\n");
  assert.equal(runGit(repo, ["add", "src/app.ts"], env).status, 0);
  const passRun = spawnSync("sh", [join(repo, ".husky/pre-commit")], {
    cwd: repo,
    env,
    encoding: "utf8",
  });
  assert.equal(passRun.status, 0, passRun.stderr);

  // Prior Husky command fails with exit 42 -> Luregate block MUST NOT mask exit 42!
  const priorFailRun = spawnSync("sh", [join(repo, ".husky/pre-commit")], {
    cwd: repo,
    env: { ...env, TEST_PRIOR_FAIL: "1" },
    encoding: "utf8",
  });
  assert.equal(priorFailRun.status, 42);

  // Stage a secret -> Husky hook blocks with exit 1 and redacts secret
  writeRel(repo, "src/app.ts", `export const token = "${FAKE_ANTHROPIC_KEY}";\n`);
  assert.equal(runGit(repo, ["add", "src/app.ts"], env).status, 0);
  const failRun = spawnSync("sh", [join(repo, ".husky/pre-commit")], {
    cwd: repo,
    env,
    encoding: "utf8",
  });
  assert.equal(failRun.status, 1);
  assert.equal(`${failRun.stdout}\n${failRun.stderr}`.includes(FAKE_ANTHROPIC_KEY), false);

  // Uninstall restores original .husky/pre-commit byte-for-byte
  const uninstallRes = runCli(["hooks", "uninstall", repo, "--husky", "--apply"], repo, env);
  assert.equal(uninstallRes.status, 0, uninstallRes.stderr);
  assert.equal(readFileSync(join(repo, ".husky/pre-commit"), "utf8"), origHusky);
});

test("CLI check --staged and hooks run support json/markdown/sarif, renames, deletions, spaces, and error handling", (t) => {
  const env = isolatedEnv();
  const repo = initGitRepo(env, "luregate-cli-staged-");
  t.after(() => rmSync(repo, { recursive: true, force: true }));

  writeRel(repo, "dir with spaces/file.ts", "export const safe = true;\n");
  assert.equal(runGit(repo, ["add", "."], env).status, 0);
  assert.equal(runGit(repo, ["commit", "-q", "-m", "base"], env).status, 0);

  // Staged deletion passes via `luregate hooks run --json`
  assert.equal(runGit(repo, ["rm", "-q", "dir with spaces/file.ts"], env).status, 0);
  const delRun = runCli(["hooks", "run", repo, "--json"], repo, env);
  assert.equal(delRun.status, 0, delRun.stderr);
  const delJson = JSON.parse(delRun.stdout) as { overallStatus: string; staged: { stats: { deletedSkipped: number } } };
  assert.equal(delJson.overallStatus, "pass");
  assert.equal(delJson.staged.stats.deletedSkipped, 1);

  // Stage a renamed file containing a secret + export json/markdown/sarif from one run
  writeRel(repo, "my secrets/temp.ts", `export const k = "${FAKE_STRIPE_KEY}";\n`);
  assert.equal(runGit(repo, ["add", "my secrets/temp.ts"], env).status, 0);
  const jsonOut = join(repo, ".tmp-out/report.json");
  const mdOut = join(repo, ".tmp-out/report.md");
  const sarifOut = join(repo, ".tmp-out/report.sarif");

  const failCheck = runCli(
    [
      "check",
      repo,
      "--staged",
      "--json-out",
      jsonOut,
      "--markdown-out",
      mdOut,
      "--sarif-out",
      sarifOut,
    ],
    repo,
    env,
  );
  assert.equal(failCheck.status, 1);
  for (const text of [
    failCheck.stdout,
    failCheck.stderr,
    readFileSync(jsonOut, "utf8"),
    readFileSync(mdOut, "utf8"),
    readFileSync(sarifOut, "utf8"),
  ]) {
    assert.equal(text.includes(FAKE_STRIPE_KEY), false, "Raw secret must never leak");
  }
  assert.match(readFileSync(mdOut, "utf8"), /my secrets\/temp\.ts/);
});

test("CLI init remains backwards-compatible by default and supports explicit --claude and --hook opt-ins", (t) => {
  const env = isolatedEnv();
  const repoDefault = initGitRepo(env, "luregate-cli-init-default-");
  const repoOptIn = initGitRepo(env, "luregate-cli-init-optin-");
  t.after(() => {
    rmSync(repoDefault, { recursive: true, force: true });
    rmSync(repoOptIn, { recursive: true, force: true });
  });

  // Default init leaves CLAUDE.md and Git hooks untouched
  const existingClaude = "# Existing Claude rules\n";
  writeRel(repoDefault, "CLAUDE.md", existingClaude);
  const defaultRes = runCli(["init", repoDefault, "--apply", "--json"], repoDefault, env);
  assert.equal(defaultRes.status, 0, defaultRes.stderr);
  assert.equal(readFileSync(join(repoDefault, "CLAUDE.md"), "utf8"), existingClaude);
  assert.equal(existsSync(join(repoDefault, ".git/hooks/pre-commit")), false);
  assert.equal(existsSync(join(repoDefault, ".pre-commit-config.yaml")), false);
  assert.equal(existsSync(join(repoDefault, ".husky/pre-commit")), false);
  assert.equal(existsSync(join(repoDefault, "lefthook.yml")), false);

  // Explicit opt-in installs shared guidance across AGENTS.md, CLAUDE.md, Cursor + native & lefthook hooks
  const optInRes = runCli(
    [
      "init",
      repoOptIn,
      "--cursor",
      "--claude",
      "--hook",
      "native,lefthook",
      "--apply",
      "--json",
    ],
    repoOptIn,
    env,
  );
  assert.equal(optInRes.status, 0, optInRes.stderr);

  const sharedBlock = buildGuidanceBlock([]);
  for (const rel of ["AGENTS.md", "CLAUDE.md", ".cursor/rules/luregate.mdc"]) {
    const text = readFileSync(join(repoOptIn, rel), "utf8");
    assert.ok(text.includes(sharedBlock), `${rel} must contain the shared guidance block`);
    assert.ok(text.includes(GUIDANCE_MARKER_START));
    assert.ok(text.includes(GUIDANCE_MARKER_END));
  }
  assert.ok(readFileSync(join(repoOptIn, ".git/hooks/pre-commit"), "utf8").includes(HOOK_MARKER_START));
  assert.ok(readFileSync(join(repoOptIn, "lefthook.yml"), "utf8").includes(HOOK_MARKER_START));

  // Repeated opt-in init is idempotent (0 pending changes)
  const repeatRes = runCli(
    ["init", repoOptIn, "--cursor", "--claude", "--hook", "native,lefthook", "--apply", "--json"],
    repoOptIn,
    env,
  );
  assert.equal(repeatRes.status, 0, repeatRes.stderr);
  assert.equal((JSON.parse(repeatRes.stdout) as { plan: { pendingChanges: number } }).plan.pendingChanges, 0);

  // Invalid hooks subcommands/options fail with exit 2 without mutating files
  const badSub = runCli(["hooks", "unknown-cmd"], repoOptIn, env);
  assert.equal(badSub.status, 2);
  const missingTarget = runCli(["hooks", "install", repoOptIn], repoOptIn, env);
  assert.equal(missingTarget.status, 2);
  const badInitHook = runCli(["init", repoDefault, "--hook", "invalid-tool"], repoDefault, env);
  assert.equal(badInitHook.status, 2);
});
