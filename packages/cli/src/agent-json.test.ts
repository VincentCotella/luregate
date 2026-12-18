import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  AGENT_JSON_CONTRACT_VERSION,
  type AgentJsonCommand,
  type AgentJsonContractFields,
  type AgentJsonErrorEnvelope,
  type AgentJsonOutcome,
} from "./agent-json.js";

const CLI_PATH = fileURLToPath(new URL("./bin.js", import.meta.url));
const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const FIXTURES_DIR = resolve(REPO_ROOT, "fixtures");

interface CommandResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

function locateBinary(name: string, fallbacks: string[]): string {
  const pathEntries = (process.env.PATH ?? "").split(":").filter(Boolean);
  for (const dir of [...pathEntries, ...fallbacks]) {
    const candidate = join(dir, name);
    if (existsSync(candidate)) return candidate;
  }
  throw new Error(`Required system binary "${name}" not found on PATH.`);
}

function createIsolatedOfflineEnv(): { env: Record<string, string>; cleanup: () => void } {
  const sandboxDir = mkdtempSync(join(tmpdir(), "luregate-m2-env-"));
  const binDir = join(sandboxDir, "bin");
  const homeDir = join(sandboxDir, "home");
  mkdirSync(binDir, { recursive: true });
  mkdirSync(homeDir, { recursive: true });

  symlinkSync(process.execPath, join(binDir, "node"));
  symlinkSync(locateBinary("git", ["/usr/bin", "/bin"]), join(binDir, "git"));
  symlinkSync(locateBinary("sh", ["/bin", "/usr/bin"]), join(binDir, "sh"));

  const shimPath = join(binDir, "luregate");
  writeFileSync(shimPath, `#!/bin/sh\nexec "${process.execPath}" "${CLI_PATH}" "$@"\n`, "utf8");
  chmodSync(shimPath, 0o755);

  const env: Record<string, string> = {
    PATH: binDir,
    HOME: homeDir,
    NO_COLOR: "1",
    LANG: "C.UTF-8",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "Luregate M2 Test",
    GIT_AUTHOR_EMAIL: "m2-test@example.invalid",
    GIT_COMMITTER_NAME: "Luregate M2 Test",
    GIT_COMMITTER_EMAIL: "m2-test@example.invalid",
    HTTP_PROXY: "http://127.0.0.1:1",
    HTTPS_PROXY: "http://127.0.0.1:1",
    ALL_PROXY: "http://127.0.0.1:1",
    NO_PROXY: "",
    LUREGATE_DECOY_URL: "",
    LUREGATE_TEST_SECRET: "",
  };

  return {
    env,
    cleanup: () => rmSync(sandboxDir, { recursive: true, force: true }),
  };
}

function runCli(args: string[], cwd: string, env: Record<string, string>): CommandResult {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 20_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null, `CLI killed by signal ${res.signal}: luregate ${args.join(" ")}`);
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
  };
}

function runGit(args: string[], cwd: string, env: Record<string, string>): CommandResult {
  const res = spawnSync("git", ["-c", "commit.gpgsign=false", ...args], {
    cwd,
    env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
  });
  if (res.error) throw res.error;
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function initTempGitRepo(env: Record<string, string>, prefix: string, fixtureId?: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  if (fixtureId) {
    cpSync(join(FIXTURES_DIR, fixtureId), dir, { recursive: true });
  }
  assert.equal(runGit(["init", "-q"], dir, env).status, 0);
  assert.equal(runGit(["config", "user.name", "Luregate M2 Test"], dir, env).status, 0);
  assert.equal(runGit(["config", "user.email", "m2-test@example.invalid"], dir, env).status, 0);
  if (fixtureId) {
    assert.equal(runGit(["add", "."], dir, env).status, 0);
    assert.equal(runGit(["commit", "-q", "-m", "initial"], dir, env).status, 0);
  }
  return dir;
}

function writeRel(root: string, relPath: string, content: string): void {
  const abs = join(root, relPath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, "utf8");
}

function assertContract(
  res: CommandResult,
  expected: {
    command: AgentJsonCommand;
    outcome: AgentJsonOutcome;
    exitCode: 0 | 1 | 2;
  },
): AgentJsonContractFields & Record<string, unknown> {
  assert.equal(res.status, expected.exitCode, `Unexpected exit code. stdout:\n${res.stdout}\nstderr:\n${res.stderr}`);
  assert.equal(res.stderr, "", `Expected empty stderr in --json mode, got:\n${res.stderr}`);
  const parsed = JSON.parse(res.stdout) as AgentJsonContractFields & Record<string, unknown>;
  assert.equal(parsed.contractVersion, AGENT_JSON_CONTRACT_VERSION);
  assert.equal(parsed.command, expected.command);
  assert.equal(parsed.outcome, expected.outcome);
  assert.equal(parsed.exitCode, expected.exitCode);
  assert.ok(Array.isArray(parsed.diagnostics));
  return parsed;
}

describe("Milestone 2 CLI agent JSON contract (closed stdin, no TTY, isolated PATH, offline)", () => {
  test("distinguishes all five states (ok, ok-with-skips, finding, incomplete, error) via exit codes and versioned JSON without reading prose", (t) => {
    const offline = createIsolatedOfflineEnv();
    const gitRepo = initTempGitRepo(offline.env, "luregate-m2-states-", "fastapi-postgres");
    const nonGitDir = mkdtempSync(join(tmpdir(), "luregate-m2-nongit-"));
    t.after(() => {
      rmSync(gitRepo, { recursive: true, force: true });
      rmSync(nonGitDir, { recursive: true, force: true });
      offline.cleanup();
    });

    const { env } = offline;

    // State 4: incomplete (exit 2) — uninitialized check (CFG-01)
    const missingCfgCheck = runCli(["check", "--json"], gitRepo, env);
    const missingCfgJson = assertContract(missingCfgCheck, {
      command: "check",
      outcome: "incomplete",
      exitCode: 2,
    });
    assert.equal(missingCfgJson.overallStatus, "incomplete");
    assert.equal(missingCfgJson.schemaVersion, "0.1.0");
    assert.equal(missingCfgJson.diagnostics[0]?.code, "CFG-01");
    assert.equal(missingCfgJson.diagnostics[0]?.kind, "incomplete");
    assert.equal(missingCfgJson.diagnostics[0]?.file, "luregate.config.json");
    assert.ok(missingCfgJson.diagnostics[0]?.remediation);

    // State 4: incomplete (exit 2) — staged check outside Git repo (HOOK-01)
    const nonGitStaged = runCli(["hooks", "run", "--json"], nonGitDir, env);
    const nonGitStagedJson = assertContract(nonGitStaged, {
      command: "hooks run",
      outcome: "incomplete",
      exitCode: 2,
    });
    assert.equal(nonGitStagedJson.overallStatus, "incomplete");
    assert.equal(nonGitStagedJson.diagnostics[0]?.code, "HOOK-01");
    assert.equal(nonGitStagedJson.diagnostics[0]?.kind, "incomplete");
    assert.ok(nonGitStagedJson.diagnostics[0]?.remediation);

    // Initialize fixture explicitly
    assertContract(runCli(["init", "--apply", "--json"], gitRepo, env), {
      command: "init",
      outcome: "ok",
      exitCode: 0,
    });

    // State 2: ok-with-skips (exit 0) — baseline check with missing optional scanners
    const skippedCheck = runCli(["check", "--json"], gitRepo, env);
    const skippedJson = assertContract(skippedCheck, {
      command: "check",
      outcome: "ok-with-skips",
      exitCode: 0,
    });
    assert.equal(skippedJson.overallStatus, "pass");
    assert.deepEqual(
      skippedJson.diagnostics.map((d) => `${d.kind}:${d.code}`).sort(),
      ["skipped:EXT-GITLEAKS-MISSING", "skipped:EXT-TRIVY-MISSING"],
    );

    // State 1: ok (exit 0) — clean staged check with 0 skips
    const cleanStaged = runCli(["check", "--staged", "--json"], gitRepo, env);
    const cleanStagedJson = assertContract(cleanStaged, {
      command: "check",
      outcome: "ok",
      exitCode: 0,
    });
    assert.equal(cleanStagedJson.overallStatus, "pass");
    assert.deepEqual(cleanStagedJson.diagnostics, []);

    // State 3: finding (exit 1) — synthetic secret finding
    const syntheticKey = ["sk_live_", "m2StatesMatrixSentinel998877"].join("");
    writeRel(gitRepo, "app/leak.py", `STRIPE_KEY = "${syntheticKey}"\n`);
    const findingCheck = runCli(["check", "--json"], gitRepo, env);
    const findingJson = assertContract(findingCheck, {
      command: "check",
      outcome: "finding",
      exitCode: 1,
    });
    assert.equal(findingJson.overallStatus, "fail");
    const secDiag = findingJson.diagnostics.find((d) => d.kind === "finding" && d.code === "SEC-02");
    assert.ok(secDiag);
    assert.equal(secDiag.file, "app/leak.py");
    assert.equal(secDiag.line, 1);
    assert.ok(secDiag.remediation);
    assert.equal(findingCheck.stdout.includes(syntheticKey), false);

    // Remove leak
    rmSync(join(gitRepo, "app/leak.py"));

    // State 4: incomplete (exit 2) — empty/all-skipped check plan (CFG-02)
    writeRel(
      gitRepo,
      "luregate.config.json",
      JSON.stringify({ schemaVersion: "0.1.0", projectName: "empty-plan", secrets: { enabled: false } }),
    );
    const emptyPlanCheck = runCli(["check", "--json"], gitRepo, env);
    const emptyPlanJson = assertContract(emptyPlanCheck, {
      command: "check",
      outcome: "incomplete",
      exitCode: 2,
    });
    assert.equal(emptyPlanJson.overallStatus, "incomplete");
    assert.equal(emptyPlanJson.diagnostics[0]?.code, "CFG-02");
    assert.equal(emptyPlanJson.diagnostics[0]?.kind, "incomplete");
    assert.equal(emptyPlanJson.diagnostics[0]?.file, "luregate.config.json");

    // Staged check with secrets.enabled: false -> incomplete (CFG-02)
    const stagedDisabled = runCli(["check", "--staged", "--json"], gitRepo, env);
    const stagedDisabledJson = assertContract(stagedDisabled, {
      command: "check",
      outcome: "incomplete",
      exitCode: 2,
    });
    assert.equal(stagedDisabledJson.diagnostics[0]?.code, "CFG-02");
    assert.equal(stagedDisabledJson.diagnostics[0]?.kind, "incomplete");

    // State 4: incomplete (exit 2) — schemaVersion "1.0" config passed to 0.1.0 check runner
    writeRel(
      gitRepo,
      "luregate.config.json",
      JSON.stringify({ schemaVersion: "1.0", projectName: "v10-app", modules: { secrets: { enabled: true } } }),
    );
    const v10Check = runCli(["check", "--json"], gitRepo, env);
    const v10CheckJson = assertContract(v10Check, {
      command: "check",
      outcome: "incomplete",
      exitCode: 2,
    });
    assert.equal(v10CheckJson.overallStatus, "incomplete");
    assert.equal(v10CheckJson.diagnostics[0]?.code, "CFG-01");
    assert.equal(v10CheckJson.diagnostics[0]?.file, "luregate.config.json");

    // State 5: error (exit 2) — execution / CLI usage error on check
    const usageErr = runCli(["check", "--json", "--unknown-flag"], gitRepo, env);
    const usageErrJson = assertContract(usageErr, {
      command: "check",
      outcome: "error",
      exitCode: 2,
    }) as unknown as AgentJsonErrorEnvelope;
    assert.equal(usageErrJson.ok, false);
    assert.equal(usageErrJson.error.code, "CLI_USAGE_ERROR");
    assert.equal(usageErrJson.diagnostics[0]?.kind, "error");
    assert.ok(usageErrJson.error.remediation);
  });

  test("emits versioned redacted JSON error envelopes for init, hooks, config, and check without implicit writes", (t) => {
    const offline = createIsolatedOfflineEnv();
    const repo = initTempGitRepo(offline.env, "luregate-m2-errors-");
    const externalHooksDir = mkdtempSync(join(tmpdir(), "luregate-m2-ext-hooks-"));
    const unreadableCfgDir = join(repo, "config-as-dir");
    mkdirSync(unreadableCfgDir, { recursive: true });
    t.after(() => {
      rmSync(repo, { recursive: true, force: true });
      rmSync(externalHooksDir, { recursive: true, force: true });
      offline.cleanup();
    });

    const { env } = offline;

    // 1. init --json errors (all must write zero files)
    const initCases: Array<{ args: string[]; expectedCode: string }> = [
      { args: ["init", "--apply", "--json", "--unknown-flag"], expectedCode: "CLI_USAGE_ERROR" },
      { args: ["init", "--apply", "--json", "--table", "orders"], expectedCode: "CLI_INCOMPLETE_OWNERSHIP" },
      { args: ["init", "--apply", "--json", "--override", ".:enable:not-a-cap"], expectedCode: "CLI_INVALID_OVERRIDE" },
      { args: ["init", "--apply", "--json", "--overrides-file", "missing-overrides.json"], expectedCode: "CLI_OVERRIDES_FILE_ERROR" },
    ];
    for (const tc of initCases) {
      const res = runCli(tc.args, repo, env);
      const parsed = assertContract(res, {
        command: "init",
        outcome: "error",
        exitCode: 2,
      }) as unknown as AgentJsonErrorEnvelope;
      assert.equal(parsed.ok, false);
      assert.equal(parsed.error.code, tc.expectedCode);
      assert.equal(parsed.diagnostics[0]?.code, tc.expectedCode);
      assert.ok(parsed.error.remediation);
    }
    assert.equal(existsSync(join(repo, "luregate.config.json")), false);
    assert.equal(existsSync(join(repo, "AGENTS.md")), false);

    // 2. hooks --json errors
    const hooksBadSub = assertContract(runCli(["hooks", "nope", "--json"], repo, env), {
      command: "hooks",
      outcome: "error",
      exitCode: 2,
    }) as unknown as AgentJsonErrorEnvelope;
    assert.equal(hooksBadSub.error.code, "CLI_USAGE_ERROR");

    const hooksMissingTarget = assertContract(runCli(["hooks", "install", "--apply", "--json"], repo, env), {
      command: "hooks install",
      outcome: "error",
      exitCode: 2,
    }) as unknown as AgentJsonErrorEnvelope;
    assert.equal(hooksMissingTarget.error.code, "CLI_USAGE_ERROR");

    const hooksUninstallMissingTarget = assertContract(
      runCli(["hooks", "uninstall", "--apply", "--json"], repo, env),
      {
        command: "hooks uninstall",
        outcome: "error",
        exitCode: 2,
      },
    ) as unknown as AgentJsonErrorEnvelope;
    assert.equal(hooksUninstallMissingTarget.error.code, "CLI_USAGE_ERROR");

    // Unsafe external core.hooksPath -> CLI_UNSAFE_PATH
    assert.equal(runGit(["config", "core.hooksPath", externalHooksDir], repo, env).status, 0);
    const unsafeHookRes = assertContract(
      runCli(["hooks", "install", "--native", "--apply", "--json"], repo, env),
      {
        command: "hooks install",
        outcome: "error",
        exitCode: 2,
      },
    ) as unknown as AgentJsonErrorEnvelope;
    assert.equal(unsafeHookRes.error.code, "CLI_UNSAFE_PATH");
    assert.deepEqual(readdirSync(externalHooksDir), []);

    // 3. config --json errors
    const cfgBadSub = assertContract(runCli(["config", "bogus", "--json"], repo, env), {
      command: "config",
      outcome: "error",
      exitCode: 2,
    }) as unknown as AgentJsonErrorEnvelope;
    assert.equal(cfgBadSub.error.code, "CLI_USAGE_ERROR");

    const cfgMigrateApply = assertContract(runCli(["config", "migrate", "--apply", "--json"], repo, env), {
      command: "config migrate",
      outcome: "error",
      exitCode: 2,
    }) as unknown as AgentJsonErrorEnvelope;
    assert.equal(cfgMigrateApply.error.code, "CLI_USAGE_ERROR");

    const cfgDirReadErr = assertContract(
      runCli(["config", "validate", "--config", unreadableCfgDir, "--json"], repo, env),
      {
        command: "config validate",
        outcome: "error",
        exitCode: 2,
      },
    );
    assert.equal(cfgDirReadErr.valid, false);
    assert.equal(cfgDirReadErr.schemaVersion, undefined);
    assert.equal(cfgDirReadErr.diagnostics[0]?.code, "CFG_FILE_READ_ERROR");
    assert.equal(cfgDirReadErr.diagnostics[0]?.kind, "error");

    // config schema --json stays rejected on stderr (preserving existing schema command contract)
    const schemaJsonFlag = runCli(["config", "schema", "--json"], repo, env);
    assert.equal(schemaJsonFlag.status, 2);
    assert.equal(schemaJsonFlag.stdout, "");
    assert.match(schemaJsonFlag.stderr, /Unknown argument/);

    // 4. check & hooks run usage errors
    const checkConflict = assertContract(
      runCli(["check", "--json", "--json-out", "r.out", "--sarif-out", "r.out"], repo, env),
      {
        command: "check",
        outcome: "error",
        exitCode: 2,
      },
    ) as unknown as AgentJsonErrorEnvelope;
    assert.equal(checkConflict.error.code, "CLI_USAGE_ERROR");

    const hooksRunBadFlag = assertContract(
      runCli(["hooks", "run", "--json", "--unknown-flag"], repo, env),
      {
        command: "hooks run",
        outcome: "error",
        exitCode: 2,
      },
    ) as unknown as AgentJsonErrorEnvelope;
    assert.equal(hooksRunBadFlag.error.code, "CLI_USAGE_ERROR");
  });

  test("keeps --json-out files and --json stdout byte-for-byte consistent including export write failures", (t) => {
    const offline = createIsolatedOfflineEnv();
    const repo = initTempGitRepo(offline.env, "luregate-m2-jsonout-", "nextjs-supabase");
    const occupiedDir = join(repo, "occupied-sarif-dir");
    mkdirSync(occupiedDir, { recursive: true });
    t.after(() => {
      rmSync(repo, { recursive: true, force: true });
      offline.cleanup();
    });

    const { env } = offline;
    assertContract(runCli(["init", "--apply", "--json"], repo, env), {
      command: "init",
      outcome: "ok",
      exitCode: 0,
    });

    // 1. Clean pass: --json-out equals --json stdout
    const passOut = join(repo, "out/pass.json");
    const passRes = runCli(["check", "--json", "--json-out", passOut], repo, env);
    assertContract(passRes, { command: "check", outcome: "ok", exitCode: 0 });
    assert.equal(readFileSync(passOut, "utf8"), passRes.stdout);

    // 2. Staged pass via hooks run: --json-out equals --json stdout
    const stagedOut = join(repo, "out/staged.json");
    const stagedRes = runCli(["hooks", "run", "--json", "--json-out", stagedOut], repo, env);
    assertContract(stagedRes, { command: "hooks run", outcome: "ok", exitCode: 0 });
    assert.equal(readFileSync(stagedOut, "utf8"), stagedRes.stdout);

    // 3. Export failure on passing check: exit 2, outcome "error", overallStatus "pass", --json-out matches stdout
    const errOut = join(repo, "out/export-err.json");
    const exportFailRes = runCli(
      ["check", "--json", "--json-out", errOut, "--sarif-out", occupiedDir],
      repo,
      env,
    );
    const exportFailJson = assertContract(exportFailRes, {
      command: "check",
      outcome: "error",
      exitCode: 2,
    });
    assert.equal(exportFailJson.overallStatus, "pass");
    assert.ok(
      exportFailJson.diagnostics.some(
        (d) => d.code === "CLI_EXPORT_ERROR" && d.kind === "error" && Boolean(d.file) && Boolean(d.remediation),
      ),
    );
    assert.equal(readFileSync(errOut, "utf8"), exportFailRes.stdout);

    // 4. Export failure on failing check: exit 1 preserved, outcome "finding", CLI_EXPORT_ERROR included in diagnostics
    const sentinel = ["sb_secret_", "m2ExportFailSentinel123456"].join("");
    writeRel(repo, ".env.local", `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${sentinel}\n`);
    const failExportOut = join(repo, "out/fail-export.json");
    const failExportRes = runCli(
      ["check", "--json", "--json-out", failExportOut, "--sarif-out", occupiedDir],
      repo,
      env,
    );
    const failExportJson = assertContract(failExportRes, {
      command: "check",
      outcome: "finding",
      exitCode: 1,
    });
    assert.equal(failExportJson.overallStatus, "fail");
    assert.ok(failExportJson.diagnostics.some((d) => d.code === "SEC-01" && d.kind === "finding"));
    assert.ok(failExportJson.diagnostics.some((d) => d.code === "CLI_EXPORT_ERROR" && d.kind === "error"));
    assert.equal(readFileSync(failExportOut, "utf8"), failExportRes.stdout);
    assert.equal(failExportRes.stdout.includes(sentinel), false);
  });

  test("preserves config schemaVersion semantics (0.1.0, 1.0, undefined) and redacts synthetic sentinels across all commands and error paths", (t) => {
    const offline = createIsolatedOfflineEnv();
    const repo = initTempGitRepo(offline.env, "luregate-m2-redact-");
    t.after(() => {
      rmSync(repo, { recursive: true, force: true });
      offline.cleanup();
    });

    const { env } = offline;

    // Runtime-constructed synthetic sentinels (never raw literals in source)
    const sentinels = {
      stripe: ["sk_live_", "m2SentinelStripe0011223344"].join(""),
      supabase: ["sb_secret_", "m2SentinelSupa5566778899"].join(""),
      openai: ["sk-proj-", "m2SentinelOpenAi001122334455"].join(""),
      github: ["ghp_", "m2SentinelGitHub001122334455667788"].join(""),
      urlPass: ["M2SentinelUrlPass", "998877"].join(""),
      aliceInline: ["m2-inline-alice-", "secret-token-7711"].join(""),
      bobInline: ["m2-inline-bob-", "secret-token-8822"].join(""),
    };
    const allSentinelValues = Object.values(sentinels);

    const assertNoSentinels = (label: string, text: string): void => {
      for (const value of allSentinelValues) {
        assert.equal(text.includes(value), false, `${label}: synthetic sentinel leaked!`);
      }
    };

    // 1. Valid 0.1.0 config with deprecated inline aliceToken & bobToken:
    //    `config validate --json` MUST preserve schemaVersion "0.1.0", valid: true, AND redact config.apiAuth tokens!
    const v010Path = join(repo, "luregate.config.json");
    writeFileSync(
      v010Path,
      JSON.stringify(
        {
          schemaVersion: "0.1.0",
          projectName: "redact-v010",
          secrets: { enabled: true },
          apiAuth: {
            baseUrlEnv: "LUREGATE_STAGING_URL",
            aliceToken: sentinels.aliceInline,
            bobToken: sentinels.bobInline,
            routes: [{ name: "r1", path: "/api/items/1", owner: "alice" }],
          },
        },
        null,
        2,
      ),
      "utf8",
    );

    const val010 = runCli(["config", "validate", "--json"], repo, env);
    assertNoSentinels("config validate 0.1.0", `${val010.stdout}\n${val010.stderr}`);
    const val010Json = assertContract(val010, {
      command: "config validate",
      outcome: "ok",
      exitCode: 0,
    }) as unknown as {
      schemaVersion?: string;
      valid: boolean;
      config?: { apiAuth?: { aliceToken?: string; bobToken?: string } };
    } & AgentJsonContractFields;
    assert.equal(val010Json.valid, true);
    assert.equal(val010Json.schemaVersion, "0.1.0");
    assert.equal(val010Json.config?.apiAuth?.aliceToken, "[REDACTED]");
    assert.equal(val010Json.config?.apiAuth?.bobToken, "[REDACTED]");
    assert.ok(val010Json.diagnostics.some((d) => d.kind === "warning" && d.file === "luregate.config.json"));

    const explain010 = runCli(["config", "explain", "--json"], repo, env);
    assertNoSentinels("config explain 0.1.0", `${explain010.stdout}\n${explain010.stderr}`);
    const explain010Json = assertContract(explain010, {
      command: "config explain",
      outcome: "ok",
      exitCode: 0,
    });
    assert.equal(explain010Json.schemaVersion, "0.1.0");

    const migrate010a = runCli(["config", "migrate", "--json"], repo, env);
    const migrate010b = runCli(["config", "migrate", "--json"], repo, env);
    assertNoSentinels("config migrate 0.1.0", `${migrate010a.stdout}\n${migrate010a.stderr}`);
    assertContract(migrate010a, { command: "config migrate", outcome: "ok", exitCode: 0 });
    assert.equal(migrate010a.stdout, migrate010b.stdout, "config migrate --json must stay deterministic");

    // 2. Valid 1.0 config preserves schemaVersion "1.0" alongside contractVersion "1.0"
    const v10Path = join(repo, "v10.config.json");
    writeFileSync(
      v10Path,
      JSON.stringify({
        schemaVersion: "1.0",
        projectName: "redact-v10",
        modules: { secrets: { enabled: true } },
        profiles: { local: { modules: ["secrets"], network: false } },
      }),
      "utf8",
    );
    const val10 = assertContract(
      runCli(["config", "validate", "--config", v10Path, "--json"], repo, env),
      { command: "config validate", outcome: "ok", exitCode: 0 },
    );
    assert.equal(val10.schemaVersion, "1.0");
    const explain10 = assertContract(
      runCli(["config", "explain", "--config", v10Path, "--json"], repo, env),
      { command: "config explain", outcome: "ok", exitCode: 0 },
    );
    assert.equal(explain10.schemaVersion, "1.0");

    // 3. Invalid 1.0 config with URL credentials + inline secret -> finding (exit 1) & zero leaks
    const badV10Path = join(repo, "bad-v10.config.json");
    writeFileSync(
      badV10Path,
      JSON.stringify({
        schemaVersion: "1.0",
        projectName: "bad-v10",
        modules: {
          "api-auth": {
            aliceToken: sentinels.openai,
            baseUrl: `https://ci:${sentinels.urlPass}@staging.example.invalid`,
            routes: [{ name: "r1", path: "/api/items/1", owner: "alice" }],
          },
        },
      }),
      "utf8",
    );
    const badV10Res = runCli(["config", "validate", "--config", badV10Path, "--json"], repo, env);
    assertNoSentinels("config validate invalid 1.0", `${badV10Res.stdout}\n${badV10Res.stderr}`);
    const badV10Json = assertContract(badV10Res, {
      command: "config validate",
      outcome: "finding",
      exitCode: 1,
    });
    assert.equal(badV10Json.schemaVersion, "1.0");
    assert.ok(badV10Json.diagnostics.some((d) => d.kind === "finding" && d.file === "bad-v10.config.json"));

    // 4. Malformed --overrides-file containing synthetic secret -> init JSON error redacts raw JSON snippet!
    const badOverridesPath = join(repo, "bad-overrides.json");
    writeFileSync(badOverridesPath, `{"secret":"${sentinels.stripe}"`, "utf8");
    const initBadOv = runCli(["init", "--overrides-file", badOverridesPath, "--json"], repo, env);
    assertNoSentinels("init malformed overrides-file", `${initBadOv.stdout}\n${initBadOv.stderr}`);
    assertContract(initBadOv, { command: "init", outcome: "error", exitCode: 2 });

    // 5. CLI flag errors containing synthetic sentinels across all commands
    const flagLeakCommands: Array<{ args: string[]; command: AgentJsonCommand }> = [
      { args: ["init", `--api-key=${sentinels.stripe}`, "--json"], command: "init" },
      { args: ["init", "--override", `.:enable:${sentinels.github}`, "--json"], command: "init" },
      { args: ["hooks", "install", `--token=${sentinels.openai}`, "--json"], command: "hooks install" },
      { args: ["hooks", sentinels.supabase, "--json"], command: "hooks" },
      { args: ["config", "validate", `--secret=${sentinels.stripe}`, "--json"], command: "config validate" },
      { args: ["check", `--token=${sentinels.github}`, "--json"], command: "check" },
      { args: ["hooks", "run", `--api-key=${sentinels.supabase}`, "--json"], command: "hooks run" },
    ];
    for (const tc of flagLeakCommands) {
      const res = runCli(tc.args, repo, env);
      assertNoSentinels(`CLI flag error ${tc.command}`, `${res.stdout}\n${res.stderr}`);
      assertContract(res, { command: tc.command, outcome: "error", exitCode: 2 });
    }

    // 6. Unknown top-level command with synthetic sentinel -> redacted stderr
    const unknownTop = runCli([sentinels.stripe], repo, env);
    assert.equal(unknownTop.status, 2);
    assertNoSentinels("unknown top-level command", `${unknownTop.stdout}\n${unknownTop.stderr}`);
  });

  test("prevents truncated JSON over piped stdout with closed stdin for large check and init payloads", (t) => {
    const offline = createIsolatedOfflineEnv();
    const checkRepo = initTempGitRepo(offline.env, "luregate-m2-large-check-");
    const initRepo = mkdtempSync(join(tmpdir(), "luregate-m2-large-init-"));
    t.after(() => {
      rmSync(checkRepo, { recursive: true, force: true });
      rmSync(initRepo, { recursive: true, force: true });
      offline.cleanup();
    });

    const { env } = offline;

    // 1. Large `check --json` output (> 150 KiB, well above Linux 64 KiB pipe buffer)
    writeRel(
      checkRepo,
      "luregate.config.json",
      JSON.stringify({ schemaVersion: "0.1.0", projectName: "large-json-pipe-test", secrets: { enabled: true } }),
    );
    const sentinel = ["sk_live_", "m2PipeBufferTestSentinel009988"].join("");
    for (let i = 0; i < 240; i += 1) {
      writeRel(checkRepo, `src/module_${String(i).padStart(3, "0")}.ts`, `export const k = "${sentinel}";\n`);
    }

    const largeCheck = runCli(["check", "--json"], checkRepo, env);
    assert.ok(
      largeCheck.stdout.length > 150_000,
      `Expected >150 KiB JSON payload to exercise pipe buffering, got ${largeCheck.stdout.length} bytes`,
    );
    const largeCheckJson = assertContract(largeCheck, {
      command: "check",
      outcome: "finding",
      exitCode: 1,
    });
    assert.equal(largeCheckJson.overallStatus, "fail");
    assert.ok(largeCheckJson.diagnostics.length >= 240);
    assert.equal(largeCheck.stdout.includes(sentinel), false);

    // 2. Large `init --json` output (> 100 KiB)
    for (let i = 0; i < 110; i += 1) {
      const rootName = `services/svc_${String(i).padStart(3, "0")}`;
      writeRel(initRepo, `${rootName}/go.mod`, `module example.invalid/svc${i}\n\ngo 1.23\n`);
      writeRel(initRepo, `${rootName}/Dockerfile`, "FROM scratch\n");
    }

    const largeInit = runCli(["init", "--json"], initRepo, env);
    assert.ok(
      largeInit.stdout.length > 100_000,
      `Expected >100 KiB init JSON payload, got ${largeInit.stdout.length} bytes`,
    );
    const largeInitJson = assertContract(largeInit, {
      command: "init",
      outcome: "ok",
      exitCode: 0,
    });
    assert.equal(largeInitJson.mode, "dry-run");
    assert.equal(existsSync(join(initRepo, "luregate.config.json")), false);
  });

  test("preserves default text stdout and zero implicit writes when --json is omitted", (t) => {
    const offline = createIsolatedOfflineEnv();
    const repo = initTempGitRepo(offline.env, "luregate-m2-text-", "go-service");
    t.after(() => {
      rmSync(repo, { recursive: true, force: true });
      offline.cleanup();
    });

    const { env } = offline;

    // init dry-run text
    const initText = runCli(["init"], repo, env);
    assert.equal(initText.status, 0);
    assert.match(initText.stdout, /LUREGATE init/);
    assert.match(initText.stdout, /DRY-RUN/);
    assert.equal(existsSync(join(repo, "luregate.config.json")), false);

    // hooks status text
    const hooksStatusText = runCli(["hooks", "status"], repo, env);
    assert.equal(hooksStatusText.status, 0);
    assert.match(hooksStatusText.stdout, /hooks status/i);

    // hooks install dry-run text
    const hooksInstallText = runCli(["hooks", "install", "--native"], repo, env);
    assert.equal(hooksInstallText.status, 0);
    assert.match(hooksInstallText.stdout, /DRY-RUN/);
    assert.equal(existsSync(join(repo, ".git/hooks/pre-commit")), false);

    // Apply init, then verify config & check text modes
    assert.equal(runCli(["init", "--apply"], repo, env).status, 0);

    const validateText = runCli(["config", "validate"], repo, env);
    assert.equal(validateText.status, 0);
    assert.match(validateText.stdout, /Configuration valid \(0\.1\.0\)/);

    const checkText = runCli(["check"], repo, env);
    assert.equal(checkText.status, 0);
    assert.match(checkText.stdout, /LUREGATE/);
    assert.match(checkText.stdout, /EXECUTED CHECKS PASSED/);

    const stagedText = runCli(["check", "--staged"], repo, env);
    assert.equal(stagedText.status, 0);
    assert.match(stagedText.stdout, /EXECUTED CHECKS PASSED/);
  });
});
