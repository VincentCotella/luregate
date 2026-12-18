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
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  GUIDANCE_MARKER_END,
  GUIDANCE_MARKER_START,
  HOOK_MARKER_END,
  HOOK_MARKER_START,
  type CheckReport,
  type ConfigExplainResult,
  type ConfigMigrationPreviewResult,
  type ConfigValidationResult,
  type HooksStatusReport,
  type InitJsonOutput,
} from "@luregate/core";

import {
  AGENT_JSON_CONTRACT_VERSION,
  type AgentDiagnostic,
  type AgentJsonCommand,
  type AgentJsonContractFields,
  type AgentJsonOutcome,
} from "./agent-json.js";

const CLI_PATH = fileURLToPath(new URL("./bin.js", import.meta.url));
const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const FIXTURES_DIR = resolve(REPO_ROOT, "fixtures");

interface FixtureExpectation {
  id: string;
  path: string;
  title: string;
  kind: "single-root" | "multi-root";
  roots: Array<{
    root: string;
    capabilities: Array<{ id: string; evidencePaths: string[] }>;
  }>;
}

interface ExpectationsManifest {
  fixtures: FixtureExpectation[];
}

const EXPECTATIONS = JSON.parse(
  readFileSync(join(FIXTURES_DIR, "expectations.json"), "utf8"),
) as ExpectationsManifest;

const WORKFLOW_STEPS = [
  "discovery-dry-run",
  "hooks-preview-dry-run",
  "explicit-init-apply",
  "config-validate-explain-migrate",
  "baseline-offline-check",
  "synthetic-finding-detected",
  "finding-fixed-and-rechecked",
  "user-edits-added",
  "removal-dry-run-preview",
  "clean-removal-preserving-user-edits",
] as const;

type WorkflowStep = (typeof WORKFLOW_STEPS)[number];

interface SyntheticFindingSpec {
  relativePath: string;
  expectedRuleId: "SEC-01" | "SEC-02";
  secretValue: string;
  leakingContent: string;
  fixedContent: string;
}

// Synthetic values constructed at runtime so raw secret-like literals are not checked into source.
const SYNTHETIC_FINDINGS: Record<string, SyntheticFindingSpec> = {
  "nextjs-supabase": (() => {
    const secretValue = ["sb_secret_", "agentWorkflowTestKey012345"].join("");
    return {
      relativePath: ".env.local",
      expectedRuleId: "SEC-01",
      secretValue,
      leakingContent: `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${secretValue}\n`,
      fixedContent:
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=your_publishable_anon_key_placeholder\n",
    };
  })(),
  "fastapi-postgres": (() => {
    const secretValue = ["sk_live_", "agentWorkflowStripe00112233"].join("");
    return {
      relativePath: "app/settings.py",
      expectedRuleId: "SEC-02",
      secretValue,
      leakingContent: `STRIPE_API_KEY = "${secretValue}"\n`,
      fixedContent:
        'import os\nSTRIPE_API_KEY = os.environ.get("STRIPE_API_KEY", "")\n',
    };
  })(),
  "go-service": (() => {
    const secretValue = ["ghp_", "agentWorkflowGitHubToken0123456789abcd"].join("");
    return {
      relativePath: "internal/health/token.go",
      expectedRuleId: "SEC-02",
      secretValue,
      leakingContent: `package health\n\nconst upstreamToken = "${secretValue}"\n`,
      fixedContent:
        'package health\n\nimport "os"\n\nfunc UpstreamToken() string { return os.Getenv("UPSTREAM_TOKEN") }\n',
    };
  })(),
  "infra-only": (() => {
    const secretValue = ["AKIA", "AGENTWORKFLOW123"].join("");
    return {
      relativePath: "terraform/local.tf",
      expectedRuleId: "SEC-02",
      secretValue,
      leakingContent: `locals {\n  leaked_access_key = "${secretValue}"\n}\n`,
      fixedContent: 'locals {\n  access_key_env_hint = "AWS_ACCESS_KEY_ID"\n}\n',
    };
  })(),
  "mixed-workspace": (() => {
    const secretValue = ["sk-proj-", "agentWorkflowOpenAiKey0123456789abcd"].join("");
    return {
      relativePath: "apps/web/.env.local",
      expectedRuleId: "SEC-01",
      secretValue,
      leakingContent: `NEXT_PUBLIC_OPENAI_API_KEY=${secretValue}\n`,
      fixedContent: "NEXT_PUBLIC_APP_ENV=local\n",
    };
  })(),
};

interface CommandResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

interface HooksMutationJson extends AgentJsonContractFields {
  mode: "dry-run" | "applied";
  targetDir: string;
  pendingChanges: number;
  changes: Array<{
    kind: "hook" | "guidance";
    target: string;
    relativePath: string;
    action: string;
    reason: string;
  }>;
}

type ContractInitJson = InitJsonOutput & AgentJsonContractFields;
type ContractHooksStatusJson = HooksStatusReport & AgentJsonContractFields;
type ContractConfigValidationJson = ConfigValidationResult & AgentJsonContractFields;
type ContractConfigExplainJson = ConfigExplainResult & AgentJsonContractFields;
type ContractConfigMigrateJson = ConfigMigrationPreviewResult & AgentJsonContractFields;
type ContractCheckJson = CheckReport & AgentJsonContractFields;

function assertContractHeader(
  payload: AgentJsonContractFields,
  expected: {
    command: AgentJsonCommand;
    outcome: AgentJsonOutcome;
    exitCode: 0 | 1 | 2;
  },
): void {
  assert.equal(payload.contractVersion, AGENT_JSON_CONTRACT_VERSION);
  assert.equal(payload.command, expected.command);
  assert.equal(payload.outcome, expected.outcome);
  assert.equal(payload.exitCode, expected.exitCode);
  assert.ok(Array.isArray(payload.diagnostics));
}

function locateBinary(name: string, fallbacks: string[]): string {
  const pathEntries = (process.env.PATH ?? "").split(":").filter(Boolean);
  for (const dir of [...pathEntries, ...fallbacks]) {
    const candidate = join(dir, name);
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(`Required system binary "${name}" not found on PATH.`);
}

function createOfflineEnvironment(): {
  env: Record<string, string>;
  cleanup: () => void;
} {
  const sandboxDir = mkdtempSync(join(tmpdir(), "luregate-agent-env-"));
  const binDir = join(sandboxDir, "bin");
  const homeDir = join(sandboxDir, "home");
  mkdirSync(binDir, { recursive: true });
  mkdirSync(homeDir, { recursive: true });

  // Minimal PATH: only node, git, sh, and the local luregate CLI shim.
  // Excludes external scanners (gitleaks, trivy, opengrep, semgrep, nuclei) for deterministic offline runs.
  symlinkSync(process.execPath, join(binDir, "node"));
  symlinkSync(locateBinary("git", ["/usr/bin", "/bin"]), join(binDir, "git"));
  symlinkSync(locateBinary("sh", ["/bin", "/usr/bin"]), join(binDir, "sh"));

  const shimPath = join(binDir, "luregate");
  writeFileSync(
    shimPath,
    `#!/bin/sh\nexec "${process.execPath}" "${CLI_PATH}" "$@"\n`,
    "utf8",
  );
  chmodSync(shimPath, 0o755);

  const env: Record<string, string> = {
    PATH: binDir,
    HOME: homeDir,
    NO_COLOR: "1",
    LANG: "C.UTF-8",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "Luregate Agent Test",
    GIT_AUTHOR_EMAIL: "agent-test@example.invalid",
    GIT_COMMITTER_NAME: "Luregate Agent Test",
    GIT_COMMITTER_EMAIL: "agent-test@example.invalid",
    // Unreachable proxy + empty hosted/decoy vars ensure zero accidental outbound calls or ambient credentials.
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

function runCliClosedStdin(
  args: string[],
  cwd: string,
  env: Record<string, string>,
): CommandResult {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    env,
    encoding: "utf8",
    // Closed stdin (/dev/null) and piped stdout/stderr verify non-TTY, non-interactive execution.
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null, `CLI command killed by signal ${res.signal}: luregate ${args.join(" ")}`);
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
  };
}

function runGit(
  args: string[],
  cwd: string,
  env: Record<string, string>,
): CommandResult {
  const res = spawnSync("git", ["-c", "commit.gpgsign=false", ...args], {
    cwd,
    env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
  });
  if (res.error) throw res.error;
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
  };
}

function writeRel(root: string, relPath: string, content: string): void {
  const abs = join(root, relPath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, "utf8");
}

function snapshotTree(root: string, options: { excludeGitDir?: boolean } = {}): Map<string, Buffer> {
  const files = new Map<string, Buffer>();
  const walk = (dir: string, rel: string): void => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    for (const entry of entries) {
      if (options.excludeGitDir && rel === "" && entry.name === ".git") {
        continue;
      }
      const childRel = rel === "" ? entry.name : `${rel}/${entry.name}`;
      const childAbs = join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(childAbs, childRel);
      } else if (entry.isFile()) {
        files.set(childRel, readFileSync(childAbs));
      }
    }
  };
  walk(root, "");
  return files;
}

function assertSameTree(
  actual: Map<string, Buffer>,
  expected: Map<string, Buffer>,
  label: string,
): void {
  assert.deepEqual(
    [...actual.keys()],
    [...expected.keys()],
    `${label}: file list mismatch`,
  );
  for (const [rel, content] of expected) {
    assert.ok(
      actual.get(rel)?.equals(content),
      `${label}: file "${rel}" changed unexpectedly`,
    );
  }
}

function createFreshFixtureCheckout(
  fixtureId: string,
  env: Record<string, string>,
): { repoDir: string; cleanup: () => void } {
  const workDir = mkdtempSync(join(tmpdir(), `luregate-agent-checkout-${fixtureId}-`));
  const repoDir = join(workDir, fixtureId);
  cpSync(join(FIXTURES_DIR, fixtureId), repoDir, { recursive: true });

  assert.equal(runGit(["init", "-q"], repoDir, env).status, 0);
  assert.equal(runGit(["config", "user.name", "Luregate Agent Test"], repoDir, env).status, 0);
  assert.equal(
    runGit(["config", "user.email", "agent-test@example.invalid"], repoDir, env).status,
    0,
  );
  assert.equal(runGit(["add", "."], repoDir, env).status, 0);
  const commitRes = runGit(["commit", "-q", "-m", "chore: initial fixture checkout"], repoDir, env);
  assert.equal(commitRes.status, 0, commitRes.stderr);

  return {
    repoDir,
    cleanup: () => rmSync(workDir, { recursive: true, force: true }),
  };
}

describe("Milestone 1 agent CLI compatibility (fresh checkout, closed stdin, offline)", () => {
  const fixturesBefore = snapshotTree(FIXTURES_DIR);
  const coverage = new Map<string, Record<WorkflowStep, boolean>>();

  for (const fixture of EXPECTATIONS.fixtures) {
    const stepState = {} as Record<WorkflowStep, boolean>;
    for (const step of WORKFLOW_STEPS) {
      stepState[step] = false;
    }
    coverage.set(fixture.id, stepState);
  }

  after(() => {
    // Original fixtures in the repository checkout must never be touched.
    assertSameTree(snapshotTree(FIXTURES_DIR), fixturesBefore, "original fixtures/ directory");
  });

  for (const fixture of EXPECTATIONS.fixtures) {
    test(`full non-interactive offline workflow on fixture "${fixture.id}"`, (t) => {
      const offline = createOfflineEnvironment();
      const checkout = createFreshFixtureCheckout(fixture.id, offline.env);
      t.after(() => {
        checkout.cleanup();
        offline.cleanup();
      });

      const { repoDir } = checkout;
      const { env } = offline;
      const fixtureSteps = coverage.get(fixture.id)!;
      const recordStep = (step: WorkflowStep, fn: () => void): void => {
        fn();
        fixtureSteps[step] = true;
      };

      const initialFiles = snapshotTree(repoDir, { excludeGitDir: true });
      const initialHookExists = existsSync(join(repoDir, ".git/hooks/pre-commit"));
      assert.equal(initialHookExists, false);
      assert.equal(runGit(["status", "--porcelain"], repoDir, env).stdout, "");

      // 1. Discovery & dry-run preview without writes
      recordStep("discovery-dry-run", () => {
        const res = runCliClosedStdin(["init", "--json"], repoDir, env);
        assert.equal(res.status, 0, res.stderr);
        assert.equal(res.stderr, "");
        const parsed = JSON.parse(res.stdout) as ContractInitJson;
        assertContractHeader(parsed, { command: "init", outcome: "ok", exitCode: 0 });
        assert.deepEqual(parsed.diagnostics, []);
        assert.equal(parsed.schemaVersion, "0.1.0");

        assert.equal(parsed.mode, "dry-run");
        assert.equal(parsed.detection.guarantees.offline, true);
        assert.equal(parsed.detection.guarantees.projectCodeExecuted, false);
        assert.equal(parsed.detection.guarantees.secretsRead, false);
        assert.equal(parsed.detection.guarantees.implicitActivation, false);
        assert.equal(parsed.detection.guarantees.assumedOwnership, false);
        assert.equal(parsed.detection.stats.truncated, false);
        assert.deepEqual(parsed.detection.ambiguities, []);
        assert.equal(parsed.plan.pendingChanges, 3);
        assert.deepEqual(
          parsed.plan.changes.map((c) => `${c.action}:${c.relativePath}`).sort(),
          [
            "create:.github/workflows/luregate.yml",
            "create:AGENTS.md",
            "create:luregate.config.json",
          ],
        );

        const detectedRoots = parsed.detection.roots.map((r) => r.root);
        assert.ok(detectedRoots.length > 0);
        for (const expectedRoot of fixture.roots) {
          assert.ok(
            detectedRoots.includes(expectedRoot.root) ||
              detectedRoots.some((r) => r.startsWith(`${expectedRoot.root}/`)),
            `Expected root "${expectedRoot.root}" in detected roots: ${detectedRoots.join(", ")}`,
          );
        }

        assertSameTree(
          snapshotTree(repoDir, { excludeGitDir: true }),
          initialFiles,
          `${fixture.id} after init dry-run`,
        );
        assert.equal(runGit(["status", "--porcelain"], repoDir, env).stdout, "");
      });

      // 2. Hooks & guidance status + dry-run install preview without writes
      recordStep("hooks-preview-dry-run", () => {
        const statusRes = runCliClosedStdin(["hooks", "status", "--json"], repoDir, env);
        assert.equal(statusRes.status, 0, statusRes.stderr);
        const statusJson = JSON.parse(statusRes.stdout) as ContractHooksStatusJson;
        assertContractHeader(statusJson, { command: "hooks status", outcome: "ok", exitCode: 0 });
        assert.deepEqual(statusJson.diagnostics, []);
        assert.ok(statusJson.gitRepoRoot);
        assert.ok(statusJson.hooks.every((h) => h.status === "absent"));
        assert.ok(statusJson.guidance.every((g) => g.status === "absent"));

        const previewRes = runCliClosedStdin(
          ["hooks", "install", "--native", "--claude", "--cursor", "--json"],
          repoDir,
          env,
        );
        assert.equal(previewRes.status, 0, previewRes.stderr);
        const previewJson = JSON.parse(previewRes.stdout) as HooksMutationJson;
        assertContractHeader(previewJson, { command: "hooks install", outcome: "ok", exitCode: 0 });
        assert.deepEqual(previewJson.diagnostics, []);
        assert.equal(previewJson.mode, "dry-run");
        assert.equal(previewJson.pendingChanges, 3);

        assertSameTree(
          snapshotTree(repoDir, { excludeGitDir: true }),
          initialFiles,
          `${fixture.id} after hooks install dry-run`,
        );
        assert.equal(existsSync(join(repoDir, ".git/hooks/pre-commit")), false);
      });

      // 3. Explicit initialization (--apply) + idempotency + explicit opt-in hook/guidance install
      recordStep("explicit-init-apply", () => {
        const applyRes = runCliClosedStdin(["init", "--apply", "--json"], repoDir, env);
        assert.equal(applyRes.status, 0, applyRes.stderr);
        const applyJson = JSON.parse(applyRes.stdout) as InitJsonOutput;
        assert.equal(applyJson.mode, "applied");
        assert.equal(applyJson.plan.pendingChanges, 3);

        const afterInit = snapshotTree(repoDir, { excludeGitDir: true });
        for (const [rel, content] of initialFiles) {
          assert.ok(
            afterInit.get(rel)?.equals(content),
            `${fixture.id}: pre-existing file "${rel}" must stay byte-identical after init`,
          );
        }
        assert.equal(existsSync(join(repoDir, "luregate.config.json")), true);
        assert.equal(existsSync(join(repoDir, "AGENTS.md")), true);
        assert.equal(existsSync(join(repoDir, ".github/workflows/luregate.yml")), true);

        // Repeat init --apply is a strict no-op
        const repeatRes = runCliClosedStdin(["init", "--apply", "--json"], repoDir, env);
        assert.equal(repeatRes.status, 0, repeatRes.stderr);
        const repeatJson = JSON.parse(repeatRes.stdout) as InitJsonOutput;
        assert.equal(repeatJson.plan.pendingChanges, 0);
        assert.ok(repeatJson.plan.changes.every((c) => c.action === "unchanged"));

        // Explicit opt-in hook and shared guidance install
        const hooksApplyRes = runCliClosedStdin(
          ["hooks", "install", "--native", "--claude", "--cursor", "--apply", "--json"],
          repoDir,
          env,
        );
        assert.equal(hooksApplyRes.status, 0, hooksApplyRes.stderr);
        const hooksApplyJson = JSON.parse(hooksApplyRes.stdout) as HooksMutationJson;
        assert.equal(hooksApplyJson.mode, "applied");
        assert.equal(hooksApplyJson.pendingChanges, 3);
        assert.equal(existsSync(join(repoDir, ".git/hooks/pre-commit")), true);
        assert.equal(existsSync(join(repoDir, "CLAUDE.md")), true);
        assert.equal(existsSync(join(repoDir, ".cursor/rules/luregate.mdc")), true);
      });

      // 4. Configuration validation, explanation, dry-run migration preview, and doctor
      recordStep("config-validate-explain-migrate", () => {
        const beforeConfigCmds = snapshotTree(repoDir, { excludeGitDir: true });

        const validateRes = runCliClosedStdin(["config", "validate", "--json"], repoDir, env);
        assert.equal(validateRes.status, 0, validateRes.stderr);
        const validateJson = JSON.parse(validateRes.stdout) as ContractConfigValidationJson;
        assertContractHeader(validateJson, { command: "config validate", outcome: "ok", exitCode: 0 });
        assert.equal(validateJson.valid, true);
        assert.equal(validateJson.schemaVersion, "0.1.0");
        assert.equal(validateJson.errors.length, 0);
        assert.deepEqual(validateJson.diagnostics, []);
        assert.equal(validateJson.guarantees.offline, true);
        assert.equal(validateJson.guarantees.filesWritten, false);
        assert.equal(validateJson.guarantees.scannersExecuted, false);

        const explainRes = runCliClosedStdin(["config", "explain", "--json"], repoDir, env);
        assert.equal(explainRes.status, 0, explainRes.stderr);
        const explainJson = JSON.parse(explainRes.stdout) as ContractConfigExplainJson;
        assertContractHeader(explainJson, { command: "config explain", outcome: "ok", exitCode: 0 });
        assert.equal(explainJson.schemaVersion, "0.1.0");
        assert.equal(explainJson.ok, true);
        assert.equal(explainJson.guarantees.offline, true);
        assert.ok(
          explainJson.roots.some((r) => r.activeModules.includes("secrets")),
          `${fixture.id}: secrets module must be active`,
        );

        const migrateRes = runCliClosedStdin(["config", "migrate", "--json"], repoDir, env);
        assert.equal(migrateRes.status, 0, migrateRes.stderr);
        const migrateJson = JSON.parse(migrateRes.stdout) as ContractConfigMigrateJson;
        assertContractHeader(migrateJson, { command: "config migrate", outcome: "ok", exitCode: 0 });
        assert.equal(migrateJson.ok, true);
        assert.equal(migrateJson.mutated, false);
        assert.equal(migrateJson.fromVersion, "0.1.0");
        assert.equal(migrateJson.toVersion, "1.0");
        assert.equal(migrateJson.status, "preview");

        const doctorRes = runCliClosedStdin(["doctor"], repoDir, env);
        assert.equal(doctorRes.status, 0, doctorRes.stderr);
        assert.match(doctorRes.stdout, /\[OK\] Node\.js/);
        assert.match(doctorRes.stdout, /\[OK\] Git/);
        assert.match(doctorRes.stdout, /\[OK\] Config \(luregate\.config\.json\)/);

        assertSameTree(
          snapshotTree(repoDir, { excludeGitDir: true }),
          beforeConfigCmds,
          `${fixture.id} after config validate/explain/migrate/doctor`,
        );
      });

      // 5. Baseline offline check (working tree + staged index)
      recordStep("baseline-offline-check", () => {
        const checkRes = runCliClosedStdin(["check", "--json"], repoDir, env);
        assert.equal(checkRes.status, 0, checkRes.stderr);
        const report = JSON.parse(checkRes.stdout) as ContractCheckJson;
        assert.equal(report.overallStatus, "pass");
        assert.equal(report.summary.failed, 0);
        assert.equal(report.summary.incomplete, 0);
        assert.ok(report.summary.passed >= 1);

        const secOk = report.findings.find((f) => f.ruleId === "SEC-OK" && f.status === "pass");
        assert.ok(secOk, `${fixture.id}: expected SEC-OK pass finding`);
        const scannedMatch = /Scanned (\d+) file\(s\)/.exec(secOk.summary);
        assert.ok(scannedMatch && Number(scannedMatch[1]) > 0, `Expected N > 0 files scanned: ${secOk.summary}`);

        if (fixture.id === "nextjs-supabase") {
          assertContractHeader(report, { command: "check", outcome: "ok", exitCode: 0 });
          assert.deepEqual(report.diagnostics, []);
          assert.equal(report.summary.skipped, 0);
          assert.deepEqual(report.coverage?.filter((entry) => entry.status === "ran"), [
            { kind: "secret-scan", status: "ran" },
          ]);
          assert.equal(report.coverage?.find((entry) => entry.kind === "static-sql")?.status, "needs-configuration");
        } else {
          assertContractHeader(report, { command: "check", outcome: "ok-with-skips", exitCode: 0 });
          assert.equal(report.summary.skipped, 2);
          const skippedIds = report.findings
            .filter((f) => f.status === "skipped")
            .map((f) => f.ruleId)
            .sort();
          assert.deepEqual(skippedIds, ["EXT-GITLEAKS-MISSING", "EXT-TRIVY-MISSING"]);
          assert.deepEqual(
            report.diagnostics.map((d: AgentDiagnostic) => `${d.kind}:${d.code}`).sort(),
            ["skipped:EXT-GITLEAKS-MISSING", "skipped:EXT-TRIVY-MISSING"],
          );
          assert.ok(report.diagnostics.every((d) => Boolean(d.tool) && Boolean(d.remediation)));
        }

        const stagedRes = runCliClosedStdin(["check", "--staged", "--json"], repoDir, env);
        assert.equal(stagedRes.status, 0, stagedRes.stderr);
        const stagedReport = JSON.parse(stagedRes.stdout) as ContractCheckJson;
        assertContractHeader(stagedReport, { command: "check", outcome: "ok", exitCode: 0 });
        assert.deepEqual(stagedReport.diagnostics, []);
        assert.equal(stagedReport.overallStatus, "pass");
      });

      // 6. Synthetic finding detected (both full offline check and staged hook check) with redaction
      const sample = SYNTHETIC_FINDINGS[fixture.id];
      assert.ok(sample, `Missing synthetic finding spec for fixture "${fixture.id}"`);

      recordStep("synthetic-finding-detected", () => {
        writeRel(repoDir, sample.relativePath, sample.leakingContent);

        const failRes = runCliClosedStdin(["check", "--json"], repoDir, env);
        assert.equal(failRes.status, 1, `Expected exit 1 on synthetic finding:\n${failRes.stdout}\n${failRes.stderr}`);
        assert.equal(
          `${failRes.stdout}\n${failRes.stderr}`.includes(sample.secretValue),
          false,
          `${fixture.id}: raw synthetic secret must never appear in check output`,
        );
        const failReport = JSON.parse(failRes.stdout) as ContractCheckJson;
        assertContractHeader(failReport, { command: "check", outcome: "finding", exitCode: 1 });
        assert.equal(failReport.overallStatus, "fail");
        assert.ok(failReport.summary.failed >= 1);
        const failDiag = failReport.diagnostics.find(
          (d) => d.kind === "finding" && d.code === sample.expectedRuleId,
        );
        assert.ok(failDiag, `${fixture.id}: expected ${sample.expectedRuleId} diagnostic`);
        assert.equal(failDiag.file, sample.relativePath);
        assert.ok(typeof failDiag.line === "number" && failDiag.line >= 1);
        assert.ok(failDiag.remediation && failDiag.remediation.length > 0);

        const finding = failReport.findings.find(
          (f) => f.status === "fail" && f.ruleId === sample.expectedRuleId,
        );
        assert.ok(finding, `${fixture.id}: expected ${sample.expectedRuleId} fail finding`);
        assert.equal(finding.file, sample.relativePath);
        assert.ok(typeof finding.line === "number" && finding.line >= 1);
        assert.ok(finding.assistantPrompt && finding.assistantPrompt.length > 0);

        // Stage the leaking file and confirm staged check + hooks run also fail with redaction
        assert.equal(runGit(["add", sample.relativePath], repoDir, env).status, 0);
        const stagedFail = runCliClosedStdin(["hooks", "run", "--json"], repoDir, env);
        assert.equal(stagedFail.status, 1);
        assert.equal(
          `${stagedFail.stdout}\n${stagedFail.stderr}`.includes(sample.secretValue),
          false,
          `${fixture.id}: raw synthetic secret must never appear in staged output`,
        );
        const stagedFailReport = JSON.parse(stagedFail.stdout) as ContractCheckJson;
        assertContractHeader(stagedFailReport, { command: "hooks run", outcome: "finding", exitCode: 1 });
        assert.equal(stagedFailReport.overallStatus, "fail");
        assert.ok(
          stagedFailReport.diagnostics.some(
            (d) =>
              d.kind === "finding" &&
              d.code === sample.expectedRuleId &&
              d.file === sample.relativePath &&
              typeof d.line === "number" &&
              Boolean(d.remediation),
          ),
        );
        assert.ok(
          stagedFailReport.findings.some(
            (f) => f.status === "fail" && f.ruleId === sample.expectedRuleId && f.file === sample.relativePath,
          ),
        );
      });

      // 7. Fix the synthetic finding and recheck (full + staged)
      recordStep("finding-fixed-and-rechecked", () => {
        writeRel(repoDir, sample.relativePath, sample.fixedContent);

        const recheckRes = runCliClosedStdin(["check", "--json"], repoDir, env);
        assert.equal(recheckRes.status, 0, recheckRes.stderr);
        const recheckReport = JSON.parse(recheckRes.stdout) as CheckReport;
        assert.equal(recheckReport.overallStatus, "pass");
        assert.equal(recheckReport.summary.failed, 0);
        assert.ok(recheckReport.findings.some((f) => f.ruleId === "SEC-OK" && f.status === "pass"));

        assert.equal(runGit(["add", sample.relativePath], repoDir, env).status, 0);
        const stagedPass = runCliClosedStdin(["check", "--staged", "--json"], repoDir, env);
        assert.equal(stagedPass.status, 0, stagedPass.stderr);
        const stagedPassReport = JSON.parse(stagedPass.stdout) as CheckReport;
        assert.equal(stagedPassReport.overallStatus, "pass");
      });

      // 8. Add user edits to guidance files outside Luregate markers
      const userAgentsNote = "\n## Team Notes\nKeep pull requests small and reproducible.\n";
      const userClaudeNote = "\n## Local Claude Notes\nPrefer explicit CLI flags over prompts.\n";

      recordStep("user-edits-added", () => {
        const agentsPath = join(repoDir, "AGENTS.md");
        const claudePath = join(repoDir, "CLAUDE.md");
        writeFileSync(agentsPath, `${readFileSync(agentsPath, "utf8")}${userAgentsNote}`, "utf8");
        writeFileSync(claudePath, `${readFileSync(claudePath, "utf8")}${userClaudeNote}`, "utf8");
      });

      // 9. Dry-run removal preview writes/deletes nothing
      recordStep("removal-dry-run-preview", () => {
        const beforeDryUninstall = snapshotTree(repoDir, { excludeGitDir: true });
        const dryUninstall = runCliClosedStdin(["hooks", "uninstall", "--all", "--json"], repoDir, env);
        assert.equal(dryUninstall.status, 0, dryUninstall.stderr);
        const dryJson = JSON.parse(dryUninstall.stdout) as HooksMutationJson;
        assert.equal(dryJson.mode, "dry-run");
        assert.equal(dryJson.pendingChanges, 4);

        const actionByTarget = new Map(dryJson.changes.map((c) => [`${c.kind}:${c.target}`, c.action]));
        assert.equal(actionByTarget.get("hook:native"), "delete");
        assert.equal(actionByTarget.get("guidance:cursor"), "delete");
        assert.equal(actionByTarget.get("guidance:agents"), "remove-block");
        assert.equal(actionByTarget.get("guidance:claude"), "remove-block");

        assertSameTree(
          snapshotTree(repoDir, { excludeGitDir: true }),
          beforeDryUninstall,
          `${fixture.id} after hooks uninstall dry-run`,
        );
        assert.equal(existsSync(join(repoDir, ".git/hooks/pre-commit")), true);
      });

      // 10. Clean removal verifying zero Luregate artifacts remain and all user edits are preserved
      recordStep("clean-removal-preserving-user-edits", () => {
        const uninstallRes = runCliClosedStdin(
          ["hooks", "uninstall", "--all", "--apply", "--json"],
          repoDir,
          env,
        );
        assert.equal(uninstallRes.status, 0, uninstallRes.stderr);
        const uninstallJson = JSON.parse(uninstallRes.stdout) as HooksMutationJson;
        assert.equal(uninstallJson.mode, "applied");
        assert.equal(uninstallJson.pendingChanges, 4);

        // Native hook and unmodified Cursor rule are deleted
        assert.equal(existsSync(join(repoDir, ".git/hooks/pre-commit")), false);
        assert.equal(existsSync(join(repoDir, ".cursor/rules/luregate.mdc")), false);

        // AGENTS.md and CLAUDE.md preserve user edits while removing Luregate markers cleanly
        const agentsAfter = readFileSync(join(repoDir, "AGENTS.md"), "utf8");
        const claudeAfter = readFileSync(join(repoDir, "CLAUDE.md"), "utf8");
        assert.equal(agentsAfter.includes(GUIDANCE_MARKER_START), false);
        assert.equal(agentsAfter.includes(GUIDANCE_MARKER_END), false);
        assert.ok(agentsAfter.includes("Keep pull requests small and reproducible."));
        assert.equal(claudeAfter.includes(GUIDANCE_MARKER_START), false);
        assert.equal(claudeAfter.includes(GUIDANCE_MARKER_END), false);
        assert.ok(claudeAfter.includes("Prefer explicit CLI flags over prompts."));

        // Hooks status confirms no active Luregate hooks or managed blocks remain
        const postStatusRes = runCliClosedStdin(["hooks", "status", "--json"], repoDir, env);
        assert.equal(postStatusRes.status, 0, postStatusRes.stderr);
        const postStatus = JSON.parse(postStatusRes.stdout) as HooksStatusReport;
        assert.ok(postStatus.hooks.every((h) => h.status === "absent"));
        assert.equal(postStatus.guidance.find((g) => g.target === "cursor")?.status, "absent");
        assert.equal(postStatus.guidance.find((g) => g.target === "agents")?.status, "unmanaged");
        assert.equal(postStatus.guidance.find((g) => g.target === "claude")?.status, "unmanaged");

        // Follow UNINSTALL.md: remove unmodified init-created config and workflow in the temp checkout
        unlinkSync(join(repoDir, "luregate.config.json"));
        unlinkSync(join(repoDir, ".github/workflows/luregate.yml"));

        assert.equal(existsSync(join(repoDir, "luregate.config.json")), false);
        assert.equal(existsSync(join(repoDir, ".github/workflows/luregate.yml")), false);

        // Every original fixture file is byte-identical, and the user's fixed file is preserved
        const finalFiles = snapshotTree(repoDir, { excludeGitDir: true });
        for (const [rel, content] of initialFiles) {
          assert.ok(
            finalFiles.get(rel)?.equals(content),
            `${fixture.id}: original file "${rel}" must remain byte-identical after removal`,
          );
        }
        assert.equal(readFileSync(join(repoDir, sample.relativePath), "utf8"), sample.fixedContent);
      });
    });
  }

  test("clean removal restores pre-existing user files byte-for-byte and preserves custom edits inside Luregate markers", (t) => {
    const offline = createOfflineEnvironment();
    const checkout = createFreshFixtureCheckout("go-service", offline.env);
    t.after(() => {
      checkout.cleanup();
      offline.cleanup();
    });

    const { repoDir } = checkout;
    const { env } = offline;

    // Seed pre-existing user files before Luregate init
    const preAgents = "# Existing AGENTS\n\nRun `go test ./...` before merging.\n";
    const preClaude = "# Existing CLAUDE\n\nKeep Go packages small.\n";
    const preProjectRule = "---\ndescription: Go style\nalwaysApply: true\n---\n\nFormat with gofmt.\n";
    const preHook = "#!/bin/sh\necho pre-existing-hook\n";

    writeRel(repoDir, "AGENTS.md", preAgents);
    writeRel(repoDir, "CLAUDE.md", preClaude);
    writeRel(repoDir, ".cursor/rules/project.mdc", preProjectRule);
    writeRel(repoDir, ".git/hooks/pre-commit", preHook);
    chmodSync(join(repoDir, ".git/hooks/pre-commit"), 0o755);

    assert.equal(runGit(["add", "AGENTS.md", "CLAUDE.md", ".cursor/rules/project.mdc"], repoDir, env).status, 0);
    assert.equal(runGit(["commit", "-q", "-m", "chore: add team rules"], repoDir, env).status, 0);

    const beforeTree = snapshotTree(repoDir, { excludeGitDir: true });

    // 1. Install via init --apply with opt-ins
    const initRes = runCliClosedStdin(
      ["init", "--claude", "--cursor", "--hook", "native", "--apply", "--json"],
      repoDir,
      env,
    );
    assert.equal(initRes.status, 0, initRes.stderr);

    // Confirm existing files received managed blocks while project.mdc stayed untouched
    assert.ok(readFileSync(join(repoDir, "AGENTS.md"), "utf8").startsWith(preAgents));
    assert.ok(readFileSync(join(repoDir, "CLAUDE.md"), "utf8").startsWith(preClaude));
    assert.ok(readFileSync(join(repoDir, ".git/hooks/pre-commit"), "utf8").includes(HOOK_MARKER_START));
    assert.ok(readFileSync(join(repoDir, ".git/hooks/pre-commit"), "utf8").includes(HOOK_MARKER_END));
    assert.equal(readFileSync(join(repoDir, ".cursor/rules/project.mdc"), "utf8"), preProjectRule);

    // 2. Clean removal restores pre-existing AGENTS.md, CLAUDE.md, and .git/hooks/pre-commit byte-for-byte
    const uninstallRes = runCliClosedStdin(["hooks", "uninstall", "--all", "--apply", "--json"], repoDir, env);
    assert.equal(uninstallRes.status, 0, uninstallRes.stderr);
    unlinkSync(join(repoDir, "luregate.config.json"));
    unlinkSync(join(repoDir, ".github/workflows/luregate.yml"));

    assertSameTree(snapshotTree(repoDir, { excludeGitDir: true }), beforeTree, "pre-existing tree restored");
    assert.equal(readFileSync(join(repoDir, ".git/hooks/pre-commit"), "utf8"), preHook);
    assert.equal(runGit(["status", "--porcelain"], repoDir, env).stdout, "");

    // 3. Re-install, then simulate user customizing inside Luregate markers -> uninstall preserves customized file
    assert.equal(
      runCliClosedStdin(["init", "--claude", "--cursor", "--apply", "--json"], repoDir, env).status,
      0,
    );
    const customizedAgents = readFileSync(join(repoDir, "AGENTS.md"), "utf8").replace(
      "Always re-run `luregate check`",
      "Always re-run `luregate check` and `go test ./...`",
    );
    writeFileSync(join(repoDir, "AGENTS.md"), customizedAgents, "utf8");

    const preserveRes = runCliClosedStdin(["hooks", "uninstall", "--all", "--apply", "--json"], repoDir, env);
    assert.equal(preserveRes.status, 0, preserveRes.stderr);
    const preserveJson = JSON.parse(preserveRes.stdout) as HooksMutationJson;
    assert.equal(
      preserveJson.changes.find((c) => c.target === "agents")?.action,
      "preserved",
    );
    assert.equal(readFileSync(join(repoDir, "AGENTS.md"), "utf8"), customizedAgents);
    assert.equal(readFileSync(join(repoDir, "CLAUDE.md"), "utf8"), preClaude);
    assert.equal(existsSync(join(repoDir, ".cursor/rules/luregate.mdc")), false);
  });

  test("Supabase explicit ownership workflow detects, fixes, rechecks RLS finding and removes cleanly in order", (t) => {
    const offline = createOfflineEnvironment();
    const checkout = createFreshFixtureCheckout("nextjs-supabase", offline.env);
    t.after(() => {
      checkout.cleanup();
      offline.cleanup();
    });

    const { repoDir } = checkout;
    const { env } = offline;
    const initialFiles = snapshotTree(repoDir, { excludeGitDir: true });

    // Explicit opt-in ownership declaration (never assumed automatically)
    const initRes = runCliClosedStdin(
      ["init", "--table", "documents", "--owner", "owner_id", "--apply", "--json"],
      repoDir,
      env,
    );
    assert.equal(initRes.status, 0, initRes.stderr);
    assert.equal(existsSync(join(repoDir, "supabase/tests/rls_documents.sql")), true);

    const validateRes = runCliClosedStdin(["config", "validate", "--json"], repoDir, env);
    assert.equal(validateRes.status, 0, validateRes.stderr);

    const baselineCheck = runCliClosedStdin(["check", "--json"], repoDir, env);
    assert.equal(baselineCheck.status, 0, baselineCheck.stderr);
    const baselineReport = JSON.parse(baselineCheck.stdout) as CheckReport;
    assert.equal(baselineReport.overallStatus, "pass");
    assert.equal(baselineReport.coverage?.find((entry) => entry.kind === "static-sql")?.status, "ran");
    assert.equal(baselineReport.coverage?.find((entry) => entry.kind === "live-database")?.status, "not-run");
    assert.ok(baselineReport.findings.some((f) => f.ruleId === "RLS-OK" && f.status === "pass"));

    // Introduce synthetic permissive RLS policy (USING (true)) -> check fails with RLS-02
    const migrationRel = "supabase/migrations/20260115000000_create_documents.sql";
    const originalMigration = readFileSync(join(repoDir, migrationRel), "utf8");
    const brokenMigration = originalMigration.replace(
      "USING ((select auth.uid()) = owner_id);",
      "USING (true);",
    );
    writeFileSync(join(repoDir, migrationRel), brokenMigration, "utf8");

    const rlsFailRes = runCliClosedStdin(["check", "--json"], repoDir, env);
    assert.equal(rlsFailRes.status, 1);
    const rlsFailReport = JSON.parse(rlsFailRes.stdout) as CheckReport;
    assert.equal(rlsFailReport.overallStatus, "fail");
    const rlsFinding = rlsFailReport.findings.find((f) => f.ruleId === "RLS-02" && f.status === "fail");
    assert.ok(rlsFinding);
    assert.equal(rlsFinding.file, migrationRel);
    assert.ok(rlsFinding.assistantPrompt && rlsFinding.assistantPrompt.includes("owner_id"));

    // Fix the RLS policy and recheck -> exit 0
    writeFileSync(join(repoDir, migrationRel), originalMigration, "utf8");
    const rlsFixedRes = runCliClosedStdin(["check", "--json"], repoDir, env);
    assert.equal(rlsFixedRes.status, 0, rlsFixedRes.stderr);
    const rlsFixedReport = JSON.parse(rlsFixedRes.stdout) as CheckReport;
    assert.equal(rlsFixedReport.overallStatus, "pass");
    assert.ok(rlsFixedReport.findings.some((f) => f.ruleId === "RLS-OK" && f.status === "pass"));

    // Uninstall guidance BEFORE deleting luregate.config.json so table-specific AGENTS.md block matches cleanly
    const uninstallRes = runCliClosedStdin(["hooks", "uninstall", "--all", "--apply", "--json"], repoDir, env);
    assert.equal(uninstallRes.status, 0, uninstallRes.stderr);
    const uninstallJson = JSON.parse(uninstallRes.stdout) as HooksMutationJson;
    assert.equal(
      uninstallJson.changes.find((c) => c.target === "agents")?.action,
      "delete",
    );

    unlinkSync(join(repoDir, "luregate.config.json"));
    unlinkSync(join(repoDir, ".github/workflows/luregate.yml"));
    unlinkSync(join(repoDir, "supabase/tests/rls_documents.sql"));

    assertSameTree(snapshotTree(repoDir, { excludeGitDir: true }), initialFiles, "nextjs-supabase fully restored");
    assert.equal(runGit(["status", "--porcelain"], repoDir, env).stdout, "");
  });

  test("uninitialized checkout fails closed (exit 2) without writing files or waiting on stdin", (t) => {
    const offline = createOfflineEnvironment();
    const checkout = createFreshFixtureCheckout("fastapi-postgres", offline.env);
    t.after(() => {
      checkout.cleanup();
      offline.cleanup();
    });

    const { repoDir } = checkout;
    const { env } = offline;
    const before = snapshotTree(repoDir, { excludeGitDir: true });

    const validateMissing = runCliClosedStdin(["config", "validate", "--json"], repoDir, env);
    assert.equal(validateMissing.status, 2);
    assert.equal(validateMissing.stderr, "");
    const validateJson = JSON.parse(validateMissing.stdout) as ContractConfigValidationJson;
    assertContractHeader(validateJson, { command: "config validate", outcome: "error", exitCode: 2 });
    assert.equal(validateJson.valid, false);
    assert.equal(validateJson.fileMissing, true);
    assert.equal(validateJson.schemaVersion, undefined);
    assert.equal(validateJson.diagnostics[0]?.code, "CFG_FILE_NOT_FOUND");
    assert.equal(validateJson.diagnostics[0]?.kind, "error");
    assert.equal(validateJson.diagnostics[0]?.file, "luregate.config.json");
    assert.ok(validateJson.diagnostics[0]?.remediation);

    const checkMissing = runCliClosedStdin(["check", "--json"], repoDir, env);
    assert.equal(checkMissing.status, 2);
    assert.equal(checkMissing.stderr, "");
    const checkJson = JSON.parse(checkMissing.stdout) as ContractCheckJson;
    assertContractHeader(checkJson, { command: "check", outcome: "incomplete", exitCode: 2 });
    assert.equal(checkJson.overallStatus, "incomplete");
    assert.ok(checkJson.findings.some((f) => f.ruleId === "CFG-01" && f.status === "incomplete"));
    assert.equal(checkJson.diagnostics[0]?.code, "CFG-01");
    assert.equal(checkJson.diagnostics[0]?.kind, "incomplete");
    assert.equal(checkJson.diagnostics[0]?.file, "luregate.config.json");
    assert.ok(checkJson.diagnostics[0]?.remediation);

    const doctorMissing = runCliClosedStdin(["doctor"], repoDir, env);
    assert.equal(doctorMissing.status, 2);

    assertSameTree(snapshotTree(repoDir, { excludeGitDir: true }), before, "uninitialized checkout unchanged");
  });

  test("workflow coverage matrix reaches 100% across all five reference fixtures and ten steps", (t) => {
    let passedCells = 0;
    const totalCells = EXPECTATIONS.fixtures.length * WORKFLOW_STEPS.length;
    const stepTotals = new Map<WorkflowStep, number>();
    for (const step of WORKFLOW_STEPS) {
      stepTotals.set(step, 0);
    }

    for (const fixture of EXPECTATIONS.fixtures) {
      const fixtureSteps = coverage.get(fixture.id);
      assert.ok(fixtureSteps, `Missing coverage entry for fixture "${fixture.id}"`);
      let fixturePassed = 0;
      for (const step of WORKFLOW_STEPS) {
        assert.equal(
          fixtureSteps[step],
          true,
          `Workflow coverage incomplete: fixture="${fixture.id}" step="${step}" did not pass`,
        );
        fixturePassed += 1;
        passedCells += 1;
        stepTotals.set(step, (stepTotals.get(step) ?? 0) + 1);
      }
      t.diagnostic(
        `coverage fixture=${fixture.id} steps=${fixturePassed}/${WORKFLOW_STEPS.length}`,
      );
    }

    t.diagnostic(
      `coverage total=${passedCells}/${totalCells} (${Math.round((passedCells / totalCells) * 100)}%) steps=${WORKFLOW_STEPS.map((s) => `${s}:${stepTotals.get(s)}/${EXPECTATIONS.fixtures.length}`).join(", ")}`,
    );
    assert.equal(passedCells, totalCells);
    assertSameTree(snapshotTree(FIXTURES_DIR), fixturesBefore, "original fixtures/ directory");
  });
});
