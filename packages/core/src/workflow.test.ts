import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import {
  applyInitPlan,
  buildPrWorkflowYaml,
  CHECKOUT_SHA,
  PINNED_CLI_VERSION,
  PINNED_GITLAB_NODE_IMAGE,
  PINNED_NODE_VERSION,
  PINNED_RUNNER_IMAGE,
  planInit,
  SETUP_NODE_SHA,
} from "./init.js";
import {
  buildBitbucketPipelinesYaml,
  buildGithubPrWorkflowYaml,
  buildGithubStagingWorkflowYaml,
  buildGitlabCiYaml,
  DISTRIBUTED_CI_KIT_PATHS,
  renderDistributedCiKits,
} from "./workflows.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const GITHUB_PR_KIT_PATH = resolve(REPO_ROOT, DISTRIBUTED_CI_KIT_PATHS.githubPr);
const GITHUB_STAGING_KIT_PATH = resolve(REPO_ROOT, DISTRIBUTED_CI_KIT_PATHS.githubStaging);
const GITLAB_KIT_PATH = resolve(REPO_ROOT, DISTRIBUTED_CI_KIT_PATHS.gitlabCi);
const BITBUCKET_KIT_PATH = resolve(REPO_ROOT, DISTRIBUTED_CI_KIT_PATHS.bitbucketPipelines);
const GENERATOR_SCRIPT_PATH = resolve(REPO_ROOT, "scripts/generate-workflows.mjs");
const CLI_PACKAGE_JSON_PATH = resolve(REPO_ROOT, "packages/cli/package.json");

function readCliPackageVersion(): string {
  const pkg = JSON.parse(readFileSync(CLI_PACKAGE_JSON_PATH, "utf8")) as { version: string };
  return pkg.version;
}

/**
 * Extracts the indented multiline `run: |` script for a named GitHub Actions step.
 */
function extractGithubStepRun(yaml: string, stepNamePattern: RegExp): string {
  const lines = yaml.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const nameMatch = lines[i]!.match(/^(\s*)-\s+name:\s*(.+)$/);
    if (!nameMatch || !stepNamePattern.test(nameMatch[2]!)) continue;

    for (let j = i + 1; j < lines.length; j += 1) {
      if (/^\s*-\s+name:/.test(lines[j]!)) break;
      const runMatch = lines[j]!.match(/^(\s*)run:\s*\|\s*$/);
      if (!runMatch) continue;

      const runIndent = runMatch[1]!.length;
      const scriptLines: string[] = [];
      let blockIndent: number | undefined;
      for (let k = j + 1; k < lines.length; k += 1) {
        const line = lines[k]!;
        if (line.trim() === "") {
          scriptLines.push("");
          continue;
        }
        const leadingSpaces = line.match(/^(\s*)/)![1]!.length;
        if (leadingSpaces <= runIndent) break;
        if (blockIndent === undefined) blockIndent = leadingSpaces;
        scriptLines.push(line.slice(blockIndent));
      }
      return scriptLines.join("\n").trimEnd() + "\n";
    }
  }
  throw new Error(`Could not find run block for step matching ${stepNamePattern}`);
}

/**
 * Extracts a YAML anchored block scalar (`- &<anchorName> |`) used for POSIX shell helpers.
 */
function extractAnchoredCliHelper(yaml: string, anchorName: string): string {
  const escapedAnchor = anchorName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const anchorRe = new RegExp(`^(\\s*)-\\s+&${escapedAnchor}\\s*\\|\\s*$`);
  const lines = yaml.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const anchorMatch = lines[i]!.match(anchorRe);
    if (!anchorMatch) continue;
    const baseIndent = anchorMatch[1]!.length;
    const scriptLines: string[] = [];
    let blockIndent: number | undefined;
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j]!;
      if (line.trim() === "") {
        scriptLines.push("");
        continue;
      }
      const leadingSpaces = line.match(/^(\s*)/)![1]!.length;
      if (leadingSpaces <= baseIndent) break;
      if (blockIndent === undefined) blockIndent = leadingSpaces;
      scriptLines.push(line.slice(blockIndent));
    }
    return scriptLines.join("\n").trimEnd() + "\n";
  }
  throw new Error(`Could not find &${anchorName} block in CI template`);
}

function git(cwd: string, args: string[]): string {
  const res = spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Luregate Test",
      GIT_AUTHOR_EMAIL: "test@luregate.local",
      GIT_COMMITTER_NAME: "Luregate Test",
      GIT_COMMITTER_EMAIL: "test@luregate.local",
    },
  });
  if (res.status !== 0) {
    throw new Error(`git ${args.join(" ")} failed (${res.status}): ${res.stderr}`);
  }
  return res.stdout.trim();
}

function buildCleanPathWithoutLuregate(): string {
  const nodeDir = dirname(process.execPath);
  const dirs = [nodeDir, "/usr/bin", "/bin"];
  return [...new Set(dirs)].join(":");
}

test("installed workflow and GitHub Actions kits pin dependencies, CLI version, and least-privilege permissions", () => {
  const cliVersion = readCliPackageVersion();
  assert.equal(PINNED_CLI_VERSION, cliVersion);

  const tmp = mkdtempSync(join(tmpdir(), "luregate-wf-install-"));
  try {
    applyInitPlan(planInit({ targetDir: tmp }));
    const installedWorkflow = readFileSync(join(tmp, ".github/workflows/luregate.yml"), "utf8");
    assert.equal(installedWorkflow, buildPrWorkflowYaml());

    const prKit = readFileSync(GITHUB_PR_KIT_PATH, "utf8");
    const stagingKit = readFileSync(GITHUB_STAGING_KIT_PATH, "utf8");

    const githubWorkflows = [
      { label: "installed .github/workflows/luregate.yml", yaml: installedWorkflow, isPr: true },
      { label: "kits/github-actions/luregate-pr.yml", yaml: prKit, isPr: true },
      { label: "kits/github-actions/luregate-staging.yml", yaml: stagingKit, isPr: false },
    ];

    for (const wf of githubWorkflows) {
      // Top-level default-deny permissions and strictly read-only job permissions
      assert.match(wf.yaml, /^permissions:\s*\{\}\s*$/m, `${wf.label}: must set top-level permissions: {}`);
      assert.match(wf.yaml, /^\s{4}permissions:\n\s{6}contents:\s*read$/m, `${wf.label}: job must grant contents: read`);
      assert.doesNotMatch(
        wf.yaml,
        /\b(?:pull-requests|contents|issues|actions|packages|security-events|statuses|checks|deployments):\s*write\b|write-all/,
        `${wf.label}: must not request any write permissions`,
      );

      // Pinned runner, Node.js version, CLI version, and verified action SHAs
      assert.match(wf.yaml, new RegExp(`runs-on:\\s*${PINNED_RUNNER_IMAGE}\\b`), `${wf.label}: must pin runner image`);
      assert.doesNotMatch(wf.yaml, /runs-on:\s*ubuntu-latest\b/, `${wf.label}: must not use floating ubuntu-latest`);
      assert.match(
        wf.yaml,
        new RegExp(`node-version:\\s*"${PINNED_NODE_VERSION.replace(/\./g, "\\.")}"`),
        `${wf.label}: must pin exact Node.js patch version`,
      );
      assert.doesNotMatch(wf.yaml, /node-version:\s*["']?22["']?\s*$/m, `${wf.label}: must not use floating Node 22`);
      assert.match(
        wf.yaml,
        new RegExp(`LUREGATE_CLI_VERSION:\\s*"${cliVersion.replace(/\./g, "\\.")}"`),
        `${wf.label}: must pin LUREGATE_CLI_VERSION to ${cliVersion}`,
      );

      // Never run unpinned npx --yes @luregate/cli
      assert.doesNotMatch(wf.yaml, /^\s*npx\s+--yes\b/m, `${wf.label}: must not run npx --yes`);
      assert.doesNotMatch(wf.yaml, /npx\s+@luregate\/cli\b/, `${wf.label}: must not run unpinned npx @luregate/cli`);

      // Every uses: reference must be pinned to a full 40-char commit SHA
      const usesMatches = [...wf.yaml.matchAll(/^\s*uses:\s*([^\s#]+)/gm)];
      assert.equal(usesMatches.length, 2, `${wf.label}: expected checkout and setup-node actions`);
      for (const m of usesMatches) {
        assert.match(m[1]!, /@[0-9a-f]{40}$/, `${wf.label}: action ${m[1]} must be SHA-pinned`);
      }
      assert.ok(wf.yaml.includes(`actions/checkout@${CHECKOUT_SHA}`), `${wf.label}: expected verified checkout SHA`);
      assert.ok(wf.yaml.includes(`actions/setup-node@${SETUP_NODE_SHA}`), `${wf.label}: expected verified setup-node SHA`);
      assert.match(wf.yaml, /persist-credentials:\s*false/, `${wf.label}: must disable persist-credentials`);

      if (wf.isPr) {
        assert.match(wf.yaml, /fetch-depth:\s*0/, `${wf.label}: PR workflow must set fetch-depth: 0`);
        assert.doesNotMatch(wf.yaml, /git diff[^\n]*\|\|\s*true/, `${wf.label}: must not mask git diff failures`);
      } else {
        assert.match(wf.yaml, /RELEASE_VERSION:\s*\$\{\{\s*inputs\.release_version\s*\}\}/);
        const stagingRun = extractGithubStepRun(wf.yaml, /Run decoy self-test/);
        assert.doesNotMatch(
          stagingRun,
          /\$\{\{\s*inputs\.release_version\s*\}\}/,
          `${wf.label}: must not interpolate inputs.release_version directly inside shell script`,
        );
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("GitLab CI kit pins Node image digest, CLI version, and preserves single check execution", () => {
  const cliVersion = readCliPackageVersion();
  const gitlabYaml = readFileSync(GITLAB_KIT_PATH, "utf8");

  assert.match(
    gitlabYaml,
    new RegExp(`LUREGATE_CLI_VERSION:\\s*"${cliVersion.replace(/\./g, "\\.")}"`),
    "GitLab CI kit must pin LUREGATE_CLI_VERSION",
  );
  assert.doesNotMatch(gitlabYaml, /^\s*-?\s*npx\s+--yes\b/m, "GitLab CI kit must not execute npx --yes");
  assert.doesNotMatch(gitlabYaml, /image:\s*node:22-slim\s*$/m, "GitLab CI kit must not use floating node:22-slim");

  const imageLines = [...gitlabYaml.matchAll(/^\s*image:\s*([^\s#]+)\s*$/gm)];
  assert.ok(imageLines.length >= 2, "Expected pinned images on GitLab CI jobs");
  for (const m of imageLines) {
    assert.equal(m[1], PINNED_GITLAB_NODE_IMAGE, `Expected digest-pinned Node image, got ${m[1]}`);
    assert.match(m[1]!, /@sha256:[0-9a-f]{64}$/);
  }

  const gateMatch = gitlabYaml.match(/luregate_gate:\n([\s\S]*?)(?:\n\S|$)/);
  assert.ok(gateMatch, "Expected luregate_gate job");
  const gateSection = gateMatch[1]!;
  const checkCalls = [...gateSection.matchAll(/run_luregate\s+check\s+([^\n]+)/g)];
  assert.equal(checkCalls.length, 1, "luregate_gate must run check exactly once");
  assert.doesNotMatch(gateSection, /\|\|\s*true\b/, "luregate_gate must not mask failures");
  assert.match(checkCalls[0]![1]!, /--gitlab-sast-out gl-sast-report\.json$/);
  assert.match(gateSection, /reports:\s*\n\s+sast: gl-sast-report\.json/);
  assert.match(gateSection, /when:\s*always/);
  assert.match(gateSection, /-\s*luregate\.sarif/);
  assert.match(gateSection, /-\s*luregate-report\.md/);
});

test("Bitbucket Pipelines kit pins Node image digest, CLI version, single check execution, and preserves exit codes", () => {
  const cliVersion = readCliPackageVersion();
  const bitbucketYaml = readFileSync(BITBUCKET_KIT_PATH, "utf8");

  assert.match(
    bitbucketYaml,
    new RegExp(`LUREGATE_CLI_VERSION="${cliVersion.replace(/\./g, "\\.")}"`),
    "Bitbucket Pipelines kit must pin LUREGATE_CLI_VERSION",
  );
  assert.doesNotMatch(bitbucketYaml, /^\s*-?\s*npx\s+--yes\b/m, "Bitbucket Pipelines kit must not execute npx --yes");
  assert.doesNotMatch(bitbucketYaml, /image:\s*node:22-slim\s*$/m, "Bitbucket Pipelines kit must not use floating node:22-slim");

  const imageLines = [...bitbucketYaml.matchAll(/^\s*image:\s*([^\s#]+)\s*$/gm)];
  assert.ok(imageLines.length >= 3, "Expected pinned images on top-level and both Bitbucket Pipelines steps");
  for (const m of imageLines) {
    assert.equal(m[1], PINNED_GITLAB_NODE_IMAGE, `Expected digest-pinned Node image, got ${m[1]}`);
    assert.match(m[1]!, /@sha256:[0-9a-f]{64}$/);
  }

  const checkCalls = [...bitbucketYaml.matchAll(/run_luregate\s+check\s+([^\n]+)/g)];
  assert.equal(checkCalls.length, 1, "Bitbucket gate step must run check exactly once");
  assert.equal(
    checkCalls[0]![1],
    ". --markdown --sarif-out luregate.sarif --markdown-out luregate-report.md",
    "Bitbucket gate step must export SARIF and Markdown from a single check execution",
  );
  assert.doesNotMatch(bitbucketYaml, /\|\|\s*true\b/, "Bitbucket Pipelines kit must not mask failures with || true");
  assert.doesNotMatch(bitbucketYaml, /\bexit\s+0\b/, "Bitbucket Pipelines kit must not force exit 0");
  assert.match(bitbucketYaml, /artifacts:\s*\n\s*-\s*luregate\.sarif\s*\n\s*-\s*luregate-report\.md/);
  assert.match(bitbucketYaml, /deployment:\s*staging/);
  assert.match(
    bitbucketYaml,
    /run_luregate self-test --url "\$LUREGATE_DECOY_URL" --expect-version "\$BITBUCKET_COMMIT"/,
  );
  assert.doesNotMatch(bitbucketYaml, /--secret\b/, "Bitbucket staging self-test must not pass secrets on the CLI");
});

test("GitHub PR control-diff guard surfaces unavailable comparison commits and flags modified controls", () => {
  const scripts = [
    {
      label: "installed workflow (init.ts)",
      script: extractGithubStepRun(buildPrWorkflowYaml(), /Flag changes to security controls/),
    },
    {
      label: "kits/github-actions/luregate-pr.yml",
      script: extractGithubStepRun(readFileSync(GITHUB_PR_KIT_PATH, "utf8"), /Flag changes to security controls/),
    },
  ];

  const tmp = mkdtempSync(join(tmpdir(), "luregate-wf-diff-"));
  try {
    const originRepo = join(tmp, "origin");
    mkdirSync(originRepo, { recursive: true });
    git(originRepo, ["init", "-b", "main"]);
    writeFileSync(join(originRepo, "luregate.config.json"), '{"schemaVersion":"0.1.0","projectName":"demo"}\n');
    writeFileSync(join(originRepo, "AGENTS.md"), "# Rules\n");
    writeFileSync(join(originRepo, "app.ts"), "export const a = 1;\n");
    git(originRepo, ["add", "."]);
    git(originRepo, ["commit", "-m", "base commit"]);
    const baseSha = git(originRepo, ["rev-parse", "HEAD"]);

    writeFileSync(join(originRepo, "app.ts"), "export const a = 2;\n");
    git(originRepo, ["add", "app.ts"]);
    git(originRepo, ["commit", "-m", "app only change"]);
    const appOnlySha = git(originRepo, ["rev-parse", "HEAD"]);

    writeFileSync(join(originRepo, "luregate.config.json"), '{"schemaVersion":"0.1.0","projectName":"weakened"}\n');
    writeFileSync(join(originRepo, "AGENTS.md"), "# Weakened\n");
    git(originRepo, ["add", "luregate.config.json", "AGENTS.md"]);
    git(originRepo, ["commit", "-m", "modify security controls"]);
    const controlEditSha = git(originRepo, ["rev-parse", "HEAD"]);

    // Shallow clone (--depth 1 --no-local) so baseSha is unavailable in local checkout
    const shallowRepo = join(tmp, "shallow");
    git(tmp, ["clone", "--depth", "1", "--no-local", originRepo, shallowRepo]);

    for (const { label, script } of scripts) {
      // 1. Available commits, no security control changes -> pass with empty summary
      const summaryNoChange = join(tmp, `summary-nochange-${Math.random().toString(16).slice(2)}.md`);
      writeFileSync(summaryNoChange, "");
      const noChangeRes = spawnSync("bash", ["-c", script], {
        cwd: originRepo,
        encoding: "utf8",
        env: {
          ...process.env,
          BASE_SHA: baseSha,
          HEAD_SHA: appOnlySha,
          GITHUB_STEP_SUMMARY: summaryNoChange,
        },
      });
      assert.equal(noChangeRes.status, 0, `${label}: expected exit 0 when no controls changed: ${noChangeRes.stderr}`);
      assert.equal(readFileSync(summaryNoChange, "utf8"), "", `${label}: expected empty summary`);

      // 2. Available commits with control edits -> pass and write review-required summary
      const summaryChanged = join(tmp, `summary-changed-${Math.random().toString(16).slice(2)}.md`);
      writeFileSync(summaryChanged, "");
      const changedRes = spawnSync("bash", ["-c", script], {
        cwd: originRepo,
        encoding: "utf8",
        env: {
          ...process.env,
          BASE_SHA: appOnlySha,
          HEAD_SHA: controlEditSha,
          GITHUB_STEP_SUMMARY: summaryChanged,
        },
      });
      assert.equal(changedRes.status, 0, `${label}: expected exit 0 when flagging modified controls: ${changedRes.stderr}`);
      const changedSummary = readFileSync(summaryChanged, "utf8");
      assert.match(changedSummary, /Review required: security controls were modified/);
      assert.match(changedSummary, /luregate\.config\.json/);
      assert.match(changedSummary, /AGENTS\.md/);

      // 3. Shallow clone where BASE_SHA is missing -> fail with exit 2 and surface missing commit explicitly
      const summaryShallow = join(tmp, `summary-shallow-${Math.random().toString(16).slice(2)}.md`);
      writeFileSync(summaryShallow, "");
      const shallowRes = spawnSync("bash", ["-c", script], {
        cwd: shallowRepo,
        encoding: "utf8",
        env: {
          ...process.env,
          BASE_SHA: baseSha,
          HEAD_SHA: controlEditSha,
          GITHUB_STEP_SUMMARY: summaryShallow,
        },
      });
      assert.equal(shallowRes.status, 2, `${label}: unavailable base commit must fail with exit 2`);
      assert.match(shallowRes.stdout, /::error title=Luregate comparison commits unavailable::/);
      assert.match(shallowRes.stderr, new RegExp(`base \\(${baseSha}\\)`));
      const shallowSummary = readFileSync(summaryShallow, "utf8");
      assert.match(shallowSummary, /Incomplete check: comparison commits unavailable/);
      assert.match(shallowSummary, new RegExp(baseSha));

      // 4. Missing HEAD_SHA and unset BASE_SHA -> fail with exit 2 and report both
      const summaryMissingBoth = join(tmp, `summary-both-${Math.random().toString(16).slice(2)}.md`);
      writeFileSync(summaryMissingBoth, "");
      const bogusSha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
      const missingBothRes = spawnSync("bash", ["-c", script], {
        cwd: originRepo,
        encoding: "utf8",
        env: {
          ...process.env,
          BASE_SHA: "",
          HEAD_SHA: bogusSha,
          GITHUB_STEP_SUMMARY: summaryMissingBoth,
        },
      });
      assert.equal(missingBothRes.status, 2, `${label}: missing SHAs must fail with exit 2`);
      assert.match(missingBothRes.stderr, /base \(unset\)/);
      assert.match(missingBothRes.stderr, new RegExp(`head \\(${bogusSha}\\)`));
      const bothSummary = readFileSync(summaryMissingBoth, "utf8");
      assert.match(bothSummary, /Incomplete check: comparison commits unavailable/);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("GitHub Actions, GitLab CI, and Bitbucket Pipelines scripts enforce pinned CLI version and fail explicitly when CLI is missing or mismatched", () => {
  const cliVersion = readCliPackageVersion();
  const cleanPath = buildCleanPathWithoutLuregate();

  const installedRunScript = extractGithubStepRun(buildPrWorkflowYaml(), /Run Luregate checks/);
  const prKitRunScript = extractGithubStepRun(readFileSync(GITHUB_PR_KIT_PATH, "utf8"), /Run Luregate checks/);
  const stagingRunScript = extractGithubStepRun(readFileSync(GITHUB_STAGING_KIT_PATH, "utf8"), /Run decoy self-test/);
  const gitlabHelper = extractAnchoredCliHelper(readFileSync(GITLAB_KIT_PATH, "utf8"), "luregate_cli_helper");
  const gitlabCheck = buildGitlabCiYaml().match(/- (run_luregate check .+)/)?.[1];
  assert.ok(gitlabCheck);
  const gitlabRunScript = `set -e\n${gitlabHelper}\n${gitlabCheck}\n`;
  const bitbucketHelper = extractAnchoredCliHelper(readFileSync(BITBUCKET_KIT_PATH, "utf8"), "luregate-cli-helper");
  const bitbucketRunScript = `set -e\n${bitbucketHelper}\nrun_luregate check . --markdown --sarif-out luregate.sarif --markdown-out luregate-report.md\n`;

  const targets = [
    { label: "installed workflow", shell: "bash", script: installedRunScript, writesSummary: true, writesOutput: true },
    { label: "kits/github-actions/luregate-pr.yml", shell: "bash", script: prKitRunScript, writesSummary: true, writesOutput: true },
    { label: "kits/github-actions/luregate-staging.yml", shell: "bash", script: stagingRunScript, writesSummary: false, writesOutput: false },
    { label: "kits/gitlab-ci/.gitlab-ci.luregate.yml", shell: "sh", script: gitlabRunScript, writesSummary: false, writesOutput: false },
    { label: "kits/bitbucket-pipelines/bitbucket-pipelines.luregate.yml", shell: "sh", script: bitbucketRunScript, writesSummary: false, writesOutput: false },
  ];

  const tmp = mkdtempSync(join(tmpdir(), "luregate-wf-cli-"));
  try {
    for (const target of targets) {
      const workDir = mkdtempSync(join(tmp, "case-"));
      const summaryFile = join(workDir, "summary.md");
      const outputFile = join(workDir, "output.txt");
      writeFileSync(summaryFile, "");
      writeFileSync(outputFile, "");

      const baseEnv: NodeJS.ProcessEnv = {
        PATH: cleanPath,
        LUREGATE_CLI_VERSION: cliVersion,
        LUREGATE_CLI_BIN: "",
        LUREGATE_DECOY_URL: "https://decoy.staging.example",
        LUREGATE_TEST_SECRET: "test-secret",
        RELEASE_VERSION: "v1.2.3-$(echo should-not-run)",
        GITHUB_STEP_SUMMARY: summaryFile,
        GITHUB_OUTPUT: outputFile,
      };

      // 1. No CLI installed -> exit 2, clear message, never runs unpinned npx
      const missingRes = spawnSync(target.shell, ["-c", target.script], {
        cwd: workDir,
        encoding: "utf8",
        env: baseEnv,
      });
      assert.equal(missingRes.status, 2, `${target.label}: missing CLI must exit 2`);
      assert.match(missingRes.stderr, /not published on public npm yet/);
      assert.match(missingRes.stderr, new RegExp(cliVersion.replace(/\./g, "\\.")));

      // 2. Explicit LUREGATE_CLI_BIN pointing to missing file -> exit 2
      const badBinRes = spawnSync(target.shell, ["-c", target.script], {
        cwd: workDir,
        encoding: "utf8",
        env: { ...baseEnv, LUREGATE_CLI_BIN: join(workDir, "does-not-exist") },
      });
      assert.equal(badBinRes.status, 2, `${target.label}: nonexistent LUREGATE_CLI_BIN must exit 2`);
      assert.match(badBinRes.stderr, /Configured LUREGATE_CLI_BIN not found/);

      // 3. Mismatched version in ./node_modules/@luregate/cli/package.json -> exit 2 without invoking binary
      const binDir = join(workDir, "node_modules/.bin");
      const pkgDir = join(workDir, "node_modules/@luregate/cli");
      mkdirSync(binDir, { recursive: true });
      mkdirSync(pkgDir, { recursive: true });
      const markerFile = join(workDir, "invoked.txt");
      const stubBin = join(binDir, "luregate");
      writeFileSync(
        stubBin,
        `#!/usr/bin/env node
const fs = require("node:fs");
fs.writeFileSync(${JSON.stringify(markerFile)}, JSON.stringify(process.argv.slice(2)));
console.log("## Stub Markdown Report");
process.exit(Number(process.env.STUB_EXIT_CODE ?? "0"));
`,
        "utf8",
      );
      chmodSync(stubBin, 0o755);
      writeFileSync(
        join(pkgDir, "package.json"),
        JSON.stringify({ name: "@luregate/cli", version: "0.9.9" }),
        "utf8",
      );

      const mismatchRes = spawnSync(target.shell, ["-c", target.script], {
        cwd: workDir,
        encoding: "utf8",
        env: baseEnv,
      });
      assert.equal(mismatchRes.status, 2, `${target.label}: mismatched CLI version must exit 2`);
      assert.match(mismatchRes.stderr, /version mismatch/i);
      assert.match(mismatchRes.stderr, /found 0\.9\.9, expected pinned 0\.1\.0/);
      assert.throws(() => readFileSync(markerFile), "Mismatched binary must never be executed");

      // 4. Matching pinned version (0.1.0) -> executes CLI and propagates exit code (1) and outputs safely
      writeFileSync(
        join(pkgDir, "package.json"),
        JSON.stringify({ name: "@luregate/cli", version: cliVersion }),
        "utf8",
      );
      writeFileSync(summaryFile, "");
      writeFileSync(outputFile, "");
      const okRes = spawnSync(target.shell, ["-c", target.script], {
        cwd: workDir,
        encoding: "utf8",
        env: { ...baseEnv, STUB_EXIT_CODE: "1" },
      });
      assert.equal(okRes.status, 1, `${target.label}: must propagate CLI exit code 1 (stderr: ${okRes.stderr})`);

      const receivedArgs = JSON.parse(readFileSync(markerFile, "utf8")) as string[];
      if (target.label.includes("staging")) {
        assert.deepEqual(receivedArgs, [
          "self-test",
          "--url",
          "https://decoy.staging.example",
          "--expect-version",
          "v1.2.3-$(echo should-not-run)",
        ]);
      } else if (target.shell === "sh") {
        assert.deepEqual(receivedArgs, [
          "check",
          ".",
          "--markdown",
          "--sarif-out",
          "luregate.sarif",
          "--markdown-out",
          "luregate-report.md",
          ...(target.label.includes("gitlab") ? ["--gitlab-sast-out", "gl-sast-report.json"] : []),
        ]);
      } else {
        assert.equal(receivedArgs[0], "check");
        assert.equal(receivedArgs[1], ".");
      }
      if (target.writesSummary) {
        assert.match(readFileSync(summaryFile, "utf8"), /Stub Markdown Report/);
      }
      if (target.writesOutput) {
        assert.match(readFileSync(outputFile, "utf8"), /exit_code=1/);
      }

      // 5. Explicit LUREGATE_CLI_BIN pointing to a non-executable .js entrypoint (with spaces in path)
      const spacedRoot = join(workDir, "pinned cli dir");
      const spacedDist = join(spacedRoot, "dist");
      mkdirSync(spacedDist, { recursive: true });
      const spacedEntry = join(spacedDist, "bin.cjs");
      const spacedMarker = join(workDir, "spaced-invoked.txt");
      writeFileSync(
        spacedEntry,
        `const fs = require("node:fs");
fs.writeFileSync(${JSON.stringify(spacedMarker)}, JSON.stringify(process.argv.slice(2)));
console.log("## Spaced Entry Report");
process.exit(0);
`,
        "utf8",
      );
      chmodSync(spacedEntry, 0o644);
      const unverified = spawnSync(target.shell, ["-c", target.script], {
        cwd: workDir,
        encoding: "utf8",
        env: { ...baseEnv, LUREGATE_CLI_BIN: spacedEntry },
      });
      assert.equal(unverified.status, 2, target.label);
      assert.match(unverified.stderr, /Cannot verify Luregate CLI version/);
      assert.equal(existsSync(spacedMarker), false);
      writeFileSync(
        join(spacedRoot, "package.json"),
        JSON.stringify({ name: "@luregate/cli", version: cliVersion }),
        "utf8",
      );

      const spacedOkRes = spawnSync(target.shell, ["-c", target.script], {
        cwd: workDir,
        encoding: "utf8",
        env: { ...baseEnv, LUREGATE_CLI_BIN: spacedEntry },
      });
      assert.equal(spacedOkRes.status, 0, `${target.label}: spaced non-executable LUREGATE_CLI_BIN must run via node: ${spacedOkRes.stderr}`);
      assert.ok(readFileSync(spacedMarker, "utf8").length > 0);

      // 6. Explicit LUREGATE_CLI_BIN pointing to a directory must be rejected with exit 2
      const dirBinRes = spawnSync(target.shell, ["-c", target.script], {
        cwd: workDir,
        encoding: "utf8",
        env: { ...baseEnv, LUREGATE_CLI_BIN: spacedRoot },
      });
      assert.equal(dirBinRes.status, 2, `${target.label}: directory LUREGATE_CLI_BIN must fail with exit 2`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("installed workflow and distributed CI kits stay in exact byte-for-byte parity with shared templates", () => {
  const prWorkflow = buildPrWorkflowYaml();
  assert.equal(prWorkflow, buildGithubPrWorkflowYaml());

  const tmp = mkdtempSync(join(tmpdir(), "luregate-wf-parity-"));
  try {
    applyInitPlan(planInit({ targetDir: tmp }));
    const installedWorkflow = readFileSync(join(tmp, ".github/workflows/luregate.yml"), "utf8");
    const prKit = readFileSync(GITHUB_PR_KIT_PATH, "utf8");
    const stagingKit = readFileSync(GITHUB_STAGING_KIT_PATH, "utf8");
    const gitlabKit = readFileSync(GITLAB_KIT_PATH, "utf8");
    const bitbucketKit = readFileSync(BITBUCKET_KIT_PATH, "utf8");

    assert.equal(installedWorkflow, prWorkflow, "Installed workflow must match buildPrWorkflowYaml()");
    assert.equal(prKit, prWorkflow, "kits/github-actions/luregate-pr.yml must match buildPrWorkflowYaml() verbatim");
    assert.equal(stagingKit, buildGithubStagingWorkflowYaml(), "kits/github-actions/luregate-staging.yml must match shared template");
    assert.equal(gitlabKit, buildGitlabCiYaml(), "kits/gitlab-ci/.gitlab-ci.luregate.yml must match shared template");
    assert.equal(
      bitbucketKit,
      buildBitbucketPipelinesYaml(),
      "kits/bitbucket-pipelines/bitbucket-pipelines.luregate.yml must match shared template",
    );

    const rendered = renderDistributedCiKits();
    assert.equal(rendered.length, 4);
    assert.ok(
      rendered.some((kit) => kit.relativePath === DISTRIBUTED_CI_KIT_PATHS.bitbucketPipelines),
      "renderDistributedCiKits() must include Bitbucket Pipelines kit",
    );
    for (const kit of rendered) {
      const diskPath = resolve(REPO_ROOT, kit.relativePath);
      assert.equal(
        readFileSync(diskPath, "utf8"),
        kit.content,
        `${kit.relativePath} on disk must match renderDistributedCiKits()`,
      );
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("workflow generation script is deterministic, passes --check on repo, and detects drift", () => {
  const repoCheck = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--check"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal(repoCheck.status, 0, `Repo --check failed: ${repoCheck.stderr}`);

  const tmp = mkdtempSync(join(tmpdir(), "luregate-wf-gen-"));
  try {
    const firstGen = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--out-dir", tmp], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.equal(firstGen.status, 0, `First generation failed: ${firstGen.stderr}`);

    const kits = renderDistributedCiKits();
    const firstSnapshot = new Map<string, string>();
    for (const kit of kits) {
      const generatedContent = readFileSync(join(tmp, kit.relativePath), "utf8");
      assert.equal(generatedContent, kit.content, `Generated ${kit.relativePath} must match shared template`);
      firstSnapshot.set(kit.relativePath, generatedContent);
    }

    // Second run must be a no-op with byte-identical results (deterministic)
    const secondGen = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--out-dir", tmp], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.equal(secondGen.status, 0, `Second generation failed: ${secondGen.stderr}`);
    assert.match(secondGen.stdout, /already up to date/);
    for (const kit of kits) {
      assert.equal(readFileSync(join(tmp, kit.relativePath), "utf8"), firstSnapshot.get(kit.relativePath));
    }

    // --check passes on freshly generated directory
    const cleanCheck = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--check", "--out-dir", tmp], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.equal(cleanCheck.status, 0, cleanCheck.stderr);

    // Introducing drift causes --check to fail without mutating the file
    for (const relPath of [
      DISTRIBUTED_CI_KIT_PATHS.githubPr,
      DISTRIBUTED_CI_KIT_PATHS.bitbucketPipelines,
    ]) {
      const targetPath = join(tmp, relPath);
      const driftedContent = `${firstSnapshot.get(relPath)!}# drift\n`;
      writeFileSync(targetPath, driftedContent, "utf8");

      const driftCheck = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--check", "--out-dir", tmp], {
        cwd: REPO_ROOT,
        encoding: "utf8",
      });
      assert.equal(driftCheck.status, 1, `Expected --check to exit 1 on drifted ${relPath}`);
      assert.ok(driftCheck.stderr.includes(relPath), `Expected --check stderr to name ${relPath}`);
      assert.equal(readFileSync(targetPath, "utf8"), driftedContent, "--check must not modify files");

      // Re-running generator restores exact parity
      const restoreGen = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--out-dir", tmp], {
        cwd: REPO_ROOT,
        encoding: "utf8",
      });
      assert.equal(restoreGen.status, 0, restoreGen.stderr);
      assert.equal(readFileSync(targetPath, "utf8"), firstSnapshot.get(relPath));
    }

    // Invalid flags fail cleanly with exit 2
    const invalidFlag = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--unknown"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.equal(invalidFlag.status, 2);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("installed @luregate/core and @luregate/cli generate the shared workflow outside the monorepo without kits/ on disk", () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-outside-repo-"));
  const installedScopeDir = join(tmp, "installed/node_modules/@luregate");
  const coreProjectDir = join(tmp, "user-app-core");
  const cliProjectDir = join(tmp, "user-app-cli");
  try {
    mkdirSync(coreProjectDir, { recursive: true });
    mkdirSync(cliProjectDir, { recursive: true });

    for (const pkgName of ["core", "decoy", "catalog", "cli"] as const) {
      const srcDir = resolve(REPO_ROOT, "packages", pkgName);
      const dstDir = join(installedScopeDir, pkgName);
      mkdirSync(dstDir, { recursive: true });
      cpSync(join(srcDir, "package.json"), join(dstDir, "package.json"));
      cpSync(join(srcDir, "dist"), join(dstDir, "dist"), { recursive: true });
    }

    // 1. Direct @luregate/core import from isolated install
    const coreModuleUrl = pathToFileURL(join(installedScopeDir, "core/dist/index.js")).href;
    const coreRes = spawnSync(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `
          const core = await import(${JSON.stringify(coreModuleUrl)});
          const plan = core.planInit({ targetDir: process.cwd() });
          core.applyInitPlan(plan);
        `,
      ],
      {
        cwd: coreProjectDir,
        encoding: "utf8",
      },
    );
    assert.equal(coreRes.status, 0, `Isolated @luregate/core init failed: ${coreRes.stderr}`);

    const installedByCore = readFileSync(join(coreProjectDir, ".github/workflows/luregate.yml"), "utf8");
    assert.equal(installedByCore, buildPrWorkflowYaml());
    assert.equal(installedByCore, readFileSync(GITHUB_PR_KIT_PATH, "utf8"));

    // 2. Installed @luregate/cli binary running `luregate init --apply` outside the repository
    const isolatedCliBin = join(installedScopeDir, "cli/dist/bin.js");
    const cliRes = spawnSync(process.execPath, [isolatedCliBin, "init", "--apply"], {
      cwd: cliProjectDir,
      encoding: "utf8",
    });
    assert.equal(cliRes.status, 0, `Isolated @luregate/cli init failed: ${cliRes.stderr}`);

    const installedByCli = readFileSync(join(cliProjectDir, ".github/workflows/luregate.yml"), "utf8");
    assert.equal(installedByCli, buildPrWorkflowYaml());
    assert.equal(installedByCli, readFileSync(GITHUB_PR_KIT_PATH, "utf8"));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
