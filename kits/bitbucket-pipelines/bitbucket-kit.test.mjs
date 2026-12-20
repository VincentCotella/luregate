import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildBitbucketPipelinesYaml,
  DISTRIBUTED_CI_KIT_PATHS,
  PINNED_CLI_VERSION,
  PINNED_GITLAB_NODE_IMAGE,
  renderDistributedCiKits,
} from "../../packages/core/dist/workflows.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");
const GITLAB_PATH = resolve(REPO_ROOT, "kits/gitlab-ci/.gitlab-ci.luregate.yml");
const BITBUCKET_PATH = resolve(__dirname, "bitbucket-pipelines.luregate.yml");
const README_PATH = resolve(__dirname, "README.md");
const GENERATOR_SCRIPT_PATH = resolve(REPO_ROOT, "scripts/generate-workflows.mjs");

const gitlabYaml = readFileSync(GITLAB_PATH, "utf8");
const bitbucketYaml = readFileSync(BITBUCKET_PATH, "utf8");
const readme = readFileSync(README_PATH, "utf8");

function extractBlockScalar(yamlText, marker) {
  const lines = yamlText.split(/\r?\n/);
  const startIdx = lines.findIndex((line) => line.includes(marker));
  assert.notEqual(startIdx, -1, `Expected marker "${marker}" in YAML.`);
  const baseIndent = lines[startIdx].match(/^(\s*)/)[1].length;
  const body = [];
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.trim() === "") {
      body.push("");
      continue;
    }
    const indent = line.match(/^(\s*)/)[1].length;
    if (indent <= baseIndent) break;
    body.push(line);
  }
  const nonEmpty = body.filter((l) => l.trim() !== "");
  assert.ok(nonEmpty.length > 0, `Block scalar after "${marker}" is empty.`);
  const contentIndent = Math.min(...nonEmpty.map((l) => l.match(/^(\s*)/)[1].length));
  return body.map((l) => (l.length >= contentIndent ? l.slice(contentIndent) : "")).join("\n");
}

function extractInlineScriptLines(yamlText) {
  return yamlText
    .split(/\r?\n/)
    .filter((line) => /^\s*-\s+run_luregate\b/.test(line))
    .map((line) => line.replace(/^\s*-\s+/, ""));
}

test("Bitbucket kit pins the exact same Node.js image digest as GitLab CI", () => {
  const imageRe = /image:\s*(node:[^\s]+@sha256:[a-f0-9]{64})/g;
  const gitlabImages = [...gitlabYaml.matchAll(imageRe)].map((m) => m[1]);
  const bitbucketImages = [...bitbucketYaml.matchAll(imageRe)].map((m) => m[1]);

  assert.ok(gitlabImages.length > 0, "GitLab kit must declare at least one pinned image.");
  assert.ok(bitbucketImages.length >= 3, "Bitbucket kit must pin top-level and both step images.");

  const uniqueGitlab = new Set(gitlabImages);
  const uniqueBitbucket = new Set(bitbucketImages);
  assert.equal(uniqueGitlab.size, 1, "GitLab kit should use one consistent image digest.");
  assert.deepEqual(uniqueBitbucket, uniqueGitlab);
});

test("Bitbucket kit pins the exact same LUREGATE_CLI_VERSION as GitLab CI", () => {
  const gitlabVersion = gitlabYaml.match(/LUREGATE_CLI_VERSION:\s*"([^"]+)"/)?.[1];
  const bitbucketVersion = bitbucketYaml.match(/LUREGATE_CLI_VERSION="([^"]+)"/)?.[1];

  assert.equal(gitlabVersion, "0.1.0");
  assert.equal(bitbucketVersion, gitlabVersion);
});

test("Bitbucket kit resolves CLI in the same order and verifies package.json version", () => {
  const helper = extractBlockScalar(bitbucketYaml, "&luregate-cli-helper |");
  const gitlabHelper = extractBlockScalar(gitlabYaml, "&luregate_cli_helper |");

  // Resolution order: LUREGATE_CLI_BIN -> ./node_modules/.bin/luregate -> command -v luregate
  for (const [label, script] of [
    ["GitLab", gitlabHelper],
    ["Bitbucket", helper],
  ]) {
    const idxEnv = script.indexOf('if [ -n "${LUREGATE_CLI_BIN:-}" ]');
    const idxLocal = script.indexOf('elif [ -f "./node_modules/.bin/luregate" ]');
    const idxPath = script.indexOf("elif command -v luregate >/dev/null 2>&1");
    assert.ok(idxEnv !== -1, `${label} helper must check LUREGATE_CLI_BIN first.`);
    assert.ok(idxLocal > idxEnv, `${label} helper must check ./node_modules/.bin/luregate second.`);
    assert.ok(idxPath > idxLocal, `${label} helper must check PATH third.`);
    assert.match(script, /pkg\?\.name === "@luregate\/cli"/);
    assert.match(script, /pkg\.version !== expected/);
    assert.match(script, /realpathSync\(binPath\)/);
    assert.match(script, /node_modules\/@luregate\/cli\/package\.json/);
  }
});

test("Bitbucket kit contains no executable unpinned npx downloads", () => {
  const nonCommentNonEcho = bitbucketYaml
    .split(/\r?\n/)
    .filter((line) => {
      const trimmed = line.trim();
      return !trimmed.startsWith("#") && !trimmed.startsWith("echo ");
    })
    .join("\n");

  assert.doesNotMatch(nonCommentNonEcho, /\bnpx\s+--yes\b/);
  assert.doesNotMatch(nonCommentNonEcho, /\bnpx\s+@luregate\/cli\b/);
  assert.match(bitbucketYaml, /npx --yes @luregate\/cli' is disabled/);
});

test("Bitbucket kit runs one check exporting both SARIF and Markdown artifacts and preserves exit codes", () => {
  const checkMatches = bitbucketYaml.match(/\brun_luregate\s+check\b/g) ?? [];
  assert.equal(checkMatches.length, 1, "Must execute luregate check exactly once.");

  assert.match(
    bitbucketYaml,
    /run_luregate check \. --markdown --sarif-out luregate\.sarif --markdown-out luregate-report\.md/,
  );

  // GitLab parity check on command flags
  assert.match(
    gitlabYaml,
    /run_luregate check \. --markdown --sarif-out luregate\.sarif --markdown-out luregate-report\.md/,
  );

  // Declared artifacts match output paths
  assert.match(bitbucketYaml, /artifacts:\s*\n\s*-\s*luregate\.sarif\s*\n\s*-\s*luregate-report\.md/);

  // Never swallow exit codes 1 or 2
  assert.doesNotMatch(bitbucketYaml, /\|\|\s*true\b/);
  assert.doesNotMatch(bitbucketYaml, /exit\s+0\b/);
});

test("Bitbucket staging self-test uses env vars securely with no inline secrets", () => {
  const stagingBlock = extractBlockScalar(bitbucketYaml, 'if [ -z "${LUREGATE_DECOY_URL:-}" ]');
  assert.match(bitbucketYaml, /deployment:\s*staging/);
  assert.match(bitbucketYaml, /custom:\s*\n\s*luregate-staging-self-test:/);
  assert.match(bitbucketYaml, /if \[ -z "\$\{LUREGATE_DECOY_URL:-\}" \] \|\| \[ -z "\$\{LUREGATE_TEST_SECRET:-\}" \]/);
  assert.match(
    bitbucketYaml,
    /run_luregate self-test --url "\$LUREGATE_DECOY_URL" --expect-version "\$BITBUCKET_COMMIT"/,
  );
  // Secret must come from env, never from CLI flags or echoed secret values
  assert.doesNotMatch(bitbucketYaml, /--secret\b/);
  assert.doesNotMatch(bitbucketYaml, /echo.*\$\{?LUREGATE_TEST_SECRET\b/);
  assert.doesNotMatch(stagingBlock, /\$\{?LUREGATE_TEST_SECRET\b/);
  assert.doesNotMatch(bitbucketYaml, /LUREGATE_TEST_SECRET\s*[:=]\s*["'][^"']+["']/);
});

test("Extracted shell scripts pass POSIX sh -n syntax validation", () => {
  const helper = extractBlockScalar(bitbucketYaml, "&luregate-cli-helper |");
  const gateCmds = extractInlineScriptLines(bitbucketYaml);

  // Check helper + inline run_luregate calls together
  const combined = `${helper}\n${gateCmds.join("\n")}\n`;
  const helperCheck = spawnSync("sh", ["-n"], { input: combined, encoding: "utf8" });
  assert.equal(helperCheck.status, 0, `sh -n failed for helper: ${helperCheck.stderr}`);

  // Extract the exact staging multiline script block (after `- *luregate-cli-helper`)
  const lines = bitbucketYaml.split(/\r?\n/);
  const aliasIdx = lines.findIndex((l) => l.includes("*luregate-cli-helper"));
  assert.notEqual(aliasIdx, -1, "Expected *luregate-cli-helper alias in staging step.");
  const blockIdx = lines.findIndex((l, idx) => idx > aliasIdx && l.trim() === "- |");
  assert.notEqual(blockIdx, -1, "Expected staging multiline script block.");
  const baseIndent = lines[blockIdx].match(/^(\s*)/)[1].length;
  const body = [];
  for (let i = blockIdx + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.trim() === "") {
      body.push("");
      continue;
    }
    const indent = line.match(/^(\s*)/)[1].length;
    if (indent <= baseIndent) break;
    body.push(line);
  }
  const nonEmpty = body.filter((l) => l.trim() !== "");
  const contentIndent = Math.min(...nonEmpty.map((l) => l.match(/^(\s*)/)[1].length));
  const stagingScript = body
    .map((l) => (l.length >= contentIndent ? l.slice(contentIndent) : ""))
    .join("\n");

  const stagingCheck = spawnSync("sh", ["-n"], {
    input: `${helper}\n${stagingScript}\n`,
    encoding: "utf8",
  });
  assert.equal(stagingCheck.status, 0, `sh -n failed for staging script: ${stagingCheck.stderr}`);
});

test("Extracted run_luregate helper enforces version pinning and exit code 2", () => {
  const helper = extractBlockScalar(bitbucketYaml, "&luregate-cli-helper |");
  const dir = mkdtempSync(join(tmpdir(), "luregate-bb-kit-"));
  try {
    // 1. Missing binary -> exit 2
    const missing = spawnSync("sh", ["-c", `${helper}\nrun_luregate check`], {
      cwd: dir,
      env: { PATH: "/usr/bin:/bin", HOME: dir, LUREGATE_CLI_BIN: join(dir, "nope") },
      encoding: "utf8",
    });
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /Configured LUREGATE_CLI_BIN not found/);

    // 2. Version mismatch -> exit 2
    const fakePkgDir = join(dir, "pkg");
    const fakeBin = join(fakePkgDir, "bin.js");
    spawnSync("mkdir", ["-p", fakePkgDir]);
    writeFileSync(
      join(fakePkgDir, "package.json"),
      JSON.stringify({ name: "@luregate/cli", version: "9.9.9" }),
    );
    writeFileSync(fakeBin, '#!/usr/bin/env node\nprocess.exit(0);\n');
    chmodSync(fakeBin, 0o755);

    const mismatch = spawnSync("sh", ["-c", `${helper}\nrun_luregate check`], {
      cwd: dir,
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: dir, LUREGATE_CLI_BIN: fakeBin },
      encoding: "utf8",
    });
    assert.equal(mismatch.status, 2);
    assert.match(mismatch.stderr, /version mismatch/i);

    // 3. Exact pinned version 0.1.0 -> preserves wrapped exit code (e.g. 1)
    writeFileSync(
      join(fakePkgDir, "package.json"),
      JSON.stringify({ name: "@luregate/cli", version: "0.1.0" }),
    );
    writeFileSync(fakeBin, '#!/usr/bin/env node\nprocess.exit(1);\n');
    chmodSync(fakeBin, 0o755);

    const match = spawnSync("sh", ["-c", `${helper}\nrun_luregate check`], {
      cwd: dir,
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: dir, LUREGATE_CLI_BIN: fakeBin },
      encoding: "utf8",
    });
    assert.equal(match.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Bitbucket kit matches shared workflow template, pinned constants, and renderDistributedCiKits()", () => {
  assert.equal(
    DISTRIBUTED_CI_KIT_PATHS.bitbucketPipelines,
    "kits/bitbucket-pipelines/bitbucket-pipelines.luregate.yml",
  );
  assert.equal(bitbucketYaml, buildBitbucketPipelinesYaml());

  const rendered = renderDistributedCiKits();
  const entry = rendered.find(
    (kit) => kit.relativePath === DISTRIBUTED_CI_KIT_PATHS.bitbucketPipelines,
  );
  assert.ok(entry, "renderDistributedCiKits() must include Bitbucket Pipelines kit.");
  assert.equal(entry.content, bitbucketYaml);
  assert.ok(bitbucketYaml.includes(`image: ${PINNED_GITLAB_NODE_IMAGE}`));
  assert.ok(bitbucketYaml.includes(`LUREGATE_CLI_VERSION="${PINNED_CLI_VERSION}"`));
});

test("scripts/generate-workflows.mjs --check passes on repo and detects Bitbucket kit drift", () => {
  const repoCheck = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--check"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  assert.equal(repoCheck.status, 0, `Repo --check failed: ${repoCheck.stderr}`);

  const dir = mkdtempSync(join(tmpdir(), "luregate-bb-drift-"));
  try {
    const gen = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--out-dir", dir], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.equal(gen.status, 0, `Generation failed: ${gen.stderr}`);

    const outPath = join(dir, DISTRIBUTED_CI_KIT_PATHS.bitbucketPipelines);
    assert.equal(readFileSync(outPath, "utf8"), bitbucketYaml);

    const drifted = `${bitbucketYaml}# drift\n`;
    writeFileSync(outPath, drifted, "utf8");

    const driftCheck = spawnSync(
      process.execPath,
      [GENERATOR_SCRIPT_PATH, "--check", "--out-dir", dir],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    assert.equal(driftCheck.status, 1, "Expected --check to fail on drifted Bitbucket kit.");
    assert.ok(
      driftCheck.stderr.includes(DISTRIBUTED_CI_KIT_PATHS.bitbucketPipelines),
      `Expected stderr to reference ${DISTRIBUTED_CI_KIT_PATHS.bitbucketPipelines}`,
    );
    assert.equal(readFileSync(outPath, "utf8"), drifted, "--check must not mutate files.");

    const restore = spawnSync(process.execPath, [GENERATOR_SCRIPT_PATH, "--out-dir", dir], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    assert.equal(restore.status, 0, `Restore generation failed: ${restore.stderr}`);
    assert.equal(readFileSync(outPath, "utf8"), bitbucketYaml);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Bitbucket README documents exit codes, security notes, removal, shared generation, and live-test disclaimer", () => {
  assert.match(readme, /not\*\* been tested live in Bitbucket Cloud/i);
  assert.match(readme, /`0`/);
  assert.match(readme, /`1`/);
  assert.match(readme, /`2`/);
  assert.match(readme, /LUREGATE_CLI_BIN/);
  assert.match(readme, /LUREGATE_TEST_SECRET/);
  assert.match(readme, /luregate\.sarif/);
  assert.match(readme, /luregate-report\.md/);
  assert.match(readme, /untrusted/i);
  assert.match(readme, /Clean Removal/);
  assert.match(readme, /packages\/core\/src\/workflows\.ts/);
  assert.match(readme, /npm run generate:workflows/);
  assert.match(readme, /npm run check:workflows/);
});
