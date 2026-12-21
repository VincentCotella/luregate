import assert from "node:assert/strict";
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
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");

const WORKFLOW_PATH = join(__dirname, "access-review.yml");
const README_PATH = join(__dirname, "README.md");
const CI_WORKFLOW_PATH = resolve(REPO_ROOT, ".github/workflows/ci.yml");

const WORKFLOW = readFileSync(WORKFLOW_PATH, "utf8");
const README = readFileSync(README_PATH, "utf8");
const CI_WORKFLOW = readFileSync(CI_WORKFLOW_PATH, "utf8");

function extractPinnedUsesFromCi() {
  const uses = [...CI_WORKFLOW.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  const map = new Map();
  for (const spec of uses) {
    const match = /^([^@]+)@([0-9a-f]{40})$/.exec(spec);
    assert.ok(match, `Expected 40-hex pinned action in ci.yml: ${spec}`);
    map.set(match[1], match[2]);
  }
  return map;
}

function extractWorkflowBlockScalars(yamlText) {
  const lines = yamlText.split(/\r?\n/);
  const blocks = [];
  let currentStepName = null;

  for (let i = 0; i < lines.length; i += 1) {
    const stepMatch = lines[i].match(/^\s*-\s*name:\s*(.+?)\s*$/);
    if (stepMatch) {
      currentStepName = stepMatch[1];
    }
    if (!/^\s*run:\s*\|\s*$/.test(lines[i])) continue;
    const baseIndent = lines[i].match(/^(\s*)/)[1].length;
    const body = [];
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j];
      if (line.trim() === "") {
        body.push("");
        continue;
      }
      const indent = line.match(/^(\s*)/)[1].length;
      if (indent <= baseIndent) break;
      body.push(line);
    }
    const nonEmpty = body.filter((l) => l.trim() !== "");
    if (nonEmpty.length === 0) continue;
    const contentIndent = Math.min(...nonEmpty.map((l) => l.match(/^(\s*)/)[1].length));
    const script = body
      .map((l) => (l.length >= contentIndent ? l.slice(contentIndent) : ""))
      .join("\n");
    blocks.push({ line: i + 1, stepName: currentStepName, script });
  }
  return blocks;
}

function extractRunStepScript(stepName) {
  const block = extractWorkflowBlockScalars(WORKFLOW).find((b) => b.stepName === stepName);
  assert.ok(block, `Expected multi-line run block for step '${stepName}'.`);
  return block.script;
}

function runGit(cwd, args, env = {}) {
  const res = spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Test Author",
      GIT_AUTHOR_EMAIL: "test@example.com",
      GIT_COMMITTER_NAME: "Test Committer",
      GIT_COMMITTER_EMAIL: "test@example.com",
      ...env,
    },
  });
  assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout.trim();
}

function createFakeExecutable(dir, name, body = "#!/usr/bin/env bash\nexit 0\n") {
  const file = join(dir, name);
  writeFileSync(file, body, "utf8");
  chmodSync(file, 0o755);
  return file;
}

test("access-review kit ships expected files", () => {
  assert.ok(existsSync(WORKFLOW_PATH), "Expected kits/access-review/access-review.yml");
  assert.ok(existsSync(README_PATH), "Expected kits/access-review/README.md");
  assert.ok(existsSync(join(__dirname, "access-review-kit.test.mjs")));
});

test("workflow triggers on pull_request only with read-only permissions and zero secrets", () => {
  // Event trigger checks: no pull_request_target, workflow_run, or comment triggers
  assert.match(WORKFLOW, /^on:\s*\n  pull_request:\s*$/m);
  const uncommented = WORKFLOW.split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith("#"))
    .join("\n");
  assert.doesNotMatch(uncommented, /\bpull_request_target\b/);
  assert.doesNotMatch(uncommented, /\bworkflow_run\b/);
  assert.doesNotMatch(uncommented, /\bissue_comment\b/);

  // Minimal permissions: workflow-level deny-all, job-level contents: read only
  assert.match(WORKFLOW, /^permissions:\s*\{\}\s*$/m);
  assert.match(WORKFLOW, /^    permissions:\s*\n      contents: read\s*$/m);
  assert.doesNotMatch(
    uncommented,
    /contents:\s*write|pull-requests:\s*write|packages:\s*write|id-token:\s*write|write-all/,
  );

  // No secrets, no github.token, no continue-on-error
  assert.doesNotMatch(uncommented, /secrets\./i);
  assert.doesNotMatch(uncommented, /github\.token/i);
  assert.doesNotMatch(uncommented, /continue-on-error:\s*true/);
});

test("workflow pins only the exact 40-hex action SHAs used in .github/workflows/ci.yml", () => {
  const ciPins = extractPinnedUsesFromCi();
  const checkoutSha = ciPins.get("actions/checkout");
  const setupNodeSha = ciPins.get("actions/setup-node");
  assert.ok(checkoutSha, "Expected actions/checkout SHA in ci.yml");
  assert.ok(setupNodeSha, "Expected actions/setup-node SHA in ci.yml");

  const usesSpecs = [...WORKFLOW.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  assert.deepEqual(usesSpecs, [
    `actions/checkout@${checkoutSha}`,
    `actions/setup-node@${setupNodeSha}`,
  ]);

  // Checkout must target trusted base SHA with full history and no persisted credentials
  assert.match(WORKFLOW, /ref:\s*\$\{\{\s*github\.event\.pull_request\.base\.sha\s*\}\}/);
  assert.match(WORKFLOW, /fetch-depth:\s*0\b/);
  assert.match(WORKFLOW, /persist-credentials:\s*false\b/);
  assert.doesNotMatch(WORKFLOW, /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.sha\s*\}\}/);
  assert.doesNotMatch(WORKFLOW, /github\.head_ref/);

  // Setup Node must pin version and disable package-manager cache
  assert.match(WORKFLOW, /node-version:\s*"22\.24\.0"/);
  assert.match(WORKFLOW, /package-manager-cache:\s*false\b/);
});

test("workflow shell blocks are valid bash, avoid unsafe interpolation, and never check out PR code", () => {
  const blocks = extractWorkflowBlockScalars(WORKFLOW);
  assert.equal(blocks.length, 3, "Expected three multi-line run blocks.");

  for (const block of blocks) {
    assert.doesNotMatch(
      block.script,
      /\$\{\{/,
      `Unsafe GitHub expression interpolation inside run block '${block.stepName}'`,
    );
    assert.doesNotMatch(
      block.script,
      /\bgit\s+(checkout|switch|merge|pull|rebase|cherry-pick|apply|reset|restore)\b/,
      `Forbidden git command in run block '${block.stepName}'`,
    );
    assert.doesNotMatch(
      block.script,
      /\bgit\s+fetch\b.*--depth\b/,
      `Shallow git fetch must not be used in run block '${block.stepName}'`,
    );

    const check = spawnSync("bash", ["-n"], { input: `${block.script}\n`, encoding: "utf8" });
    assert.equal(check.status, 0, `bash -n failed in '${block.stepName}': ${check.stderr}`);
  }

  // Also check single-line install/build step runs strictly after head-object verification
  const headIdx = WORKFLOW.indexOf("Ensure PR head commit object is available (no checkout)");
  const pgIdx = WORKFLOW.indexOf("Locate local PostgreSQL binaries");
  const buildIdx = WORKFLOW.indexOf("run: npm ci --ignore-scripts && npm run build");
  const compareIdx = WORKFLOW.indexOf(
    'node packages/cli/dist/bin.js compare --demo invoices --base "$BASE_SHA" --head "$HEAD_SHA" --markdown >> "$GITHUB_STEP_SUMMARY"',
  );

  assert.ok(headIdx > 0, "Expected head-object step.");
  assert.ok(pgIdx > headIdx, "Expected PostgreSQL discovery step after head-object step.");
  assert.ok(buildIdx > headIdx, "Expected base-only npm ci --ignore-scripts && npm run build.");
  assert.ok(compareIdx > buildIdx, "Expected compare step after build step.");
  assert.ok(compareIdx > pgIdx, "Expected compare step after PostgreSQL discovery step.");

  // Check env bindings avoid head_ref and pass metadata cleanly
  assert.match(WORKFLOW, /BASE_SHA:\s*\$\{\{\s*github\.event\.pull_request\.base\.sha\s*\}\}/);
  assert.match(WORKFLOW, /HEAD_SHA:\s*\$\{\{\s*github\.event\.pull_request\.head\.sha\s*\}\}/);
  assert.match(WORKFLOW, /PR_NUMBER:\s*\$\{\{\s*github\.event\.pull_request\.number\s*\}\}/);
  assert.match(WORKFLOW, /STATUS=\$\?/);
  assert.match(WORKFLOW, /exit "\$STATUS"/);
});

test("head-object step fetches PR head without checkout and fails closed on bad inputs or missing commits", (t) => {
  const root = mkdtempSync(join(tmpdir(), "lg-access-review-git-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const script = extractRunStepScript("Ensure PR head commit object is available (no checkout)");
  const remoteDir = join(root, "remote.git");
  const seedDir = join(root, "seed");
  const workDir = join(root, "work");
  const summaryFile = join(root, "summary.md");

  runGit(root, ["init", "--bare", remoteDir]);
  runGit(root, ["init", "-b", "main", seedDir]);
  mkdirSync(join(seedDir, "examples/demo-invoices"), { recursive: true });
  writeFileSync(join(seedDir, "examples/demo-invoices/revision.json"), '{"scenario":"correct"}\n');
  runGit(seedDir, ["add", "."]);
  runGit(seedDir, ["commit", "-m", "base commit"]);
  const baseSha = runGit(seedDir, ["rev-parse", "HEAD"]);
  runGit(seedDir, ["remote", "add", "origin", remoteDir]);
  runGit(seedDir, ["push", "origin", "main"]);

  // Create a PR head commit only reachable via refs/pull/42/head on the remote
  runGit(seedDir, ["checkout", "-b", "pr-branch"]);
  writeFileSync(join(seedDir, "examples/demo-invoices/revision.json"), '{"scenario":"api-leak"}\n');
  runGit(seedDir, ["add", "."]);
  runGit(seedDir, ["commit", "-m", "pr head commit"]);
  const headSha = runGit(seedDir, ["rev-parse", "HEAD"]);
  runGit(seedDir, ["push", "origin", "HEAD:refs/pull/42/head"]);

  // Clone only the base branch over upload-pack (--no-local) so headSha is absent locally
  runGit(root, ["clone", "--no-local", "--branch", "main", "--single-branch", remoteDir, workDir]);

  // Ensure headSha is indeed missing initially
  const missingBefore = spawnSync("git", ["cat-file", "-e", `${headSha}^{commit}`], { cwd: workDir });
  assert.notEqual(missingBefore.status, 0);

  // 1. Valid fetch succeeds without checking out PR head or making repo shallow
  const okRes = spawnSync("bash", ["-c", script], {
    cwd: workDir,
    encoding: "utf8",
    env: {
      ...process.env,
      BASE_SHA: baseSha,
      HEAD_SHA: headSha,
      PR_NUMBER: "42",
      GITHUB_STEP_SUMMARY: summaryFile,
    },
  });
  assert.equal(okRes.status, 0, okRes.stderr);
  assert.equal(runGit(workDir, ["rev-parse", "HEAD"]), baseSha, "HEAD must stay on trusted base commit.");
  assert.equal(
    readFileSync(join(workDir, "examples/demo-invoices/revision.json"), "utf8"),
    '{"scenario":"correct"}\n',
    "Working tree must never be overwritten with PR head content.",
  );
  assert.equal(
    runGit(workDir, ["rev-parse", "--is-shallow-repository"]),
    "false",
    "Fetching PR head must not turn repository shallow.",
  );
  const presentAfter = spawnSync("git", ["cat-file", "-e", `${headSha}^{commit}`], { cwd: workDir });
  assert.equal(presentAfter.status, 0, "PR head commit object must be available after fetch.");

  // 2. Invalid HEAD_SHA fails incomplete (exit 2)
  const badShaSummary = join(root, "bad-sha.md");
  const badShaRes = spawnSync("bash", ["-c", script], {
    cwd: workDir,
    encoding: "utf8",
    env: {
      ...process.env,
      BASE_SHA: baseSha,
      HEAD_SHA: "not-a-sha",
      PR_NUMBER: "42",
      GITHUB_STEP_SUMMARY: badShaSummary,
    },
  });
  assert.equal(badShaRes.status, 2);
  assert.match(readFileSync(badShaSummary, "utf8"), /Incomplete access review/);

  // 3. Invalid PR_NUMBER fails incomplete (exit 2)
  const badPrSummary = join(root, "bad-pr.md");
  const badPrRes = spawnSync("bash", ["-c", script], {
    cwd: workDir,
    encoding: "utf8",
    env: {
      ...process.env,
      BASE_SHA: baseSha,
      HEAD_SHA: headSha,
      PR_NUMBER: "42;echo pwned",
      GITHUB_STEP_SUMMARY: badPrSummary,
    },
  });
  assert.equal(badPrRes.status, 2);
  assert.match(readFileSync(badPrSummary, "utf8"), /Invalid or missing pull request number/);

  // 4. Unreachable HEAD_SHA fails incomplete (exit 2)
  const missingHeadSha = "f".repeat(40);
  const missingSummary = join(root, "missing-head.md");
  const missingRes = spawnSync("bash", ["-c", script], {
    cwd: workDir,
    encoding: "utf8",
    env: {
      ...process.env,
      BASE_SHA: baseSha,
      HEAD_SHA: missingHeadSha,
      PR_NUMBER: "99",
      GITHUB_STEP_SUMMARY: missingSummary,
    },
  });
  assert.equal(missingRes.status, 2);
  assert.match(readFileSync(missingSummary, "utf8"), /PR head commit object/);

  // 5. Mismatched working-tree HEAD fails incomplete (exit 2)
  const mismatchSummary = join(root, "mismatch.md");
  const mismatchRes = spawnSync("bash", ["-c", script], {
    cwd: workDir,
    encoding: "utf8",
    env: {
      ...process.env,
      BASE_SHA: headSha,
      HEAD_SHA: headSha,
      PR_NUMBER: "42",
      GITHUB_STEP_SUMMARY: mismatchSummary,
    },
  });
  assert.equal(mismatchRes.status, 2);
  assert.match(readFileSync(mismatchSummary, "utf8"), /does not match trusted base SHA/);
});

test("PostgreSQL locator step exports PG_BIN_DIR when complete and exits 2 when missing", (t) => {
  const root = mkdtempSync(join(tmpdir(), "lg-access-review-pg-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const script = extractRunStepScript("Locate local PostgreSQL binaries");
  const validBin = join(root, "pg-bin");
  const emptyBin = join(root, "empty-bin");
  mkdirSync(validBin, { recursive: true });
  mkdirSync(emptyBin, { recursive: true });
  createFakeExecutable(validBin, "initdb");
  createFakeExecutable(validBin, "pg_ctl");
  createFakeExecutable(validBin, "psql");

  const githubEnv = join(root, "github.env");
  const summaryFile = join(root, "summary.md");

  const okRes = spawnSync("bash", ["-c", script], {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      PG_BIN_DIR: validBin,
      GITHUB_ENV: githubEnv,
      GITHUB_STEP_SUMMARY: summaryFile,
    },
  });
  assert.equal(okRes.status, 0, okRes.stderr);
  assert.equal(readFileSync(githubEnv, "utf8").trim(), `PG_BIN_DIR=${validBin}`);

  const missEnv = join(root, "missing.env");
  const missSummary = join(root, "missing-summary.md");
  const missRes = spawnSync("bash", ["-c", script], {
    cwd: root,
    encoding: "utf8",
    env: {
      ...process.env,
      PG_BIN_DIR: emptyBin,
      GITHUB_ENV: missEnv,
      GITHUB_STEP_SUMMARY: missSummary,
    },
  });
  assert.equal(missRes.status, 2);
  assert.match(readFileSync(missSummary, "utf8"), /initdb, pg_ctl, psql/);
});

test("compare step preserves exit codes 0, 1, and 2 and appends markdown to GITHUB_STEP_SUMMARY", (t) => {
  const root = mkdtempSync(join(tmpdir(), "lg-access-review-cmp-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));

  const script = extractRunStepScript(
    "Compare demo invoices revisions (exit 0 pass / 1 findings / 2 incomplete)",
  );
  const stubDir = join(root, "stub-bin");
  mkdirSync(stubDir, { recursive: true });
  createFakeExecutable(
    stubDir,
    "node",
    [
      "#!/usr/bin/env bash",
      'echo "### Mock compare output (exit=${STUB_EXIT})"',
      'echo "args: $*"',
      'exit "${STUB_EXIT}"',
    ].join("\n"),
  );

  const baseSha = "a".repeat(40);
  const headSha = "b".repeat(40);

  for (const code of [0, 1, 2]) {
    const summaryFile = join(root, `summary-${code}.md`);
    const res = spawnSync("bash", ["-c", script], {
      cwd: root,
      encoding: "utf8",
      env: {
        PATH: `${stubDir}:${process.env.PATH ?? ""}`,
        BASE_SHA: baseSha,
        HEAD_SHA: headSha,
        STUB_EXIT: String(code),
        GITHUB_STEP_SUMMARY: summaryFile,
      },
    });
    assert.equal(res.status, code, `Expected exit code ${code}, got ${res.status}: ${res.stderr}`);
    const summary = readFileSync(summaryFile, "utf8");
    assert.match(summary, new RegExp(`Mock compare output \\(exit=${code}\\)`));
    assert.match(
      summary,
      new RegExp(`packages/cli/dist/bin\\.js compare --demo invoices --base ${baseSha} --head ${headSha} --markdown`),
    );
  }
});

test("English README documents scope, predefined variants, base rule, limits, and valid relative links", () => {
  assert.match(README, /examples\/demo-invoices\/revision\.json/);
  assert.match(README, /examples\/demo-invoices\/access-rule\.json/);
  for (const scenario of [
    "correct",
    "api-leak",
    "database-leak",
    "missing-owner",
    "unexpected-field",
    "deny-all",
  ]) {
    assert.match(README, new RegExp(`\`${scenario}\``), `README must list scenario '${scenario}'.`);
  }
  assert.match(README, /authoritative|base commit/i);
  assert.match(README, /incomplete/i);
  assert.match(README, /fork/i);
  assert.match(README, /private repositor/i);
  assert.match(README, /shallow/i);
  assert.match(README, /PG_BIN_DIR/);
  assert.match(README, /pull_request_target/);
  assert.match(README, /access-comparison\.md/);
  assert.match(README, /GITHUB_STEP_SUMMARY/);
  assert.match(README, /Gained \/ Lost rows/);
  assert.match(README, /Fields \/ Violations/);
  assert.match(README, /Proposed rule change — explicit review required/);
  assert.match(README, /Replay/);

  // Verify every relative markdown link points to an existing file
  const links = [...README.matchAll(/\[[^\]]+\]\((?!https?:\/\/|#)([^)#]+)(?:#[^)]+)?\)/g)].map(
    (m) => m[1],
  );
  assert.ok(links.length > 0, "Expected relative markdown links in README.md.");
  for (const rel of links) {
    const target = resolve(__dirname, rel);
    assert.ok(existsSync(target), `Broken relative link in README.md: ${rel} -> ${target}`);
  }
});
