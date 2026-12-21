import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { buildWorkflowMatrix, validateBaselineReport, DEFAULT_BUDGETS } from "./benchmark-agent-matrix.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");

const WORKFLOWS_TS = readFileSync(resolve(REPO_ROOT, "packages/core/src/workflows.ts"), "utf8");
const CI_WORKFLOW = readFileSync(resolve(REPO_ROOT, ".github/workflows/ci.yml"), "utf8");
const RELEASE_WORKFLOW = readFileSync(
  resolve(REPO_ROOT, ".github/workflows/luregate-release-images.yml"),
  "utf8",
);
const AGENT_MATRIX_DOCS = readFileSync(resolve(REPO_ROOT, "docs/agent-matrix.md"), "utf8");

function readTsConst(name) {
  const match = WORKFLOWS_TS.match(new RegExp(`export const ${name}\\s*=\\s*"([^"]+)"`));
  assert.ok(match, `Expected constant ${name} in packages/core/src/workflows.ts`);
  return match[1];
}

const CHECKOUT_SHA = readTsConst("CHECKOUT_SHA");
const SETUP_NODE_SHA = readTsConst("SETUP_NODE_SHA");

function extractJobBlock(yamlText, jobName) {
  const lines = yamlText.split(/\r?\n/);
  const start = lines.findIndex((line) => line === `  ${jobName}:`);
  assert.notEqual(start, -1, `Expected job '${jobName}' in workflow.`);
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i += 1) {
    if (/^  [A-Za-z0-9_-]+:\s*$/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join("\n");
}

function extractWorkflowBlockScalars(yamlText) {
  const lines = yamlText.split(/\r?\n/);
  const blocks = [];
  for (let i = 0; i < lines.length; i += 1) {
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
    blocks.push({ line: i + 1, script });
  }
  return blocks;
}

function assertAgentMatrixJob(label, workflowText) {
  const jobBlock = extractJobBlock(workflowText, "agent-matrix");

  // Minimal read-only permissions, no secrets, no continue-on-error
  assert.match(jobBlock, /permissions:\s*\n\s*contents: read\s*\n/, `${label} must set contents: read.`);
  assert.doesNotMatch(
    jobBlock,
    /packages:\s*write|id-token:\s*write|contents:\s*write|write-all/,
    `${label} must not grant write permissions.`,
  );
  assert.doesNotMatch(jobBlock, /secrets\./i, `${label} must not reference secrets.`);
  assert.doesNotMatch(jobBlock, /continue-on-error:\s*true/, `${label} must not ignore failures.`);
  if (workflowText === CI_WORKFLOW) {
    assert.match(jobBlock, /runs-on: ubuntu-26\.04/);
    assert.match(jobBlock, /node-version: "22\.24\.0"/);
    assert.match(jobBlock, /--baseline\s+docs\/agent-matrix-baseline\.json\s/);
  } else {
    assert.doesNotMatch(jobBlock, /--baseline\b/, "The release runner needs its own baseline.");
  }

  // Only already-pinned checkout and setup-node actions are allowed in agent-matrix
  const usesSpecs = [...jobBlock.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  assert.deepEqual(
    usesSpecs,
    [`actions/checkout@${CHECKOUT_SHA}`, `actions/setup-node@${SETUP_NODE_SHA}`],
    `${label} must use only pinned checkout and setup-node SHAs with no added external actions.`,
  );
  assert.match(jobBlock, /persist-credentials:\s*false/, `${label} must disable persisted credentials.`);
  assert.match(jobBlock, /package-manager-cache:\s*false/, `${label} must disable package-manager cache.`);

  // Build, test, and run matrix with closed stdin and exact default budgets
  assert.match(jobBlock, /npm ci --ignore-scripts && npm run build/, `${label} must install and build.`);
  assert.match(
    jobBlock,
    /node --test scripts\/agent-matrix-ci\.test\.mjs/,
    `${label} must run structural tests.`,
  );
  assert.match(jobBlock, /^\s*id:\s*matrix\s*$/m, `${label} matrix step must declare id: matrix.`);

  const blocks = extractWorkflowBlockScalars(jobBlock);
  const matrixBlock = blocks.find((b) => b.script.includes("scripts/benchmark-agent-matrix.mjs"));
  assert.ok(matrixBlock, `${label} must invoke scripts/benchmark-agent-matrix.mjs.`);
  assert.match(matrixBlock.script, /--samples\s+3\b/, `${label} must specify --samples 3.`);
  assert.match(
    matrixBlock.script,
    new RegExp(`--budget-ms\\s+${DEFAULT_BUDGETS.budgetMs}\\b`),
    `${label} must enforce default --budget-ms ${DEFAULT_BUDGETS.budgetMs}.`,
  );
  assert.match(
    matrixBlock.script,
    new RegExp(`--budget-bytes\\s+${DEFAULT_BUDGETS.budgetBytes}\\b`),
    `${label} must enforce default --budget-bytes ${DEFAULT_BUDGETS.budgetBytes}.`,
  );
  assert.match(
    matrixBlock.script,
    /--out\s+"\$RUNNER_TEMP\/agent-matrix-report\.json"/,
    `${label} must write the sanitized report to $RUNNER_TEMP/agent-matrix-report.json.`,
  );
  assert.match(matrixBlock.script, /<\s*\/dev\/null\b/, `${label} must close stdin (< /dev/null).`);

  // Summary step runs even on matrix failure and passes values via env (no shell interpolation)
  assert.match(
    jobBlock,
    /if:\s*always\(\) && \(steps\.matrix\.outcome == 'success' \|\| steps\.matrix\.outcome == 'failure'\)/,
    `${label} summary step must run on both matrix success and failure.`,
  );
  assert.match(jobBlock, /run: node scripts\/agent-matrix-summary\.mjs/);
  assert.match(jobBlock, /REPORT_PATH: .*agent-matrix-report\.json/);
  assert.match(jobBlock, /MATRIX_OUTCOME: .*steps\.matrix\.outcome/);
}

test("CI workflow runs agent-matrix with closed stdin, default budgets, summary, and no added external actions", () => {
  assertAgentMatrixJob("ci.yml agent-matrix", CI_WORKFLOW);

  const ciUses = [...CI_WORKFLOW.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  const allowed = new Set([`actions/checkout@${CHECKOUT_SHA}`, `actions/setup-node@${SETUP_NODE_SHA}`]);
  for (const spec of ciUses) {
    assert.ok(allowed.has(spec), `Unexpected external action in ci.yml: ${spec}`);
  }
  assert.doesNotMatch(CI_WORKFLOW, /secrets\./i, "ci.yml must not reference secrets.");

  for (const block of extractWorkflowBlockScalars(CI_WORKFLOW)) {
    const check = spawnSync("bash", ["-n"], { input: `${block.script}\n`, encoding: "utf8" });
    assert.equal(check.status, 0, `bash -n failed in ci.yml at line ${block.line}: ${check.stderr}`);
  }
});

test("Release workflow gates publish-sign on validate and agent-matrix without altering publishing or SHAs", () => {
  assertAgentMatrixJob("luregate-release-images.yml agent-matrix", RELEASE_WORKFLOW);

  const publishBlock = extractJobBlock(RELEASE_WORKFLOW, "publish-sign");
  assert.match(
    publishBlock,
    /^\s*needs:\s*\[validate,\s*agent-matrix\]\s*$/m,
    "publish-sign must depend on both validate and agent-matrix.",
  );

  // Confirm publish-sign references only the verified 40-hex commit SHAs
  const publishUses = [...publishBlock.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  assert.deepEqual(publishUses, [
    `actions/checkout@${CHECKOUT_SHA}`,
    `actions/setup-node@${SETUP_NODE_SHA}`,
    "docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069",
    "docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550",
    "docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc",
    "anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56",
    "anchore/sbom-action@dfcb83b97731532d72be422cbc51ee64adb6fd56",
    "sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab",
    "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
  ]);
  assert.match(
    RELEASE_WORKFLOW,
    /node-version:\s*"22\.24\.0"/,
    "luregate-release-images.yml agent-matrix must pin Node 22.24.0.",
  );

  for (const block of extractWorkflowBlockScalars(RELEASE_WORKFLOW)) {
    const check = spawnSync("bash", ["-n"], { input: `${block.script}\n`, encoding: "utf8" });
    assert.equal(
      check.status,
      0,
      `bash -n failed in luregate-release-images.yml at line ${block.line}: ${check.stderr}`,
    );
  }
});

test("GitHub Actions summary script renders pass, failure with violations, and missing report cases", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "luregate-agent-matrix-summary-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const runSummary = (summaryFile, reportPath, outcome) =>
    spawnSync(process.execPath, [join(__dirname, "agent-matrix-summary.mjs")], {
      encoding: "utf8",
      env: {
        ...process.env,
        GITHUB_STEP_SUMMARY: summaryFile,
        REPORT_PATH: reportPath,
        MATRIX_OUTCOME: outcome,
      },
    });

  // Case 1: PASS report
  const passReport = join(dir, "pass.json");
  const passSummary = join(dir, "pass.md");
  writeFileSync(
    passReport,
    JSON.stringify({
      ok: true,
      exitCode: 0,
      versions: { cli: "0.1.0", node: "v22.24.0", platform: "linux", arch: "x64" },
      environment: { stdin: "closed", ci: true, noColor: true },
      config: { samples: 3, baselineFile: null },
      coverage: { passedWorkflows: 22, totalWorkflows: 22, coveragePct: 100 },
      budgets: { ok: true, budgetMs: 3000, budgetBytes: 32768, violations: [] },
      baselineComparison: null,
      workflows: [
        {
          id: "init-dry-run",
          ok: true,
          expected: { exitCode: 0 },
          elapsedMs: { median: 120.4, p95: 135.2 },
          outputBytes: { stdout: { max: 1024 }, stderr: { max: 0 } },
          failures: [],
        },
      ],
    }),
    "utf8",
  );
  const passRes = runSummary(passSummary, passReport, "success");
  assert.equal(passRes.status, 0, passRes.stderr);
  const passText = readFileSync(passSummary, "utf8");
  assert.match(passText, /Verdict: \*\*PASS\*\*/);
  assert.match(passText, /stdin=`closed`/);
  assert.match(passText, /p95 <= `3000` ms, output <= `32768` B \(\*\*PASS\*\*\)/);
  assert.match(passText, /Pinned baseline: none \(absolute budgets only\)/);
  assert.match(passText, /`init-dry-run` \| PASS \| `0` \| 120\.4 \| 135\.2 \| 1024 \| 0/);

  // Case 2: FAIL report with budget violation and multiline/pipe failure message
  const failReport = join(dir, "fail.json");
  const failSummary = join(dir, "fail.md");
  writeFileSync(
    failReport,
    JSON.stringify({
      ok: false,
      exitCode: 1,
      versions: { cli: "0.1.0", node: "v22.24.0", platform: "linux", arch: "x64" },
      environment: { stdin: "closed", ci: true, noColor: true },
      config: { samples: 3, baselineFile: null },
      coverage: { passedWorkflows: 21, totalWorkflows: 22, coveragePct: 95.5 },
      budgets: {
        ok: false,
        budgetMs: 3000,
        budgetBytes: 32768,
        violations: [
          {
            workflowId: "init-dry-run",
            metric: "elapsedMs.p95",
            reason: "p95 elapsed time 3500 ms exceeds budget 3000 ms",
          },
        ],
      },
      baselineComparison: null,
      workflows: [
        {
          id: "check-offline-clean",
          ok: false,
          expected: { exitCode: 0 },
          elapsedMs: { median: 200, p95: 3500 },
          outputBytes: { stdout: { max: 512 }, stderr: { max: 0 } },
          failures: ["sample 1: timed out | line1\nline2"],
        },
      ],
    }),
    "utf8",
  );
  const failRes = runSummary(failSummary, failReport, "failure");
  assert.equal(failRes.status, 0, failRes.stderr);
  const failText = readFileSync(failSummary, "utf8");
  assert.match(failText, /Verdict: \*\*FAIL\*\*/);
  assert.match(failText, /#### Budget Violations/);
  assert.match(failText, /3500 ms exceeds budget 3000 ms/);
  assert.match(failText, /#### Workflow Failures/);
  assert.match(failText, /sample 1: timed out \\\| line1 line2/);

  // Case 3: Missing report
  const missingSummary = join(dir, "missing.md");
  const missingRes = runSummary(missingSummary, join(dir, "does-not-exist.json"), "failure");
  assert.equal(missingRes.status, 0, missingRes.stderr);
  const missingText = readFileSync(missingSummary, "utf8");
  assert.match(missingText, /report file was not generated/);
  assert.match(missingText, /p95 <= 3000 ms/);
  assert.match(missingText, /output <= 32768 B/);
});

test("docs/agent-matrix.md documents actual CI and release workflow gating without unpinned examples", () => {
  assert.match(AGENT_MATRIX_DOCS, /\.github\/workflows\/ci\.yml/);
  assert.match(AGENT_MATRIX_DOCS, /\.github\/workflows\/luregate-release-images\.yml/);
  assert.match(AGENT_MATRIX_DOCS, /needs: \[validate, agent-matrix\]/);
  assert.match(AGENT_MATRIX_DOCS, /< \/dev\/null/);
  assert.match(AGENT_MATRIX_DOCS, /--budget-ms 3000/);
  assert.match(AGENT_MATRIX_DOCS, /--budget-bytes 32768/);
  assert.match(AGENT_MATRIX_DOCS, /GITHUB_STEP_SUMMARY/);
  assert.match(AGENT_MATRIX_DOCS, /agent-matrix-baseline\.json/);
  assert.doesNotMatch(AGENT_MATRIX_DOCS, /actions\/checkout@v4/);
  assert.doesNotMatch(AGENT_MATRIX_DOCS, /actions\/setup-node@v4/);
  assert.doesNotMatch(AGENT_MATRIX_DOCS, /actions\/upload-artifact@v4/);
});

test("the pinned CI summary covers the measured workflow set", () => {
  const baseline = JSON.parse(readFileSync(resolve(REPO_ROOT, "docs/agent-matrix-baseline.json"), "utf8"));
  validateBaselineReport(baseline);
  assert.match(baseline.source.commit, /^[a-f0-9]{40}$/);
  assert.equal(baseline.source.runner, "ubuntu-26.04");
  assert.equal(baseline.versions.node, "v22.24.0");
  const matrix = new Map(buildWorkflowMatrix().map(w => [w.id, w.expectedExitCode]));
  assert.equal(baseline.workflows.length, 36);
  for (const w of baseline.workflows) {
    assert.equal(w.expected.exitCode, matrix.get(w.id), w.id);
    assert.equal(w.passedSamples, 3);
    assert.ok(w.elapsedMs.p95 <= DEFAULT_BUDGETS.budgetMs);
    assert.ok(w.outputBytes.total.max <= DEFAULT_BUDGETS.budgetBytes);
  }
});
