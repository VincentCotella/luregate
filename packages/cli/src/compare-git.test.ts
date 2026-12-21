import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { after, before, describe, test } from "node:test";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";
import { InvoiceSnapshotError, readInvoiceSnapshots } from "./invoice-snapshots.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const MODEL_ENTRY = resolve(import.meta.dirname, "../ui/access-compare-model.ts");
const DEMO_REL = "examples/demo-invoices";
const ALICE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const FORBIDDEN = ["FAC-ALICE-001", "FAC-BOB-001", "120000", "85000", "Bearer ", "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"];

interface UiModel {
  parseCompareReport: (input: unknown) => { ok: true; report: Record<string, unknown> } | { ok: false; errors: unknown[] };
  analyzeAccessCompare: (report: unknown) => {
    classification: string;
    ruleReviewRequired: boolean;
    ruleDriftReasons: string[];
    identities: Array<{ identityId: string; api: { classification: string; newGainedRowIds: string[]; headObservedHttpStatus: number | null } }>;
  };
}

interface CliReport {
  status: "pass" | "fail" | "incomplete";
  exitCode: 0 | 1 | 2;
  outcome: string;
  base: string | null;
  head: string | null;
  baseScenario: string;
  headScenario: string;
  ruleChanged: boolean;
  replayCommand: string;
  comparison: Record<string, unknown> | null;
  error?: { code: string; message: string };
}

function hasRealPgBinaries(): boolean {
  const dirs = process.env.PG_BIN_DIR ? [resolve(process.env.PG_BIN_DIR)] : (process.env.PATH ?? "").split(delimiter).filter(Boolean);
  return dirs.some((dir) => ["initdb", "pg_ctl", "psql"].every((n) => {
    const f = statSync(resolve(dir, n), { throwIfNoEntry: false });
    return f?.isFile() && Boolean(f.mode & 0o111);
  }));
}

function git(repo: string, args: string[]): string {
  const res = spawnSync("git", ["-c", "commit.gpgsign=false", ...args], {
    cwd: repo, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
    env: { PATH: process.env.PATH, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1", GIT_AUTHOR_NAME: "Test", GIT_AUTHOR_EMAIL: "test@example.invalid", GIT_COMMITTER_NAME: "Test", GIT_COMMITTER_EMAIL: "test@example.invalid" },
  });
  if (res.error) throw res.error;
  assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout.trim();
}

function commitDemo(repo: string, branch: string, msg: string, mutate: () => void): string {
  git(repo, ["checkout", "-B", branch, "main"]);
  mutate();
  git(repo, ["add", "-A", DEMO_REL]);
  git(repo, ["commit", "-m", msg]);
  const sha = git(repo, ["rev-parse", "HEAD"]);
  git(repo, ["checkout", "main"]);
  return sha;
}

function runTempCliRaw(repo: string, base: string, head: string, format: "--json" | "--markdown") {
  const res = spawnSync(process.execPath, [join(repo, "packages/cli/dist/bin.js"), "compare", "--demo", "invoices", "--base", base, "--head", head, format], {
    cwd: tmpdir(), encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 60_000, env: { ...process.env, NO_COLOR: "1" },
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null);
  assert.equal(res.stderr, "");
  for (const token of FORBIDDEN) assert.equal(res.stdout.includes(token), false, `Leaked ${token}`);
  return res;
}

function runTempCli(repo: string, base: string, head: string): CliReport {
  const res = runTempCliRaw(repo, base, head, "--json");
  const report = JSON.parse(res.stdout) as CliReport;
  assert.equal(res.status, report.exitCode);
  return report;
}

function analyze(ui: UiModel, report: CliReport) {
  const parsed = ui.parseCompareReport(report);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("parseCompareReport failed");
  return ui.analyzeAccessCompare(parsed.report);
}

describe("compare --base --head git integration (snapshot -> CLI -> UI model)", { skip: !hasRealPgBinaries() }, () => {
  let repo = "";
  let uiTemp = "";
  let baseSha = "";
  let apiLeakSha = "";
  let draftRuleSha = "";
  let deletedTestSha = "";
  let ui: UiModel;

  const setRuleDraft = () => {
    const rulePath = join(repo, DEMO_REL, "access-rule.json");
    const rule = JSON.parse(readFileSync(rulePath, "utf8")) as { status: string; approval: { status: string } };
    rule.status = rule.approval.status = "draft";
    writeFileSync(rulePath, JSON.stringify(rule, null, 2) + "\n", "utf8");
  };

  before(async () => {
    uiTemp = mkdtempSync(join(tmpdir(), "lg-compare-ui-"));
    const modelOut = join(uiTemp, "model.mjs");
    await build({ entryPoints: [MODEL_ENTRY], outfile: modelOut, bundle: true, format: "esm", platform: "node", target: "node22" });
    ui = await import(pathToFileURL(modelOut).href) as UiModel;
    repo = realpathSync(mkdtempSync(join(tmpdir(), "lg-compare-git-")));
    cpSync(join(REPO_ROOT, DEMO_REL), join(repo, DEMO_REL), { recursive: true });
    mkdirSync(join(repo, "packages/cli"), { recursive: true });
    cpSync(join(REPO_ROOT, "packages/cli/dist"), join(repo, "packages/cli/dist"), { recursive: true });
    cpSync(join(REPO_ROOT, "packages/cli/package.json"), join(repo, "packages/cli/package.json"));
    symlinkSync(join(REPO_ROOT, "node_modules"), join(repo, "node_modules"), "dir");
    git(repo, ["init", "-b", "main"]);
    writeFileSync(join(repo, DEMO_REL, "revision.json"), '{"scenario":"correct"}\n', "utf8");
    git(repo, ["add", DEMO_REL]);
    git(repo, ["commit", "-m", "base correct"]);
    baseSha = git(repo, ["rev-parse", "HEAD"]);
    apiLeakSha = commitDemo(repo, "head/api-leak", "head api-leak", () => writeFileSync(join(repo, DEMO_REL, "revision.json"), '{"scenario":"api-leak"}\n', "utf8"));
    draftRuleSha = commitDemo(repo, "head/draft-rule", "head unapproved rule", setRuleDraft);
    deletedTestSha = commitDemo(repo, "head/deleted-test", "head deleted test", () => rmSync(join(repo, DEMO_REL, "read-api.test.mjs")));
  });

  after(() => {
    for (const dir of [repo, uiTemp]) if (dir) rmSync(dir, { recursive: true, force: true });
  });

  test("identical trusted commits with clean observations pass", () => {
    const report = runTempCli(repo, "HEAD", "HEAD");
    assert.equal(report.status, "pass");
    assert.equal(report.exitCode, 0);
    assert.equal(report.base, baseSha);
    assert.equal(report.head, baseSha);
    assert.equal(report.ruleChanged, false);
  });

  test("correct -> api-leak and SHA replay preserve regression end-to-end", () => {
    const snap = readInvoiceSnapshots(repo, baseSha.slice(0, 7), "head/api-leak");
    assert.deepEqual(snap, { base: baseSha, head: apiLeakSha, baseScenario: "correct", headScenario: "api-leak", ruleChanged: false });
    const report = runTempCli(repo, baseSha.slice(0, 7), "head/api-leak");
    assert.deepEqual({ status: report.status, exitCode: report.exitCode, outcome: report.outcome, base: report.base, head: report.head }, { status: "fail", exitCode: 1, outcome: "finding", base: baseSha, head: apiLeakSha });
    assert.equal(report.replayCommand, `luregate compare --demo invoices --base ${baseSha} --head ${apiLeakSha}`);
    assert.ok(report.comparison);
    const view = analyze(ui, report);
    assert.equal(view.classification, "regression");
    assert.equal(view.ruleReviewRequired, false);
    const bobApi = view.identities.find((i) => i.identityId === "bob")?.api;
    assert.equal(bobApi?.classification, "regression");
    assert.deepEqual(bobApi?.newGainedRowIds, [ALICE_ID]);
    assert.equal(bobApi?.headObservedHttpStatus, 200);
    // Replay using the exact full SHAs emitted by the CLI.
    assert.ok(report.base && report.head);
    assert.deepEqual(readInvoiceSnapshots(repo, report.base, report.head), snap);
    const replay = runTempCli(repo, report.base, report.head);
    assert.deepEqual({ status: replay.status, exitCode: replay.exitCode, base: replay.base, head: replay.head }, { status: "fail", exitCode: 1, base: baseSha, head: apiLeakSha });
    const replayView = analyze(ui, replay);
    assert.equal(replayView.classification, "regression");
    assert.deepEqual(replayView.identities.find((i) => i.identityId === "bob")?.api.newGainedRowIds, [ALICE_ID]);
    assert.equal(git(repo, ["status", "--porcelain", DEMO_REL]), "");
    assert.equal(git(repo, ["rev-parse", "--abbrev-ref", "HEAD"]), "main");
  });

  test("unapproved rule change on head yields incomplete and UI review-required", () => {
    assert.deepEqual(readInvoiceSnapshots(repo, baseSha, draftRuleSha), { base: baseSha, head: draftRuleSha, baseScenario: "correct", headScenario: "correct", ruleChanged: true });
    const report = runTempCli(repo, baseSha, draftRuleSha);
    assert.deepEqual({ status: report.status, exitCode: report.exitCode, outcome: report.outcome, ruleChanged: report.ruleChanged, base: report.base, head: report.head }, { status: "incomplete", exitCode: 2, outcome: "incomplete", ruleChanged: true, base: baseSha, head: draftRuleSha });
    assert.ok(report.comparison);
    const view = analyze(ui, report);
    assert.equal(view.classification, "review-required");
    assert.equal(view.ruleReviewRequired, true);
    assert.ok(view.ruleDriftReasons.includes("declared-rule-changed"));
    const md = runTempCliRaw(repo, baseSha, draftRuleSha, "--markdown");
    assert.equal(md.status, 2);
    assert.match(md.stdout, /### Luregate · Invoice read comparison · \*\*INCOMPLETE\*\*/);
    assert.match(md.stdout, new RegExp(`- \\*\\*Commits:\\*\\* \`${baseSha}\` → \`${draftRuleSha}\``));
    assert.match(md.stdout, /#### Proposed rule change — explicit review required/);
    assert.match(md.stdout, /Only the base rule was used/);
    assert.match(md.stdout, /Passing observations cannot silently approve a changed rule/);
    assert.match(md.stdout, new RegExp(`#### Replay\\n\\n\`\`\`sh\\nluregate compare --demo invoices --base ${baseSha} --head ${draftRuleSha}\\n\`\`\``));
  });

  test("deleted test file on head is rejected as incomplete and UI unavailable", () => {
    assert.throws(() => readInvoiceSnapshots(repo, baseSha, deletedTestSha), (e: unknown) => e instanceof InvoiceSnapshotError && e.code === "HARNESS_REDUCED");
    const report = runTempCli(repo, baseSha, deletedTestSha);
    assert.deepEqual({ status: report.status, exitCode: report.exitCode, outcome: report.outcome, comparison: report.comparison, baseScenario: report.baseScenario, headScenario: report.headScenario, errorCode: report.error?.code }, { status: "incomplete", exitCode: 2, outcome: "incomplete", comparison: null, baseScenario: "unavailable", headScenario: "unavailable", errorCode: "HARNESS_REDUCED" });
    const view = analyze(ui, report);
    assert.equal(view.classification, "unavailable");
    assert.equal(view.identities.length, 0);
  });
});
