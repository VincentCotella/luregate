import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import type { AccessObservation, ApprovedAccessRule } from "@luregate/core";
import {
  RULE_GIT_COMPARE_COMMAND,
  RULE_GIT_COMPARE_MAX_BYTES,
  RULE_GIT_COMPARE_SOURCE,
  compareRuleBundlesFromGit,
} from "./rule-git-compare.js";

const ALICE_DOC = "11111111-1111-4111-8111-111111111111";
const BOB_DOC = "22222222-2222-4222-8222-222222222222";
const RULE_PATH = "rules/documents/access-rule.json";
const OBS_PATH = "rules/documents/observations.json";

function makeRule(overrides: Record<string, unknown> = {}): ApprovedAccessRule {
  return {
    schemaVersion: "0.1.0",
    ruleId: "synthetic-documents-read",
    status: "approved",
    operation: "read",
    resource: {
      name: "documents",
      schema: "public",
      table: "documents",
      idColumn: "id",
      ownerColumn: "owner_id",
    },
    api: {
      method: "GET",
      path: "/api/documents",
      collectionKey: "documents",
      allowedFields: ["id", "title"],
      protectedFields: ["owner_id"],
    },
    identities: [
      {
        id: "alice",
        kind: "authenticated",
        dbRole: "authenticated",
        userId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      },
      {
        id: "bob",
        kind: "authenticated",
        dbRole: "authenticated",
        userId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      },
      { id: "visitor", kind: "anonymous", dbRole: "anon" },
    ],
    records: [
      { id: ALICE_DOC, ownerIdentityId: "alice" },
      { id: BOB_DOC, ownerIdentityId: "bob" },
    ],
    expectations: [
      {
        identityId: "alice",
        database: { expectedRowIds: [ALICE_DOC] },
        api: { expectedStatus: 200, expectedRowIds: [ALICE_DOC] },
      },
      {
        identityId: "bob",
        database: { expectedRowIds: [BOB_DOC] },
        api: { expectedStatus: 200, expectedRowIds: [BOB_DOC] },
      },
      {
        identityId: "visitor",
        database: { expectedRowIds: [] },
        api: { expectedStatus: 401, expectedRowIds: [] },
      },
    ],
    source: { kind: "human-authored", derivedFromPolicyOrResponse: false },
    approval: {
      status: "approved",
      confirmedBy: "synthetic-reviewer",
      confirmedAt: "2026-12-20T00:00:00Z",
      confirmationSource: "explicit-human",
      confirmedSections: [
        "resource",
        "owner",
        "identities",
        "expectedRows",
        "statuses",
        "protectedFields",
      ],
    },
    pendingConfirmations: [],
    ...overrides,
  } as ApprovedAccessRule;
}

function cleanObs(): AccessObservation[] {
  return [
    { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_DOC] },
    {
      identityId: "alice",
      layer: "api",
      status: "observed",
      rowIds: [ALICE_DOC],
      httpStatus: 200,
      fields: ["id", "title"],
    },
    { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_DOC] },
    {
      identityId: "bob",
      layer: "api",
      status: "observed",
      rowIds: [BOB_DOC],
      httpStatus: 200,
      fields: ["id", "title"],
    },
    { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
    {
      identityId: "visitor",
      layer: "api",
      status: "observed",
      rowIds: [],
      httpStatus: 401,
      fields: [],
    },
  ];
}

function leakingObs(): AccessObservation[] {
  return cleanObs().map((o) =>
    o.identityId === "alice" && o.layer === "api"
      ? { ...o, rowIds: [ALICE_DOC, BOB_DOC], fields: ["id", "title", "owner_id"] }
      : o,
  );
}

function bundle(
  revision: string,
  observations: AccessObservation[],
  overrides: Record<string, unknown> = {},
) {
  return {
    schemaVersion: "0.1.0",
    ruleId: "synthetic-documents-read",
    fixtureId: "documents-fixture-v1",
    revision,
    observations,
    ...overrides,
  };
}

function makeGitEnv(): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH,
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "Synthetic Test",
    GIT_AUTHOR_EMAIL: "test@example.invalid",
    GIT_COMMITTER_NAME: "Synthetic Test",
    GIT_COMMITTER_EMAIL: "test@example.invalid",
  };
}

function createTempRepo(t: { after: (fn: () => void) => void }) {
  const repo = realpathSync(mkdtempSync(join(tmpdir(), "lg-rule-git-cmp-")));
  t.after(() => rmSync(repo, { recursive: true, force: true }));

  const git = (args: string[]) =>
    execFileSync("git", ["-c", "commit.gpgsign=false", ...args], {
      cwd: repo,
      encoding: "utf8",
      env: makeGitEnv(),
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();

  git(["init", "-b", "main"]);

  const writeFile = (relPath: string, data: unknown) => {
    const abs = join(repo, relPath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, typeof data === "string" ? data : `${JSON.stringify(data, null, 2)}\n`, "utf8");
  };

  const commitAll = (message: string): string => {
    git(["add", "-A"]);
    git(["commit", "-m", message]);
    return git(["rev-parse", "HEAD"]);
  };

  const commitOnBranch = (branch: string, fromRef: string, message: string, mutate: () => void): string => {
    git(["checkout", "-B", branch, fromRef]);
    mutate();
    const sha = commitAll(message);
    git(["checkout", "main"]);
    return sha;
  };

  return { repo, git, writeFile, commitAll, commitOnBranch };
}

test("clean base -> clean head passes with exit 0 and ruleChanged false", (t) => {
  const { repo, writeFile, commitAll, commitOnBranch } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile(OBS_PATH, bundle("base", cleanObs()));
  const baseSha = commitAll("clean base");

  const headSha = commitOnBranch("clean-head", baseSha, "clean head", () => {
    writeFile(OBS_PATH, bundle("head", cleanObs()));
  });

  const report = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: "main",
    headRef: "clean-head",
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });

  assert.equal(report.command, RULE_GIT_COMPARE_COMMAND);
  assert.equal(report.source, RULE_GIT_COMPARE_SOURCE);
  assert.equal(report.unverifiedSnapshot, true);
  assert.equal(report.status, "pass");
  assert.equal(report.outcome, "ok");
  assert.equal(report.exitCode, 0);
  assert.equal(report.base, baseSha);
  assert.equal(report.head, headSha);
  assert.equal(report.ruleChanged, false);
  assert.equal(report.ruleChange?.headApproved, true);
  assert.equal(report.ruleChange?.baseDigest, report.ruleChange?.headDigest);
  assert.deepEqual(report.ruleChange?.changedSections, []);
  assert.equal(report.error, undefined);
  assert.equal(report.comparison?.status, "pass");
});

test("clean base -> leaking head fails with exit 1 and reports exact gained row ID", (t) => {
  const { repo, writeFile, commitAll, commitOnBranch } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile("obs/base.json", bundle("base", cleanObs()));
  const baseSha = commitAll("clean base");

  const headSha = commitOnBranch("leak-head", baseSha, "leaking head", () => {
    writeFile("obs/head.json", bundle("head", leakingObs()));
  });

  const report = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: headSha,
    rulePath: RULE_PATH,
    baseObservationsPath: "obs/base.json",
    headObservationsPath: "obs/head.json",
  });

  assert.equal(report.status, "fail");
  assert.equal(report.outcome, "finding");
  assert.equal(report.exitCode, 1);
  assert.equal(report.ruleChanged, false);
  const aliceApi = report.comparison?.changes.find(
    (c) => c.identityId === "alice" && c.layer === "api",
  );
  assert.ok(aliceApi);
  assert.deepEqual(aliceApi.gainedRowIds, [BOB_DOC]);
  assert.deepEqual(aliceApi.fields?.added, ["owner_id"]);
});

test("unchanged violation (base === head both leaking) stays fail with exit 1", (t) => {
  const { repo, writeFile, commitAll } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile(OBS_PATH, bundle("same", leakingObs()));
  const sha = commitAll("leaking baseline");

  const report = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: sha,
    headRef: sha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });

  assert.equal(report.status, "fail");
  assert.equal(report.outcome, "finding");
  assert.equal(report.exitCode, 1);
  assert.equal(report.ruleChanged, false);
  assert.equal(report.comparison?.summary.preexistingFailures, 1);
});

test("head modifies rule alongside passing observations downgrades to incomplete (exit 2)", (t) => {
  const { repo, writeFile, commitAll, commitOnBranch } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile(OBS_PATH, bundle("base", cleanObs()));
  const baseSha = commitAll("base");

  const headSha = commitOnBranch("modified-rule-pass", baseSha, "modify rule with passing obs", () => {
    const modifiedRule = makeRule({
      api: {
        method: "GET",
        path: "/api/documents",
        collectionKey: "documents",
        allowedFields: ["id", "title", "summary"],
        protectedFields: ["owner_id"],
      },
      expectations: [
        {
          identityId: "alice",
          database: { expectedRowIds: [ALICE_DOC] },
          api: { expectedStatus: 200, expectedRowIds: [ALICE_DOC] },
        },
        {
          identityId: "bob",
          database: { expectedRowIds: [BOB_DOC] },
          api: { expectedStatus: 200, expectedRowIds: [BOB_DOC] },
        },
        {
          identityId: "visitor",
          database: { expectedRowIds: [] },
          api: { expectedStatus: 403, expectedRowIds: [] },
        },
      ],
    });
    writeFile(RULE_PATH, modifiedRule);
    writeFile(OBS_PATH, bundle("head", cleanObs()));
  });

  const report = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: headSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });

  assert.equal(report.status, "incomplete");
  assert.equal(report.outcome, "incomplete");
  assert.equal(report.exitCode, 2);
  assert.equal(report.ruleChanged, true);
  assert.equal(report.ruleChange?.headApproved, true);
  assert.deepEqual(report.ruleChange?.changedSections, ["api", "expectations"]);
  assert.notEqual(report.ruleChange?.baseDigest, report.ruleChange?.headDigest);
  assert.equal(report.comparison?.status, "pass");
});

test("head modifies rule alongside failing observations stays fail (exit 1)", (t) => {
  const { repo, writeFile, commitAll, commitOnBranch } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile(OBS_PATH, bundle("base", cleanObs()));
  const baseSha = commitAll("base");

  const headSha = commitOnBranch("modified-rule-fail", baseSha, "weaken rule while leaking", () => {
    const weakenedRule = makeRule({
      expectations: [
        {
          identityId: "alice",
          database: { expectedRowIds: [ALICE_DOC, BOB_DOC] },
          api: { expectedStatus: 200, expectedRowIds: [ALICE_DOC, BOB_DOC] },
        },
        {
          identityId: "bob",
          database: { expectedRowIds: [BOB_DOC] },
          api: { expectedStatus: 200, expectedRowIds: [BOB_DOC] },
        },
        {
          identityId: "visitor",
          database: { expectedRowIds: [] },
          api: { expectedStatus: 401, expectedRowIds: [] },
        },
      ],
    });
    writeFile(RULE_PATH, weakenedRule);
    writeFile(OBS_PATH, bundle("head", leakingObs()));
  });

  const report = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: headSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });

  assert.equal(report.status, "fail");
  assert.equal(report.outcome, "finding");
  assert.equal(report.exitCode, 1);
  assert.equal(report.ruleChanged, true);
  assert.equal(report.ruleChange?.headApproved, true);
  assert.deepEqual(report.ruleChange?.changedSections, ["expectations"]);
});

test("head removes rule file fails closed as incomplete (RULE_REMOVED)", (t) => {
  const { repo, git, writeFile, commitAll, commitOnBranch } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile(OBS_PATH, bundle("base", cleanObs()));
  const baseSha = commitAll("base");

  const headSha = commitOnBranch("remove-rule", baseSha, "delete rule", () => {
    git(["rm", RULE_PATH]);
  });

  const report = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: headSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });

  assert.equal(report.status, "incomplete");
  assert.equal(report.outcome, "incomplete");
  assert.equal(report.exitCode, 2);
  assert.equal(report.ruleChanged, true);
  assert.equal(report.comparison, null);
  assert.equal(report.error?.code, "RULE_REMOVED");
});

test("head replaces rule or observations with symlink (120000) -> SYMLINK_REJECTED", (t) => {
  const { repo, git, writeFile, commitAll, commitOnBranch } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile(OBS_PATH, bundle("base", cleanObs()));
  writeFile("rules/documents/target.json", makeRule());
  const baseSha = commitAll("base");

  const ruleSymlinkSha = commitOnBranch("rule-symlink", baseSha, "symlink rule", () => {
    git(["rm", RULE_PATH]);
    symlinkSync("target.json", join(repo, RULE_PATH));
  });

  const ruleReport = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: ruleSymlinkSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(ruleReport.status, "incomplete");
  assert.equal(ruleReport.exitCode, 2);
  assert.equal(ruleReport.comparison, null);
  assert.equal(ruleReport.error?.code, "SYMLINK_REJECTED");

  const obsSymlinkSha = commitOnBranch("obs-symlink", baseSha, "symlink obs", () => {
    git(["rm", OBS_PATH]);
    symlinkSync("target.json", join(repo, OBS_PATH));
  });

  const obsReport = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: obsSymlinkSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(obsReport.status, "incomplete");
  assert.equal(obsReport.exitCode, 2);
  assert.equal(obsReport.comparison, null);
  assert.equal(obsReport.error?.code, "SYMLINK_REJECTED");
});

test("head turns rule into draft -> ruleChanged true, headApproved false, downgraded to incomplete", (t) => {
  const { repo, writeFile, commitAll, commitOnBranch } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile(OBS_PATH, bundle("base", cleanObs()));
  const baseSha = commitAll("base");

  const draftPassSha = commitOnBranch("draft-rule-pass", baseSha, "turn rule into draft", () => {
    const draft = makeRule({
      status: "draft",
      approval: null,
      pendingConfirmations: ["expectedRows"],
    });
    writeFile(RULE_PATH, draft);
    writeFile(OBS_PATH, bundle("head", cleanObs()));
  });

  const passReport = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: draftPassSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(passReport.status, "incomplete");
  assert.equal(passReport.outcome, "incomplete");
  assert.equal(passReport.exitCode, 2);
  assert.equal(passReport.ruleChanged, true);
  assert.equal(passReport.ruleChange?.headApproved, false);
  assert.ok(passReport.ruleChange?.changedSections.includes("status"));
  assert.ok(passReport.ruleChange?.changedSections.includes("approval"));
  assert.equal(passReport.comparison?.status, "pass");

  // Secret key inside untrusted draft rule must not leak in changedSections
  const secretKeySha = commitOnBranch("draft-secret-key", baseSha, "secret key in draft", () => {
    const fakeKey = ["sk_live_", "TESTONLY0123456789ABCDEF"].join("");
    const draft = {
      ...makeRule({ status: "draft", approval: null }),
      [fakeKey]: true,
    };
    writeFile(RULE_PATH, draft);
    writeFile(OBS_PATH, bundle("head", leakingObs()));
  });

  const failReport = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: secretKeySha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(failReport.status, "fail");
  assert.equal(failReport.exitCode, 1);
  assert.equal(failReport.ruleChanged, true);
  assert.equal(failReport.ruleChange?.headApproved, false);
  assert.equal(JSON.stringify(failReport).includes("sk_live_"), false);
});

test("option-like ref, path traversal, missing ref, oversized blob, and submodule are rejected", (t) => {
  const { repo, git, writeFile, commitAll, commitOnBranch } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile(OBS_PATH, bundle("base", cleanObs()));
  const baseSha = commitAll("base");

  const optionRef = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: "--upload-pack=sh",
    headRef: baseSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(optionRef.status, "incomplete");
  assert.equal(optionRef.exitCode, 2);
  assert.equal(optionRef.error?.code, "INVALID_REVISION");

  const traversal = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: baseSha,
    rulePath: "../secret.json",
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(traversal.status, "incomplete");
  assert.equal(traversal.exitCode, 2);
  assert.equal(traversal.error?.code, "UNSAFE_PATH");

  const missingRef = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: "refs/heads/does-not-exist",
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(missingRef.status, "incomplete");
  assert.equal(missingRef.exitCode, 2);
  assert.equal(missingRef.error?.code, "INVALID_REVISION");
  assert.equal(JSON.stringify(missingRef).includes("does-not-exist"), false);

  const oversizedSha = commitOnBranch("oversized", baseSha, "oversized blob", () => {
    writeFile(OBS_PATH, "x".repeat(RULE_GIT_COMPARE_MAX_BYTES + 1));
  });
  const oversized = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: oversizedSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(oversized.status, "incomplete");
  assert.equal(oversized.exitCode, 2);
  assert.equal(oversized.error?.code, "FILE_TOO_LARGE");

  git(["checkout", "-B", "submodule-entry", baseSha]);
  git(["rm", OBS_PATH]);
  git(["update-index", "--add", "--cacheinfo", `160000,${baseSha},${OBS_PATH}`]);
  git(["commit", "-m", "gitlink at obs path"]);
  const submoduleSha = git(["rev-parse", "HEAD"]);
  git(["checkout", "main"]);
  const submodule = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: submoduleSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(submodule.status, "incomplete");
  assert.equal(submodule.exitCode, 2);
  assert.equal(submodule.error?.code, "UNSUPPORTED_ENTRY");
});

test("base draft rule and fixture/ruleId mismatch fail closed as incomplete", (t) => {
  const { repo, writeFile, commitAll, commitOnBranch } = createTempRepo(t);
  writeFile(RULE_PATH, makeRule());
  writeFile(OBS_PATH, bundle("base", cleanObs()));
  const baseSha = commitAll("base");

  const fixtureMismatchSha = commitOnBranch("fixture-mismatch", baseSha, "different fixture", () => {
    writeFile(OBS_PATH, bundle("head", cleanObs(), { fixtureId: "documents-fixture-v2" }));
  });
  const fixtureReport = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: fixtureMismatchSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(fixtureReport.status, "incomplete");
  assert.equal(fixtureReport.exitCode, 2);
  assert.equal(fixtureReport.comparison, null);
  assert.equal(fixtureReport.error?.code, "FIXTURE_MISMATCH");

  const ruleIdMismatchSha = commitOnBranch("ruleid-mismatch", baseSha, "different ruleId", () => {
    writeFile(OBS_PATH, bundle("head", cleanObs(), { ruleId: "other-rule-id" }));
  });
  const ruleIdReport = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: baseSha,
    headRef: ruleIdMismatchSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(ruleIdReport.status, "incomplete");
  assert.equal(ruleIdReport.exitCode, 2);
  assert.equal(ruleIdReport.comparison, null);
  assert.equal(ruleIdReport.error?.code, "RULE_ID_MISMATCH");

  const draftBaseSha = commitOnBranch("draft-base", baseSha, "draft base rule", () => {
    writeFile(RULE_PATH, makeRule({ status: "draft", approval: null, pendingConfirmations: ["owner"] }));
  });
  const draftBaseReport = compareRuleBundlesFromGit({
    repoRoot: repo,
    baseRef: draftBaseSha,
    headRef: baseSha,
    rulePath: RULE_PATH,
    baseObservationsPath: OBS_PATH,
    headObservationsPath: OBS_PATH,
  });
  assert.equal(draftBaseReport.status, "incomplete");
  assert.equal(draftBaseReport.exitCode, 2);
  assert.equal(draftBaseReport.comparison, null);
  assert.equal(draftBaseReport.error?.code, "RULE_NOT_APPROVED");
});
