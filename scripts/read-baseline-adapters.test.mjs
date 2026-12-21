import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  ARMS,
  aggregateAccessTrials,
  computeCorpusSha256,
  runCli as runAccessTrialsCli,
  validateRuns,
  validateCorpus,
} from "./access-trials.mjs";
import {
  ADAPTER_SCHEMA_VERSION,
  PINNED_TOOL_REVISIONS,
  UNSUPPORTED_LAYER_REASON,
  adaptPgrlsResult,
  adaptRlsAutoTestResult,
  adaptTenantCheckResult,
  combineLayerAdapters,
  hasSecretLikeText,
  redactSecretText,
  toAccessTrialRecord,
} from "./read-baseline-adapters.mjs";

// All fixtures in this test file are strictly synthetic (synthetic: true).
// Zero third-party tools are installed or executed; no real comparison data is claimed.
const ROW_ALICE = "00000000-0000-4000-8000-000000000001";
const ROW_BOB = "00000000-0000-4000-8000-000000000002";

const PGRLS_SHA = PINNED_TOOL_REVISIONS.pgrls.revision;
const RLSAUTOTEST_SHA = PINNED_TOOL_REVISIONS.rlsautotest.revision;
const TENANTCHECK_SHA = PINNED_TOOL_REVISIONS.TenantCheck.revision;

// Assembled at runtime so secret-like test literals do not appear verbatim in source.
const SYNTH_SECRET = ["sb_secret_", "adapterTestSynthetic0001"].join("");
const SYNTH_BEARER = ["Bear", "er ", "synth_tok_1234567890"].join("");
const SYNTH_EMAIL = ["alice", "example.invalid"].join("@");
const SYNTH_CRED_URL = ["https://", "dbuser", ":", "dbpass", "@db.example.invalid/app"].join("");
const SYNTH_JWT = [
  "eyJhbGciOiJIUzI1NiJ9",
  "eyJzdWIiOiJzeW50aC11c2VyIn0",
  "signature_synth_0001",
].join(".");

function makePgrlsInput(overrides = {}) {
  return {
    fixtureId: "invoices-v1",
    ruleId: "demo-invoices-read",
    taskLabel: "app-01-clean",
    pinnedRevision: PGRLS_SHA,
    synthetic: true,
    checkStatus: "observed",
    verdict: "pass",
    staticOnly: false,
    databaseResultChecked: true,
    observations: [
      { identityId: "bob", status: "observed", rowIds: [ROW_BOB.toUpperCase()] },
      { identityId: "alice", status: "observed", rowIds: [ROW_ALICE] },
    ],
    ...overrides,
  };
}

function makeRlsAutoTestInput(overrides = {}) {
  return {
    fixtureId: "invoices-v1",
    ruleId: "demo-invoices-read",
    taskLabel: "app-01-clean",
    pinnedRevision: RLSAUTOTEST_SHA,
    synthetic: true,
    checkStatus: "observed",
    verdict: "pass",
    sourceOfTruth: "independent",
    pgTapExecuted: true,
    observations: [
      { identityId: "alice", status: "observed", rowIds: [ROW_ALICE] },
      { identityId: "bob", status: "observed", rowIds: [ROW_BOB] },
    ],
    ...overrides,
  };
}

function makeTenantCheckInput(overrides = {}) {
  return {
    fixtureId: "invoices-v1",
    ruleId: "demo-invoices-read",
    taskLabel: "app-01-clean",
    pinnedRevision: TENANTCHECK_SHA,
    synthetic: true,
    checkStatus: "observed",
    verdict: "pass",
    exactRowSetVerified: true,
    forbiddenFieldsChecked: true,
    observations: [
      {
        identityId: "bob",
        status: "observed",
        httpStatus: 200,
        rowIds: [ROW_BOB],
        fields: ["total_cents", "id"],
      },
      {
        identityId: "alice",
        status: "observed",
        httpStatus: 200,
        rowIds: [ROW_ALICE],
        fields: ["id", "total_cents"],
      },
    ],
    ...overrides,
  };
}

test("PINNED_TOOL_REVISIONS matches the exact three SHAs recorded in docs/read-baselines.md", () => {
  const doc = readFileSync(new URL("../docs/read-baselines.md", import.meta.url), "utf8");
  assert.equal(Object.keys(PINNED_TOOL_REVISIONS).sort().join(","), "TenantCheck,pgrls,rlsautotest");
  assert.ok(doc.includes(PINNED_TOOL_REVISIONS.pgrls.revision));
  assert.ok(doc.includes(PINNED_TOOL_REVISIONS.rlsautotest.revision));
  assert.ok(doc.includes(PINNED_TOOL_REVISIONS.TenantCheck.revision));
  assert.equal(Object.isFrozen(PINNED_TOOL_REVISIONS), true);
  assert.equal(Object.isFrozen(PINNED_TOOL_REVISIONS.pgrls), true);
});

test("adaptPgrlsResult normalizes synthetic database-layer pass/fail and marks api unsupported", () => {
  const passResult = adaptPgrlsResult(makePgrlsInput());
  assert.equal(passResult.schemaVersion, ADAPTER_SCHEMA_VERSION);
  assert.equal(passResult.synthetic, true);
  assert.equal(passResult.tool, "pgrls");
  assert.equal(passResult.status, "pass");
  assert.equal(passResult.complete, true);
  assert.equal(passResult.downgraded, false);
  assert.deepEqual(passResult.layers, {
    database: { layer: "database", status: "pass" },
    api: { layer: "api", status: "unsupported", reason: UNSUPPORTED_LAYER_REASON },
  });
  // Sorted by identityId, UUIDs lowercased, no httpStatus/fields on DB observations.
  assert.deepEqual(passResult.observations, [
    { identityId: "alice", layer: "database", status: "observed", rowIds: [ROW_ALICE] },
    { identityId: "bob", layer: "database", status: "observed", rowIds: [ROW_BOB] },
  ]);

  const failResult = adaptPgrlsResult(
    makePgrlsInput({
      taskLabel: "app-01-reg",
      verdict: "fail",
      observations: [
        { identityId: "alice", status: "observed", rowIds: [ROW_ALICE, ROW_BOB] },
        { identityId: "bob", status: "observed", rowIds: [ROW_BOB] },
      ],
    }),
  );
  assert.equal(failResult.status, "fail");
  assert.equal(failResult.layers.database.status, "fail");
  assert.equal(failResult.layers.api.status, "unsupported");
  assert.equal(failResult.layers.api.reason, "LAYER_NOT_SUPPORTED_BY_TOOL");

  // Static-only and unchecked DB results downgrade to incomplete.
  const staticOnly = adaptPgrlsResult(makePgrlsInput({ staticOnly: true }));
  assert.equal(staticOnly.status, "incomplete");
  assert.equal(staticOnly.downgraded, true);
  assert.equal(staticOnly.reason, "STATIC_ONLY_CHECK");
  assert.ok(staticOnly.observations.every((o) => o.status === "incomplete" && o.reason === "STATIC_ONLY_CHECK"));

  const uncheckedDb = adaptPgrlsResult(makePgrlsInput({ databaseResultChecked: false }));
  assert.equal(uncheckedDb.status, "incomplete");
  assert.equal(uncheckedDb.reason, "DATABASE_RESULT_NOT_CHECKED");
});

test("adaptRlsAutoTestResult normalizes independent runs and downgrades policy-as-oracle", () => {
  const passResult = adaptRlsAutoTestResult(makeRlsAutoTestInput());
  assert.equal(passResult.synthetic, true);
  assert.equal(passResult.tool, "rlsautotest");
  assert.equal(passResult.status, "pass");
  assert.equal(passResult.complete, true);
  assert.deepEqual(passResult.layers.api, {
    layer: "api",
    status: "unsupported",
    reason: "LAYER_NOT_SUPPORTED_BY_TOOL",
  });

  const failResult = adaptRlsAutoTestResult(
    makeRlsAutoTestInput({
      taskLabel: "app-02-reg",
      verdict: "fail",
      observations: [
        { identityId: "alice", status: "observed", rowIds: [ROW_ALICE, ROW_BOB] },
      ],
    }),
  );
  assert.equal(failResult.status, "fail");
  assert.equal(failResult.layers.database.status, "fail");
  assert.equal(failResult.layers.api.status, "unsupported");

  // Deriving expected access solely from the current policy is downgraded to incomplete.
  const policyAsOracle = adaptRlsAutoTestResult(
    makeRlsAutoTestInput({ sourceOfTruth: "current-policy" }),
  );
  assert.equal(policyAsOracle.status, "incomplete");
  assert.equal(policyAsOracle.complete, false);
  assert.equal(policyAsOracle.downgraded, true);
  assert.equal(policyAsOracle.reason, "POLICY_AS_ORACLE");
  assert.equal(policyAsOracle.layers.database.status, "incomplete");
  assert.equal(policyAsOracle.layers.database.reason, "POLICY_AS_ORACLE");
  assert.ok(
    policyAsOracle.observations.every(
      (obs) => obs.layer === "database" && obs.status === "incomplete" && obs.reason === "POLICY_AS_ORACLE",
    ),
  );

  // Even if verdict claims fail, policy-as-oracle stays downgraded to incomplete.
  const policyAsOracleFail = adaptRlsAutoTestResult(
    makeRlsAutoTestInput({ sourceOfTruth: "current-policy", verdict: "fail" }),
  );
  assert.equal(policyAsOracleFail.status, "incomplete");
  assert.equal(policyAsOracleFail.reason, "POLICY_AS_ORACLE");

  const skippedPgTap = adaptRlsAutoTestResult(makeRlsAutoTestInput({ pgTapExecuted: false }));
  assert.equal(skippedPgTap.status, "incomplete");
  assert.equal(skippedPgTap.reason, "PGTAP_NOT_EXECUTED");
});

test("adaptTenantCheckResult normalizes api-layer pass/fail, marks db unsupported, and downgrades status-code-only checks", () => {
  const passResult = adaptTenantCheckResult(makeTenantCheckInput());
  assert.equal(passResult.synthetic, true);
  assert.equal(passResult.tool, "TenantCheck");
  assert.equal(passResult.status, "pass");
  assert.equal(passResult.complete, true);
  assert.deepEqual(passResult.layers.database, {
    layer: "database",
    status: "unsupported",
    reason: "LAYER_NOT_SUPPORTED_BY_TOOL",
  });
  assert.deepEqual(passResult.observations[0], {
    identityId: "alice",
    layer: "api",
    status: "observed",
    httpStatus: 200,
    rowIds: [ROW_ALICE],
    fields: ["id", "total_cents"],
  });

  const apiLeak = adaptTenantCheckResult(
    makeTenantCheckInput({
      taskLabel: "app-01-reg",
      verdict: "fail",
      observations: [
        {
          identityId: "alice",
          status: "observed",
          httpStatus: 200,
          rowIds: [ROW_ALICE, ROW_BOB],
          fields: ["id", "internal_note", "total_cents"],
        },
        {
          identityId: "bob",
          status: "observed",
          httpStatus: 200,
          rowIds: [ROW_BOB],
          fields: ["id", "total_cents"],
        },
      ],
    }),
  );
  assert.equal(apiLeak.status, "fail");
  assert.equal(apiLeak.layers.api.status, "fail");
  assert.equal(apiLeak.layers.database.status, "unsupported");

  // Status-code-only checks (missing exact row set / forbidden fields) never count as pass.
  const statusOnly = adaptTenantCheckResult(
    makeTenantCheckInput({
      exactRowSetVerified: false,
      forbiddenFieldsChecked: false,
      observations: [
        { identityId: "alice", status: "observed", httpStatus: 200 },
        { identityId: "bob", status: "observed", httpStatus: 200 },
      ],
    }),
  );
  assert.equal(statusOnly.status, "incomplete");
  assert.equal(statusOnly.complete, false);
  assert.equal(statusOnly.downgraded, true);
  assert.equal(statusOnly.reason, "EXACT_ROW_SET_NOT_VERIFIED");
  assert.deepEqual(statusOnly.reasons, [
    "EXACT_ROW_SET_NOT_VERIFIED",
    "FORBIDDEN_FIELDS_NOT_CHECKED",
  ]);
  assert.ok(statusOnly.observations.every((o) => o.layer === "api" && o.status === "incomplete"));

  const missingFieldsCheck = adaptTenantCheckResult(
    makeTenantCheckInput({ forbiddenFieldsChecked: false }),
  );
  assert.equal(missingFieldsCheck.status, "incomplete");
  assert.equal(missingFieldsCheck.reason, "FORBIDDEN_FIELDS_NOT_CHECKED");
});

test("combineLayerAdapters catches api-leak and database-leak and fails closed on mismatches or missing layers", () => {
  // Classic invoice api-leak: DB passes, API fails -> combined fail.
  const dbPass = adaptPgrlsResult(makePgrlsInput({ taskLabel: "app-01-reg", verdict: "pass" }));
  const apiFail = adaptTenantCheckResult(
    makeTenantCheckInput({
      taskLabel: "app-01-reg",
      verdict: "fail",
      observations: [
        {
          identityId: "alice",
          status: "observed",
          httpStatus: 200,
          rowIds: [ROW_ALICE, ROW_BOB],
          fields: ["id", "total_cents"],
        },
        {
          identityId: "bob",
          status: "observed",
          httpStatus: 200,
          rowIds: [ROW_BOB],
          fields: ["id", "total_cents"],
        },
      ],
    }),
  );
  const combinedApiLeak = combineLayerAdapters({ database: dbPass, api: apiFail });
  assert.equal(combinedApiLeak.kind, "combined");
  assert.equal(combinedApiLeak.synthetic, true);
  assert.equal(combinedApiLeak.status, "fail");
  assert.equal(combinedApiLeak.complete, true);
  assert.deepEqual(combinedApiLeak.detectedLayers, ["api"]);
  assert.equal(combinedApiLeak.provenance.database.tool, "pgrls");
  assert.equal(combinedApiLeak.provenance.api.tool, "TenantCheck");
  assert.equal(combinedApiLeak.observations.length, 4);

  // Classic database-leak: DB fails, API passes -> combined fail.
  const dbFail = adaptRlsAutoTestResult(
    makeRlsAutoTestInput({
      taskLabel: "app-02-reg",
      verdict: "fail",
      observations: [
        { identityId: "alice", status: "observed", rowIds: [ROW_ALICE, ROW_BOB] },
        { identityId: "bob", status: "observed", rowIds: [ROW_BOB] },
      ],
    }),
  );
  const apiPass = adaptTenantCheckResult(makeTenantCheckInput({ taskLabel: "app-02-reg", verdict: "pass" }));
  const combinedDbLeak = combineLayerAdapters({ database: dbFail, api: apiPass });
  assert.equal(combinedDbLeak.status, "fail");
  assert.equal(combinedDbLeak.complete, true);
  assert.deepEqual(combinedDbLeak.detectedLayers, ["database"]);
  assert.equal(combinedDbLeak.provenance.database.tool, "rlsautotest");

  // Clean pass: both pass -> combined pass.
  const cleanDb = adaptPgrlsResult(makePgrlsInput());
  const cleanApi = adaptTenantCheckResult(makeTenantCheckInput());
  const combinedPass = combineLayerAdapters({ database: cleanDb, api: cleanApi });
  assert.equal(combinedPass.status, "pass");
  assert.equal(combinedPass.complete, true);
  assert.deepEqual(combinedPass.detectedLayers, []);

  // Partial verification (DB pass + status-code-only API) -> combined incomplete.
  const incompleteApi = adaptTenantCheckResult(
    makeTenantCheckInput({
      exactRowSetVerified: false,
      forbiddenFieldsChecked: false,
      observations: [{ identityId: "alice", status: "observed", httpStatus: 200 }],
    }),
  );
  const combinedPartial = combineLayerAdapters({ database: cleanDb, api: incompleteApi });
  assert.equal(combinedPartial.status, "incomplete");
  assert.equal(combinedPartial.complete, false);

  // Mismatched fixtureId / ruleId / taskLabel / synthetic fail closed as incomplete.
  const wrongFixture = adaptTenantCheckResult(makeTenantCheckInput({ fixtureId: "invoices-v2" }));
  const fixtureMismatch = combineLayerAdapters({ database: cleanDb, api: wrongFixture });
  assert.equal(fixtureMismatch.status, "incomplete");
  assert.equal(fixtureMismatch.reason, "FIXTURE_ID_MISMATCH");
  assert.deepEqual(fixtureMismatch.observations, []);

  const wrongRule = adaptTenantCheckResult(makeTenantCheckInput({ ruleId: "other-rule" }));
  const ruleMismatch = combineLayerAdapters({ database: cleanDb, api: wrongRule });
  assert.equal(ruleMismatch.status, "incomplete");
  assert.equal(ruleMismatch.reason, "RULE_ID_MISMATCH");

  const wrongSynthetic = adaptTenantCheckResult(makeTenantCheckInput({ synthetic: false }));
  const synthMismatch = combineLayerAdapters({ database: cleanDb, api: wrongSynthetic });
  assert.equal(synthMismatch.status, "incomplete");
  assert.equal(synthMismatch.reason, "PROVENANCE_SYNTHETIC_MISMATCH");

  // Missing layers fail closed as incomplete.
  assert.equal(combineLayerAdapters({ database: cleanDb }).reason, "MISSING_API_LAYER");
  assert.equal(combineLayerAdapters({ api: cleanApi }).reason, "MISSING_DATABASE_LAYER");
  assert.equal(combineLayerAdapters({}).reason, "MISSING_BOTH_LAYERS");

  // Wrong layer slotted into database/api throws.
  assert.throws(
    () => combineLayerAdapters({ database: cleanApi, api: cleanDb }),
    /expected supportedLayer "database"/,
  );
});

test("normalized synthetic outputs integrate end-to-end with scripts/access-trials.mjs aggregator and CLI", () => {
  const apps = [];
  for (let i = 1; i <= 5; i += 1) {
    const appLabel = `app-0${i}`;
    apps.push({
      appLabel,
      ownershipModel: i <= 3 ? "personal" : "team",
      tasks: [
        { taskLabel: `${appLabel}-clean`, caseKind: "clean", layer: "both", expectedVerdict: "pass" },
        {
          taskLabel: `${appLabel}-reg`,
          caseKind: "seeded-regression",
          layer: i === 1 ? "api" : "both",
          expectedVerdict: "fail",
        },
      ],
    });
  }
  const corpus = {
    schemaVersion: "1.0.0",
    corpusId: "synth-baseline-adapters-v1",
    apps,
  };
  assert.equal(validateCorpus(corpus).ok, true);

  const trials = [];
  for (const app of apps) {
    for (const task of app.tasks) {
      const isReg = task.caseKind === "seeded-regression";
      const isApiOnlyTask = task.layer === "api";

      // luregate arm (synthetic): catches every regression cleanly.
      trials.push({
        trialLabel: `tr-${task.taskLabel}-lg`,
        taskLabel: task.taskLabel,
        arm: "luregate",
        status: "observed",
        observedVerdict: isReg ? "fail" : "pass",
        verifiedAccessLayer: true,
        staticOnly: false,
        expectationSeconds: 15,
        fixtureSeconds: 10,
        fixVerified: isReg,
        timeToVerifiedFixSeconds: isReg ? 90 : null,
        commands: 2,
        retries: 0,
      });

      // direct arm: pgrls alone (unsupported on api-only task; never counted as missed!).
      const pgrlsOut = adaptPgrlsResult(
        makePgrlsInput({
          taskLabel: task.taskLabel,
          verdict: isReg ? "fail" : "pass",
        }),
      );
      trials.push(
        toAccessTrialRecord(pgrlsOut, {
          arm: "direct",
          trialLabel: `tr-${task.taskLabel}-direct`,
          targetLayer: isApiOnlyTask ? "api" : "database",
          expectationSeconds: 20,
          fixtureSeconds: 15,
          fixVerified: isReg && !isApiOnlyTask,
          timeToVerifiedFixSeconds: isReg && !isApiOnlyTask ? 180 : null,
          commands: 3,
          retries: 0,
        }),
      );

      // combined arm: pgrls + TenantCheck (catches api-leak on app-01-reg!).
      const dbPart = adaptPgrlsResult(
        makePgrlsInput({
          taskLabel: task.taskLabel,
          verdict: isApiOnlyTask ? "pass" : isReg ? "fail" : "pass",
        }),
      );
      const apiPart = adaptTenantCheckResult(
        makeTenantCheckInput({
          taskLabel: task.taskLabel,
          verdict: isReg ? "fail" : "pass",
        }),
      );
      const combined = combineLayerAdapters({ database: dbPart, api: apiPart });
      if (isApiOnlyTask) {
        assert.equal(combined.status, "fail");
        assert.deepEqual(combined.detectedLayers, ["api"]);
      }
      trials.push(
        toAccessTrialRecord(combined, {
          arm: "combined",
          trialLabel: `tr-${task.taskLabel}-combined`,
          targetLayer: "both",
          expectationSeconds: 25,
          fixtureSeconds: 20,
          fixVerified: isReg,
          timeToVerifiedFixSeconds: isReg ? 150 : null,
          commands: 5,
          retries: 1,
        }),
      );
    }
  }

  const runs = {
    schemaVersion: "1.0.0",
    corpusId: corpus.corpusId,
    corpusSha256: computeCorpusSha256(corpus),
    recordedAt: "2026-12-21T11:00:00Z",
    selfRunOnly: true,
    cohort: "scripted",
    agentMeta: null,
    environment: {
      osLabel: "linux-x64",
      runtimeLabel: "node-22",
      isolationConfirmed: true,
    },
    toolArms: {
      luregate: { toolLabel: "luregate-synth", pinnedVersion: "0.1.0" },
      direct: { toolLabel: "pgrls-synth", pinnedVersion: PGRLS_SHA },
      combined: { toolLabel: "pgrls-tenantcheck-synth", pinnedVersion: "0.1.0" },
    },
    appSetups: apps.flatMap((app) =>
      ARMS.map((arm) => ({
        appLabel: app.appLabel,
        arm,
        status: "verified",
        prerequisiteSeconds: 60,
        installSeconds: 30,
        ruleReviewSeconds: 40,
        fixtureSetupSeconds: 30,
        executionSeconds: 20,
        verifiedAccessResult: true,
        staticOnly: false,
      })),
    ),
    trials,
  };

  assert.equal(validateRuns(runs, validateCorpus(corpus)).ok, true);
  const summary = aggregateAccessTrials(corpus, runs);

  // Unsupported API-only task on pgrls direct arm is kept separate from missed regressions.
  assert.equal(summary.arms.direct.tasks.counts.unsupported, 1);
  assert.equal(summary.arms.direct.tasks.counts.missedRegressions, 0);
  assert.equal(summary.paired.luregateVsDirect.status, "partial-unsupported");
  assert.equal(summary.paired.luregateVsDirect.counts.regressionLeftDetectedRightUnsupported, 1);
  assert.equal(summary.paired.luregateVsDirect.counts.regressionLeftOnlyDetected, 0);

  // Combined arm catches all 5 regressions (including app-01 api-leak).
  assert.equal(summary.arms.combined.tasks.counts.detectedRegressions, 5);
  assert.equal(summary.arms.combined.tasks.counts.missedRegressions, 0);
  assert.equal(summary.paired.luregateVsCombined.status, "complete");
  assert.equal(summary.milestoneGate.status, "criteria-met");
  assert.equal(summary.milestoneGate.adoptionClaim, false);

  // Verify access-trials CLI also accepts the normalized synthetic files.
  const tmpDir = mkdtempSync(join(tmpdir(), "luregate-baseline-adapters-"));
  try {
    const corpusPath = join(tmpDir, "corpus.json");
    const runsPath = join(tmpDir, "runs.json");
    writeFileSync(corpusPath, JSON.stringify(corpus), "utf8");
    writeFileSync(runsPath, JSON.stringify(runs), "utf8");
    let stdout = "";
    let stderr = "";
    const code = runAccessTrialsCli(["--corpus", corpusPath, "--runs", runsPath], {
      out: (s) => {
        stdout += s;
      },
      err: (s) => {
        stderr += s;
      },
    });
    assert.equal(code, 0, stderr);
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.milestoneGate.status, "criteria-met");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("strict validation rejects unknown fields, prototype keys, secret-like payloads, and tampered SHAs without echoing them", () => {
  const unknownKey = "super_unexpected_extra_field";
  assert.throws(
    () => adaptPgrlsResult(makePgrlsInput({ [unknownKey]: "x" })),
    (err) => {
      assert.match(err.message, /unexpected field/);
      assert.equal(err.message.includes(unknownKey), false);
      return true;
    },
  );

  assert.throws(
    () => adaptTenantCheckResult(makeTenantCheckInput({ constructor: {} })),
    /unexpected field/,
  );

  // Secret-like payloads must never pass identifier/field validation or appear in error messages.
  for (const dirty of [SYNTH_SECRET, SYNTH_BEARER, SYNTH_EMAIL, SYNTH_CRED_URL, SYNTH_JWT]) {
    assert.equal(hasSecretLikeText(dirty), true);
    assert.equal(redactSecretText(dirty).includes(dirty), false);
    assert.throws(
      () => adaptPgrlsResult(makePgrlsInput({ fixtureId: dirty })),
      (err) => {
        assert.equal(err.message.includes(dirty), false);
        return true;
      },
    );
  }

  // Tampered or non-SHA pinned revisions are rejected.
  assert.throws(
    () => adaptPgrlsResult(makePgrlsInput({ pinnedRevision: "0".repeat(40) })),
    /pinned revision for pgrls/,
  );
  assert.throws(
    () => adaptRlsAutoTestResult(makeRlsAutoTestInput({ pinnedRevision: "v0.7.1" })),
    /pinned revision for rlsautotest/,
  );
  assert.throws(
    () => adaptTenantCheckResult(makeTenantCheckInput({ pinnedRevision: PGRLS_SHA })),
    /pinned revision for TenantCheck/,
  );

  // Contradictions in API observation fields / rowIds and fixVerified timing are rejected.
  assert.throws(
    () =>
      adaptTenantCheckResult(
        makeTenantCheckInput({
          observations: [{ identityId: "alice", status: "observed", httpStatus: 200, rowIds: [], fields: ["id"] }],
        }),
      ),
    /empty if and only if rowIds is empty/,
  );
  assert.throws(
    () =>
      adaptPgrlsResult(
        makePgrlsInput({
          observations: [{ identityId: "alice", status: "observed", rowIds: [ROW_ALICE, ROW_ALICE] }],
        }),
      ),
    /duplicate rowId/,
  );
  assert.throws(
    () =>
      toAccessTrialRecord(adaptPgrlsResult(makePgrlsInput({ verdict: "fail" })), {
        arm: "direct",
        trialLabel: "tr-missing-fix-time",
        fixVerified: true,
      }),
    /timeToVerifiedFixSeconds/,
  );
});
