import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  SCHEMA_VERSION,
  summarizeFieldPilot,
  validateFieldPilotInput,
} from "./field-pilot-summary.mjs";

const SCRIPT_PATH = fileURLToPath(new URL("./field-pilot-summary.mjs", import.meta.url));

function makeSession(overrides = {}) {
  const base = {
    cohort: "first-five",
    consent: {
      firstTimeUser: true,
      participation: true,
      maintainerPermission: true,
      publication: true,
      followUp: true,
    },
    workflowMode: "solo",
    outcome: "completed",
    abandonmentStage: null,
    elapsedSeconds: 240,
    observerHelp: false,
    firstInterpretation: {
      verdictCorrect: true,
      whatRanCorrect: true,
      unverifiedCorrect: true,
      nextActionCorrect: true,
    },
    correctInterpretationReached: true,
    followUp: {
      status: "replied",
      outcomes: ["ran-again"],
    },
  };
  return {
    ...base,
    ...overrides,
    consent: { ...base.consent, ...overrides.consent },
    firstInterpretation:
      overrides.firstInterpretation === null
        ? null
        : { ...base.firstInterpretation, ...overrides.firstInterpretation },
    followUp: { ...base.followUp, ...overrides.followUp },
  };
}

function makePayload(sessions) {
  return { schemaVersion: SCHEMA_VERSION, sessions };
}

test("summarizes a synthetic first-five cohort that meets 4/5 with dropout, follow-up overlap and non-response", () => {
  const payload = makePayload([
    makeSession({ elapsedSeconds: 180, followUp: { status: "replied", outcomes: ["ran-again", "active-in-ci"] } }),
    makeSession({
      elapsedSeconds: 300,
      workflowMode: "agent-assisted",
      firstInterpretation: { unverifiedCorrect: false },
      correctInterpretationReached: true,
      followUp: { status: "replied", outcomes: ["ran-again", "removed"] },
    }),
    makeSession({ elapsedSeconds: 220, followUp: { status: "no-response", outcomes: [] } }),
    makeSession({
      elapsedSeconds: 250,
      consent: { followUp: false },
      followUp: { status: "declined", outcomes: [] },
    }),
    makeSession({
      outcome: "abandoned",
      abandonmentStage: "setup",
      elapsedSeconds: 120,
      observerHelp: true,
      firstInterpretation: null,
      correctInterpretationReached: false,
      followUp: { status: "pending", outcomes: [] },
    }),
    makeSession({
      cohort: "additional",
      workflowMode: "agent-assisted",
      elapsedSeconds: 200,
      followUp: { status: "replied", outcomes: ["left-unused"] },
    }),
  ]);

  const summary = summarizeFieldPilot(payload);
  assert.equal(summary.scope, "public");
  assert.equal(summary.publishable, true);
  assert.equal(summary.noFreeText, true);
  assert.equal(summary.noIdentifiers, true);
  assert.deepEqual(summary.target, {
    cohort: "first-five",
    requiredMet: 4,
    requiredSample: 5,
    maxElapsedSeconds: 300,
    requireNoObserverHelp: true,
    sampleSize: 5,
    missingSessions: 0,
    met: 4,
    status: "met",
  });

  assert.deepEqual(summary.cohorts.firstFive, {
    total: 5,
    completed: 4,
    abandoned: 1,
    abandonmentStages: { setup: 1, execution: 0, interpretation: 0, other: 0 },
    observerHelp: 1,
    correctInterpretationReached: 4,
    withinFiveMinutesUnassisted: 4,
    workflowModes: { solo: 4, agentAssisted: 1 },
    elapsedSeconds: {
      all: { min: 120, median: 220, max: 300 },
      completed: { min: 180, median: 235, max: 300 },
    },
    firstInterpretation: {
      evaluated: 4,
      unreached: 1,
      allFourCorrect: 3,
      incorrectByQuestion: { verdict: 0, whatRan: 0, unverified: 1, nextAction: 0 },
    },
    followUp: {
      total: 5,
      replied: 2,
      noResponse: 1,
      declined: 1,
      pending: 1,
      outcomes: { ranAgain: 2, activeInCi: 1, leftUnused: 0, removed: 1 },
      reasons: {
        sessions: {
          replied: 2,
          withReasons: 0,
          withoutReasons: 2,
          withContinuedReasons: 0,
          withDiscontinuedReasons: 0,
          repliedWithContinuedOutcome: 2,
          repliedWithDiscontinuedOutcome: 1,
        },
        continued: {
          foundRealIssue: 0,
          clearOutput: 0,
          lowFriction: 0,
          fitsWorkflow: 0,
          confidenceCheck: 0,
          other: 0,
        },
        discontinued: {
          tooNoisy: 0,
          limitedCoverage: 0,
          setupFriction: 0,
          unclearOutput: 0,
          notNeeded: 0,
          other: 0,
        },
      },
    },
    maintainerReview: {
      sessions: {
        total: 5,
        notReviewed: 5,
        noFindings: 0,
        incomplete: 0,
        reviewed: 0,
        withFindings: 0,
      },
      findings: {
        total: 0,
        fromReviewedSessions: 0,
        fromIncompleteSessions: 0,
        byPass: { first: 0, second: 0 },
        classifications: {
          newConfirmed: 0,
          knownConfirmed: 0,
          falseAlarm: 0,
          acceptedRisk: 0,
          unresolved: 0,
        },
        wouldBlock: { yes: 0, no: 0, unsure: 0 },
      },
    },
  });

  assert.equal(summary.cohorts.additional.total, 1);
  assert.equal(summary.cohorts.additional.followUp.outcomes.leftUnused, 1);
  assert.ok(summary.warnings.some((w) => w.includes("fewer than 3 sessions")));
});

test("marks target not-met when five sessions include help, slow completion or incomplete interpretation", () => {
  const payload = makePayload([
    makeSession({ elapsedSeconds: 200 }),
    makeSession({ elapsedSeconds: 240 }),
    makeSession({ elapsedSeconds: 260, observerHelp: true }),
    makeSession({ elapsedSeconds: 301 }),
    makeSession({
      elapsedSeconds: 180,
      firstInterpretation: { verdictCorrect: false },
      correctInterpretationReached: false,
    }),
  ]);

  const summary = summarizeFieldPilot(payload);
  assert.equal(summary.target.sampleSize, 5);
  assert.equal(summary.target.met, 2);
  assert.equal(summary.target.status, "not-met");
  assert.equal(summary.cohorts.firstFive.observerHelp, 1);
  assert.equal(summary.cohorts.firstFive.firstInterpretation.incorrectByQuestion.verdict, 1);
});

test("leaves target unverified when fewer than five first-five sessions exist, including empty input", () => {
  const empty = summarizeFieldPilot(makePayload([]));
  assert.equal(empty.target.sampleSize, 0);
  assert.equal(empty.target.missingSessions, 5);
  assert.equal(empty.target.status, "unverified");
  assert.deepEqual(empty.cohorts.firstFive.elapsedSeconds.all, { min: null, median: null, max: null });

  const fourSuccesses = summarizeFieldPilot(makePayload([
    makeSession(),
    makeSession(),
    makeSession(),
    makeSession(),
  ]));
  assert.equal(fourSuccesses.target.sampleSize, 4);
  assert.equal(fourSuccesses.target.missingSessions, 1);
  assert.equal(fourSuccesses.target.met, 4);
  assert.equal(fourSuccesses.target.status, "unverified");
  assert.ok(fourSuccesses.warnings.some((w) => w.includes("4 of 5")));
});

test("rejects missing required consent and rejects publication: false in default public mode", () => {
  const cases = [
    ["firstTimeUser", makeSession({ consent: { firstTimeUser: false } })],
    ["participation", makeSession({ consent: { participation: false } })],
    ["maintainerPermission", makeSession({ consent: { maintainerPermission: false } })],
    ["publication", makeSession({ consent: { publication: false } })],
  ];

  for (const [field, session] of cases) {
    const result = validateFieldPilotInput(makePayload([session]));
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes(`consent.${field}`)), `Expected error for ${field}`);
  }

  const internal = summarizeFieldPilot(
    makePayload([makeSession({ consent: { publication: false } })]),
    { mode: "internal" },
  );
  assert.equal(internal.scope, "internal");
  assert.equal(internal.publishable, false);
  assert.equal(internal.consentSummary.publicationDeclined, 1);
  assert.ok(internal.warnings.some((w) => w.includes("do not publish")));
});

test("rejects free-text fields, identifiers, prototype keys and invalid values without echoing secrets", () => {
  const sentinel = "synthetic-private-repo-name-do-not-echo";
  const withFreeText = makeSession();
  withFreeText.notes = sentinel;
  const withIdentifier = makeSession();
  withIdentifier.participantCode = "P-01";
  const withProto = JSON.parse(`{"schemaVersion":"1.0.0","sessions":[],"__proto__":{"polluted":true}}`);

  const freeTextResult = validateFieldPilotInput(makePayload([withFreeText]));
  assert.equal(freeTextResult.ok, false);
  assert.ok(!freeTextResult.errors.join("\n").includes(sentinel));

  assert.equal(validateFieldPilotInput(makePayload([withIdentifier])).ok, false);
  assert.equal(validateFieldPilotInput(withProto).ok, false);
  assert.equal(validateFieldPilotInput({ schemaVersion: "0.9.0", sessions: [] }).ok, false);
  assert.equal(validateFieldPilotInput(null).ok, false);
  assert.equal(validateFieldPilotInput(makePayload(Array.from({ length: 6 }, () => makeSession()))).ok, false);
});

test("rejects contradictory outcome, interpretation and follow-up fields", () => {
  const badCases = [
    makeSession({ outcome: "completed", abandonmentStage: "setup" }),
    makeSession({ outcome: "completed", firstInterpretation: null }),
    makeSession({ outcome: "abandoned", abandonmentStage: null, correctInterpretationReached: false, firstInterpretation: null }),
    makeSession({ outcome: "abandoned", abandonmentStage: "execution", correctInterpretationReached: true, firstInterpretation: null }),
    makeSession({ correctInterpretationReached: false }),
    makeSession({ elapsedSeconds: -1 }),
    makeSession({ elapsedSeconds: 12.5 }),
    makeSession({ consent: { followUp: false }, followUp: { status: "no-response", outcomes: [] } }),
    makeSession({ consent: { followUp: true }, followUp: { status: "declined", outcomes: [] } }),
    makeSession({ followUp: { status: "replied", outcomes: [] } }),
    makeSession({ followUp: { status: "no-response", outcomes: ["removed"] } }),
    makeSession({ followUp: { status: "replied", outcomes: ["ran-again", "ran-again"] } }),
  ];

  for (const session of badCases) {
    const result = validateFieldPilotInput(makePayload([session]));
    assert.equal(result.ok, false, `Expected invalid session: ${JSON.stringify(session)}`);
  }
});

test("CLI outputs JSON on valid synthetic file and fails cleanly on invalid input without echoing content", () => {
  const dir = mkdtempSync(join(tmpdir(), "luregate-field-pilot-test-"));
  try {
    const validPath = join(dir, "valid.json");
    const privatePath = join(dir, "private.json");
    const invalidPath = join(dir, "invalid.json");
    const secret = "synthetic-do-not-print-in-stderr";

    writeFileSync(validPath, JSON.stringify(makePayload([makeSession()])));
    writeFileSync(privatePath, JSON.stringify(makePayload([makeSession({ consent: { publication: false } })])));
    writeFileSync(invalidPath, `{"schemaVersion":"1.0.0","sessions":[],"repo":"${secret}"}`);

    const okRun = spawnSync(process.execPath, [SCRIPT_PATH, "--input", validPath], { encoding: "utf8" });
    assert.equal(okRun.status, 0);
    const parsed = JSON.parse(okRun.stdout);
    assert.equal(parsed.target.status, "unverified");
    assert.equal(parsed.publishable, true);

    const rejectedPublic = spawnSync(process.execPath, [SCRIPT_PATH, "--input", privatePath], { encoding: "utf8" });
    assert.equal(rejectedPublic.status, 2);
    assert.match(rejectedPublic.stderr, /consent\.publication/);

    const okInternal = spawnSync(process.execPath, [SCRIPT_PATH, "--input", privatePath, "--internal"], { encoding: "utf8" });
    assert.equal(okInternal.status, 0);
    const parsedInternal = JSON.parse(okInternal.stdout);
    assert.equal(parsedInternal.scope, "internal");
    assert.equal(parsedInternal.publishable, false);

    const invalidRun = spawnSync(process.execPath, [SCRIPT_PATH, "--input", invalidPath], { encoding: "utf8" });
    assert.equal(invalidRun.status, 2);
    assert.ok(!invalidRun.stderr.includes(secret));
    assert.ok(!invalidRun.stdout);

    const badFlag = spawnSync(process.execPath, [SCRIPT_PATH, "--unknown"], { encoding: "utf8" });
    assert.equal(badFlag.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("aggregates optional maintainer reviews with distinct session states, finding classifications and denominators", () => {
  const payload = makePayload([
    makeSession(), // omitted maintainerReview -> notReviewed
    makeSession({
      maintainerReview: { status: "not-reviewed", findings: [] },
    }),
    makeSession({
      maintainerReview: { status: "no-findings", findings: [] },
    }),
    makeSession({
      maintainerReview: {
        status: "incomplete",
        findings: [
          { pass: "first", classification: "unresolved", wouldBlock: "unsure" },
        ],
      },
    }),
    makeSession({
      maintainerReview: {
        status: "reviewed",
        findings: [
          { pass: "first", classification: "new-confirmed", wouldBlock: "yes" },
          { pass: "first", classification: "new-confirmed", wouldBlock: "yes" },
          { pass: "first", classification: "known-confirmed", wouldBlock: "no" },
          { pass: "second", classification: "false-alarm", wouldBlock: "no" },
          { pass: "second", classification: "accepted-risk", wouldBlock: "unsure" },
        ],
      },
    }),
    makeSession({
      cohort: "additional",
      maintainerReview: { status: "incomplete", findings: [] },
    }),
  ]);

  const summary = summarizeFieldPilot(payload);
  assert.deepEqual(summary.cohorts.firstFive.maintainerReview, {
    sessions: {
      total: 5,
      notReviewed: 2,
      noFindings: 1,
      incomplete: 1,
      reviewed: 1,
      withFindings: 2,
    },
    findings: {
      total: 6,
      fromReviewedSessions: 5,
      fromIncompleteSessions: 1,
      byPass: { first: 4, second: 2 },
      classifications: {
        newConfirmed: 2,
        knownConfirmed: 1,
        falseAlarm: 1,
        acceptedRisk: 1,
        unresolved: 1,
      },
      wouldBlock: { yes: 2, no: 2, unsure: 2 },
    },
  });

  const ff = summary.cohorts.firstFive.maintainerReview;
  assert.equal(
    ff.sessions.notReviewed + ff.sessions.noFindings + ff.sessions.incomplete + ff.sessions.reviewed,
    ff.sessions.total,
  );
  assert.equal(
    ff.findings.fromReviewedSessions + ff.findings.fromIncompleteSessions,
    ff.findings.total,
  );
  assert.equal(ff.findings.byPass.first + ff.findings.byPass.second, ff.findings.total);
  assert.equal(
    Object.values(ff.findings.classifications).reduce((a, b) => a + b, 0),
    ff.findings.total,
  );
  assert.equal(
    Object.values(ff.findings.wouldBlock).reduce((a, b) => a + b, 0),
    ff.findings.total,
  );

  assert.deepEqual(summary.cohorts.additional.maintainerReview.sessions, {
    total: 1,
    notReviewed: 0,
    noFindings: 0,
    incomplete: 1,
    reviewed: 0,
    withFindings: 0,
  });
  assert.equal(summary.cohorts.additional.maintainerReview.findings.total, 0);
});

test("rejects invalid maintainer review fields, contradictions and free text without echoing secrets", () => {
  const sentinel = "synthetic-rule-id-or-secret-note";
  const withExtraReviewField = makeSession({
    maintainerReview: { status: "no-findings", findings: [], reason: sentinel },
  });
  const withExtraFindingField = makeSession({
    maintainerReview: {
      status: "reviewed",
      findings: [
        {
          pass: "first",
          classification: "new-confirmed",
          wouldBlock: "yes",
          rule: sentinel,
        },
      ],
    },
  });
  const withProtoFinding = makeSession({
    maintainerReview: {
      status: "reviewed",
      findings: [
        JSON.parse(
          `{"pass":"first","classification":"false-alarm","wouldBlock":"no","__proto__":{"polluted":true}}`,
        ),
      ],
    },
  });
  const withBadStatusValue = makeSession({
    maintainerReview: { status: sentinel, findings: [] },
  });

  const leakCases = [
    withExtraReviewField,
    withExtraFindingField,
    withProtoFinding,
    withBadStatusValue,
  ];
  for (const session of leakCases) {
    const result = validateFieldPilotInput(makePayload([session]));
    assert.equal(result.ok, false);
    assert.ok(!result.errors.join("\n").includes(sentinel));
  }

  const badCases = [
    makeSession({ maintainerReview: null }),
    makeSession({ maintainerReview: [] }),
    makeSession({ maintainerReview: { status: "no-findings" } }),
    makeSession({ maintainerReview: { findings: [] } }),
    makeSession({ maintainerReview: { status: "no-findings", findings: "none" } }),
    makeSession({ maintainerReview: { status: "not-reviewed", findings: [{ pass: "first", classification: "unresolved", wouldBlock: "unsure" }] } }),
    makeSession({ maintainerReview: { status: "no-findings", findings: [{ pass: "first", classification: "false-alarm", wouldBlock: "no" }] } }),
    makeSession({ maintainerReview: { status: "reviewed", findings: [] } }),
    makeSession({ maintainerReview: { status: "reviewed", findings: [null] } }),
    makeSession({ maintainerReview: { status: "reviewed", findings: [{ pass: "third", classification: "new-confirmed", wouldBlock: "yes" }] } }),
    makeSession({ maintainerReview: { status: "reviewed", findings: [{ pass: "first", classification: "critical", wouldBlock: "yes" }] } }),
    makeSession({ maintainerReview: { status: "reviewed", findings: [{ pass: "first", classification: "new-confirmed", wouldBlock: true }] } }),
    makeSession({ maintainerReview: { status: "reviewed", findings: [{ pass: "first", classification: "new-confirmed" }] } }),
  ];

  for (const session of badCases) {
    const result = validateFieldPilotInput(makePayload([session]));
    assert.equal(result.ok, false, `Expected invalid maintainerReview: ${JSON.stringify(session.maintainerReview)}`);
  }

  const privateReviewed = makeSession({
    consent: { publication: false },
    maintainerReview: {
      status: "reviewed",
      findings: [{ pass: "first", classification: "new-confirmed", wouldBlock: "yes" }],
    },
  });
  assert.equal(validateFieldPilotInput(makePayload([privateReviewed])).ok, false);
  const internal = summarizeFieldPilot(makePayload([privateReviewed]), { mode: "internal" });
  assert.equal(internal.publishable, false);
  assert.equal(internal.cohorts.firstFive.maintainerReview.findings.classifications.newConfirmed, 1);
});

test("aggregates optional follow-up reasons across legacy, absent, multiple and overlapping replies", () => {
  const payload = makePayload([
    // Legacy format: reasons omitted
    makeSession({ followUp: { status: "replied", outcomes: ["ran-again"] } }),
    // Explicitly empty reasons
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["left-unused"],
        reasons: { continued: [], discontinued: [] },
      },
    }),
    // Multiple continued reasons
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again", "active-in-ci"],
        reasons: {
          continued: ["found-real-issue", "clear-output", "low-friction", "fits-workflow"],
          discontinued: [],
        },
      },
    }),
    // Overlapping outcomes with reasons on both sides
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again", "removed"],
        reasons: {
          continued: ["confidence-check", "other"],
          discontinued: ["too-noisy", "limited-coverage", "other"],
        },
      },
    }),
    // Non-response with empty reasons allowed
    makeSession({
      followUp: {
        status: "no-response",
        outcomes: [],
        reasons: { continued: [], discontinued: [] },
      },
    }),
    // Additional cohort: declined (consent false) and replied discontinued
    makeSession({
      cohort: "additional",
      consent: { followUp: false },
      followUp: { status: "declined", outcomes: [] },
    }),
    makeSession({
      cohort: "additional",
      followUp: {
        status: "replied",
        outcomes: ["removed"],
        reasons: {
          continued: [],
          discontinued: ["setup-friction", "unclear-output", "not-needed"],
        },
      },
    }),
    // Pending with omitted reasons
    makeSession({
      cohort: "additional",
      followUp: { status: "pending", outcomes: [] },
    }),
  ]);

  const summary = summarizeFieldPilot(payload);
  assert.equal(summary.scope, "public");
  assert.equal(summary.publishable, true);
  assert.equal(summary.noFreeText, true);
  assert.equal(summary.noIdentifiers, true);

  assert.deepEqual(summary.cohorts.firstFive.followUp, {
    total: 5,
    replied: 4,
    noResponse: 1,
    declined: 0,
    pending: 0,
    outcomes: { ranAgain: 3, activeInCi: 1, leftUnused: 1, removed: 1 },
    reasons: {
      sessions: {
        replied: 4,
        withReasons: 2,
        withoutReasons: 2,
        withContinuedReasons: 2,
        withDiscontinuedReasons: 1,
        repliedWithContinuedOutcome: 3,
        repliedWithDiscontinuedOutcome: 2,
      },
      continued: {
        foundRealIssue: 1,
        clearOutput: 1,
        lowFriction: 1,
        fitsWorkflow: 1,
        confidenceCheck: 1,
        other: 1,
      },
      discontinued: {
        tooNoisy: 1,
        limitedCoverage: 1,
        setupFriction: 0,
        unclearOutput: 0,
        notNeeded: 0,
        other: 1,
      },
    },
  });

  const ffReasons = summary.cohorts.firstFive.followUp.reasons;
  assert.equal(
    ffReasons.sessions.withReasons + ffReasons.sessions.withoutReasons,
    ffReasons.sessions.replied,
  );
  assert.equal(ffReasons.sessions.replied, summary.cohorts.firstFive.followUp.replied);
  assert.ok(
    summary.warnings.some((w) => w.includes("follow-up reason bucket") && w.includes("fewer than 3")),
  );

  // Confirm no fine cross-tabulation fields are leaked
  assert.deepEqual(Object.keys(ffReasons), ["sessions", "continued", "discontinued"]);

  assert.deepEqual(summary.cohorts.additional.followUp.reasons, {
    sessions: {
      replied: 1,
      withReasons: 1,
      withoutReasons: 0,
      withContinuedReasons: 0,
      withDiscontinuedReasons: 1,
      repliedWithContinuedOutcome: 0,
      repliedWithDiscontinuedOutcome: 1,
    },
    continued: {
      foundRealIssue: 0,
      clearOutput: 0,
      lowFriction: 0,
      fitsWorkflow: 0,
      confidenceCheck: 0,
      other: 0,
    },
    discontinued: {
      tooNoisy: 0,
      limitedCoverage: 0,
      setupFriction: 1,
      unclearOutput: 1,
      notNeeded: 1,
      other: 0,
    },
  });
});

test("rejects inconsistent, duplicate, cross-category, non-replied and free-text follow-up reasons without echoing secrets", () => {
  const sentinel = "synthetic-private-followup-reason-note";
  const leakCases = [
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again"],
        reasons: { continued: [sentinel], discontinued: [] },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["removed"],
        reasons: { continued: [], discontinued: [sentinel] },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again"],
        reasons: { continued: [], discontinued: [], note: sentinel },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again"],
        reasons: JSON.parse(`{"continued":[],"discontinued":[],"__proto__":{"polluted":true}}`),
      },
    }),
  ];

  for (const session of leakCases) {
    const result = validateFieldPilotInput(makePayload([session]));
    assert.equal(result.ok, false);
    assert.ok(!result.errors.join("\n").includes(sentinel));
  }

  const badCases = [
    // Shape / type errors
    makeSession({ followUp: { status: "replied", outcomes: ["ran-again"], reasons: null } }),
    makeSession({ followUp: { status: "replied", outcomes: ["ran-again"], reasons: [] } }),
    makeSession({ followUp: { status: "replied", outcomes: ["ran-again"], reasons: { continued: [] } } }),
    makeSession({ followUp: { status: "replied", outcomes: ["ran-again"], reasons: { discontinued: [] } } }),
    makeSession({ followUp: { status: "replied", outcomes: ["ran-again"], reasons: { continued: "found-real-issue", discontinued: [] } } }),
    makeSession({ followUp: { status: "replied", outcomes: ["removed"], reasons: { continued: [], discontinued: "too-noisy" } } }),
    // Duplicates
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again"],
        reasons: { continued: ["found-real-issue", "found-real-issue"], discontinued: [] },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["removed"],
        reasons: { continued: [], discontinued: ["too-noisy", "too-noisy"] },
      },
    }),
    // Cross-category values
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again", "removed"],
        reasons: { continued: ["too-noisy"], discontinued: [] },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again", "removed"],
        reasons: { continued: [], discontinued: ["found-real-issue"] },
      },
    }),
    // Outcome/reason contradictions
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again"],
        reasons: { continued: [], discontinued: ["too-noisy"] },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["active-in-ci"],
        reasons: { continued: [], discontinued: ["not-needed"] },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["left-unused"],
        reasons: { continued: ["clear-output"], discontinued: [] },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["removed"],
        reasons: { continued: ["fits-workflow"], discontinued: [] },
      },
    }),
    // Reasons recorded on non-replied / declined follow-up
    makeSession({
      followUp: {
        status: "no-response",
        outcomes: [],
        reasons: { continued: ["low-friction"], discontinued: [] },
      },
    }),
    makeSession({
      followUp: {
        status: "pending",
        outcomes: [],
        reasons: { continued: [], discontinued: ["setup-friction"] },
      },
    }),
    makeSession({
      consent: { followUp: false },
      followUp: {
        status: "declined",
        outcomes: [],
        reasons: { continued: [], discontinued: ["not-needed"] },
      },
    }),
    makeSession({
      consent: { followUp: false },
      followUp: {
        status: "replied",
        outcomes: ["ran-again"],
        reasons: { continued: ["found-real-issue"], discontinued: [] },
      },
    }),
  ];

  for (const session of badCases) {
    const result = validateFieldPilotInput(makePayload([session]));
    assert.equal(result.ok, false, `Expected invalid followUp.reasons: ${JSON.stringify(session.followUp)}`);
  }
});

test("excludes private sessions with follow-up reasons from public mode and isolates them to internal mode", () => {
  const dir = mkdtempSync(join(tmpdir(), "luregate-field-pilot-reasons-"));
  try {
    const mixedPath = join(dir, "mixed.json");
    const publicSession = makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again"],
        reasons: { continued: ["found-real-issue"], discontinued: [] },
      },
    });
    const privateSession = makeSession({
      consent: { publication: false },
      followUp: {
        status: "replied",
        outcomes: ["removed"],
        reasons: { continued: [], discontinued: ["too-noisy"] },
      },
    });
    writeFileSync(mixedPath, JSON.stringify(makePayload([publicSession, privateSession])));

    const publicResult = validateFieldPilotInput(makePayload([publicSession, privateSession]));
    assert.equal(publicResult.ok, false);
    assert.ok(publicResult.errors.some((e) => e.includes("sessions[1].consent.publication")));

    const publicCli = spawnSync(process.execPath, [SCRIPT_PATH, "--input", mixedPath], { encoding: "utf8" });
    assert.equal(publicCli.status, 2);
    assert.equal(publicCli.stdout, "");
    assert.match(publicCli.stderr, /consent\.publication/);

    const internalCli = spawnSync(process.execPath, [SCRIPT_PATH, "--input", mixedPath, "--internal"], { encoding: "utf8" });
    assert.equal(internalCli.status, 0);
    const parsedInternal = JSON.parse(internalCli.stdout);
    assert.equal(parsedInternal.scope, "internal");
    assert.equal(parsedInternal.publishable, false);
    assert.equal(parsedInternal.consentSummary.publicationConsented, 1);
    assert.equal(parsedInternal.consentSummary.publicationDeclined, 1);
    assert.equal(parsedInternal.cohorts.firstFive.followUp.reasons.continued.foundRealIssue, 1);
    assert.equal(parsedInternal.cohorts.firstFive.followUp.reasons.discontinued.tooNoisy, 1);
    assert.ok(parsedInternal.warnings.some((w) => w.includes("do not publish")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("omits small-bucket follow-up reason warning when counts meet threshold or are zero", () => {
  const payload = makePayload([
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again"],
        reasons: { continued: ["found-real-issue"], discontinued: [] },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["ran-again"],
        reasons: { continued: ["found-real-issue"], discontinued: [] },
      },
    }),
    makeSession({
      followUp: {
        status: "replied",
        outcomes: ["active-in-ci"],
        reasons: { continued: ["found-real-issue"], discontinued: [] },
      },
    }),
  ]);

  const summary = summarizeFieldPilot(payload);
  assert.equal(summary.cohorts.firstFive.followUp.reasons.continued.foundRealIssue, 3);
  assert.ok(!summary.warnings.some((w) => w.includes("follow-up reason bucket")));
});
