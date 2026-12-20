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
