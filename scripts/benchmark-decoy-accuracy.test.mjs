import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { MemoryDecoyStateStore } from "@luregate/decoy";
import {
  runCli,
  runDecoyAccuracyBenchmark,
  scoreCase,
  scoreStep,
} from "./benchmark-decoy-accuracy.mjs";

const SCRIPT_PATH = fileURLToPath(new URL("./benchmark-decoy-accuracy.mjs", import.meta.url));

class NoDedupStore extends MemoryDecoyStateStore {
  claimDedupIfAbsent() {
    return { claimed: true };
  }
}

class FailingDedupStore extends MemoryDecoyStateStore {
  claimDedupIfAbsent() {
    throw new Error("synthetic dedup store failure");
  }
}

class NeverExpireStore extends MemoryDecoyStateStore {
  pruneJourneys() {
    return 0;
  }

  getJourney(tokenHash) {
    const journey = super.getJourney(tokenHash);
    if (!journey) return undefined;
    return { ...journey, expiresAtMs: Number.MAX_SAFE_INTEGER };
  }
}

test("deterministic local archived-export benchmark passes with exact counts and no leaks", async () => {
  const first = await runDecoyAccuracyBenchmark();
  const second = await runDecoyAccuracyBenchmark();
  assert.deepEqual(first, second);

  assert.equal(first.schemaVersion, 1);
  assert.equal(first.scenario, "archived-export");
  assert.equal(first.measurementScope, "local-synthetic-deterministic");
  assert.equal(first.ok, true);
  assert.deepEqual(first.totals, {
    cases: 5,
    passed: 5,
    failed: 0,
    expectedOperationalAlerts: 5,
    observedOperationalAlerts: 5,
    expectedTestAlerts: 1,
    observedTestAlerts: 1,
    missedAlerts: 0,
    falseAlerts: 0,
    expectedDuplicateSuppressions: 15,
    observedDuplicateSuppressions: 15,
    duplicateSuppressionRate: 0.7143,
    unsuppressedDuplicates: 0,
    testChannelIsolationChecks: 21,
    testChannelIsolationViolations: 0,
    unexpectedOutcomes: 0,
  });

  const serialized = JSON.stringify(first);
  assert.doesNotMatch(
    serialized,
    /lgt_|journeyId|tokenHash|archiveId|Q3-2026|Q4-2026|fixture\.invalid|webhookUrl|testSecret/i,
  );
  assert.doesNotMatch(serialized, /\b[a-f0-9]{40,64}\b/i);
});

test("CLI prints aggregated JSON and exits 0 without external access", () => {
  const output = execFileSync(process.execPath, [SCRIPT_PATH], {
    encoding: "utf8",
    env: {
      PATH: process.env.PATH,
      LUREGATE_WEBHOOK_URL: "https://must-not-be-used.invalid/op",
      LUREGATE_TEST_WEBHOOK_URL: "https://must-not-be-used.invalid/test",
      LUREGATE_TEST_SECRET: "synthetic-env-secret",
    },
  });
  const parsed = JSON.parse(output);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.scenario, "archived-export");
  assert.doesNotMatch(output, /must-not-be-used|synthetic-env-secret|lgt_|journeyId/i);
});

test("synthetic step scorer detects misses, false alerts, unsuppressed duplicates, and isolation leaks", () => {
  const missed = scoreStep({
    expectedOutcome: "alert_emitted",
    expectedChannel: "operational",
    outcome: "expired_or_unknown",
    alertStatus: null,
    operationalDelta: 0,
    testDelta: 0,
    suppressedDelta: 0,
    sentOperational: 0,
    sentTest: 0,
    sentUnknown: 0,
  });
  assert.equal(missed.missedAlerts, 1);
  assert.equal(missed.unexpectedOutcomes, 1);

  const benignFalseAlert = scoreStep({
    expectedOutcome: "silent",
    expectedChannel: null,
    outcome: "silent",
    alertStatus: "to_qualify",
    operationalDelta: 1,
    testDelta: 0,
    suppressedDelta: 0,
    sentOperational: 1,
    sentTest: 0,
    sentUnknown: 0,
  });
  assert.equal(benignFalseAlert.falseAlerts, 1);

  const unsuppressed = scoreStep({
    expectedOutcome: "deduplicated",
    expectedChannel: "operational",
    outcome: "alert_emitted",
    alertStatus: "to_qualify",
    operationalDelta: 1,
    testDelta: 0,
    suppressedDelta: 0,
    sentOperational: 1,
    sentTest: 0,
    sentUnknown: 0,
  });
  assert.equal(unsuppressed.unsuppressedDuplicates, 1);
  assert.equal(unsuppressed.falseAlerts, 1);
  assert.equal(unsuppressed.observedDuplicateSuppressions, 0);

  const testLeak = scoreStep({
    expectedOutcome: "alert_emitted",
    expectedChannel: "test",
    outcome: "alert_emitted",
    alertStatus: "to_qualify",
    operationalDelta: 1,
    testDelta: 0,
    suppressedDelta: 0,
    sentOperational: 1,
    sentTest: 0,
    sentUnknown: 0,
  });
  assert.equal(testLeak.missedAlerts, 1);
  assert.equal(testLeak.falseAlerts, 1);
  assert.equal(testLeak.testChannelIsolationViolations, 1);

  const cancelled = scoreCase("synthetic-failure-no-cancel", [
    {
      expectedOutcome: "alert_emitted",
      expectedChannel: "operational",
      outcome: "deduplicated",
      alertStatus: null,
      operationalDelta: 0,
      testDelta: 0,
      suppressedDelta: 1,
      sentOperational: 0,
      sentTest: 0,
      sentUnknown: 0,
    },
    {
      expectedOutcome: "silent",
      expectedChannel: null,
      outcome: "silent",
      alertStatus: "to_qualify",
      operationalDelta: 1,
      testDelta: 0,
      suppressedDelta: 0,
      sentOperational: 1,
      sentTest: 0,
      sentUnknown: 0,
    },
  ]);
  assert.equal(cancelled.ok, false);
  assert.equal(cancelled.missedAlerts, 1);
  assert.equal(cancelled.falseAlerts, 1);
});

test("real engine with broken dedup store fails benchmark and returns non-zero CLI exit code", async () => {
  let captured = "";
  const exitCode = await runCli({
    createStore: () => new NoDedupStore(),
    write: (text) => {
      captured += text;
    },
  });
  assert.notEqual(exitCode, 0);
  const report = JSON.parse(captured);
  assert.equal(report.ok, false);
  assert.equal(report.totals.unsuppressedDuplicates, 15);
  assert.equal(report.totals.falseAlerts, 15);
  assert.equal(report.totals.observedDuplicateSuppressions, 0);
  assert.equal(report.totals.duplicateSuppressionRate, 0);
  assert.equal(report.cases.find((c) => c.case === "repetitions")?.ok, false);
  assert.equal(report.cases.find((c) => c.case === "expired-dedup-window")?.ok, false);
});

test("real engine with failing dedup storage reports missed alerts and non-zero exit code", async () => {
  let captured = "";
  const exitCode = await runCli({
    createStore: () => new FailingDedupStore(),
    write: (text) => {
      captured += text;
    },
  });
  assert.notEqual(exitCode, 0);
  const report = JSON.parse(captured);
  assert.equal(report.ok, false);
  assert.equal(report.totals.missedAlerts, 6);
  assert.equal(report.totals.unexpectedOutcomes, 21);
  assert.equal(report.totals.observedOperationalAlerts, 0);
  assert.equal(report.totals.observedTestAlerts, 0);
});

test("real engine with non-expiring store catches expired-window false alerts", async () => {
  const report = await runDecoyAccuracyBenchmark({
    createStore: () => new NeverExpireStore(),
  });
  assert.equal(report.ok, false);
  const ttlCase = report.cases.find((c) => c.case === "expired-token-ttl");
  assert.equal(ttlCase?.ok, false);
  assert.equal(ttlCase?.falseAlerts, 2);
  assert.equal(ttlCase?.unexpectedOutcomes, 2);
});
