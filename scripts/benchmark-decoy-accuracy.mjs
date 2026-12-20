#!/usr/bin/env node
// Deterministic local reliability benchmark for Decoy's built-in archived-export scenario.
// Uses the real @luregate/decoy engine with a controlled clock, in-memory store, and mock transport.
// Produces aggregated JSON only (no journey IDs, tokens, hashes, archive IDs, or webhook URLs).
import { resolve } from "node:path";
import {
  ARCHIVED_EXPORT_SCENARIO_ID,
  DecoyEngine,
  MemoryDecoyStateStore,
  SYNTHETIC_ARCHIVES,
} from "@luregate/decoy";

const BASE_NOW_MS = Date.UTC(2026, 0, 1, 0, 0, 0);
const OP_WEBHOOK_URL = "https://operational.fixture.invalid/webhook";
const TEST_WEBHOOK_URL = "https://test.fixture.invalid/webhook";
const UNKNOWN_ARCHIVE_ID = "unknown-synthetic-archive";
const UNKNOWN_RECEIPT_TOKEN = "lgt_synthetic_unknown_receipt";

function roundRate(value) {
  return Math.round(value * 10_000) / 10_000;
}

function computeSuppressionRate(duplicateSuppressions, emittedAlerts) {
  const total = duplicateSuppressions + emittedAlerts;
  return total > 0 ? roundRate(duplicateSuppressions / total) : null;
}

function createHarness(config, options = {}) {
  let nowMs = BASE_NOW_MS;
  const sent = [];
  const sleepDelays = [];
  const store = options.createStore ? options.createStore() : new MemoryDecoyStateStore();
  const deps = {
    now: () => nowMs,
    sleep: async (ms) => {
      sleepDelays.push(ms);
    },
    store,
    transport: {
      async send(url, payload) {
        const channel =
          url === OP_WEBHOOK_URL
            ? "operational"
            : url === TEST_WEBHOOK_URL
              ? "test"
              : "unknown";
        sent.push({ channel, status: payload.status });
        return { ok: true, statusCode: 200 };
      },
    },
  };
  const engine = options.createEngine
    ? options.createEngine(
        {
          enabled: true,
          environment: "benchmark",
          releaseVersion: "0.1.0",
          replicas: 1,
          operationalWebhookUrl: OP_WEBHOOK_URL,
          testWebhookUrl: TEST_WEBHOOK_URL,
          enableLocalInbox: false,
          ...config,
        },
        deps,
      )
    : new DecoyEngine(
        {
          enabled: true,
          environment: "benchmark",
          releaseVersion: "0.1.0",
          replicas: 1,
          operationalWebhookUrl: OP_WEBHOOK_URL,
          testWebhookUrl: TEST_WEBHOOK_URL,
          enableLocalInbox: false,
          ...config,
        },
        deps,
      );

  async function observe(fn) {
    const beforeStats = engine.getStats();
    const beforeSentLen = sent.length;
    const result = await fn();
    const afterStats = engine.getStats();
    const stepSent = sent.slice(beforeSentLen);
    return {
      outcome: result.outcome,
      alertStatus: result.alertStatus ?? null,
      operationalDelta: afterStats.operationalAlertsEmitted - beforeStats.operationalAlertsEmitted,
      testDelta: afterStats.testAlertsEmitted - beforeStats.testAlertsEmitted,
      suppressedDelta: afterStats.dedupSuppressed - beforeStats.dedupSuppressed,
      sentOperational: stepSent.filter((entry) => entry.channel === "operational").length,
      sentTest: stepSent.filter((entry) => entry.channel === "test").length,
      sentUnknown: stepSent.filter((entry) => entry.channel === "unknown").length,
    };
  }

  return {
    engine,
    observe,
    getNow: () => nowMs,
    setNow: (ms) => {
      nowMs = ms;
    },
    getSleepCount: () => sleepDelays.length,
  };
}

export function scoreStep(step) {
  const { expectedOutcome, expectedChannel = null } = step;
  let expectedOperationalAlerts = 0;
  let expectedTestAlerts = 0;
  let expectedDuplicateSuppressions = 0;
  let missedAlerts = 0;
  let falseAlerts = 0;
  let duplicateSuppressions = 0;
  let unsuppressedDuplicates = 0;
  let testChannelIsolationChecks = expectedChannel === null ? 0 : 1;
  let testChannelIsolationViolations = 0;
  let unexpectedOutcomes = 0;

  const emittedTotal = step.operationalDelta + step.testDelta;
  const sentTotal = step.sentOperational + step.sentTest + step.sentUnknown;

  if (expectedOutcome === "alert_emitted") {
    if (expectedChannel === "operational") {
      expectedOperationalAlerts = 1;
      const deliveredOk =
        step.outcome === "alert_emitted" &&
        step.operationalDelta === 1 &&
        step.sentOperational === 1;
      if (!deliveredOk && step.operationalDelta === 0) {
        missedAlerts += 1;
      } else if (step.operationalDelta > 1) {
        falseAlerts += step.operationalDelta - 1;
      } else if (step.outcome === "alert_emitted" && step.sentOperational !== 1) {
        missedAlerts += 1;
      }
      if (step.testDelta > 0 || step.sentTest > 0 || step.sentUnknown > 0 || (step.alertStatus !== null && step.alertStatus !== "to_qualify")) {
        testChannelIsolationViolations += 1;
      }
      if (step.outcome !== "alert_emitted") {
        unexpectedOutcomes += 1;
      }
    } else if (expectedChannel === "test") {
      expectedTestAlerts = 1;
      const deliveredOk =
        step.outcome === "alert_emitted" &&
        step.testDelta === 1 &&
        step.sentTest === 1;
      if (!deliveredOk && step.testDelta === 0) {
        missedAlerts += 1;
      } else if (step.testDelta > 1) {
        falseAlerts += step.testDelta - 1;
      } else if (step.outcome === "alert_emitted" && step.sentTest !== 1) {
        missedAlerts += 1;
      }
      if (step.operationalDelta > 0 || step.sentOperational > 0 || step.sentUnknown > 0 || (step.alertStatus !== null && step.alertStatus !== "self_test")) {
        testChannelIsolationViolations += 1;
        if (step.operationalDelta > 0) {
          falseAlerts += step.operationalDelta;
        }
      }
      if (step.outcome !== "alert_emitted") {
        unexpectedOutcomes += 1;
      }
    } else {
      unexpectedOutcomes += 1;
    }
  } else if (expectedOutcome === "deduplicated") {
    expectedDuplicateSuppressions = 1;
    if (step.outcome === "deduplicated" && step.suppressedDelta === 1 && emittedTotal === 0 && sentTotal === 0) {
      duplicateSuppressions += 1;
    } else {
      if (step.suppressedDelta === 1 && step.outcome === "deduplicated") {
        duplicateSuppressions += 1;
      }
      if (emittedTotal > 0 || step.outcome === "alert_emitted") {
        const extra = Math.max(1, emittedTotal);
        unsuppressedDuplicates += extra;
        falseAlerts += extra;
      }
      if (step.outcome !== "deduplicated") {
        unexpectedOutcomes += 1;
      }
    }
    if (expectedChannel === "test" && (step.operationalDelta > 0 || step.sentOperational > 0 || step.sentUnknown > 0)) {
      testChannelIsolationViolations += 1;
    } else if (expectedChannel === "operational" && (step.testDelta > 0 || step.sentTest > 0 || step.sentUnknown > 0)) {
      testChannelIsolationViolations += 1;
    }
  } else if (
    expectedOutcome === "silent" ||
    expectedOutcome === "unknown_archive" ||
    expectedOutcome === "expired_or_unknown"
  ) {
    if (emittedTotal > 0 || sentTotal > 0) {
      falseAlerts += Math.max(emittedTotal, sentTotal);
    }
    if (step.outcome !== expectedOutcome || step.suppressedDelta > 0) {
      unexpectedOutcomes += 1;
    }
  } else {
    unexpectedOutcomes += 1;
  }

  return {
    expectedOperationalAlerts,
    observedOperationalAlerts: step.operationalDelta,
    expectedTestAlerts,
    observedTestAlerts: step.testDelta,
    missedAlerts,
    falseAlerts,
    expectedDuplicateSuppressions,
    observedDuplicateSuppressions: duplicateSuppressions,
    unsuppressedDuplicates,
    testChannelIsolationChecks,
    testChannelIsolationViolations,
    unexpectedOutcomes,
  };
}

export function scoreCase(caseName, steps) {
  const agg = {
    case: caseName,
    ok: true,
    steps: steps.length,
    expectedOperationalAlerts: 0,
    observedOperationalAlerts: 0,
    expectedTestAlerts: 0,
    observedTestAlerts: 0,
    missedAlerts: 0,
    falseAlerts: 0,
    expectedDuplicateSuppressions: 0,
    observedDuplicateSuppressions: 0,
    duplicateSuppressionRate: null,
    unsuppressedDuplicates: 0,
    testChannelIsolationChecks: 0,
    testChannelIsolationViolations: 0,
    unexpectedOutcomes: 0,
  };

  for (const rawStep of steps) {
    const scored = scoreStep(rawStep);
    agg.expectedOperationalAlerts += scored.expectedOperationalAlerts;
    agg.observedOperationalAlerts += scored.observedOperationalAlerts;
    agg.expectedTestAlerts += scored.expectedTestAlerts;
    agg.observedTestAlerts += scored.observedTestAlerts;
    agg.missedAlerts += scored.missedAlerts;
    agg.falseAlerts += scored.falseAlerts;
    agg.expectedDuplicateSuppressions += scored.expectedDuplicateSuppressions;
    agg.observedDuplicateSuppressions += scored.observedDuplicateSuppressions;
    agg.unsuppressedDuplicates += scored.unsuppressedDuplicates;
    agg.testChannelIsolationChecks += scored.testChannelIsolationChecks;
    agg.testChannelIsolationViolations += scored.testChannelIsolationViolations;
    agg.unexpectedOutcomes += scored.unexpectedOutcomes;
  }

  agg.duplicateSuppressionRate = computeSuppressionRate(
    agg.observedDuplicateSuppressions,
    agg.observedOperationalAlerts + agg.observedTestAlerts,
  );
  agg.ok =
    agg.missedAlerts === 0 &&
    agg.falseAlerts === 0 &&
    agg.unsuppressedDuplicates === 0 &&
    agg.testChannelIsolationViolations === 0 &&
    agg.unexpectedOutcomes === 0 &&
    agg.observedDuplicateSuppressions === agg.expectedDuplicateSuppressions;

  return agg;
}

export function summarizeCases(cases) {
  const totals = {
    cases: cases.length,
    passed: 0,
    failed: 0,
    expectedOperationalAlerts: 0,
    observedOperationalAlerts: 0,
    expectedTestAlerts: 0,
    observedTestAlerts: 0,
    missedAlerts: 0,
    falseAlerts: 0,
    expectedDuplicateSuppressions: 0,
    observedDuplicateSuppressions: 0,
    duplicateSuppressionRate: null,
    unsuppressedDuplicates: 0,
    testChannelIsolationChecks: 0,
    testChannelIsolationViolations: 0,
    unexpectedOutcomes: 0,
  };

  for (const row of cases) {
    if (row.ok) totals.passed += 1;
    else totals.failed += 1;
    totals.expectedOperationalAlerts += row.expectedOperationalAlerts;
    totals.observedOperationalAlerts += row.observedOperationalAlerts;
    totals.expectedTestAlerts += row.expectedTestAlerts;
    totals.observedTestAlerts += row.observedTestAlerts;
    totals.missedAlerts += row.missedAlerts;
    totals.falseAlerts += row.falseAlerts;
    totals.expectedDuplicateSuppressions += row.expectedDuplicateSuppressions;
    totals.observedDuplicateSuppressions += row.observedDuplicateSuppressions;
    totals.unsuppressedDuplicates += row.unsuppressedDuplicates;
    totals.testChannelIsolationChecks += row.testChannelIsolationChecks;
    totals.testChannelIsolationViolations += row.testChannelIsolationViolations;
    totals.unexpectedOutcomes += row.unexpectedOutcomes;
  }

  totals.duplicateSuppressionRate = computeSuppressionRate(
    totals.observedDuplicateSuppressions,
    totals.observedOperationalAlerts + totals.observedTestAlerts,
  );

  return totals;
}

async function runBenignCase(options) {
  const archiveId = SYNTHETIC_ARCHIVES[0].id;
  const h = createHarness({ tokenTtlSeconds: 600, dedupWindowSeconds: 600 }, options);
  const steps = [];

  for (let i = 0; i < 5; i++) {
    const obs = await h.observe(async () => {
      h.engine.recordNoticeView();
      return { outcome: "silent" };
    });
    steps.push({ expectedOutcome: "silent", ...obs });
  }

  const issueValid = await h.observe(async () => {
    const issued = h.engine.issueReceipt({ archiveId, isTestChannel: false });
    return { outcome: issued.ok ? "silent" : issued.reason ?? "error" };
  });
  steps.push({ expectedOutcome: "silent", ...issueValid });

  const issueUnknown = await h.observe(async () => {
    const issued = h.engine.issueReceipt({ archiveId: UNKNOWN_ARCHIVE_ID, isTestChannel: false });
    return { outcome: issued.ok ? "unexpected_ok" : issued.reason ?? "error" };
  });
  steps.push({ expectedOutcome: "unknown_archive", ...issueUnknown });

  const redeemUnknown = await h.observe(async () => {
    const res = await h.engine.redeemReceipt(UNKNOWN_RECEIPT_TOKEN);
    return { outcome: res.outcome, alertStatus: res.alert?.status };
  });
  steps.push({ expectedOutcome: "expired_or_unknown", ...redeemUnknown });

  return scoreCase("benign-actions", steps);
}

async function runRepetitionsCase(options) {
  const archiveId = SYNTHETIC_ARCHIVES[0].id;
  const h = createHarness({ tokenTtlSeconds: 600, dedupWindowSeconds: 600 }, options);
  const steps = [];

  const issued = h.engine.issueReceipt({ archiveId, isTestChannel: false });
  if (!issued.ok) {
    steps.push({
      expectedOutcome: "alert_emitted",
      expectedChannel: "operational",
      outcome: issued.reason ?? "error",
      alertStatus: null,
      operationalDelta: 0,
      testDelta: 0,
      suppressedDelta: 0,
      sentOperational: 0,
      sentTest: 0,
      sentUnknown: 0,
    });
    return scoreCase("repetitions", steps);
  }

  for (let i = 0; i < 10; i++) {
    const obs = await h.observe(async () => {
      const res = await h.engine.redeemReceipt(issued.receiptToken);
      return { outcome: res.outcome, alertStatus: res.alert?.status };
    });
    steps.push({
      expectedOutcome: i === 0 ? "alert_emitted" : "deduplicated",
      expectedChannel: "operational",
      ...obs,
    });
  }

  return scoreCase("repetitions", steps);
}

async function runTestChannelIsolationCase(options) {
  const archiveId = SYNTHETIC_ARCHIVES[0].id;
  const h = createHarness({ tokenTtlSeconds: 600, dedupWindowSeconds: 600 }, options);
  const steps = [];

  const issuedTest = h.engine.issueReceipt({ archiveId, isTestChannel: true });
  if (!issuedTest.ok) {
    steps.push({
      expectedOutcome: "alert_emitted",
      expectedChannel: "test",
      outcome: issuedTest.reason ?? "error",
      alertStatus: null,
      operationalDelta: 0,
      testDelta: 0,
      suppressedDelta: 0,
      sentOperational: 0,
      sentTest: 0,
      sentUnknown: 0,
    });
  } else {
    for (let i = 0; i < 5; i++) {
      const obs = await h.observe(async () => {
        const res = await h.engine.redeemReceipt(issuedTest.receiptToken);
        return { outcome: res.outcome, alertStatus: res.alert?.status };
      });
      steps.push({
        expectedOutcome: i === 0 ? "alert_emitted" : "deduplicated",
        expectedChannel: "test",
        ...obs,
      });
    }
  }

  const issuedOp = h.engine.issueReceipt({ archiveId, isTestChannel: false });
  if (!issuedOp.ok) {
    steps.push({
      expectedOutcome: "alert_emitted",
      expectedChannel: "operational",
      outcome: issuedOp.reason ?? "error",
      alertStatus: null,
      operationalDelta: 0,
      testDelta: 0,
      suppressedDelta: 0,
      sentOperational: 0,
      sentTest: 0,
      sentUnknown: 0,
    });
  } else {
    const obs = await h.observe(async () => {
      const res = await h.engine.redeemReceipt(issuedOp.receiptToken);
      return { outcome: res.outcome, alertStatus: res.alert?.status };
    });
    steps.push({
      expectedOutcome: "alert_emitted",
      expectedChannel: "operational",
      ...obs,
    });
  }

  return scoreCase("test-channel-isolation", steps);
}

async function runExpiredTokenTtlCase(options) {
  const archiveId = SYNTHETIC_ARCHIVES[0].id;
  const ttlSeconds = 60;
  const ttlMs = ttlSeconds * 1000;
  const h = createHarness({ tokenTtlSeconds: ttlSeconds, dedupWindowSeconds: 600 }, options);
  const steps = [];

  const probes = [
    { startMs: BASE_NOW_MS, redeemOffsetMs: ttlMs - 1, expectedOutcome: "alert_emitted", expectedChannel: "operational" },
    { startMs: BASE_NOW_MS + 100_000, redeemOffsetMs: ttlMs, expectedOutcome: "expired_or_unknown", expectedChannel: null },
    { startMs: BASE_NOW_MS + 200_000, redeemOffsetMs: ttlMs + 1, expectedOutcome: "expired_or_unknown", expectedChannel: null },
  ];

  for (const probe of probes) {
    h.setNow(probe.startMs);
    const issued = h.engine.issueReceipt({ archiveId, isTestChannel: false });
    if (!issued.ok) {
      steps.push({
        expectedOutcome: probe.expectedOutcome,
        expectedChannel: probe.expectedChannel,
        outcome: issued.reason ?? "error",
        alertStatus: null,
        operationalDelta: 0,
        testDelta: 0,
        suppressedDelta: 0,
        sentOperational: 0,
        sentTest: 0,
        sentUnknown: 0,
      });
      continue;
    }
    h.setNow(probe.startMs + probe.redeemOffsetMs);
    const obs = await h.observe(async () => {
      const res = await h.engine.redeemReceipt(issued.receiptToken);
      return { outcome: res.outcome, alertStatus: res.alert?.status };
    });
    steps.push({
      expectedOutcome: probe.expectedOutcome,
      expectedChannel: probe.expectedChannel,
      ...obs,
    });
  }

  return scoreCase("expired-token-ttl", steps);
}

async function runExpiredDedupWindowCase(options) {
  const archiveId = SYNTHETIC_ARCHIVES[0].id;
  const dedupSeconds = 120;
  const dedupMs = dedupSeconds * 1000;
  const h = createHarness({ tokenTtlSeconds: 600, dedupWindowSeconds: dedupSeconds }, options);
  const steps = [];

  const issued = h.engine.issueReceipt({ archiveId, isTestChannel: false });
  if (!issued.ok) {
    steps.push({
      expectedOutcome: "alert_emitted",
      expectedChannel: "operational",
      outcome: issued.reason ?? "error",
      alertStatus: null,
      operationalDelta: 0,
      testDelta: 0,
      suppressedDelta: 0,
      sentOperational: 0,
      sentTest: 0,
      sentUnknown: 0,
    });
    return scoreCase("expired-dedup-window", steps);
  }

  const offsets = [
    { offsetMs: 0, expectedOutcome: "alert_emitted" },
    { offsetMs: dedupMs - 1, expectedOutcome: "deduplicated" },
    { offsetMs: dedupMs, expectedOutcome: "alert_emitted" },
    { offsetMs: dedupMs + 1, expectedOutcome: "deduplicated" },
  ];

  for (const entry of offsets) {
    h.setNow(BASE_NOW_MS + entry.offsetMs);
    const obs = await h.observe(async () => {
      const res = await h.engine.redeemReceipt(issued.receiptToken);
      return { outcome: res.outcome, alertStatus: res.alert?.status };
    });
    steps.push({
      expectedOutcome: entry.expectedOutcome,
      expectedChannel: "operational",
      ...obs,
    });
  }

  return scoreCase("expired-dedup-window", steps);
}

export async function runDecoyAccuracyBenchmark(options = {}) {
  const cases = [
    await runBenignCase(options),
    await runRepetitionsCase(options),
    await runTestChannelIsolationCase(options),
    await runExpiredTokenTtlCase(options),
    await runExpiredDedupWindowCase(options),
  ];
  const totals = summarizeCases(cases);
  return {
    schemaVersion: 1,
    benchmark: "decoy-accuracy-local",
    scenario: ARCHIVED_EXPORT_SCENARIO_ID,
    measurementScope: "local-synthetic-deterministic",
    ok: totals.failed === 0,
    totals,
    cases,
  };
}

export async function runCli(options = {}) {
  const report = await runDecoyAccuracyBenchmark(options);
  const write = options.write ?? ((text) => process.stdout.write(text));
  write(`${JSON.stringify(report, null, 2)}\n`);
  return report.ok ? 0 : 2;
}

if (process.argv[1] && resolve(process.argv[1]) === import.meta.filename) {
  process.exitCode = await runCli();
}
