import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { createDecoyServer, DecoyEngine, formatWebhookBody, SYNTHETIC_ARCHIVES } from "../packages/decoy/dist/index.js";
import { verifyTestReceipt } from "./verify-test-receipt.mjs";

const SCRIPT_PATH = fileURLToPath(new URL("./verify-test-receipt.mjs", import.meta.url));

function makeTempDir() {
  return mkdtempSync(join(tmpdir(), "luregate-test-receipt-"));
}

function writeJson(dir, name, value) {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value, null, 2), "utf8");
  return path;
}

function runVerifier(args) {
  return spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function assertNoSentinels(output, sentinels, context) {
  for (const sentinel of sentinels) {
    assert.equal(output.includes(sentinel), false, `${context} leaked a forbidden sentinel value`);
  }
}

async function startLoopbackWebhookReceiver() {
  const received = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const receivedAt = new Date().toISOString();
    const rawBody = Buffer.concat(chunks).toString("utf8");
    received.push({
      method: req.method,
      path: req.url,
      receivedAt,
      rawBody,
      payload: JSON.parse(rawBody),
    });
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return {
    server,
    url: `http://127.0.0.1:${addr.port}/webhook`,
    received,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

async function captureRealSelfTestFixture(options = {}) {
  const testSecret = options.testSecret ?? "sentinel-ci-secret-xyz987";
  const testWebhookPathToken = "sentinel-test-hook-path-abc123";
  const opWebhookPathToken = "sentinel-op-hook-path-def456";
  const opReceiver = await startLoopbackWebhookReceiver();
  const testReceiver = await startLoopbackWebhookReceiver();
  const engine = new DecoyEngine({
    enabled: true,
    environment: options.environment ?? "staging",
    releaseVersion: options.releaseVersion ?? "1.4.2",
    testSecret,
    testWebhookUrl: `${testReceiver.url}/${testWebhookPathToken}`,
    operationalWebhookUrl: `${opReceiver.url}/${opWebhookPathToken}`,
    webhookFormat: "json",
  });
  const decoyServer = createDecoyServer(engine);
  await new Promise((resolve) => decoyServer.listen(0, "127.0.0.1", resolve));
  const addr = decoyServer.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    let opAlert = null;
    if (options.triggerOperationalFirst) {
      const reqRes = await fetch(`${baseUrl}/decoy/export-archive/request`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0].id }),
      });
      const { receiptToken } = await reqRes.json();
      await fetch(`${baseUrl}/decoy/export-archive/redeem`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ receiptToken }),
      });
      assert.equal(opReceiver.received.length, 1);
      opAlert = opReceiver.received[0];
    }

    let exerciseAlert = null;
    if (options.triggerExercise) {
      const exRes = await fetch(`${baseUrl}/decoy/exercise`, {
        method: "POST",
        headers: { "x-luregate-test-secret": testSecret },
      });
      assert.equal(exRes.status, 200);
      exerciseAlert = opReceiver.received.at(-1);
    }

    const stRes = await fetch(`${baseUrl}/decoy/self-test`, {
      method: "POST",
      headers: { "x-luregate-test-secret": testSecret },
    });
    assert.equal(stRes.status, 200);
    const selfTest = await stRes.json();
    assert.equal(testReceiver.received.length, 1);

    return {
      selfTest,
      receipt: testReceiver.received[0].payload,
      envelope: {
        receivedAt: testReceiver.received[0].receivedAt,
        payload: testReceiver.received[0].payload,
      },
      opAlert,
      exerciseAlert,
      sentinels: [
        testSecret,
        testWebhookPathToken,
        opWebhookPathToken,
        testReceiver.url,
        opReceiver.url,
      ],
    };
  } finally {
    await new Promise((resolve) => decoyServer.close(() => resolve()));
    await testReceiver.close();
    await opReceiver.close();
  }
}

test("verifies a real loopback POST /decoy/self-test response against the real generic webhook payload and envelope", async () => {
  const dir = makeTempDir();
  try {
    const fixture = await captureRealSelfTestFixture({ triggerOperationalFirst: true });
    assert.equal(fixture.selfTest.operationalAlertsEmitted, 1);

    const selfTestPath = writeJson(dir, "self-test-secret-name.json", fixture.selfTest);
    const receiptPath = writeJson(dir, "receipt-raw.json", fixture.receipt);
    const envelopePath = writeJson(dir, "receipt-envelope.json", fixture.envelope);
    const sentinels = [...fixture.sentinels, dir, selfTestPath, receiptPath, envelopePath, "self-test-secret-name.json"];

    const rawRun = runVerifier([
      "--self-test",
      selfTestPath,
      "--receipt",
      receiptPath,
      "--expect-version",
      "1.4.2",
      "--expect-environment",
      "staging",
      "--expect-scenario",
      "archived-export",
    ]);
    assert.equal(rawRun.status, 0, rawRun.stderr || rawRun.stdout);
    assertNoSentinels(`${rawRun.stdout}\n${rawRun.stderr}`, sentinels, "raw-pass");
    const rawJson = JSON.parse(rawRun.stdout);
    assert.equal(rawJson.verified, true);
    assert.equal(rawJson.verdict, "verified");
    assert.equal(rawJson.summary.channel, "test");
    assert.equal(rawJson.summary.status, "self_test");
    assert.equal(rawJson.summary.receiptFormat, "generic-json");
    assert.match(fixture.selfTest.journeyId, /^[0-9a-f]{32}$/);
    assert.equal(rawJson.summary.journeyId, fixture.selfTest.journeyId);
    assert.equal(rawJson.summary.eventTimestamp, fixture.receipt.timeline.at(-1).timestamp);
    assert.equal(rawJson.summary.receiptTimestamp, null);
    assert.equal(rawJson.summary.receiptAgeMs, null);
    assert.equal(verifyTestReceipt(fixture.selfTest, fixture.receipt, { nowMs: 1e30 }).verified, false);
    assert.equal(verifyTestReceipt({}, {}).checks.testChannelOnly, false);
    assert.equal(rawJson.summary.scenario, "archived-export");
    assert.ok(rawJson.limits.some((l) => /human receipt/i.test(l)));
    assert.ok(rawJson.limits.some((l) => /operational channel/i.test(l)));

    const envRun = runVerifier([
      "--self-test",
      selfTestPath,
      "--receipt",
      envelopePath,
      "--expect-version",
      "1.4.2",
      "--expect-environment",
      "staging",
    ]);
    assert.equal(envRun.status, 0, envRun.stderr || envRun.stdout);
    assertNoSentinels(`${envRun.stdout}\n${envRun.stderr}`, sentinels, "envelope-pass");
    const envJson = JSON.parse(envRun.stdout);
    assert.equal(envJson.verified, true);
    assert.equal(envJson.summary.receiptFormat, "generic-json-envelope");
    assert.equal(envJson.summary.receiptTimestamp, fixture.envelope.receivedAt);
    assert.ok(Number.isFinite(envJson.summary.receiptAgeMs));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rejects real operational (to_qualify) and exercise payloads captured from the loopback Decoy server", async () => {
  const dir = makeTempDir();
  try {
    const fixture = await captureRealSelfTestFixture({
      triggerOperationalFirst: true,
      triggerExercise: true,
    });
    const selfTestPath = writeJson(dir, "self-test.json", fixture.selfTest);
    const opPath = writeJson(dir, "op-receipt.json", fixture.opAlert.payload);
    const exPath = writeJson(dir, "exercise-receipt.json", fixture.exerciseAlert.payload);
    const tamperedExPath = writeJson(dir, "tampered-ex.json", {
      ...fixture.receipt,
      journeyId: fixture.exerciseAlert.payload.journeyId,
    });
    const selfTestTamperedEx = writeJson(dir, "st-tampered-ex.json", {
      ...fixture.selfTest,
      journeyId: fixture.exerciseAlert.payload.journeyId,
    });

    const opRun = runVerifier(["--self-test", selfTestPath, "--receipt", opPath]);
    assert.equal(opRun.status, 1);
    assert.ok(JSON.parse(opRun.stdout).errors.some((e) => e.code === "OPERATIONAL_CHANNEL_FORBIDDEN"));
    assertNoSentinels(`${opRun.stdout}\n${opRun.stderr}`, [...fixture.sentinels, dir], "op-reject");

    const exRun = runVerifier(["--self-test", selfTestPath, "--receipt", exPath]);
    assert.equal(exRun.status, 1);
    assert.ok(JSON.parse(exRun.stdout).errors.some((e) => e.code === "OPERATIONAL_CHANNEL_FORBIDDEN"));
    assertNoSentinels(`${exRun.stdout}\n${exRun.stderr}`, [...fixture.sentinels, dir], "ex-reject");

    const tamperedRun = runVerifier(["--self-test", selfTestTamperedEx, "--receipt", tamperedExPath]);
    assert.equal(tamperedRun.status, 1);
    assert.ok(JSON.parse(tamperedRun.stdout).errors.some((e) => e.code === "OPERATIONAL_CHANNEL_FORBIDDEN"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rejects plain 2xx acknowledgements, reused self-test JSON, and Slack/Discord payloads", async () => {
  const fixture = await captureRealSelfTestFixture();
  const dir = makeTempDir();
  try {
    const selfTestPath = writeJson(dir, "self-test.json", fixture.selfTest);
    const slackBody = formatWebhookBody("https://hooks.slack.com/services/T0/B0/SECRET", fixture.receipt);
    const discordBody = formatWebhookBody("https://discord.com/api/webhooks/123/SECRET", fixture.receipt);

    const cases = [
      ["status-obj", { status: 200 }, "RECEIPT_STATUS_ONLY"],
      ["statusCode-obj", { statusCode: 200 }, "RECEIPT_STATUS_ONLY"],
      ["ok-delivered", { ok: true, delivered: true }, "RECEIPT_STATUS_ONLY"],
      ["empty-obj", {}, "RECEIPT_STATUS_ONLY"],
      ["bare-number", 200, "RECEIPT_STATUS_ONLY"],
      ["bare-string", "OK", "RECEIPT_STATUS_ONLY"],
      ["reused-self-test", fixture.selfTest, "RECEIPT_REUSES_SELF_TEST"],
      ["slack", slackBody, "RECEIPT_UNSUPPORTED_FORMAT"],
      ["discord", discordBody, "RECEIPT_UNSUPPORTED_FORMAT"],
    ];

    for (const [label, body, expectedCode] of cases) {
      const receiptPath = writeJson(dir, `${label}.json`, body);
      const run = runVerifier(["--self-test", selfTestPath, "--receipt", receiptPath]);
      assert.equal(run.status, 1, `${label} should fail with exit 1`);
      const out = JSON.parse(run.stdout);
      assert.equal(out.verified, false);
      assert.ok(
        out.errors.some((e) => e.code === expectedCode),
        `${label}: expected ${expectedCode}, got ${JSON.stringify(out.errors)}`,
      );
      assertNoSentinels(`${run.stdout}\n${run.stderr}`, [...fixture.sentinels, dir, "SECRET"], label);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("rejects missing fields, correlation mismatches, and invalid self-test delivery metadata", async () => {
  const fixture = await captureRealSelfTestFixture();
  const baseNow = Date.parse(fixture.selfTest.delivery.timestamp);

  const checkFails = (label, st, rec, opts, expectedCode) => {
    const res = verifyTestReceipt(st, rec, { nowMs: baseNow, ...opts });
    assert.equal(res.verified, false, `${label} should fail`);
    assert.ok(
      res.errors.some((e) => e.code === expectedCode),
      `${label}: expected ${expectedCode}, got ${JSON.stringify(res.errors)}`,
    );
  };

  checkFails(
    "journey-mismatch",
    fixture.selfTest,
    { ...fixture.receipt, journeyId: fixture.receipt.journeyId === "AAA" ? "BBB" : "AAA" },
    {},
    "JOURNEY_ID_MISMATCH",
  );
  checkFails(
    "version-mismatch",
    fixture.selfTest,
    { ...fixture.receipt, releaseVersion: "9.9.9" },
    {},
    "RELEASE_VERSION_MISMATCH",
  );
  checkFails(
    "expected-version-mismatch",
    fixture.selfTest,
    fixture.receipt,
    { expectVersion: "2.0.0" },
    "EXPECTED_VERSION_MISMATCH",
  );
  checkFails(
    "environment-mismatch",
    fixture.selfTest,
    { ...fixture.receipt, environment: "production" },
    {},
    "ENVIRONMENT_MISMATCH",
  );
  checkFails(
    "expected-environment-mismatch",
    fixture.selfTest,
    fixture.receipt,
    { expectEnvironment: "production" },
    "EXPECTED_ENVIRONMENT_MISMATCH",
  );
  checkFails(
    "scenario-mismatch",
    fixture.selfTest,
    { ...fixture.receipt, scenario: "mcp-ghost-tool" },
    {},
    "SCENARIO_MISMATCH",
  );
  checkFails(
    "self-test-not-ok",
    { ...fixture.selfTest, ok: false },
    fixture.receipt,
    {},
    "SELF_TEST_NOT_OK",
  );
  checkFails(
    "self-test-operational-target",
    { ...fixture.selfTest, delivery: { ...fixture.selfTest.delivery, target: "operational" } },
    fixture.receipt,
    {},
    "OPERATIONAL_CHANNEL_FORBIDDEN",
  );
  checkFails(
    "self-test-delivery-failed",
    { ...fixture.selfTest, delivery: { ...fixture.selfTest.delivery, delivered: false } },
    fixture.receipt,
    {},
    "SELF_TEST_DELIVERY_FAILED",
  );
  checkFails(
    "self-test-non-2xx-status",
    { ...fixture.selfTest, delivery: { ...fixture.selfTest.delivery, statusCode: 502 } },
    fixture.receipt,
    {},
    "SELF_TEST_INVALID_STATUS_CODE",
  );
  checkFails(
    "self-test-missing-delivery",
    { ...fixture.selfTest, delivery: undefined },
    fixture.receipt,
    {},
    "SELF_TEST_MISSING_DELIVERY",
  );
  checkFails(
    "receipt-missing-timeline",
    fixture.selfTest,
    { ...fixture.receipt, timeline: [] },
    {},
    "RECEIPT_MISSING_TIMELINE",
  );
  checkFails(
    "receipt-missing-presented-stage",
    fixture.selfTest,
    { ...fixture.receipt, timeline: [fixture.receipt.timeline[0]] },
    {},
    "RECEIPT_MISSING_PRESENTED_STAGE",
  );
  checkFails(
    "receipt-missing-note",
    fixture.selfTest,
    { ...fixture.receipt, note: "   " },
    {},
    "RECEIPT_MISSING_FIELD",
  );
  checkFails(
    "receipt-bad-schema-version",
    fixture.selfTest,
    { ...fixture.receipt, schemaVersion: "0.2.0" },
    {},
    "RECEIPT_INVALID_SCHEMA_VERSION",
  );
  checkFails(
    "receipt-envelope-missing-received-at",
    fixture.selfTest,
    { payload: fixture.receipt },
    {},
    "RECEIPT_MISSING_RECEIVED_AT",
  );
});

test("enforces freshness, clock skew, calendar validity, monotonicity, causality, and delivery delay bounds", async () => {
  const fixture = await captureRealSelfTestFixture();
  const baseMs = Date.parse(fixture.selfTest.delivery.timestamp);
  const iso = (offsetMs) => new Date(baseMs + offsetMs).toISOString();

  const staleRes = verifyTestReceipt(fixture.selfTest, fixture.receipt, {
    nowMs: baseMs + 301_000,
    maxAgeSeconds: 300,
  });
  assert.equal(staleRes.verified, false);
  assert.ok(staleRes.errors.some((e) => e.code === "SELF_TEST_TIMESTAMP_STALE"));
  assert.ok(staleRes.errors.some((e) => e.code === "RECEIPT_TIMESTAMP_STALE"));

  const futureRes = verifyTestReceipt(fixture.selfTest, fixture.receipt, {
    nowMs: baseMs - 10_000,
    maxSkewSeconds: 0,
  });
  assert.equal(futureRes.verified, false);
  assert.ok(futureRes.errors.some((e) => e.code === "SELF_TEST_TIMESTAMP_IN_FUTURE"));

  const invalidDateRes = verifyTestReceipt(
    { ...fixture.selfTest, delivery: { ...fixture.selfTest.delivery, timestamp: "2026-02-30T12:00:00.000Z" } },
    fixture.receipt,
    { nowMs: baseMs },
  );
  assert.equal(invalidDateRes.verified, false);
  assert.ok(invalidDateRes.errors.some((e) => e.code === "SELF_TEST_INVALID_TIMESTAMP"));

  const noTzRes = verifyTestReceipt(
    fixture.selfTest,
    { receivedAt: "2026-12-20T12:00:00", payload: fixture.receipt },
    { nowMs: baseMs },
  );
  assert.equal(noTzRes.verified, false);
  assert.ok(noTzRes.errors.some((e) => e.code === "RECEIPT_INVALID_TIMESTAMP"));

  const nonMonotonic = {
    ...fixture.receipt,
    timeline: [
      { stage: "notice_viewed", timestamp: iso(-1_000) },
      { stage: "receipt_issued", timestamp: iso(-2_000) },
      { stage: "receipt_presented", timestamp: iso(-500) },
    ],
  };
  const orderRes = verifyTestReceipt(fixture.selfTest, nonMonotonic, { nowMs: baseMs });
  assert.equal(orderRes.verified, false);
  assert.ok(orderRes.errors.some((e) => e.code === "RECEIPT_TIMELINE_ORDER"));

  const causalityRes = verifyTestReceipt(
    { ...fixture.selfTest, delivery: { ...fixture.selfTest.delivery, timestamp: iso(-10_000) } },
    { receivedAt: iso(-5_000), payload: { ...fixture.receipt, timeline: [{ stage: "receipt_presented", timestamp: iso(-1_000) }] } },
    { nowMs: baseMs },
  );
  assert.equal(causalityRes.verified, false);
  assert.ok(causalityRes.errors.some((e) => e.code === "TIMELINE_AFTER_DELIVERY"));
  assert.ok(causalityRes.errors.some((e) => e.code === "RECEIPT_BEFORE_EVENT"));
  assert.ok(causalityRes.errors.some((e) => e.code === "DELIVERY_BEFORE_RECEIPT"));

  const delayRes = verifyTestReceipt(
    { ...fixture.selfTest, delivery: { ...fixture.selfTest.delivery, timestamp: iso(0) } },
    { ...fixture.receipt, timeline: [{ stage: "receipt_presented", timestamp: iso(-90_000) }] },
    { nowMs: baseMs, maxAgeSeconds: 300, maxDeliveryDelaySeconds: 60 },
  );
  assert.equal(delayRes.verified, false);
  assert.ok(delayRes.errors.some((e) => e.code === "DELIVERY_DELAY_EXCEEDED"));
});

test("never leaks CLI paths, missing-file errors, note contents, or secret-like values", async () => {
  const dir = makeTempDir();
  try {
    const missingPath = join(dir, "does-not-exist-secret-path.json");
    const missingRun = runVerifier(["--self-test", missingPath, "--receipt", missingPath]);
    assert.equal(missingRun.status, 2);
    assertNoSentinels(`${missingRun.stdout}\n${missingRun.stderr}`, [dir, missingPath, "does-not-exist-secret-path.json"], "missing-file");

    const usageRun = runVerifier([]);
    assert.equal(usageRun.status, 2);
    assert.ok(JSON.parse(usageRun.stderr).errors.some((e) => e.code === "CLI_USAGE_ERROR"));

    const oversizedPath = join(dir, "huge-secret-name.json");
    writeFileSync(oversizedPath, JSON.stringify({ pad: "x".repeat(70_000) }), "utf8");
    const hugeRun = runVerifier(["--self-test", oversizedPath, "--receipt", oversizedPath]);
    assert.equal(hugeRun.status, 2);
    assertNoSentinels(`${hugeRun.stdout}\n${hugeRun.stderr}`, [dir, oversizedPath, "huge-secret-name.json"], "oversized-file");

    const fixture = await captureRealSelfTestFixture();
    const leakedNote = "SECRET_NOTE_VALUE_98765";
    const leakedToken = "lgt_abcdef0123456789abcdef";
    const secretUrl = "https://hooks.slack.com/services/T111/B222/RAWWEBHOOKSECRET";
    const stPath = writeJson(dir, "st-leak.json", {
      ...fixture.selfTest,
      environment: secretUrl,
      extraSecret: leakedToken,
    });
    const recPath = writeJson(dir, "rec-leak.json", {
      ...fixture.receipt,
      environment: secretUrl,
      note: leakedNote,
      actionChecklist: [leakedToken],
      extraSecret: secretUrl,
    });
    const leakRun = runVerifier(["--self-test", stPath, "--receipt", recPath]);
    assert.equal(leakRun.status, 1);
    assertNoSentinels(
      `${leakRun.stdout}\n${leakRun.stderr}`,
      [dir, stPath, recPath, leakedNote, leakedToken, secretUrl, "RAWWEBHOOKSECRET", ...fixture.sentinels],
      "secret-in-fields",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
