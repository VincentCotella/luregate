import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createDecoyServer, DecoyEngine, formatWebhookBody, SYNTHETIC_ARCHIVES } from "./index.js";

test("simple notice views emit 0 alerts and 10 replays of a receipt produce 1 alert", async () => {
  const sentUrls: string[] = [];
  const engine = new DecoyEngine(
    {
      enabled: true,
      environment: "staging",
      releaseVersion: "1.4.2",
      operationalWebhookUrl: "https://webhook.local/op",
      testWebhookUrl: "https://webhook.local/test",
    },
    {
      transport: {
        async send(url) {
          sentUrls.push(url);
          return { ok: true, statusCode: 200 };
        },
      },
    },
  );

  for (let i = 0; i < 5; i++) {
    engine.recordNoticeView();
  }
  assert.equal(engine.getStats().operationalAlertsEmitted, 0);
  assert.equal(sentUrls.length, 0);

  const issued = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(issued.ok, true);
  if (!issued.ok) return;
  assert.equal(engine.getStats().operationalAlertsEmitted, 0);

  const first = await engine.redeemReceipt(issued.receiptToken);
  assert.equal(first.outcome, "alert_emitted");
  assert.equal(first.alert?.status, "to_qualify");
  assert.equal(first.delivery?.delivered, true);

  for (let i = 0; i < 9; i++) {
    const replay = await engine.redeemReceipt(issued.receiptToken);
    assert.equal(replay.outcome, "deduplicated");
  }

  assert.equal(engine.getStats().operationalAlertsEmitted, 1);
  assert.equal(engine.getStats().dedupSuppressed, 9);
  assert.deepEqual(sentUrls, ["https://webhook.local/op"]);
});

test("expired or unknown receipts emit 0 alerts", async () => {
  let now = 1_700_000_000_000;
  const engine = new DecoyEngine(
    { tokenTtlSeconds: 60 },
    { now: () => now },
  );

  const unknown = await engine.redeemReceipt("lgt_nonexistent");
  assert.equal(unknown.outcome, "expired_or_unknown");

  const issued = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(issued.ok, true);
  if (!issued.ok) return;

  now += 61_000;
  const expired = await engine.redeemReceipt(issued.receiptToken);
  assert.equal(expired.outcome, "expired_or_unknown");
  assert.equal(engine.getStats().operationalAlertsEmitted, 0);
});

test("HTTP self-test isolates test channel and visitors cannot suppress alerts", async () => {
  const engine = new DecoyEngine({
    enabled: true,
    environment: "staging",
    releaseVersion: "2.0.0",
    testSecret: "super-secret-ci",
    enableLocalInbox: true,
  });
  const server = createDecoyServer(engine);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const addr = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${addr.port}`;

    const unauth = await fetch(`${base}/decoy/self-test`, { method: "POST" });
    assert.equal(unauth.status, 401);

    const st = await fetch(`${base}/decoy/self-test`, {
      method: "POST",
      headers: { "x-luregate-test-secret": "super-secret-ci" },
    });
    assert.equal(st.status, 200);
    const stJson = (await st.json()) as { ok: boolean; operationalAlertsEmitted: number };
    assert.equal(stJson.ok, true);
    assert.equal(stJson.operationalAlertsEmitted, 0);
    assert.equal(engine.getStats().testAlertsEmitted, 1);

    const reqRes = await fetch(`${base}/decoy/export-archive/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0]!.id, isTestChannel: true }),
    });
    const { receiptToken } = (await reqRes.json()) as { receiptToken: string };
    const redeemRes = await fetch(`${base}/decoy/export-archive/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ receiptToken }),
    });
    assert.equal(redeemRes.status, 403);
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("file kill-switch disables the decoy immediately without restart", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-ks-"));
  const ksFile = join(tmp, "DISABLE");
  const engine = new DecoyEngine({ enabled: true, killSwitchFile: ksFile });
  const server = createDecoyServer(engine);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const addr = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${addr.port}`;

    const before = await fetch(`${base}/decoy/export-archive`, {
      headers: { accept: "application/json" },
    });
    assert.equal(before.status, 200);

    writeFileSync(ksFile, "stop", "utf8");
    const after = await fetch(`${base}/decoy/export-archive`, {
      headers: { accept: "application/json" },
    });
    assert.equal(after.status, 503);

    const health = await fetch(`${base}/health`);
    const healthJson = (await health.json()) as { enabled: boolean };
    assert.equal(healthJson.enabled, false);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("webhook failures retry with a bound and never crash the service", async () => {
  let attempts = 0;
  const engine = new DecoyEngine(
    { operationalWebhookUrl: "https://broken.local/hook" },
    {
      transport: {
        async send() {
          attempts++;
          return { ok: false, statusCode: 502, error: "Bad Gateway" };
        },
      },
    },
  );

  const res = await engine.triggerExercise();
  assert.equal(attempts, 2);
  assert.equal(res.alert.status, "exercise");
  assert.equal(res.delivery.attempted, true);
  assert.equal(res.delivery.delivered, false);
  assert.equal(res.delivery.attempts, 2);
});

test("webhook formatter auto-detects Slack, Discord, and generic JSON payloads", () => {
  const sample = {
    schemaVersion: "0.1.0" as const,
    environment: "staging",
    scenario: "archived-export" as const,
    releaseVersion: "1.0.0",
    journeyId: "7F2",
    status: "to_qualify" as const,
    timeline: [{ stage: "receipt_presented" as const, timestamp: "2026-12-16T14:04:00.000Z" }],
    note: "No business access granted.",
    actionChecklist: [],
  };

  const slack = formatWebhookBody("https://hooks.slack.com/services/T00/B00/XXX", sample) as { blocks?: unknown[] };
  assert.ok(Array.isArray(slack.blocks));

  const discord = formatWebhookBody("https://discord.com/api/webhooks/123/abc", sample) as { embeds?: unknown[] };
  assert.ok(Array.isArray(discord.embeds));

  const generic = formatWebhookBody("https://hooks.internal.local/luregate", sample) as { journeyId?: string };
  assert.equal(generic.journeyId, "7F2");
});

test("getConfigSummary never exposes the test secret, webhook URLs or OTLP headers", () => {
  const ciSecret = "super-secret-ci";
  const opSecretUrl = "https://hooks.slack.com/services/T00000000/B00000000/OPSECRET";
  const testSecretUrl = "https://discord.com/api/webhooks/999888777/TESTSECRET";
  const otelToken = "otel-raw-token";
  const engine = new DecoyEngine({
    testSecret: ciSecret,
    operationalWebhookUrl: opSecretUrl,
    testWebhookUrl: testSecretUrl,
    observability: {
      otel: { enabled: false, endpoint: "https://otel.internal/v1/logs", headers: { Authorization: `Bearer ${otelToken}` } },
    },
    enableLocalInbox: true,
    activePacks: ["web-api"],
  });

  const summary = engine.getConfigSummary();
  const serialized = JSON.stringify(summary);
  for (const secret of [ciSecret, "OPSECRET", "TESTSECRET", otelToken]) {
    assert.equal(serialized.includes(secret), false, `getConfigSummary() leaked ${secret}`);
  }

  assert.equal("testSecret" in summary, false);
  assert.equal("operationalWebhookUrl" in summary, false);
  assert.equal("testWebhookUrl" in summary, false);
  assert.equal("headers" in (summary.observability?.otel ?? {}), false);
  assert.equal(summary.hasTestSecret, true);
  assert.equal(summary.hasOperationalWebhook, true);
  assert.equal(summary.hasTestWebhook, true);
  assert.equal(summary.observability?.otel?.hasHeaders, true);
  assert.equal(summary.observability?.otel?.endpoint, "https://otel.internal/v1/logs");
  assert.equal(summary.enableLocalInbox, true);
  assert.deepEqual(summary.activePacks, ["web-api"]);

  const bare = new DecoyEngine({}).getConfigSummary();
  assert.equal(bare.hasTestSecret, false);
  assert.equal(bare.hasOperationalWebhook, false);
  assert.equal(bare.hasTestWebhook, false);
  assert.equal(bare.observability, undefined);
});
