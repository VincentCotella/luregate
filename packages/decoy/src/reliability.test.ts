import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  ARCHIVED_EXPORT_SCENARIO_ID,
  DecoyEngine,
  MemoryDecoyStateStore,
  SYNTHETIC_ARCHIVES,
  WebhookDeliveryService,
  createDecoyServer,
  findSyntheticArchive,
  type DecoyStateStore,
  type DedupClaimResult,
  type DedupEntry,
  type DeliveryTransport,
  type StoredJourney,
} from "./index.js";

class FaultInjectingStore implements DecoyStateStore {
  public failSetJourney = false;
  public failGetJourney = false;
  public failPruneJourneys = false;
  public failEvictOldestJourneys = false;
  public failClaimDedupIfAbsent = false;
  public failPruneDedup = false;
  public failRateLimit = false;
  public failIncrementProbe = false;

  constructor(private readonly inner: MemoryDecoyStateStore = new MemoryDecoyStateStore()) {}

  public clearAllFaults(): void {
    this.failSetJourney = false;
    this.failGetJourney = false;
    this.failPruneJourneys = false;
    this.failEvictOldestJourneys = false;
    this.failClaimDedupIfAbsent = false;
    this.failPruneDedup = false;
    this.failRateLimit = false;
    this.failIncrementProbe = false;
  }

  public setJourney(journey: StoredJourney): void {
    if (this.failSetJourney) throw new Error("injected setJourney failure");
    this.inner.setJourney(journey);
  }

  public getJourney(tokenHash: string): StoredJourney | undefined {
    if (this.failGetJourney) throw new Error("injected getJourney failure");
    return this.inner.getJourney(tokenHash);
  }

  public pruneJourneys(nowMs: number, retentionMaxDays: number): number {
    if (this.failPruneJourneys) throw new Error("injected pruneJourneys failure");
    return this.inner.pruneJourneys(nowMs, retentionMaxDays);
  }

  public evictOldestJourneys(maxJourneys: number): number {
    if (this.failEvictOldestJourneys) throw new Error("injected evictOldestJourneys failure");
    return this.inner.evictOldestJourneys(maxJourneys);
  }

  public claimDedupIfAbsent(key: string, entry: DedupEntry, nowMs: number): DedupClaimResult {
    if (this.failClaimDedupIfAbsent) throw new Error("injected claimDedupIfAbsent failure");
    return this.inner.claimDedupIfAbsent(key, entry, nowMs);
  }

  public pruneDedup(nowMs: number): number {
    if (this.failPruneDedup) throw new Error("injected pruneDedup failure");
    return this.inner.pruneDedup(nowMs);
  }

  public checkAndIncrementRateLimit(keyHash: string, nowMs: number, maxPerMinute: number): boolean {
    if (this.failRateLimit) throw new Error("injected checkAndIncrementRateLimit failure");
    return this.inner.checkAndIncrementRateLimit(keyHash, nowMs, maxPerMinute);
  }

  public incrementScenarioProbe(scenarioId: string): number {
    if (this.failIncrementProbe) throw new Error("injected incrementScenarioProbe failure");
    return this.inner.incrementScenarioProbe(scenarioId);
  }

  public getJourneyCount(): number {
    return this.inner.getJourneyCount();
  }

  public getDedupCount(): number {
    return this.inner.getDedupCount();
  }
}

test("synthetic scenario catalog helper resolves archives independently", () => {
  const first = SYNTHETIC_ARCHIVES[0]!;
  assert.equal(ARCHIVED_EXPORT_SCENARIO_ID, "archived-export");
  assert.deepEqual(findSyntheticArchive(first.id), first);
  assert.equal(findSyntheticArchive("does-not-exist"), undefined);
});

test("expiry: journey TTL exact boundary (-1ms valid, === expiresAtMs expired, +1ms expired)", async () => {
  const start = 1_700_000_000_000;
  let now = start;
  const ttlSeconds = 60;
  const expiresAt = start + ttlSeconds * 1000;

  const engine = new DecoyEngine({ tokenTtlSeconds: ttlSeconds }, { now: () => now });

  const issuedOk = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(issuedOk.ok, true);
  if (!issuedOk.ok) return;

  now = expiresAt - 1;
  const atMinusOne = await engine.redeemReceipt(issuedOk.receiptToken);
  assert.equal(atMinusOne.outcome, "alert_emitted");

  // Token minted at t=start expires exactly at t=expiresAt
  now = start;
  const issuedExact = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(issuedExact.ok, true);
  if (!issuedExact.ok) return;

  now = expiresAt;
  const atExact = await engine.redeemReceipt(issuedExact.receiptToken);
  assert.equal(atExact.outcome, "expired_or_unknown");

  // Token minted at t=start is also expired at t=expiresAt + 1
  now = start;
  const issuedPlus = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(issuedPlus.ok, true);
  if (!issuedPlus.ok) return;

  now = expiresAt + 1;
  const atPlusOne = await engine.redeemReceipt(issuedPlus.receiptToken);
  assert.equal(atPlusOne.outcome, "expired_or_unknown");

  // Scenario token lookup enforces the same exact TTL boundary
  now = start;
  const scenarioToken = engine.issueScenarioToken({
    scenario: "spec-canary",
    pack: "web-api",
    engine: "spec-bait",
  });
  now = expiresAt - 1;
  assert.ok(engine.lookupScenarioToken(scenarioToken.token, "spec-canary"));
  now = expiresAt;
  assert.equal(engine.lookupScenarioToken(scenarioToken.token, "spec-canary"), undefined);
});

test("expiry: dedup window boundary and re-emission after expiry", async () => {
  const start = 1_700_000_000_000;
  let now = start;
  const dedupWindowSeconds = 120;
  const engine = new DecoyEngine(
    { tokenTtlSeconds: 600, dedupWindowSeconds },
    { now: () => now },
  );

  const first = await engine.emitScenarioAlert({
    scenario: "mcp-trap",
    pack: "ai-mcp",
    engine: "mcp-jsonrpc-decoy",
    dedupKey: "client-a:ghost_dump",
    intentSignal: "mcp_ghost_tool:ghost_dump",
    stage: "ghost_tool_called",
  });
  assert.equal(first.outcome, "alert_emitted");

  now = start + dedupWindowSeconds * 1000 - 1;
  const stillSuppressed = await engine.emitScenarioAlert({
    scenario: "mcp-trap",
    pack: "ai-mcp",
    engine: "mcp-jsonrpc-decoy",
    dedupKey: "client-a:ghost_dump",
    intentSignal: "mcp_ghost_tool:ghost_dump",
    stage: "ghost_tool_called",
  });
  assert.equal(stillSuppressed.outcome, "deduplicated");

  now = start + dedupWindowSeconds * 1000;
  const reEmitted = await engine.emitScenarioAlert({
    scenario: "mcp-trap",
    pack: "ai-mcp",
    engine: "mcp-jsonrpc-decoy",
    dedupKey: "client-a:ghost_dump",
    intentSignal: "mcp_ghost_tool:ghost_dump",
    stage: "ghost_tool_called",
  });
  assert.equal(reEmitted.outcome, "alert_emitted");
  assert.equal(engine.getStats().operationalAlertsEmitted, 2);
  assert.equal(engine.getStats().dedupSuppressed, 1);
});

test("expiry: retentionMaxDays pruning overrides longer token TTL", async () => {
  const start = 1_700_000_000_000;
  let now = start;
  const store = new MemoryDecoyStateStore();
  // tokenTtlSeconds is 10 days, retentionMaxDays is clamped to 7 days
  const engine = new DecoyEngine(
    { tokenTtlSeconds: 10 * 86_400, retentionMaxDays: 7 },
    { now: () => now, store },
  );

  const issued = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(issued.ok, true);
  if (!issued.ok) return;
  assert.equal(store.getJourneyCount(), 1);

  // At exactly 7 days, retention check (now - createdAtMs > maxRetentionMs) keeps it
  now = start + 7 * 86_400_000;
  engine.pruneExpired();
  assert.equal(store.getJourneyCount(), 1);

  // At 7 days + 1ms, retention pruning deletes it even though TTL has not expired
  now = start + 7 * 86_400_000 + 1;
  engine.pruneExpired();
  assert.equal(store.getJourneyCount(), 0);
  const after = await engine.redeemReceipt(issued.receiptToken);
  assert.equal(after.outcome, "expired_or_unknown");
});

test("expiry: rate-limit 60s window resets accurately with injected clock", () => {
  const start = 1_700_000_000_000;
  let now = start;
  const engine = new DecoyEngine({ maxRequestsPerMinute: 2 }, { now: () => now });

  assert.equal(engine.checkRateLimit("anon-1"), true);
  assert.equal(engine.checkRateLimit("anon-1"), true);
  assert.equal(engine.checkRateLimit("anon-1"), false);

  now = start + 59_999;
  assert.equal(engine.checkRateLimit("anon-1"), false);

  now = start + 60_000;
  assert.equal(engine.checkRateLimit("anon-1"), true);
  assert.equal(engine.checkRateLimit("anon-1"), true);
  assert.equal(engine.checkRateLimit("anon-1"), false);
});

test("expiry: maxJourneysInMemory evicts oldest entries first", async () => {
  const store = new MemoryDecoyStateStore();
  const engine = new DecoyEngine(
    { maxJourneysInMemory: 100, tokenTtlSeconds: 600 },
    { store },
  );

  const tokens: string[] = [];
  for (let i = 0; i < 105; i++) {
    const issued = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
    assert.equal(issued.ok, true);
    if (!issued.ok) return;
    tokens.push(issued.receiptToken);
  }

  assert.equal(store.getJourneyCount(), 100);

  // Oldest 5 receipts were evicted
  for (let i = 0; i < 5; i++) {
    const evicted = await engine.redeemReceipt(tokens[i]!);
    assert.equal(evicted.outcome, "expired_or_unknown");
  }

  // Sixth receipt (oldest surviving) and last receipt remain redeemable
  const oldestKept = await engine.redeemReceipt(tokens[5]!);
  assert.equal(oldestKept.outcome, "alert_emitted");

  const newestKept = await engine.redeemReceipt(tokens[104]!);
  assert.equal(newestKept.outcome, "alert_emitted");
});

test("concurrency: 20 concurrent redeemReceipt calls emit strictly 1 alert and 1 transport call", async () => {
  let transportCalls = 0;
  const engine = new DecoyEngine(
    { operationalWebhookUrl: "https://op.internal/webhook" },
    {
      transport: {
        async send() {
          transportCalls += 1;
          await new Promise((r) => setTimeout(r, 30));
          return { ok: true, statusCode: 200 };
        },
      },
    },
  );

  const issued = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(issued.ok, true);
  if (!issued.ok) return;

  const results = await Promise.all(
    Array.from({ length: 20 }, () => engine.redeemReceipt(issued.receiptToken)),
  );

  const emitted = results.filter((r) => r.outcome === "alert_emitted");
  const deduplicated = results.filter((r) => r.outcome === "deduplicated");

  assert.equal(emitted.length, 1);
  assert.equal(deduplicated.length, 19);
  assert.equal(transportCalls, 1);
  assert.equal(engine.getStats().operationalAlertsEmitted, 1);
  assert.equal(engine.getStats().dedupSuppressed, 19);
});

test("concurrency: 20 concurrent emitScenarioAlert calls emit strictly 1 alert and 1 transport call", async () => {
  let transportCalls = 0;
  const engine = new DecoyEngine(
    { operationalWebhookUrl: "https://op.internal/webhook" },
    {
      transport: {
        async send() {
          transportCalls += 1;
          await new Promise((r) => setTimeout(r, 30));
          return { ok: true, statusCode: 200 };
        },
      },
    },
  );

  const results = await Promise.all(
    Array.from({ length: 20 }, () =>
      engine.emitScenarioAlert({
        scenario: "canary-env",
        pack: "canary-secrets",
        engine: "canary-secret-verifier",
        dedupKey: "same-token-hash",
        intentSignal: "canary_secret_reused:dotenv",
        stage: "canary_reused",
      }),
    ),
  );

  const emitted = results.filter((r) => r.outcome === "alert_emitted");
  const deduplicated = results.filter((r) => r.outcome === "deduplicated");

  assert.equal(emitted.length, 1);
  assert.equal(deduplicated.length, 19);
  assert.equal(transportCalls, 1);
  assert.equal(engine.getStats().operationalAlertsEmitted, 1);
  assert.equal(engine.getStats().dedupSuppressed, 19);
});

test("concurrency: operational and test channels stay isolated on identical dedupKey", async () => {
  const sent: string[] = [];
  const engine = new DecoyEngine(
    {
      operationalWebhookUrl: "https://op.internal/hook",
      testWebhookUrl: "https://test.internal/hook",
    },
    {
      transport: {
        async send(url) {
          sent.push(url);
          await new Promise((r) => setTimeout(r, 20));
          return { ok: true, statusCode: 200 };
        },
      },
    },
  );

  const calls = [
    ...Array.from({ length: 10 }, () =>
      engine.emitScenarioAlert({
        scenario: "shared-scenario",
        pack: "web-api",
        engine: "http-multi-step",
        dedupKey: "identical-key",
        intentSignal: "shared_signal",
        stage: "action_attempted",
        isTestChannel: false,
      }),
    ),
    ...Array.from({ length: 10 }, () =>
      engine.emitScenarioAlert({
        scenario: "shared-scenario",
        pack: "web-api",
        engine: "http-multi-step",
        dedupKey: "identical-key",
        intentSignal: "shared_signal",
        stage: "action_attempted",
        isTestChannel: true,
      }),
    ),
  ];

  const results = await Promise.all(calls);
  assert.equal(results.filter((r) => r.outcome === "alert_emitted").length, 2);
  assert.equal(results.filter((r) => r.outcome === "deduplicated").length, 18);
  assert.equal(engine.getStats().operationalAlertsEmitted, 1);
  assert.equal(engine.getStats().testAlertsEmitted, 1);
  assert.deepEqual(sent.sort(), ["https://op.internal/hook", "https://test.internal/hook"]);
});

test("storage failure and recovery: store faults fail safely, emit 0 alerts, keep kill-switch live, and recover cleanly", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-sf-"));
  const ksFile = join(tmp, "DISABLE");
  const store = new FaultInjectingStore();
  let transportCalls = 0;

  const engine = new DecoyEngine(
    {
      enabled: true,
      killSwitchFile: ksFile,
      testSecret: "ci-secret",
      operationalWebhookUrl: "https://op.internal/hook",
      testWebhookUrl: "https://test.internal/hook",
    },
    {
      store,
      transport: {
        async send() {
          transportCalls += 1;
          return { ok: true, statusCode: 200 };
        },
      },
    },
  );

  // Issue one valid receipt before injecting faults
  const preIssued = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(preIssued.ok, true);
  if (!preIssued.ok) return;

  // 1. pruneJourneys fault does not crash recordNoticeView or pruneExpired
  store.failPruneJourneys = true;
  const view = engine.recordNoticeView();
  assert.equal(view.noticeViews, 1);
  assert.doesNotThrow(() => engine.pruneExpired());
  assert.ok(engine.getStorageErrorCount() >= 2);
  store.failPruneJourneys = false;

  // 2. setJourney fault fails cleanly without counting as issued
  const issuedBeforeFault = engine.getStats().receiptsIssued;
  store.failSetJourney = true;
  const failedReceipt = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(failedReceipt.ok, false);
  if (!failedReceipt.ok) {
    assert.equal(failedReceipt.reason, "storage_error");
  }
  const failedToken = engine.issueScenarioToken({
    scenario: "spec-canary",
    pack: "web-api",
    engine: "spec-bait",
  });
  assert.equal(failedToken.error, "storage_error");
  assert.equal(engine.getStats().receiptsIssued, issuedBeforeFault);
  store.failSetJourney = false;

  // 3. getJourney fault returns storage_error and never calls delivery
  store.failGetJourney = true;
  const getFailRedeem = await engine.redeemReceipt(preIssued.receiptToken);
  assert.equal(getFailRedeem.outcome, "storage_error");
  assert.equal(transportCalls, 0);
  assert.equal(engine.getStats().operationalAlertsEmitted, 0);
  store.failGetJourney = false;

  // 4. claimDedupIfAbsent fault blocks both redeemReceipt and emitScenarioAlert safely
  store.failClaimDedupIfAbsent = true;
  const claimFailRedeem = await engine.redeemReceipt(preIssued.receiptToken);
  assert.equal(claimFailRedeem.outcome, "storage_error");
  const claimFailEmit = await engine.emitScenarioAlert({
    scenario: "mcp-trap",
    pack: "ai-mcp",
    engine: "mcp-jsonrpc-decoy",
    dedupKey: "k1",
    intentSignal: "sig",
    stage: "ghost_tool_called",
  });
  assert.equal(claimFailEmit.outcome, "storage_error");
  assert.equal(transportCalls, 0);
  assert.equal(engine.getStats().operationalAlertsEmitted, 0);

  // 5. Kill-switch responds immediately during total store outage
  store.failSetJourney = true;
  store.failGetJourney = true;
  store.failPruneJourneys = true;
  store.failClaimDedupIfAbsent = true;
  store.failRateLimit = true;
  assert.equal(engine.isEnabled(), true);
  writeFileSync(ksFile, "stop", "utf8");
  assert.equal(engine.isEnabled(), false);
  rmSync(ksFile, { force: true });
  assert.equal(engine.isEnabled(), true);

  // 6. Full recovery once faults clear (no poisoned dedup state)
  store.clearAllFaults();
  const recoveredRedeem = await engine.redeemReceipt(preIssued.receiptToken);
  assert.equal(recoveredRedeem.outcome, "alert_emitted");
  const recoveredReplay = await engine.redeemReceipt(preIssued.receiptToken);
  assert.equal(recoveredReplay.outcome, "deduplicated");

  const recoveredEmit = await engine.emitScenarioAlert({
    scenario: "mcp-trap",
    pack: "ai-mcp",
    engine: "mcp-jsonrpc-decoy",
    dedupKey: "k1",
    intentSignal: "sig",
    stage: "ghost_tool_called",
  });
  assert.equal(recoveredEmit.outcome, "alert_emitted");
  const recoveredEmitReplay = await engine.emitScenarioAlert({
    scenario: "mcp-trap",
    pack: "ai-mcp",
    engine: "mcp-jsonrpc-decoy",
    dedupKey: "k1",
    intentSignal: "sig",
    stage: "ghost_tool_called",
  });
  assert.equal(recoveredEmitReplay.outcome, "deduplicated");

  assert.equal(transportCalls, 2);
  assert.equal(engine.getStats().operationalAlertsEmitted, 2);
  assert.equal(engine.getStats().dedupSuppressed, 2);

  rmSync(tmp, { recursive: true, force: true });
});

test("HTTP server returns 503 on storage_error and recovers once store is healthy", async () => {
  const store = new FaultInjectingStore();
  let transportCalls = 0;
  const engine = new DecoyEngine(
    {
      enabled: true,
      testSecret: "ci-secret",
      operationalWebhookUrl: "https://op.internal/hook",
    },
    {
      store,
      transport: {
        async send() {
          transportCalls += 1;
          return { ok: true, statusCode: 200 };
        },
      },
    },
  );
  const server = createDecoyServer(engine);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const addr = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${addr.port}`;

    // Pre-issue a receipt while healthy
    const reqRes = await fetch(`${base}/decoy/export-archive/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0]!.id }),
    });
    assert.equal(reqRes.status, 200);
    const { receiptToken } = (await reqRes.json()) as { receiptToken: string };

    // Fail dedup claim -> /redeem returns 503 and emits 0 alerts
    store.failClaimDedupIfAbsent = true;
    const redeemFail = await fetch(`${base}/decoy/export-archive/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ receiptToken }),
    });
    assert.equal(redeemFail.status, 503);
    const redeemFailJson = (await redeemFail.json()) as { status: string };
    assert.equal(redeemFailJson.status, "storage_error");
    assert.equal(transportCalls, 0);
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    // Fail setJourney -> /request returns 503
    store.failSetJourney = true;
    const reqFail = await fetch(`${base}/decoy/export-archive/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0]!.id }),
    });
    assert.equal(reqFail.status, 503);

    // Self-test returns 503 when dedup fails
    store.failSetJourney = false;
    const selfTestFail = await fetch(`${base}/decoy/self-test`, {
      method: "POST",
      headers: { "x-luregate-test-secret": "ci-secret" },
    });
    assert.equal(selfTestFail.status, 503);

    // Clear faults -> redeem succeeds normally (403 decoy denial, 1 alert emitted)
    store.clearAllFaults();
    const redeemRecovered = await fetch(`${base}/decoy/export-archive/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ receiptToken }),
    });
    assert.equal(redeemRecovered.status, 403);
    assert.equal(transportCalls, 1);
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("delivery failure isolation: failing or throwing transport keeps dedup claim, bounds retries, and redacts secrets", async () => {
  const opSecretUrl = "https://hooks.slack.com/services/TSECRET/BSECRET/TOKENXYZ";
  const testSecretUrl = "https://discord.com/api/webhooks/999/TESTSECRET";
  const ciSecret = "ci-ultra-secret-value";
  let attempts = 0;

  const transport: DeliveryTransport = {
    async send() {
      attempts += 1;
      throw new Error(`POST failed to ${opSecretUrl} with secret ${ciSecret}`);
    },
  };

  const engine = new DecoyEngine(
    {
      operationalWebhookUrl: opSecretUrl,
      testWebhookUrl: testSecretUrl,
      testSecret: ciSecret,
    },
    { transport },
  );

  const issued = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
  assert.equal(issued.ok, true);
  if (!issued.ok) return;

  const first = await engine.redeemReceipt(issued.receiptToken);
  assert.equal(first.outcome, "alert_emitted");
  assert.equal(first.delivery?.attempted, true);
  assert.equal(first.delivery?.delivered, false);
  assert.equal(first.delivery?.attempts, 2);
  assert.equal(attempts, 2);

  // Secrets must be redacted in the recorded delivery log
  const logged = engine.getDeliveryLog()[0]!;
  assert.ok(logged.error);
  assert.equal(logged.error.includes(opSecretUrl), false);
  assert.equal(logged.error.includes(ciSecret), false);
  assert.equal(logged.error.includes("TOKENXYZ"), false);

  // Dedup claim must NOT be rolled back when delivery fails
  const replay = await engine.redeemReceipt(issued.receiptToken);
  assert.equal(replay.outcome, "deduplicated");
  assert.equal(attempts, 2);
  assert.equal(engine.getStats().operationalAlertsEmitted, 1);
  assert.equal(engine.getStats().testAlertsEmitted, 0);

  // Direct WebhookDeliveryService target isolation check
  const routedUrls: string[] = [];
  const deliverySvc = new WebhookDeliveryService({
    operationalWebhookUrl: opSecretUrl,
    testWebhookUrl: testSecretUrl,
    transport: {
      async send(url) {
        routedUrls.push(url);
        return { ok: true, statusCode: 204 };
      },
    },
  });
  await deliverySvc.deliver("test", first.alert!);
  assert.deepEqual(routedUrls, [testSecretUrl]);
  await deliverySvc.deliver("operational", first.alert!);
  assert.deepEqual(routedUrls, [testSecretUrl, opSecretUrl]);
});
