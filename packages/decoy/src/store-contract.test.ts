import assert from "node:assert/strict";
import test from "node:test";
import {
  DecoyEngine,
  DecoyScaleConfigError,
  type DeliveryTransport,
  MemoryDecoyStateStore,
  SYNTHETIC_ARCHIVES,
  validateDecoyScaleConfig,
  type DecoyStateStore,
  type DedupClaimResult,
  type DedupEntry,
  type StoredJourney,
} from "./index.js";

const T0 = 1_700_000_000_000;
const DEDUP_WINDOW_MS = 120_000;
const DAY_MS = 86_400_000;

function makeJourney(overrides: Partial<StoredJourney> = {}): StoredJourney {
  return {
    tokenHash: "hash-1",
    journeyId: "J01",
    scenario: "spec-canary",
    pack: "web-api",
    engine: "spec-bait",
    createdAtMs: T0,
    expiresAtMs: T0 + 60_000,
    timeline: [{ stage: "token_minted", timestamp: new Date(T0).toISOString() }],
    isTestChannel: false,
    ...overrides,
  };
}

type ScenarioTrigger = Parameters<DecoyEngine["emitScenarioAlert"]>[0];

const SHARED_TRIGGER: ScenarioTrigger = {
  scenario: "mcp-trap",
  pack: "ai-mcp",
  engine: "mcp-jsonrpc-decoy",
  dedupKey: "client-a:ghost_dump",
  intentSignal: "mcp_ghost_tool:ghost_dump",
  stage: "ghost_tool_called",
};

/**
 * Two independent store handles backed by the same state, standing in for two decoy
 * replicas, plus per-handle outage switches. `fail("all")` takes the whole backend down;
 * `fail("b")` only disconnects replica B, leaving A fully operational.
 */
export interface DecoyStoreContractCluster {
  readonly a: DecoyStateStore;
  readonly b: DecoyStateStore;
  fail(handle: "a" | "b" | "all"): void;
  restore(handle: "a" | "b" | "all"): void;
}

/** Each call returns a fresh, empty cluster so every contract test starts from a clean state. */
export type DecoyStoreContractFactory = () => DecoyStoreContractCluster;

/**
 * Wraps a store so one replica can lose access to it (every call throws) while the
 * backing state and the other replicas are untouched.
 */
class ReplicaStoreHandle implements DecoyStateStore {
  private connected = true;

  constructor(
    private readonly backend: DecoyStateStore,
    private readonly sharedAcrossReplicas: boolean,
  ) {}

  public get shared(): boolean {
    return this.sharedAcrossReplicas;
  }

  public setConnected(connected: boolean): void {
    this.connected = connected;
  }

  private guard(): void {
    if (!this.connected) throw new Error("simulated loss of store connection");
  }

  public setJourney(journey: StoredJourney): void {
    this.guard();
    this.backend.setJourney(journey);
  }

  public getJourney(tokenHash: string): StoredJourney | undefined {
    this.guard();
    return this.backend.getJourney(tokenHash);
  }

  public pruneJourneys(nowMs: number, retentionMaxDays: number): number {
    this.guard();
    return this.backend.pruneJourneys(nowMs, retentionMaxDays);
  }

  public evictOldestJourneys(maxJourneys: number): number {
    this.guard();
    return this.backend.evictOldestJourneys(maxJourneys);
  }

  public claimDedupIfAbsent(key: string, entry: DedupEntry, nowMs: number): DedupClaimResult {
    this.guard();
    return this.backend.claimDedupIfAbsent(key, entry, nowMs);
  }

  public pruneDedup(nowMs: number): number {
    this.guard();
    return this.backend.pruneDedup(nowMs);
  }

  public checkAndIncrementRateLimit(keyHash: string, nowMs: number, maxPerMinute: number): boolean {
    this.guard();
    return this.backend.checkAndIncrementRateLimit(keyHash, nowMs, maxPerMinute);
  }

  public incrementScenarioProbe(scenarioId: string): number {
    this.guard();
    return this.backend.incrementScenarioProbe(scenarioId);
  }
}

function buildCluster(backend: DecoyStateStore, shared: boolean): DecoyStoreContractCluster {
  const a = new ReplicaStoreHandle(backend, shared);
  const b = new ReplicaStoreHandle(backend, shared);
  const handles = { a, b };
  const setConnected = (handle: "a" | "b" | "all", connected: boolean): void => {
    if (handle === "all") {
      a.setConnected(connected);
      b.setConnected(connected);
      return;
    }
    handles[handle].setConnected(connected);
  };
  return {
    a,
    b,
    fail: (handle) => setConnected(handle, false),
    restore: (handle) => setConnected(handle, true),
  };
}

/** The production default: one MemoryDecoyStateStore, declared unshared (single replica). */
const memoryClusterFactory: DecoyStoreContractFactory = () =>
  buildCluster(new MemoryDecoyStateStore(), false);

/**
 * Minimal reference adapter for a shared backend (what a Redis/Postgres driver will be):
 * distinct client handles over one state, declared `shared`, each with its own connection.
 */
const simulatedSharedClusterFactory: DecoyStoreContractFactory = () =>
  buildCluster(new MemoryDecoyStateStore(), true);

interface EnginePair {
  engineA: DecoyEngine;
  engineB: DecoyEngine;
  clock: { now: number };
  transport: DeliveryTransport;
  transportUrls: string[];
}

function createEnginePair(cluster: DecoyStoreContractCluster): EnginePair {
  const clock = { now: T0 };
  const transportUrls: string[] = [];
  const transport: DeliveryTransport = {
    async send(url) {
      transportUrls.push(url);
      await new Promise((resolve) => setTimeout(resolve, 10));
      return { ok: true, statusCode: 200 };
    },
  };
  const config = {
    operationalWebhookUrl: "https://op.internal/hook",
    testWebhookUrl: "https://test.internal/hook",
    tokenTtlSeconds: 600,
    dedupWindowSeconds: DEDUP_WINDOW_MS / 1000,
    maxRequestsPerMinute: 2,
  };
  return {
    engineA: new DecoyEngine(config, { store: cluster.a, now: () => clock.now, transport }),
    engineB: new DecoyEngine(config, { store: cluster.b, now: () => clock.now, transport }),
    clock,
    transport,
    transportUrls,
  };
}

function totalAlerts(pair: EnginePair, channel: "operationalAlertsEmitted" | "testAlertsEmitted"): number {
  return pair.engineA.getStats()[channel] + pair.engineB.getStats()[channel];
}

/**
 * Reusable contract suite for any `DecoyStateStore` implementation. A future Redis or
 * Postgres driver must pass this exact suite before `validateDecoyScaleConfig` may let
 * it declare `shared === true`.
 */
export function runDecoyStoreContractSuite(
  suiteName: string,
  factory: DecoyStoreContractFactory,
): void {
  test(`${suiteName}: journeys support create, read, update and evict across replicas`, () => {
    const cluster = factory();
    const created = makeJourney();
    cluster.a.setJourney(created);
    assert.deepEqual(cluster.b.getJourney("hash-1"), created);
    assert.equal(cluster.b.getJourney("unknown"), undefined);

    const updated = makeJourney({
      isTestChannel: true,
      timeline: [
        ...created.timeline,
        { stage: "action_attempted", timestamp: new Date(T0 + 1_000).toISOString() },
      ],
    });
    cluster.a.setJourney(updated);
    assert.deepEqual(cluster.b.getJourney("hash-1"), updated);

    cluster.b.setJourney(makeJourney({ tokenHash: "hash-2", journeyId: "J02" }));
    assert.equal(cluster.b.getJourney("hash-2")?.journeyId, "J02");
    assert.equal(cluster.a.evictOldestJourneys(1), 1);
    assert.equal(cluster.b.getJourney("hash-1"), undefined);
    assert.equal(cluster.b.getJourney("hash-2")?.journeyId, "J02");
    assert.equal(cluster.b.evictOldestJourneys(0), 1);
    assert.equal(cluster.a.getJourney("hash-2"), undefined);
  });

  test(`${suiteName}: journey TTL and retention boundaries are exact with an injected clock`, () => {
    const cluster = factory();
    cluster.a.setJourney(makeJourney({ tokenHash: "ttl", expiresAtMs: T0 + 60_000 }));
    assert.equal(cluster.b.pruneJourneys(T0 + 59_999, 7), 0);
    assert.ok(cluster.b.getJourney("ttl"));
    assert.equal(cluster.b.pruneJourneys(T0 + 60_000, 7), 1);
    assert.equal(cluster.a.getJourney("ttl"), undefined);

    // Retention cap (7 days) overrides a longer token TTL.
    cluster.a.setJourney(makeJourney({ tokenHash: "ret", expiresAtMs: T0 + 10 * DAY_MS }));
    assert.equal(cluster.b.pruneJourneys(T0 + 7 * DAY_MS, 7), 0);
    assert.ok(cluster.a.getJourney("ret"));
    assert.equal(cluster.b.pruneJourneys(T0 + 7 * DAY_MS + 1, 7), 1);
    assert.equal(cluster.a.getJourney("ret"), undefined);
  });

  test(`${suiteName}: dedup claims expire exactly at the window boundary and can be re-claimed afterwards`, () => {
    const cluster = factory();
    const first: DedupEntry = { journeyId: "D01", expiresAtMs: T0 + DEDUP_WINDOW_MS };
    assert.deepEqual(cluster.a.claimDedupIfAbsent("dedup-1", first, T0), { claimed: true });

    const suppressed = cluster.b.claimDedupIfAbsent(
      "dedup-1",
      { journeyId: "D02", expiresAtMs: T0 + DEDUP_WINDOW_MS },
      T0 + DEDUP_WINDOW_MS - 1,
    );
    assert.equal(suppressed.claimed, false);
    if (!suppressed.claimed) assert.deepEqual(suppressed.existing, first);

    // Distinct keys never collide.
    assert.deepEqual(cluster.a.claimDedupIfAbsent("dedup-2", first, T0), { claimed: true });

    const second: DedupEntry = { journeyId: "D03", expiresAtMs: T0 + 2 * DEDUP_WINDOW_MS };
    assert.deepEqual(cluster.b.claimDedupIfAbsent("dedup-1", second, T0 + DEDUP_WINDOW_MS), {
      claimed: true,
    });
    // Pruning follows each entry's own expiry: the stale "dedup-2" claim goes exactly at
    // its boundary while the freshly re-claimed "dedup-1" survives until its new expiry.
    assert.equal(cluster.a.pruneDedup(T0 + DEDUP_WINDOW_MS), 1);
    assert.equal(cluster.b.pruneDedup(T0 + 2 * DEDUP_WINDOW_MS), 1);
    assert.deepEqual(
      cluster.a.claimDedupIfAbsent("dedup-1", first, T0 + 2 * DEDUP_WINDOW_MS),
      { claimed: true },
    );
  });

  test(`${suiteName}: claimDedupIfAbsent is atomic under 20 concurrent claims from both replicas`, async () => {
    const cluster = factory();
    const entry: DedupEntry = { journeyId: "RACE", expiresAtMs: T0 + DEDUP_WINDOW_MS };
    const claims = await Promise.all(
      Array.from({ length: 20 }, async (_, i) => {
        await Promise.resolve();
        return (i % 2 === 0 ? cluster.a : cluster.b).claimDedupIfAbsent("race", entry, T0);
      }),
    );
    assert.equal(claims.filter((claim) => claim.claimed).length, 1);
    assert.equal(claims.filter((claim) => !claim.claimed).length, 19);
    for (const claim of claims) {
      if (!claim.claimed) assert.deepEqual(claim.existing, entry);
    }
  });

  test(`${suiteName}: two engines sharing the store emit strictly 1 alert for 20 concurrent triggers`, async () => {
    const pair = createEnginePair(factory());
    const results = await Promise.all([
      ...Array.from({ length: 10 }, () => pair.engineA.emitScenarioAlert(SHARED_TRIGGER)),
      ...Array.from({ length: 10 }, () => pair.engineB.emitScenarioAlert(SHARED_TRIGGER)),
    ]);

    const emitted = results.filter((r) => r.outcome === "alert_emitted");
    assert.equal(emitted.length, 1);
    assert.equal(results.filter((r) => r.outcome === "deduplicated").length, 19);
    assert.equal(pair.transportUrls.length, 1);
    assert.deepEqual(pair.transportUrls, ["https://op.internal/hook"]);
    assert.equal(totalAlerts(pair, "operationalAlertsEmitted"), 1);
    assert.equal(totalAlerts(pair, "testAlertsEmitted"), 0);
    for (const r of results) {
      if (r.outcome === "deduplicated") assert.equal(r.journeyId, emitted[0]!.journeyId);
    }
  });

  test(`${suiteName}: operational and test channel dedup keys stay isolated across replicas`, async () => {
    const pair = createEnginePair(factory());
    const results = await Promise.all([
      ...Array.from({ length: 10 }, (_, i) =>
        (i % 2 === 0 ? pair.engineA : pair.engineB).emitScenarioAlert({
          ...SHARED_TRIGGER,
          isTestChannel: false,
        }),
      ),
      ...Array.from({ length: 10 }, (_, i) =>
        (i % 2 === 0 ? pair.engineB : pair.engineA).emitScenarioAlert({
          ...SHARED_TRIGGER,
          isTestChannel: true,
        }),
      ),
    ]);

    const emitted = results.filter((r) => r.outcome === "alert_emitted");
    assert.equal(emitted.length, 2);
    assert.equal(results.filter((r) => r.outcome === "deduplicated").length, 18);
    assert.deepEqual(emitted.map((r) => r.alert?.status).sort(), ["self_test", "to_qualify"]);
    assert.deepEqual([...pair.transportUrls].sort(), [
      "https://op.internal/hook",
      "https://test.internal/hook",
    ]);
    assert.equal(totalAlerts(pair, "operationalAlertsEmitted"), 1);
    assert.equal(totalAlerts(pair, "testAlertsEmitted"), 1);
  });

  test(`${suiteName}: storage outage fails safe, emits 0 alerts and recovers without poisoned dedup state`, async () => {
    const cluster = factory();
    const pair = createEnginePair(cluster);
    const issued = pair.engineA.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0]!.id });
    assert.equal(issued.ok, true);
    if (!issued.ok) return;
    const minted = pair.engineA.issueScenarioToken({
      scenario: "spec-canary",
      pack: "web-api",
      engine: "spec-bait",
    });
    assert.equal(minted.error, undefined);

    cluster.fail("all");

    assert.equal(pair.engineA.lookupScenarioToken(minted.token, "spec-canary"), undefined);
    assert.equal((await pair.engineA.redeemReceipt(issued.receiptToken)).outcome, "storage_error");
    assert.equal((await pair.engineB.redeemReceipt(issued.receiptToken)).outcome, "storage_error");
    assert.equal((await pair.engineA.emitScenarioAlert(SHARED_TRIGGER)).outcome, "storage_error");
    assert.equal(
      pair.engineB.issueScenarioToken({ scenario: "spec-canary", pack: "web-api", engine: "spec-bait" })
        .error,
      "storage_error",
    );
    assert.equal(pair.engineA.checkRateLimit("anon"), false);
    assert.equal(pair.engineA.recordScenarioProbe("spec-canary"), 0);
    assert.doesNotThrow(() => pair.engineA.pruneExpired());
    assert.equal(pair.transportUrls.length, 0);
    assert.ok(pair.engineA.getStorageErrorCount() > 0);
    assert.ok(pair.engineB.getStorageErrorCount() > 0);

    cluster.restore("all");

    assert.equal((await pair.engineA.redeemReceipt(issued.receiptToken)).outcome, "alert_emitted");
    assert.equal((await pair.engineB.redeemReceipt(issued.receiptToken)).outcome, "deduplicated");
    assert.equal((await pair.engineA.emitScenarioAlert(SHARED_TRIGGER)).outcome, "alert_emitted");
    assert.equal((await pair.engineB.emitScenarioAlert(SHARED_TRIGGER)).outcome, "deduplicated");
    assert.equal(pair.transportUrls.length, 2);
    assert.equal(totalAlerts(pair, "operationalAlertsEmitted"), 2);
    assert.equal(totalAlerts(pair, "testAlertsEmitted"), 0);
  });

  test(`${suiteName}: a replica losing its connection fails safe alone and dedups against its peer after reconnecting`, async () => {
    const cluster = factory();
    const pair = createEnginePair(cluster);

    cluster.fail("b");
    assert.equal((await pair.engineB.emitScenarioAlert(SHARED_TRIGGER)).outcome, "storage_error");
    assert.equal((await pair.engineA.emitScenarioAlert(SHARED_TRIGGER)).outcome, "alert_emitted");
    assert.equal(pair.transportUrls.length, 1);

    cluster.restore("b");
    const replay = await pair.engineB.emitScenarioAlert(SHARED_TRIGGER);
    assert.equal(replay.outcome, "deduplicated");
    assert.equal(pair.transportUrls.length, 1);

    pair.clock.now = T0 + DEDUP_WINDOW_MS;
    assert.equal((await pair.engineB.emitScenarioAlert(SHARED_TRIGGER)).outcome, "alert_emitted");
    assert.equal(pair.transportUrls.length, 2);
    assert.equal(totalAlerts(pair, "operationalAlertsEmitted"), 2);
  });

  test(`${suiteName}: rate-limit windows and probe counters are exact and shared between replicas`, () => {
    const cluster = factory();
    assert.equal(cluster.a.checkAndIncrementRateLimit("rate-1", T0, 2), true);
    assert.equal(cluster.b.checkAndIncrementRateLimit("rate-1", T0 + 1, 2), true);
    assert.equal(cluster.a.checkAndIncrementRateLimit("rate-1", T0 + 59_999, 2), false);
    assert.equal(cluster.b.checkAndIncrementRateLimit("rate-1", T0 + 60_000, 2), true);
    assert.equal(cluster.a.checkAndIncrementRateLimit("rate-2", T0 + 60_000, 2), true);

    assert.equal(cluster.a.incrementScenarioProbe("spec-canary"), 1);
    assert.equal(cluster.b.incrementScenarioProbe("spec-canary"), 2);
    assert.equal(cluster.a.incrementScenarioProbe("other-scenario"), 1);
  });
}

runDecoyStoreContractSuite("MemoryDecoyStateStore", memoryClusterFactory);
runDecoyStoreContractSuite("SimulatedSharedStore", simulatedSharedClusterFactory);

/** A third-party store that never declares `shared` must be treated as single-replica only. */
class UndeclaredStore implements DecoyStateStore {
  public setJourney(): void {}
  public getJourney(): StoredJourney | undefined {
    return undefined;
  }
  public pruneJourneys(): number {
    return 0;
  }
  public evictOldestJourneys(): number {
    return 0;
  }
  public claimDedupIfAbsent(): DedupClaimResult {
    return { claimed: true };
  }
  public pruneDedup(): number {
    return 0;
  }
  public checkAndIncrementRateLimit(): boolean {
    return true;
  }
  public incrementScenarioProbe(): number {
    return 1;
  }
}

test("shared marker: MemoryDecoyStateStore is single-replica; only the simulated shared adapter declares shared", () => {
  assert.equal(new MemoryDecoyStateStore().shared, false);
  assert.equal("shared" in new UndeclaredStore(), false);
  assert.equal(memoryClusterFactory().a.shared, false);
  assert.equal(simulatedSharedClusterFactory().b.shared, true);
});

test("validateDecoyScaleConfig: one replica is accepted by default with the in-memory store", () => {
  assert.doesNotThrow(() => validateDecoyScaleConfig());
  assert.doesNotThrow(() => validateDecoyScaleConfig({}));
  assert.doesNotThrow(() => validateDecoyScaleConfig({ replicas: 1 }));
  assert.doesNotThrow(() => validateDecoyScaleConfig({ replicas: 1, store: new MemoryDecoyStateStore() }));
  assert.doesNotThrow(() => validateDecoyScaleConfig({ replicas: 1, store: new UndeclaredStore() }));
  const shared = simulatedSharedClusterFactory().a;
  assert.doesNotThrow(() => validateDecoyScaleConfig({ replicas: 1, store: shared }));
  assert.doesNotThrow(() => validateDecoyScaleConfig({ replicas: 3, store: shared }));
});

test("validateDecoyScaleConfig: scale-out is refused fail-closed on unshared or undeclared stores", () => {
  const isScaleError = (err: unknown): err is DecoyScaleConfigError => err instanceof DecoyScaleConfigError;

  assert.throws(() => validateDecoyScaleConfig({ replicas: 2 }), isScaleError);
  assert.throws(
    () => validateDecoyScaleConfig({ replicas: 2, store: new MemoryDecoyStateStore() }),
    isScaleError,
  );
  assert.throws(
    () => validateDecoyScaleConfig({ replicas: 2, store: memoryClusterFactory().a }),
    isScaleError,
  );
  assert.throws(
    () => validateDecoyScaleConfig({ replicas: 4, store: new UndeclaredStore() }),
    isScaleError,
  );

  assert.throws(
    () => validateDecoyScaleConfig({ replicas: 2, store: new MemoryDecoyStateStore() }),
    (err: unknown) =>
      isScaleError(err) &&
      err.name === "DecoyScaleConfigError" &&
      /replicas=2/.test(err.message) &&
      /shared === true/.test(err.message) &&
      /MemoryDecoyStateStore/.test(err.message),
  );
  assert.throws(
    () => validateDecoyScaleConfig({ replicas: 2, store: new UndeclaredStore() }),
    (err: unknown) => isScaleError(err) && /UndeclaredStore/.test(err.message),
  );
  assert.throws(
    () => validateDecoyScaleConfig({ replicas: 2 }),
    (err: unknown) => isScaleError(err) && /default MemoryDecoyStateStore/.test(err.message),
  );
});

test("validateDecoyScaleConfig: invalid replica counts are rejected even with a shared store", () => {
  const shared = simulatedSharedClusterFactory().a;
  for (const invalid of [0, -1, -3, 1.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assert.throws(
      () => validateDecoyScaleConfig({ replicas: invalid, store: shared }),
      (err: unknown) =>
        err instanceof DecoyScaleConfigError && /integer >= 1/.test(err.message) && String(err).includes(String(invalid)),
      `expected replicas=${invalid} to be rejected`,
    );
  }
  assert.throws(
    () => validateDecoyScaleConfig({ replicas: "2" as unknown as number, store: shared }),
    (err: unknown) => err instanceof DecoyScaleConfigError && /got 2/.test(err.message),
  );
});
