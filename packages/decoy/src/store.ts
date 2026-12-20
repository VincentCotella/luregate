import type { ArchetypeEngineId, DecoyTimelineEvent, ScenarioPackId } from "./types.js";

export interface StoredJourney {
  tokenHash: string;
  journeyId: string;
  scenario: string;
  pack?: ScenarioPackId;
  engine?: ArchetypeEngineId;
  archiveId?: string;
  artifactId?: string;
  meta?: Record<string, string>;
  expiresAtMs: number;
  createdAtMs: number;
  timeline: DecoyTimelineEvent[];
  isTestChannel: boolean;
}

export interface DedupEntry {
  expiresAtMs: number;
  journeyId: string;
}

export interface RateBucket {
  windowStartMs: number;
  count: number;
}

export type DedupClaimResult = { claimed: true } | { claimed: false; existing: DedupEntry };

/**
 * Storage boundary for decoy runtime state.
 * Implementations must guarantee that `claimDedupIfAbsent` is atomic so concurrent
 * callers racing on the same dedup key can never double-emit an alert.
 */
export interface DecoyStateStore {
  /**
   * `true` only when every replica shares the same backing state, so a dedup claim
   * or journey written by one replica is immediately visible to the others.
   * Absent or `false` means single-replica only; `validateDecoyScaleConfig` treats
   * anything but an explicit `true` as unshared (fail-closed).
   */
  readonly shared?: boolean;
  setJourney(journey: StoredJourney): void;
  getJourney(tokenHash: string): StoredJourney | undefined;
  pruneJourneys(nowMs: number, retentionMaxDays: number): number;
  evictOldestJourneys(maxJourneys: number): number;
  claimDedupIfAbsent(key: string, entry: DedupEntry, nowMs: number): DedupClaimResult;
  pruneDedup(nowMs: number): number;
  checkAndIncrementRateLimit(keyHash: string, nowMs: number, maxPerMinute: number): boolean;
  incrementScenarioProbe(scenarioId: string): number;
}

export interface MemoryDecoyStateStoreOptions {
  maxJourneysInMemory?: number;
  retentionMaxDays?: number;
}

/**
 * Default single-replica in-memory state store.
 * Suitable for single-instance deployments; multi-replica deployments require a shared store backend.
 */
export class MemoryDecoyStateStore implements DecoyStateStore {
  public readonly shared = false;

  private readonly journeysByHash = new Map<string, StoredJourney>();
  private readonly dedupByHash = new Map<string, DedupEntry>();
  private readonly rateBuckets = new Map<string, RateBucket>();
  private readonly probesByScenario = new Map<string, number>();

  private readonly defaultMaxJourneys?: number;

  constructor(options: MemoryDecoyStateStoreOptions = {}) {
    this.defaultMaxJourneys = options.maxJourneysInMemory;
  }

  public setJourney(journey: StoredJourney): void {
    this.journeysByHash.set(journey.tokenHash, journey);
    if (this.defaultMaxJourneys !== undefined) {
      this.evictOldestJourneys(this.defaultMaxJourneys);
    }
  }

  public getJourney(tokenHash: string): StoredJourney | undefined {
    return this.journeysByHash.get(tokenHash);
  }

  public pruneJourneys(nowMs: number, retentionMaxDays: number): number {
    const maxRetentionMs = retentionMaxDays * 86_400_000;
    let removed = 0;
    for (const [key, journey] of this.journeysByHash.entries()) {
      if (journey.expiresAtMs <= nowMs || nowMs - journey.createdAtMs > maxRetentionMs) {
        this.journeysByHash.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  public evictOldestJourneys(maxJourneys: number): number {
    let evicted = 0;
    while (this.journeysByHash.size > maxJourneys) {
      const oldestKey = this.journeysByHash.keys().next().value;
      if (!oldestKey) break;
      this.journeysByHash.delete(oldestKey);
      evicted += 1;
    }
    return evicted;
  }

  public claimDedupIfAbsent(key: string, entry: DedupEntry, nowMs: number): DedupClaimResult {
    const existing = this.dedupByHash.get(key);
    if (existing && existing.expiresAtMs > nowMs) {
      return { claimed: false, existing };
    }
    this.dedupByHash.set(key, entry);
    return { claimed: true };
  }

  public pruneDedup(nowMs: number): number {
    let removed = 0;
    for (const [key, entry] of this.dedupByHash.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        this.dedupByHash.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  public checkAndIncrementRateLimit(
    keyHash: string,
    nowMs: number,
    maxPerMinute: number,
  ): boolean {
    const existing = this.rateBuckets.get(keyHash);
    if (!existing || nowMs - existing.windowStartMs >= 60_000) {
      this.rateBuckets.set(keyHash, { windowStartMs: nowMs, count: 1 });
      return true;
    }
    if (existing.count >= maxPerMinute) {
      return false;
    }
    existing.count += 1;
    return true;
  }

  public incrementScenarioProbe(scenarioId: string): number {
    const next = (this.probesByScenario.get(scenarioId) ?? 0) + 1;
    this.probesByScenario.set(scenarioId, next);
    return next;
  }

  public getJourneyCount(): number {
    return this.journeysByHash.size;
  }

  public getDedupCount(): number {
    return this.dedupByHash.size;
  }
}

export class DecoyScaleConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DecoyScaleConfigError";
  }
}

/**
 * Fail-closed scale guard for the decoy runtime ("default to one memory-backed replica").
 *
 * Accepts `replicas: 1` (the default) with any store, including the default
 * `MemoryDecoyStateStore`. Throws `DecoyScaleConfigError` when `replicas` is not an
 * integer >= 1, or when `replicas > 1` and the store does not explicitly declare
 * `shared === true`: unshared replicas would each keep their own dedup claims and
 * journeys, so the same trigger would alert once per replica.
 * A missing `store` is treated as the default unshared in-memory store.
 */
export function parseDecoyReplicasFromEnv(raw: string | undefined): number {
  if (raw === undefined) return 1;
  const trimmed = raw.trim();
  if (!/^[1-9]\d*$/.test(trimmed)) {
    throw new DecoyScaleConfigError(
      `Invalid LUREGATE_DECOY_REPLICAS: expected an integer >= 1, got ${JSON.stringify(raw)}.`,
    );
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed)) {
    throw new DecoyScaleConfigError(
      `Invalid LUREGATE_DECOY_REPLICAS: expected a safe integer >= 1, got ${JSON.stringify(raw)}.`,
    );
  }
  return parsed;
}

export function validateDecoyScaleConfig(
  options: { replicas?: number; store?: DecoyStateStore } = {},
): void {
  const replicas = options.replicas === undefined ? 1 : options.replicas;
  if (typeof replicas !== "number" || !Number.isInteger(replicas) || replicas < 1) {
    throw new DecoyScaleConfigError(
      `Invalid decoy replicas: expected an integer >= 1, got ${String(replicas)}.`,
    );
  }
  const store = options.store;
  if (replicas > 1 && store?.shared !== true) {
    throw new DecoyScaleConfigError(
      `Decoy replicas=${replicas} requires a shared DecoyStateStore (shared === true); ` +
        `${store ? `${store.constructor.name} is not declared shared` : "the default MemoryDecoyStateStore is not shared"}. ` +
        "Scale-out refused: dedup claims and journeys would not be visible across replicas.",
    );
  }
}
