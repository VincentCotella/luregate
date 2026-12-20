import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import type { LureScenarioTemplate } from "./catalog/schema.js";
import {
  type DeliveryTransport,
  type SleepFn,
  WebhookDeliveryService,
} from "./delivery.js";
import {
  formatPrometheusMetrics,
  normalizeMetricsPath,
  OtelObservabilityExporter,
  SyslogObservabilityExporter,
  type DecoyTelemetryEvent,
  type OtelTransport,
  type SyslogSink,
} from "./observability/index.js";
import {
  ARCHIVED_EXPORT_SCENARIO_ID,
  SYNTHETIC_ARCHIVES,
  findSyntheticArchive,
} from "./scenarios/archived-export.js";
import {
  type DecoyStateStore,
  type DedupClaimResult,
  MemoryDecoyStateStore,
  type StoredJourney,
  validateDecoyScaleConfig,
} from "./store.js";
import type {
  ActorHint,
  ArchetypeEngineId,
  DecoyAlertPayload,
  DecoyConfig,
  DecoyConfigSummary,
  DecoyReliabilitySnapshot,
  DecoyStage,
  DecoyStats,
  DecoyTimelineEvent,
  DeliveryChannel,
  DeliveryFailureEvent,
  DeliveryReliabilitySnapshot,
  ObservabilitySinkCounters,
  ScenarioPackId,
  SyntheticArchive,
  WebhookDeliveryResult,
} from "./types.js";

export { SYNTHETIC_ARCHIVES } from "./scenarios/archived-export.js";
export type { DeliveryTransport } from "./delivery.js";
export type { StoredJourney } from "./store.js";

export interface RegisteredCanaryEntry {
  tokenHash: string;
  artifactId: string;
  artifactType: string;
  scenario: string;
  label?: string;
  createdAt: string;
}

export interface DecoyEngineDeps {
  transport?: DeliveryTransport;
  now?: () => number;
  sleep?: SleepFn;
  store?: DecoyStateStore;
  otelTransport?: OtelTransport;
  syslogSink?: SyslogSink;
}

export function hashOpaque(raw: string): string {
  return createHash("sha256").update(raw).digest("hex");
}

function generateJourneyId(): string {
  return randomBytes(2).toString("hex").toUpperCase().slice(0, 3);
}

function generateOpaqueToken(prefix = "lgt_"): string {
  return `${prefix}${randomBytes(20).toString("hex")}`;
}

const MAX_DELIVERY_LOG_ENTRIES = 1_000;

export class DecoyEngine {
  private readonly config: DecoyConfig;
  private readonly store: DecoyStateStore;
  private readonly delivery: WebhookDeliveryService;
  private readonly otelExporter: OtelObservabilityExporter;
  private readonly syslogExporter: SyslogObservabilityExporter;
  private readonly metricsEnabled: boolean;
  private readonly metricsPath: string;
  private readonly nowFn: () => number;
  private readonly hmacSecret: Buffer;
  private readonly secretsToRedact: readonly (string | undefined)[];

  private readonly canaryHashes = new Map<string, RegisteredCanaryEntry>();

  private activeScenarios: LureScenarioTemplate[] = [];
  private activeTarpitSockets = 0;

  private readonly operationalInbox: DecoyAlertPayload[] = [];
  private readonly testInbox: DecoyAlertPayload[] = [];
  private readonly deliveryLog: WebhookDeliveryResult[] = [];

  private noticeViews = 0;
  private receiptsIssued = 0;
  private dedupSuppressed = 0;
  private rateLimited = 0;
  private scenarioProbes = 0;
  private storageErrors = 0;

  constructor(config: Partial<DecoyConfig> = {}, deps?: DecoyEngineDeps) {
    const replicas = config.replicas === undefined ? 1 : config.replicas;
    validateDecoyScaleConfig({ replicas, store: deps?.store });

    const retentionMaxDays = Math.min(Math.max(config.retentionMaxDays ?? 7, 1), 7);
    this.config = {
      enabled: config.enabled ?? true,
      environment: config.environment ?? "staging",
      releaseVersion: config.releaseVersion ?? "0.1.0",
      replicas,
      tokenTtlSeconds: config.tokenTtlSeconds ?? 600,
      dedupWindowSeconds: config.dedupWindowSeconds ?? 600,
      maxRequestsPerMinute: config.maxRequestsPerMinute ?? 60,
      maxJourneysInMemory: Math.min(Math.max(config.maxJourneysInMemory ?? 10_000, 100), 100_000),
      maxConcurrentTarpitSockets: Math.min(Math.max(config.maxConcurrentTarpitSockets ?? 32, 1), 256),
      tarpitDelayScale: config.tarpitDelayScale ?? 1,
      retentionMaxDays,
      killSwitchFile: config.killSwitchFile,
      testSecret: config.testSecret,
      operationalWebhookUrl: config.operationalWebhookUrl,
      testWebhookUrl: config.testWebhookUrl,
      webhookFormat: config.webhookFormat ?? "auto",
      deliveryMaxAttempts: config.deliveryMaxAttempts,
      deliveryRetryBaseMs: config.deliveryRetryBaseMs,
      deliveryRetryMaxMs: config.deliveryRetryMaxMs,
      deliveryMaxFailureEvents: config.deliveryMaxFailureEvents,
      observability: config.observability,
      enableLocalInbox: config.enableLocalInbox ?? false,
      activePacks: config.activePacks,
      activeScenarios: config.activeScenarios,
      disabledScenarios: config.disabledScenarios,
      stacks: config.stacks,
      maxActiveScenarios: config.maxActiveScenarios,
      customScenariosDir: config.customScenariosDir,
      canaryHashRegistryFile: config.canaryHashRegistryFile,
    };
    this.nowFn = deps?.now ?? (() => Date.now());
    this.secretsToRedact = [
      this.config.testSecret,
      this.config.operationalWebhookUrl,
      this.config.testWebhookUrl,
      this.config.observability?.otel?.endpoint,
      ...Object.values(this.config.observability?.otel?.headers ?? {}),
    ];
    this.store =
      deps?.store ??
      new MemoryDecoyStateStore({
        maxJourneysInMemory: this.config.maxJourneysInMemory,
        retentionMaxDays: this.config.retentionMaxDays,
      });
    this.delivery = new WebhookDeliveryService({
      transport: deps?.transport,
      operationalWebhookUrl: this.config.operationalWebhookUrl,
      testWebhookUrl: this.config.testWebhookUrl,
      webhookFormat: this.config.webhookFormat,
      maxAttempts: this.config.deliveryMaxAttempts,
      retryBaseMs: this.config.deliveryRetryBaseMs,
      retryMaxMs: this.config.deliveryRetryMaxMs,
      maxFailureEvents: this.config.deliveryMaxFailureEvents,
      sleep: deps?.sleep,
      now: this.nowFn,
      secretsToRedact: this.secretsToRedact,
    });
    this.metricsEnabled = this.config.observability?.metrics?.enabled === true;
    this.metricsPath = normalizeMetricsPath(this.config.observability?.metrics?.path);
    this.otelExporter = new OtelObservabilityExporter({
      config: this.config.observability?.otel,
      transport: deps?.otelTransport,
      secretsToRedact: this.secretsToRedact,
    });
    this.syslogExporter = new SyslogObservabilityExporter({
      config: this.config.observability?.syslog,
      sink: deps?.syslogSink,
      secretsToRedact: this.secretsToRedact,
    });
    this.hmacSecret = randomBytes(32);
    if (this.config.canaryHashRegistryFile && existsSync(this.config.canaryHashRegistryFile)) {
      this.loadCanaryHashRegistryFile(this.config.canaryHashRegistryFile);
    }
  }

  public registerCanaryHash(entry: RegisteredCanaryEntry): void {
    this.canaryHashes.set(entry.tokenHash, entry);
  }

  public lookupCanaryToken(rawToken: string): RegisteredCanaryEntry | undefined {
    if (!rawToken || typeof rawToken !== "string") return undefined;
    return this.canaryHashes.get(hashOpaque(rawToken.trim()));
  }

  public loadCanaryHashRegistryFile(filePath: string): number {
    if (!existsSync(filePath)) return 0;
    const raw = JSON.parse(readFileSync(filePath, "utf8")) as {
      entries?: RegisteredCanaryEntry[];
    };
    let count = 0;
    for (const entry of raw.entries ?? []) {
      if (entry && typeof entry.tokenHash === "string" && typeof entry.artifactId === "string") {
        this.canaryHashes.set(entry.tokenHash, entry);
        count += 1;
      }
    }
    return count;
  }

  public getHmacSecret(): Buffer {
    return this.hmacSecret;
  }

  public getTarpitDelayScale(): number {
    return this.config.tarpitDelayScale;
  }

  public setActiveScenarios(scenarios: LureScenarioTemplate[]): void {
    this.activeScenarios = [...scenarios];
  }

  public getActiveScenarios(): readonly LureScenarioTemplate[] {
    return this.activeScenarios;
  }

  public acquireTarpitSlot(): boolean {
    if (this.activeTarpitSockets >= this.config.maxConcurrentTarpitSockets) {
      return false;
    }
    this.activeTarpitSockets += 1;
    return true;
  }

  public releaseTarpitSlot(): void {
    if (this.activeTarpitSockets > 0) {
      this.activeTarpitSockets -= 1;
    }
  }

  public validateScaleConfig(replicas: number | undefined = this.config.replicas): void {
    validateDecoyScaleConfig({
      replicas,
      store: this.store,
    });
  }

  public isEnabled(): boolean {
    if (!this.config.enabled) return false;
    if (this.config.killSwitchFile && existsSync(this.config.killSwitchFile)) {
      return false;
    }
    return true;
  }

  public verifyTestSecret(provided?: string): boolean {
    if (!this.config.testSecret || !provided) return false;
    const a = Buffer.from(this.config.testSecret, "utf8");
    const b = Buffer.from(provided, "utf8");
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
  }

  public checkRateLimit(anonymousClientKey: string): boolean {
    const now = this.nowFn();
    const keyHash = hashOpaque(`rate:${anonymousClientKey}`).slice(0, 16);
    try {
      const allowed = this.store.checkAndIncrementRateLimit(
        keyHash,
        now,
        this.config.maxRequestsPerMinute,
      );
      if (!allowed) {
        this.rateLimited += 1;
      }
      return allowed;
    } catch {
      this.storageErrors += 1;
      return false;
    }
  }

  public pruneExpired(): void {
    const now = this.nowFn();
    try {
      this.store.pruneJourneys(now, this.config.retentionMaxDays);
    } catch {
      this.storageErrors += 1;
    }
    try {
      this.store.pruneDedup(now);
    } catch {
      this.storageErrors += 1;
    }
    try {
      this.store.evictOldestJourneys(this.config.maxJourneysInMemory);
    } catch {
      this.storageErrors += 1;
    }
  }

  /**
   * T0 silent probe counter for any declarative scenario. Never emits an alert.
   */
  public recordScenarioProbe(scenarioId: string): number {
    this.pruneExpired();
    try {
      const next = this.store.incrementScenarioProbe(scenarioId);
      this.scenarioProbes += 1;
      return next;
    } catch {
      this.storageErrors += 1;
      return 0;
    }
  }

  /**
   * T1 generic token minter for any declarative scenario.
   * Only stores the SHA-256 hash in the state store; plaintext tokens are never persisted.
   */
  public issueScenarioToken(params: {
    scenario: string;
    pack: ScenarioPackId;
    engine: ArchetypeEngineId;
    prefix?: string;
    initialStages?: DecoyStage[];
    artifactId?: string;
    meta?: Record<string, string>;
    isTestChannel?: boolean;
  }): { token: string; journeyId: string; expiresInSeconds: number; error?: "storage_error" } {
    this.pruneExpired();
    const now = this.nowFn();
    const nowIso = new Date(now).toISOString();
    const token = generateOpaqueToken(params.prefix ?? "lgt_");
    const tokenHash = hashOpaque(token);
    const journeyId = generateJourneyId();

    const stages = params.initialStages ?? ["probe_viewed", "token_minted"];
    const timeline: DecoyTimelineEvent[] = stages.map((stage) => ({ stage, timestamp: nowIso }));

    try {
      this.store.setJourney({
        tokenHash,
        journeyId,
        scenario: params.scenario,
        pack: params.pack,
        engine: params.engine,
        artifactId: params.artifactId,
        meta: params.meta,
        createdAtMs: now,
        expiresAtMs: now + this.config.tokenTtlSeconds * 1000,
        timeline,
        isTestChannel: Boolean(params.isTestChannel),
      });
    } catch {
      this.storageErrors += 1;
      return {
        token: "",
        journeyId: "",
        expiresInSeconds: 0,
        error: "storage_error",
      };
    }

    try {
      this.store.evictOldestJourneys(this.config.maxJourneysInMemory);
    } catch {
      this.storageErrors += 1;
    }

    this.receiptsIssued += 1;

    return {
      token,
      journeyId,
      expiresInSeconds: this.config.tokenTtlSeconds,
    };
  }

  /**
   * Verifies a previously issued scenario token by SHA-256 hash without leaking plaintext.
   */
  public lookupScenarioToken(rawToken: string, expectedScenario: string): StoredJourney | undefined {
    this.pruneExpired();
    if (!rawToken || typeof rawToken !== "string") return undefined;
    const tokenHash = hashOpaque(rawToken.trim());
    let journey: StoredJourney | undefined;
    try {
      journey = this.store.getJourney(tokenHash);
    } catch {
      this.storageErrors += 1;
      return undefined;
    }
    if (!journey || journey.expiresAtMs <= this.nowFn()) return undefined;
    if (journey.scenario !== expectedScenario) return undefined;
    return journey;
  }

  /**
   * T2 generic deduplicated alert emitter shared by all declarative archetype engines.
   * Claims the dedup key atomically before awaiting webhook delivery.
   */
  public async emitScenarioAlert(params: {
    scenario: string;
    pack: ScenarioPackId;
    engine: ArchetypeEngineId;
    dedupKey: string;
    intentSignal: string;
    stage: DecoyStage;
    actorHint?: ActorHint;
    artifactId?: string;
    priorTimeline?: DecoyTimelineEvent[];
    journeyId?: string;
    isTestChannel?: boolean;
    note?: string;
  }): Promise<{
    outcome: "alert_emitted" | "deduplicated" | "storage_error";
    journeyId: string;
    alert?: DecoyAlertPayload;
    delivery?: WebhookDeliveryResult;
  }> {
    this.pruneExpired();
    const now = this.nowFn();
    const dedupHash = hashOpaque(
      `${params.scenario}:${params.isTestChannel ? "test" : "op"}:${params.dedupKey}`,
    );
    const journeyId = params.journeyId ?? generateJourneyId();

    let claim: DedupClaimResult;
    try {
      claim = this.store.claimDedupIfAbsent(
        dedupHash,
        {
          journeyId,
          expiresAtMs: now + this.config.dedupWindowSeconds * 1000,
        },
        now,
      );
    } catch {
      this.storageErrors += 1;
      return { outcome: "storage_error", journeyId };
    }

    if (!claim.claimed) {
      this.dedupSuppressed += 1;
      return { outcome: "deduplicated", journeyId: claim.existing.journeyId };
    }

    const nowIso = new Date(now).toISOString();
    const timeline: DecoyTimelineEvent[] = [
      ...(params.priorTimeline ?? [{ stage: "probe_viewed" as DecoyStage, timestamp: nowIso }]),
      { stage: params.stage, timestamp: nowIso },
    ];

    const isTest = Boolean(params.isTestChannel);
    const alert: DecoyAlertPayload = {
      schemaVersion: "0.1.0",
      environment: this.config.environment,
      scenario: params.scenario,
      pack: params.pack,
      engine: params.engine,
      intentSignal: params.intentSignal,
      actorHint: params.actorHint,
      artifactId: params.artifactId,
      releaseVersion: this.config.releaseVersion,
      journeyId,
      status: isTest ? "self_test" : "to_qualify",
      timeline,
      note:
        params.note ??
        (isTest
          ? `CI self-test verification signal for ${params.scenario}. No operational action required.`
          : `No business access granted by decoy "${params.scenario}" (${params.intentSignal}). Verify whether an authorized test or scanner was active before escalating.`),
      actionChecklist: isTest
        ? ["Verify the deployed release version and active scenario pack match expectations."]
        : [
            "Check if an authorized QA run, red-team exercise, or internal scanner was active at this timestamp.",
            `Inspect scenario "${params.scenario}" (${params.pack}) signal: ${params.intentSignal}.`,
            "If unexplained, forward this journey timeline to your security owner.",
          ],
    };

    const target: DeliveryChannel = isTest ? "test" : "operational";
    const delivery = await this.dispatchAlert(target, alert, now);

    return {
      outcome: "alert_emitted",
      journeyId,
      alert,
      delivery,
    };
  }

  /**
   * Stage 1 (built-in archived-export): simple notice view. Local counter only, no alert emitted.
   */
  public recordNoticeView(): { archives: readonly SyntheticArchive[]; noticeViews: number } {
    this.pruneExpired();
    this.noticeViews += 1;
    return {
      archives: SYNTHETIC_ARCHIVES,
      noticeViews: this.noticeViews,
    };
  }

  /**
   * Stage 2 (built-in archived-export): synthetic archive selection -> short-lived opaque receipt.
   */
  public issueReceipt(params: {
    archiveId: string;
    isTestChannel?: boolean;
  }):
    | { ok: true; receiptToken: string; journeyId: string; expiresInSeconds: number }
    | { ok: false; error: string; reason?: "unknown_archive" | "storage_error" } {
    this.pruneExpired();
    const archive = findSyntheticArchive(params.archiveId);
    if (!archive) {
      return { ok: false, error: "Unknown synthetic archive.", reason: "unknown_archive" };
    }

    const now = this.nowFn();
    const nowIso = new Date(now).toISOString();
    const receiptToken = generateOpaqueToken("lgt_");
    const tokenHash = hashOpaque(receiptToken);
    // Self-test webhooks need a durable correlation ID across concurrent CI jobs.
    const journeyId = params.isTestChannel ? randomBytes(16).toString("hex") : generateJourneyId();

    const timeline: DecoyTimelineEvent[] = [
      { stage: "notice_viewed", timestamp: nowIso },
      { stage: "receipt_issued", timestamp: nowIso },
    ];

    try {
      this.store.setJourney({
        tokenHash,
        journeyId,
        scenario: ARCHIVED_EXPORT_SCENARIO_ID,
        pack: "web-api",
        engine: "http-multi-step",
        archiveId: archive.id,
        createdAtMs: now,
        expiresAtMs: now + this.config.tokenTtlSeconds * 1000,
        timeline,
        isTestChannel: Boolean(params.isTestChannel),
      });
    } catch {
      this.storageErrors += 1;
      return { ok: false, error: "Temporary storage failure.", reason: "storage_error" };
    }

    try {
      this.store.evictOldestJourneys(this.config.maxJourneysInMemory);
    } catch {
      this.storageErrors += 1;
    }

    this.receiptsIssued += 1;

    return {
      ok: true,
      receiptToken,
      journeyId,
      expiresInSeconds: this.config.tokenTtlSeconds,
    };
  }

  /**
   * Stage 3 (built-in archived-export): receipt presented at the decoy redemption endpoint.
   * Claims the dedup key atomically before awaiting webhook delivery.
   */
  public async redeemReceipt(rawToken: string): Promise<{
    outcome: "expired_or_unknown" | "alert_emitted" | "deduplicated" | "storage_error";
    journeyId?: string;
    alert?: DecoyAlertPayload;
    delivery?: WebhookDeliveryResult;
  }> {
    this.pruneExpired();
    if (!rawToken || typeof rawToken !== "string") {
      return { outcome: "expired_or_unknown" };
    }

    const now = this.nowFn();
    const tokenHash = hashOpaque(rawToken.trim());
    let journey: StoredJourney | undefined;
    try {
      journey = this.store.getJourney(tokenHash);
    } catch {
      this.storageErrors += 1;
      return { outcome: "storage_error" };
    }

    if (
      !journey ||
      journey.scenario !== ARCHIVED_EXPORT_SCENARIO_ID ||
      journey.expiresAtMs <= now
    ) {
      return { outcome: "expired_or_unknown" };
    }

    let claim: DedupClaimResult;
    try {
      claim = this.store.claimDedupIfAbsent(
        tokenHash,
        {
          journeyId: journey.journeyId,
          expiresAtMs: now + this.config.dedupWindowSeconds * 1000,
        },
        now,
      );
    } catch {
      this.storageErrors += 1;
      return { outcome: "storage_error", journeyId: journey.journeyId };
    }

    if (!claim.claimed) {
      this.dedupSuppressed += 1;
      return { outcome: "deduplicated", journeyId: journey.journeyId };
    }

    const nowIso = new Date(now).toISOString();
    const timeline: DecoyTimelineEvent[] = [
      ...journey.timeline,
      { stage: "receipt_presented", timestamp: nowIso },
    ];

    const status = journey.isTestChannel ? "self_test" : "to_qualify";
    const alert: DecoyAlertPayload = {
      schemaVersion: "0.1.0",
      environment: this.config.environment,
      scenario: ARCHIVED_EXPORT_SCENARIO_ID,
      pack: "web-api",
      engine: "http-multi-step",
      intentSignal: "receipt_redeemed",
      releaseVersion: this.config.releaseVersion,
      journeyId: journey.journeyId,
      status,
      timeline,
      note: journey.isTestChannel
        ? "CI self-test verification signal. No operational action required."
        : "No business access granted by the decoy. Check whether an internal test or authorized scanner was active at this time before escalating.",
      actionChecklist: journey.isTestChannel
        ? ["Verify the deployed release version matches the expected build."]
        : [
            "Check if an authorized QA run or internal scanner was active at this timestamp.",
            "If unexplained, forward this timeline to your security owner for investigation.",
          ],
    };

    const target: DeliveryChannel = journey.isTestChannel ? "test" : "operational";
    const delivery = await this.dispatchAlert(target, alert, now);

    return {
      outcome: "alert_emitted",
      journeyId: journey.journeyId,
      alert,
      delivery,
    };
  }

  /**
   * Manual operational channel verification, clearly labeled EXERCISE.
   */
  public async triggerExercise(): Promise<{
    alert: DecoyAlertPayload;
    delivery: WebhookDeliveryResult;
  }> {
    const now = this.nowFn();
    const nowIso = new Date(now).toISOString();
    const alert: DecoyAlertPayload = {
      schemaVersion: "0.1.0",
      environment: this.config.environment,
      scenario: ARCHIVED_EXPORT_SCENARIO_ID,
      pack: "web-api",
      releaseVersion: this.config.releaseVersion,
      journeyId: `EX-${generateJourneyId()}`,
      status: "exercise",
      timeline: [{ stage: "receipt_presented", timestamp: nowIso }],
      note: "EXERCISE · Manual operational channel verification. No intrusion occurred.",
      actionChecklist: [
        "Confirm receipt of this EXERCISE alert in your verification checklist.",
      ],
    };

    const delivery = await this.dispatchAlert("operational", alert, now);

    return { alert, delivery };
  }

  private async dispatchAlert(
    target: DeliveryChannel,
    alert: DecoyAlertPayload,
    startedAtMs: number,
  ): Promise<WebhookDeliveryResult> {
    if (target === "test") {
      this.testInbox.push(alert);
    } else {
      this.operationalInbox.push(alert);
    }

    const delivery = await this.delivery.deliver(target, alert);
    this.deliveryLog.push(delivery);
    while (this.deliveryLog.length > MAX_DELIVERY_LOG_ENTRIES) {
      this.deliveryLog.shift();
    }

    if (this.otelExporter.isEnabled() || this.syslogExporter.isEnabled()) {
      const telemetryEvent: DecoyTelemetryEvent = {
        channel: target,
        alert,
        delivery,
        startedAtMs,
        completedAtMs: this.nowFn(),
      };
      await Promise.all([
        this.otelExporter.emit(telemetryEvent),
        this.syslogExporter.emit(telemetryEvent),
      ]);
    }

    return delivery;
  }

  public getStats(): DecoyStats {
    return {
      enabled: this.isEnabled(),
      environment: this.config.environment,
      releaseVersion: this.config.releaseVersion,
      noticeViews: this.noticeViews,
      receiptsIssued: this.receiptsIssued,
      operationalAlertsEmitted: this.operationalInbox.length,
      testAlertsEmitted: this.testInbox.length,
      dedupSuppressed: this.dedupSuppressed,
      rateLimited: this.rateLimited,
      storageErrors: this.storageErrors,
      scenarioProbes: this.scenarioProbes,
      activeScenarioCount: this.activeScenarios.length,
    };
  }

  public getStorageErrorCount(): number {
    return this.storageErrors;
  }

  public getRateLimitedCount(): number {
    return this.rateLimited;
  }

  public getDeliveryReliability(): DeliveryReliabilitySnapshot {
    return this.delivery.getReliabilitySnapshot();
  }

  public getRecentDeliveryFailures(target?: DeliveryChannel): readonly DeliveryFailureEvent[] {
    return this.delivery.getRecentFailures(target);
  }

  public getObservabilityStats(): ObservabilitySinkCounters {
    return {
      otel: this.otelExporter.getStatus(),
      syslog: this.syslogExporter.getStatus(),
    };
  }

  public getReliabilitySnapshot(): DecoyReliabilitySnapshot {
    return {
      stats: this.getStats(),
      delivery: this.getDeliveryReliability(),
      observability: this.getObservabilityStats(),
    };
  }

  public isMetricsEnabled(): boolean {
    return this.metricsEnabled;
  }

  public getMetricsPath(): string {
    return this.metricsPath;
  }

  public getSecretsToRedact(): readonly (string | undefined)[] {
    return this.secretsToRedact;
  }

  public formatMetrics(options?: { openMetrics?: boolean }): string {
    return formatPrometheusMetrics(this.getReliabilitySnapshot(), {
      openMetrics: options?.openMetrics,
      secretsToRedact: this.secretsToRedact,
    });
  }

  public getOperationalInbox(): readonly DecoyAlertPayload[] {
    return this.operationalInbox;
  }

  public getTestInbox(): readonly DecoyAlertPayload[] {
    return this.testInbox;
  }

  public getDeliveryLog(): readonly WebhookDeliveryResult[] {
    return this.deliveryLog;
  }

  /**
   * Secret-free view of the runtime config: the test secret, both webhook URLs and the
   * OTLP headers are reduced to presence flags so the result is safe to log or attach to evidence.
   */
  public getConfigSummary(): DecoyConfigSummary {
    const { testSecret, operationalWebhookUrl, testWebhookUrl, observability, ...rest } =
      this.config;
    const summary: DecoyConfigSummary = {
      ...rest,
      hasTestSecret: Boolean(testSecret),
      hasOperationalWebhook: Boolean(operationalWebhookUrl),
      hasTestWebhook: Boolean(testWebhookUrl),
    };
    if (observability) {
      const { otel, ...observabilityRest } = observability;
      const observabilitySummary: NonNullable<DecoyConfigSummary["observability"]> = {
        ...observabilityRest,
      };
      if (otel) {
        const { headers, ...otelRest } = otel;
        observabilitySummary.otel = {
          ...otelRest,
          hasHeaders: Object.keys(headers ?? {}).length > 0,
        };
      }
      summary.observability = observabilitySummary;
    }
    return summary;
  }
}
