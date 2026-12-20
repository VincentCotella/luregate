import { redactOperationalError } from "./redaction.js";
import type {
  DecoyAlertPayload,
  DeliveryChannel,
  DeliveryChannelCounters,
  DeliveryFailureEvent,
  DeliveryReliabilitySnapshot,
  WebhookDeliveryResult,
} from "./types.js";
import { formatWebhookBody, type WebhookFormat } from "./webhooks.js";

export const DEFAULT_MAX_DELIVERY_ATTEMPTS = 2;
export const MAX_DELIVERY_ATTEMPTS = 5;
export const DEFAULT_DELIVERY_TIMEOUT_MS = 5000;
export const DEFAULT_RETRY_BACKOFF_BASE_MS = 50;
export const DEFAULT_RETRY_BACKOFF_MAX_MS = 2_000;
export const MAX_RETRY_BACKOFF_BASE_MS = 10_000;
export const MAX_RETRY_BACKOFF_MAX_MS = 30_000;
export const DEFAULT_MAX_FAILURE_EVENTS = 50;
export const MAX_FAILURE_EVENTS = 500;

export type SleepFn = (ms: number) => Promise<void>;

export const defaultSleep: SleepFn = (ms) =>
  new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });

/**
 * Computes bounded exponential backoff in milliseconds before retry `attempt + 1`.
 * `attempt` is 1-based (1 = delay after first failure, 2 = after second failure, ...).
 */
export function computeRetryBackoffMs(
  attempt: number,
  baseMs: number,
  maxMs: number,
): number {
  if (!Number.isFinite(attempt) || attempt < 1) return 0;
  if (!Number.isFinite(baseMs) || baseMs <= 0) return 0;
  if (!Number.isFinite(maxMs) || maxMs <= 0) return 0;
  const raw = baseMs * 2 ** Math.min(Math.floor(attempt) - 1, 16);
  return Math.min(Math.round(raw), Math.round(maxMs));
}

function clampInteger(value: number | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.min(Math.max(Math.trunc(value), min), max);
}

function createEmptyChannelCounters(): DeliveryChannelCounters {
  return {
    dispatches: 0,
    attempts: 0,
    retries: 0,
    succeeded: 0,
    failed: 0,
    unconfigured: 0,
  };
}

export interface DeliveryTransport {
  send(
    url: string,
    payload: DecoyAlertPayload,
    format?: WebhookFormat,
  ): Promise<{ ok: boolean; statusCode?: number; error?: string }>;
}

export function createFetchDeliveryTransport(
  timeoutMs = DEFAULT_DELIVERY_TIMEOUT_MS,
): DeliveryTransport {
  const boundedTimeoutMs = clampInteger(timeoutMs, DEFAULT_DELIVERY_TIMEOUT_MS, 250, 30_000);
  return {
    async send(url, payload, format = "auto") {
      try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), boundedTimeoutMs);
        timeout.unref?.();
        try {
          const body = formatWebhookBody(url, payload, format);
          const res = await fetch(url, {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "user-agent": "luregate-decoy/0.2.0",
            },
            body: JSON.stringify(body),
            signal: controller.signal,
          });
          return { ok: res.ok, statusCode: res.status };
        } finally {
          clearTimeout(timeout);
        }
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    },
  };
}

export const defaultFetchTransport: DeliveryTransport = createFetchDeliveryTransport();

export interface WebhookDeliveryOptions {
  transport?: DeliveryTransport;
  operationalWebhookUrl?: string;
  testWebhookUrl?: string;
  webhookFormat?: WebhookFormat;
  maxAttempts?: number;
  retryBaseMs?: number;
  retryMaxMs?: number;
  maxFailureEvents?: number;
  sleep?: SleepFn;
  now?: () => number;
  secretsToRedact?: readonly (string | undefined)[];
}

export class WebhookDeliveryService {
  private readonly transport: DeliveryTransport;
  private readonly operationalWebhookUrl?: string;
  private readonly testWebhookUrl?: string;
  private readonly webhookFormat: WebhookFormat;
  private readonly maxAttempts: number;
  private readonly retryBaseMs: number;
  private readonly retryMaxMs: number;
  private readonly maxFailureEvents: number;
  private readonly sleepFn: SleepFn;
  private readonly nowFn: () => number;
  private readonly secretsToRedact: readonly (string | undefined)[];

  private readonly counters: Record<DeliveryChannel, DeliveryChannelCounters> = {
    operational: createEmptyChannelCounters(),
    test: createEmptyChannelCounters(),
  };
  private readonly recentFailures: DeliveryFailureEvent[] = [];
  private droppedFailureEvents = 0;

  constructor(options: WebhookDeliveryOptions = {}) {
    this.transport = options.transport ?? defaultFetchTransport;
    this.operationalWebhookUrl = options.operationalWebhookUrl;
    this.testWebhookUrl = options.testWebhookUrl;
    this.webhookFormat = options.webhookFormat ?? "auto";
    this.maxAttempts = clampInteger(
      options.maxAttempts,
      DEFAULT_MAX_DELIVERY_ATTEMPTS,
      1,
      MAX_DELIVERY_ATTEMPTS,
    );
    this.retryBaseMs = clampInteger(
      options.retryBaseMs,
      DEFAULT_RETRY_BACKOFF_BASE_MS,
      0,
      MAX_RETRY_BACKOFF_BASE_MS,
    );
    const rawMax = clampInteger(
      options.retryMaxMs,
      DEFAULT_RETRY_BACKOFF_MAX_MS,
      0,
      MAX_RETRY_BACKOFF_MAX_MS,
    );
    this.retryMaxMs = this.retryBaseMs === 0 ? 0 : Math.max(rawMax, this.retryBaseMs);
    this.maxFailureEvents = clampInteger(
      options.maxFailureEvents,
      DEFAULT_MAX_FAILURE_EVENTS,
      1,
      MAX_FAILURE_EVENTS,
    );
    this.sleepFn = options.sleep ?? defaultSleep;
    this.nowFn = options.now ?? (() => Date.now());
    this.secretsToRedact = [
      ...(options.secretsToRedact ?? []),
      options.operationalWebhookUrl,
      options.testWebhookUrl,
    ];
  }

  public getTargetUrl(target: DeliveryChannel): string | undefined {
    return target === "test" ? this.testWebhookUrl : this.operationalWebhookUrl;
  }

  public getChannelCounters(target: DeliveryChannel): DeliveryChannelCounters {
    return { ...this.counters[target] };
  }

  public getRecentFailures(target?: DeliveryChannel): readonly DeliveryFailureEvent[] {
    if (!target) {
      return this.recentFailures.map((event) => ({ ...event }));
    }
    return this.recentFailures
      .filter((event) => event.target === target)
      .map((event) => ({ ...event }));
  }

  public getReliabilitySnapshot(): DeliveryReliabilitySnapshot {
    return {
      channels: {
        operational: { ...this.counters.operational },
        test: { ...this.counters.test },
      },
      recentFailures: this.recentFailures.map((event) => ({ ...event })),
      recentFailuresLimit: this.maxFailureEvents,
      droppedFailureEvents: this.droppedFailureEvents,
    };
  }

  public async deliver(
    target: DeliveryChannel,
    payload: DecoyAlertPayload,
  ): Promise<WebhookDeliveryResult> {
    const channelCounters = this.counters[target];
    const url = this.getTargetUrl(target);
    if (!url) {
      channelCounters.unconfigured += 1;
      return {
        target,
        attempted: false,
        delivered: false,
        attempts: 0,
        timestamp: new Date(this.nowFn()).toISOString(),
      };
    }

    channelCounters.dispatches += 1;

    let lastStatusCode: number | undefined;
    let lastError: string | undefined;
    let totalBackoffMs = 0;

    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      channelCounters.attempts += 1;
      if (attempt > 1) {
        channelCounters.retries += 1;
      }

      try {
        const res = await this.transport.send(url, payload, this.webhookFormat);
        lastStatusCode = res.statusCode;
        lastError = res.error;
        if (res.ok) {
          channelCounters.succeeded += 1;
          return {
            target,
            attempted: true,
            delivered: true,
            attempts: attempt,
            statusCode: res.statusCode,
            backoffMs: totalBackoffMs,
            timestamp: new Date(this.nowFn()).toISOString(),
          };
        }
      } catch (err) {
        lastStatusCode = undefined;
        lastError = err instanceof Error ? err.message : String(err);
      }

      if (attempt < this.maxAttempts) {
        const delayMs = computeRetryBackoffMs(attempt, this.retryBaseMs, this.retryMaxMs);
        if (delayMs > 0) {
          await this.sleepFn(delayMs);
          totalBackoffMs += delayMs;
        }
      }
    }

    channelCounters.failed += 1;
    const completedAt = new Date(this.nowFn()).toISOString();
    const rawError = lastError ?? `HTTP ${lastStatusCode ?? "error"}`;
    const redactedError = redactOperationalError(rawError, this.secretsToRedact);

    const failureEvent: DeliveryFailureEvent = {
      timestamp: completedAt,
      target,
      scenario: payload.scenario,
      journeyId: payload.journeyId,
      status: payload.status,
      attempts: this.maxAttempts,
      ...(lastStatusCode !== undefined ? { statusCode: lastStatusCode } : {}),
      error: redactedError,
    };

    this.recentFailures.push(failureEvent);
    while (this.recentFailures.length > this.maxFailureEvents) {
      this.recentFailures.shift();
      this.droppedFailureEvents += 1;
    }

    return {
      target,
      attempted: true,
      delivered: false,
      attempts: this.maxAttempts,
      statusCode: lastStatusCode,
      error: redactedError,
      backoffMs: totalBackoffMs,
      timestamp: completedAt,
    };
  }
}
