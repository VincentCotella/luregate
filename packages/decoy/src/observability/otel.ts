import { randomBytes } from "node:crypto";
import { redactOperationalError } from "../redaction.js";
import type {
  DecoyAlertPayload,
  DecoyOtelConfig,
  DeliveryChannel,
  ObservabilitySinkStatus,
  WebhookDeliveryResult,
} from "../types.js";

export const DEFAULT_OTEL_SERVICE_NAME = "luregate-decoy";
export const DEFAULT_OTEL_TIMEOUT_MS = 3_000;
export const MAX_OTEL_TIMEOUT_MS = 10_000;

export interface DecoyTelemetryEvent {
  channel: DeliveryChannel;
  alert: DecoyAlertPayload;
  delivery: WebhookDeliveryResult;
  startedAtMs: number;
  completedAtMs: number;
}

export interface OtlpKeyValue {
  key: string;
  value: {
    stringValue?: string;
    intValue?: string;
    boolValue?: boolean;
  };
}

export interface OtlpSpanEvent {
  name: string;
  timeUnixNano: string;
  attributes?: OtlpKeyValue[];
}

export interface OtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: OtlpKeyValue[];
  events?: OtlpSpanEvent[];
  status: {
    code: 0 | 1 | 2;
    message?: string;
  };
}

export interface OtlpExportTraceServiceRequest {
  resourceSpans: Array<{
    resource: {
      attributes: OtlpKeyValue[];
    };
    scopeSpans: Array<{
      scope: {
        name: string;
        version: string;
      };
      spans: OtlpSpan[];
    }>;
  }>;
}

export interface OtelTransport {
  send(
    endpoint: string,
    payload: OtlpExportTraceServiceRequest,
    headers?: Record<string, string>,
  ): Promise<{ ok: boolean; statusCode?: number; error?: string }>;
}

function clampTimeout(value: number | undefined): number {
  if (value === undefined || !Number.isFinite(value)) return DEFAULT_OTEL_TIMEOUT_MS;
  return Math.min(Math.max(Math.trunc(value), 100), MAX_OTEL_TIMEOUT_MS);
}

function msToUnixNano(ms: number): string {
  const safeMs = Number.isFinite(ms) ? Math.max(0, Math.trunc(ms)) : 0;
  return (BigInt(safeMs) * 1_000_000n).toString();
}

function isoToUnixNano(iso: string, fallbackMs: number): string {
  const parsed = Date.parse(iso);
  return msToUnixNano(Number.isFinite(parsed) ? parsed : fallbackMs);
}

function strAttr(key: string, value: string): OtlpKeyValue {
  return { key, value: { stringValue: value } };
}

function intAttr(key: string, value: number): OtlpKeyValue {
  return { key, value: { intValue: String(Math.trunc(value)) } };
}

function boolAttr(key: string, value: boolean): OtlpKeyValue {
  return { key, value: { boolValue: value } };
}

export interface BuildOtlpPayloadOptions {
  serviceName?: string;
  secretsToRedact?: readonly (string | undefined)[];
  traceId?: string;
  alertSpanId?: string;
  deliverySpanId?: string;
}

/**
 * Pure OTLP/HTTP JSON (`ExportTraceServiceRequest`) builder with zero `@opentelemetry/*` dependencies.
 * Emits a `decoy.alert` span and a child `decoy.delivery` span under the same trace,
 * strictly redacted so webhook URLs, secrets, tokens, cookies, and raw IPs never leave the process.
 */
export function buildOtlpTracePayload(
  event: DecoyTelemetryEvent,
  options: BuildOtlpPayloadOptions = {},
): OtlpExportTraceServiceRequest {
  const secrets = options.secretsToRedact ?? [];
  const redact = (value: string, maxLen = 200) => redactOperationalError(value, secrets, maxLen);

  const traceId = options.traceId ?? randomBytes(16).toString("hex");
  const alertSpanId = options.alertSpanId ?? randomBytes(8).toString("hex");
  const deliverySpanId = options.deliverySpanId ?? randomBytes(8).toString("hex");

  const startNano = msToUnixNano(event.startedAtMs);
  const endNano = msToUnixNano(Math.max(event.completedAtMs, event.startedAtMs));

  const { alert, delivery, channel } = event;
  const serviceName = redact(options.serviceName ?? DEFAULT_OTEL_SERVICE_NAME, 64) || DEFAULT_OTEL_SERVICE_NAME;

  const alertAttributes: OtlpKeyValue[] = [
    strAttr("luregate.channel", channel),
    strAttr("luregate.scenario", redact(alert.scenario, 128)),
    strAttr("luregate.status", alert.status),
    strAttr("luregate.journey_id", redact(alert.journeyId, 64)),
    strAttr("luregate.environment", redact(alert.environment, 64)),
    strAttr("luregate.release_version", redact(alert.releaseVersion, 64)),
  ];

  if (alert.pack) alertAttributes.push(strAttr("luregate.pack", alert.pack));
  if (alert.engine) alertAttributes.push(strAttr("luregate.engine", alert.engine));
  if (alert.intentSignal) alertAttributes.push(strAttr("luregate.intent_signal", redact(alert.intentSignal, 128)));
  if (alert.actorHint) alertAttributes.push(strAttr("luregate.actor_hint", alert.actorHint));
  if (alert.artifactId) alertAttributes.push(strAttr("luregate.artifact_id", redact(alert.artifactId, 128)));

  const timelineEvents: OtlpSpanEvent[] = alert.timeline.map((item) => ({
    name: redact(item.stage, 64),
    timeUnixNano: isoToUnixNano(item.timestamp, event.startedAtMs),
  }));

  const alertSpan: OtlpSpan = {
    traceId,
    spanId: alertSpanId,
    name: "decoy.alert",
    kind: 1, // SPAN_KIND_INTERNAL
    startTimeUnixNano: startNano,
    endTimeUnixNano: endNano,
    attributes: alertAttributes,
    events: timelineEvents,
    status: { code: 1 }, // STATUS_CODE_OK
  };

  const deliveryAttributes: OtlpKeyValue[] = [
    strAttr("luregate.channel", delivery.target),
    strAttr("luregate.scenario", redact(alert.scenario, 128)),
    strAttr("luregate.journey_id", redact(alert.journeyId, 64)),
    boolAttr("luregate.delivery.attempted", delivery.attempted),
    boolAttr("luregate.delivery.delivered", delivery.delivered),
    intAttr("luregate.delivery.attempts", delivery.attempts),
  ];

  if (delivery.backoffMs !== undefined) {
    deliveryAttributes.push(intAttr("luregate.delivery.backoff_ms", delivery.backoffMs));
  }
  if (delivery.statusCode !== undefined) {
    deliveryAttributes.push(intAttr("http.response.status_code", delivery.statusCode));
  }

  const deliveryFailed = delivery.attempted && !delivery.delivered;
  const redactedError = delivery.error ? redact(delivery.error, 240) : undefined;
  if (redactedError) {
    deliveryAttributes.push(strAttr("error.message", redactedError));
  }

  const deliverySpan: OtlpSpan = {
    traceId,
    spanId: deliverySpanId,
    parentSpanId: alertSpanId,
    name: "decoy.delivery",
    kind: 3, // SPAN_KIND_CLIENT
    startTimeUnixNano: startNano,
    endTimeUnixNano: endNano,
    attributes: deliveryAttributes,
    status: deliveryFailed
      ? { code: 2, message: redactedError ?? "Webhook delivery failed" } // STATUS_CODE_ERROR
      : { code: 1 }, // STATUS_CODE_OK
  };

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            strAttr("service.name", serviceName),
            strAttr("service.version", redact(alert.releaseVersion, 64)),
            strAttr("deployment.environment.name", redact(alert.environment, 64)),
          ],
        },
        scopeSpans: [
          {
            scope: {
              name: "@luregate/decoy",
              version: "0.1.0",
            },
            spans: [alertSpan, deliverySpan],
          },
        ],
      },
    ],
  };
}

export function createFetchOtelTransport(timeoutMs = DEFAULT_OTEL_TIMEOUT_MS): OtelTransport {
  const boundedTimeoutMs = clampTimeout(timeoutMs);
  return {
    async send(endpoint, payload, headers = {}) {
      try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), boundedTimeoutMs);
        timeout.unref?.();
        try {
          const res = await fetch(endpoint, {
            method: "POST",
            headers: {
              ...headers,
              "content-type": "application/json",
              "user-agent": "luregate-decoy/0.2.0",
            },
            body: JSON.stringify(payload),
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

async function runWithBoundedTimeout<T>(
  operation: () => Promise<T>,
  timeoutMs: number,
): Promise<{ ok: false } | { ok: true; value: T }> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeoutPromise = new Promise<{ ok: false }>((resolve) => {
      timer = setTimeout(() => resolve({ ok: false }), timeoutMs);
      timer.unref?.();
    });
    const opPromise = Promise.resolve()
      .then(operation)
      .then(
        (value) => ({ ok: true as const, value }),
        () => ({ ok: false as const }),
      );
    return await Promise.race([opPromise, timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export interface OtelExporterOptions {
  config?: DecoyOtelConfig;
  transport?: OtelTransport;
  secretsToRedact?: readonly (string | undefined)[];
}

/**
 * Fault-isolated opt-in OpenTelemetry OTLP/HTTP JSON exporter.
 * Disabled by default; failures are counted and never propagated to the decoy engine.
 */
export class OtelObservabilityExporter {
  private readonly enabled: boolean;
  private readonly endpoint?: string;
  private readonly headers?: Record<string, string>;
  private readonly serviceName: string;
  private readonly timeoutMs: number;
  private readonly transport?: OtelTransport;
  private readonly secretsToRedact: readonly (string | undefined)[];

  private emitted = 0;
  private failed = 0;

  constructor(options: OtelExporterOptions = {}) {
    const cfg = options.config;
    this.enabled = cfg?.enabled === true;
    this.endpoint = cfg?.endpoint?.trim() || undefined;
    this.headers = cfg?.headers ? { ...cfg.headers } : undefined;
    this.serviceName = cfg?.serviceName?.trim() || DEFAULT_OTEL_SERVICE_NAME;
    this.timeoutMs = clampTimeout(cfg?.timeoutMs);
    this.secretsToRedact = [
      ...(options.secretsToRedact ?? []),
      this.endpoint,
      ...Object.values(this.headers ?? {}),
    ];
    if (this.enabled) {
      this.transport =
        options.transport ??
        (this.endpoint ? createFetchOtelTransport(this.timeoutMs) : undefined);
    }
  }

  public isEnabled(): boolean {
    return this.enabled;
  }

  public getStatus(): ObservabilitySinkStatus {
    return {
      enabled: this.enabled,
      emitted: this.emitted,
      failed: this.failed,
    };
  }

  public async emit(event: DecoyTelemetryEvent): Promise<boolean> {
    if (!this.enabled) return false;
    if (!this.transport) {
      this.failed += 1;
      return false;
    }

    const endpoint = this.endpoint ?? "otlp://injected";
    try {
      const payload = buildOtlpTracePayload(event, {
        serviceName: this.serviceName,
        secretsToRedact: this.secretsToRedact,
      });
      const raced = await runWithBoundedTimeout(
        () => this.transport!.send(endpoint, payload, this.headers),
        this.timeoutMs,
      );
      if (!raced.ok || !raced.value?.ok) {
        this.failed += 1;
        return false;
      }
      this.emitted += 1;
      return true;
    } catch {
      this.failed += 1;
      return false;
    }
  }
}
