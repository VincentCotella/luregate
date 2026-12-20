import type { DecoyConfig, DecoyObservabilityConfig } from "../types.js";
import { normalizeMetricsPath } from "./metrics.js";

function parseOptionalInt(value: string | undefined): number | undefined {
  if (!value || !value.trim()) return undefined;
  const parsed = Number(value.trim());
  return Number.isFinite(parsed) ? Math.trunc(parsed) : undefined;
}

function parseOptionalHeadersJson(value: string | undefined): Record<string, string> | undefined {
  if (!value || !value.trim()) return undefined;
  try {
    const parsed = JSON.parse(value) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === "string" && k.trim().length > 0) {
        headers[k.trim()] = v;
      }
    }
    return Object.keys(headers).length > 0 ? headers : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Parses opt-in observability configuration from environment variables.
 * Every sink (metrics, OpenTelemetry, Syslog) is disabled unless explicitly enabled (`=== "true"`).
 */
export function parseObservabilityConfigFromEnv(
  env: Record<string, string | undefined>,
): DecoyObservabilityConfig {
  const metricsEnabled = env.LUREGATE_METRICS_ENABLED === "true";
  const otelEnabled = env.LUREGATE_OTEL_ENABLED === "true";
  const syslogEnabled = env.LUREGATE_SYSLOG_ENABLED === "true";
  const rawSyslogProtocol = env.LUREGATE_SYSLOG_PROTOCOL?.trim().toLowerCase();

  return {
    metrics: {
      enabled: metricsEnabled,
      path: normalizeMetricsPath(env.LUREGATE_METRICS_PATH),
    },
    otel: {
      enabled: otelEnabled,
      endpoint: env.LUREGATE_OTEL_ENDPOINT?.trim() || undefined,
      headers: parseOptionalHeadersJson(env.LUREGATE_OTEL_HEADERS_JSON),
      serviceName: env.LUREGATE_OTEL_SERVICE_NAME?.trim() || undefined,
      timeoutMs: parseOptionalInt(env.LUREGATE_OTEL_TIMEOUT_MS),
    },
    syslog: {
      enabled: syslogEnabled,
      protocol: rawSyslogProtocol === "tcp" ? "tcp" : "udp",
      host: env.LUREGATE_SYSLOG_HOST?.trim() || undefined,
      port: parseOptionalInt(env.LUREGATE_SYSLOG_PORT),
      appName: env.LUREGATE_SYSLOG_APP_NAME?.trim() || undefined,
      hostname: env.LUREGATE_SYSLOG_HOSTNAME?.trim() || undefined,
      facility: parseOptionalInt(env.LUREGATE_SYSLOG_FACILITY),
      timeoutMs: parseOptionalInt(env.LUREGATE_SYSLOG_TIMEOUT_MS),
    },
  };
}

/**
 * Parses optional delivery retry / failure-visibility configuration from environment variables.
 */
export function parseDeliveryConfigFromEnv(
  env: Record<string, string | undefined>,
): Pick<
  DecoyConfig,
  | "deliveryMaxAttempts"
  | "deliveryRetryBaseMs"
  | "deliveryRetryMaxMs"
  | "deliveryMaxFailureEvents"
> {
  return {
    deliveryMaxAttempts: parseOptionalInt(env.LUREGATE_DELIVERY_MAX_ATTEMPTS),
    deliveryRetryBaseMs: parseOptionalInt(env.LUREGATE_DELIVERY_RETRY_BASE_MS),
    deliveryRetryMaxMs: parseOptionalInt(env.LUREGATE_DELIVERY_RETRY_MAX_MS),
    deliveryMaxFailureEvents: parseOptionalInt(env.LUREGATE_DELIVERY_MAX_FAILURE_EVENTS),
  };
}
