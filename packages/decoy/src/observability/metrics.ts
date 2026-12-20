import { redactOperationalError } from "../redaction.js";
import type { DecoyReliabilitySnapshot } from "../types.js";

export const PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8";
export const OPENMETRICS_CONTENT_TYPE = "application/openmetrics-text; version=1.0.0; charset=utf-8";

export interface FormatMetricsOptions {
  openMetrics?: boolean;
  secretsToRedact?: readonly (string | undefined)[];
}

function escapeLabelValue(raw: string, secretsToRedact?: readonly (string | undefined)[]): string {
  const safe = redactOperationalError(raw, secretsToRedact, 128);
  return safe.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
}

function formatLabels(
  labels: Record<string, string>,
  secretsToRedact?: readonly (string | undefined)[],
): string {
  const entries = Object.entries(labels);
  if (entries.length === 0) return "";
  const formatted = entries
    .map(([key, value]) => `${key}="${escapeLabelValue(value, secretsToRedact)}"`)
    .join(",");
  return `{${formatted}}`;
}

function pushMetricFamily(
  lines: string[],
  name: string,
  type: "counter" | "gauge",
  help: string,
  samples: ReadonlyArray<{ labels?: Record<string, string>; value: number }>,
  secretsToRedact?: readonly (string | undefined)[],
): void {
  lines.push(`# HELP ${name} ${help}`);
  lines.push(`# TYPE ${name} ${type}`);
  for (const sample of samples) {
    const labelStr = sample.labels ? formatLabels(sample.labels, secretsToRedact) : "";
    const numeric = Number.isFinite(sample.value) ? sample.value : 0;
    lines.push(`${name}${labelStr} ${numeric}`);
  }
}

/**
 * Formats a decoy reliability snapshot in Prometheus / OpenMetrics text exposition format.
 * Only low-cardinality, redacted metadata and counters are emitted (never secrets, URLs, tokens, or raw IPs).
 */
export function formatPrometheusMetrics(
  snapshot: DecoyReliabilitySnapshot,
  options: FormatMetricsOptions = {},
): string {
  const lines: string[] = [];
  const { stats, delivery, observability } = snapshot;
  const secrets = options.secretsToRedact;

  const opFailuresBuffered = delivery.recentFailures.filter((e) => e.target === "operational").length;
  const testFailuresBuffered = delivery.recentFailures.filter((e) => e.target === "test").length;

  pushMetricFamily(
    lines,
    "luregate_decoy_enabled",
    "gauge",
    "Whether the decoy engine is currently enabled (1) or disabled by config/kill-switch (0).",
    [
      {
        labels: {
          environment: stats.environment,
          release_version: stats.releaseVersion,
        },
        value: stats.enabled ? 1 : 0,
      },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_active_scenarios",
    "gauge",
    "Number of active declarative decoy scenarios mounted on the engine.",
    [{ value: stats.activeScenarioCount }],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_notice_views_total",
    "counter",
    "Total number of silent notice views recorded by the built-in archived-export decoy.",
    [{ value: stats.noticeViews }],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_receipts_issued_total",
    "counter",
    "Total number of opaque decoy receipts or scenario tokens issued.",
    [{ value: stats.receiptsIssued }],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_scenario_probes_total",
    "counter",
    "Total number of silent T0 probes recorded across declarative scenarios.",
    [{ value: stats.scenarioProbes }],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_alerts_emitted_total",
    "counter",
    "Total number of decoy alerts emitted, partitioned by channel.",
    [
      { labels: { channel: "operational" }, value: stats.operationalAlertsEmitted },
      { labels: { channel: "test" }, value: stats.testAlertsEmitted },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_dedup_suppressed_total",
    "counter",
    "Total number of duplicate alert emissions suppressed within the deduplication window.",
    [{ value: stats.dedupSuppressed }],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_rate_limited_total",
    "counter",
    "Total number of requests rejected by the decoy rate limiter.",
    [{ value: stats.rateLimited }],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_storage_errors_total",
    "counter",
    "Total number of decoy state store errors caught and isolated.",
    [{ value: stats.storageErrors }],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_delivery_dispatches_total",
    "counter",
    "Total number of webhook delivery dispatches initiated per channel.",
    [
      { labels: { channel: "operational" }, value: delivery.channels.operational.dispatches },
      { labels: { channel: "test" }, value: delivery.channels.test.dispatches },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_delivery_attempts_total",
    "counter",
    "Total number of webhook delivery HTTP attempts performed per channel.",
    [
      { labels: { channel: "operational" }, value: delivery.channels.operational.attempts },
      { labels: { channel: "test" }, value: delivery.channels.test.attempts },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_delivery_retries_total",
    "counter",
    "Total number of webhook delivery retry attempts performed per channel.",
    [
      { labels: { channel: "operational" }, value: delivery.channels.operational.retries },
      { labels: { channel: "test" }, value: delivery.channels.test.retries },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_delivery_succeeded_total",
    "counter",
    "Total number of webhook deliveries that succeeded per channel.",
    [
      { labels: { channel: "operational" }, value: delivery.channels.operational.succeeded },
      { labels: { channel: "test" }, value: delivery.channels.test.succeeded },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_delivery_failed_total",
    "counter",
    "Total number of webhook deliveries that failed after exhausting retries per channel.",
    [
      { labels: { channel: "operational" }, value: delivery.channels.operational.failed },
      { labels: { channel: "test" }, value: delivery.channels.test.failed },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_delivery_unconfigured_total",
    "counter",
    "Total number of alerts whose target webhook channel was unconfigured.",
    [
      { labels: { channel: "operational" }, value: delivery.channels.operational.unconfigured },
      { labels: { channel: "test" }, value: delivery.channels.test.unconfigured },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_delivery_recent_failures",
    "gauge",
    "Current count of bounded redacted delivery failure events buffered per channel.",
    [
      { labels: { channel: "operational" }, value: opFailuresBuffered },
      { labels: { channel: "test" }, value: testFailuresBuffered },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_delivery_dropped_failure_events_total",
    "counter",
    "Total number of older delivery failure events evicted due to buffer limit.",
    [{ value: delivery.droppedFailureEvents }],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_observability_sink_enabled",
    "gauge",
    "Whether an opt-in observability sink is enabled (1) or disabled (0).",
    [
      { labels: { sink: "otel" }, value: observability.otel.enabled ? 1 : 0 },
      { labels: { sink: "syslog" }, value: observability.syslog.enabled ? 1 : 0 },
    ],
    secrets,
  );

  pushMetricFamily(
    lines,
    "luregate_decoy_observability_events_total",
    "counter",
    "Total number of opt-in observability sink export outcomes.",
    [
      { labels: { sink: "otel", outcome: "emitted" }, value: observability.otel.emitted },
      { labels: { sink: "otel", outcome: "failed" }, value: observability.otel.failed },
      { labels: { sink: "syslog", outcome: "emitted" }, value: observability.syslog.emitted },
      { labels: { sink: "syslog", outcome: "failed" }, value: observability.syslog.failed },
    ],
    secrets,
  );

  if (options.openMetrics) {
    lines.push("# EOF");
  }

  return `${lines.join("\n")}\n`;
}

export function normalizeMetricsPath(rawPath?: string): string {
  if (!rawPath || typeof rawPath !== "string") return "/metrics";
  const trimmed = rawPath.trim();
  if (!trimmed.startsWith("/metrics")) return "/metrics";
  if (trimmed === "/metrics") return "/metrics";
  if (trimmed.startsWith("/metrics/") && !trimmed.includes("..") && !trimmed.includes("?")) {
    return trimmed.replace(/\/+$/, "") || "/metrics";
  }
  return "/metrics";
}
