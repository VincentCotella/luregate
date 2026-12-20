# Decoy Delivery Reliability and Opt-in Observability

**Standalone `@luregate/decoy` operations** · Zero extra runtime dependencies (Node.js built-ins only)

`@luregate/decoy` provides bounded webhook delivery retries, strict `operational` vs `test` channel isolation, redacted failure visibility, and three strictly opt-in observability exports: **Prometheus / OpenMetrics**, **OpenTelemetry OTLP/HTTP JSON**, and **Syslog RFC 5424**.

All observability sinks are **disabled by default**. Enabling or disabling any sink never alters decoy detection semantics, deduplication claims, or kill-switch behavior.

---

## Notification Retries and Failure Visibility

### Bounded Exponential Backoff

`WebhookDeliveryService` retries failed webhook deliveries (non-2xx HTTP status or thrown transport errors) up to a bounded attempt limit with exponential backoff between failed attempts:

```text
delayMs(attempt) = min(retryBaseMs * 2^(attempt - 1), retryMaxMs)
```

- Backoff is applied **only between failed attempts** (never on success and never after the final attempt).
- All parameters are clamped to safe upper bounds:

| Setting (`DecoyConfig`) | Environment variable | Default | Allowed range |
| --- | --- | --- | --- |
| `deliveryMaxAttempts` | `LUREGATE_DELIVERY_MAX_ATTEMPTS` | `2` | `1..5` |
| `deliveryRetryBaseMs` | `LUREGATE_DELIVERY_RETRY_BASE_MS` | `50` | `0..10000` |
| `deliveryRetryMaxMs` | `LUREGATE_DELIVERY_RETRY_MAX_MS` | `2000` | `0..30000` (at least `retryBaseMs` when `retryBaseMs > 0`) |
| `deliveryMaxFailureEvents` | `LUREGATE_DELIVERY_MAX_FAILURE_EVENTS` | `50` | `1..500` |

For deterministic, instant tests, inject `sleep` and `now` via `DecoyEngineDeps` or `WebhookDeliveryOptions`.

### Per-Channel Reliability Counters and Bounded Failure Buffer

`DecoyEngine.getReliabilitySnapshot()` and `WebhookDeliveryService.getReliabilitySnapshot()` track reliability separately per channel (`operational` vs `test`):

- **Engine counters** (`stats`): `noticeViews`, `receiptsIssued`, `scenarioProbes`, `operationalAlertsEmitted`, `testAlertsEmitted`, `dedupSuppressed`, `rateLimited`, `storageErrors`, `activeScenarioCount`.
- **Delivery counters** (`delivery.channels.operational` and `delivery.channels.test`): `dispatches`, `attempts`, `retries`, `succeeded`, `failed`, `unconfigured`.
- **Bounded recent failure events** (`delivery.recentFailures`): FIFO buffer capped at `deliveryMaxFailureEvents` (`droppedFailureEvents` counts evicted entries). Each entry records `timestamp`, `target`, `scenario`, `journeyId`, `status`, `attempts`, optional `statusCode`, and strictly redacted `error`.
- **Private HTTP inspection**:
  - `GET /health` includes a compact `reliability` summary (counts only, no secrets or payloads).
  - `GET /inbox` (when `enableLocalInbox: true`, private network only) includes `reliability` in JSON output and a redacted "Recent delivery failures" section in HTML output.

### Strict Channel Isolation (`test` vs `operational`)

- `POST /decoy/self-test` routes exclusively to `testWebhookUrl` (`channel = "test"`, `status = "self_test"`).
- Public decoy alerts (`status = "to_qualify"`) and `POST /decoy/exercise` (`status = "exercise"`) route exclusively to `operationalWebhookUrl` (`channel = "operational"`).
- **No cross-channel fallback**: If `testWebhookUrl` is unconfigured, test alerts increment `delivery.channels.test.unconfigured` and **never** fall back to `operationalWebhookUrl` (and vice versa).
- Deduplication keys are namespaced by channel (`op` vs `test`), so CI self-tests cannot suppress operational alerts and public visitors cannot forge test-channel routing.
- Metrics labels (`channel="operational"|"test"`), OpenTelemetry span attributes (`luregate.channel`), and Syslog structured data (`channel="..."`) preserve channel separation end-to-end.

---

## Opt-in Configuration

Every observability integration defaults to `enabled: false`.

### Environment Variables (`luregate-decoy` binary)

```bash
# Prometheus / OpenMetrics (private control route, off by default)
LUREGATE_METRICS_ENABLED=true
LUREGATE_METRICS_PATH=/metrics                 # optional; must stay under /metrics

# OpenTelemetry OTLP/HTTP JSON (off by default)
LUREGATE_OTEL_ENABLED=true
LUREGATE_OTEL_ENDPOINT=http://127.0.0.1:4318/v1/traces
LUREGATE_OTEL_SERVICE_NAME=luregate-decoy      # optional
LUREGATE_OTEL_TIMEOUT_MS=3000                  # optional (100..10000)
LUREGATE_OTEL_HEADERS_JSON='{"Authorization":"Bearer ..."}' # optional; redacted from all logs/errors

# Syslog RFC 5424 (off by default)
LUREGATE_SYSLOG_ENABLED=true
LUREGATE_SYSLOG_PROTOCOL=udp                   # udp (default) | tcp
LUREGATE_SYSLOG_HOST=127.0.0.1
LUREGATE_SYSLOG_PORT=514                       # optional (1..65535)
LUREGATE_SYSLOG_APP_NAME=luregate-decoy        # optional
LUREGATE_SYSLOG_HOSTNAME=staging-decoy         # optional (avoid raw IPs)
LUREGATE_SYSLOG_FACILITY=16                    # optional (0..23; 16 = local0)
LUREGATE_SYSLOG_TIMEOUT_MS=2000                # optional (100..10000)
```

### Programmatic Configuration (`DecoyEngine`)

```ts
import { DecoyEngine, createDecoyServer } from "@luregate/decoy";

const engine = new DecoyEngine(
  {
    environment: "staging",
    releaseVersion: "1.0.0",
    operationalWebhookUrl: process.env.LUREGATE_WEBHOOK_URL,
    testWebhookUrl: process.env.LUREGATE_TEST_WEBHOOK_URL,
    deliveryMaxAttempts: 3,
    deliveryRetryBaseMs: 100,
    deliveryRetryMaxMs: 2000,
    observability: {
      metrics: { enabled: true },
      otel: {
        enabled: true,
        endpoint: "http://127.0.0.1:4318/v1/traces",
        serviceName: "luregate-decoy",
        timeoutMs: 3000,
      },
      syslog: {
        enabled: true,
        protocol: "udp",
        host: "127.0.0.1",
        port: 514,
        facility: 16,
      },
    },
  },
  {
    // Optional dependency injection for deterministic tests or custom transports:
    // transport, sleep, now, store, otelTransport, syslogSink
  },
);

const server = createDecoyServer(engine);
```

---

## Prometheus / OpenMetrics (`/metrics`)

### Private-Only Access Controls

`/metrics` (and any subpath under `/metrics/...`) is registered in `PRIVATE_CONTROL_PATH_PREFIXES` and protected identically to `/health`, `/inbox`, `/decoy/self-test`, and `/decoy/exercise`:

1. **Disabled by default**: Returns `404` on private access unless `observability.metrics.enabled === true`.
2. **Public proxy denial (defense-in-depth)**: Any request carrying `X-Luregate-Public-Proxy` returns `403` regardless of whether metrics are enabled.
3. **Private network enforcement**: Non-loopback/non-RFC1918 remote addresses (`!isPrivateRemoteAddress(...)`) receive `403`.
4. **Path confinement**: Custom `observability.metrics.path` values outside `/metrics` or containing `..` / `?` fall back to `/metrics`.
5. **Kill-switch visibility**: `/metrics` remains scrapeable on private networks when the kill-switch disables the decoy, reporting `luregate_decoy_enabled{...} 0`.

### Content Negotiation and Exported Series

- Default `Content-Type`: `text/plain; version=0.0.4; charset=utf-8` (Prometheus exposition format).
- If `Accept` includes `application/openmetrics-text`: returns `application/openmetrics-text; version=1.0.0; charset=utf-8` terminated with `# EOF\n`.

Exported metric families (low-cardinality labels only; never journey IDs, URLs, secrets, or IPs):

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `luregate_decoy_enabled` | gauge | `environment`, `release_version` | `1` when active, `0` when disabled/kill-switched |
| `luregate_decoy_active_scenarios` | gauge | — | Active declarative scenarios mounted |
| `luregate_decoy_notice_views_total` | counter | — | Silent built-in notice views |
| `luregate_decoy_receipts_issued_total` | counter | — | Opaque receipts / scenario tokens issued |
| `luregate_decoy_scenario_probes_total` | counter | — | Silent T0 declarative scenario probes |
| `luregate_decoy_alerts_emitted_total` | counter | `channel` | Alerts emitted (`operational` / `test`) |
| `luregate_decoy_dedup_suppressed_total` | counter | — | Duplicate alerts suppressed in dedup window |
| `luregate_decoy_rate_limited_total` | counter | — | Requests rejected by rate limiter |
| `luregate_decoy_storage_errors_total` | counter | — | State store errors caught and isolated |
| `luregate_decoy_delivery_dispatches_total` | counter | `channel` | Webhook delivery dispatches initiated |
| `luregate_decoy_delivery_attempts_total` | counter | `channel` | Total webhook HTTP attempts |
| `luregate_decoy_delivery_retries_total` | counter | `channel` | Retry attempts beyond the first attempt |
| `luregate_decoy_delivery_succeeded_total` | counter | `channel` | Successful webhook deliveries |
| `luregate_decoy_delivery_failed_total` | counter | `channel` | Failed webhook deliveries after retries |
| `luregate_decoy_delivery_unconfigured_total` | counter | `channel` | Alerts skipped because channel webhook is unset |
| `luregate_decoy_delivery_recent_failures` | gauge | `channel` | Redacted failure events currently buffered |
| `luregate_decoy_delivery_dropped_failure_events_total` | counter | — | Older failure events evicted by buffer limit |
| `luregate_decoy_observability_sink_enabled` | gauge | `sink` | Opt-in status for `otel` and `syslog` (`0`/`1`) |
| `luregate_decoy_observability_events_total` | counter | `sink`, `outcome` | `emitted` / `failed` counts for `otel` and `syslog` |

---

## OpenTelemetry OTLP/HTTP JSON

`@luregate/decoy` formats standard OTLP/HTTP JSON (`ExportTraceServiceRequest`) directly without requiring `@opentelemetry/*` packages.

- **Payload**: Emits two linked spans under a shared `traceId` per emitted alert:
  1. `decoy.alert` (`SPAN_KIND_INTERNAL`): attributes `luregate.channel`, `luregate.scenario`, `luregate.status`, `luregate.journey_id`, `luregate.environment`, `luregate.release_version`, optional `luregate.pack`, `luregate.engine`, `luregate.intent_signal`, `luregate.actor_hint`, `luregate.artifact_id`, plus timeline stages as span `events`.
  2. `decoy.delivery` (`SPAN_KIND_CLIENT`, `parentSpanId = alertSpanId`): attributes `luregate.channel`, `luregate.delivery.attempted`, `luregate.delivery.delivered`, `luregate.delivery.attempts`, optional `luregate.delivery.backoff_ms`, `http.response.status_code`, and strictly redacted `error.message`; `status.code` is `1` (OK) or `2` (ERROR).
- **Transport**: Uses Node's built-in `fetch` with a bounded `AbortController` timeout (`createFetchOtelTransport`), or accepts any injected `OtelTransport`.
- **Fault isolation**: Every export runs under a bounded timeout and `try/catch` guard. Collector outages, non-2xx responses, thrown exceptions, or hung connections increment `observability.otel.failed` and never block or break alert emission or webhook delivery.

---

## Syslog RFC 5424

`formatSyslogRfc5424` produces single-line RFC 5424 messages with zero external dependencies:

```text
<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [luregate@32473 key="value" ...] MSG
```

- **Priority (`PRI = facility * 8 + severity`)**:
  - Default facility: `16` (`local0`), configurable `0..23`.
  - Severity mapping:
    - Operational delivery failure: `3` (Error)
    - Operational alert (`to_qualify`) or test delivery failure: `4` (Warning)
    - Manual operational verification (`exercise`): `5` (Notice)
    - CI self-test (`self_test`): `6` (Informational)
- **Structured data**: Uses the IANA documentation Private Enterprise Number (`luregate@32473`, RFC 5612) with RFC 5424 §6.3.3 escaping (`\`, `"`, `]`).
- **Transports**:
  - Inject any custom `SyslogSink` (`{ send(message: string): Promise<void> | void }`), or
  - Use the built-in bounded network sinks:
    - `createUdpSyslogSink` (`node:dgram`, UTF-8 payload bounded to 2048 bytes, socket closed immediately after send/timeout),
    - `createTcpSyslogSink` (`node:net`, RFC 6587 octet-counting frame `<byte-length> <message>`, bounded connect/write timeout).
- **Fault isolation**: Sink throws, rejections, or timeouts increment `observability.syslog.failed` and never propagate to the decoy engine.

---

## Redaction and Safety Guarantees

All delivery failure events, OTLP span error attributes, Syslog fields, `/inbox` entries, and Prometheus label values pass through `redactOperationalError`:

- **Webhook and collector URLs**: Every `http://` or `https://` URL is replaced completely with `[REDACTED_URL]`, and configured webhook/OTLP hostnames and secret paths are stripped even if echoed separately in DNS or socket errors.
- **Credentials and tokens**: Configured `testSecret`, OTLP header values, `Bearer`/`Basic` credentials, `Cookie`/`Set-Cookie`/`Authorization`/`X-Api-Key` assignments, and opaque `lgt_*` / canary tokens are replaced with `[REDACTED]`.
- **Network addresses**: Raw IPv4 and IPv6 addresses are replaced with `[REDACTED_IP]` while preserving semver strings (`1.2.3`) and ISO-8601 timestamps.
- **Control characters**: CR, LF, tabs, and ASCII control characters are flattened to prevent log, Syslog, or exposition-format injection, and error strings are truncated to a bounded length.

---

## Scope of Verification and Current Limits

### Verified Locally in Automated Tests (`packages/decoy/src/observability.test.ts`, `reliability.test.ts`, `proxy-security.test.ts`)

- Deterministic retry backoff schedules, upper-bound clamping, and retry success/failure accounting using injected `sleep`, `now`, and `DeliveryTransport`.
- Bounded FIFO failure buffer eviction and strict redaction of URLs, hostnames, secrets, cookies, Bearer tokens, opaque tokens, IPv4, and IPv6.
- End-to-end `test` vs `operational` channel isolation across `DecoyEngine`, HTTP routes, unconfigured channels, metrics, OTLP payloads, and Syslog messages.
- Opt-in defaults (`metrics`, `otel`, and `syslog` disabled unless explicitly enabled).
- Prometheus 0.0.4 and OpenMetrics 1.0.0 formatting, kill-switch reflection, public-proxy `403` refusal, and non-private remote address `403` refusal.
- OTLP/HTTP JSON payload structure, loopback HTTP collector delivery (`createFetchOtelTransport`), and fault/timeout isolation.
- RFC 5424 Syslog formatting, SD-PARAM escaping, local loopback UDP and TCP (RFC 6587) delivery, and fault/timeout isolation.

### Not Verified / Out of Scope in This Package

- **No live external collector or SIEM integration test**: OTLP/HTTP JSON and Syslog UDP/TCP have been verified against local loopback stubs in automated tests, not against live external services (such as Prometheus Server, OpenTelemetry Collector, Grafana Tempo, rsyslog, or Syslog-ng).
- **No TLS / mTLS Syslog transport**: Built-in network Syslog sinks support plain UDP and TCP for local/private-network sidecars or forwarders; for cross-network delivery, forward through a local agent or inject a custom TLS `SyslogSink`.
- **No OTLP protobuf binary encoding or batching queue**: OTLP export uses lightweight JSON-over-HTTP per alert event without background batching or persistent disk queues.
- **Single-process in-memory counters**: Metrics and recent failure buffers live in process memory and reset on process restart.
