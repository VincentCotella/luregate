import assert from "node:assert/strict";
import { createSocket as createUdpSocket } from "node:dgram";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import {
  createServer as createHttpServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { createServer as createTcpServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EventEmitter } from "node:events";
import test from "node:test";
import {
  buildOtlpTracePayload,
  computeRetryBackoffMs,
  createDecoyServer,
  createFetchOtelTransport,
  createTcpSyslogSink,
  createUdpSyslogSink,
  DecoyEngine,
  escapeSyslogParamValue,
  formatPrometheusMetrics,
  formatSyslogRfc5424,
  isPrivateControlPath,
  MemoryDecoyStateStore,
  OPENMETRICS_CONTENT_TYPE,
  parseDeliveryConfigFromEnv,
  parseObservabilityConfigFromEnv,
  PROMETHEUS_CONTENT_TYPE,
  redactOperationalError,
  SYNTHETIC_ARCHIVES,
  WebhookDeliveryService,
  type DecoyAlertPayload,
  type DecoyStateStore,
  type DeliveryTransport,
  type OtlpExportTraceServiceRequest,
} from "./index.js";

async function listenHttp(server: Server): Promise<{ url: string; close: () => Promise<void> }> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function makeSampleAlert(overrides: Partial<DecoyAlertPayload> = {}): DecoyAlertPayload {
  return {
    schemaVersion: "0.1.0",
    environment: "staging",
    scenario: "archived-export",
    pack: "web-api",
    engine: "http-multi-step",
    intentSignal: "receipt_redeemed",
    releaseVersion: "1.2.3",
    journeyId: "7F2",
    status: "to_qualify",
    timeline: [
      { stage: "notice_viewed", timestamp: "2026-12-20T12:00:00.000Z" },
      { stage: "receipt_presented", timestamp: "2026-12-20T12:00:05.000Z" },
    ],
    note: "No business access granted.",
    actionChecklist: ["Verify authorized scan."],
    ...overrides,
  };
}

test("computeRetryBackoffMs computes bounded exponential backoff safely", () => {
  assert.equal(computeRetryBackoffMs(1, 100, 2000), 100);
  assert.equal(computeRetryBackoffMs(2, 100, 2000), 200);
  assert.equal(computeRetryBackoffMs(3, 100, 2000), 400);
  assert.equal(computeRetryBackoffMs(4, 100, 2000), 800);
  assert.equal(computeRetryBackoffMs(5, 100, 2000), 1600);
  assert.equal(computeRetryBackoffMs(6, 100, 2000), 2000);
  assert.equal(computeRetryBackoffMs(10, 100, 250), 250);
  assert.equal(computeRetryBackoffMs(0, 100, 2000), 0);
  assert.equal(computeRetryBackoffMs(1, 0, 2000), 0);
  assert.equal(computeRetryBackoffMs(1, -10, 2000), 0);
});

test("WebhookDeliveryService retries with deterministic bounded backoff, tracks per-channel counters, and succeeds on retry", async () => {
  const sleeps: number[] = [];
  let now = Date.parse("2026-12-20T12:00:00.000Z");
  let call = 0;

  const transport: DeliveryTransport = {
    async send() {
      call += 1;
      if (call === 1) return { ok: false, statusCode: 503, error: "Service Unavailable" };
      if (call === 2) throw new Error("transient socket reset");
      return { ok: true, statusCode: 202 };
    },
  };

  const service = new WebhookDeliveryService({
    operationalWebhookUrl: "https://op.internal.example/hook/secret-op-1",
    testWebhookUrl: "https://test.internal.example/hook/secret-test-1",
    maxAttempts: 4,
    retryBaseMs: 100,
    retryMaxMs: 250,
    sleep: async (ms) => {
      sleeps.push(ms);
      now += ms;
    },
    now: () => now,
    transport,
  });

  const result = await service.deliver("operational", makeSampleAlert());
  assert.equal(result.attempted, true);
  assert.equal(result.delivered, true);
  assert.equal(result.attempts, 3);
  assert.equal(result.statusCode, 202);
  assert.equal(result.backoffMs, 300);
  assert.deepEqual(sleeps, [100, 200]);

  const snap = service.getReliabilitySnapshot();
  assert.deepEqual(snap.channels.operational, {
    dispatches: 1,
    attempts: 3,
    retries: 2,
    succeeded: 1,
    failed: 0,
    unconfigured: 0,
  });
  assert.deepEqual(snap.channels.test, {
    dispatches: 0,
    attempts: 0,
    retries: 0,
    succeeded: 0,
    failed: 0,
    unconfigured: 0,
  });
  assert.equal(snap.recentFailures.length, 0);
});

test("WebhookDeliveryService bounds failures, enforces retry cap, and strictly redacts URLs, secrets, cookies, tokens, and IPs", async () => {
  const sleeps: number[] = [];
  let now = Date.parse("2026-12-20T12:10:00.000Z");

  const opUrl = "https://hooks.slack.com/services/T999/B888/SLACK_SECRET_ABC";
  const testUrl = "https://custom-webhook.internal.corp/private/notify?key=QUERY_SECRET_XYZ";
  const ciSecret = "ci-secret-token-778899";

  const transport: DeliveryTransport = {
    async send(url) {
      return {
        ok: false,
        statusCode: 502,
        error: `Failed POST ${url} from 203.0.113.42 and 2001:db8::42 Cookie: sid=COOKIE_VAL_123 Authorization: Bearer JWT_VAL_456 token=lgt_receiptsecret999999 secret=${ciSecret}\nline2`,
      };
    },
  };

  const service = new WebhookDeliveryService({
    operationalWebhookUrl: opUrl,
    testWebhookUrl: testUrl,
    maxAttempts: 4,
    retryBaseMs: 100,
    retryMaxMs: 250,
    maxFailureEvents: 2,
    secretsToRedact: [ciSecret],
    sleep: async (ms) => {
      sleeps.push(ms);
      now += ms;
    },
    now: () => now,
    transport,
  });

  const opFail1 = await service.deliver("operational", makeSampleAlert({ journeyId: "OP1" }));
  assert.equal(opFail1.delivered, false);
  assert.equal(opFail1.attempts, 4);
  assert.equal(opFail1.backoffMs, 550);
  assert.deepEqual(sleeps, [100, 200, 250]);

  await service.deliver("test", makeSampleAlert({ journeyId: "TS1", status: "self_test" }));
  await service.deliver("operational", makeSampleAlert({ journeyId: "OP2" }));

  const snap = service.getReliabilitySnapshot();
  assert.equal(snap.channels.operational.dispatches, 2);
  assert.equal(snap.channels.operational.attempts, 8);
  assert.equal(snap.channels.operational.retries, 6);
  assert.equal(snap.channels.operational.failed, 2);
  assert.equal(snap.channels.test.dispatches, 1);
  assert.equal(snap.channels.test.attempts, 4);
  assert.equal(snap.channels.test.retries, 3);
  assert.equal(snap.channels.test.failed, 1);

  // Ring buffer bounded to 2: oldest event (OP1) evicted
  assert.equal(snap.recentFailuresLimit, 2);
  assert.equal(snap.recentFailures.length, 2);
  assert.equal(snap.droppedFailureEvents, 1);
  assert.deepEqual(
    snap.recentFailures.map((e) => e.journeyId),
    ["TS1", "OP2"],
  );
  assert.deepEqual(
    service.getRecentFailures("test").map((e) => e.journeyId),
    ["TS1"],
  );
  assert.deepEqual(
    service.getRecentFailures("operational").map((e) => e.journeyId),
    ["OP2"],
  );

  // Strict redaction check: zero sensitive leakage and no raw newlines
  const serialized = JSON.stringify(snap.recentFailures);
  for (const forbidden of [
    opUrl,
    testUrl,
    "hooks.slack.com",
    "custom-webhook.internal.corp",
    "SLACK_SECRET_ABC",
    "QUERY_SECRET_XYZ",
    ciSecret,
    "COOKIE_VAL_123",
    "JWT_VAL_456",
    "lgt_receiptsecret999999",
    "203.0.113.42",
    "2001:db8::42",
  ]) {
    assert.equal(serialized.includes(forbidden), false, `Failure event leaked: ${forbidden}`);
  }
  for (const failure of snap.recentFailures) {
    assert.equal(/[\r\n]/.test(failure.error), false);
    assert.ok(failure.error.includes("[REDACTED_URL]"));
  }
});

test("redactOperationalError preserves semver and ISO timestamps while redacting URLs, IPv4, IPv6, cookies, and tokens", () => {
  const output = redactOperationalError(
    "v1.2.3 at 2026-12-20T14:04:00.000Z failed https://internal.hook.example/a/b?x=1 from ::ffff:192.0.2.5 and 2001:db8::1 and 198.51.100.7 with Cookie: auth=abc123",
  );
  assert.ok(output.includes("v1.2.3"));
  assert.ok(output.includes("2026-12-20T14:04:00.000Z"));
  assert.ok(output.includes("[REDACTED_URL]"));
  for (const leaked of [
    "internal.hook.example",
    "192.0.2.5",
    "2001:db8::1",
    "198.51.100.7",
    "abc123",
  ]) {
    assert.equal(output.includes(leaked), false, `Expected redaction of ${leaked}`);
  }
});

test("strict test vs operational channel isolation holds across engine, unconfigured channels, HTTP routes, and sinks", async () => {
  const routed: Array<{ url: string; status: string }> = [];
  const otelPayloads: OtlpExportTraceServiceRequest[] = [];
  const syslogMessages: string[] = [];

  const engine = new DecoyEngine(
    {
      enabled: true,
      environment: "staging",
      releaseVersion: "2.1.0",
      testSecret: "isolated-test-secret",
      operationalWebhookUrl: "https://op.internal/webhook",
      testWebhookUrl: undefined, // intentionally unconfigured to prove no fallback to operational!
      deliveryMaxAttempts: 2,
      deliveryRetryBaseMs: 0,
      enableLocalInbox: true,
      observability: {
        metrics: { enabled: true },
        otel: { enabled: true, serviceName: "decoy-isolation-test" },
        syslog: { enabled: true, hostname: "staging-node", appName: "decoy-test" },
      },
    },
    {
      sleep: async () => {},
      transport: {
        async send(url, payload) {
          routed.push({ url, status: payload.status });
          return { ok: true, statusCode: 200 };
        },
      },
      otelTransport: {
        async send(_endpoint, payload) {
          otelPayloads.push(payload);
          return { ok: true, statusCode: 200 };
        },
      },
      syslogSink: {
        send(message) {
          syslogMessages.push(message);
        },
      },
    },
  );

  const server = await listenHttp(createDecoyServer(engine));
  try {
    // 1. Self-test goes to test channel only (unconfigured -> never touches operational webhook!)
    const selfTestRes = await fetch(`${server.url}/decoy/self-test`, {
      method: "POST",
      headers: { "x-luregate-test-secret": "isolated-test-secret" },
    });
    assert.equal(selfTestRes.status, 200);
    assert.equal(routed.length, 0, "Test channel must NEVER fall back to operationalWebhookUrl");

    // 2. Exercise goes to operational channel
    const exerciseRes = await fetch(`${server.url}/decoy/exercise`, {
      method: "POST",
      headers: { "x-luregate-test-secret": "isolated-test-secret" },
    });
    assert.equal(exerciseRes.status, 200);

    // 3. Public visitor trying to forge isTestChannel: true still routes to operational channel
    const reqRes = await fetch(`${server.url}/decoy/export-archive/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0]!.id, isTestChannel: true }),
    });
    const { receiptToken } = (await reqRes.json()) as { receiptToken: string };
    const redeemRes = await fetch(`${server.url}/decoy/export-archive/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ receiptToken }),
    });
    assert.equal(redeemRes.status, 403);

    assert.deepEqual(routed, [
      { url: "https://op.internal/webhook", status: "exercise" },
      { url: "https://op.internal/webhook", status: "to_qualify" },
    ]);

    const snap = engine.getReliabilitySnapshot();
    assert.equal(snap.stats.testAlertsEmitted, 1);
    assert.equal(snap.stats.operationalAlertsEmitted, 2);
    assert.equal(snap.delivery.channels.test.unconfigured, 1);
    assert.equal(snap.delivery.channels.test.dispatches, 0);
    assert.equal(snap.delivery.channels.operational.dispatches, 2);
    assert.equal(snap.delivery.channels.operational.succeeded, 2);

    // OTel payloads explicitly tag channels separately
    assert.equal(otelPayloads.length, 3);
    const otelChannels = otelPayloads.map((p) => {
      const alertSpan = p.resourceSpans[0]!.scopeSpans[0]!.spans[0]!;
      return alertSpan.attributes.find((a) => a.key === "luregate.channel")?.value.stringValue;
    });
    assert.deepEqual(otelChannels, ["test", "operational", "operational"]);

    // Syslog messages explicitly tag channels & severities separately
    assert.equal(syslogMessages.length, 3);
    assert.match(syslogMessages[0]!, /^<134>1 .* channel="test" .* status="self_test"/); // local0(16)*8+info(6)=134
    assert.match(syslogMessages[1]!, /^<133>1 .* channel="operational" .* status="exercise"/); // local0(16)*8+notice(5)=133
    assert.match(syslogMessages[2]!, /^<132>1 .* channel="operational" .* status="to_qualify"/); // local0(16)*8+warning(4)=132
  } finally {
    await server.close();
  }
});

test("observability is strictly opt-in (disabled by default) and env parsers enforce opt-in semantics", async () => {
  let otelCalls = 0;
  let syslogCalls = 0;

  const engine = new DecoyEngine(
    {
      operationalWebhookUrl: "https://op.internal/hook",
    },
    {
      sleep: async () => {},
      transport: { async send() { return { ok: true, statusCode: 200 }; } },
      otelTransport: {
        async send() {
          otelCalls += 1;
          return { ok: true, statusCode: 200 };
        },
      },
      syslogSink: {
        send() {
          syslogCalls += 1;
        },
      },
    },
  );

  assert.equal(engine.isMetricsEnabled(), false);
  assert.deepEqual(engine.getObservabilityStats(), {
    otel: { enabled: false, emitted: 0, failed: 0 },
    syslog: { enabled: false, emitted: 0, failed: 0 },
  });

  await engine.triggerExercise();
  assert.equal(otelCalls, 0);
  assert.equal(syslogCalls, 0);

  const server = await listenHttp(createDecoyServer(engine));
  try {
    // /metrics returns 404 when disabled on loopback
    const metricsRes = await fetch(`${server.url}/metrics`);
    assert.equal(metricsRes.status, 404);

    // /metrics still returns 403 when marked as public proxy ingress (defense-in-depth)
    const publicMetricsRes = await fetch(`${server.url}/metrics`, {
      headers: { "x-luregate-public-proxy": "1" },
    });
    assert.equal(publicMetricsRes.status, 403);
  } finally {
    await server.close();
  }

  // Env parsers keep everything off by default and parse explicit opt-in cleanly
  const defaultEnv = parseObservabilityConfigFromEnv({});
  assert.equal(defaultEnv.metrics?.enabled, false);
  assert.equal(defaultEnv.metrics?.path, "/metrics");
  assert.equal(defaultEnv.otel?.enabled, false);
  assert.equal(defaultEnv.syslog?.enabled, false);

  const optedInEnv = parseObservabilityConfigFromEnv({
    LUREGATE_METRICS_ENABLED: "true",
    LUREGATE_METRICS_PATH: "/metrics/decoy",
    LUREGATE_OTEL_ENABLED: "true",
    LUREGATE_OTEL_ENDPOINT: "http://127.0.0.1:4318/v1/traces",
    LUREGATE_OTEL_HEADERS_JSON: '{"Authorization":"Bearer otlp-secret"}',
    LUREGATE_OTEL_SERVICE_NAME: "staging-decoy",
    LUREGATE_OTEL_TIMEOUT_MS: "1500",
    LUREGATE_SYSLOG_ENABLED: "true",
    LUREGATE_SYSLOG_PROTOCOL: "tcp",
    LUREGATE_SYSLOG_HOST: "127.0.0.1",
    LUREGATE_SYSLOG_PORT: "6514",
    LUREGATE_SYSLOG_FACILITY: "17",
  });
  assert.equal(optedInEnv.metrics?.enabled, true);
  assert.equal(optedInEnv.metrics?.path, "/metrics/decoy");
  assert.equal(optedInEnv.otel?.enabled, true);
  assert.equal(optedInEnv.otel?.endpoint, "http://127.0.0.1:4318/v1/traces");
  assert.deepEqual(optedInEnv.otel?.headers, { Authorization: "Bearer otlp-secret" });
  assert.equal(optedInEnv.otel?.serviceName, "staging-decoy");
  assert.equal(optedInEnv.otel?.timeoutMs, 1500);
  assert.equal(optedInEnv.syslog?.enabled, true);
  assert.equal(optedInEnv.syslog?.protocol, "tcp");
  assert.equal(optedInEnv.syslog?.host, "127.0.0.1");
  assert.equal(optedInEnv.syslog?.port, 6514);
  assert.equal(optedInEnv.syslog?.facility, 17);

  // Path traversal or non-/metrics prefix falls back safely to /metrics
  assert.equal(
    parseObservabilityConfigFromEnv({ LUREGATE_METRICS_PATH: "/decoy/metrics" }).metrics?.path,
    "/metrics",
  );
  assert.equal(
    parseObservabilityConfigFromEnv({ LUREGATE_METRICS_PATH: "/metrics/../health" }).metrics?.path,
    "/metrics",
  );

  const deliveryEnv = parseDeliveryConfigFromEnv({
    LUREGATE_DELIVERY_MAX_ATTEMPTS: "3",
    LUREGATE_DELIVERY_RETRY_BASE_MS: "100",
    LUREGATE_DELIVERY_RETRY_MAX_MS: "1000",
    LUREGATE_DELIVERY_MAX_FAILURE_EVENTS: "25",
  });
  assert.deepEqual(deliveryEnv, {
    deliveryMaxAttempts: 3,
    deliveryRetryBaseMs: 100,
    deliveryRetryMaxMs: 1000,
    deliveryMaxFailureEvents: 25,
  });
});

test("Prometheus / OpenMetrics endpoint exposes accurate counters, obeys kill-switch, and enforces private-only access", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-metrics-"));
  const ksFile = join(tmp, "DISABLE");

  const innerStore = new MemoryDecoyStateStore();
  let failProbe = false;
  const store: DecoyStateStore = {
    setJourney: (j) => innerStore.setJourney(j),
    getJourney: (h) => innerStore.getJourney(h),
    pruneJourneys: (n, r) => innerStore.pruneJourneys(n, r),
    evictOldestJourneys: (m) => innerStore.evictOldestJourneys(m),
    claimDedupIfAbsent: (k, e, n) => innerStore.claimDedupIfAbsent(k, e, n),
    pruneDedup: (n) => innerStore.pruneDedup(n),
    checkAndIncrementRateLimit: (k, n, m) => innerStore.checkAndIncrementRateLimit(k, n, m),
    incrementScenarioProbe: (s) => {
      if (failProbe) throw new Error("disk fault");
      return innerStore.incrementScenarioProbe(s);
    },
  };

  const opSecretUrl = "https://hooks.slack.com/services/T111/B222/NEVER_LEAK_METRICS";
  const engine = new DecoyEngine(
    {
      enabled: true,
      environment: "staging",
      releaseVersion: "3.0.0",
      killSwitchFile: ksFile,
      maxRequestsPerMinute: 1,
      testSecret: "metrics-secret-999",
      operationalWebhookUrl: opSecretUrl,
      deliveryMaxAttempts: 2,
      deliveryRetryBaseMs: 0,
      observability: {
        metrics: { enabled: true },
      },
    },
    {
      store,
      sleep: async () => {},
      transport: {
        async send() {
          return { ok: false, statusCode: 500, error: `Error calling ${opSecretUrl}` };
        },
      },
    },
  );

  assert.equal(isPrivateControlPath("/metrics"), true);
  assert.equal(isPrivateControlPath("/metrics/custom"), true);

  // Exercise counters: 1 notice view, 1 rate-limit rejection, 1 storage error, 1 failed operational delivery
  engine.recordNoticeView();
  assert.equal(engine.checkRateLimit("client-a"), true);
  assert.equal(engine.checkRateLimit("client-a"), false);
  failProbe = true;
  engine.recordScenarioProbe("probe-1");
  failProbe = false;
  await engine.triggerExercise();

  const rawServer = createDecoyServer(engine);
  const server = await listenHttp(rawServer);

  try {
    // 1. Public proxy header MUST be refused with 403
    const proxyRes = await fetch(`${server.url}/metrics`, {
      headers: { "x-luregate-public-proxy": "1" },
    });
    assert.equal(proxyRes.status, 403);

    // 2. Non-private remote IP MUST be refused with 403 (direct handler check)
    let capturedStatus = 0;
    let capturedBody = "";
    const fakeReq = Object.assign(new EventEmitter(), {
      method: "GET",
      url: "/metrics",
      headers: {},
      socket: { remoteAddress: "203.0.113.99" },
    }) as unknown as IncomingMessage;
    const fakeRes = Object.assign(new EventEmitter(), {
      statusCode: 200,
      writeHead(code: number) {
        capturedStatus = code;
        return fakeRes;
      },
      end(chunk?: string | Buffer) {
        capturedBody = chunk ? String(chunk) : "";
        fakeRes.emit("finish");
        return fakeRes;
      },
    }) as unknown as ServerResponse;
    rawServer.emit("request", fakeReq, fakeRes);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(capturedStatus, 403);
    assert.match(capturedBody, /private network access/i);

    // 3. Private loopback scrape returns Prometheus 0.0.4 text
    const promRes = await fetch(`${server.url}/metrics`);
    assert.equal(promRes.status, 200);
    assert.equal(promRes.headers.get("content-type"), PROMETHEUS_CONTENT_TYPE);
    assert.equal(promRes.headers.get("cache-control"), "no-store");
    const promText = await promRes.text();

    assert.ok(promText.includes('# TYPE luregate_decoy_enabled gauge'));
    assert.ok(
      promText.includes('luregate_decoy_enabled{environment="staging",release_version="3.0.0"} 1'),
    );
    assert.ok(promText.includes("luregate_decoy_notice_views_total 1"));
    assert.ok(promText.includes("luregate_decoy_rate_limited_total 1"));
    assert.ok(promText.includes("luregate_decoy_storage_errors_total 1"));
    assert.ok(promText.includes('luregate_decoy_alerts_emitted_total{channel="operational"} 1'));
    assert.ok(promText.includes('luregate_decoy_alerts_emitted_total{channel="test"} 0'));
    assert.ok(promText.includes('luregate_decoy_delivery_attempts_total{channel="operational"} 2'));
    assert.ok(promText.includes('luregate_decoy_delivery_retries_total{channel="operational"} 1'));
    assert.ok(promText.includes('luregate_decoy_delivery_failed_total{channel="operational"} 1'));
    assert.ok(promText.includes('luregate_decoy_delivery_recent_failures{channel="operational"} 1'));
    assert.equal(promText.includes("NEVER_LEAK_METRICS"), false);
    assert.equal(promText.includes("metrics-secret-999"), false);

    // 4. OpenMetrics negotiation appends # EOF
    const omRes = await fetch(`${server.url}/metrics`, {
      headers: { accept: "application/openmetrics-text; version=1.0.0" },
    });
    assert.equal(omRes.status, 200);
    assert.equal(omRes.headers.get("content-type"), OPENMETRICS_CONTENT_TYPE);
    const omText = await omRes.text();
    assert.ok(omText.endsWith("# EOF\n"));

    // 5. Kill-switch disables decoy while /metrics stays scrapeable and reports 0
    writeFileSync(ksFile, "stop", "utf8");
    const disabledRes = await fetch(`${server.url}/metrics`);
    assert.equal(disabledRes.status, 200);
    const disabledText = await disabledRes.text();
    assert.ok(
      disabledText.includes('luregate_decoy_enabled{environment="staging",release_version="3.0.0"} 0'),
    );

    // Pure formatter escapes quotes/backslashes safely
    const escapedText = formatPrometheusMetrics({
      ...engine.getReliabilitySnapshot(),
      stats: {
        ...engine.getStats(),
        environment: 'prod-"a\\b"',
      },
    });
    assert.ok(escapedText.includes('environment="prod-\\"a\\\\b\\""'));
  } finally {
    await server.close();
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("OpenTelemetry OTLP/HTTP JSON builds redacted spans and isolates exporter failures/timeouts", async () => {
  const opUrl = "https://hooks.slack.com/services/T1/B2/OTEL_SECRET_URL";
  const otlpAuth = "Bearer otlp-top-secret-token";

  // 1. Pure payload structure & redaction check
  const payload = buildOtlpTracePayload(
    {
      channel: "operational",
      alert: makeSampleAlert({ journeyId: "OT1" }),
      delivery: {
        target: "operational",
        attempted: true,
        delivered: false,
        attempts: 2,
        statusCode: 502,
        backoffMs: 50,
        error: `POST ${opUrl} failed with Authorization: ${otlpAuth} from 203.0.113.10`,
      },
      startedAtMs: 1_700_000_000_000,
      completedAtMs: 1_700_000_000_250,
    },
    {
      serviceName: "luregate-decoy-prod",
      secretsToRedact: [opUrl, otlpAuth],
      traceId: "0123456789abcdef0123456789abcdef",
      alertSpanId: "0123456789abcdef",
      deliverySpanId: "fedcba9876543210",
    },
  );

  const spans = payload.resourceSpans[0]!.scopeSpans[0]!.spans;
  assert.equal(spans.length, 2);
  const [alertSpan, deliverySpan] = spans as [typeof spans[0], typeof spans[1]];
  assert.equal(alertSpan.name, "decoy.alert");
  assert.equal(deliverySpan.name, "decoy.delivery");
  assert.equal(deliverySpan.traceId, alertSpan.traceId);
  assert.equal(deliverySpan.parentSpanId, alertSpan.spanId);
  assert.equal(alertSpan.events?.length, 2);
  assert.equal(deliverySpan.status.code, 2); // ERROR

  const serialized = JSON.stringify(payload);
  for (const secret of [opUrl, "OTEL_SECRET_URL", otlpAuth, "203.0.113.10"]) {
    assert.equal(serialized.includes(secret), false, `OTLP payload leaked ${secret}`);
  }

  // 2. Real loopback HTTP collector test via createFetchOtelTransport
  const receivedBodies: OtlpExportTraceServiceRequest[] = [];
  const receivedAuth: Array<string | undefined> = [];
  const collectorServer = await listenHttp(
    createHttpServer(async (req, res) => {
      receivedAuth.push(req.headers.authorization);
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      receivedBodies.push(JSON.parse(Buffer.concat(chunks).toString("utf8")) as OtlpExportTraceServiceRequest);
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    }),
  );

  try {
    const fetchTransport = createFetchOtelTransport(1000);
    const sendRes = await fetchTransport.send(
      `${collectorServer.url}/v1/traces`,
      payload,
      { Authorization: otlpAuth },
    );
    assert.equal(sendRes.ok, true);
    assert.equal(sendRes.statusCode, 200);
    assert.equal(receivedBodies.length, 1);
    assert.equal(receivedAuth[0], otlpAuth);
  } finally {
    await collectorServer.close();
  }

  // 3. Fault isolation: throwing, non-ok, and hanging OTel transports never break alert emission
  for (const mode of ["throw", "http500", "timeout"] as const) {
    let webhookCalls = 0;
    const engine = new DecoyEngine(
      {
        operationalWebhookUrl: "https://op.internal/hook",
        deliveryRetryBaseMs: 0,
        observability: {
          otel: { enabled: true, timeoutMs: 100 },
        },
      },
      {
        sleep: async () => {},
        transport: {
          async send() {
            webhookCalls += 1;
            return { ok: true, statusCode: 200 };
          },
        },
        otelTransport: {
          async send() {
            if (mode === "throw") throw new Error("OTLP transport boom");
            if (mode === "http500") return { ok: false, statusCode: 500, error: "collector down" };
            return await new Promise((_resolve, reject) => {
              const t = setTimeout(() => reject(new Error("late rejection after timeout")), 150);
              t.unref?.();
            });
          },
        },
      },
    );

    const ex = await engine.triggerExercise();
    assert.equal(ex.delivery.delivered, true, `mode=${mode}: webhook delivery must succeed`);
    assert.equal(webhookCalls, 1);
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
    assert.deepEqual(engine.getObservabilityStats().otel, {
      enabled: true,
      emitted: 0,
      failed: 1,
    });
  }
});

test("Syslog RFC 5424 formats redacted messages, supports local UDP/TCP sinks, and isolates sink failures", async () => {
  const secretUrl = "https://discord.com/api/webhooks/12345/SYSLOG_SECRET_TOKEN";
  const formatted = formatSyslogRfc5424(
    {
      channel: "operational",
      alert: makeSampleAlert({
        journeyId: "SL1",
        scenario: 'trap-"a]\\b"',
      }),
      delivery: {
        target: "operational",
        attempted: true,
        delivered: false,
        attempts: 2,
        statusCode: 503,
        error: `Failed ${secretUrl} from 198.51.100.88\r\nCookie: sid=COOKIE_DROP`,
      },
      startedAtMs: Date.parse("2026-12-20T13:00:00.000Z"),
      completedAtMs: Date.parse("2026-12-20T13:00:01.000Z"),
    },
    {
      facility: 16,
      hostname: "staging-decoy-01",
      appName: "luregate-decoy",
      procId: "4242",
      secretsToRedact: [secretUrl],
    },
  );

  // RFC 5424 header check: PRI = 16*8 + 3 (Error) = 131
  assert.match(
    formatted,
    /^<131>1 2026-12-20T13:00:01\.000Z staging-decoy-01 luregate-decoy 4242 decoy-delivery-failure \[luregate@32473 /,
  );
  assert.equal(/[\r\n]/.test(formatted), false);
  // RFC 5424 SD-PARAM escaping for \, ", and ]
  assert.equal(escapeSyslogParamValue('a\\b"c]d'), 'a\\\\b\\"c\\]d');
  assert.ok(formatted.includes('scenario="trap-\\"a\\]\\\\b\\""'));

  for (const leaked of [secretUrl, "SYSLOG_SECRET_TOKEN", "198.51.100.88", "COOKIE_DROP"]) {
    assert.equal(formatted.includes(leaked), false, `Syslog message leaked ${leaked}`);
  }

  // Real local UDP loopback test
  const udpReceived: string[] = [];
  const udpServer = createUdpSocket("udp4");
  await new Promise<void>((resolve) => {
    udpServer.on("message", (msg) => udpReceived.push(msg.toString("utf8")));
    udpServer.bind(0, "127.0.0.1", () => resolve());
  });
  const udpAddr = udpServer.address() as AddressInfo;

  try {
    const udpSink = createUdpSyslogSink({ host: "127.0.0.1", port: udpAddr.port, timeoutMs: 1000 });
    await udpSink.send(formatted);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(udpReceived.length, 1);
    assert.equal(udpReceived[0], formatted);
  } finally {
    await new Promise<void>((resolve) => udpServer.close(() => resolve()));
  }

  // Real local TCP loopback test (RFC 6587 octet-counting frame)
  const tcpChunks: Buffer[] = [];
  const tcpServer = createTcpServer((socket) => {
    socket.on("data", (chunk) => tcpChunks.push(Buffer.from(chunk)));
  });
  await new Promise<void>((resolve) => tcpServer.listen(0, "127.0.0.1", () => resolve()));
  const tcpAddr = tcpServer.address() as AddressInfo;

  try {
    const tcpSink = createTcpSyslogSink({ host: "127.0.0.1", port: tcpAddr.port, timeoutMs: 1000 });
    await tcpSink.send(formatted);
    await new Promise((r) => setTimeout(r, 30));
    const receivedFrame = Buffer.concat(tcpChunks).toString("utf8");
    const expectedPrefix = `${Buffer.byteLength(formatted, "utf8")} `;
    assert.equal(receivedFrame, `${expectedPrefix}${formatted}`);
  } finally {
    await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
  }

  // Fault isolation: throwing and hanging Syslog sinks never break alerts or webhook delivery
  for (const mode of ["throw", "timeout"] as const) {
    const engine = new DecoyEngine(
      {
        operationalWebhookUrl: "https://op.internal/hook",
        deliveryRetryBaseMs: 0,
        observability: {
          syslog: { enabled: true, timeoutMs: 100 },
        },
      },
      {
        sleep: async () => {},
        transport: { async send() { return { ok: true, statusCode: 200 }; } },
        syslogSink: {
          send() {
            if (mode === "throw") throw new Error("syslog socket unavailable");
            return new Promise<void>((_resolve, reject) => {
              const t = setTimeout(() => reject(new Error("late syslog reject")), 150);
              t.unref?.();
            });
          },
        },
      },
    );

    const ex = await engine.triggerExercise();
    assert.equal(ex.delivery.delivered, true);
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
    assert.deepEqual(engine.getObservabilityStats().syslog, {
      enabled: true,
      emitted: 0,
      failed: 1,
    });
  }
});

test("HTTP /health and /inbox expose redacted delivery failure visibility and bounds clamping works", async () => {
  const sleeps: number[] = [];
  const secretUrl = "https://hooks.slack.com/services/T1/B2/INBOX_SECRET_999";
  const engine = new DecoyEngine(
    {
      enabled: true,
      environment: "staging",
      releaseVersion: "1.9.0",
      testSecret: "inbox-ci-secret",
      operationalWebhookUrl: secretUrl,
      deliveryMaxAttempts: 99, // clamped to 5
      deliveryRetryBaseMs: 999_999, // clamped to 10_000
      deliveryRetryMaxMs: 999_999, // clamped to 30_000
      deliveryMaxFailureEvents: 9_999, // clamped to 500
      enableLocalInbox: true,
    },
    {
      sleep: async (ms) => {
        sleeps.push(ms);
      },
      transport: {
        async send() {
          return {
            ok: false,
            statusCode: 502,
            error: `<script>alert(1)</script> POST ${secretUrl} from 198.51.100.5`,
          };
        },
      },
    },
  );

  const server = await listenHttp(createDecoyServer(engine));
  try {
    const exRes = await fetch(`${server.url}/decoy/exercise`, {
      method: "POST",
      headers: { "x-luregate-test-secret": "inbox-ci-secret" },
    });
    assert.equal(exRes.status, 200);
    // Clamped to 5 attempts => 4 sleeps: 10000, 20000, 30000, 30000
    assert.deepEqual(sleeps, [10_000, 20_000, 30_000, 30_000]);
    assert.equal(engine.getDeliveryReliability().recentFailuresLimit, 500);

    const healthJson = (await (await fetch(`${server.url}/health`)).json()) as {
      reliability: {
        delivery: { operational: { failed: number; retries: number } };
        recentFailureCount: number;
      };
    };
    assert.equal(healthJson.reliability.delivery.operational.failed, 1);
    assert.equal(healthJson.reliability.delivery.operational.retries, 4);
    assert.equal(healthJson.reliability.recentFailureCount, 1);

    const inboxJsonText = await (
      await fetch(`${server.url}/inbox`, { headers: { accept: "application/json" } })
    ).text();
    const inboxHtmlText = await (
      await fetch(`${server.url}/inbox`, { headers: { accept: "text/html" } })
    ).text();

    assert.ok(inboxJsonText.includes('"recentFailures"'));
    assert.ok(inboxHtmlText.includes("Recent delivery failures (1)"));
    assert.equal(inboxHtmlText.includes("<script>"), false, "HTML inbox must escape error strings");
    assert.equal(inboxJsonText.includes("INBOX_SECRET_999"), false);
    assert.equal(inboxHtmlText.includes("INBOX_SECRET_999"), false);
    assert.equal(inboxJsonText.includes("198.51.100.5"), false);
    assert.equal(inboxHtmlText.includes("198.51.100.5"), false);
  } finally {
    await server.close();
  }
});
