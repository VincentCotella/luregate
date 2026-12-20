import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { Agent, createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  createDecoyServer,
  DecoyEngine,
  PUBLIC_PROXY_MARKER_HEADER,
  SENSITIVE_REQUEST_HEADERS,
  SYNTHETIC_ARCHIVES,
} from "../../packages/decoy/dist/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const STAGING_KIT_DIR = __dirname;

const TEST_SECRETS = {
  decoyTestSecret: "fake-outage-ci-secret-998877",
  opWebhookToken: "FAKE_OUTAGE_OP_WEBHOOK_112233",
  testWebhookToken: "FAKE_OUTAGE_TEST_WEBHOOK_445566",
  appCookie: "session=fake-business-app-session-556677",
  appBearer: "fake-business-app-jwt-778899",
  apiKey: "fake-staging-api-key-334455",
  csrfToken: "fake-staging-csrf-token-667788",
};

const STACK_AND_INTERNAL_PATTERNS = [
  /Error:/,
  /\n\s+at\s+/,
  /ECONNREFUSED/i,
  /ECONNRESET/i,
  /ETIMEDOUT/i,
  /socket hang up/i,
  /packages\/decoy/i,
  /node:http/i,
];

const PRIVATE_DECOY_ROUTE_PATTERNS = [
  /^\/decoy\/(self-test|exercise)(\/|$)/i,
  /^\/__decoy(\/|$)/i,
];

async function listenLocal(server, port = 0) {
  await new Promise((resolvePromise, rejectPromise) => {
    const onError = (err) => {
      server.off("listening", onListening);
      rejectPromise(err);
    };
    const onListening = () => {
      server.off("error", onError);
      resolvePromise();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, "127.0.0.1");
  });

  const addr = server.address();
  assert.ok(addr && typeof addr === "object", "Expected TCP AddressInfo");
  return {
    server,
    port: addr.port,
    url: `http://127.0.0.1:${addr.port}`,
    close: async () => {
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await new Promise((resolvePromise) => server.close(() => resolvePromise()));
    },
  };
}

/**
 * Simulates an independent business application with zero shared state or runtime
 * dependency on Luregate Decoy.
 */
function createBusinessAppServer() {
  let requestCount = 0;

  const server = createServer((req, res) => {
    requestCount += 1;
    const method = (req.method ?? "GET").toUpperCase();
    const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;

    if (method === "GET" && pathname === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><body><h1>Business App</h1></body></html>");
      return;
    }

    if (method === "GET" && pathname === "/api/health") {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ status: "ok", service: "business-app" }));
      return;
    }

    if (method === "GET" && pathname === "/api/orders") {
      res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
      res.end(
        JSON.stringify({
          orders: [
            { id: "ord-1001", status: "paid" },
            { id: "ord-1002", status: "shipped" },
          ],
          hasAuthHeader: typeof req.headers.authorization === "string" && req.headers.authorization.length > 0,
          hasCookie: typeof req.headers.cookie === "string" && req.headers.cookie.length > 0,
        }),
      );
      return;
    }

    res.writeHead(404, { "content-type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ error: "Not found" }));
  });

  return {
    server,
    getRequestCount: () => requestCount,
  };
}

function sendSanitizedProxyError(res, statusCode, message) {
  if (res.headersSent || res.writableEnded) {
    res.destroy();
    return;
  }
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(JSON.stringify({ error: message }));
}

/**
 * Minimal reverse proxy mirroring the routing and isolation contract in
 * `kits/staging-docker/nginx-decoy.conf` and `kits/staging-docker/traefik-decoy.yml`:
 * - Blocks private Decoy control routes (`/decoy/self-test`, `/decoy/exercise`, `/__decoy/*`) with 403.
 * - Forwards only `/decoy/*` to Decoy with short bounded timeouts, stripped sensitive request headers,
 *   forced `X-Luregate-Public-Proxy: 1`, stripped `Set-Cookie`, and `Cache-Control: no-store`.
 * - Routes business application paths (`/`, `/api/health`, `/api/orders`, etc.) to the business app
 *   over an isolated HTTP agent without stripping application credentials.
 * - Never routes `/health` or `/inbox` to Decoy.
 */
function createStagingReverseProxy({
  getAppTarget,
  getDecoyTarget,
  decoyTimeoutMs = 200,
  appTimeoutMs = 1500,
}) {
  const appAgent = new Agent({ keepAlive: false });
  const decoyAgent = new Agent({ keepAlive: false });

  const server = createServer(async (req, res) => {
    const rawUrl = req.url ?? "/";
    const method = (req.method ?? "GET").toUpperCase();
    const pathname = new URL(rawUrl, "http://127.0.0.1").pathname;

    if (PRIVATE_DECOY_ROUTE_PATTERNS.some((pattern) => pattern.test(pathname))) {
      sendSanitizedProxyError(res, 403, "Forbidden");
      return;
    }

    const isDecoyRoute = pathname.startsWith("/decoy/");
    const targetUrl = new URL(isDecoyRoute ? getDecoyTarget() : getAppTarget());
    const timeoutMs = isDecoyRoute ? decoyTimeoutMs : appTimeoutMs;
    const agent = isDecoyRoute ? decoyAgent : appAgent;

    const forwardHeaders = {};
    for (const [key, value] of Object.entries(req.headers)) {
      if (value === undefined) continue;
      const lower = key.toLowerCase();
      if (lower === "connection" || lower === "keep-alive" || lower === "transfer-encoding") {
        continue;
      }
      forwardHeaders[lower] = Array.isArray(value) ? value.join(", ") : value;
    }

    if (isDecoyRoute) {
      for (const sensitive of SENSITIVE_REQUEST_HEADERS) {
        delete forwardHeaders[sensitive];
      }
      forwardHeaders[PUBLIC_PROXY_MARKER_HEADER] = "1";
    }
    forwardHeaders.host = req.headers.host ?? targetUrl.host;

    const bodyChunks = [];
    for await (const chunk of req) {
      bodyChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const requestBody = bodyChunks.length > 0 ? Buffer.concat(bodyChunks) : undefined;
    if (requestBody) {
      forwardHeaders["content-length"] = String(requestBody.length);
    } else {
      delete forwardHeaders["content-length"];
    }

    let settled = false;
    let upstreamReq;
    let deadlineTimer;

    const cleanup = () => {
      if (deadlineTimer) {
        clearTimeout(deadlineTimer);
        deadlineTimer = undefined;
      }
    };

    const fail = (statusCode, message) => {
      if (settled) return;
      settled = true;
      cleanup();
      upstreamReq?.destroy();
      sendSanitizedProxyError(res, statusCode, message);
    };

    upstreamReq = httpRequest(
      {
        protocol: targetUrl.protocol,
        hostname: targetUrl.hostname,
        port: targetUrl.port,
        method,
        path: rawUrl,
        headers: forwardHeaders,
        agent,
        timeout: timeoutMs,
      },
      (upstreamRes) => {
        const chunks = [];
        upstreamRes.on("data", (chunk) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });
        upstreamRes.on("aborted", () => {
          fail(502, "Bad gateway");
        });
        upstreamRes.on("error", () => {
          fail(502, "Bad gateway");
        });
        upstreamRes.on("end", () => {
          if (settled) return;
          if (!upstreamRes.complete) {
            fail(502, "Bad gateway");
            return;
          }
          settled = true;
          cleanup();

          const responseHeaders = {};
          for (const [k, v] of Object.entries(upstreamRes.headers)) {
            if (v === undefined) continue;
            const lower = k.toLowerCase();
            if (lower === "transfer-encoding" || lower === "connection") continue;
            responseHeaders[lower] = v;
          }

          if (isDecoyRoute) {
            delete responseHeaders["set-cookie"];
            responseHeaders["cache-control"] = "no-store";
          }

          const payload = Buffer.concat(chunks);
          responseHeaders["content-length"] = String(payload.length);
          res.writeHead(upstreamRes.statusCode ?? 502, responseHeaders);
          res.end(payload);
        });
      },
    );

    deadlineTimer = setTimeout(() => {
      fail(504, "Gateway timeout");
    }, timeoutMs);
    deadlineTimer.unref?.();

    upstreamReq.on("timeout", () => {
      fail(504, "Gateway timeout");
    });

    upstreamReq.on("error", () => {
      fail(502, "Bad gateway");
    });

    req.on("close", () => {
      if (!settled && !res.writableEnded) {
        settled = true;
        cleanup();
        upstreamReq.destroy();
      }
    });

    if (requestBody && method !== "GET" && method !== "HEAD") {
      upstreamReq.end(requestBody);
    } else {
      upstreamReq.end();
    }
  });

  const destroyAgents = () => {
    appAgent.destroy();
    decoyAgent.destroy();
  };

  return { server, destroyAgents };
}

function createRealDecoyEngine(killSwitchFile) {
  return new DecoyEngine(
    {
      enabled: true,
      environment: "staging",
      releaseVersion: "0.1.0",
      tokenTtlSeconds: 600,
      dedupWindowSeconds: 600,
      maxRequestsPerMinute: 120,
      killSwitchFile,
      testSecret: TEST_SECRETS.decoyTestSecret,
      operationalWebhookUrl: `https://hooks.slack.com/services/T00000000/B00000000/${TEST_SECRETS.opWebhookToken}`,
      testWebhookUrl: `https://discord.com/api/webhooks/999888777/${TEST_SECRETS.testWebhookToken}`,
      enableLocalInbox: true,
    },
    {
      transport: {
        async send() {
          return { ok: true, statusCode: 200 };
        },
      },
    },
  );
}

async function assertAppAvailable(baseUrl, { maxLatencyMs = 1000 } = {}) {
  const timings = {};

  const homeStart = performance.now();
  const homeRes = await fetch(`${baseUrl}/`, { signal: AbortSignal.timeout(2000) });
  timings.homeMs = performance.now() - homeStart;
  assert.equal(homeRes.status, 200, `Expected GET / to return 200, got ${homeRes.status}`);
  const homeBody = await homeRes.text();
  assert.match(homeBody, /Business App/);
  assert.ok(
    timings.homeMs < maxLatencyMs,
    `GET / latency ${timings.homeMs.toFixed(1)}ms exceeded budget ${maxLatencyMs}ms`,
  );

  const healthStart = performance.now();
  const healthRes = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(2000) });
  timings.healthMs = performance.now() - healthStart;
  assert.equal(healthRes.status, 200, `Expected GET /api/health to return 200, got ${healthRes.status}`);
  const healthJson = await healthRes.json();
  assert.deepEqual(healthJson, { status: "ok", service: "business-app" });
  assert.ok(
    timings.healthMs < maxLatencyMs,
    `GET /api/health latency ${timings.healthMs.toFixed(1)}ms exceeded budget ${maxLatencyMs}ms`,
  );

  const ordersStart = performance.now();
  const ordersRes = await fetch(`${baseUrl}/api/orders`, {
    headers: {
      Cookie: TEST_SECRETS.appCookie,
      Authorization: `Bearer ${TEST_SECRETS.appBearer}`,
    },
    signal: AbortSignal.timeout(2000),
  });
  timings.ordersMs = performance.now() - ordersStart;
  assert.equal(ordersRes.status, 200, `Expected GET /api/orders to return 200, got ${ordersRes.status}`);
  const ordersJson = await ordersRes.json();
  assert.equal(ordersJson.orders.length, 2);
  assert.equal(ordersJson.hasAuthHeader, true, "App route must preserve Authorization header");
  assert.equal(ordersJson.hasCookie, true, "App route must preserve Cookie header");
  assert.ok(
    timings.ordersMs < maxLatencyMs,
    `GET /api/orders latency ${timings.ordersMs.toFixed(1)}ms exceeded budget ${maxLatencyMs}ms`,
  );

  return timings;
}

function assertNoLeakOrStackTrace(bodyText, extraForbidden = []) {
  for (const pattern of STACK_AND_INTERNAL_PATTERNS) {
    assert.doesNotMatch(
      bodyText,
      pattern,
      `Response leaked internal error or stack trace matching ${pattern}: ${bodyText}`,
    );
  }
  const forbiddenValues = [
    ...Object.values(TEST_SECRETS),
    ...extraForbidden.filter(Boolean),
  ];
  for (const secret of forbiddenValues) {
    assert.equal(
      bodyText.includes(secret),
      false,
      `Response leaked sensitive value "${secret}": ${bodyText}`,
    );
  }
}

async function getUnusedLocalPort() {
  const tempServer = createServer();
  const bound = await listenLocal(tempServer, 0);
  const { port } = bound;
  await bound.close();
  return port;
}

describe("Milestone 4 · Proxy and Decoy outage resilience", () => {
  test("baseline routing isolates app traffic, enforces Decoy header stripping, and blocks private routes", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "luregate-outage-baseline-"));
    const killSwitchFile = join(tmpDir, "DISABLE");
    const app = createBusinessAppServer();
    const appBound = await listenLocal(app.server);

    const engine = createRealDecoyEngine(killSwitchFile);
    const decoyBound = await listenLocal(createDecoyServer(engine));

    const proxy = createStagingReverseProxy({
      getAppTarget: () => appBound.url,
      getDecoyTarget: () => decoyBound.url,
    });
    const proxyBound = await listenLocal(proxy.server);

    try {
      await assertAppAvailable(proxyBound.url);

      // Private control routes are denied at the proxy (403) and never reach Decoy control actions
      for (const privatePath of [
        "/decoy/self-test",
        "/decoy/SELF-TEST/",
        "/decoy/exercise",
        "/decoy/exercise/run",
        "/__decoy/admin",
        "/__decoy/health",
      ]) {
        const res = await fetch(`${proxyBound.url}${privatePath}`, {
          method: "POST",
          headers: { "X-Luregate-Test-Secret": TEST_SECRETS.decoyTestSecret },
        });
        assert.equal(res.status, 403, `Expected 403 for private route ${privatePath}`);
        assert.equal(res.headers.get("cache-control"), "no-store");
        assertNoLeakOrStackTrace(await res.text());
      }

      // /health and /inbox are never routed to Decoy from the public proxy
      for (const nonDecoyPrivate of ["/health", "/inbox"]) {
        const res = await fetch(`${proxyBound.url}${nonDecoyPrivate}`);
        assert.equal(res.status, 404, `Expected ${nonDecoyPrivate} not to route to Decoy`);
      }

      // Public Decoy route works normally
      const noticeRes = await fetch(`${proxyBound.url}/decoy/export-archive`, {
        headers: {
          Accept: "application/json",
          Cookie: TEST_SECRETS.appCookie,
          Authorization: `Bearer ${TEST_SECRETS.appBearer}`,
        },
      });
      assert.equal(noticeRes.status, 200);
      assert.equal(noticeRes.headers.get("cache-control"), "no-store");
      assert.equal(noticeRes.headers.get("set-cookie"), null);
      const noticeJson = await noticeRes.json();
      assert.equal(noticeJson.scenario, "archived-export");
      assert.equal(engine.getStats().operationalAlertsEmitted, 0);

      // Verify Authorization header is stripped on /decoy/* by requesting a real receipt and
      // attempting to redeem it solely via Authorization: Bearer (must fail with 400, never 403)
      const reqRes = await fetch(`${proxyBound.url}/decoy/export-archive/request`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0].id }),
      });
      assert.equal(reqRes.status, 200);
      const { receiptToken } = await reqRes.json();

      const bearerRedeemRes = await fetch(`${proxyBound.url}/decoy/export-archive/redeem`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          Authorization: `Bearer ${receiptToken}`,
        },
        body: JSON.stringify({}),
      });
      assert.equal(
        bearerRedeemRes.status,
        400,
        "Proxy must strip Authorization before forwarding to Decoy",
      );
      assert.equal(engine.getStats().operationalAlertsEmitted, 0);
    } finally {
      proxy.destroyAgents();
      await Promise.all([proxyBound.close(), decoyBound.close(), appBound.close()]);
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("hot kill-switch (DISABLE file): /decoy/* returns 503 immediately while app stays 200 at normal latency", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "luregate-outage-killswitch-"));
    const killSwitchFile = join(tmpDir, "DISABLE");
    const app = createBusinessAppServer();
    const appBound = await listenLocal(app.server);

    const engine = createRealDecoyEngine(killSwitchFile);
    const decoyBound = await listenLocal(createDecoyServer(engine));

    const proxy = createStagingReverseProxy({
      getAppTarget: () => appBound.url,
      getDecoyTarget: () => decoyBound.url,
    });
    const proxyBound = await listenLocal(proxy.server);

    try {
      const baselineTimings = await assertAppAvailable(proxyBound.url);

      // Verify Decoy is active before kill-switch
      const beforeDecoy = await fetch(`${proxyBound.url}/decoy/export-archive`, {
        headers: { Accept: "application/json" },
      });
      assert.equal(beforeDecoy.status, 200);

      // Engage hot kill-switch without restarting Decoy or proxy
      writeFileSync(killSwitchFile, "operator-maintenance\n", "utf8");

      // Public Decoy routes immediately return 503
      const decoyChecks = await Promise.all([
        fetch(`${proxyBound.url}/decoy/export-archive`, {
          headers: { Accept: "application/json" },
        }),
        fetch(`${proxyBound.url}/decoy/export-archive/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0].id }),
        }),
        fetch(`${proxyBound.url}/decoy/export-archive/redeem`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ receiptToken: "lgt_synthetic_dummy_token_123456" }),
        }),
      ]);

      for (const res of decoyChecks) {
        assert.equal(res.status, 503, `Expected 503 under kill-switch, got ${res.status}`);
        assert.equal(res.headers.get("cache-control"), "no-store");
        const bodyText = await res.text();
        assertNoLeakOrStackTrace(bodyText);
        const parsed = JSON.parse(bodyText);
        assert.equal(parsed.status, "disabled");
      }

      // Direct loopback /health remains 200 with enabled=false (no container restart loop)
      const directHealth = await fetch(`${decoyBound.url}/health`);
      assert.equal(directHealth.status, 200);
      const directHealthJson = await directHealth.json();
      assert.equal(directHealthJson.enabled, false);

      // Business app stays 200 with normal latency alongside disabled Decoy traffic
      const latencyBudgetMs = Math.max(250, Math.max(...Object.values(baselineTimings)) * 5);
      const [duringTimings, concurrentDecoyRes] = await Promise.all([
        assertAppAvailable(proxyBound.url, { maxLatencyMs: latencyBudgetMs }),
        fetch(`${proxyBound.url}/decoy/export-archive`),
      ]);
      assert.equal(concurrentDecoyRes.status, 503);
      assert.ok(duringTimings.ordersMs < latencyBudgetMs);
    } finally {
      proxy.destroyAgents();
      await Promise.all([proxyBound.close(), decoyBound.close(), appBound.close()]);
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("Decoy crash / hard shutdown: /decoy/* returns 502 cleanly while app remains 200", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "luregate-outage-crash-"));
    const killSwitchFile = join(tmpDir, "DISABLE");
    const app = createBusinessAppServer();
    const appBound = await listenLocal(app.server);

    const engine = createRealDecoyEngine(killSwitchFile);
    const decoyBound = await listenLocal(createDecoyServer(engine));

    const proxy = createStagingReverseProxy({
      getAppTarget: () => appBound.url,
      getDecoyTarget: () => decoyBound.url,
      decoyTimeoutMs: 250,
    });
    const proxyBound = await listenLocal(proxy.server);

    try {
      await assertAppAvailable(proxyBound.url);

      // Abruptly shut down Decoy (simulates process crash / container stop -> ECONNREFUSED)
      await decoyBound.close();

      // Decoy requests fail cleanly with 502/503 and zero leakage while app serves 200 concurrently
      const [decoyGetRes, decoyPostRes, appTimings] = await Promise.all([
        fetch(`${proxyBound.url}/decoy/export-archive`, {
          headers: {
            Cookie: TEST_SECRETS.appCookie,
            Authorization: `Bearer ${TEST_SECRETS.appBearer}`,
            "X-Api-Key": TEST_SECRETS.apiKey,
          },
        }),
        fetch(`${proxyBound.url}/decoy/export-archive/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0].id }),
        }),
        assertAppAvailable(proxyBound.url),
      ]);

      for (const res of [decoyGetRes, decoyPostRes]) {
        assert.ok(
          res.status === 502 || res.status === 503,
          `Expected 502 or 503 when Decoy is down, got ${res.status}`,
        );
        assert.equal(res.headers.get("cache-control"), "no-store");
        assert.equal(res.headers.get("set-cookie"), null);
        const bodyText = await res.text();
        assertNoLeakOrStackTrace(bodyText, [String(decoyBound.port)]);
      }

      assert.ok(appTimings.healthMs < 1000);
      await assertAppAvailable(proxyBound.url);
    } finally {
      proxy.destroyAgents();
      await Promise.all([proxyBound.close(), appBound.close()]);
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("Decoy timeout / excessive latency: proxy returns 504 within timeout without blocking app routes", async () => {
    const app = createBusinessAppServer();
    const appBound = await listenLocal(app.server);

    const activeTimers = new Set();
    const slowDecoyServer = createServer((req, res) => {
      const timer = setTimeout(() => {
        activeTimers.delete(timer);
        if (!res.writableEnded) {
          res.writeHead(200, { "content-type": "application/json; charset=utf-8" });
          res.end(JSON.stringify({ delayed: true }));
        }
      }, 2500);
      activeTimers.add(timer);
      req.on("close", () => {
        clearTimeout(timer);
        activeTimers.delete(timer);
      });
    });
    const slowDecoyBound = await listenLocal(slowDecoyServer);

    const decoyTimeoutMs = 250;
    const proxy = createStagingReverseProxy({
      getAppTarget: () => appBound.url,
      getDecoyTarget: () => slowDecoyBound.url,
      decoyTimeoutMs,
    });
    const proxyBound = await listenLocal(proxy.server);

    try {
      await assertAppAvailable(proxyBound.url);

      // Launch multiple stalling Decoy requests in parallel
      const slowStartedAt = performance.now();
      const slowDecoyPromises = [
        fetch(`${proxyBound.url}/decoy/export-archive`, {
          headers: {
            Cookie: TEST_SECRETS.appCookie,
            "X-CSRF-Token": TEST_SECRETS.csrfToken,
          },
        }),
        fetch(`${proxyBound.url}/decoy/export-archive/request`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0].id }),
        }),
      ];

      // While Decoy requests are actively stalled in-flight, verify business app stays fast and 200
      const appWhileStalled = await assertAppAvailable(proxyBound.url, { maxLatencyMs: 200 });
      assert.ok(
        appWhileStalled.homeMs < decoyTimeoutMs &&
          appWhileStalled.healthMs < decoyTimeoutMs &&
          appWhileStalled.ordersMs < decoyTimeoutMs,
        `App requests should not wait on Decoy timeout (${decoyTimeoutMs}ms): ${JSON.stringify(appWhileStalled)}`,
      );

      const slowResponses = await Promise.all(slowDecoyPromises);
      const slowElapsedMs = performance.now() - slowStartedAt;

      assert.ok(
        slowElapsedMs < 1000,
        `Stalled Decoy requests took ${slowElapsedMs.toFixed(1)}ms; expected bounded 504 near ${decoyTimeoutMs}ms`,
      );

      for (const res of slowResponses) {
        assert.equal(res.status, 504, `Expected 504 Gateway Timeout, got ${res.status}`);
        assert.equal(res.headers.get("cache-control"), "no-store");
        const bodyText = await res.text();
        assertNoLeakOrStackTrace(bodyText, [String(slowDecoyBound.port)]);
      }

      // App remains healthy immediately after timeout burst
      await assertAppAvailable(proxyBound.url);
    } finally {
      for (const timer of activeTimers) clearTimeout(timer);
      activeTimers.clear();
      proxy.destroyAgents();
      await Promise.all([proxyBound.close(), slowDecoyBound.close(), appBound.close()]);
    }
  });

  test("proxy-to-Decoy misconfiguration, TCP reset, and proxy outage leave app isolated with zero secret or stack leakage", async () => {
    const app = createBusinessAppServer();
    const appBound = await listenLocal(app.server);

    // Separate independent application ingress (no Decoy routing at all)
    const directAppProxy = createStagingReverseProxy({
      getAppTarget: () => appBound.url,
      getDecoyTarget: () => "http://127.0.0.1:1",
    });
    const directAppProxyBound = await listenLocal(directAppProxy.server);

    // Abrupt TCP reset upstream simulating broken Decoy backend/socket drop
    const resetDecoyServer = createServer((req) => {
      req.socket.destroy();
    });
    const resetDecoyBound = await listenLocal(resetDecoyServer);

    const unusedPort = await getUnusedLocalPort();
    let currentDecoyTarget = `http://127.0.0.1:${unusedPort}`;

    const sharedProxy = createStagingReverseProxy({
      getAppTarget: () => appBound.url,
      getDecoyTarget: () => currentDecoyTarget,
      decoyTimeoutMs: 200,
    });
    const sharedProxyBound = await listenLocal(sharedProxy.server);

    try {
      // Case 1: Bad / unreachable Decoy target port on shared proxy
      const badTargetRes = await fetch(`${sharedProxyBound.url}/decoy/export-archive`, {
        headers: {
          Cookie: TEST_SECRETS.appCookie,
          Authorization: `Bearer ${TEST_SECRETS.appBearer}`,
          "X-Luregate-Test-Secret": TEST_SECRETS.decoyTestSecret,
          "X-Api-Key": TEST_SECRETS.apiKey,
        },
      });
      assert.equal(badTargetRes.status, 502);
      assert.equal(badTargetRes.headers.get("cache-control"), "no-store");
      assertNoLeakOrStackTrace(await badTargetRes.text(), [String(unusedPort)]);

      // App remains 200 on both shared proxy and independent direct ingress
      await assertAppAvailable(sharedProxyBound.url);
      await assertAppAvailable(directAppProxyBound.url);

      // Case 2: Abrupt TCP reset from Decoy backend
      currentDecoyTarget = resetDecoyBound.url;
      const resetRes = await fetch(`${sharedProxyBound.url}/decoy/export-archive`, {
        headers: {
          Cookie: TEST_SECRETS.appCookie,
          Authorization: `Bearer ${TEST_SECRETS.appBearer}`,
        },
      });
      assert.equal(resetRes.status, 502);
      assert.equal(resetRes.headers.get("cache-control"), "no-store");
      assertNoLeakOrStackTrace(await resetRes.text(), [String(resetDecoyBound.port)]);
      await assertAppAvailable(sharedProxyBound.url);

      // Case 3: Shared Decoy-bearing proxy goes completely down -> separate app ingress/direct app remains 200
      await sharedProxyBound.close();
      await assert.rejects(
        () => fetch(`${sharedProxyBound.url}/decoy/export-archive`, { signal: AbortSignal.timeout(1000) }),
        "Expected shared proxy to be unreachable after shutdown",
      );

      await assertAppAvailable(directAppProxyBound.url);
      await assertAppAvailable(appBound.url);
    } finally {
      sharedProxy.destroyAgents();
      directAppProxy.destroyAgents();
      await Promise.all([
        sharedProxyBound.close(),
        directAppProxyBound.close(),
        resetDecoyBound.close(),
        appBound.close(),
      ]);
    }
  });

  test("full recovery: restart Decoy + remove kill-switch restores /decoy/* while app keeps 100% availability", async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "luregate-outage-recovery-"));
    const killSwitchFile = join(tmpDir, "DISABLE");
    const app = createBusinessAppServer();
    const appBound = await listenLocal(app.server);

    const engine1 = createRealDecoyEngine(killSwitchFile);
    let decoyBound = await listenLocal(createDecoyServer(engine1));
    const decoyPort = decoyBound.port;
    let currentDecoyUrl = decoyBound.url;

    const proxy = createStagingReverseProxy({
      getAppTarget: () => appBound.url,
      getDecoyTarget: () => currentDecoyUrl,
      decoyTimeoutMs: 250,
    });
    const proxyBound = await listenLocal(proxy.server);

    let appProbeCount = 0;
    const probeApp = async () => {
      await assertAppAvailable(proxyBound.url);
      appProbeCount += 3;
    };

    try {
      // Phase 1: Healthy baseline
      await probeApp();
      const initialDecoy = await fetch(`${proxyBound.url}/decoy/export-archive`, {
        headers: { Accept: "application/json" },
      });
      assert.equal(initialDecoy.status, 200);

      // Phase 2: Combined outage (kill-switch enabled + Decoy stopped)
      writeFileSync(killSwitchFile, "incident-lockdown\n", "utf8");
      await decoyBound.close();

      const downRes = await fetch(`${proxyBound.url}/decoy/export-archive`);
      assert.equal(downRes.status, 502);
      await probeApp();

      // Phase 3: Decoy restarts while kill-switch file still exists -> honors DISABLE immediately (503)
      const engine2 = createRealDecoyEngine(killSwitchFile);
      try {
        decoyBound = await listenLocal(createDecoyServer(engine2), decoyPort);
      } catch {
        decoyBound = await listenLocal(createDecoyServer(engine2), 0);
      }
      currentDecoyUrl = decoyBound.url;

      const restartedDisabledRes = await fetch(`${proxyBound.url}/decoy/export-archive`, {
        headers: { Accept: "application/json" },
      });
      assert.equal(restartedDisabledRes.status, 503);
      assert.equal((await restartedDisabledRes.json()).status, "disabled");
      await probeApp();

      // Phase 4: Remove kill-switch file -> Decoy immediately operational end-to-end
      unlinkSync(killSwitchFile);

      const recoveredNotice = await fetch(`${proxyBound.url}/decoy/export-archive`, {
        headers: { Accept: "application/json" },
      });
      assert.equal(recoveredNotice.status, 200);
      assert.equal((await recoveredNotice.json()).scenario, "archived-export");

      const reqRes = await fetch(`${proxyBound.url}/decoy/export-archive/request`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0].id }),
      });
      assert.equal(reqRes.status, 200);
      const { receiptToken } = await reqRes.json();
      assert.equal(typeof receiptToken, "string");
      assert.ok(receiptToken.length > 10);

      const redeemRes = await fetch(`${proxyBound.url}/decoy/export-archive/redeem`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ receiptToken }),
      });
      assert.equal(redeemRes.status, 403);
      assert.equal((await redeemRes.json()).status, "manual_verification_required");
      assert.equal(engine2.getStats().operationalAlertsEmitted, 1);

      await probeApp();
      assert.equal(appProbeCount, 12);
      assert.equal(app.getRequestCount(), 12);
    } finally {
      proxy.destroyAgents();
      await Promise.all([proxyBound.close(), decoyBound.close(), appBound.close()]);
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test("static verification of staging Nginx, Traefik, and Docker Compose configs for outage isolation", () => {
    const nginxRaw = readFileSync(resolve(STAGING_KIT_DIR, "nginx-decoy.conf"), "utf8");
    const traefikRaw = readFileSync(resolve(STAGING_KIT_DIR, "traefik-decoy.yml"), "utf8");
    const composeRaw = readFileSync(resolve(STAGING_KIT_DIR, "docker-compose.yml"), "utf8");

    // 1. Nginx: scoped only to /decoy/, private control routes blocked, bounded timeouts, headers & logs hardened
    assert.match(nginxRaw, /location\s+~\*\s+\^\/decoy\/\(self-test\|exercise\)\(\/\|\$\)/);
    assert.match(nginxRaw, /return\s+403;/);
    assert.match(nginxRaw, /location\s+\/decoy\/\s*\{/);
    assert.doesNotMatch(nginxRaw, /^\s*location\s+\/\s*\{/m, "nginx-decoy.conf must not hijack root app location /");
    assert.doesNotMatch(
      nginxRaw,
      /^\s*location\s+\/(?:health|inbox)\b/m,
      "nginx-decoy.conf must not route /health or /inbox to Decoy",
    );
    assert.match(nginxRaw, /proxy_connect_timeout\s+5s;/);
    assert.match(nginxRaw, /proxy_send_timeout\s+5s;/);
    assert.match(nginxRaw, /proxy_read_timeout\s+5s;/);
    assert.match(nginxRaw, /proxy_cache\s+off;/);
    assert.match(nginxRaw, /access_log\s+off;/);
    assert.match(nginxRaw, /proxy_hide_header\s+Set-Cookie;/);
    assert.match(nginxRaw, /proxy_set_header\s+X-Luregate-Public-Proxy\s+"1";/);

    // 2. Traefik: scoped only to /decoy/, control routes excluded, bounded forwardingTimeouts wired to service
    assert.match(
      traefikRaw,
      /rule:\s*"PathPrefix\(`\/decoy\/`\)\s*&&\s*!PathRegexp\(`\(\?i\)\^\/decoy\/\(self-test\|exercise\)\(\/\|\$\)`\)"/,
    );
    assert.doesNotMatch(
      traefikRaw,
      /PathPrefix\(`\/(?:health|inbox)`\)/,
      "traefik-decoy.yml must not route /health or /inbox to Decoy",
    );
    assert.match(traefikRaw, /serversTransports:\s*\n\s*luregate-decoy-transport:/);
    assert.match(traefikRaw, /dialTimeout:\s*5s/);
    assert.match(traefikRaw, /responseHeaderTimeout:\s*5s/);
    assert.match(traefikRaw, /idleConnTimeout:\s*30s/);
    assert.match(traefikRaw, /serversTransport:\s*luregate-decoy-transport/);
    assert.match(traefikRaw, /X-Luregate-Public-Proxy:\s*"1"/);
    assert.match(traefikRaw, /Set-Cookie:\s*""/);
    assert.match(traefikRaw, /Cache-Control:\s*"no-store"/);

    // Both proxy configs strip all canonical sensitive request headers
    for (const header of SENSITIVE_REQUEST_HEADERS) {
      const headerRegex = new RegExp(`proxy_set_header\\s+${header}\\s+"";`, "i");
      assert.match(nginxRaw, headerRegex, `nginx-decoy.conf missing strip for ${header}`);

      const traefikHeaderRegex = new RegExp(`^\\s*${header}:\\s*""$`, "im");
      assert.match(traefikRaw, traefikHeaderRegex, `traefik-decoy.yml missing strip for ${header}`);
    }

    // 3. Docker Compose: hot kill-switch mount, loopback bind, bounded healthcheck, read-only isolation
    assert.match(composeRaw, /LUREGATE_KILL_SWITCH_FILE:\s*"\/run\/luregate\/DISABLE"/);
    assert.match(composeRaw, /\.\/killswitch:\/run\/luregate:ro/);
    assert.match(composeRaw, /"127\.0\.0\.1:4040:4040"/);
    assert.match(composeRaw, /read_only:\s*true/);
    assert.match(composeRaw, /no-new-privileges:true/);
    assert.match(composeRaw, /cap_drop:\s*\n\s*-\s*ALL/);
    assert.match(composeRaw, /restart:\s*unless-stopped/);
    assert.match(composeRaw, /healthcheck:[\s\S]*timeout:\s*5s/);
  });
});
