import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const testDir = dirname(fileURLToPath(import.meta.url));
const kitDir = join(testDir, "..");
const require = createRequire(import.meta.url);
const workerdPkg = require("workerd");
const WORKERD_BIN = workerdPkg.default;
const WORKERD_COMPAT_DATE = "2025-06-01";

// Assembled at runtime so no credential-shaped literal lands in the repository.
const SYNTHETIC_SECRET = ["synthetic", "workerd", "secret", "9a4b2c8d"].join("-");

// Exact names mirrored from kits/edge/luregate-edge.mjs and packages/decoy/src/redaction.ts.
const STRIPPED_HEADERS = [
  "Cookie",
  "Authorization",
  "Proxy-Authorization",
  "X-Luregate-Test-Secret",
  "X-Api-Key",
  "X-Auth-Token",
  "X-CSRF-Token",
  "X-XSRF-Token",
];

const PRIVATE_PATHS = [
  "/decoy/self-test",
  "/decoy/self-test/",
  "/decoy/self-test/run?probe=1",
  "/decoy/exercise",
  "/decoy/exercise/",
  "/decoy/EXERCISE/all",
  "/decoy/metrics",
  "/decoy/metrics/",
  "/Decoy/Metrics?format=prom",
  "/DECOY/SELF-TEST",
  "/metrics",
  "/metrics/",
  "/METRICS",
  "/Metrics/snapshot",
  "/health",
  "/health/",
  "/HEALTH",
  "/inbox",
  "/inbox/",
  "/InBox/messages/42",
  "//decoy//self-test",
  "/decoy//self-test//",
  "/decoy//metrics",
  "///health",
  "//inbox//",
  "/%64ecoy/self-test",
  "/%2Fdecoy%2Fself-test",
  "/decoy/%73elf-test",
  "/decoy/self%2Dtest",
  "/decoy/x/../self-test",
  "/decoy/%2E%2E/health",
];

const APP_PATHS = ["/", "/api/orders", "/decoy", "/decoyfoo", "/api/decoy/beacon", "/decoy-beacon/x", "/healthz"];

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      server.close((err) => (err ? reject(err) : resolve(address.port)));
    });
  });
}

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      resolve(address.port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(() => resolve());
  });
}

function readNodeRequestBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

/**
 * Sends a raw HTTP/1.1 request over loopback so path variants such as `//decoy//self-test`,
 * `/decoy/x/../self-test` and `/decoy/%2E%2E/health` are NOT normalized by undici before
 * reaching workerd.
 */
function rawHttpRequest(
  port,
  { method = "GET", path = "/", headers = {}, body = null, chunks = null, timeoutMs = 5000 } = {},
) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { ...headers };
    if (
      chunks === null &&
      body !== null &&
      reqHeaders["Content-Length"] === undefined &&
      reqHeaders["content-length"] === undefined
    ) {
      reqHeaders["Content-Length"] = String(Buffer.byteLength(body));
    }
    if (chunks !== null) {
      reqHeaders["Transfer-Encoding"] = "chunked";
    }
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        method,
        path,
        headers: reqHeaders,
        timeout: timeoutMs,
      },
      (res) => {
        const resChunks = [];
        res.on("data", (chunk) => resChunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            rawHeaders: res.rawHeaders,
            body: Buffer.concat(resChunks).toString("utf8"),
          });
        });
      },
    );
    req.on("timeout", () => {
      req.destroy(new Error(`rawHttpRequest timed out after ${timeoutMs}ms for ${method} ${path}`));
    });
    req.on("error", reject);
    if (chunks !== null) {
      for (const chunk of chunks) req.write(chunk);
    } else if (body !== null) {
      req.write(body);
    }
    req.end();
  });
}

function getHeaderValues(rawHeaders, name) {
  const lower = name.toLowerCase();
  const values = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (rawHeaders[i].toLowerCase() === lower) {
      values.push(rawHeaders[i + 1]);
    }
  }
  return values;
}

function assertNoInternalLeak(response, forbiddenValues = []) {
  const serialized = `${response.body}\n${response.rawHeaders.join("\n")}`;
  for (const value of forbiddenValues) {
    assert.equal(serialized.includes(value), false, `leaked forbidden value "${value}"`);
  }
  assert.equal(serialized.includes(SYNTHETIC_SECRET), false, "synthetic secret leaked");
  assert.equal(/\bat\s+\S+\(/.test(response.body), false, `stack trace leaked: ${response.body}`);
  assert.equal(/\b(Error|TypeError|DOMException)\b/.test(response.body), false, `error class leaked: ${response.body}`);
}

function createFakeDecoyServer(records, stats) {
  const activeTimers = new Set();
  const server = http.createServer(async (req, res) => {
    const body = await readNodeRequestBody(req);
    const entry = {
      method: req.method,
      rawUrl: req.url,
      headers: { ...req.headers },
      rawHeaders: [...req.rawHeaders],
      body,
    };
    records.push(entry);

    if (req.url.startsWith("/decoy/hang")) {
      const timer = setTimeout(() => {
        activeTimers.delete(timer);
        if (!res.writableEnded) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ late: true }));
        }
      }, 10_000);
      timer.unref?.();
      activeTimers.add(timer);
      res.on("close", () => {
        if (!res.writableEnded) {
          stats.abortedHangCount += 1;
        }
        clearTimeout(timer);
        activeTimers.delete(timer);
      });
      return;
    }

    if (req.url.startsWith("/decoy/reset")) {
      req.socket.destroy();
      return;
    }

    const commonHeaders = {
      "Content-Type": "application/json",
      "Cache-Control": "public, max-age=3600",
      "X-Decoy-Debug": "kept",
      "Set-Cookie": ["session=decoy-side; Path=/; HttpOnly", "canary=1; Path=/"],
    };

    if (req.url.startsWith("/decoy/status-403")) {
      res.writeHead(403, commonHeaders);
      res.end('{"error":"redeem hold"}');
      return;
    }

    if (req.url.startsWith("/decoy/status-503")) {
      res.writeHead(503, commonHeaders);
      res.end('{"error":"kill switch"}');
      return;
    }

    if (req.url.startsWith("/decoy/redirect")) {
      res.writeHead(302, {
        ...commonHeaders,
        Location: "/decoy/redirect-target",
      });
      res.end();
      return;
    }

    if (req.url.startsWith("/decoy/echo")) {
      res.writeHead(200, commonHeaders);
      res.end(
        JSON.stringify({
          ok: true,
          method: entry.method,
          rawUrl: entry.rawUrl,
          headers: entry.headers,
          body: entry.body,
        }),
      );
      return;
    }

    res.writeHead(200, commonHeaders);
    res.end(JSON.stringify({ ok: true, method: entry.method, rawUrl: entry.rawUrl, body: entry.body }));
  });

  server.on("close", () => {
    for (const timer of activeTimers) clearTimeout(timer);
    activeTimers.clear();
  });

  return server;
}

function createFakeAppServer(records) {
  return http.createServer(async (req, res) => {
    const body = await readNodeRequestBody(req);
    const entry = {
      method: req.method,
      rawUrl: req.url,
      headers: { ...req.headers },
      rawHeaders: [...req.rawHeaders],
      body,
    };
    records.push(entry);

    if (req.url.startsWith("/app/redirect")) {
      res.writeHead(302, {
        Location: "/app/target",
        "Cache-Control": "private",
        "Set-Cookie": "app-session=kept; Path=/",
      });
      res.end();
      return;
    }

    res.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "private",
      "Set-Cookie": "app-session=kept; Path=/",
      "X-App-Origin": "1",
    });
    res.end(
      JSON.stringify({
        app: true,
        method: entry.method,
        rawUrl: entry.rawUrl,
        host: entry.headers.host ?? null,
        cookie: entry.headers.cookie ?? null,
        authorization: entry.headers.authorization ?? null,
        proxyMarker: entry.headers["x-luregate-public-proxy"] ?? null,
        body: entry.body,
      }),
    );
  });
}

function waitForListening(port, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const socket = net.connect({ host: "127.0.0.1", port });
      socket.once("connect", () => {
        socket.end();
        resolve();
      });
      socket.once("error", () => {
        socket.destroy();
        if (Date.now() >= deadline) {
          reject(new Error(`workerd socket 127.0.0.1:${port} did not become ready within ${timeoutMs}ms`));
          return;
        }
        setTimeout(attempt, 25);
      });
    };
    attempt();
  });
}

function buildLoopbackGuardModule() {
  return `
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.origin === env.DECOY_ORIGIN) {
      return env.DECOY.fetch(request);
    }
    if (url.origin === env.APP_ORIGIN) {
      return env.APP.fetch(request);
    }
    if (url.origin === env.CLOSED_ORIGIN) {
      return env.CLOSED.fetch(request);
    }
    if (env.PASSTHROUGH_PUBLIC_ORIGIN && url.origin === env.PASSTHROUGH_PUBLIC_ORIGIN) {
      return env.APP.fetch(request);
    }
    console.error("EGRESS_BLOCKED:" + url.origin);
    throw new Error("Outbound egress blocked by test loopback guard");
  },
};
`;
}

function buildDenyEgressModule() {
  return `
export default {
  async fetch(request) {
    const url = new URL(request.url);
    console.error("DENY_EGRESS:" + url.origin);
    throw new Error("No external egress permitted in workerd compatibility suite");
  },
};
`;
}

function buildCapnpConfig({ ports, decoyOrigin, appOrigin, closedOrigin }) {
  const workerBindings = (entries) =>
    entries
      .filter(([, value]) => value !== undefined)
      .map(([name, value]) => `      (name = ${JSON.stringify(name)}, text = ${JSON.stringify(String(value))})`)
      .join(",\n");

  const makeWorkerService = (name, bindings, guardName = "loopback-guard") => `
  ( name = ${JSON.stringify(name)},
    worker = (
      compatibilityDate = ${JSON.stringify(WORKERD_COMPAT_DATE)},
      globalOutbound = ${JSON.stringify(guardName)},
      modules = [
        (name = "cloudflare-worker.mjs", esModule = embed "cloudflare-worker.mjs"),
        (name = "luregate-edge.mjs", esModule = embed "luregate-edge.mjs")
      ],
      bindings = [
${workerBindings(bindings)}
      ]
    )
  )`;

  const makeGuardService = (name, passthroughPublicOrigin) => {
    const bindings = [
      ["DECOY_ORIGIN", decoyOrigin],
      ["APP_ORIGIN", appOrigin],
      ["CLOSED_ORIGIN", closedOrigin],
    ];
    if (passthroughPublicOrigin) {
      bindings.push(["PASSTHROUGH_PUBLIC_ORIGIN", passthroughPublicOrigin]);
    }
    return `
  ( name = ${JSON.stringify(name)},
    worker = (
      compatibilityDate = ${JSON.stringify(WORKERD_COMPAT_DATE)},
      globalOutbound = "deny-egress",
      modules = [
        (name = "loopback-guard.mjs", esModule = embed "loopback-guard.mjs")
      ],
      bindings = [
${workerBindings(bindings)},
        (name = "DECOY", service = "decoy-upstream"),
        (name = "APP", service = "app-upstream"),
        (name = "CLOSED", service = "closed-upstream")
      ]
    )
  )`;
  };

  return `using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    ( name = "deny-egress",
      worker = (
        compatibilityDate = ${JSON.stringify(WORKERD_COMPAT_DATE)},
        modules = [
          (name = "deny-egress.mjs", esModule = embed "deny-egress.mjs")
        ]
      )
    ),
    ( name = "decoy-upstream",
      external = ( address = ${JSON.stringify(`127.0.0.1:${ports.decoy}`)}, http = () )
    ),
    ( name = "app-upstream",
      external = ( address = ${JSON.stringify(`127.0.0.1:${ports.app}`)}, http = () )
    ),
    ( name = "closed-upstream",
      external = ( address = ${JSON.stringify(`127.0.0.1:${ports.closed}`)}, http = () )
    ),
    ${makeGuardService("loopback-guard", null)},
    ${makeGuardService("loopback-guard-passthrough", `http://127.0.0.1:${ports.passthrough}`)},
    ${makeWorkerService("edge-with-app", [
      ["LUREGATE_DECOY_ORIGIN", decoyOrigin],
      ["LUREGATE_APP_ORIGIN", appOrigin],
      ["LUREGATE_DECOY_TIMEOUT_MS", "150"],
    ])},
    ${makeWorkerService(
      "edge-passthrough",
      [
        ["LUREGATE_DECOY_ORIGIN", decoyOrigin],
        ["LUREGATE_DECOY_TIMEOUT_MS", "150"],
      ],
      "loopback-guard-passthrough",
    )},
    ${makeWorkerService("edge-decoy-down", [
      ["LUREGATE_DECOY_ORIGIN", closedOrigin],
      ["LUREGATE_APP_ORIGIN", appOrigin],
      ["LUREGATE_DECOY_TIMEOUT_MS", "150"],
    ])},
    ${makeWorkerService("edge-missing-decoy", [["LUREGATE_APP_ORIGIN", appOrigin]])},
    ${makeWorkerService("edge-invalid-decoy", [
      ["LUREGATE_DECOY_ORIGIN", "http://decoy.example/base"],
      ["LUREGATE_APP_ORIGIN", appOrigin],
    ])},
    ${makeWorkerService("edge-invalid-app", [
      ["LUREGATE_DECOY_ORIGIN", decoyOrigin],
      ["LUREGATE_APP_ORIGIN", "http://app.example/base"],
    ])},
    ${makeWorkerService("edge-egress-attempt", [
      ["LUREGATE_DECOY_ORIGIN", "https://external.example.invalid"],
      ["LUREGATE_APP_ORIGIN", appOrigin],
    ])}
  ],
  sockets = [
    ( name = "with-app", address = ${JSON.stringify(`127.0.0.1:${ports.withApp}`)}, http = (), service = "edge-with-app" ),
    ( name = "passthrough", address = ${JSON.stringify(`127.0.0.1:${ports.passthrough}`)}, http = (), service = "edge-passthrough" ),
    ( name = "decoy-down", address = ${JSON.stringify(`127.0.0.1:${ports.decoyDown}`)}, http = (), service = "edge-decoy-down" ),
    ( name = "missing-decoy", address = ${JSON.stringify(`127.0.0.1:${ports.missingDecoy}`)}, http = (), service = "edge-missing-decoy" ),
    ( name = "invalid-decoy", address = ${JSON.stringify(`127.0.0.1:${ports.invalidDecoy}`)}, http = (), service = "edge-invalid-decoy" ),
    ( name = "invalid-app", address = ${JSON.stringify(`127.0.0.1:${ports.invalidApp}`)}, http = (), service = "edge-invalid-app" ),
    ( name = "egress-attempt", address = ${JSON.stringify(`127.0.0.1:${ports.egressAttempt}`)}, http = (), service = "edge-egress-attempt" )
  ]
);
`;
}

describe("Cloudflare workerd native compatibility suite (local loopback only)", () => {
  const decoyCalls = [];
  const appCalls = [];
  const decoyStats = { abortedHangCount: 0 };
  let decoyServer;
  let appServer;
  let workerdProcess;
  let workerdStderr = "";
  let tempDir;
  let ports;
  let decoyOrigin;
  let appOrigin;
  let closedOrigin;

  function resetCalls() {
    decoyCalls.length = 0;
    appCalls.length = 0;
  }

  before(async () => {
    decoyServer = createFakeDecoyServer(decoyCalls, decoyStats);
    appServer = createFakeAppServer(appCalls);

    const [
      decoyPort,
      appPort,
      closedPort,
      withAppPort,
      passthroughPort,
      decoyDownPort,
      missingDecoyPort,
      invalidDecoyPort,
      invalidAppPort,
      egressAttemptPort,
    ] = await Promise.all([
      listenServer(decoyServer),
      listenServer(appServer),
      getFreePort(),
      getFreePort(),
      getFreePort(),
      getFreePort(),
      getFreePort(),
      getFreePort(),
      getFreePort(),
      getFreePort(),
    ]);

    ports = {
      decoy: decoyPort,
      app: appPort,
      closed: closedPort,
      withApp: withAppPort,
      passthrough: passthroughPort,
      decoyDown: decoyDownPort,
      missingDecoy: missingDecoyPort,
      invalidDecoy: invalidDecoyPort,
      invalidApp: invalidAppPort,
      egressAttempt: egressAttemptPort,
    };

    decoyOrigin = `http://127.0.0.1:${ports.decoy}`;
    appOrigin = `http://127.0.0.1:${ports.app}`;
    closedOrigin = `http://127.0.0.1:${ports.closed}`;

    tempDir = mkdtempSync(join(tmpdir(), "luregate-edge-workerd-"));
    // Load the kit files verbatim (no bundling, no rewriting).
    writeFileSync(join(tempDir, "cloudflare-worker.mjs"), readFileSync(join(kitDir, "cloudflare-worker.mjs")));
    writeFileSync(join(tempDir, "luregate-edge.mjs"), readFileSync(join(kitDir, "luregate-edge.mjs")));
    writeFileSync(join(tempDir, "loopback-guard.mjs"), buildLoopbackGuardModule());
    writeFileSync(join(tempDir, "deny-egress.mjs"), buildDenyEgressModule());
    writeFileSync(
      join(tempDir, "config.capnp"),
      buildCapnpConfig({ ports, decoyOrigin, appOrigin, closedOrigin }),
    );

    workerdProcess = spawn(WORKERD_BIN, ["serve", "--verbose", join(tempDir, "config.capnp")], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    workerdProcess.stderr.on("data", (chunk) => {
      workerdStderr += chunk.toString("utf8");
    });
    workerdProcess.stdout.on("data", (chunk) => {
      workerdStderr += chunk.toString("utf8");
    });

    await Promise.all([
      waitForListening(ports.withApp),
      waitForListening(ports.passthrough),
      waitForListening(ports.decoyDown),
      waitForListening(ports.missingDecoy),
      waitForListening(ports.invalidDecoy),
      waitForListening(ports.invalidApp),
      waitForListening(ports.egressAttempt),
    ]);
  });

  after(async () => {
    if (workerdProcess && workerdProcess.exitCode === null) {
      workerdProcess.kill("SIGTERM");
      await new Promise((resolve) => {
        const killTimer = setTimeout(() => {
          workerdProcess.kill("SIGKILL");
          resolve();
        }, 3000);
        workerdProcess.once("exit", () => {
          clearTimeout(killTimer);
          resolve();
        });
      });
    }
    await Promise.all([
      decoyServer ? closeServer(decoyServer) : Promise.resolve(),
      appServer ? closeServer(appServer) : Promise.resolve(),
    ]);
    if (tempDir) {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("blocks every private route and metrics variant with 403 + no-store and zero upstream calls", async () => {
    resetCalls();
    for (const path of PRIVATE_PATHS) {
      for (const method of ["GET", "POST"]) {
        const res = await rawHttpRequest(ports.withApp, {
          method,
          path,
          headers: method === "POST" ? { Cookie: "app-session=1", "Content-Type": "application/json" } : {},
          body: method === "POST" ? '{"probe":1}' : null,
        });
        assert.equal(res.status, 403, `${method} ${path} must be 403`);
        assert.equal(res.headers["cache-control"], "no-store", `${method} ${path}`);
        assert.equal(res.headers["content-type"], "application/json", `${method} ${path}`);
        assert.equal(res.body, '{"error":"Forbidden"}', `${method} ${path}`);
      }
    }

    const headRes = await rawHttpRequest(ports.withApp, { method: "HEAD", path: "/health" });
    assert.equal(headRes.status, 403);
    assert.equal(headRes.headers["cache-control"], "no-store");

    assert.equal(decoyCalls.length, 0, "no private route may reach the Decoy");
    assert.equal(appCalls.length, 0, "no private route may reach the application");
  });

  test("forwards public /decoy/* routes with method, case-sensitive path, query and body intact", async () => {
    resetCalls();
    const cases = [
      ["POST", "/decoy/beacon", '{"event":"probe"}'],
      ["POST", "/decoy/beacon?probe=1&x=2", '{"event":"query"}'],
      ["GET", "/decoy/redeem/AbC123", null],
      ["GET", "/decoy/redeem/AbC%2F123?token=XyZ%3D1", null],
      ["GET", "/decoy/", null],
      ["GET", "/DECOY/Beacon", null],
      ["GET", "//decoy//beacon", null],
    ];
    for (const [method, path, body] of cases) {
      const res = await rawHttpRequest(ports.withApp, {
        method,
        path,
        headers: body !== null ? { "Content-Type": "application/json" } : {},
        body,
      });
      assert.equal(res.status, 200, `${method} ${path}`);
      const payload = JSON.parse(res.body);
      assert.equal(payload.ok, true);
      assert.equal(payload.method, method);
      assert.equal(payload.rawUrl, path, `${method} ${path}: raw path & query must be preserved`);
      assert.equal(payload.body, body ?? "");
    }
    assert.equal(decoyCalls.length, cases.length);
    assert.equal(appCalls.length, 0);

    // Chunked streaming request body (no Content-Length) exercises duplex: "half" under workerd.
    const chunkedRes = await rawHttpRequest(ports.withApp, {
      method: "POST",
      path: "/decoy/beacon",
      headers: { "Content-Type": "application/json" },
      chunks: ['{"stream":', '"workerd"}'],
    });
    assert.equal(chunkedRes.status, 200);
    assert.equal(JSON.parse(chunkedRes.body).body, '{"stream":"workerd"}');
    assert.equal(decoyCalls[decoyCalls.length - 1].headers["x-luregate-public-proxy"], "1");
  });

  test("strips the 8 sensitive headers, drops transport framing headers and forces X-Luregate-Public-Proxy: 1", async () => {
    resetCalls();
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json",
      "X-Tenant-Id": "tenant-7",
      "X-Luregate-Public-Proxy": "0",
      "x-api-key": "lowercase-leak",
      Connection: "keep-alive",
      "Keep-Alive": "timeout=5",
      Host: "staging.example.com",
    };
    for (const name of STRIPPED_HEADERS) {
      headers[name] = name === "X-Luregate-Test-Secret" ? SYNTHETIC_SECRET : `leak-${name}`;
    }

    const res = await rawHttpRequest(ports.withApp, {
      method: "POST",
      path: "/decoy/echo",
      headers,
      body: '{"hello":"workerd"}',
    });

    assert.equal(res.status, 200);
    assert.equal(decoyCalls.length, 1);
    const forwarded = decoyCalls[0].headers;
    for (const name of STRIPPED_HEADERS) {
      assert.equal(forwarded[name.toLowerCase()], undefined, `${name} must be stripped`);
    }
    assert.equal(forwarded["x-luregate-public-proxy"], "1");
    assert.equal(forwarded["x-tenant-id"], "tenant-7");
    assert.equal(forwarded["accept"], "application/json");
    assert.equal(forwarded["content-type"], "application/json");
    assert.equal(forwarded["keep-alive"], undefined);
    assert.equal(forwarded["host"], `127.0.0.1:${ports.decoy}`, "Host must be rewritten by workerd to the upstream host");
    assert.equal(JSON.stringify(forwarded).includes(SYNTHETIC_SECRET), false);
    assert.equal(decoyCalls[0].body, '{"hello":"workerd"}');
    assert.equal(res.headers["x-decoy-debug"], "kept");
  });

  test("hardens Decoy responses: removes all Set-Cookie headers, forces Cache-Control: no-store and preserves 200/403/503/302", async () => {
    resetCalls();
    const cases = [
      ["/decoy/echo", 200, null],
      ["/decoy/status-403", 403, '{"error":"redeem hold"}'],
      ["/decoy/status-503", 503, '{"error":"kill switch"}'],
    ];
    for (const [path, expectedStatus, expectedBody] of cases) {
      const res = await rawHttpRequest(ports.withApp, { path });
      assert.equal(res.status, expectedStatus, path);
      assert.equal(res.headers["cache-control"], "no-store", path);
      assert.deepEqual(getHeaderValues(res.rawHeaders, "set-cookie"), [], `${path}: all Set-Cookie headers must be stripped`);
      assert.equal(res.headers["x-decoy-debug"], "kept", path);
      if (expectedBody !== null) {
        assert.equal(res.body, expectedBody, path);
      }
    }

    // Redirect must NOT be followed by workerd.
    const redirectRes = await rawHttpRequest(ports.withApp, { path: "/decoy/redirect" });
    assert.equal(redirectRes.status, 302);
    assert.equal(redirectRes.headers["location"], "/decoy/redirect-target");
    assert.equal(redirectRes.headers["cache-control"], "no-store");
    assert.deepEqual(getHeaderValues(redirectRes.rawHeaders, "set-cookie"), []);
    assert.equal(
      decoyCalls.some((c) => c.rawUrl.startsWith("/decoy/redirect-target")),
      false,
      "workerd must not follow Decoy redirects",
    );
  });

  test("routes all non-Decoy application paths to appOrigin untouched (cookies, auth, Cache-Control, Set-Cookie, redirect)", async () => {
    resetCalls();
    for (const path of APP_PATHS) {
      const res = await rawHttpRequest(ports.withApp, {
        path,
        headers: {
          Cookie: "app-session=abc",
          Authorization: "Bearer app-token",
        },
      });
      assert.equal(res.status, 200, path);
      assert.equal(res.headers["cache-control"], "private", path);
      assert.equal(res.headers["x-app-origin"], "1", path);
      assert.deepEqual(getHeaderValues(res.rawHeaders, "set-cookie"), ["app-session=kept; Path=/"], path);
      const payload = JSON.parse(res.body);
      assert.equal(payload.app, true);
      assert.equal(payload.rawUrl, path);
      assert.equal(payload.cookie, "app-session=abc");
      assert.equal(payload.authorization, "Bearer app-token");
      assert.equal(payload.proxyMarker, null);
    }

    const putRes = await rawHttpRequest(ports.withApp, {
      method: "PUT",
      path: "/api/orders?x=1",
      headers: { Cookie: "app-session=put", "Content-Type": "text/plain" },
      body: "order-payload",
    });
    assert.equal(putRes.status, 200);
    const putPayload = JSON.parse(putRes.body);
    assert.equal(putPayload.method, "PUT");
    assert.equal(putPayload.rawUrl, "/api/orders?x=1");
    assert.equal(putPayload.cookie, "app-session=put");
    assert.equal(putPayload.body, "order-payload");

    const redirectRes = await rawHttpRequest(ports.withApp, { path: "/app/redirect" });
    assert.equal(redirectRes.status, 302);
    assert.equal(redirectRes.headers["location"], "/app/target");
    assert.equal(redirectRes.headers["cache-control"], "private");

    assert.equal(decoyCalls.length, 0, "application paths must never hit Decoy");
  });

  test("continues to the incoming URL via fetch(request) when LUREGATE_APP_ORIGIN is omitted", async () => {
    resetCalls();
    const res = await rawHttpRequest(ports.passthrough, {
      method: "POST",
      path: "/api/orders?x=1",
      headers: {
        Cookie: "app-session=passthrough",
        Authorization: "Bearer pass-token",
        "Content-Type": "text/plain",
      },
      body: "order-body",
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers["cache-control"], "private");
    const payload = JSON.parse(res.body);
    assert.equal(payload.app, true);
    assert.equal(payload.method, "POST");
    assert.equal(payload.rawUrl, "/api/orders?x=1");
    assert.equal(payload.cookie, "app-session=passthrough");
    assert.equal(payload.authorization, "Bearer pass-token");
    assert.equal(payload.proxyMarker, null);
    assert.equal(payload.body, "order-body");
    assert.equal(decoyCalls.length, 0);
    assert.equal(appCalls.length, 1);
  });

  test("returns minimal 504 on Decoy timeout and keeps the application healthy", async () => {
    resetCalls();
    const beforeAborts = decoyStats.abortedHangCount;
    const started = Date.now();
    const res = await rawHttpRequest(ports.withApp, {
      path: "/decoy/hang",
      timeoutMs: 4000,
    });
    const elapsedMs = Date.now() - started;

    assert.equal(res.status, 504);
    assert.equal(res.headers["cache-control"], "no-store");
    assert.equal(res.headers["content-type"], "application/json");
    assert.equal(res.body, '{"error":"Gateway timeout"}');
    assert.ok(elapsedMs < 2500, `expected bounded timeout around 150ms, got ${elapsedMs}ms`);
    assertNoInternalLeak(res, [`127.0.0.1:${ports.decoy}`, decoyOrigin]);

    // Give TCP FIN a moment to propagate to the loopback mock server.
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(decoyStats.abortedHangCount, beforeAborts + 1, "workerd must abort the hanging upstream socket");

    const appRes = await rawHttpRequest(ports.withApp, { path: "/api/orders" });
    assert.equal(appRes.status, 200);
    assert.equal(JSON.parse(appRes.body).app, true);
  });

  test("returns minimal 502 on TCP reset and on unreachable Decoy port while keeping the application healthy", async () => {
    resetCalls();
    const resetRes = await rawHttpRequest(ports.withApp, { path: "/decoy/reset" });
    assert.equal(resetRes.status, 502);
    assert.equal(resetRes.headers["cache-control"], "no-store");
    assert.equal(resetRes.headers["content-type"], "application/json");
    assert.equal(resetRes.body, '{"error":"Bad gateway"}');
    assertNoInternalLeak(resetRes, [`127.0.0.1:${ports.decoy}`, decoyOrigin]);

    const downRes = await rawHttpRequest(ports.decoyDown, { path: "/decoy/beacon" });
    assert.equal(downRes.status, 502);
    assert.equal(downRes.headers["cache-control"], "no-store");
    assert.equal(downRes.headers["content-type"], "application/json");
    assert.equal(downRes.body, '{"error":"Bad gateway"}');
    assertNoInternalLeak(downRes, [`127.0.0.1:${ports.closed}`, closedOrigin]);

    const appRes = await rawHttpRequest(ports.decoyDown, { path: "/api/orders" });
    assert.equal(appRes.status, 200);
    assert.equal(JSON.parse(appRes.body).app, true);
  });

  test("fails closed with 502 when LUREGATE_DECOY_ORIGIN is missing or malformed", async () => {
    resetCalls();
    for (const port of [ports.missingDecoy, ports.invalidDecoy]) {
      const res = await rawHttpRequest(port, { path: "/decoy/beacon" });
      assert.equal(res.status, 502);
      assert.equal(res.headers["cache-control"], "no-store");
      assert.equal(res.body, '{"error":"Bad gateway"}');
      assertNoInternalLeak(res, ["decoy.example"]);

      const appRes = await rawHttpRequest(port, { path: "/api/orders" });
      assert.equal(appRes.status, 200);
    }
    assert.equal(decoyCalls.length, 0);
  });

  test("fails loudly when LUREGATE_APP_ORIGIN is malformed instead of falling back to the incoming URL", async () => {
    resetCalls();
    const res = await rawHttpRequest(ports.invalidApp, { path: "/api/orders" });
    assert.ok(res.status >= 500, `expected 5xx error status, got ${res.status}`);
    assert.equal(appCalls.length, 0, "must never forward to app on malformed LUREGATE_APP_ORIGIN");
  });

  test("blocks any external outbound egress via the loopback guard without leaking the origin", async () => {
    resetCalls();
    const res = await rawHttpRequest(ports.egressAttempt, { path: "/decoy/beacon" });
    assert.equal(res.status, 502);
    assert.equal(res.headers["cache-control"], "no-store");
    assert.equal(res.body, '{"error":"Bad gateway"}');
    assertNoInternalLeak(res, ["external.example.invalid"]);
    const blockedLines = workerdStderr.split("\n").filter((line) => line.includes("EGRESS_BLOCKED:"));
    assert.equal(blockedLines.length, 1, `expected exactly one intentional blocked egress attempt, got: ${blockedLines.join("; ")}`);
    assert.match(blockedLines[0], /EGRESS_BLOCKED:https:\/\/external\.example\.invalid/);
    assert.equal(workerdStderr.includes("DENY_EGRESS:"), false, "no request may ever hit deny-egress");
  });
});
