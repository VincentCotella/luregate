import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { connect as netConnect } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SNIPPET_PATH = join(__dirname, "Caddyfile.decoy");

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

const PRIVATE_ROUTES = [
  "/metrics",
  "/metrics/",
  "/METRICS",
  "/METRICS/",
  "/metrics/prometheus",
  "//metrics",
  "///metrics",
  "/decoy/self-test",
  "/decoy/self-test/",
  "/decoy/self-test/extra",
  "/decoy/SELF-TEST",
  "/decoy/SELF-TEST/",
  "/decoy/self-test%2f",
  "/decoy/exercise",
  "/decoy/exercise/",
  "/decoy/EXERCISE/run",
  "/decoy/metrics",
  "/decoy/metrics/",
  "/decoy/METRICS",
  "/decoy/METRICS/",
  "/decoy/metrics/sub",
  "/decoy//metrics",
  "/decoy///SELF-TEST/",
  "/decoy//exercise/run",
  "/decoy/./metrics",
  "/decoy/foo/../metrics",
  "/decoy/%6d%65%74%72%69%63%73",
  "/decoy/..%2fmetrics",
  "/decoy/%2e%2e/metrics",
];

const PUBLIC_DECOY_ROUTES = [
  "/decoy/",
  "/DECOY/",
  "/decoy/export-archive",
  "/decoy/export-archive/request",
  "/decoy/export-archive/redeem",
  "/decoy/export-archive/metrics-note",
  "/decoy/metrics-x",
  "/decoy/self-test-notes",
  "/decoy/exercise-info",
];

const APP_ONLY_ROUTES = [
  "/",
  "/api/health",
  "/health",
  "/inbox",
  "/metrics-api",
  "/api/metrics",
  "/decoy",
];

const SENSITIVE_REQUEST_HEADERS = {
  Cookie: "session=sentinel-cookie-value-9981",
  Authorization: "Bearer sentinel-bearer-token-9982",
  "Proxy-Authorization": "Basic sentinel-proxy-auth-9983",
  "X-Luregate-Test-Secret": "sentinel-decoy-secret-9984",
  "X-Api-Key": "sentinel-api-key-9985",
  "X-Auth-Token": "sentinel-auth-token-9986",
  "X-CSRF-Token": "sentinel-csrf-token-9987",
  "X-XSRF-Token": "sentinel-xsrf-token-9988",
};

const SENSITIVE_REQUEST_HEADERS_MIXED_CASE = {
  cookie: "session=sentinel-cookie-lower-7781",
  authorization: "Bearer sentinel-bearer-lower-7782",
  "proxy-authorization": "Basic sentinel-proxy-lower-7783",
  "x-luregate-test-secret": "sentinel-decoy-lower-7784",
  "x-api-key": "sentinel-api-lower-7785",
  "x-auth-token": "sentinel-auth-lower-7786",
  "x-csrf-token": "sentinel-csrf-lower-7787",
  "x-xsrf-token": "sentinel-xsrf-lower-7788",
};

function resolveCaddyBinary() {
  const candidate = process.env.CADDY_BIN?.trim() || "caddy";
  const res = spawnSync(candidate, ["version"], { encoding: "utf8" });
  if (res.error || res.status !== 0) {
    const detail = res.error?.message || res.stderr?.trim() || res.stdout?.trim() || `exit ${res.status}`;
    assert.fail(
      `Real Caddy v2 binary is required for kits/caddy/caddy-lifecycle.test.mjs ` +
        `(tried "${candidate}": ${detail}). ` +
        `A missing binary does not count as real validation. ` +
        `Install Caddy v2 or pass CADDY_BIN=/path/to/caddy.`,
    );
  }
  const versionOutput = (res.stdout || res.stderr).trim();
  assert.match(
    versionOutput,
    /^v2\./,
    `Expected Caddy v2 binary, got version: ${versionOutput}`,
  );
  return { bin: candidate, version: versionOutput };
}

function buildIsolatedEnv(tempDir, extra = {}) {
  const env = {
    PATH: process.env.PATH ?? "",
    HOME: tempDir,
    XDG_DATA_HOME: join(tempDir, "data"),
    XDG_CONFIG_HOME: join(tempDir, "config"),
    ...extra,
  };
  return env;
}

function buildCaddyfile({ proxyPort, adminPort, appPort, logFile, withDecoy, wrapAppInHandle = true }) {
  const lines = [
    "{",
    "\tauto_https off",
    `\tadmin 127.0.0.1:${adminPort}`,
    "}",
    "",
  ];
  if (withDecoy) {
    lines.push(`import ${SNIPPET_PATH}`, "");
  }
  lines.push(`http://127.0.0.1:${proxyPort} {`);
  if (logFile) {
    lines.push(
      "\tlog {",
      `\t\toutput file ${logFile}`,
      "\t\tformat json",
      "\t}",
    );
  }
  if (withDecoy) {
    lines.push("\timport luregate_decoy");
  }
  if (wrapAppInHandle) {
    lines.push(
      "\thandle {",
      `\t\treverse_proxy 127.0.0.1:${appPort}`,
      "\t}",
    );
  } else {
    lines.push(`\treverse_proxy 127.0.0.1:${appPort}`);
  }
  lines.push("}", "");
  return lines.join("\n");
}

function runCaddySync(bin, args, env) {
  return spawnSync(bin, args, { encoding: "utf8", env });
}

async function allocateLoopbackPort() {
  const srv = createServer();
  await new Promise((resolve, reject) => {
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", resolve);
  });
  const addr = srv.address();
  assert.ok(addr && typeof addr === "object");
  const { port } = addr;
  await new Promise((resolve) => srv.close(resolve));
  return port;
}

async function listenLoopback(server) {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    port: addr.port,
    close: async () => {
      server.closeIdleConnections?.();
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

function sendLoopbackRequest(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method: "GET",
        path,
        headers: {
          Host: `127.0.0.1:${port}`,
          Connection: "close",
          ...headers,
        },
        timeout: 5000,
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error(`Timeout requesting ${path}`)));
    req.on("error", reject);
    req.end();
  });
}

async function waitForAdminReady(adminPort, caddyProc, getStderr, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  let lastError;
  while (Date.now() < deadline) {
    if (caddyProc.exitCode !== null) {
      throw new Error(
        `Caddy exited prematurely with code ${caddyProc.exitCode}:\n${getStderr()}`,
      );
    }
    try {
      const res = await sendLoopbackRequest(adminPort, "/config/");
      if (res.status === 200) {
        return;
      }
      lastError = new Error(`Admin API returned status ${res.status}`);
    } catch (err) {
      lastError = err;
    }
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error(
    `Timed out waiting for Caddy admin API on 127.0.0.1:${adminPort}: ${lastError?.message}\n${getStderr()}`,
  );
}

async function stopProcess(proc, timeoutMs = 3000) {
  if (!proc || proc.exitCode !== null || proc.signalCode !== null) {
    return;
  }
  const exited = new Promise((resolve) => proc.once("exit", resolve));
  proc.kill("SIGTERM");
  const timer = setTimeout(() => {
    if (proc.exitCode === null && proc.signalCode === null) {
      proc.kill("SIGKILL");
    }
  }, timeoutMs);
  timer.unref?.();
  try {
    await exited;
  } finally {
    clearTimeout(timer);
  }
}

async function expectPortClosed(port) {
  await new Promise((resolve, reject) => {
    const socket = netConnect({ host: "127.0.0.1", port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`Port ${port} still accepted or hung after cleanup`));
    }, 1000);
    socket.once("connect", () => {
      clearTimeout(timer);
      socket.destroy();
      reject(new Error(`Port ${port} is still listening after cleanup`));
    });
    socket.once("error", (err) => {
      clearTimeout(timer);
      if (err.code === "ECONNREFUSED" || err.code === "ECONNRESET") {
        resolve();
        return;
      }
      reject(err);
    });
  });
}

function isPidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code !== "ESRCH";
  }
}

async function withCaddyHarness(caddyBin, initialOptions, fn) {
  const tempDir = mkdtempSync(join(tmpdir(), "luregate-caddy-lifecycle-"));
  const logFile = join(tempDir, "access.log");
  const caddyfilePath = join(tempDir, "Caddyfile");
  const appRequests = [];
  const decoyRequests = [];
  let appHandle;
  let decoyHandle;
  let caddyProc;
  let stderr = "";

  try {
    const appServer = createServer((req, res) => {
      appRequests.push({ method: req.method, url: req.url, headers: { ...req.headers } });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ server: "app", url: req.url, headers: req.headers }));
    });
    const decoyServer = createServer((req, res) => {
      decoyRequests.push({ method: req.method, url: req.url, headers: { ...req.headers } });
      const status = req.url?.startsWith("/decoy/upstream-error") ? 500 : 200;
      res.writeHead(status, {
        "content-type": "application/json",
        "set-cookie": ["decoy_session=should_be_stripped", "decoy_pref=also_stripped"],
        "cache-control": status === 500 ? "public, max-age=60" : "public, max-age=3600",
      });
      res.end(JSON.stringify({ server: "decoy", status, url: req.url, headers: req.headers }));
    });

    appHandle = await listenLoopback(appServer);
    decoyHandle = await listenLoopback(decoyServer);
    const proxyPort = await allocateLoopbackPort();
    const adminPort = await allocateLoopbackPort();
    const env = buildIsolatedEnv(tempDir, {
      LUREGATE_DECOY_UPSTREAM: `127.0.0.1:${decoyHandle.port}`,
    });

    const writeAndValidate = (opts) => {
      const content = buildCaddyfile({
        proxyPort,
        adminPort,
        appPort: appHandle.port,
        logFile,
        ...opts,
      });
      writeFileSync(caddyfilePath, content, "utf8");
      const valRes = runCaddySync(caddyBin, ["validate", "--config", caddyfilePath], env);
      assert.equal(
        valRes.status,
        0,
        `caddy validate failed (withDecoy=${opts.withDecoy}):\n${valRes.stderr || valRes.stdout}`,
      );
    };

    const reload = (opts) => {
      writeAndValidate(opts);
      const relRes = runCaddySync(
        caddyBin,
        ["reload", "--config", caddyfilePath, "--address", `127.0.0.1:${adminPort}`],
        env,
      );
      assert.equal(
        relRes.status,
        0,
        `caddy reload failed (withDecoy=${opts.withDecoy}):\n${relRes.stderr || relRes.stdout}`,
      );
    };

    writeAndValidate(initialOptions);
    caddyProc = spawn(caddyBin, ["run", "--config", caddyfilePath], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    caddyProc.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });

    await waitForAdminReady(adminPort, caddyProc, () => stderr);

    return await fn({
      tempDir,
      logFile,
      proxyPort,
      adminPort,
      appPort: appHandle.port,
      decoyPort: decoyHandle.port,
      pid: caddyProc.pid,
      appRequests,
      decoyRequests,
      reload,
      request: (path, headers) => sendLoopbackRequest(proxyPort, path, headers),
    });
  } finally {
    await stopProcess(caddyProc);
    if (decoyHandle) {
      await decoyHandle.close();
    }
    if (appHandle) {
      await appHandle.close();
    }
    rmSync(tempDir, { recursive: true, force: true });
  }
}

const { bin: CADDY_BIN, version: CADDY_VERSION } = resolveCaddyBinary();

describe(`Caddy v2 kit real-binary lifecycle (${CADDY_VERSION})`, () => {
  test("validates and adapts Caddyfile.decoy directly with default upstream and hardened config", () => {
    const tempDir = mkdtempSync(join(tmpdir(), "luregate-caddy-validate-"));
    try {
      const env = buildIsolatedEnv(tempDir);
      const cfgPath = join(tempDir, "Caddyfile");
      writeFileSync(
        cfgPath,
        `{\n\tauto_https off\n\tadmin off\n}\n\nimport ${SNIPPET_PATH}\n\nhttp://127.0.0.1:18080 {\n\timport luregate_decoy\n\thandle {\n\t\treverse_proxy 127.0.0.1:19000\n\t}\n}\n`,
        "utf8",
      );

      const validateRes = runCaddySync(CADDY_BIN, ["validate", "--config", cfgPath], env);
      assert.equal(
        validateRes.status,
        0,
        `caddy validate failed:\n${validateRes.stderr || validateRes.stdout}`,
      );

      const adaptRes = runCaddySync(CADDY_BIN, ["adapt", "--config", cfgPath], env);
      assert.equal(
        adaptRes.status,
        0,
        `caddy adapt failed:\n${adaptRes.stderr || adaptRes.stdout}`,
      );
      const adapted = JSON.parse(adaptRes.stdout);
      const siteRoutes = adapted.apps.http.servers.srv0.routes[0].handle[0].routes;
      assert.equal(siteRoutes.length, 3);

      const denyHandlers = siteRoutes[0].handle[0].routes[0].handle;
      assert.equal(denyHandlers[0].handler, "vars");
      assert.equal(denyHandlers[0].log_skip, true);
      assert.deepEqual(denyHandlers[1].response.set["Cache-Control"], ["no-store"]);
      assert.equal(denyHandlers[2].status_code, 403);

      const decoyHandlers = siteRoutes[1].handle[0].routes[0].handle;
      assert.equal(decoyHandlers[0].handler, "vars");
      assert.equal(decoyHandlers[0].log_skip, true);
      const rp = decoyHandlers[1];
      assert.equal(rp.handler, "reverse_proxy");
      assert.deepEqual(rp.upstreams, [{ dial: "127.0.0.1:4040" }]);
      assert.deepEqual(rp.headers.request.set["X-Luregate-Public-Proxy"], ["1"]);
      assert.deepEqual(rp.headers.request.delete, STRIPPED_HEADERS);
      assert.deepEqual(rp.headers.response.delete, ["Set-Cookie"]);
      assert.deepEqual(rp.headers.response.set["Cache-Control"], ["no-store"]);
      assert.equal(rp.transport.dial_timeout, 5_000_000_000);
      assert.equal(rp.transport.read_timeout, 5_000_000_000);
      assert.equal(rp.transport.write_timeout, 5_000_000_000);
      assert.equal(rp.transport.response_header_timeout, 5_000_000_000);
      assert.equal(rp.transport.keep_alive.idle_timeout, 30_000_000_000);

      // Regression guard: importing the snippet file directly inside a site block must fail.
      const wrongCfgPath = join(tempDir, "Wrong.Caddyfile");
      writeFileSync(
        wrongCfgPath,
        `{\n\tauto_https off\n\tadmin off\n}\n\nhttp://127.0.0.1:18080 {\n\timport ${SNIPPET_PATH}\n}\n`,
        "utf8",
      );
      const wrongRes = runCaddySync(CADDY_BIN, ["validate", "--config", wrongCfgPath], env);
      assert.notEqual(wrongRes.status, 0);
      assert.match(wrongRes.stderr || wrongRes.stdout, /\(luregate_decoy\)/);
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test("preserves app proxy before activation, isolates decoy and private routes when active, and restores cleanly on removal", async () => {
    await withCaddyHarness(CADDY_BIN, { withDecoy: false }, async (h) => {
      // Phase 1: Before activation — app serves everything, decoy is untouched.
      for (const path of ["/", "/api/health", "/health", "/inbox", "/metrics", "/decoy/"]) {
        const res = await h.request(path, { "X-App-Marker": "before-activation" });
        assert.equal(res.status, 200, `before: expected 200 for ${path}`);
        const payload = JSON.parse(res.body);
        assert.equal(payload.server, "app", `before: expected app backend for ${path}`);
        assert.equal(payload.headers["x-app-marker"], "before-activation");
      }
      assert.equal(h.decoyRequests.length, 0);

      // Phase 2: Activate snippet via caddy validate + caddy reload with a dedicated access log.
      const activeLogFile = join(h.tempDir, "active-access.log");
      h.reload({ withDecoy: true, wrapAppInHandle: true, logFile: activeLogFile });

      // App-only routes remain served by the business app with original headers intact.
      const appCountBefore = h.appRequests.length;
      for (const path of APP_ONLY_ROUTES) {
        const res = await h.request(path, {
          ...SENSITIVE_REQUEST_HEADERS,
          "X-Luregate-Public-Proxy": "0",
          "X-App-Marker": "during-activation",
        });
        assert.equal(res.status, 200, `active app: expected 200 for ${path}`);
        const payload = JSON.parse(res.body);
        assert.equal(payload.server, "app", `active app: expected app backend for ${path}`);
        assert.equal(payload.headers["x-app-marker"], "during-activation");
        assert.equal(payload.headers["x-luregate-public-proxy"], "0");
        assert.equal(payload.headers.cookie, SENSITIVE_REQUEST_HEADERS.Cookie);
      }
      assert.equal(h.appRequests.length - appCountBefore, APP_ONLY_ROUTES.length);
      assert.equal(h.decoyRequests.length, 0);

      // Private control and metrics routes are blocked with 403 + Cache-Control: no-store
      // and never reach either upstream.
      const appBeforePrivate = h.appRequests.length;
      for (const path of PRIVATE_ROUTES) {
        const res = await h.request(`${path}?private=sentinel-query-5541`, SENSITIVE_REQUEST_HEADERS);
        assert.equal(res.status, 403, `private route must return 403 for ${path}`);
        assert.equal(
          res.headers["cache-control"],
          "no-store",
          `private route must return Cache-Control: no-store for ${path}`,
        );
        assert.equal(res.body, "Forbidden", `private route body mismatch for ${path}`);
      }
      assert.equal(h.appRequests.length, appBeforePrivate, "private routes must not hit app");
      assert.equal(h.decoyRequests.length, 0, "private routes must not hit decoy");

      // Public decoy routes reach decoy with sensitive headers stripped, marker overwritten,
      // Set-Cookie removed, and Cache-Control forced to no-store.
      const appBeforeDecoy = h.appRequests.length;
      for (const [idx, path] of PUBLIC_DECOY_ROUTES.entries()) {
        const sensitiveHeaders =
          idx % 2 === 0 ? SENSITIVE_REQUEST_HEADERS : SENSITIVE_REQUEST_HEADERS_MIXED_CASE;
        const res = await h.request(`${path}?decoy=sentinel-query-6642`, {
          ...sensitiveHeaders,
          "X-Luregate-Public-Proxy": "0",
          "X-Benign-Client": "preserved-value",
        });
        assert.equal(res.status, 200, `public decoy route must return 200 for ${path}`);
        assert.equal(res.headers["cache-control"], "no-store", `no-store required on ${path}`);
        assert.equal(res.headers["set-cookie"], undefined, `Set-Cookie must be stripped on ${path}`);
        const payload = JSON.parse(res.body);
        assert.equal(payload.server, "decoy", `expected decoy backend for ${path}`);
        assert.equal(payload.headers["x-luregate-public-proxy"], "1");
        assert.equal(payload.headers["x-benign-client"], "preserved-value");
        for (const header of STRIPPED_HEADERS) {
          assert.equal(
            payload.headers[header.toLowerCase()],
            undefined,
            `header ${header} must be stripped on ${path}`,
          );
        }
      }
      assert.equal(h.appRequests.length, appBeforeDecoy, "public decoy routes must not hit app");
      assert.equal(h.decoyRequests.length, PUBLIC_DECOY_ROUTES.length);

      // Upstream error response from decoy is still hardened.
      const errRes = await h.request("/decoy/upstream-error", SENSITIVE_REQUEST_HEADERS);
      assert.equal(errRes.status, 500);
      assert.equal(errRes.headers["cache-control"], "no-store");
      assert.equal(errRes.headers["set-cookie"], undefined);
      const errPayload = JSON.parse(errRes.body);
      assert.equal(errPayload.headers["x-luregate-public-proxy"], "1");
      assert.equal(errPayload.headers.authorization, undefined);

      // Access logs must include app traffic only and exclude decoy/private URIs and secrets.
      await new Promise((resolve) => setTimeout(resolve, 150));
      const rawLog = readFileSync(activeLogFile, "utf8");
      const logEntries = rawLog
        .trim()
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line));
      const loggedUris = logEntries.map((entry) => entry.request?.uri);
      assert.deepEqual(
        [...loggedUris].sort(),
        [...APP_ONLY_ROUTES].sort(),
        "access log during activation must record app-only routes and skip all decoy/private routes",
      );
      assert.ok(
        !rawLog.includes("sentinel-query-5541"),
        "private route query must not be written to access log",
      );
      assert.ok(
        !rawLog.includes("sentinel-query-6642"),
        "decoy route query must not be written to access log",
      );
      for (const secretValue of Object.values(SENSITIVE_REQUEST_HEADERS_MIXED_CASE)) {
        assert.ok(
          !rawLog.includes(secretValue),
          "decoy-only sensitive request header value must not appear in access log",
        );
      }

      // Phase 2b: Bare reverse_proxy fallback (without handle wrapper) keeps isolation intact.
      h.reload({ withDecoy: true, wrapAppInHandle: false });
      const bareAppRes = await h.request("/api/health");
      assert.equal(bareAppRes.status, 200);
      assert.equal(JSON.parse(bareAppRes.body).server, "app");

      const barePrivateRes = await h.request("/decoy/metrics");
      assert.equal(barePrivateRes.status, 403);
      assert.equal(barePrivateRes.headers["cache-control"], "no-store");

      const bareDecoyRes = await h.request("/decoy/export-archive", SENSITIVE_REQUEST_HEADERS);
      assert.equal(bareDecoyRes.status, 200);
      assert.equal(bareDecoyRes.headers["cache-control"], "no-store");
      assert.equal(bareDecoyRes.headers["set-cookie"], undefined);
      const bareDecoyPayload = JSON.parse(bareDecoyRes.body);
      assert.equal(bareDecoyPayload.server, "decoy");
      assert.equal(bareDecoyPayload.headers.cookie, undefined);

      // Phase 3: Remove snippet via caddy validate + caddy reload — app handles all routes again.
      const decoyCountBeforeRemoval = h.decoyRequests.length;
      h.reload({ withDecoy: false });
      for (const path of ["/", "/api/health", "/health", "/inbox", "/metrics", "/decoy/"]) {
        const res = await h.request(path, { "X-App-Marker": "after-removal" });
        assert.equal(res.status, 200, `after removal: expected 200 for ${path}`);
        assert.equal(
          res.headers["cache-control"],
          undefined,
          `after removal: no lingering no-store header on ${path}`,
        );
        const payload = JSON.parse(res.body);
        assert.equal(payload.server, "app", `after removal: expected app backend for ${path}`);
        assert.equal(payload.headers["x-app-marker"], "after-removal");
      }
      assert.equal(
        h.decoyRequests.length,
        decoyCountBeforeRemoval,
        "decoy must receive zero requests after snippet removal",
      );
    });
  });

  test("cleans up Caddy process, loopback ports, and temp directory even when an error is thrown", async () => {
    let snapshot;
    const sentinel = new Error("intentional lifecycle failure");

    await assert.rejects(
      async () => {
        await withCaddyHarness(CADDY_BIN, { withDecoy: true }, async (h) => {
          snapshot = {
            tempDir: h.tempDir,
            pid: h.pid,
            proxyPort: h.proxyPort,
            adminPort: h.adminPort,
            appPort: h.appPort,
            decoyPort: h.decoyPort,
          };
          assert.equal(existsSync(snapshot.tempDir), true);
          assert.equal(isPidAlive(snapshot.pid), true);
          const res = await h.request("/decoy/metrics");
          assert.equal(res.status, 403);
          throw sentinel;
        });
      },
      (err) => err === sentinel,
    );

    assert.ok(snapshot, "expected harness snapshot before intentional throw");
    assert.equal(existsSync(snapshot.tempDir), false, "temp directory must be deleted on error");
    assert.equal(isPidAlive(snapshot.pid), false, "Caddy process must be stopped on error");
    await expectPortClosed(snapshot.proxyPort);
    await expectPortClosed(snapshot.adminPort);
    await expectPortClosed(snapshot.appPort);
    await expectPortClosed(snapshot.decoyPort);
  });
});
