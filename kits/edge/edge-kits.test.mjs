import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

import cloudflareWorker, {
  handleLuregateEdgeRequest as cloudflareHandleRequest,
} from "./cloudflare-worker.mjs";
import {
  DEFAULT_DECOY_TIMEOUT_MS,
  MAX_DECOY_TIMEOUT_MS,
  PRIVATE_ROUTE_PATTERNS,
  PUBLIC_PROXY_MARKER_HEADER,
  SENSITIVE_REQUEST_HEADERS,
  handleLuregateEdgeRequest,
  isPrivateRoute,
  normalizePathname,
  resolveTimeoutMs,
} from "./luregate-edge.mjs";
import {
  createLuregateEdgeMiddleware,
  handleLuregateEdgeRequest as vercelHandleRequest,
} from "./vercel-edge-middleware.mjs";

const kitDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(kitDir, "..", "..");

const DECOY_ORIGIN = "http://decoy-internal.example:4040";
const APP_ORIGIN = "http://app-internal.example:3000";
const PUBLIC_ORIGIN = "https://staging.example.com";
// Assembled at runtime so no credential-shaped literal ever lands in the repository.
const SYNTHETIC_SECRET = ["synthetic", "edge", "kit", "secret", "7c1e5a9b"].join("-");
const INTERNAL_HOST = new URL(DECOY_ORIGIN).host;

// Exact names from nginx-decoy.conf / traefik-decoy.yml / packages/decoy/src/redaction.ts.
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

const KIT_SOURCES = ["luregate-edge.mjs", "cloudflare-worker.mjs", "vercel-edge-middleware.mjs"];

const NODE_BUILTIN_MODULES = new Set([
  "assert",
  "async_hooks",
  "buffer",
  "child_process",
  "cluster",
  "console",
  "constants",
  "crypto",
  "dgram",
  "diagnostics_channel",
  "dns",
  "domain",
  "events",
  "fs",
  "http",
  "http2",
  "https",
  "inspector",
  "module",
  "net",
  "os",
  "path",
  "perf_hooks",
  "process",
  "punycode",
  "querystring",
  "readline",
  "repl",
  "stream",
  "string_decoder",
  "timers",
  "tls",
  "trace_events",
  "tty",
  "url",
  "util",
  "v8",
  "vm",
  "wasi",
  "worker_threads",
  "zlib",
]);

// Exact transport/hop-by-hop headers stripped by luregate-edge.mjs.
const HOP_BY_HOP_HEADERS = [
  "host",
  "connection",
  "keep-alive",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "proxy-connection",
  "content-length",
];

function stripJsComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
}

function readKit(name) {
  return readFileSync(join(kitDir, name), "utf8");
}

function assertNoInternalLeak(response, body) {
  const serialized = `${body}\n${[...response.headers.entries()].map(([k, v]) => `${k}: ${v}`).join("\n")}`;
  assert.equal(serialized.includes(INTERNAL_HOST), false, "internal Decoy host leaked");
  assert.equal(serialized.includes(DECOY_ORIGIN), false, "internal Decoy origin leaked");
  assert.equal(serialized.includes(SYNTHETIC_SECRET), false, "test secret leaked");
  assert.equal(/\bat\s+\S+\(/.test(body), false, `stack trace leaked: ${body}`);
  assert.equal(/\b(Error|TypeError|DOMException)\b/.test(body), false, `error class leaked: ${body}`);
}

function createMockFetch(route) {
  const calls = [];
  const fetchImpl = async (input) => {
    const request = input instanceof Request ? input : new Request(input);
    calls.push(request);
    return route(request);
  };
  return { fetchImpl, calls };
}

function decoyResponse(status, body, extraHeaders = {}) {
  const headers = new Headers({
    "content-type": "application/json",
    "cache-control": "public, max-age=3600",
    ...extraHeaders,
  });
  headers.append("set-cookie", "session=decoy-side; Path=/; HttpOnly");
  headers.append("set-cookie", "canary=1; Path=/");
  return new Response(body, { status, headers });
}

function routeByOrigin({ decoy, app } = {}) {
  const decoyRoute =
    decoy ?? (() => decoyResponse(200, '{"ok":true}', { "x-decoy-debug": "kept" }));
  const appRoute =
    app ??
    ((request) =>
      new Response(`app:${new URL(request.url).pathname}`, {
        status: 200,
        headers: { "content-type": "text/plain", "cache-control": "private" },
      }));
  return (request) => (new URL(request.url).origin === DECOY_ORIGIN ? decoyRoute(request) : appRoute(request));
}

function hangingDecoy() {
  return (request) =>
    new Promise((_, reject) => {
      request.signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
    });
}

async function withGlobalFetch(fetchImpl, fn) {
  const original = globalThis.fetch;
  globalThis.fetch = fetchImpl;
  try {
    return await fn();
  } finally {
    globalThis.fetch = original;
  }
}

function withDeadline(promise, ms, label) {
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} did not settle within ${ms}ms`)), ms);
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}

function envFrom(config) {
  return {
    LUREGATE_DECOY_ORIGIN: config.decoyOrigin,
    LUREGATE_APP_ORIGIN: config.appOrigin,
    LUREGATE_DECOY_TIMEOUT_MS: config.timeoutMs === undefined ? undefined : String(config.timeoutMs),
  };
}

const SUBJECTS = [
  {
    name: "Cloudflare Worker module (env bindings)",
    invoke: (request, config, fetchImpl) =>
      withGlobalFetch(fetchImpl, () => cloudflareWorker.fetch(request, envFrom(config))),
  },
  {
    name: "Vercel Edge middleware (factory options)",
    invoke: (request, config, fetchImpl) =>
      withGlobalFetch(fetchImpl, () => createLuregateEdgeMiddleware(config)(request)),
  },
  {
    name: "Shared routing core (handleLuregateEdgeRequest)",
    invoke: (request, config, fetchImpl) =>
      withGlobalFetch(fetchImpl, () => handleLuregateEdgeRequest(request, config)),
  },
];

async function run(subject, { path, init, config = {}, route }) {
  const mock = createMockFetch(route ?? routeByOrigin());
  const request = new Request(`${PUBLIC_ORIGIN}${path}`, init);
  const started = Date.now();
  const response = await withDeadline(
    subject.invoke(request, { decoyOrigin: DECOY_ORIGIN, ...config }, mock.fetchImpl),
    3000,
    subject.name,
  );
  const body = await response.text();
  return { response, body, calls: mock.calls, elapsedMs: Date.now() - started };
}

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

const METRICS_PRIVATE_PATHS = [
  "/metrics",
  "/metrics/",
  "/METRICS",
  "/METRICS/",
  "/metrics/prom",
  "/%6detrics",
  "/m%65trics",
  "/%6d%65%74%72%69%63%73/",
  "/%2Fmetrics",
  "/decoy/metrics",
  "/decoy/metrics/",
  "/DECOY/METRICS/",
  "/DEC%4FY/MET%52ICS",
  "/decoy/%6detrics",
  "/decoy/metrics%2F",
  "/decoy/metrics%2Fsub",
  "/decoy/x/../metrics",
  "/decoy/%2E%2E/metrics",
  "/decoy//metrics//",
  "/metrics/%E0%A4%A",
  "/decoy/metrics/%zz",
];

const DISABLED_DECOY_ORIGINS = [undefined, null, "", "   "];

const DECOY_PATHS = [
  ["/decoy/beacon", `${DECOY_ORIGIN}/decoy/beacon`],
  ["/decoy/beacon?probe=1&x=2", `${DECOY_ORIGIN}/decoy/beacon?probe=1&x=2`],
  ["/decoy/", `${DECOY_ORIGIN}/decoy/`],
  ["/DECOY/Beacon", `${DECOY_ORIGIN}/DECOY/Beacon`],
  ["//decoy//beacon", `${DECOY_ORIGIN}//decoy//beacon`],
];

const APP_PATHS = ["/", "/api/orders", "/decoy", "/decoyfoo", "/api/decoy/beacon", "/decoy-beacon/x", "/healthz"];

describe("Edge kits — static Web Fetch API guarantees", () => {
  for (const file of KIT_SOURCES) {
    test(`${file} exists, parses as an ES module, and contains no Node.js or third-party APIs`, () => {
      const source = readKit(file);
      assert.ok(source.trim().length > 0, `${file} is empty`);

      assert.doesNotMatch(source, /(?:from|import)\s*\(?\s*["']node:/, `${file}: imports a node: module`);
      assert.doesNotMatch(source, /\bprocess\s*\./, `${file}: touches the runtime environment`);
      assert.doesNotMatch(source, /\bBuffer\b/, `${file}: uses Buffer`);
      assert.doesNotMatch(source, /\brequire\s*\(/, `${file}: uses require()`);
      assert.doesNotMatch(source, /\b__dirname\b|\b__filename\b/, `${file}: uses Node.js module globals`);

      const specifiers = [
        ...source.matchAll(/\bimport\s+(?:[^"';]*?\s+from\s+)?["']([^"']+)["']/g),
        ...source.matchAll(/\bimport\s*\(\s*["']([^"']+)["']\s*\)/g),
        ...source.matchAll(/\bexport\s+[^;]*?\s+from\s+["']([^"']+)["']/g),
      ].map((match) => match[1]);
      for (const specifier of specifiers) {
        assert.match(specifier, /^\.\.?\//, `${file}: non-relative import "${specifier}" (must bundle without dependencies)`);
      }

      const check = spawnSync(process.execPath, ["--check", join(kitDir, file)], { encoding: "utf8" });
      assert.equal(check.status, 0, `${file}: node --check failed:\n${check.stderr}`);
    });
  }

  test("KIT_SOURCES covers every non-test .mjs module in kits/edge/", () => {
    const discovered = readdirSync(kitDir)
      .filter((name) => name.endsWith(".mjs") && !name.endsWith(".test.mjs"))
      .sort();
    assert.deepEqual(discovered, [...KIT_SOURCES].sort());
  });

  for (const file of KIT_SOURCES) {
    test(`${file} has zero bare Node built-in imports, process.env reads, Buffer refs, logging, or eval`, () => {
      const source = readKit(file);
      const code = stripJsComments(source);

      const specifiers = [
        ...code.matchAll(/\bimport\s+(?:[^"';]*?\s+from\s+)?["']([^"']+)["']/g),
        ...code.matchAll(/\bimport\s*\(\s*["']([^"']+)["']\s*\)/g),
        ...code.matchAll(/\bexport\s+[^;]*?\s+from\s+["']([^"']+)["']/g),
        ...code.matchAll(/\brequire\s*\(\s*["']([^"']+)["']\s*\)/g),
      ].map((match) => match[1]);

      for (const specifier of specifiers) {
        assert.equal(specifier.startsWith("node:"), false, `${file}: forbidden node: import "${specifier}"`);
        const rootName = specifier.split("/")[0];
        assert.equal(
          NODE_BUILTIN_MODULES.has(rootName),
          false,
          `${file}: forbidden Node built-in import "${specifier}"`,
        );
      }

      assert.doesNotMatch(code, /\bprocess(?:\s*\?\.|\s*\.|\s*\[)/, `${file}: reads process.* / process.env`);
      assert.doesNotMatch(code, /\bglobalThis\s*\.\s*process\b/, `${file}: reads globalThis.process`);
      assert.doesNotMatch(code, /\bglobal\s*\./, `${file}: reads Node global.*`);
      assert.doesNotMatch(code, /\bBuffer\b/, `${file}: references Buffer`);
      assert.doesNotMatch(code, /\bconsole\s*\./, `${file}: writes to console (must log nothing)`);
      assert.doesNotMatch(code, /\beval\s*\(|\bnew\s+Function\s*\(/, `${file}: uses dynamic code generation`);
    });
  }

  test("exported constants are frozen and both entry files re-export the shared core", () => {
    assert.equal(Object.isFrozen(SENSITIVE_REQUEST_HEADERS), true);
    assert.equal(Object.isFrozen(PRIVATE_ROUTE_PATTERNS), true);
    assert.equal(cloudflareHandleRequest, handleLuregateEdgeRequest);
    assert.equal(vercelHandleRequest, handleLuregateEdgeRequest);
  });

  test("core constants mirror the Nginx/Traefik/Caddy kits exactly", () => {
    assert.deepEqual(
      [...SENSITIVE_REQUEST_HEADERS],
      STRIPPED_HEADERS.map((name) => name.toLowerCase()),
    );
    assert.equal(SENSITIVE_REQUEST_HEADERS.length, 8);
    assert.equal(PUBLIC_PROXY_MARKER_HEADER, "x-luregate-public-proxy");
    assert.equal(PRIVATE_ROUTE_PATTERNS.length, 2);
    assert.equal(PRIVATE_ROUTE_PATTERNS[0].source, "^\\/decoy\\/(self-test|exercise|metrics)(\\/|$)");
    assert.equal(PRIVATE_ROUTE_PATTERNS[1].source, "^\\/(health|inbox|metrics)(\\/|$)");
    assert.equal(DEFAULT_DECOY_TIMEOUT_MS, 5000);
  });

  test("normalizePathname collapses slashes, decodes percent-encoding and resolves dot segments", () => {
    assert.equal(normalizePathname("/decoy/self-test"), "/decoy/self-test");
    assert.equal(normalizePathname("//DECOY//Self-Test//"), "/decoy/self-test/");
    assert.equal(normalizePathname("/%64ecoy/%73elf-test"), "/decoy/self-test");
    assert.equal(normalizePathname("/decoy/%2E%2E/health"), "/health");
    assert.equal(normalizePathname("/decoy/"), "/decoy/");
    assert.equal(normalizePathname("/"), "/");
    assert.equal(normalizePathname("/decoy/beacon"), "/decoy/beacon");
    assert.equal(normalizePathname("/decoy/%E0%A4%A"), "/decoy/%e0%a4%a", "malformed encoding keeps the raw path");
  });

  test("isPrivateRoute denies exactly the private routes and nothing else", () => {
    for (const path of PRIVATE_PATHS) {
      const pathname = path.split("?")[0];
      assert.equal(isPrivateRoute(pathname), true, `${pathname} must be private`);
    }
    for (const path of [
      "/decoy/beacon",
      "/decoy/redeem/AbC123",
      "/decoy/self-tests",
      "/decoy/metrics-x",
      "/healthz",
      "/api/health",
      "/inbox-cleaner",
      "/metrics-api",
      "/decoy/export-archive/redeem",
    ]) {
      assert.equal(isPrivateRoute(path), false, `${path} must stay public`);
    }
  });

  test("resolveTimeoutMs defaults to 5000 ms, accepts env strings and clamps", () => {
    assert.equal(resolveTimeoutMs(undefined), 5000);
    assert.equal(resolveTimeoutMs(null), 5000);
    assert.equal(resolveTimeoutMs(""), 5000);
    assert.equal(resolveTimeoutMs("garbage"), 5000);
    assert.equal(resolveTimeoutMs("0"), 5000);
    assert.equal(resolveTimeoutMs(0), 5000);
    assert.equal(resolveTimeoutMs(-5), 5000);
    assert.equal(resolveTimeoutMs("-10"), 5000);
    assert.equal(resolveTimeoutMs("NaN"), 5000);
    assert.equal(resolveTimeoutMs(Number.NaN), 5000);
    assert.equal(resolveTimeoutMs("Infinity"), 5000);
    assert.equal(resolveTimeoutMs(Number.POSITIVE_INFINITY), 5000);
    assert.equal(resolveTimeoutMs(1), 1);
    assert.equal(resolveTimeoutMs("250"), 250);
    assert.equal(resolveTimeoutMs(1234.9), 1234);
    assert.equal(resolveTimeoutMs("30000"), MAX_DECOY_TIMEOUT_MS);
    assert.equal(resolveTimeoutMs("999999"), MAX_DECOY_TIMEOUT_MS);
    assert.equal(resolveTimeoutMs(MAX_DECOY_TIMEOUT_MS + 1), MAX_DECOY_TIMEOUT_MS);
  });

  test("README and docs exist and document deployment, removal and the untested native runtimes", () => {
    const readme = readFileSync(join(kitDir, "README.md"), "utf8");
    const docs = readFileSync(join(repoRoot, "docs", "edge-routing.md"), "utf8");
    for (const [label, text] of [
      ["kits/edge/README.md", readme],
      ["docs/edge-routing.md", docs],
    ]) {
      assert.ok(text.trim().length > 0, `${label} is empty`);
      assert.match(text, /wrangler deploy/, `${label}: must document Cloudflare deployment`);
      assert.match(text, /wrangler delete/, `${label}: must document Cloudflare removal`);
      assert.match(text, /NextResponse\.next/, `${label}: must document the Vercel pass-through hook`);
      assert.match(text, /LUREGATE_DECOY_ORIGIN/, `${label}: must document the Decoy origin setting`);
      assert.match(text, /workerd/, `${label}: must name workerd as a native runtime`);
      assert.match(text, /Vercel Edge Runtime/, `${label}: must name the Vercel Edge Runtime`);
      assert.match(text, /Deno Deploy/, `${label}: must name Deno Deploy`);
      assert.match(text, /not yet been executed/, `${label}: must state that native runtime tests were not executed`);
      assert.match(text, /Node\.js/, `${label}: must state that tests run on Node.js only`);
    }
    assert.match(docs, /Compatibility Matrix/i, "docs/edge-routing.md: must include a compatibility matrix");
    assert.match(docs, /process\.env/, "docs/edge-routing.md: must list static portability checks");
    assert.match(docs, /Buffer/, "docs/edge-routing.md: must list Buffer portability check");
    assert.equal(statSync(join(kitDir, "README.md")).size > 0, true);
  });
});

for (const subject of SUBJECTS) {
  describe(`Edge kit parity — ${subject.name}`, () => {
    test("blocks every private route variant with 403 + no-store and never calls fetch", async () => {
      for (const path of PRIVATE_PATHS) {
        for (const method of ["GET", "POST"]) {
          const { response, body, calls } = await run(subject, {
            path,
            init: method === "POST" ? { method, body: '{"probe":1}', headers: { Cookie: "app-session=1" } } : undefined,
          });
          assert.equal(response.status, 403, `${method} ${path} must be 403`);
          assert.equal(response.headers.get("cache-control"), "no-store", `${method} ${path}`);
          assert.equal(response.headers.get("content-type"), "application/json", `${method} ${path}`);
          assert.equal(body, '{"error":"Forbidden"}', `${method} ${path}`);
          assert.equal(calls.length, 0, `${method} ${path} must never reach an upstream`);
        }
      }
    });

    test("HEAD requests to private routes are blocked too", async () => {
      const { response, calls } = await run(subject, { path: "/health", init: { method: "HEAD" } });
      assert.equal(response.status, 403);
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert.equal(calls.length, 0);
    });

    test("forwards only /decoy/* to the Decoy origin with method, query and body intact", async () => {
      for (const [path, expectedUrl] of DECOY_PATHS) {
        const { response, body, calls } = await run(subject, {
          path,
          init: { method: "POST", body: '{"event":"probe"}', headers: { "content-type": "application/json" } },
        });
        assert.equal(response.status, 200, path);
        assert.equal(body, '{"ok":true}', path);
        assert.equal(calls.length, 1, path);
        assert.equal(calls[0].url, expectedUrl, path);
        assert.equal(calls[0].method, "POST", path);
        assert.equal(calls[0].redirect, "manual", `${path}: redirects must not be followed by the edge`);
        assert.equal(await calls[0].text(), '{"event":"probe"}', path);
      }
    });

    test("GET /decoy/* is forwarded without a body", async () => {
      const { response, calls } = await run(subject, { path: "/decoy/beacon" });
      assert.equal(response.status, 200);
      assert.equal(calls[0].method, "GET");
      assert.equal(calls[0].body, null);
    });

    test("strips exactly the 8 sensitive headers, keeps the rest and forces X-Luregate-Public-Proxy: 1", async () => {
      const headers = {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-Tenant-Id": "tenant-7",
        [PUBLIC_PROXY_MARKER_HEADER]: "0",
        "x-luregate-public-proxy": "client-spoof",
        "x-api-key": "lowercase-leak",
      };
      for (const name of STRIPPED_HEADERS) {
        headers[name] = name === "X-Luregate-Test-Secret" ? SYNTHETIC_SECRET : `leak-${name}`;
      }
      const { response, calls } = await run(subject, {
        path: "/decoy/beacon",
        init: { method: "POST", body: "{}", headers },
      });
      assert.equal(response.status, 200);
      const forwarded = calls[0].headers;
      for (const name of STRIPPED_HEADERS) {
        assert.equal(forwarded.get(name), null, `${name} must be stripped`);
      }
      assert.equal(forwarded.get("content-type"), "application/json");
      assert.equal(forwarded.get("accept"), "application/json");
      assert.equal(forwarded.get("x-tenant-id"), "tenant-7");
      assert.equal(forwarded.get("x-luregate-public-proxy"), "1", "marker must be overwritten to exactly 1");
      assert.equal(JSON.stringify([...forwarded.entries()]).includes(SYNTHETIC_SECRET), false);
      assert.equal(response.headers.get("x-decoy-debug"), "kept", "unrelated upstream headers pass through");
    });

    test("does not copy transport framing headers to the Decoy", async () => {
      const { calls } = await run(subject, {
        path: "/decoy/beacon",
        init: {
          method: "POST",
          body: "hello",
          headers: { "content-length": "5", host: INTERNAL_HOST, connection: "keep-alive" },
        },
      });
      assert.equal(calls[0].headers.get("content-length"), null);
      assert.equal(calls[0].headers.get("host"), null);
      assert.equal(calls[0].headers.get("connection"), null);
      assert.equal(await calls[0].text(), "hello");
    });

    test("returns a minimal 504 (no leak) when the Decoy exceeds the timeout", async () => {
      const { response, body, calls, elapsedMs } = await run(subject, {
        path: "/decoy/beacon",
        config: { timeoutMs: 25 },
        route: routeByOrigin({ decoy: hangingDecoy() }),
      });
      assert.equal(response.status, 504);
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert.equal(response.headers.get("content-type"), "application/json");
      assert.equal(body, '{"error":"Gateway timeout"}');
      assert.equal(calls.length, 1);
      assert.equal(calls[0].signal.aborted, true, "the upstream request must be aborted");
      assert.ok(elapsedMs < 2000, `timeout took ${elapsedMs}ms`);
      assertNoInternalLeak(response, body);
    });

    test("returns a minimal 502 (no leak) on Decoy network failure", async () => {
      const failures = [
        () => {
          throw new Error(`connect ECONNREFUSED ${DECOY_ORIGIN}/decoy/beacon ${SYNTHETIC_SECRET}`);
        },
        () => Promise.reject(`fetch failed for ${DECOY_ORIGIN}`),
      ];
      for (const fail of failures) {
        const { response, body } = await run(subject, {
          path: "/decoy/beacon",
          route: routeByOrigin({ decoy: fail }),
        });
        assert.equal(response.status, 502);
        assert.equal(response.headers.get("cache-control"), "no-store");
        assert.equal(body, '{"error":"Bad gateway"}');
        assertNoInternalLeak(response, body);
      }
    });

    test("fails closed with 502 when the Decoy origin is missing or malformed", async () => {
      for (const decoyOrigin of [undefined, "", "not a url", "ftp://decoy.example", "javascript:alert(1)", "data:text/plain,x", "http://decoy.example/base", "http://decoy.example?x=1", "http://decoy.example#frag", "http://user:pw@decoy.example"]) {
        const { response, body, calls } = await run(subject, {
          path: "/decoy/beacon",
          config: { decoyOrigin },
        });
        assert.equal(response.status, 502, `origin ${String(decoyOrigin)}`);
        assert.equal(response.headers.get("cache-control"), "no-store", `origin ${String(decoyOrigin)}`);
        assert.equal(response.headers.get("content-type"), "application/json", `origin ${String(decoyOrigin)}`);
        assert.equal(body, '{"error":"Bad gateway"}', `origin ${String(decoyOrigin)}`);
        assert.equal(calls.length, 0, `origin ${String(decoyOrigin)} must not hit any upstream`);
        assertNoInternalLeak(response, body);
      }
    });

    test("hardens Decoy responses: Set-Cookie removed, Cache-Control forced to no-store, bodies intact", async () => {
      const cases = [
        [200, '{"ok":true}'],
        [403, '{"error":"redeem hold"}'],
        [503, '{"error":"kill switch"}'],
      ];
      for (const [status, payload] of cases) {
        const { response, body } = await run(subject, {
          path: "/decoy/beacon",
          route: routeByOrigin({ decoy: () => decoyResponse(status, payload) }),
        });
        assert.equal(response.status, status);
        assert.equal(body, payload, `status ${status} body must pass through intact`);
        assert.equal(response.headers.get("set-cookie"), null, `status ${status}`);
        if (typeof response.headers.getSetCookie === "function") {
          assert.equal(response.headers.getSetCookie().length, 0, `status ${status}: every Set-Cookie must be removed`);
        }
        assert.equal(response.headers.get("cache-control"), "no-store", `status ${status}`);
        assert.equal(response.headers.get("content-type"), "application/json", `status ${status}`);
      }
    });

    test("keeps the application available and untouched during a Decoy outage (fetch(request) pass-through)", async () => {
      const { response, body, calls } = await run(subject, {
        path: "/api/orders?x=1",
        init: { method: "POST", body: "order", headers: { Cookie: "app-session=1", Authorization: "Bearer app-token" } },
        route: routeByOrigin({
          decoy: () => {
            throw new Error("decoy down");
          },
        }),
      });
      assert.equal(response.status, 200);
      assert.equal(body, "app:/api/orders");
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, `${PUBLIC_ORIGIN}/api/orders?x=1`, "incoming URL reused unchanged");
      assert.equal(calls[0].method, "POST");
      assert.equal(calls[0].headers.get("cookie"), "app-session=1", "application cookies stay intact");
      assert.equal(calls[0].headers.get("authorization"), "Bearer app-token");
      assert.equal(calls[0].headers.get("x-luregate-public-proxy"), null, "marker is Decoy-only");
      assert.equal(await calls[0].text(), "order");
      assert.equal(response.headers.get("cache-control"), "private", "application responses are not rewritten");
    });

    test("rewrites to appOrigin for pass-through while preserving headers, method and body", async () => {
      const { response, body, calls } = await run(subject, {
        path: "/api/orders?x=1",
        config: { appOrigin: APP_ORIGIN },
        init: { method: "PUT", body: "order", headers: { Cookie: "app-session=1", "content-length": "5" } },
        route: routeByOrigin({
          decoy: () => {
            throw new Error("decoy down");
          },
        }),
      });
      assert.equal(response.status, 200);
      assert.equal(body, "app:/api/orders");
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, `${APP_ORIGIN}/api/orders?x=1`);
      assert.equal(calls[0].method, "PUT");
      assert.equal(calls[0].redirect, "manual");
      assert.equal(calls[0].headers.get("cookie"), "app-session=1");
      assert.equal(calls[0].headers.get("content-length"), null);
      assert.equal(await calls[0].text(), "order");
    });

    test("every non-Decoy path passes through without touching the Decoy", async () => {
      for (const path of APP_PATHS) {
        const { response, body, calls } = await run(subject, { path });
        assert.equal(response.status, 200, path);
        assert.equal(body, `app:${path}`, path);
        assert.equal(calls.length, 1, path);
        assert.equal(calls[0].url, `${PUBLIC_ORIGIN}${path}`, path);
      }
    });

    test("rejects a malformed appOrigin loudly instead of silently reusing the incoming URL", async () => {
      await assert.rejects(
        run(subject, { path: "/api/orders", config: { appOrigin: "http://app.example/base" } }),
        /Luregate edge kit: the application origin must be a bare http\(s\) origin/,
      );
    });

    test("restores the runtime fetch after each invocation", async () => {
      const original = globalThis.fetch;
      await run(subject, { path: "/decoy/beacon" });
      assert.equal(globalThis.fetch, original);
    });

    test("denies private metrics variants (case, trailing slash, percent-encoding, malformed encoding, methods) with 403 + no-store", async () => {
      for (const path of METRICS_PRIVATE_PATHS) {
        for (const method of ["GET", "POST", "HEAD", "OPTIONS"]) {
          const { response, body, calls } = await run(subject, {
            path,
            init: method === "POST" ? { method, body: "{}" } : { method },
          });
          assert.equal(response.status, 403, `${method} ${path} must be 403`);
          assert.equal(response.headers.get("cache-control"), "no-store", `${method} ${path}`);
          assert.equal(response.headers.get("content-type"), "application/json", `${method} ${path}`);
          if (method !== "HEAD") {
            assert.equal(body, '{"error":"Forbidden"}', `${method} ${path}`);
          }
          assert.equal(calls.length, 0, `${method} ${path} must not call any upstream`);
        }
      }
    });

    test("forces Cache-Control: no-store and strips Set-Cookie on redirects, 204, and error responses from Decoy", async () => {
      for (const status of [301, 302, 307, 308]) {
        const { response, calls } = await run(subject, {
          path: "/decoy/beacon",
          route: routeByOrigin({
            decoy: () =>
              decoyResponse(status, "", {
                location: "https://external.example/redirect",
                "cache-control": "public, max-age=86400",
              }),
          }),
        });
        assert.equal(calls.length, 1);
        assert.equal(calls[0].redirect, "manual", `status ${status} must not be followed`);
        assert.equal(response.status, status);
        assert.equal(response.headers.get("location"), "https://external.example/redirect");
        assert.equal(response.headers.get("cache-control"), "no-store", `status ${status}`);
        assert.equal(response.headers.get("set-cookie"), null, `status ${status}`);
      }

      const empty = await run(subject, {
        path: "/decoy/beacon",
        route: routeByOrigin({
          decoy: () => {
            const headers = new Headers({ "cache-control": "public, max-age=600" });
            headers.append("set-cookie", "canary=1; Path=/");
            return new Response(null, { status: 204, headers });
          },
        }),
      });
      assert.equal(empty.response.status, 204);
      assert.equal(empty.response.headers.get("cache-control"), "no-store");
      assert.equal(empty.response.headers.get("set-cookie"), null);

      for (const status of [404, 429, 500]) {
        const { response, body } = await run(subject, {
          path: "/decoy/beacon",
          route: routeByOrigin({
            decoy: () => new Response(`{"status":${status}}`, { status, headers: { "content-type": "application/json" } }),
          }),
        });
        assert.equal(response.status, status);
        assert.equal(body, `{"status":${status}}`);
        assert.equal(response.headers.get("cache-control"), "no-store", `status ${status}`);
      }
    });

    test("upstream TypeError and secret-bearing abort failures fail closed without leaking URLs, headers, or tokens", async () => {
      const secretToken = `Bearer ${SYNTHETIC_SECRET}`;
      const typeErr = await run(subject, {
        path: "/decoy/beacon",
        route: routeByOrigin({
          decoy: () =>
            Promise.reject(
              new TypeError(
                `Request to ${DECOY_ORIGIN}/internal-secret-path failed with Authorization: ${secretToken}\n    at upstream (file:///srv/decoy.mjs:10:5)`,
              ),
            ),
        }),
      });
      assert.equal(typeErr.response.status, 502);
      assert.equal(typeErr.response.headers.get("cache-control"), "no-store");
      assert.equal(typeErr.body, '{"error":"Bad gateway"}');
      assertNoInternalLeak(typeErr.response, typeErr.body);
      assert.equal(typeErr.body.includes("Authorization"), false);
      assert.equal(typeErr.body.includes("Bearer"), false);
      assert.equal(typeErr.body.includes("internal-secret-path"), false);

      let observedSignal;
      let abortedBeforeTimeout;
      const abortErr = await run(subject, {
        path: "/decoy/beacon",
        config: { timeoutMs: 25 },
        route: routeByOrigin({
          decoy: (request) => {
            observedSignal = request.signal;
            abortedBeforeTimeout = request.signal.aborted;
            return new Promise((_, reject) => {
              request.signal.addEventListener("abort", () =>
                reject(
                  new DOMException(
                    `Timed out calling ${DECOY_ORIGIN} token=${SYNTHETIC_SECRET}\n    at timer (file:///srv/decoy.mjs:20:3)`,
                    "AbortError",
                  ),
                ),
              );
            });
          },
        }),
      });
      assert.ok(observedSignal instanceof AbortSignal);
      assert.equal(abortedBeforeTimeout, false);
      assert.equal(observedSignal.aborted, true);
      assert.equal(abortErr.response.status, 504);
      assert.equal(abortErr.response.headers.get("cache-control"), "no-store");
      assert.equal(abortErr.body, '{"error":"Gateway timeout"}');
      assertNoInternalLeak(abortErr.response, abortErr.body);
    });

    test("handles spoofed forwarding headers and strips all 9 hop-by-hop headers on Decoy and appOrigin requests", async () => {
      const hopHeaders = Object.fromEntries(HOP_BY_HOP_HEADERS.map((name) => [name, `hop-${name}`]));
      const spoofed = {
        ...hopHeaders,
        "X-Forwarded-Host": "evil.example",
        "X-Forwarded-Proto": "http",
        "X-Forwarded-For": "203.0.113.10",
        Forwarded: "host=evil.example;proto=http",
        "X-Original-URL": "/decoy/self-test",
        "X-Rewrite-URL": "/metrics",
        "X-Luregate-Public-Proxy": "0, false",
      };

      const decoyRun = await run(subject, {
        path: "/decoy/beacon",
        init: { method: "POST", body: "payload", headers: spoofed },
      });
      assert.equal(decoyRun.response.status, 200);
      assert.equal(decoyRun.calls.length, 1);
      assert.equal(new URL(decoyRun.calls[0].url).origin, DECOY_ORIGIN);
      assert.equal(decoyRun.calls[0].redirect, "manual");
      assert.equal(decoyRun.calls[0].headers.get("x-luregate-public-proxy"), "1");
      for (const name of HOP_BY_HOP_HEADERS) {
        assert.equal(decoyRun.calls[0].headers.get(name), null, `Decoy request must strip ${name}`);
      }

      const appRun = await run(subject, {
        path: "/api/orders",
        config: { appOrigin: APP_ORIGIN },
        init: { method: "POST", body: "order", headers: hopHeaders },
      });
      assert.equal(appRun.response.status, 200);
      assert.equal(appRun.calls.length, 1);
      assert.equal(new URL(appRun.calls[0].url).origin, APP_ORIGIN);
      for (const name of HOP_BY_HOP_HEADERS) {
        assert.equal(appRun.calls[0].headers.get(name), null, `appOrigin request must strip ${name}`);
      }

      const bypassAttempt = await run(subject, {
        path: "/metrics",
        init: { headers: { "X-Original-URL": "/decoy/beacon", "X-Rewrite-URL": "/api/orders" } },
      });
      assert.equal(bypassAttempt.response.status, 403);
      assert.equal(bypassAttempt.response.headers.get("cache-control"), "no-store");
      assert.equal(bypassAttempt.calls.length, 0);
    });

    test("handles oversized paths, deep dot-segment traversal, and slash-confusion URLs safely", async () => {
      const longDecoyPath = `/decoy/${"a".repeat(8192)}`;
      const longRes = await run(subject, { path: longDecoyPath });
      assert.equal(longRes.response.status, 200);
      assert.equal(longRes.calls.length, 1);
      assert.equal(new URL(longRes.calls[0].url).origin, DECOY_ORIGIN);
      assert.equal(longRes.calls[0].url, `${DECOY_ORIGIN}${longDecoyPath}`);

      const longPrivate = await run(subject, { path: `/decoy/metrics/${"a".repeat(8192)}` });
      assert.equal(longPrivate.response.status, 403);
      assert.equal(longPrivate.response.headers.get("cache-control"), "no-store");
      assert.equal(longPrivate.calls.length, 0);

      const deepTraversal = await run(subject, { path: `/decoy/${"x/../".repeat(500)}metrics` });
      assert.equal(deepTraversal.response.status, 403);
      assert.equal(deepTraversal.response.headers.get("cache-control"), "no-store");
      assert.equal(deepTraversal.calls.length, 0);

      for (const path of ["//evil.example/decoy/beacon", "///evil.example", `/decoy/%E0%A4%A${"x".repeat(2048)}`]) {
        const res = await run(subject, { path });
        if (res.calls.length > 0) {
          const forwardedOrigin = new URL(res.calls[0].url).origin;
          assert.equal(
            forwardedOrigin === DECOY_ORIGIN || forwardedOrigin === PUBLIC_ORIGIN,
            true,
            `${path} must never forward to an external origin (got ${forwardedOrigin})`,
          );
        }
      }
    });

    test("disabled Decoy config routes cleanly without calling Decoy, and Decoy 503 kill-switch stays hardened", async () => {
      for (const decoyOrigin of DISABLED_DECOY_ORIGINS) {
        const decoyReq = await run(subject, { path: "/decoy/beacon", config: { decoyOrigin } });
        assert.equal(decoyReq.response.status, 502, `disabled origin ${String(decoyOrigin)}`);
        assert.equal(decoyReq.response.headers.get("cache-control"), "no-store");
        assert.equal(decoyReq.body, '{"error":"Bad gateway"}');
        assert.equal(decoyReq.calls.length, 0);

        const metricsReq = await run(subject, { path: "/metrics", config: { decoyOrigin } });
        assert.equal(metricsReq.response.status, 403);
        assert.equal(metricsReq.response.headers.get("cache-control"), "no-store");
        assert.equal(metricsReq.calls.length, 0);

        const appReq = await run(subject, { path: "/api/orders", config: { decoyOrigin } });
        assert.equal(appReq.response.status, 200);
        assert.equal(appReq.body, "app:/api/orders");
        assert.equal(appReq.calls.length, 1);
        assert.equal(new URL(appReq.calls[0].url).origin, PUBLIC_ORIGIN);
      }

      const killSwitch = await run(subject, {
        path: "/decoy/beacon",
        route: routeByOrigin({
          decoy: () =>
            decoyResponse(503, '{"error":"kill switch active"}', {
              "retry-after": "30",
              "cache-control": "public, max-age=300",
            }),
        }),
      });
      assert.equal(killSwitch.response.status, 503);
      assert.equal(killSwitch.body, '{"error":"kill switch active"}');
      assert.equal(killSwitch.response.headers.get("retry-after"), "30");
      assert.equal(killSwitch.response.headers.get("cache-control"), "no-store");
      assert.equal(killSwitch.response.headers.get("set-cookie"), null);
    });

    test("preserves case-sensitive redeem tokens and streams Web Fetch ReadableStream bodies", async () => {
      const redeemPath = "/decoy/redeem/AbC%2F123?token=XyZ%3D1";
      const encoder = new TextEncoder();
      const bodyStream = new ReadableStream({
        start(controller) {
          controller.enqueue(encoder.encode('{"part":1,'));
          controller.enqueue(encoder.encode('"part":2}'));
          controller.close();
        },
      });
      const mock = createMockFetch(
        routeByOrigin({
          decoy: async (request) => {
            const received = await request.text();
            return new Response(received, { status: 200, headers: { "content-type": "application/json" } });
          },
        }),
      );
      const req = new Request(`${PUBLIC_ORIGIN}${redeemPath}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: bodyStream,
        duplex: "half",
      });
      const response = await withDeadline(
        subject.invoke(req, { decoyOrigin: DECOY_ORIGIN }, mock.fetchImpl),
        3000,
        subject.name,
      );
      assert.equal(response.status, 200);
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert.equal(mock.calls.length, 1);
      assert.equal(mock.calls[0].url, `${DECOY_ORIGIN}${redeemPath}`);

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let streamed = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        streamed += decoder.decode(value, { stream: true });
      }
      streamed += decoder.decode();
      assert.equal(streamed, '{"part":1,"part":2}');
    });
  });
}

describe("Vercel Edge middleware — native pass-through hook", () => {
  test("delegates non-Decoy routes to the framework hook without calling fetch, Decoy routes still proxied", async () => {
    const passthrough = (request) =>
      new Response(`native:${request.url}`, { status: 201, headers: { "x-passthrough": "1" } });
    const middleware = createLuregateEdgeMiddleware({ decoyOrigin: DECOY_ORIGIN, passthrough });
    const mock = createMockFetch(routeByOrigin());

    const appResponse = await middleware(new Request(`${PUBLIC_ORIGIN}/api/orders`, { headers: { Cookie: "app-session=1" } }));
    assert.equal(appResponse.status, 201);
    assert.equal(appResponse.headers.get("x-passthrough"), "1");
    assert.equal(await appResponse.text(), `native:${PUBLIC_ORIGIN}/api/orders`);
    assert.equal(mock.calls.length, 0);

    const decoyResponse = await withGlobalFetch(mock.fetchImpl, () =>
      middleware(new Request(`${PUBLIC_ORIGIN}/decoy/beacon`, { headers: { Cookie: "app-session=1" } })),
    );
    assert.equal(decoyResponse.status, 200);
    assert.equal(mock.calls.length, 1);
    assert.equal(mock.calls[0].url, `${DECOY_ORIGIN}/decoy/beacon`);
    assert.equal(mock.calls[0].headers.get("cookie"), null);

    const blocked = await middleware(new Request(`${PUBLIC_ORIGIN}/metrics`));
    assert.equal(blocked.status, 403);
    assert.equal(mock.calls.length, 1);
  });

  test("snapshots options at creation time and handles empty options safely", async () => {
    const options = { decoyOrigin: DECOY_ORIGIN };
    const middleware = createLuregateEdgeMiddleware(options);
    options.decoyOrigin = "https://evil.example";

    const mock = createMockFetch(routeByOrigin());
    const response = await withGlobalFetch(mock.fetchImpl, () =>
      middleware(new Request(`${PUBLIC_ORIGIN}/decoy/beacon`)),
    );
    assert.equal(response.status, 200);
    assert.equal(new URL(mock.calls[0].url).origin, DECOY_ORIGIN);

    const disabled = createLuregateEdgeMiddleware();
    const disabledMock = createMockFetch(routeByOrigin());
    const decoyRes = await withGlobalFetch(disabledMock.fetchImpl, () =>
      disabled(new Request(`${PUBLIC_ORIGIN}/decoy/beacon`)),
    );
    assert.equal(decoyRes.status, 502);
    assert.equal(decoyRes.headers.get("cache-control"), "no-store");
    assert.equal(disabledMock.calls.length, 0);

    const appRes = await withGlobalFetch(disabledMock.fetchImpl, () =>
      disabled(new Request(`${PUBLIC_ORIGIN}/api/orders`)),
    );
    assert.equal(appRes.status, 200);
    assert.equal(disabledMock.calls.length, 1);
  });
});
