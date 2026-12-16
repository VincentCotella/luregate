import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildRedactedRequestLogEntry,
  createDecoyServer,
  DecoyEngine,
  isPrivateControlPath,
  isPrivateRemoteAddress,
  PUBLIC_PROXY_MARKER_HEADER,
  redactSensitiveText,
  SENSITIVE_REQUEST_HEADERS,
  SYNTHETIC_ARCHIVES,
  type BaseLureScenarioTemplate,
  type RedactedRequestLogEntry,
} from "./index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");
const STAGING_KIT_DIR = resolve(REPO_ROOT, "kits/staging-docker");

interface ParsedNginxConfig {
  denyRegex: RegExp;
  denyStatus: number;
  denyAccessLogOff: boolean;
  publicPrefix: string;
  publicAccessLogOff: boolean;
  publicProxyCacheOff: boolean;
  strippedRequestHeaders: string[];
  setRequestHeaders: Record<string, string>;
  hiddenResponseHeaders: string[];
  timeouts: Record<string, string>;
  proxyPass: string;
}

interface ParsedTraefikConfig {
  routerRule: string;
  publicPrefix: string;
  denyRegex: RegExp;
  middlewareName: string;
  strippedRequestHeaders: string[];
  setRequestHeaders: Record<string, string>;
  strippedResponseHeaders: string[];
  setResponseHeaders: Record<string, string>;
  timeouts: Record<string, string>;
  serviceUrl: string;
}

function parseNginxDecoyConfig(raw: string): ParsedNginxConfig {
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, "").trim())
    .filter(Boolean);

  const locations: Array<{ header: string; directives: string[] }> = [];
  let current: { header: string; directives: string[] } | undefined;

  for (const line of lines) {
    const locMatch = line.match(/^location\s+(.+)\s+\{$/);
    if (locMatch) {
      assert.equal(current, undefined, "Nested location blocks are not expected in nginx-decoy.conf");
      current = { header: locMatch[1]!.trim(), directives: [] };
      continue;
    }
    if (line === "}") {
      assert.ok(current, "Unexpected closing brace in nginx-decoy.conf");
      locations.push(current);
      current = undefined;
      continue;
    }
    assert.ok(current, `Directive outside location block: ${line}`);
    current.directives.push(line);
  }
  assert.equal(current, undefined, "Unclosed location block in nginx-decoy.conf");

  const denyLoc = locations.find((loc) => loc.header.startsWith("~*"));
  const publicLoc = locations.find((loc) => loc.header === "/decoy/");
  assert.ok(denyLoc, "Missing case-insensitive regex deny location for private control routes");
  assert.ok(publicLoc, "Missing public /decoy/ location block");

  const denyPattern = denyLoc.header.replace(/^~\*\s+/, "");
  const returnDirective = denyLoc.directives.find((d) => d.startsWith("return "));
  assert.ok(returnDirective, "Missing return status in deny location");
  const denyStatus = Number(returnDirective.replace(/^return\s+(\d+);$/, "$1"));

  const strippedRequestHeaders: string[] = [];
  const setRequestHeaders: Record<string, string> = {};
  const hiddenResponseHeaders: string[] = [];
  const timeouts: Record<string, string> = {};
  let proxyPass = "";

  for (const directive of publicLoc.directives) {
    const setHdr = directive.match(/^proxy_set_header\s+([A-Za-z0-9-]+)\s+(.+);$/);
    if (setHdr) {
      const name = setHdr[1]!.toLowerCase();
      const val = setHdr[2]!.trim().replace(/^"(.*)"$/, "$1");
      if (val === "") {
        strippedRequestHeaders.push(name);
      } else {
        setRequestHeaders[name] = val;
      }
      continue;
    }
    const hideHdr = directive.match(/^proxy_hide_header\s+([A-Za-z0-9-]+);$/);
    if (hideHdr) {
      hiddenResponseHeaders.push(hideHdr[1]!.toLowerCase());
      continue;
    }
    const timeout = directive.match(/^(proxy_(?:connect|send|read)_timeout)\s+([^;]+);$/);
    if (timeout) {
      timeouts[timeout[1]!] = timeout[2]!.trim();
      continue;
    }
    const pass = directive.match(/^proxy_pass\s+([^;]+);$/);
    if (pass) {
      proxyPass = pass[1]!.trim();
    }
  }

  return {
    denyRegex: new RegExp(denyPattern, "i"),
    denyStatus,
    denyAccessLogOff: denyLoc.directives.includes("access_log off;"),
    publicPrefix: "/decoy/",
    publicAccessLogOff: publicLoc.directives.includes("access_log off;"),
    publicProxyCacheOff: publicLoc.directives.includes("proxy_cache off;"),
    strippedRequestHeaders: strippedRequestHeaders.sort(),
    setRequestHeaders,
    hiddenResponseHeaders: hiddenResponseHeaders.sort(),
    timeouts,
    proxyPass,
  };
}

function parseTraefikDecoyConfig(raw: string): ParsedTraefikConfig {
  const ruleMatch = raw.match(/^\s*rule:\s*"(.+)"\s*$/m);
  assert.ok(ruleMatch, "Missing router rule in traefik-decoy.yml");
  const routerRule = ruleMatch[1]!;

  const prefixMatch = routerRule.match(/PathPrefix\(`([^`]+)`\)/);
  assert.ok(prefixMatch, "Missing PathPrefix in Traefik router rule");

  const denyMatch = routerRule.match(/!\s*PathRegexp\(`([^`]+)`\)/);
  assert.ok(denyMatch, "Missing !PathRegexp exclusion for private control routes in Traefik rule");
  const rawRegex = denyMatch[1]!;
  const isCaseInsensitive = rawRegex.startsWith("(?i)");
  const denyRegex = new RegExp(isCaseInsensitive ? rawRegex.slice(4) : rawRegex, isCaseInsensitive ? "i" : "");

  const mwMatch = raw.match(/middlewares:\s*\n\s*-\s*([a-z0-9-]+)/);
  assert.ok(mwMatch, "Missing router middleware reference in traefik-decoy.yml");
  const middlewareName = mwMatch[1]!;

  const extractYamlMap = (sectionName: string): Record<string, string> => {
    const lines = raw.split(/\r?\n/);
    const startIdx = lines.findIndex((l) => l.trim() === `${sectionName}:`);
    if (startIdx === -1) return {};
    const baseIndent = lines[startIdx]!.search(/\S/);
    const map: Record<string, string> = {};
    for (let i = startIdx + 1; i < lines.length; i++) {
      const line = lines[i]!;
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const indent = line.search(/\S/);
      if (indent <= baseIndent) break;
      const kv = trimmed.match(/^([A-Za-z0-9-]+):\s*(.*)$/);
      if (kv) {
        map[kv[1]!] = kv[2]!.trim().replace(/^"(.*)"$/, "$1");
      }
    }
    return map;
  };

  const reqHeaders = extractYamlMap("customRequestHeaders");
  const resHeaders = extractYamlMap("customResponseHeaders");
  const timeouts = extractYamlMap("forwardingTimeouts");

  const strippedRequestHeaders: string[] = [];
  const setRequestHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(reqHeaders)) {
    if (v === "") strippedRequestHeaders.push(k.toLowerCase());
    else setRequestHeaders[k.toLowerCase()] = v;
  }

  const strippedResponseHeaders: string[] = [];
  const setResponseHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(resHeaders)) {
    if (v === "") strippedResponseHeaders.push(k.toLowerCase());
    else setResponseHeaders[k.toLowerCase()] = v;
  }

  const urlMatch = raw.match(/^\s*-\s*url:\s*"([^"]+)"\s*$/m);
  assert.ok(urlMatch, "Missing service backend URL in traefik-decoy.yml");

  return {
    routerRule,
    publicPrefix: prefixMatch[1]!,
    denyRegex,
    middlewareName,
    strippedRequestHeaders: strippedRequestHeaders.sort(),
    setRequestHeaders,
    strippedResponseHeaders: strippedResponseHeaders.sort(),
    setResponseHeaders,
    timeouts,
    serviceUrl: urlMatch[1]!,
  };
}

/**
 * Local HTTP reverse-proxy simulator driven directly by the parsed Nginx or Traefik config.
 * Used to verify live header stripping, private control route blocking, and public route forwarding
 * without requiring external services or proxy binaries.
 */
function createConfigDrivenProxyServer(
  mode: "nginx" | "traefik",
  config: ParsedNginxConfig | ParsedTraefikConfig,
  upstreamBaseUrl: string,
): Server {
  return createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const rawUrl = req.url ?? "/";
    const parsedUrl = new URL(rawUrl, "http://127.0.0.1");
    const pathname = parsedUrl.pathname;

    if (mode === "nginx") {
      const cfg = config as ParsedNginxConfig;
      if (cfg.denyRegex.test(pathname)) {
        res.writeHead(cfg.denyStatus, { "content-type": "text/plain; charset=utf-8" });
        res.end("Forbidden");
        return;
      }
      if (!pathname.startsWith(cfg.publicPrefix)) {
        res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
        res.end("Not routed to Decoy");
        return;
      }
    } else {
      const cfg = config as ParsedTraefikConfig;
      const matchesPublic = pathname.startsWith(cfg.publicPrefix) && !cfg.denyRegex.test(pathname);
      if (!matchesPublic) {
        res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
        res.end("Not routed to Decoy");
        return;
      }
    }

    const forwardHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (typeof v === "string") forwardHeaders[k.toLowerCase()] = v;
      else if (Array.isArray(v)) forwardHeaders[k.toLowerCase()] = v.join(", ");
    }

    const stripped = config.strippedRequestHeaders;
    for (const h of stripped) {
      delete forwardHeaders[h];
    }
    for (const [h, v] of Object.entries(config.setRequestHeaders)) {
      if (h === "host" && v === "$host") {
        forwardHeaders.host = req.headers.host ?? "staging.example.test";
      } else {
        forwardHeaders[h] = v;
      }
    }

    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined;

    const method = (req.method ?? "GET").toUpperCase();
    const upstreamRes = await fetch(`${upstreamBaseUrl}${rawUrl}`, {
      method,
      headers: forwardHeaders,
      body: method === "GET" || method === "HEAD" ? undefined : body,
    });

    const responseHeaders: Record<string, string> = {};
    upstreamRes.headers.forEach((val, key) => {
      responseHeaders[key.toLowerCase()] = val;
    });

    if (mode === "nginx") {
      const cfg = config as ParsedNginxConfig;
      for (const h of cfg.hiddenResponseHeaders) {
        delete responseHeaders[h];
      }
    } else {
      const cfg = config as ParsedTraefikConfig;
      for (const h of cfg.strippedResponseHeaders) {
        delete responseHeaders[h];
      }
      for (const [h, v] of Object.entries(cfg.setResponseHeaders)) {
        responseHeaders[h] = v;
      }
    }

    const resBuf = Buffer.from(await upstreamRes.arrayBuffer());
    res.writeHead(upstreamRes.status, responseHeaders);
    res.end(resBuf);
  });
}

async function listenLocal(server: Server): Promise<{ url: string; close: () => Promise<void> }> {
  await new Promise<void>((resolvePromise) => server.listen(0, "127.0.0.1", () => resolvePromise()));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolvePromise) => server.close(() => resolvePromise())),
  };
}

test("Nginx and Traefik configs enforce exact header-stripping, timeout, control-route, and log-redaction parity", () => {
  const nginxRaw = readFileSync(resolve(STAGING_KIT_DIR, "nginx-decoy.conf"), "utf8");
  const traefikRaw = readFileSync(resolve(STAGING_KIT_DIR, "traefik-decoy.yml"), "utf8");
  const composeRaw = readFileSync(resolve(STAGING_KIT_DIR, "docker-compose.yml"), "utf8");

  const nginx = parseNginxDecoyConfig(nginxRaw);
  const traefik = parseTraefikDecoyConfig(traefikRaw);

  const expectedSensitiveHeaders = [...SENSITIVE_REQUEST_HEADERS].sort();

  // Exact parity on stripped sensitive request headers
  assert.deepEqual(nginx.strippedRequestHeaders, expectedSensitiveHeaders);
  assert.deepEqual(traefik.strippedRequestHeaders, expectedSensitiveHeaders);
  assert.deepEqual(nginx.strippedRequestHeaders, traefik.strippedRequestHeaders);

  // Exact parity on public proxy marker header
  assert.equal(nginx.setRequestHeaders[PUBLIC_PROXY_MARKER_HEADER], "1");
  assert.equal(traefik.setRequestHeaders[PUBLIC_PROXY_MARKER_HEADER], "1");

  // Response hardening parity (Set-Cookie stripped, caching disabled)
  assert.deepEqual(nginx.hiddenResponseHeaders, ["set-cookie"]);
  assert.deepEqual(traefik.strippedResponseHeaders, ["set-cookie"]);
  assert.equal(nginx.publicProxyCacheOff, true);
  assert.equal(traefik.setResponseHeaders["cache-control"], "no-store");

  // Bounded upstream timeout parity (5s)
  assert.equal(nginx.timeouts.proxy_connect_timeout, "5s");
  assert.equal(nginx.timeouts.proxy_send_timeout, "5s");
  assert.equal(nginx.timeouts.proxy_read_timeout, "5s");
  assert.equal(traefik.timeouts.dialTimeout, "5s");
  assert.equal(traefik.timeouts.responseHeaderTimeout, "5s");

  // Control route exclusion parity across exact, trailing slash, subpath, and case variants
  assert.equal(nginx.denyStatus, 403);
  assert.equal(nginx.publicPrefix, "/decoy/");
  assert.equal(traefik.publicPrefix, "/decoy/");

  const mustDeny = [
    "/decoy/self-test",
    "/decoy/self-test/",
    "/decoy/self-test/extra",
    "/decoy/SELF-TEST",
    "/decoy/exercise",
    "/decoy/exercise/",
    "/decoy/EXERCISE/check",
  ];
  for (const path of mustDeny) {
    assert.equal(nginx.denyRegex.test(path), true, `Nginx must deny ${path}`);
    assert.equal(traefik.denyRegex.test(path), true, `Traefik must deny ${path}`);
  }

  const mustAllow = [
    "/decoy/export-archive",
    "/decoy/export-archive/request",
    "/decoy/export-archive/redeem",
  ];
  for (const path of mustAllow) {
    assert.equal(nginx.denyRegex.test(path), false, `Nginx must allow ${path}`);
    assert.equal(traefik.denyRegex.test(path), false, `Traefik must allow ${path}`);
  }

  // Log confidentiality safeguards
  assert.equal(nginx.denyAccessLogOff, true);
  assert.equal(nginx.publicAccessLogOff, true);
  assert.match(nginxRaw, /log_format\s+luregate_redacted/);
  assert.match(traefikRaw, /defaultMode:\s*drop/);
  assert.match(traefikRaw, /headers:\s*\n\s*#\s*defaultMode:\s*drop/);

  // Compose service stays bound to loopback and disables local inbox by default
  assert.match(composeRaw, /"127\.0\.0\.1:4040:4040"/);
  assert.match(composeRaw, /LUREGATE_LOCAL_INBOX:\s*"\$\{LUREGATE_LOCAL_INBOX:-false\}"/);
});

test("Nginx and Traefik proxy pipelines produce identical sanitized headers and response hardening on live HTTP traffic", async () => {
  const nginx = parseNginxDecoyConfig(readFileSync(resolve(STAGING_KIT_DIR, "nginx-decoy.conf"), "utf8"));
  const traefik = parseTraefikDecoyConfig(readFileSync(resolve(STAGING_KIT_DIR, "traefik-decoy.yml"), "utf8"));

  const seenHeaders: Array<Record<string, string | string[] | undefined>> = [];
  const echoUpstream = createServer((req, res) => {
    seenHeaders.push({ ...req.headers });
    res.writeHead(200, {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "set-cookie": "synthetic_should_be_stripped=1; HttpOnly",
    });
    res.end(JSON.stringify({ ok: true }));
  });

  const upstream = await listenLocal(echoUpstream);
  const nginxProxy = await listenLocal(createConfigDrivenProxyServer("nginx", nginx, upstream.url));
  const traefikProxy = await listenLocal(createConfigDrivenProxyServer("traefik", traefik, upstream.url));

  const fictionalSensitiveHeaders: Record<string, string> = {
    Cookie: "session=fake-app-session-cookie-123; theme=dark",
    Authorization: "Bearer fake-app-jwt-token-456",
    "Proxy-Authorization": "Basic ZmFrZTpwcm94eS1jcmVkcw==",
    "X-Luregate-Test-Secret": "fake-ci-secret-998877",
    "X-Api-Key": "fake-api-key-789",
    "X-Auth-Token": "fake-auth-token-012",
    "X-CSRF-Token": "fake-csrf-token-345",
    "X-XSRF-Token": "fake-xsrf-token-678",
    // Attempt to spoof the public proxy marker to bypass defense-in-depth
    "X-Luregate-Public-Proxy": "0",
    // Harmless headers that public decoy routes rely on
    Accept: "application/json",
    "Content-Type": "application/json",
  };

  try {
    for (const proxyUrl of [nginxProxy.url, traefikProxy.url]) {
      const res = await fetch(`${proxyUrl}/decoy/export-archive`, {
        method: "GET",
        headers: fictionalSensitiveHeaders,
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("set-cookie"), null, "Set-Cookie must be stripped on response");
      assert.equal(res.headers.get("cache-control"), "no-store");
    }

    assert.equal(seenHeaders.length, 2);
    const [nginxSeen, traefikSeen] = seenHeaders as [
      Record<string, string | string[] | undefined>,
      Record<string, string | string[] | undefined>,
    ];

    for (const [label, headers] of [
      ["nginx", nginxSeen],
      ["traefik", traefikSeen],
    ] as const) {
      for (const sensitive of SENSITIVE_REQUEST_HEADERS) {
        assert.equal(headers[sensitive], undefined, `${label} failed to strip ${sensitive}`);
      }
      assert.equal(headers[PUBLIC_PROXY_MARKER_HEADER], "1", `${label} must force public proxy marker to 1`);
      assert.equal(headers.accept, "application/json", `${label} must preserve Accept header`);
      assert.equal(headers["content-type"], "application/json", `${label} must preserve Content-Type header`);
    }
  } finally {
    await Promise.all([nginxProxy.close(), traefikProxy.close(), upstream.close()]);
  }
});

test("private control routes are authorized locally, refused on public proxies and defense-in-depth ingress, while public decoy routes keep working", async () => {
  const nginx = parseNginxDecoyConfig(readFileSync(resolve(STAGING_KIT_DIR, "nginx-decoy.conf"), "utf8"));
  const traefik = parseTraefikDecoyConfig(readFileSync(resolve(STAGING_KIT_DIR, "traefik-decoy.yml"), "utf8"));

  const fakeTestSecret = "fake-ci-secret-998877";
  const engine = new DecoyEngine({
    enabled: true,
    environment: "staging",
    releaseVersion: "0.1.0-test",
    testSecret: fakeTestSecret,
    enableLocalInbox: true,
  });

  // Mount a declarative scenario to verify public proxy header blocks test-channel escalation there too
  const scenario: BaseLureScenarioTemplate<"http-service-emulator"> = {
    schemaVersion: "0.2.0",
    id: "proxy-defense-in-depth-check",
    title: "Proxy Defense-in-Depth Check",
    description: "Verifies public proxy requests cannot hijack test-channel isolation.",
    pack: "infra-light",
    engine: "http-service-emulator",
    stacks: ["infra"],
    targets: ["bot"],
    config: {
      serviceKind: "vault",
      basePath: "/decoy/internal-probe-test",
      bannerPayload: { initialized: true },
      silentPaths: ["/status"],
      trapRules: [{ method: "POST", pathPrefix: "/trap", signal: "trap_called", denyStatus: 403 }],
    },
  };
  engine.setActiveScenarios([scenario]);

  const decoy = await listenLocal(createDecoyServer(engine));
  const nginxProxy = await listenLocal(createConfigDrivenProxyServer("nginx", nginx, decoy.url));
  const traefikProxy = await listenLocal(createConfigDrivenProxyServer("traefik", traefik, decoy.url));

  try {
    // 1. Public proxies MUST refuse all private control routes even with valid X-Luregate-Test-Secret
    for (const [name, proxyUrl, expectedControlStatus] of [
      ["nginx", nginxProxy.url, 403],
      ["traefik", traefikProxy.url, 404],
    ] as const) {
      for (const controlPath of [
        "/decoy/self-test",
        "/decoy/self-test/",
        "/decoy/SELF-TEST",
        "/decoy/exercise",
        "/decoy/exercise/",
        "/decoy/EXERCISE",
      ]) {
        const res = await fetch(`${proxyUrl}${controlPath}`, {
          method: "POST",
          headers: { "x-luregate-test-secret": fakeTestSecret },
        });
        assert.equal(res.status, expectedControlStatus, `${name} must block ${controlPath}`);
      }

      const healthPublic = await fetch(`${proxyUrl}/health`);
      assert.equal(healthPublic.status, 404, `${name} must not route /health to Decoy`);

      const inboxPublic = await fetch(`${proxyUrl}/inbox`, { headers: { accept: "application/json" } });
      assert.equal(inboxPublic.status, 404, `${name} must not route /inbox to Decoy`);
    }
    assert.equal(engine.getStats().testAlertsEmitted, 0);
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    // 2. Defense-in-depth directly on Decoy: X-Luregate-Public-Proxy header blocks private routes even if proxy path rules fail
    for (const [method, path] of [
      ["GET", "/health"],
      ["GET", "/inbox"],
      ["POST", "/decoy/self-test"],
      ["POST", "/decoy/self-test/"],
      ["POST", "/decoy/exercise"],
      ["POST", "/decoy/exercise/"],
    ] as const) {
      const res = await fetch(`${decoy.url}${path}`, {
        method,
        headers: {
          "x-luregate-public-proxy": "1",
          "x-luregate-test-secret": fakeTestSecret,
        },
      });
      assert.equal(res.status, 403, `Decoy must refuse ${method} ${path} when marked as public proxy ingress`);
    }
    assert.equal(engine.getStats().testAlertsEmitted, 0);
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    // Defense-in-depth on declarative scenario: valid test secret cannot suppress operational alert via public proxy
    const scenarioTrap = await fetch(`${decoy.url}/decoy/internal-probe-test/trap`, {
      method: "POST",
      headers: {
        "x-luregate-public-proxy": "1",
        "x-luregate-test-secret": fakeTestSecret,
      },
    });
    assert.equal(scenarioTrap.status, 403);
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
    assert.equal(engine.getStats().testAlertsEmitted, 0);

    // 3. Direct private loopback access to Decoy control routes works as intended
    const privateHealth = await fetch(`${decoy.url}/health`);
    assert.equal(privateHealth.status, 200);
    const healthJson = (await privateHealth.json()) as { service: string; enabled: boolean };
    assert.equal(healthJson.service, "luregate-decoy");
    assert.equal(healthJson.enabled, true);

    const privateInboxJson = await fetch(`${decoy.url}/inbox`, { headers: { accept: "application/json" } });
    assert.equal(privateInboxJson.status, 200);
    const privateInboxHtml = await fetch(`${decoy.url}/inbox`, { headers: { accept: "text/html" } });
    assert.equal(privateInboxHtml.status, 200);

    // Missing / invalid secret rejected with 401 on private access
    assert.equal((await fetch(`${decoy.url}/decoy/self-test`, { method: "POST" })).status, 401);
    assert.equal(
      (await fetch(`${decoy.url}/decoy/self-test`, {
        method: "POST",
        headers: { "x-luregate-test-secret": "wrong-secret" },
      })).status,
      401,
    );
    assert.equal((await fetch(`${decoy.url}/decoy/exercise`, { method: "POST" })).status, 401);

    // Valid secret authorized on private access
    const selfTestRes = await fetch(`${decoy.url}/decoy/self-test`, {
      method: "POST",
      headers: { "x-luregate-test-secret": fakeTestSecret },
    });
    assert.equal(selfTestRes.status, 200);
    const selfTestJson = (await selfTestRes.json()) as { ok: boolean; testChannelAlertEmitted: boolean };
    assert.equal(selfTestJson.ok, true);
    assert.equal(selfTestJson.testChannelAlertEmitted, true);
    assert.equal(engine.getStats().testAlertsEmitted, 1);

    const exerciseRes = await fetch(`${decoy.url}/decoy/exercise`, {
      method: "POST",
      headers: { "x-luregate-test-secret": fakeTestSecret },
    });
    assert.equal(exerciseRes.status, 200);
    const exerciseJson = (await exerciseRes.json()) as { ok: boolean; status: string };
    assert.equal(exerciseJson.ok, true);
    assert.equal(exerciseJson.status, "exercise");
    assert.equal(engine.getStats().operationalAlertsEmitted, 2);

    // 4. Intended public decoy routes continue working end-to-end through BOTH Nginx and Traefik
    const baseOpAlerts = engine.getStats().operationalAlertsEmitted;
    let expectedOpAlerts = baseOpAlerts;

    for (const [name, proxyUrl] of [
      ["nginx", nginxProxy.url],
      ["traefik", traefikProxy.url],
    ] as const) {
      const publicHeaders = {
        Cookie: "session=fake-visitor-cookie",
        Authorization: "Bearer fake-visitor-jwt",
        "X-Luregate-Test-Secret": fakeTestSecret,
        "X-Api-Key": "fake-visitor-api-key",
        Accept: "application/json",
        "Content-Type": "application/json",
      };

      const noticeJson = await fetch(`${proxyUrl}/decoy/export-archive`, {
        headers: publicHeaders,
      });
      assert.equal(noticeJson.status, 200, `${name}: GET /decoy/export-archive JSON must succeed`);

      const noticeHtml = await fetch(`${proxyUrl}/decoy/export-archive`, {
        headers: { ...publicHeaders, Accept: "text/html" },
      });
      assert.equal(noticeHtml.status, 200, `${name}: GET /decoy/export-archive HTML must succeed`);
      assert.match(await noticeHtml.text(), /Archived Export/);

      const reqRes = await fetch(`${proxyUrl}/decoy/export-archive/request`, {
        method: "POST",
        headers: publicHeaders,
        body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0]!.id }),
      });
      assert.equal(reqRes.status, 200, `${name}: POST /decoy/export-archive/request must succeed`);
      const { receiptToken } = (await reqRes.json()) as { receiptToken: string };
      assert.ok(receiptToken.startsWith("lgt_"));

      const redeemRes = await fetch(`${proxyUrl}/decoy/export-archive/redeem`, {
        method: "POST",
        headers: publicHeaders,
        body: JSON.stringify({ receiptToken }),
      });
      assert.equal(redeemRes.status, 403, `${name}: POST /decoy/export-archive/redeem must return 403 hold`);
      expectedOpAlerts += 1;
      assert.equal(
        engine.getStats().operationalAlertsEmitted,
        expectedOpAlerts,
        `${name}: public redeem must emit operational alert`,
      );
      assert.equal(engine.getStats().testAlertsEmitted, 1, `${name}: public redeem must not use test channel`);

      // Replay is deduplicated
      const replayRes = await fetch(`${proxyUrl}/decoy/export-archive/redeem`, {
        method: "POST",
        headers: publicHeaders,
        body: JSON.stringify({ receiptToken }),
      });
      assert.equal(replayRes.status, 403);
      assert.equal(engine.getStats().operationalAlertsEmitted, expectedOpAlerts);
    }
  } finally {
    await Promise.all([nginxProxy.close(), traefikProxy.close(), decoy.close()]);
  }
});

test("Decoy logs, alerts, webhook delivery logs, inbox, and error responses never leak secrets, tokens, or raw IPs", async () => {
  const fakeTestSecret = "fake-ci-secret-redact-998877";
  const fakeOpWebhookSecret = "FAKE_SLACK_SECRET_TOKEN_112233";
  const fakeTestWebhookSecret = "FAKE_DISCORD_SECRET_TOKEN_445566";
  const fakeOpWebhookUrl = `https://hooks.slack.com/services/T00000000/B00000000/${fakeOpWebhookSecret}`;
  const fakeTestWebhookUrl = `https://discord.com/api/webhooks/999888777/${fakeTestWebhookSecret}`;
  const fakeTransportBearer = "fake-transport-bearer-secret-000111";
  const fakeQuerySecret = "fake-query-token-secret-222333";
  const fakeHeaderCookie = "fake-session-cookie-secret-444555";
  const fakeHeaderJwt = "fake-header-jwt-secret-666777";
  const fakeHeaderApiKey = "fake-header-apikey-secret-888999";
  const fakeMalformedBodySecret = "fake-malformed-body-secret-121314";
  const fakePathToken = "lgt_fake_path_token_151617181920";

  const capturedLogs: RedactedRequestLogEntry[] = [];

  const engine = new DecoyEngine(
    {
      enabled: true,
      environment: "staging",
      releaseVersion: "0.1.0",
      testSecret: fakeTestSecret,
      operationalWebhookUrl: fakeOpWebhookUrl,
      testWebhookUrl: fakeTestWebhookUrl,
      enableLocalInbox: true,
    },
    {
      transport: {
        async send(url) {
          // Simulate a verbose upstream transport error that leaks the full webhook URL, Bearer token, and IP
          return {
            ok: false,
            statusCode: 502,
            error: `Upstream connect to ${url}?key=${fakeQuerySecret} from 203.0.113.42 failed (Authorization: Bearer ${fakeTransportBearer})`,
          };
        },
      },
    },
  );

  const decoy = await listenLocal(
    createDecoyServer(engine, {
      onLog: (entry) => capturedLogs.push(entry),
    }),
  );

  try {
    // Request with secrets in headers and query string
    await fetch(`${decoy.url}/decoy/export-archive?token=${fakeQuerySecret}&api_key=${fakeHeaderApiKey}`, {
      headers: {
        Cookie: `session=${fakeHeaderCookie}`,
        Authorization: `Bearer ${fakeHeaderJwt}`,
        "X-Api-Key": fakeHeaderApiKey,
        "X-Luregate-Test-Secret": fakeTestSecret,
      },
    });

    // Request with opaque token embedded in a path segment
    await fetch(`${decoy.url}/decoy/${fakePathToken}`);

    // Malformed JSON containing a secret -> 400 response must not echo the body
    const badJsonRes = await fetch(`${decoy.url}/decoy/export-archive/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: `{"archiveId":"${fakeMalformedBodySecret}`,
    });
    assert.equal(badJsonRes.status, 400);
    const badJsonText = await badJsonRes.text();
    assert.equal(badJsonText.includes(fakeMalformedBodySecret), false);

    // Valid private self-test (triggers failing test webhook transport)
    const selfTestRes = await fetch(`${decoy.url}/decoy/self-test`, {
      method: "POST",
      headers: { "x-luregate-test-secret": fakeTestSecret },
    });
    assert.equal(selfTestRes.status, 200);
    const selfTestText = await selfTestRes.text();

    // Valid operational flow (issues receiptToken + triggers failing operational webhook transport)
    const reqRes = await fetch(`${decoy.url}/decoy/export-archive/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0]!.id }),
    });
    const { receiptToken } = (await reqRes.json()) as { receiptToken: string };

    const redeemRes = await fetch(`${decoy.url}/decoy/export-archive/redeem`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        Cookie: `session=${fakeHeaderCookie}`,
        Authorization: `Bearer ${fakeHeaderJwt}`,
      },
      body: JSON.stringify({ receiptToken }),
    });
    assert.equal(redeemRes.status, 403);
    const redeemText = await redeemRes.text();

    // Private inbox JSON & HTML outputs
    const inboxJsonText = await (
      await fetch(`${decoy.url}/inbox`, { headers: { accept: "application/json" } })
    ).text();
    const inboxHtmlText = await (
      await fetch(`${decoy.url}/inbox`, { headers: { accept: "text/html" } })
    ).text();

    assert.ok(capturedLogs.length >= 6, "Expected structured redacted request logs to be captured");
    assert.ok(engine.getDeliveryLog().length >= 2, "Expected failing webhook deliveries to be recorded");

    const combinedSerializedOutputs = [
      JSON.stringify(capturedLogs),
      JSON.stringify(engine.getDeliveryLog()),
      JSON.stringify(engine.getOperationalInbox()),
      JSON.stringify(engine.getTestInbox()),
      selfTestText,
      redeemText,
      badJsonText,
      inboxJsonText,
      inboxHtmlText,
    ].join("\n");

    const forbiddenValues = [
      fakeTestSecret,
      fakeOpWebhookSecret,
      fakeTestWebhookSecret,
      fakeTransportBearer,
      fakeQuerySecret,
      fakeHeaderCookie,
      fakeHeaderJwt,
      fakeHeaderApiKey,
      fakeMalformedBodySecret,
      fakePathToken,
      receiptToken,
      "203.0.113.42",
      "127.0.0.1",
    ];

    for (const secret of forbiddenValues) {
      assert.equal(
        combinedSerializedOutputs.includes(secret),
        false,
        `Sensitive value leaked in logs or persisted outputs: ${secret}`,
      );
    }

    // Verify request logs preserve operational utility (method, normalized path, status) without query strings
    const archiveLog = capturedLogs.find((entry) => entry.path === "/decoy/export-archive");
    assert.ok(archiveLog, "Expected redacted request log entry for /decoy/export-archive");
    assert.equal(archiveLog.method, "GET");
    assert.equal(archiveLog.statusCode, 200);

    const pathTokenLog = capturedLogs.find((entry) => entry.path === "/decoy/[REDACTED]");
    assert.ok(pathTokenLog, "Expected token in path segment to be redacted in request log");
  } finally {
    await decoy.close();
  }
});

test("redaction helpers and network classifiers handle edge cases accurately", () => {
  assert.equal(isPrivateControlPath("/health"), true);
  assert.equal(isPrivateControlPath("/health/live"), true);
  assert.equal(isPrivateControlPath("/inbox"), true);
  assert.equal(isPrivateControlPath("/decoy/self-test"), true);
  assert.equal(isPrivateControlPath("/decoy/SELF-TEST/"), true);
  assert.equal(isPrivateControlPath("/decoy/exercise"), true);
  assert.equal(isPrivateControlPath("/decoy/export-archive"), false);
  assert.equal(isPrivateControlPath("/decoy/self-test-docs"), false);

  assert.equal(isPrivateRemoteAddress("127.0.0.1"), true);
  assert.equal(isPrivateRemoteAddress("::1"), true);
  assert.equal(isPrivateRemoteAddress("::ffff:127.0.0.1"), true);
  assert.equal(isPrivateRemoteAddress("10.0.4.12"), true);
  assert.equal(isPrivateRemoteAddress("172.18.0.2"), true);
  assert.equal(isPrivateRemoteAddress("192.168.1.50"), true);
  assert.equal(isPrivateRemoteAddress("fd00::1"), true);
  assert.equal(isPrivateRemoteAddress("203.0.113.10"), false);
  assert.equal(isPrivateRemoteAddress("172.32.0.1"), false);
  assert.equal(isPrivateRemoteAddress("2001:db8::1"), false);
  assert.equal(isPrivateRemoteAddress(undefined), false);

  const redacted = redactSensitiveText(
    "v0.1.0 failed calling https://user:pw@hooks.slack.com/services/T1/B2/SECRET?token=abc from 198.51.100.7 with Cookie: sid=xyz and sb_secret_lgt_abcdef123456",
  );
  assert.ok(redacted.includes("v0.1.0"), "Semver must not be mangled by IPv4 redaction");
  assert.equal(redacted.includes("user:pw"), false);
  assert.equal(redacted.includes("SECRET"), false);
  assert.equal(redacted.includes("token=abc"), false);
  assert.equal(redacted.includes("198.51.100.7"), false);
  assert.equal(redacted.includes("sid=xyz"), false);
  assert.equal(redacted.includes("sb_secret_lgt_abcdef123456"), false);

  for (const url of ["/decoy/custom/opaque-value", "/users/opaque-value"]) {
    const entry = buildRedactedRequestLogEntry({ method: "GET", url, statusCode: 404, durationMs: 1 });
    assert.ok(!entry.path.includes("opaque-value"));
  }

  const logEntry = buildRedactedRequestLogEntry({
    timestamp: "2026-12-16T21:00:00.000Z",
    method: "post",
    url: "/decoy/export-archive/redeem?receiptToken=lgt_secret1234567890",
    statusCode: 403,
    durationMs: 4.2,
  });
  assert.deepEqual(logEntry, {
    timestamp: "2026-12-16T21:00:00.000Z",
    method: "POST",
    path: "/decoy/export-archive/redeem",
    statusCode: 403,
    durationMs: 4,
  });
});
