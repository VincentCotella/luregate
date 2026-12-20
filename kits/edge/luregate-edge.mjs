/**
 * Luregate Edge routing core, shared by `cloudflare-worker.mjs` and `vercel-edge-middleware.mjs`.
 *
 * Web Fetch API only: no Node.js modules, no ambient environment access, no Node.js globals.
 * Each entry file translates its runtime configuration (bindings, env vars) into a plain config
 * object before calling `handleLuregateEdgeRequest`.
 *
 * Security parity with `kits/staging-docker/nginx-decoy.conf`, `kits/staging-docker/traefik-decoy.yml`
 * and `packages/decoy/src/redaction.ts`:
 * - Private control, health and metrics routes are denied with `403` (case-insensitive, trailing
 *   slash, duplicate slashes and percent-encoded variants included) and never reach any upstream.
 * - Only `/decoy/*` is forwarded to the Decoy origin, with the 8 sensitive request headers stripped,
 *   `X-Luregate-Public-Proxy: 1` set, a bounded upstream timeout, `Set-Cookie` removed and
 *   `Cache-Control: no-store` enforced on every Decoy response (including intentional 403/503).
 * - Decoy outages yield minimal `502`/`504` JSON bodies (no stack trace, no internal URL) and
 *   never affect other routes, which pass through to the business application untouched.
 * - Nothing is logged: raw paths, query strings, headers and client details are never written anywhere.
 */

/** Canonical sensitive request headers stripped identically by the Nginx, Traefik and Caddy kits. */
export const SENSITIVE_REQUEST_HEADERS = Object.freeze([
  "cookie",
  "authorization",
  "proxy-authorization",
  "x-luregate-test-secret",
  "x-api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
]);

/** Marker set on every forwarded Decoy request so the Decoy can deny private routes defensively. */
export const PUBLIC_PROXY_MARKER_HEADER = "x-luregate-public-proxy";

/** Private routes denied on public ingress, matched against the normalized pathname. */
export const PRIVATE_ROUTE_PATTERNS = Object.freeze([
  /^\/decoy\/(self-test|exercise|metrics)(\/|$)/,
  /^\/(health|inbox|metrics)(\/|$)/,
]);

export const DEFAULT_DECOY_TIMEOUT_MS = 5000;
export const MAX_DECOY_TIMEOUT_MS = 30000;

const DECOY_PREFIX = "/decoy/";

// Transport and framing headers owned by the runtime: never copied to an upstream request.
const TRANSPORT_REQUEST_HEADERS = Object.freeze([
  "host",
  "connection",
  "keep-alive",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "proxy-connection",
  "content-length",
]);

/**
 * Lowercases the pathname, decodes percent-encoding, collapses duplicate slashes and resolves
 * dot segments so `/DECOY//Self-Test/`, `/decoy/%73elf-test` and `/decoy/x/../health` are all
 * matched like `/decoy/self-test` and `/health`.
 */
export function normalizePathname(pathname) {
  let decoded = pathname;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    // Malformed percent-encoding: match on the raw pathname instead.
  }
  const segments = [];
  for (const segment of decoded.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") {
      segments.pop();
      continue;
    }
    segments.push(segment);
  }
  const collapsed = `/${segments.join("/")}`;
  const trailingSlash = decoded.endsWith("/") && collapsed !== "/";
  return `${collapsed}${trailingSlash ? "/" : ""}`.toLowerCase();
}

/** Returns true for every private control, health or metrics route (any casing or slash variant). */
export function isPrivateRoute(pathname) {
  const normalized = normalizePathname(pathname);
  return PRIVATE_ROUTE_PATTERNS.some((pattern) => pattern.test(normalized));
}

/** Parses the upstream timeout in milliseconds, clamped to [1, MAX_DECOY_TIMEOUT_MS]. */
export function resolveTimeoutMs(raw) {
  const value =
    typeof raw === "number"
      ? raw
      : typeof raw === "string" && raw.trim() !== ""
        ? Number(raw)
        : Number.NaN;
  if (!Number.isFinite(value) || value <= 0) return DEFAULT_DECOY_TIMEOUT_MS;
  return Math.min(Math.floor(value), MAX_DECOY_TIMEOUT_MS);
}

/** Accepts bare `http(s)://host[:port]` origins only: no path, query, fragment or credentials. */
function resolveOrigin(raw) {
  if (typeof raw !== "string" || raw.trim() === "") return null;
  let parsed;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (parsed.pathname !== "/" || parsed.search !== "" || parsed.hash !== "") return null;
  return parsed.origin;
}

function minimalJson(status, message) {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

export function forbiddenResponse() {
  return minimalJson(403, "Forbidden");
}

function badGatewayResponse() {
  return minimalJson(502, "Bad gateway");
}

function gatewayTimeoutResponse() {
  return minimalJson(504, "Gateway timeout");
}

function stripTransportHeaders(headers) {
  for (const name of TRANSPORT_REQUEST_HEADERS) headers.delete(name);
  return headers;
}

function sanitizedDecoyHeaders(source) {
  const headers = new Headers(source);
  for (const name of SENSITIVE_REQUEST_HEADERS) headers.delete(name);
  stripTransportHeaders(headers);
  headers.set(PUBLIC_PROXY_MARKER_HEADER, "1");
  return headers;
}

/** Builds the upstream request; the body stream is inherited and re-framed by the runtime. */
function upstreamRequest(request, target, headers, signal) {
  const init = { method: request.method, headers, redirect: "manual" };
  if (signal) init.signal = signal;
  if (request.body !== null) {
    init.body = request.body;
    init.duplex = "half";
  }
  return new Request(target, init);
}

/** Passes Decoy statuses and bodies through intact while removing cookies and caching hints. */
function hardenedDecoyResponse(upstream) {
  const headers = new Headers(upstream.headers);
  headers.delete("set-cookie");
  headers.delete("cache-control");
  headers.set("cache-control", "no-store");
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers,
  });
}

async function forwardToDecoy(request, url, config, doFetch) {
  const origin = resolveOrigin(config.decoyOrigin);
  if (origin === null) return badGatewayResponse();
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, resolveTimeoutMs(config.timeoutMs));
  try {
    const upstream = await doFetch(
      upstreamRequest(
        request,
        `${origin}${url.pathname}${url.search}`,
        sanitizedDecoyHeaders(request.headers),
        controller.signal,
      ),
    );
    return hardenedDecoyResponse(upstream);
  } catch {
    return timedOut ? gatewayTimeoutResponse() : badGatewayResponse();
  } finally {
    clearTimeout(timer);
  }
}

async function passThrough(request, url, config, doFetch) {
  if (typeof config.passthrough === "function") return config.passthrough(request);
  if (config.appOrigin === undefined || config.appOrigin === null || config.appOrigin === "") {
    return doFetch(request);
  }
  const appOrigin = resolveOrigin(config.appOrigin);
  if (appOrigin === null) {
    throw new Error(
      "Luregate edge kit: the application origin must be a bare http(s) origin without path, query, fragment or credentials",
    );
  }
  return doFetch(
    upstreamRequest(
      request,
      `${appOrigin}${url.pathname}${url.search}`,
      stripTransportHeaders(new Headers(request.headers)),
    ),
  );
}

/**
 * Routes one incoming request.
 *
 * config:
 * - decoyOrigin   `http(s)://host[:port]` of the Decoy service. Missing or invalid => `/decoy/*` fails closed with 502.
 * - appOrigin     optional `http(s)://host[:port]` of the business application. Omit to reuse the incoming URL.
 * - timeoutMs     Decoy upstream timeout in milliseconds (default 5000, max 30000).
 * - passthrough   optional `(request) => Response | Promise<Response>` for runtimes whose framework
 *                 continues the request natively (e.g. Next.js `NextResponse.next()`); when absent,
 *                 non-Decoy routes are forwarded with the runtime `fetch`.
 */
export async function handleLuregateEdgeRequest(request, config = {}) {
  const url = new URL(request.url);
  const normalizedPath = normalizePathname(url.pathname);
  if (PRIVATE_ROUTE_PATTERNS.some((pattern) => pattern.test(normalizedPath))) {
    return forbiddenResponse();
  }
  const doFetch = (input) => fetch(input);
  if (normalizedPath.startsWith(DECOY_PREFIX)) {
    return forwardToDecoy(request, url, config, doFetch);
  }
  return passThrough(request, url, config, doFetch);
}
