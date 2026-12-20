import type { IncomingHttpHeaders } from "node:http";

/**
 * Canonical sensitive request headers stripped identically by Nginx and Traefik
 * before forwarding public `/decoy/` requests to `@luregate/decoy`.
 */
export const SENSITIVE_REQUEST_HEADERS = [
  "cookie",
  "authorization",
  "proxy-authorization",
  "x-luregate-test-secret",
  "x-api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
] as const;

/**
 * Header set by public reverse-proxy configs (`nginx-decoy.conf`, `traefik-decoy.yml`)
 * so `@luregate/decoy` can enforce defense-in-depth denial of private control routes.
 */
export const PUBLIC_PROXY_MARKER_HEADER = "x-luregate-public-proxy";

/**
 * Private control/health routes that must never be reachable from public ingress.
 */
export const PRIVATE_CONTROL_PATH_PREFIXES = [
  "/health",
  "/inbox",
  "/metrics",
  "/decoy/metrics",
  "/decoy/self-test",
  "/decoy/exercise",
] as const;

export interface RedactedRequestLogEntry {
  timestamp: string;
  method: string;
  path: string;
  statusCode: number;
  durationMs: number;
}

export function isPublicProxyRequest(headers: IncomingHttpHeaders): boolean {
  const raw = headers[PUBLIC_PROXY_MARKER_HEADER];
  if (Array.isArray(raw)) {
    return raw.some((v) => v.trim().length > 0);
  }
  return typeof raw === "string" && raw.trim().length > 0;
}

export function isPrivateControlPath(pathname: string): boolean {
  const normalized = pathname.toLowerCase().replace(/\/{2,}/g, "/");
  return PRIVATE_CONTROL_PATH_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`),
  );
}

/**
 * Checks whether a socket remote address belongs to loopback or a private network
 * (RFC 1918, IPv6 loopback, ULA, or link-local).
 */
export function isPrivateRemoteAddress(remoteAddress?: string): boolean {
  if (!remoteAddress) return false;
  const normalized = remoteAddress.trim().toLowerCase();
  const ipv4 = normalized.startsWith("::ffff:") ? normalized.slice(7) : normalized;

  if (ipv4 === "::1") return true;
  if (ipv4.startsWith("fc") || ipv4.startsWith("fd") || ipv4.startsWith("fe80:")) {
    return true;
  }

  const parts = ipv4.split(".");
  if (parts.length !== 4) return false;
  const octets = parts.map((p) => Number(p));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;

  const [a, b] = octets as [number, number, number, number];
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC 1918
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local
  return false;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function redactUrlMatch(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const hasSecretWebhookPath =
      /\/services\/[^/]+/i.test(parsed.pathname) ||
      /\/api\/webhooks\/[^/]+/i.test(parsed.pathname);
    const safePath = hasSecretWebhookPath
      ? parsed.pathname
          .replace(/(\/services\/).+$/i, "$1[REDACTED]")
          .replace(/(\/api\/webhooks\/).+$/i, "$1[REDACTED]")
      : parsed.pathname;
    const safeQuery = parsed.search ? "?[REDACTED]" : "";
    const hostPart = parsed.username || parsed.password ? `[REDACTED]@${parsed.host}` : parsed.host;
    return `${parsed.protocol}//${hostPart}${safePath}${safeQuery}`;
  } catch {
    return "[REDACTED_URL]";
  }
}

/**
 * Redacts credentials, tokens, webhook secret paths, query strings, sensitive
 * key/value pairs, and raw IPv4 addresses from log or error strings.
 */
export function redactSensitiveText(
  input: string,
  extraSecrets: readonly (string | undefined)[] = [],
): string {
  let out = input;

  // Redact full URLs first (userinfo, Slack/Discord webhook secret paths, and query parameters)
  // so replacing a configured webhook URL prefix cannot leave trailing query secrets unmatched.
  out = out.replace(/https?:\/\/[^\s"'<>]+/gi, (match) => redactUrlMatch(match));

  for (const secret of extraSecrets) {
    if (!secret || secret.length < 4) continue;
    out = out.replace(new RegExp(escapeRegExp(secret), "g"), "[REDACTED]");
    const encoded = encodeURIComponent(secret);
    if (encoded !== secret && encoded.length >= 4) {
      out = out.replace(new RegExp(escapeRegExp(encoded), "g"), "[REDACTED]");
    }
  }

  // Redact Bearer / Basic authorization values
  out = out.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi, "$1 [REDACTED]");

  // Redact Luregate opaque receipt and canary tokens
  out = out.replace(
    /\b(?:sb_secret_lgt_|sk-proj-lgt_|rk_test_lgt_|ghp_lgt_|npm_lgt_|pypi-lgt_|lgt_)[A-Za-z0-9_-]{6,}/g,
    "[REDACTED]",
  );

  // Redact sensitive header or parameter assignments (e.g. Cookie: ..., token=..., key=...)
  out = out.replace(
    /\b(cookie|set-cookie|authorization|proxy-authorization|x-luregate-test-secret|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token|api[_-]?key|secret|password|token|key|session)\s*([:=])\s*([^\s,;'"}\]]+)/gi,
    "$1$2[REDACTED]",
  );

  // Redact raw IPv6 addresses (full 8-group, compressed with ::, or IPv4-mapped) without matching ISO timestamps
  out = out.replace(
    /(?<![A-Za-z0-9:])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:)+:(?:[0-9a-fA-F]{1,4}:)*(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{1,4})?|::(?:[0-9a-fA-F]{1,4}:)*(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{1,4}))(?![A-Za-z0-9:])/g,
    "[REDACTED_IP]",
  );

  // Redact raw IPv4 addresses while leaving 3-segment semver strings intact
  out = out.replace(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g, (match, a, b, c, d) => {
    const octets = [Number(a), Number(b), Number(c), Number(d)];
    return octets.every((n) => n >= 0 && n <= 255) ? "[REDACTED_IP]" : match;
  });

  return out;
}

function expandSecretValues(extraSecrets: readonly (string | undefined)[] = []): string[] {
  const expanded: string[] = [];
  for (const secret of extraSecrets) {
    if (!secret) continue;
    expanded.push(secret);
    if (/^https?:\/\//i.test(secret)) {
      try {
        const parsed = new URL(secret);
        if (parsed.hostname && parsed.hostname.length >= 4) {
          expanded.push(parsed.hostname);
        }
        if (parsed.host && parsed.host !== parsed.hostname && parsed.host.length >= 4) {
          expanded.push(parsed.host);
        }
        if (parsed.pathname && parsed.pathname.length >= 6) {
          expanded.push(parsed.pathname);
        }
      } catch {
        // ignore unparseable URL secret
      }
    }
  }
  return expanded;
}

/**
 * Strictly redacts operational error strings for failure logs, OTLP spans, and Syslog:
 * - replaces every HTTP(S) URL completely with `[REDACTED_URL]` (never exposing webhook hosts or paths),
 * - strips configured secrets, tokens, cookies, Authorization headers, and raw IPv4/IPv6 addresses,
 * - flattens control characters / newlines and bounds length.
 */
export function redactOperationalError(
  input: string,
  extraSecrets: readonly (string | undefined)[] = [],
  maxLength = 240,
): string {
  const withoutUrls = input.replace(/https?:\/\/[^\s"'<>]+/gi, "[REDACTED_URL]");
  const redacted = redactSensitiveText(withoutUrls, expandSecretValues(extraSecrets));
  const flattened = redacted.replace(/[\r\n\t\x00-\x1f\x7f]+/g, " ").replace(/\s+/g, " ").trim();
  if (flattened.length <= maxLength) {
    return flattened;
  }
  return `${flattened.slice(0, Math.max(1, maxLength - 3))}...`;
}

// Unknown paths can contain opaque credentials that pattern matching cannot identify.
const LOGGABLE_PATHS = new Set([
  "/", ...PRIVATE_CONTROL_PATH_PREFIXES,
  "/decoy/export-archive", "/decoy/export-archive/request", "/decoy/export-archive/redeem",
]);

/**
 * Builds a structured request log entry without raw client IPs, headers,
 * query strings, request bodies, or plaintext tokens.
 */
export function buildRedactedRequestLogEntry(params: {
  timestamp?: string;
  method: string;
  url: string;
  statusCode: number;
  durationMs: number;
  extraSecrets?: readonly (string | undefined)[];
}): RedactedRequestLogEntry {
  let pathname = "/";
  try {
    pathname = new URL(params.url || "/", "http://127.0.0.1").pathname;
  } catch {
    pathname = "/[INVALID_PATH]";
  }

  return {
    timestamp: params.timestamp ?? new Date().toISOString(),
    method: params.method.toUpperCase(),
    path: LOGGABLE_PATHS.has(pathname)
      ? redactSensitiveText(pathname, params.extraSecrets)
      : pathname.startsWith("/decoy/") ? "/decoy/[REDACTED]" : "/[REDACTED]",
    statusCode: params.statusCode,
    durationMs: Math.max(0, Math.round(params.durationMs)),
  };
}
