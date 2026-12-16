import type { ConfigCommandGuarantees } from "./types.js";

export const CONFIG_COMMAND_GUARANTEES: ConfigCommandGuarantees = Object.freeze({
  offline: true,
  filesWritten: false,
  scannersExecuted: false,
  permissionElevation: false,
  secretsExposed: false,
});

export function compareCodePoint(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

const SECRET_VALUE_PATTERNS: RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  /\bsb_secret_[A-Za-z0-9_-]{8,}\b/g,
  /\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];

const SENSITIVE_KEY_EXACT = new Set([
  "alicetoken",
  "bobtoken",
  "token",
  "secret",
  "password",
  "passwd",
  "pwd",
  "apikey",
  "api_key",
  "privatekey",
  "private_key",
  "authorization",
  "cookie",
  "credential",
  "credentials",
  "clientsecret",
  "client_secret",
  "accesskey",
  "access_key",
  "secretkey",
  "secret_key",
  "signingsecret",
  "signing_secret",
]);

const SENSITIVE_QUERY_PARAMS = new Set([
  "token",
  "access_token",
  "secret",
  "password",
  "passwd",
  "key",
  "api_key",
  "apikey",
  "auth",
  "sig",
  "signature",
  "credential",
]);

export function isSensitiveFieldName(key: string): boolean {
  const lower = key.trim().toLowerCase();
  if (!lower) return false;
  // Environment variable *names* (e.g. aliceTokenEnv, secretEnv, urlEnv) are references, not secrets.
  if (lower.endsWith("env") || lower.endsWith("_env")) return false;
  if (SENSITIVE_KEY_EXACT.has(lower)) return true;
  return (
    lower.includes("token") ||
    lower.includes("secret") ||
    lower.includes("password") ||
    lower.includes("passwd") ||
    lower.includes("apikey") ||
    lower.includes("api_key") ||
    lower.includes("privatekey") ||
    lower.includes("private_key") ||
    lower.includes("credential")
  );
}

/**
 * Redacts embedded credentials, tokens, private keys, and sensitive key/value snippets
 * so config diagnostics and error messages never leak plaintext secrets.
 */
export function redactSecretText(input: string): string {
  let out = input;

  // Redact userinfo in URLs/DSNs: scheme://user:pass@host -> scheme://[REDACTED]@host
  out = out.replace(
    /\b([a-z][a-z0-9+.-]*):\/\/([^/\s"'@:]+):([^/\s"'@]+)@/gi,
    "$1://[REDACTED]@",
  );

  // Redact Bearer / Basic / Token authorization values
  out = out.replace(
    /\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{4,}\b/gi,
    "$1 [REDACTED]",
  );

  // Redact JSON-like sensitive key/value pairs (skipping *Env fields)
  out = out.replace(
    /("(?:aliceToken|bobToken|secret|token|password|apiKey|api_key|privateKey|private_key|authorization|credential|credentials|signingSecret)"\s*:\s*)"(?:\\.|[^"\\])*"/gi,
    '$1"[REDACTED]"',
  );

  // Redact key=value pairs for sensitive keys
  out = out.replace(
    /\b(aliceToken|bobToken|secret|token|password|api_?key|authorization|credential)\s*=\s*([^\s,;&"'}\]]+)/gi,
    "$1=[REDACTED]",
  );

  for (const pattern of SECRET_VALUE_PATTERNS) {
    out = out.replace(pattern, "[REDACTED]");
  }

  return out;
}

/**
 * Produces a safe, redacted JSON syntax error message without echoing raw file snippets
 * that might contain credentials or tokens.
 */
export function sanitizeJsonParseError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  // V8 formats parse errors like: Unexpected token 'x', "...raw snippet..." is not valid JSON
  // Strip any quoted snippet between a comma and "is not valid JSON".
  let safe = raw.replace(
    /,\s*"(?:\\.|[^"\\])*"\s+is not valid JSON/gi,
    " (raw snippet redacted) is not valid JSON",
  );
  // Also strip unexpected token literals if longer than 1 character or non-structural
  safe = safe.replace(
    /Unexpected (?:token|string|number)\s+(['"])(?:\\.|(?!\1).)*\1/gi,
    "Unexpected token [REDACTED]",
  );
  safe = redactSecretText(safe);
  return safe.trim() || "Malformed JSON input.";
}

/**
 * Inspects and sanitizes an HTTP/HTTPS URL, flagging embedded userinfo credentials
 * or sensitive query parameters without exposing their raw values.
 */
export function inspectUrlSafety(rawUrl: string): {
  valid: boolean;
  hadCredentials: boolean;
  hadSensitiveQuery: boolean;
  sanitized?: string;
  reason?: string;
} {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      valid: false,
      hadCredentials: false,
      hadSensitiveQuery: false,
      reason: "must be a valid http:// or https:// URL.",
    };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      valid: false,
      hadCredentials: false,
      hadSensitiveQuery: false,
      reason: `unsupported URL protocol "${parsed.protocol}" (expected http: or https:).`,
    };
  }

  const hadCredentials = Boolean(parsed.username || parsed.password);
  let hadSensitiveQuery = false;

  const safeUrl = new URL(parsed.toString());
  if (hadCredentials) {
    safeUrl.username = "";
    safeUrl.password = "";
  }
  for (const key of [...safeUrl.searchParams.keys()]) {
    if (SENSITIVE_QUERY_PARAMS.has(key.toLowerCase())) {
      hadSensitiveQuery = true;
      safeUrl.searchParams.set(key, "REDACTED");
    }
  }

  const sanitized = hadCredentials
    ? `${safeUrl.protocol}//[REDACTED]@${safeUrl.host}${safeUrl.pathname}${safeUrl.search}${safeUrl.hash}`
    : safeUrl.toString();

  return {
    valid: true,
    hadCredentials,
    hadSensitiveQuery,
    sanitized,
  };
}

/**
 * Normalizes and validates a workspace-relative POSIX root path (e.g. ".", "apps/web").
 * Rejects absolute paths, Windows drive letters, backslashes, NUL bytes, and ".." traversal.
 */
export function normalizeWorkspaceRoot(
  raw: string,
): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof raw !== "string" || raw.length === 0 || raw.trim() !== raw) {
    return { ok: false, error: "Root path must be a non-empty string without leading/trailing whitespace." };
  }
  if (raw.includes("\0")) {
    return { ok: false, error: "Root path must not contain NUL bytes." };
  }
  if (raw.includes("\\")) {
    return { ok: false, error: "Root path must use POSIX forward slashes ('/')." };
  }
  if (raw.startsWith("/") || /^[A-Za-z]:/.test(raw)) {
    return { ok: false, error: "Root path must be workspace-relative (absolute paths are not allowed)." };
  }

  let cleaned = raw;
  while (cleaned.startsWith("./")) {
    cleaned = cleaned.slice(2);
  }
  while (cleaned.endsWith("/") && cleaned.length > 1) {
    cleaned = cleaned.slice(0, -1);
  }
  if (cleaned === "" || cleaned === ".") {
    return { ok: true, value: "." };
  }

  const segments = cleaned.split("/");
  for (const seg of segments) {
    if (seg === "" || seg === "." || seg === "..") {
      return {
        ok: false,
        error: "Root path must not contain empty segments, '.', or '..' traversal.",
      };
    }
  }

  return { ok: true, value: segments.join("/") };
}

/**
 * Validates a safe workspace-relative path used for migrationsDir, scanPaths, ignorePaths,
 * or customScenariosDir.
 */
export function validateSafeRelativePath(
  raw: string,
): { ok: true; value: string } | { ok: false; error: string } {
  return normalizeWorkspaceRoot(raw);
}
