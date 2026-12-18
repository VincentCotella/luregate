import type { ApiAuthConfig, Finding } from "../types.js";

export type FetchLike = typeof fetch;

const DEFAULT_DENY_STATUSES = [401, 403, 404];

async function probeEndpoint(params: {
  fetchFn: FetchLike;
  url: string;
  method: "GET" | "HEAD";
  authHeader: string;
  authScheme: string;
  token?: string;
  timeoutMs: number;
}): Promise<{ ok: true; status: number } | { ok: false; timedOut: boolean; error: string }> {
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, params.timeoutMs);
  try {
    const headers: Record<string, string> = {
      accept: "application/json",
      "user-agent": "luregate-api-auth/0.1.0",
    };
    if (params.token) {
      headers[params.authHeader] = params.authScheme
        ? `${params.authScheme} ${params.token}`
        : params.token;
    }
    const res = await params.fetchFn(params.url, {
      method: params.method,
      headers,
      redirect: "manual",
      signal: controller.signal,
    });
    if (!Number.isInteger(res.status) || res.status < 100 || res.status > 599) {
      return {
        ok: false,
        timedOut: false,
        error: `Invalid HTTP status returned: ${String(res.status)}`,
      };
    }
    return { ok: true, status: res.status };
  } catch (err) {
    if (timedOut) {
      return {
        ok: false,
        timedOut: true,
        error: `Request timed out after ${params.timeoutMs}ms`,
      };
    }
    return {
      ok: false,
      timedOut: false,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runApiAuthChecks(
  config: ApiAuthConfig,
  deps?: { env?: Record<string, string | undefined>; fetchFn?: FetchLike },
): Promise<Finding[]> {
  const env = deps?.env ?? process.env;
  const fetchFn = deps?.fetchFn ?? fetch;

  const baseUrl = (
    config.baseUrl ??
    (config.baseUrlEnv ? env[config.baseUrlEnv] : env.LUREGATE_STAGING_URL) ??
    ""
  ).replace(/\/+$/, "");

  const aliceToken =
    config.aliceToken ??
    (config.aliceTokenEnv ? env[config.aliceTokenEnv] : env.LUREGATE_ALICE_TOKEN) ??
    "";

  const bobToken =
    config.bobToken ??
    (config.bobTokenEnv ? env[config.bobTokenEnv] : env.LUREGATE_BOB_TOKEN) ??
    "";

  if (!baseUrl || !aliceToken || !bobToken) {
    const missing: string[] = [];
    if (!baseUrl) missing.push(config.baseUrlEnv ?? "LUREGATE_STAGING_URL");
    if (!aliceToken) missing.push(config.aliceTokenEnv ?? "LUREGATE_ALICE_TOKEN");
    if (!bobToken) missing.push(config.bobTokenEnv ?? "LUREGATE_BOB_TOKEN");
    return [
      {
        ruleId: "AUTH-00",
        needsConfiguration: true,
        category: "api-auth",
        status: "incomplete",
        severity: "high",
        sourceTool: "luregate-api-auth",
        title: "Incomplete API authorization check (missing staging config)",
        summary: `Missing staging URL or test tokens (${missing.join(", ")}). Cannot verify BOLA/IDOR isolation.`,
        evidence: "An incomplete check never counts as passing.",
        assistantPrompt: `Provide ${missing.join(", ")} as staging CI secrets (synthetic test users Alice & Bob only) and re-run luregate check.`,
      },
    ];
  }

  if (!Array.isArray(config.routes) || config.routes.length === 0) {
    return [
      {
        ruleId: "AUTH-00",
        needsConfiguration: true,
        category: "api-auth",
        status: "incomplete",
        severity: "high",
        sourceTool: "luregate-api-auth",
        title: "Incomplete API authorization check (no routes configured)",
        summary: "No routes were declared under apiAuth.routes. Cannot verify BOLA/IDOR isolation.",
        evidence: "An empty API authorization plan never counts as passing.",
      },
    ];
  }

  const authHeader = config.authHeader ?? "authorization";
  const authScheme = config.authScheme ?? "Bearer";
  const timeoutMs = config.timeoutMs ?? 5000;
  const findings: Finding[] = [];

  for (const route of config.routes) {
    const method = route.method ?? "GET";
    const expectedOwnerStatus = route.expectedOwnerStatus ?? 200;
    const allowedDenyStatuses = route.allowedDenyStatuses ?? DEFAULT_DENY_STATUSES;
    const url = `${baseUrl}${route.path}`;

    const ownerToken = route.owner === "alice" ? aliceToken : bobToken;
    const otherUser = route.owner === "alice" ? "Bob" : "Alice";
    const ownerName = route.owner === "alice" ? "Alice" : "Bob";
    const otherToken = route.owner === "alice" ? bobToken : aliceToken;

    const [anonRes, otherRes, ownerRes] = await Promise.all([
      probeEndpoint({ fetchFn, url, method, authHeader, authScheme, timeoutMs }),
      probeEndpoint({ fetchFn, url, method, authHeader, authScheme, token: otherToken, timeoutMs }),
      probeEndpoint({ fetchFn, url, method, authHeader, authScheme, token: ownerToken, timeoutMs }),
    ]);

    if (!anonRes.ok || !otherRes.ok || !ownerRes.ok) {
      const failedProbe = !anonRes.ok ? anonRes : !otherRes.ok ? otherRes : !ownerRes.ok ? ownerRes : undefined;
      const errMsg = failedProbe?.error ?? "network error";
      const anyTimedOut =
        (!anonRes.ok && anonRes.timedOut) ||
        (!otherRes.ok && otherRes.timedOut) ||
        (!ownerRes.ok && ownerRes.timedOut);
      findings.push({
        ruleId: "AUTH-00",
        category: "api-auth",
        status: "incomplete",
        severity: "high",
        sourceTool: "luregate-api-auth",
        title: anyTimedOut
          ? `Timed out probing staging route "${route.name}"`
          : `Unreachable staging route "${route.name}"`,
        summary: `Failed to reach ${method} ${route.path} on staging: ${errMsg}`,
        evidence: `${method} ${url} -> ${errMsg}`,
      });
      continue;
    }

    let routeFailed = false;

    // 1. Anonymous visitor must be denied
    if (!allowedDenyStatuses.includes(anonRes.status)) {
      routeFailed = true;
      findings.push({
        ruleId: "AUTH-01",
        category: "api-auth",
        status: "fail",
        severity: "critical",
        sourceTool: "luregate-api-auth",
        title: `Unauthenticated access allowed on "${route.name}"`,
        summary: `An anonymous request to ${method} ${route.path} returned HTTP ${anonRes.status} instead of ${allowedDenyStatuses.join("/")}.`,
        evidence: `${method} ${route.path} -> anon=${anonRes.status} (expected ${allowedDenyStatuses.join("/")})`,
        assistantPrompt: `Enforce server-side authentication middleware on ${method} ${route.path} so unauthenticated requests return 401/403. Preserve legitimate access for ${ownerName} and re-run luregate check.`,
      });
    }

    // 2. Cross-tenant user (BOLA / IDOR) must be denied
    if (!allowedDenyStatuses.includes(otherRes.status)) {
      routeFailed = true;
      findings.push({
        ruleId: "AUTH-02",
        category: "api-auth",
        status: "fail",
        severity: "critical",
        sourceTool: "luregate-api-auth",
        title: `Cross-tenant BOLA/IDOR on "${route.name}"`,
        summary: `${otherUser} accessed ${ownerName}'s resource at ${method} ${route.path} (HTTP ${otherRes.status}, expected ${allowedDenyStatuses.join("/")}).`,
        evidence: `${method} ${route.path} -> ${otherUser}=${otherRes.status}, ${ownerName}=${ownerRes.status}, anon=${anonRes.status}`,
        assistantPrompt: `Add a server-side ownership check in ${method} ${route.path} verifying that the authenticated user owns the requested resource before returning it. Keep ${ownerName}'s access returning ${expectedOwnerStatus} and re-run luregate check.`,
      });
    }

    // 3. Legitimate owner must still succeed (catch deny-all regressions)
    if (ownerRes.status !== expectedOwnerStatus) {
      routeFailed = true;
      findings.push({
        ruleId: "AUTH-03",
        category: "api-auth",
        status: "fail",
        severity: "high",
        sourceTool: "luregate-api-auth",
        title: `Legitimate owner blocked on "${route.name}"`,
        summary: `${ownerName} received HTTP ${ownerRes.status} on their own resource ${method} ${route.path} (expected ${expectedOwnerStatus}).`,
        evidence: `${method} ${route.path} -> ${ownerName}=${ownerRes.status} (expected ${expectedOwnerStatus})`,
        assistantPrompt: `Fix authorization logic on ${method} ${route.path} so ${ownerName} can access their own resource (HTTP ${expectedOwnerStatus}) while continuing to block ${otherUser} and anonymous visitors.`,
      });
    }

    if (!routeFailed) {
      findings.push({
        ruleId: "AUTH-OK",
        category: "api-auth",
        status: "pass",
        severity: "info",
        sourceTool: "luregate-api-auth",
        title: `API authorization verified on "${route.name}"`,
        summary: `${ownerName} receives HTTP ${ownerRes.status}; ${otherUser} (${otherRes.status}) and anonymous (${anonRes.status}) are denied.`,
        evidence: `${method} ${route.path} -> ${ownerName}=${ownerRes.status}, ${otherUser}=${otherRes.status}, anon=${anonRes.status}`,
      });
    }
  }

  return findings;
}
