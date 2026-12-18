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
        title: "Incomplete HTTP status auth check (missing staging config)",
        summary: `Missing staging URL or test tokens (${missing.join(", ")}). HTTP status probes could not be executed.`,
        evidence: `Missing configuration: ${missing.join(", ")}; an incomplete HTTP status check never counts as passing.`,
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
        title: "Incomplete HTTP status auth check (no routes configured)",
        summary: "No routes were declared under apiAuth.routes. HTTP status probes could not be executed.",
        evidence: "0 routes declared under apiAuth.routes; an empty HTTP status check plan never counts as passing.",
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
          ? `Timed out running HTTP status probe on "${route.name}"`
          : `Failed HTTP status probe on "${route.name}"`,
        summary: `HTTP status probe did not complete for ${method} ${route.path}: ${errMsg}.`,
        evidence: `HTTP status probe: ${method} ${url} -> ${errMsg}`,
      });
      continue;
    }

    let routeFailed = false;

    // 1. Anonymous visitor must return an allowed deny status
    if (!allowedDenyStatuses.includes(anonRes.status)) {
      routeFailed = true;
      findings.push({
        ruleId: "AUTH-01",
        category: "api-auth",
        status: "fail",
        severity: "critical",
        sourceTool: "luregate-api-auth",
        title: `Unexpected HTTP status for unauthenticated probe on "${route.name}"`,
        summary: `An unauthenticated ${method} request to ${route.path} returned HTTP ${anonRes.status}, outside the expected deny statuses (${allowedDenyStatuses.join("/")}). Response body was not inspected.`,
        evidence: `HTTP status probe (response body not inspected): ${method} ${route.path} -> anon=${anonRes.status} (expected ${allowedDenyStatuses.join("/")})`,
        assistantPrompt: `Verify server-side authentication on ${method} ${route.path} so unauthenticated requests return an expected deny status (${allowedDenyStatuses.join("/")}). Keep ${ownerName}'s requests returning HTTP ${expectedOwnerStatus} and re-run luregate check.`,
      });
    }

    // 2. Cross-user probe must return an allowed deny status
    if (!allowedDenyStatuses.includes(otherRes.status)) {
      routeFailed = true;
      findings.push({
        ruleId: "AUTH-02",
        category: "api-auth",
        status: "fail",
        severity: "critical",
        sourceTool: "luregate-api-auth",
        title: `Unexpected HTTP status for cross-user probe on "${route.name}"`,
        summary: `A ${method} request to ${route.path} using ${otherUser}'s token returned HTTP ${otherRes.status}, outside the expected deny statuses (${allowedDenyStatuses.join("/")}) for ${ownerName}'s configured route. Response body was not inspected.`,
        evidence: `HTTP status probe (response body not inspected): ${method} ${route.path} -> ${otherUser}=${otherRes.status} (expected ${allowedDenyStatuses.join("/")}), ${ownerName}=${ownerRes.status}, anon=${anonRes.status}`,
        assistantPrompt: `Check server-side ownership enforcement on ${method} ${route.path} so requests with ${otherUser}'s token return an expected deny status (${allowedDenyStatuses.join("/")}) rather than HTTP ${otherRes.status}. Keep ${ownerName}'s requests returning HTTP ${expectedOwnerStatus} and re-run luregate check.`,
      });
    }

    // 3. Owner probe must return expectedOwnerStatus (catch deny-all regressions)
    if (ownerRes.status !== expectedOwnerStatus) {
      routeFailed = true;
      findings.push({
        ruleId: "AUTH-03",
        category: "api-auth",
        status: "fail",
        severity: "high",
        sourceTool: "luregate-api-auth",
        title: `Unexpected HTTP status for owner probe on "${route.name}"`,
        summary: `A ${method} request to ${route.path} using ${ownerName}'s token returned HTTP ${ownerRes.status} instead of the expected HTTP ${expectedOwnerStatus}. Response body was not inspected.`,
        evidence: `HTTP status probe (response body not inspected): ${method} ${route.path} -> ${ownerName}=${ownerRes.status} (expected ${expectedOwnerStatus})`,
        assistantPrompt: `Check authentication and authorization handling on ${method} ${route.path} so requests with ${ownerName}'s token return HTTP ${expectedOwnerStatus} while ${otherUser}'s and unauthenticated requests return ${allowedDenyStatuses.join("/")}.`,
      });
    }

    if (!routeFailed) {
      findings.push({
        ruleId: "AUTH-OK",
        category: "api-auth",
        status: "pass",
        severity: "info",
        sourceTool: "luregate-api-auth",
        title: `HTTP status auth check passed on "${route.name}"`,
        summary: `${method} ${route.path} returned expected HTTP statuses: ${ownerName}=${ownerRes.status} (expected ${expectedOwnerStatus}), ${otherUser}=${otherRes.status}, and anon=${anonRes.status} (in ${allowedDenyStatuses.join("/")}). Response bodies were not inspected.`,
        evidence: `HTTP status probe (response bodies not inspected): ${method} ${route.path} -> ${ownerName}=${ownerRes.status}, ${otherUser}=${otherRes.status}, anon=${anonRes.status}`,
      });
    }
  }

  return findings;
}
