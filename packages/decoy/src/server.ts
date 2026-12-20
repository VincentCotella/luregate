import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { BUILTIN_SCENARIO_CATALOG } from "./catalog/builtin.js";
import {
  loadScenarioTemplatesFromDir,
  selectScenariosForDeployment,
  type LureScenarioTemplate,
} from "./catalog/schema.js";
import { DecoyEngine } from "./engine.js";
import {
  OPENMETRICS_CONTENT_TYPE,
  PROMETHEUS_CONTENT_TYPE,
} from "./observability/metrics.js";
import { SYNTHETIC_ARCHIVES } from "./scenarios/archived-export.js";
import { handleScenarioRequest } from "./engines/runtime.js";
import {
  buildRedactedRequestLogEntry,
  isPrivateControlPath,
  isPrivateRemoteAddress,
  isPublicProxyRequest,
  type RedactedRequestLogEntry,
} from "./redaction.js";
import type { DecoyAlertPayload, DeliveryFailureEvent } from "./types.js";

export interface DecoyServerOptions {
  /**
   * Optional replica count to validate against the engine's state store before
   * mounting scenarios or creating the HTTP server. Defaults to the engine's
   * configured `replicas` value (which defaults to `1`).
   */
  replicas?: number;
  onLog?: (entry: RedactedRequestLogEntry) => void;
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body, null, 2);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(payload);
}

function sendHtml(res: ServerResponse, statusCode: number, html: string): void {
  res.writeHead(statusCode, {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(html);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  const maxBytes = 8 * 1024;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error("Request body too large.");
    }
    chunks.push(buf);
  }

  const text = Buffer.concat(chunks).toString("utf8").trim();
  if (!text) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new Error("Invalid JSON body.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Expected a JSON object.");
  }
  return parsed as Record<string, unknown>;
}

function renderNoticeHtml(releaseVersion: string): string {
  const items = SYNTHETIC_ARCHIVES.map(
    (a) => `
      <div class="card">
        <div class="row"><strong>${a.id}</strong><span class="muted">${a.period}</span></div>
        <div class="muted" style="margin-top:4px;">${a.title} · ${a.recordCount} records</div>
      </div>`,
  ).join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Archived Export · Notice</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px 20px; background: #09090B; color: #FAFAFA; font-family: system-ui, -apple-system, sans-serif; }
  .wrap { max-width: 680px; margin: 0 auto; }
  .head { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #27272A; padding-bottom: 14px; margin-bottom: 20px; }
  .mono { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; }
  .muted { color: #71717A; font-size: 13px; }
  .card { background: #141417; border: 1px solid #27272A; border-radius: 10px; padding: 14px 16px; margin-bottom: 10px; }
  .row { display: flex; justify-content: space-between; gap: 12px; }
  code { background: #18181B; border: 1px solid #27272A; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
</style>
</head>
<body>
  <div class="wrap">
    <div class="head">
      <strong>Notice · Archived Export</strong>
      <span class="mono muted">rev ${releaseVersion}</span>
    </div>
    <p class="muted">Read-only synthetic export index. To request a temporary export receipt, submit an archive ID to <code>POST /decoy/export-archive/request</code> and present the receipt at <code>POST /decoy/export-archive/redeem</code>.</p>
    ${items}
  </div>
</body>
</html>`;
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderInboxHtml(
  alerts: readonly DecoyAlertPayload[],
  testAlerts: readonly DecoyAlertPayload[],
  recentFailures: readonly DeliveryFailureEvent[] = [],
): string {
  const renderCard = (a: DecoyAlertPayload) => `
    <div class="card">
      <div class="row">
        <span class="pill ${a.status === "exercise" ? "ok" : "lure"}">◈ ${escapeHtml(a.status.toUpperCase())} · ${escapeHtml(a.scenario)}</span>
        <span class="mono muted">${escapeHtml(a.environment)} · v${escapeHtml(a.releaseVersion)} · #${escapeHtml(a.journeyId)}</span>
      </div>
      <div style="margin-top:10px; font-size:13px;">${escapeHtml(a.note)}</div>
      <div class="timeline mono">
        ${a.timeline.map((e) => `<div><span class="muted">${escapeHtml(e.timestamp)}</span> ${escapeHtml(e.stage)}</div>`).join("")}
      </div>
    </div>`;

  const renderFailure = (f: DeliveryFailureEvent) => `
    <div class="card">
      <div class="row">
        <span class="pill lure">! ${escapeHtml(f.target.toUpperCase())} · ${escapeHtml(f.scenario)}</span>
        <span class="mono muted">${escapeHtml(f.timestamp)} · #${escapeHtml(f.journeyId)} · attempts=${f.attempts}${f.statusCode !== undefined ? ` · HTTP ${f.statusCode}` : ""}</span>
      </div>
      <div class="mono muted" style="margin-top:8px;">${escapeHtml(f.error)}</div>
    </div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Luregate · Local Alert Inbox</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; padding: 32px 20px; background: #09090B; color: #FAFAFA; font-family: system-ui, -apple-system, sans-serif; }
  .wrap { max-width: 720px; margin: 0 auto; }
  .brand { font-weight: 700; letter-spacing: -0.02em; }
  .brand span { color: #71717A; }
  .mono { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; }
  .muted { color: #71717A; }
  .card { background: #141417; border: 1px solid #27272A; border-radius: 10px; padding: 14px 16px; margin-bottom: 12px; }
  .row { display: flex; justify-content: space-between; align-items: center; gap: 12px; }
  .pill { padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; font-family: ui-monospace, monospace; }
  .pill.lure { background: rgba(245,158,11,0.15); color: #FCD34D; border: 1px dashed rgba(245,158,11,0.55); }
  .pill.ok { background: rgba(34,197,94,0.14); color: #86EFAC; border: 1px solid rgba(34,197,94,0.4); }
  .timeline { margin-top: 10px; padding-left: 10px; border-left: 2px dashed rgba(245,158,11,0.5); }
</style>
</head>
<body>
  <div class="wrap">
    <h2 class="brand">LURE<span>GATE</span> · Local Alert Inbox</h2>
    <h3>Operational alerts (${alerts.length})</h3>
    ${alerts.length ? alerts.map(renderCard).join("") : '<p class="muted">No operational alerts.</p>'}
    <h3>CI self-tests (${testAlerts.length})</h3>
    ${testAlerts.length ? testAlerts.map(renderCard).join("") : '<p class="muted">No self-tests recorded.</p>'}
    <h3>Recent delivery failures (${recentFailures.length})</h3>
    ${recentFailures.length ? recentFailures.map(renderFailure).join("") : '<p class="muted">No delivery failures recorded.</p>'}
  </div>
</body>
</html>`;
}

/**
 * Resolves configured packs, stack personas, and optional custom `.lure.json` directory
 * into a collision-free active scenario set mounted on the engine.
 */
export function mountConfiguredScenarios(
  engine: DecoyEngine,
  extraTemplates: readonly LureScenarioTemplate[] = [],
): { mounted: LureScenarioTemplate[]; skippedForCollision: string[]; customErrors: number } {
  const cfg = engine.getConfigSummary();
  const hasExplicitSelection = Boolean(
    cfg.activePacks?.length ||
      cfg.activeScenarios?.length ||
      cfg.stacks?.length ||
      cfg.customScenariosDir ||
      extraTemplates.length > 0,
  );
  if (!hasExplicitSelection) {
    return { mounted: [...engine.getActiveScenarios()], skippedForCollision: [], customErrors: 0 };
  }

  let customTemplates: LureScenarioTemplate[] = [];
  let customErrors = 0;
  if (cfg.customScenariosDir) {
    const loaded = loadScenarioTemplatesFromDir(cfg.customScenariosDir);
    customTemplates = loaded.templates;
    customErrors = loaded.errors.length;
  }

  const allCatalog: LureScenarioTemplate[] = [
    ...BUILTIN_SCENARIO_CATALOG,
    ...extraTemplates,
    ...customTemplates,
  ];

  const selection = selectScenariosForDeployment(allCatalog, {
    packs: cfg.activePacks,
    stacks: cfg.stacks,
    includeIds: cfg.activeScenarios,
    excludeIds: cfg.disabledScenarios,
    maxActive: cfg.maxActiveScenarios ?? 16,
  });

  engine.setActiveScenarios(selection.selected);
  return {
    mounted: selection.selected,
    skippedForCollision: selection.skippedForCollision,
    customErrors,
  };
}

export function createDecoyServer(engine: DecoyEngine, options: DecoyServerOptions = {}): Server {
  engine.validateScaleConfig();
  if (options.replicas !== undefined) {
    engine.validateScaleConfig(options.replicas);
  }

  if (engine.getActiveScenarios().length === 0) {
    mountConfiguredScenarios(engine);
  }

  return createServer(async (req, res) => {
    const startedAt = Date.now();
    const method = (req.method ?? "GET").toUpperCase();
    const rawUrl = req.url ?? "/";
    const urlObj = new URL(rawUrl, "http://127.0.0.1");
    const pathname = urlObj.pathname;

    if (options.onLog) {
      res.once("finish", () => {
        options.onLog?.(
          buildRedactedRequestLogEntry({
            method,
            url: rawUrl,
            statusCode: res.statusCode,
            durationMs: Date.now() - startedAt,
            extraSecrets: engine.getSecretsToRedact(),
          }),
        );
      });
    }

    // Defense-in-depth: refuse private control/health/metrics routes when marked as public proxy ingress.
    if (isPublicProxyRequest(req.headers) && isPrivateControlPath(pathname)) {
      sendJson(res, 403, { error: "Control route is private and unavailable on public ingress." });
      return;
    }

    if (method === "GET" && pathname === "/health") {
      const reliability = engine.getReliabilitySnapshot();
      sendJson(res, 200, {
        service: "luregate-decoy",
        enabled: reliability.stats.enabled,
        environment: reliability.stats.environment,
        releaseVersion: reliability.stats.releaseVersion,
        activeScenarioCount: reliability.stats.activeScenarioCount,
        reliability: {
          rateLimited: reliability.stats.rateLimited,
          storageErrors: reliability.stats.storageErrors,
          delivery: reliability.delivery.channels,
          recentFailureCount: reliability.delivery.recentFailures.length,
          observability: reliability.observability,
        },
      });
      return;
    }

    const cfg = engine.getConfigSummary();
    if (method === "GET" && pathname === "/inbox" && cfg.enableLocalInbox) {
      if (!isPrivateRemoteAddress(req.socket.remoteAddress)) {
        sendJson(res, 403, { error: "Local inbox is restricted to private network access." });
        return;
      }
      const wantsJson = (req.headers.accept ?? "").includes("application/json");
      const reliability = engine.getReliabilitySnapshot();
      if (wantsJson) {
        sendJson(res, 200, {
          stats: reliability.stats,
          operational: engine.getOperationalInbox(),
          test: engine.getTestInbox(),
          deliveries: engine.getDeliveryLog(),
          reliability,
        });
      } else {
        sendHtml(
          res,
          200,
          renderInboxHtml(
            engine.getOperationalInbox(),
            engine.getTestInbox(),
            reliability.delivery.recentFailures,
          ),
        );
      }
      return;
    }

    if (method === "GET" && pathname === engine.getMetricsPath()) {
      if (!engine.isMetricsEnabled()) {
        sendJson(res, 404, { error: "Not found." });
        return;
      }
      if (!isPrivateRemoteAddress(req.socket.remoteAddress)) {
        sendJson(res, 403, { error: "Metrics endpoint is restricted to private network access." });
        return;
      }
      const openMetrics = (req.headers.accept ?? "").includes("application/openmetrics-text");
      const metricsBody = engine.formatMetrics({ openMetrics });
      res.writeHead(200, {
        "content-type": openMetrics ? OPENMETRICS_CONTENT_TYPE : PROMETHEUS_CONTENT_TYPE,
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      });
      res.end(metricsBody);
      return;
    }

    if (!engine.isEnabled()) {
      sendJson(res, 503, {
        status: "disabled",
        message: "Service temporarily disabled by operator.",
      });
      return;
    }

    const remoteKey = req.socket.remoteAddress ?? "unknown";
    if (!engine.checkRateLimit(remoteKey)) {
      sendJson(res, 429, { error: "Rate limit exceeded. Try again later." });
      return;
    }

    if (method === "POST" && pathname === "/decoy/self-test") {
      const providedSecret = req.headers["x-luregate-test-secret"];
      const secretStr = Array.isArray(providedSecret) ? providedSecret[0] : providedSecret;
      if (!engine.verifyTestSecret(secretStr)) {
        sendJson(res, 401, { error: "Missing or invalid X-Luregate-Test-Secret header." });
        return;
      }

      engine.recordNoticeView();
      const issued = engine.issueReceipt({
        archiveId: SYNTHETIC_ARCHIVES[0]!.id,
        isTestChannel: true,
      });
      if (!issued.ok) {
        sendJson(res, issued.reason === "storage_error" ? 503 : 500, { ok: false, error: issued.error });
        return;
      }
      const redeemed = await engine.redeemReceipt(issued.receiptToken);
      if (redeemed.outcome === "storage_error") {
        sendJson(res, 503, {
          ok: false,
          status: "storage_error",
          error: "Temporary storage failure.",
        });
        return;
      }
      const stats = engine.getStats();

      sendJson(res, 200, {
        ok: redeemed.outcome === "alert_emitted",
        releaseVersion: stats.releaseVersion,
        environment: stats.environment,
        journeyId: redeemed.journeyId,
        testChannelAlertEmitted: redeemed.outcome === "alert_emitted",
        operationalAlertsEmitted: stats.operationalAlertsEmitted,
        activeScenarioCount: stats.activeScenarioCount,
        delivery: redeemed.delivery,
      });
      return;
    }

    if (method === "POST" && pathname === "/decoy/exercise") {
      const providedSecret = req.headers["x-luregate-test-secret"];
      const secretStr = Array.isArray(providedSecret) ? providedSecret[0] : providedSecret;
      if (!engine.verifyTestSecret(secretStr)) {
        sendJson(res, 401, { error: "Missing or invalid X-Luregate-Test-Secret header." });
        return;
      }
      const result = await engine.triggerExercise();
      sendJson(res, 200, {
        ok: true,
        status: "exercise",
        journeyId: result.alert.journeyId,
        delivery: result.delivery,
      });
      return;
    }

    if (method === "GET" && (pathname === "/" || pathname === "/decoy/export-archive")) {
      const view = engine.recordNoticeView();
      const wantsJson = (req.headers.accept ?? "").includes("application/json");
      if (wantsJson) {
        sendJson(res, 200, {
          scenario: "archived-export",
          archives: view.archives,
          nextStep: "POST /decoy/export-archive/request",
        });
      } else {
        sendHtml(res, 200, renderNoticeHtml(cfg.releaseVersion));
      }
      return;
    }

    if (method === "POST" && pathname === "/decoy/export-archive/request") {
      let body: Record<string, unknown>;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid request." });
        return;
      }

      const archiveId = typeof body.archiveId === "string" ? body.archiveId : "";
      const issued = engine.issueReceipt({ archiveId, isTestChannel: false });
      if (!issued.ok) {
        if (issued.reason === "storage_error") {
          sendJson(res, 503, {
            status: "storage_error",
            error: issued.error,
          });
          return;
        }
        sendJson(res, 400, {
          error: issued.error,
          availableArchives: SYNTHETIC_ARCHIVES.map((a) => a.id),
        });
        return;
      }

      sendJson(res, 200, {
        receiptToken: issued.receiptToken,
        expiresInSeconds: issued.expiresInSeconds,
        nextStep: "POST /decoy/export-archive/redeem",
      });
      return;
    }

    if (method === "POST" && pathname === "/decoy/export-archive/redeem") {
      let body: Record<string, unknown>;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid request." });
        return;
      }

      const rawToken =
        typeof body.receiptToken === "string"
          ? body.receiptToken
          : typeof req.headers.authorization === "string" &&
              req.headers.authorization.startsWith("Bearer ")
            ? req.headers.authorization.slice(7)
            : "";

      const result = await engine.redeemReceipt(rawToken);
      if (result.outcome === "storage_error") {
        sendJson(res, 503, {
          status: "storage_error",
          message: "Temporary storage failure. No alert emitted and no access granted.",
        });
        return;
      }
      if (result.outcome === "expired_or_unknown") {
        sendJson(res, 400, {
          status: "invalid_or_expired",
          message: "Unknown or expired receipt. No access granted.",
        });
        return;
      }

      sendJson(res, 403, {
        status: "manual_verification_required",
        message: "Request logged for manual review. No access granted.",
      });
      return;
    }

    // Dispatch to active declarative scenarios across all 8 archetype engines
    const handled = await handleScenarioRequest(engine, req, res, method, urlObj);
    if (handled) return;

    sendJson(res, 404, { error: "Not found." });
  });
}
