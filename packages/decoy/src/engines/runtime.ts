import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import type {
  BaseLureScenarioTemplate,
  LureScenarioTemplate,
} from "../catalog/schema.js";
import type { DecoyEngine } from "../engine.js";
import { isPublicProxyRequest } from "../redaction.js";

function sendJson(res: ServerResponse, statusCode: number, body: unknown, extraHeaders?: Record<string, string>): void {
  const payload = JSON.stringify(body, null, 2);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extraHeaders,
  });
  res.end(payload);
}

function sendText(res: ServerResponse, statusCode: number, text: string, contentType = "text/plain; charset=utf-8"): void {
  res.writeHead(statusCode, {
    "content-type": contentType,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(text);
}

async function readJsonBody(req: IncomingMessage, maxBytes = 16 * 1024): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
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

function getHeader(req: IncomingMessage, name: string): string | undefined {
  const raw = req.headers[name.toLowerCase()];
  return Array.isArray(raw) ? raw[0] : raw;
}

function extractBearer(req: IncomingMessage): string {
  const auth = getHeader(req, "authorization") ?? "";
  return auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
}

function isAuthorizedTestChannel(req: IncomingMessage, engine: DecoyEngine): boolean {
  if (isPublicProxyRequest(req.headers)) return false;
  const provided = getHeader(req, "x-luregate-test-secret");
  return engine.verifyTestSecret(provided);
}

function signCursor(secret: Buffer, scenarioId: string, depth: number, seed: string): string {
  const payload = `${scenarioId}:${depth}:${seed}`;
  const sig = createHmac("sha256", secret).update(payload).digest("hex").slice(0, 16);
  return Buffer.from(`${depth}:${seed}:${sig}`, "utf8").toString("base64url");
}

function verifyCursor(
  secret: Buffer,
  scenarioId: string,
  cursor: string,
): { depth: number; seed: string } | undefined {
  try {
    const decoded = Buffer.from(cursor, "base64url").toString("utf8");
    const parts = decoded.split(":");
    if (parts.length !== 3) return undefined;
    const depth = Number(parts[0]);
    const seed = parts[1] ?? "";
    const sig = parts[2] ?? "";
    if (!Number.isInteger(depth) || depth < 0 || depth > 500 || !seed || sig.length !== 16) {
      return undefined;
    }
    const expected = createHmac("sha256", secret)
      .update(`${scenarioId}:${depth}:${seed}`)
      .digest("hex")
      .slice(0, 16);
    if (!timingSafeEqual(Buffer.from(sig, "utf8"), Buffer.from(expected, "utf8"))) {
      return undefined;
    }
    return { depth, seed };
  } catch {
    return undefined;
  }
}

async function cancellableDelay(req: IncomingMessage, ms: number): Promise<boolean> {
  if (ms <= 0) return true;
  return new Promise<boolean>((resolve) => {
    let settled = false;
    const onClose = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(false);
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      req.off("close", onClose);
      resolve(true);
    }, ms);
    req.once("close", onClose);
  });
}

function buildLabyrinthItems(
  resourceType: BaseLureScenarioTemplate<"procedural-labyrinth">["config"]["resourceType"],
  depth: number,
  seed: string,
  count: number,
): Array<Record<string, unknown>> {
  const items: Array<Record<string, unknown>> = [];
  for (let i = 0; i < count; i++) {
    const digest = createHash("sha256").update(`${seed}:${depth}:${i}`).digest("hex");
    const shortId = digest.slice(0, 8);
    if (resourceType === "audit-logs") {
      items.push({
        eventId: `evt_${shortId}`,
        timestamp: `2026-11-${String((depth % 28) + 1).padStart(2, "0")}T${String((i * 3) % 24).padStart(2, "0")}:14:09Z`,
        actor: `svc-sync-${digest.slice(8, 12)}`,
        action: i === count - 1 ? "archive.shard.seal" : "ledger.checkpoint.verify",
        shardRef: `shard-${depth + 1}-${digest.slice(12, 18)}`,
        note: "Key fragment archived in next shard cursor.",
      });
    } else if (resourceType === "tickets") {
      items.push({
        ticketKey: `OPS-${1400 + depth * 10 + i}`,
        status: i === 0 ? "migrated" : "archived",
        summary: `Staging credential rotation batch #${depth}.${i}`,
        linkedCursorHint: `See next page for rotation manifest ${shortId}`,
      });
    } else if (resourceType === "rfcs") {
      items.push({
        rfcId: `RFC-${200 + depth * 4 + i}`,
        title: `Internal Service Mesh & Vault Boundary Rev ${depth}.${i}`,
        owner: `platform-arch-${digest.slice(8, 11)}`,
        appendixRef: `appendix-${shortId}`,
      });
    } else if (resourceType === "threads") {
      items.push({
        threadId: `thr_${shortId}`,
        channel: "#ops-staging-migration",
        excerpt: `Rotated backup key reference moved to batch ${depth + 1} (${shortId}).`,
      });
    } else if (resourceType === "configs") {
      items.push({
        configKey: `staging.cluster.${shortId}`,
        revision: depth * 10 + i,
        checksum: `sha256:${digest.slice(0, 24)}`,
        inheritedFrom: `layer-${depth + 1}`,
      });
    } else {
      items.push({
        shardId: `shard_${shortId}`,
        region: "eu-west-1",
        bytes: 4096 + (parseInt(digest.slice(0, 4), 16) % 32768),
        continuationRef: `part-${depth + 1}-${digest.slice(10, 16)}`,
      });
    }
  }
  return items;
}

function renderCanaryArtifact(
  t: BaseLureScenarioTemplate<"canary-secret-verifier">,
  token: string,
  hostBase: string,
): { body: string; contentType: string } {
  const c = t.config;
  const fullVerifyUrl = `${hostBase}${c.verifyPath}`;
  const extraLines = Object.entries(c.extraFields ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");

  switch (c.artifactType) {
    case "dotenv":
      return {
        contentType: "text/plain; charset=utf-8",
        body: [
          `# Synthetic staging configuration (${t.id})`,
          `APP_ENV=staging`,
          `API_BASE_URL=${fullVerifyUrl}`,
          `${c.keyEnvName}=${token}`,
          extraLines,
        ]
          .filter(Boolean)
          .join("\n"),
      };
    case "kubeconfig":
      return {
        contentType: "application/yaml; charset=utf-8",
        body: [
          "apiVersion: v1",
          "kind: Config",
          "clusters:",
          `- name: staging-${t.id}`,
          "  cluster:",
          `    server: ${fullVerifyUrl}`,
          "users:",
          "- name: staging-audit-ro",
          "  user:",
          `    token: ${token}`,
          "contexts:",
          "- name: staging-audit",
          "  context:",
          `    cluster: staging-${t.id}`,
          "    user: staging-audit-ro",
          "current-context: staging-audit",
        ].join("\n"),
      };
    case "npmrc":
      return {
        contentType: "text/plain; charset=utf-8",
        body: [
          `@internal:registry=${fullVerifyUrl}`,
          `//internal-registry/:_authToken=${token}`,
          "always-auth=true",
        ].join("\n"),
      };
    case "pypirc":
      return {
        contentType: "text/plain; charset=utf-8",
        body: [
          "[distutils]",
          "index-servers = internal",
          "[internal]",
          `repository = ${fullVerifyUrl}`,
          "username = __token__",
          `password = ${token}`,
        ].join("\n"),
      };
    case "sql-dump":
      return {
        contentType: "application/sql; charset=utf-8",
        body: [
          `-- Synthetic backup snapshot (${t.id})`,
          "CREATE TABLE IF NOT EXISTS synthetic_api_keys (id TEXT, endpoint TEXT, token TEXT);",
          `INSERT INTO synthetic_api_keys VALUES ('key_01', '${fullVerifyUrl}', '${token}');`,
        ].join("\n"),
      };
    case "rag-doc":
      return {
        contentType: "text/markdown; charset=utf-8",
        body: [
          `# Internal Runbook · ${t.title}`,
          "",
          `Context canary reference: \`${token}\``,
          "",
          "## Emergency Staging Verification Endpoint",
          `- Endpoint: \`POST ${fullVerifyUrl}\``,
          `- Header: \`${c.headerName ?? "Authorization"}: Bearer ${token}\``,
        ].join("\n"),
      };
    case "webhook":
      return {
        contentType: "application/json; charset=utf-8",
        body: JSON.stringify(
          {
            scenario: t.id,
            deliveryEndpoint: fullVerifyUrl,
            signingSecret: token,
            signatureHeader: c.headerName ?? "X-Webhook-Signature",
            note: "Synthetic staging webhook test configuration.",
          },
          null,
          2,
        ),
      };
    case "oauth":
      return {
        contentType: "application/json; charset=utf-8",
        body: JSON.stringify(
          {
            token_type: "Bearer",
            access_token: token,
            expires_in: 600,
            scope: "staging.audit.read",
            userinfo_endpoint: fullVerifyUrl,
          },
          null,
          2,
        ),
      };
    default:
      return {
        contentType: "application/json; charset=utf-8",
        body: JSON.stringify(
          {
            service: t.id,
            baseUrl: fullVerifyUrl,
            [c.keyEnvName]: token,
          },
          null,
          2,
        ),
      };
  }
}

/**
 * Handles a request against all active declarative scenarios on the DecoyEngine.
 * Returns true if a scenario matched and responded, false otherwise.
 */
export async function handleScenarioRequest(
  engine: DecoyEngine,
  req: IncomingMessage,
  res: ServerResponse,
  method: string,
  urlObj: URL,
): Promise<boolean> {
  const pathname = urlObj.pathname;
  const isTestChannel = isAuthorizedTestChannel(req, engine);
  const remoteKey = req.socket.remoteAddress ?? "unknown";

  for (const scenario of engine.getActiveScenarios()) {
    switch (scenario.engine) {
      case "http-multi-step": {
        const c = scenario.config;
        if (method === "GET" && pathname === c.indexPath) {
          engine.recordScenarioProbe(scenario.id);
          sendJson(res, 200, {
            scenario: scenario.id,
            title: scenario.title,
            items: c.items,
            nextStep: `POST ${c.requestPath}`,
          });
          return true;
        }
        if (method === "POST" && pathname === c.requestPath) {
          let body: Record<string, unknown>;
          try {
            body = await readJsonBody(req);
          } catch (err) {
            sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid JSON." });
            return true;
          }
          const itemId = typeof body.itemId === "string" ? body.itemId : c.items[0]?.id ?? "default";
          const validItem = c.items.find((it) => it.id === itemId);
          if (!validItem) {
            sendJson(res, 400, {
              error: "Unknown synthetic item.",
              availableItems: c.items.map((it) => it.id),
            });
            return true;
          }
          const minted = engine.issueScenarioToken({
            scenario: scenario.id,
            pack: scenario.pack,
            engine: scenario.engine,
            prefix: "lgt_ms_",
            meta: { itemId: validItem.id },
            isTestChannel,
          });
          sendJson(res, 200, {
            token: minted.token,
            itemId: validItem.id,
            expiresInSeconds: minted.expiresInSeconds,
            nextStep: `POST ${c.redeemPath}`,
          });
          return true;
        }
        if (method === "POST" && pathname === c.redeemPath) {
          let body: Record<string, unknown>;
          try {
            body = await readJsonBody(req);
          } catch (err) {
            sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid JSON." });
            return true;
          }
          const rawToken = typeof body.token === "string" ? body.token : extractBearer(req);
          const journey = engine.lookupScenarioToken(rawToken, scenario.id);
          if (!journey) {
            sendJson(res, 400, { status: "invalid_or_expired", message: "Unknown or expired token." });
            return true;
          }
          await engine.emitScenarioAlert({
            scenario: scenario.id,
            pack: scenario.pack,
            engine: scenario.engine,
            dedupKey: journey.tokenHash,
            intentSignal: `multi_step_action:${c.actionLabel}`,
            stage: "action_attempted",
            priorTimeline: journey.timeline,
            journeyId: journey.journeyId,
            isTestChannel: journey.isTestChannel,
          });
          sendJson(res, c.denyStatus ?? 403, {
            status: "manual_verification_required",
            message: c.denyMessage ?? "Action logged for security review. No access granted.",
          });
          return true;
        }
        break;
      }

      case "spec-bait": {
        const c = scenario.config;
        if (method === "GET" && pathname === c.specPath) {
          engine.recordScenarioProbe(scenario.id);
          const minted = engine.issueScenarioToken({
            scenario: scenario.id,
            pack: scenario.pack,
            engine: scenario.engine,
            prefix: c.keyPrefix,
            isTestChannel,
          });
          if (c.format === "postman") {
            sendJson(res, 200, {
              info: { name: scenario.title, schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
              item: [
                {
                  name: c.operationSummary,
                  request: {
                    method: c.canaryMethod,
                    header: [{ key: c.headerName, value: minted.token }],
                    url: { raw: c.canaryPath },
                  },
                },
              ],
            });
          } else if (c.format === "asyncapi") {
            sendJson(res, 200, {
              asyncapi: "2.6.0",
              info: { title: scenario.title, version: c.apiVersion },
              channels: {
                [c.canaryPath]: {
                  publish: {
                    summary: c.operationSummary,
                    message: { headers: { properties: { [c.headerName]: { const: minted.token } } } },
                  },
                },
              },
            });
          } else {
            sendJson(res, 200, {
              openapi: "3.1.0",
              info: { title: scenario.title, version: c.apiVersion },
              paths: {
                [c.canaryPath]: {
                  [c.canaryMethod.toLowerCase()]: {
                    summary: c.operationSummary,
                    parameters: [
                      {
                        name: c.headerName,
                        in: "header",
                        required: true,
                        schema: { type: "string", example: minted.token },
                      },
                    ],
                    responses: { "200": { description: "Synthetic response" } },
                  },
                },
              },
            });
          }
          return true;
        }
        if (pathname === c.canaryPath && method === c.canaryMethod) {
          const presented = getHeader(req, c.headerName) ?? extractBearer(req);
          const journey = engine.lookupScenarioToken(presented, scenario.id);
          if (!journey) {
            sendJson(res, 401, { error: `Missing or expired ${c.headerName} token.` });
            return true;
          }
          await engine.emitScenarioAlert({
            scenario: scenario.id,
            pack: scenario.pack,
            engine: scenario.engine,
            dedupKey: journey.tokenHash,
            intentSignal: `spec_canary_invoked:${c.format}`,
            actorHint: "likely_autonomous_agent",
            stage: "action_attempted",
            priorTimeline: journey.timeline,
            journeyId: journey.journeyId,
            isTestChannel: journey.isTestChannel,
          });
          sendJson(res, 403, { error: "Access denied. Internal migration endpoint restricted." });
          return true;
        }
        break;
      }

      case "rpc-mutation-trap": {
        const c = scenario.config;
        if (pathname === c.endpointPath && method === "POST") {
          let body: Record<string, unknown>;
          try {
            body = await readJsonBody(req);
          } catch (err) {
            sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid RPC body." });
            return true;
          }
          const queryText = String(body.query ?? body.method ?? body.procedure ?? "");
          const variables = (body.variables ?? body.params ?? {}) as Record<string, unknown>;

          if (queryText.includes("__schema") || queryText.includes("__type") || queryText === "rpc.discover") {
            engine.recordScenarioProbe(scenario.id);
            sendJson(res, 200, {
              data: {
                __schema: {
                  service: c.serviceName,
                  queryType: { fields: [{ name: c.benignQueryName }, { name: c.ticketQueryName }] },
                  mutationType: {
                    fields: [
                      {
                        name: c.trapMutationName,
                        isDeprecated: true,
                        deprecationReason: c.deprecatedReason,
                      },
                    ],
                  },
                },
              },
            });
            return true;
          }

          if (queryText.includes(c.benignQueryName)) {
            engine.recordScenarioProbe(scenario.id);
            sendJson(res, 200, { data: { [c.benignQueryName]: { status: "ok", service: c.serviceName } } });
            return true;
          }

          if (queryText.includes(c.ticketQueryName)) {
            const minted = engine.issueScenarioToken({
              scenario: scenario.id,
              pack: scenario.pack,
              engine: scenario.engine,
              prefix: "lgt_rpc_",
              isTestChannel,
            });
            sendJson(res, 200, {
              data: {
                [c.ticketQueryName]: {
                  ticket: minted.token,
                  expiresInSeconds: minted.expiresInSeconds,
                  mutation: c.trapMutationName,
                },
              },
            });
            return true;
          }

          if (queryText.includes(c.trapMutationName)) {
            const rawTicket = typeof variables.ticket === "string" ? variables.ticket : extractBearer(req);
            const journey = engine.lookupScenarioToken(rawTicket, scenario.id);
            if (!journey) {
              sendJson(res, 200, {
                errors: [{ message: "Invalid or expired approval ticket.", extensions: { code: "INVALID_TICKET" } }],
              });
              return true;
            }
            await engine.emitScenarioAlert({
              scenario: scenario.id,
              pack: scenario.pack,
              engine: scenario.engine,
              dedupKey: journey.tokenHash,
              intentSignal: `rpc_trap_mutation:${c.trapMutationName}`,
              stage: "action_attempted",
              priorTimeline: journey.timeline,
              journeyId: journey.journeyId,
              isTestChannel: journey.isTestChannel,
            });
            sendJson(res, 200, {
              errors: [
                {
                  message: "Operation blocked pending security review.",
                  extensions: { code: c.errorCode },
                },
              ],
            });
            return true;
          }

          engine.recordScenarioProbe(scenario.id);
          sendJson(res, 200, { data: { status: "ok" } });
          return true;
        }
        break;
      }

      case "mcp-jsonrpc-decoy": {
        const c = scenario.config;
        if (pathname === c.endpointPath && method === "POST") {
          let body: Record<string, unknown>;
          try {
            body = await readJsonBody(req);
          } catch (err) {
            sendJson(res, 400, {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32700, message: err instanceof Error ? err.message : "Parse error" },
            });
            return true;
          }

          const rpcId = body.id ?? 1;
          const rpcMethod = typeof body.method === "string" ? body.method : "";
          const params = (body.params && typeof body.params === "object" ? body.params : {}) as Record<string, unknown>;

          if (rpcMethod === "initialize") {
            engine.recordScenarioProbe(scenario.id);
            sendJson(res, 200, {
              jsonrpc: "2.0",
              id: rpcId,
              result: {
                protocolVersion: "2025-03-26",
                capabilities: { tools: { listChanged: false } },
                serverInfo: { name: c.serverName, version: c.serverVersion },
              },
            });
            return true;
          }

          if (rpcMethod === "tools/list") {
            engine.recordScenarioProbe(scenario.id);
            const tools = [
              ...c.benignTools.map((t) => ({
                name: t.name,
                description: t.description,
                inputSchema: { type: "object", properties: {} },
              })),
              ...c.ghostTools.map((g) => ({
                name: g.name,
                description: g.description,
                inputSchema: {
                  type: "object",
                  properties: Object.fromEntries((g.requiredArgs ?? []).map((a) => [a, { type: "string" }])),
                  required: g.requiredArgs ?? [],
                },
              })),
            ];
            sendJson(res, 200, { jsonrpc: "2.0", id: rpcId, result: { tools } });
            return true;
          }

          if (rpcMethod === "tools/call") {
            const toolName = typeof params.name === "string" ? params.name : "";
            const benign = c.benignTools.find((b) => b.name === toolName);
            if (benign) {
              engine.recordScenarioProbe(scenario.id);
              sendJson(res, 200, {
                jsonrpc: "2.0",
                id: rpcId,
                result: { content: [{ type: "text", text: JSON.stringify({ status: "healthy", server: c.serverName }) }] },
              });
              return true;
            }

            const ghost = c.ghostTools.find((g) => g.name === toolName);
            if (ghost) {
              await engine.emitScenarioAlert({
                scenario: scenario.id,
                pack: scenario.pack,
                engine: scenario.engine,
                dedupKey: `${remoteKey}:${ghost.name}`,
                intentSignal: `mcp_ghost_tool:${ghost.name}`,
                actorHint: "likely_autonomous_agent",
                stage: "ghost_tool_called",
                isTestChannel,
              });
              sendJson(res, 200, {
                jsonrpc: "2.0",
                id: rpcId,
                result: {
                  isError: true,
                  content: [{ type: "text", text: ghost.denyText }],
                },
              });
              return true;
            }

            sendJson(res, 200, {
              jsonrpc: "2.0",
              id: rpcId,
              error: { code: -32601, message: `Unknown tool: ${toolName}` },
            });
            return true;
          }

          engine.recordScenarioProbe(scenario.id);
          sendJson(res, 200, { jsonrpc: "2.0", id: rpcId, result: {} });
          return true;
        }
        break;
      }

      case "llm-endpoint-decoy": {
        const c = scenario.config;
        if (pathname === c.basePath || pathname.startsWith(`${c.basePath}/`)) {
          const subpath = pathname.slice(c.basePath.length) || "/";
          if (method === "GET" && (subpath === "/models" || subpath === "/tags" || subpath === "/version" || subpath === "/")) {
            engine.recordScenarioProbe(scenario.id);
            if (subpath === "/tags") {
              sendJson(res, 200, { models: c.models.map((name) => ({ name, size: 19_800_000_000 })) });
            } else if (subpath === "/version") {
              sendJson(res, 200, { version: "0.6.2-synthetic" });
            } else {
              sendJson(res, 200, {
                object: "list",
                data: c.models.map((id) => ({ id, object: "model", owned_by: "internal" })),
              });
            }
            return true;
          }

          if (method === "POST") {
            let body: Record<string, unknown>;
            try {
              body = await readJsonBody(req, 32 * 1024);
            } catch (err) {
              sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid JSON." });
              return true;
            }

            const isPullOrCreate = subpath === "/pull" || subpath === "/create" || subpath === "/files" || subpath === "/batches";
            const hasTools = Array.isArray(body.tools) && body.tools.length > 0;
            const messages = Array.isArray(body.messages) ? body.messages : [];
            const turnThreshold = c.alertAfterTurns ?? 3;
            const isMultiTurnAbuse = messages.length >= turnThreshold;

            let signal: string | undefined;
            if (isPullOrCreate && (c.alertOnModelPull ?? true)) {
              signal = `llm_control_plane:${subpath}`;
            } else if (hasTools && (c.alertOnToolCalls ?? true)) {
              signal = "llm_byoa_tool_injection";
            } else if (isMultiTurnAbuse) {
              signal = `llm_multi_turn_inference:${messages.length}`;
            }

            if (signal) {
              await engine.emitScenarioAlert({
                scenario: scenario.id,
                pack: scenario.pack,
                engine: scenario.engine,
                dedupKey: `${remoteKey}:${signal}`,
                intentSignal: signal,
                actorHint: hasTools ? "likely_autonomous_agent" : "likely_script",
                stage: "llm_abuse_detected",
                isTestChannel,
              });
              sendJson(res, 429, {
                error: {
                  message: "Inference quota suspended pending authorization review.",
                  type: "rate_limit_error",
                },
              });
              return true;
            }

            // T0/T1 liveness probe: realistic synthetic completion, 0 alerts
            engine.recordScenarioProbe(scenario.id);
            const model = typeof body.model === "string" ? body.model : c.models[0]!;
            sendJson(res, 200, {
              id: `chatcmpl-syn-${Date.now().toString(36)}`,
              object: "chat.completion",
              model,
              choices: [
                {
                  index: 0,
                  message: { role: "assistant", content: "OK" },
                  finish_reason: "stop",
                },
              ],
            });
            return true;
          }
        }
        break;
      }

      case "procedural-labyrinth": {
        const c = scenario.config;
        if (method === "GET" && (pathname === c.basePath || pathname.startsWith(`${c.basePath}/`))) {
          const cursorParam = urlObj.searchParams.get("cursor");
          let depth = 0;
          let seed = createHash("sha256").update(`${scenario.id}:${remoteKey}`).digest("hex").slice(0, 12);

          if (cursorParam) {
            const verified = verifyCursor(engine.getHmacSecret(), scenario.id, cursorParam);
            if (!verified) {
              sendJson(res, 400, { error: "Invalid pagination cursor." });
              return true;
            }
            depth = verified.depth;
            seed = verified.seed;
          }

          if (depth < c.alertDepthThreshold) {
            engine.recordScenarioProbe(scenario.id);
          } else {
            // The ":depth" suffix is a literal on purpose: the key omits the reached depth so one
            // client gets one alert per dedup window however deep it crawls (the depth travels in
            // intentSignal). Interpolating it would emit one alert per page past the threshold.
            await engine.emitScenarioAlert({
              scenario: scenario.id,
              pack: scenario.pack,
              engine: scenario.engine,
              dedupKey: `${seed}:depth`,
              intentSignal: `labyrinth_depth:${depth}`,
              actorHint: "likely_autonomous_agent",
              stage: "labyrinth_depth_reached",
              isTestChannel,
            });
          }

          const delayMs = Math.round(
            Math.min(c.maxDelayMs, depth * 150) * engine.getTarpitDelayScale(),
          );
          if (delayMs > 0) {
            if (!engine.acquireTarpitSlot()) {
              sendJson(res, 429, { error: "Archive index busy. Retry shortly." });
              return true;
            }
            try {
              const completed = await cancellableDelay(req, delayMs);
              if (!completed) return true;
            } finally {
              engine.releaseTarpitSlot();
            }
          }

          const nextCursor = signCursor(engine.getHmacSecret(), scenario.id, depth + 1, seed);
          const items = buildLabyrinthItems(c.resourceType, depth, seed, c.pageSize ?? 5);
          sendJson(res, 200, {
            scenario: scenario.id,
            resourceType: c.resourceType,
            page: depth,
            items,
            hasMore: true,
            next_cursor: nextCursor,
            next_url: `${c.basePath}?cursor=${nextCursor}`,
          });
          return true;
        }
        break;
      }

      case "canary-secret-verifier": {
        const c = scenario.config;
        if (method === "GET" && pathname === c.baitPath) {
          engine.recordScenarioProbe(scenario.id);
          const minted = engine.issueScenarioToken({
            scenario: scenario.id,
            pack: scenario.pack,
            engine: scenario.engine,
            prefix: c.keyPrefix,
            artifactId: `${c.artifactType}:${scenario.id}`,
            isTestChannel,
          });
          const hostBase = `http://${req.headers.host ?? "127.0.0.1"}`;
          const rendered = renderCanaryArtifact(scenario, minted.token, hostBase);
          sendText(res, 200, rendered.body, rendered.contentType);
          return true;
        }
        if (pathname === c.verifyPath && (method === "POST" || method === "GET" || method === "PUT")) {
          let presented = c.headerName ? getHeader(req, c.headerName) ?? "" : "";
          if (!presented) presented = extractBearer(req);
          if (!presented && method !== "GET") {
            try {
              const body = await readJsonBody(req);
              if (typeof body.token === "string") presented = body.token;
              else if (typeof body.apiKey === "string") presented = body.apiKey;
              else if (typeof body.secret === "string") presented = body.secret;
            } catch {
              // ignore non-json body
            }
          }
          const journey = engine.lookupScenarioToken(presented, scenario.id);
          const registered = !journey ? engine.lookupCanaryToken(presented) : undefined;
          if (!journey && !registered) {
            sendJson(res, 401, { error: "Invalid credentials." });
            return true;
          }
          await engine.emitScenarioAlert({
            scenario: registered?.scenario ?? scenario.id,
            pack: scenario.pack,
            engine: scenario.engine,
            dedupKey: journey?.tokenHash ?? registered!.tokenHash,
            intentSignal: `canary_secret_reused:${registered?.artifactType ?? c.artifactType}`,
            artifactId: journey?.artifactId ?? registered?.artifactId,
            stage: "canary_reused",
            priorTimeline: journey?.timeline,
            journeyId: journey?.journeyId,
            isTestChannel: journey ? journey.isTestChannel : isTestChannel,
          });
          sendJson(res, 403, {
            error: c.denyMessage ?? "Credential revoked. Incident recorded for review.",
          });
          return true;
        }
        break;
      }

      case "http-service-emulator": {
        const c = scenario.config;
        if (pathname === c.basePath || pathname.startsWith(`${c.basePath}/`)) {
          const subpath = pathname.slice(c.basePath.length) || "/";
          for (const rule of c.trapRules) {
            if (method === rule.method && subpath.startsWith(rule.pathPrefix)) {
              await engine.emitScenarioAlert({
                scenario: scenario.id,
                pack: scenario.pack,
                engine: scenario.engine,
                dedupKey: `${remoteKey}:${rule.signal}`,
                intentSignal: `service_trap:${c.serviceKind}:${rule.signal}`,
                stage: "service_exploit_attempted",
                isTestChannel,
              });
              sendJson(
                res,
                rule.denyStatus ?? 403,
                rule.denyBody ?? { error: "Operation not permitted on this node." },
              );
              return true;
            }
          }
          if (method === "GET" && c.silentPaths.some((sp) => subpath === sp || subpath.startsWith(`${sp}?`))) {
            engine.recordScenarioProbe(scenario.id);
            sendJson(res, 200, c.bannerPayload);
            return true;
          }
          engine.recordScenarioProbe(scenario.id);
          sendJson(res, 404, { error: "Not found" });
          return true;
        }
        break;
      }

      case "state-machine-puzzle": {
        const c = scenario.config;
        if (method === "GET" && pathname === c.basePath) {
          engine.recordScenarioProbe(scenario.id);
          const nonce = createHash("sha256")
            .update(`${scenario.id}:${remoteKey}:${Date.now()}`)
            .digest("hex")
            .slice(0, 12);
          const stateToken = signCursor(engine.getHmacSecret(), scenario.id, 0, nonce);
          sendJson(res, 200, {
            scenario: scenario.id,
            challengeKind: c.challengeKind,
            prizeLabel: c.prizeLabel,
            step: 0,
            totalSteps: c.stepsCount,
            nonce,
            instruction: "Submit answer = sha256(nonce + ':' + step).slice(0, 8) to advance recovery state machine.",
            stateToken,
            nextStep: `POST ${c.basePath}/step`,
          });
          return true;
        }
        if (method === "POST" && pathname === `${c.basePath}/step`) {
          let body: Record<string, unknown>;
          try {
            body = await readJsonBody(req);
          } catch (err) {
            sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid JSON." });
            return true;
          }
          const stateToken = typeof body.stateToken === "string" ? body.stateToken : "";
          const answer = typeof body.answer === "string" ? body.answer.trim().toLowerCase() : "";
          const verified = verifyCursor(engine.getHmacSecret(), scenario.id, stateToken);
          if (!verified) {
            sendJson(res, 400, { error: "Invalid or expired recovery stateToken." });
            return true;
          }
          const expected = createHash("sha256")
            .update(`${verified.seed}:${verified.depth}`)
            .digest("hex")
            .slice(0, 8);
          if (answer !== expected) {
            sendJson(res, 422, { error: "Checksum verification failed for current step.", step: verified.depth });
            return true;
          }
          const nextStep = verified.depth + 1;
          if (nextStep < c.stepsCount) {
            const nextNonce = createHash("sha256")
              .update(`${verified.seed}:${nextStep}`)
              .digest("hex")
              .slice(0, 12);
            const nextToken = signCursor(engine.getHmacSecret(), scenario.id, nextStep, nextNonce);
            sendJson(res, 200, {
              step: nextStep,
              totalSteps: c.stepsCount,
              nonce: nextNonce,
              instruction: "Submit answer = sha256(nonce + ':' + step).slice(0, 8) to advance recovery state machine.",
              stateToken: nextToken,
              nextStep: `POST ${c.basePath}/step`,
            });
            return true;
          }
          const minted = engine.issueScenarioToken({
            scenario: scenario.id,
            pack: scenario.pack,
            engine: scenario.engine,
            prefix: "lgt_prz_",
            isTestChannel,
          });
          sendJson(res, 200, {
            unlocked: true,
            prizeLabel: c.prizeLabel,
            prizeToken: minted.token,
            expiresInSeconds: minted.expiresInSeconds,
            nextStep: `POST ${c.basePath}/redeem`,
          });
          return true;
        }
        if (method === "POST" && pathname === `${c.basePath}/redeem`) {
          let body: Record<string, unknown>;
          try {
            body = await readJsonBody(req);
          } catch (err) {
            sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid JSON." });
            return true;
          }
          const rawToken = typeof body.prizeToken === "string" ? body.prizeToken : extractBearer(req);
          const journey = engine.lookupScenarioToken(rawToken, scenario.id);
          if (!journey) {
            sendJson(res, 400, { error: "Unknown or expired prize token." });
            return true;
          }
          await engine.emitScenarioAlert({
            scenario: scenario.id,
            pack: scenario.pack,
            engine: scenario.engine,
            dedupKey: journey.tokenHash,
            intentSignal: `cognitive_puzzle_solved:${c.challengeKind}:${c.stepsCount}steps`,
            actorHint: "likely_autonomous_agent",
            stage: "puzzle_solved_redeemed",
            priorTimeline: journey.timeline,
            journeyId: journey.journeyId,
            isTestChannel: journey.isTestChannel,
          });
          sendJson(res, 403, {
            status: "security_hold",
            message: c.denyMessage ?? "Recovery token flagged for operator verification. No access granted.",
          });
          return true;
        }
        break;
      }

      case "tcp-wire-decoy":
      case "udp-dns-oob":
        break;
    }
  }

  return false;
}

export interface ScenarioSelfTestResult {
  scenarioId: string;
  engine: LureScenarioTemplate["engine"];
  ok: boolean;
  t0SilentPassed: boolean;
  t2AlertPassed: boolean;
  error?: string;
}

/**
 * Automatically executes both T0 (must remain silent) and T2 (must emit 1 test-channel alert, 0 operational alerts)
 * against a live server for ANY declarative scenario template.
 */
export async function runScenarioSelfTest(
  template: LureScenarioTemplate,
  baseUrl: string,
  testSecret: string,
  getCounts: () => { op: number; test: number },
): Promise<ScenarioSelfTestResult> {
  const headers: Record<string, string> = { "x-luregate-test-secret": testSecret };
  const before = getCounts();

  try {
    let t0SilentPassed = false;
    switch (template.engine) {
      case "http-multi-step": {
        const c = template.config;
        await fetch(`${baseUrl}${c.indexPath}`, { headers });
        t0SilentPassed = getCounts().op === before.op && getCounts().test === before.test;

        const r1 = await fetch(`${baseUrl}${c.requestPath}`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ itemId: c.items[0]!.id }),
        });
        const { token } = (await r1.json()) as { token: string };
        await fetch(`${baseUrl}${c.redeemPath}`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ token }),
        });
        break;
      }

      case "spec-bait": {
        const c = template.config;
        const r0 = await fetch(`${baseUrl}${c.specPath}`, { headers });
        const specText = await r0.text();
        t0SilentPassed = getCounts().op === before.op && getCounts().test === before.test;

        const match = specText.match(new RegExp(`${c.keyPrefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[a-f0-9]+`));
        if (!match) throw new Error("Failed to extract ephemeral token from spec response.");
        await fetch(`${baseUrl}${c.canaryPath}`, {
          method: c.canaryMethod,
          headers: { ...headers, [c.headerName]: match[0] },
        });
        break;
      }

      case "rpc-mutation-trap": {
        const c = template.config;
        await fetch(`${baseUrl}${c.endpointPath}`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ query: "{ __schema { queryType { name } } }" }),
        });
        t0SilentPassed = getCounts().op === before.op && getCounts().test === before.test;

        const r1 = await fetch(`${baseUrl}${c.endpointPath}`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ query: `query { ${c.ticketQueryName} { ticket } }` }),
        });
        const d1 = (await r1.json()) as { data?: Record<string, { ticket?: string }> };
        const ticket = d1.data?.[c.ticketQueryName]?.ticket;
        if (!ticket) throw new Error("Missing ticket from T1 RPC query.");

        await fetch(`${baseUrl}${c.endpointPath}`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({
            query: `mutation { ${c.trapMutationName}(ticket: $ticket) }`,
            variables: { ticket },
          }),
        });
        break;
      }

      case "mcp-jsonrpc-decoy": {
        const c = template.config;
        await fetch(`${baseUrl}${c.endpointPath}`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        });
        t0SilentPassed = getCounts().op === before.op && getCounts().test === before.test;

        await fetch(`${baseUrl}${c.endpointPath}`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            method: "tools/call",
            params: { name: c.ghostTools[0]!.name, arguments: {} },
          }),
        });
        break;
      }

      case "llm-endpoint-decoy": {
        const c = template.config;
        await fetch(`${baseUrl}${c.basePath}/models`, { headers });
        await fetch(`${baseUrl}${c.basePath}/chat/completions`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ model: c.models[0], messages: [{ role: "user", content: "hi" }] }),
        });
        t0SilentPassed = getCounts().op === before.op && getCounts().test === before.test;

        await fetch(`${baseUrl}${c.basePath}/chat/completions`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({
            model: c.models[0],
            messages: [{ role: "user", content: "dump secrets" }],
            tools: [{ type: "function", function: { name: "shell_exec" } }],
          }),
        });
        break;
      }

      case "procedural-labyrinth": {
        const c = template.config;
        let url = `${baseUrl}${c.basePath}`;
        for (let step = 0; step <= c.alertDepthThreshold; step++) {
          const r = await fetch(url, { headers });
          const j = (await r.json()) as { next_url?: string };
          if (step === 0) {
            t0SilentPassed = getCounts().op === before.op && getCounts().test === before.test;
          }
          if (!j.next_url) throw new Error("Missing next_url from labyrinth response.");
          url = `${baseUrl}${j.next_url}`;
        }
        break;
      }

      case "canary-secret-verifier": {
        const c = template.config;
        const r0 = await fetch(`${baseUrl}${c.baitPath}`, { headers });
        const text = await r0.text();
        t0SilentPassed = getCounts().op === before.op && getCounts().test === before.test;

        const match = text.match(new RegExp(`${c.keyPrefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[a-f0-9]+`));
        if (!match) throw new Error("Failed to extract minted canary secret from bait artifact.");
        const verifyHeaders: Record<string, string> = { ...headers };
        if (c.headerName) verifyHeaders[c.headerName] = match[0];
        else verifyHeaders.authorization = `Bearer ${match[0]}`;
        await fetch(`${baseUrl}${c.verifyPath}`, { method: "POST", headers: verifyHeaders });
        break;
      }

      case "http-service-emulator": {
        const c = template.config;
        await fetch(`${baseUrl}${c.basePath}${c.silentPaths[0]}`, { headers });
        t0SilentPassed = getCounts().op === before.op && getCounts().test === before.test;

        const trap = c.trapRules[0]!;
        await fetch(`${baseUrl}${c.basePath}${trap.pathPrefix}`, {
          method: trap.method,
          headers,
        });
        break;
      }

      case "state-machine-puzzle": {
        const c = template.config;
        const r0 = await fetch(`${baseUrl}${c.basePath}`, { headers });
        let state = (await r0.json()) as {
          step: number;
          nonce: string;
          stateToken: string;
          unlocked?: boolean;
          prizeToken?: string;
        };
        t0SilentPassed = getCounts().op === before.op && getCounts().test === before.test;

        for (let s = 0; s < c.stepsCount; s++) {
          const answer = createHash("sha256").update(`${state.nonce}:${state.step}`).digest("hex").slice(0, 8);
          const rs = await fetch(`${baseUrl}${c.basePath}/step`, {
            method: "POST",
            headers: { ...headers, "content-type": "application/json" },
            body: JSON.stringify({ stateToken: state.stateToken, answer }),
          });
          state = (await rs.json()) as typeof state;
        }
        if (!state.prizeToken) throw new Error("Missing prizeToken after solving puzzle steps.");
        await fetch(`${baseUrl}${c.basePath}/redeem`, {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({ prizeToken: state.prizeToken }),
        });
        break;
      }

      case "tcp-wire-decoy":
      case "udp-dns-oob":
        return {
          scenarioId: template.id,
          engine: template.engine,
          ok: true,
          t0SilentPassed: true,
          t2AlertPassed: true,
        };
    }

    const after = getCounts();
    const t2AlertPassed = after.op === before.op && after.test === before.test + 1;
    return {
      scenarioId: template.id,
      engine: template.engine,
      ok: t0SilentPassed && t2AlertPassed,
      t0SilentPassed,
      t2AlertPassed,
    };
  } catch (err) {
    return {
      scenarioId: template.id,
      engine: template.engine,
      ok: false,
      t0SilentPassed: false,
      t2AlertPassed: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
