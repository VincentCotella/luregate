// Disposable loopback HTTP adapter for observing synthetic invoice API access as alice, bob, or visitor.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";

import { INVOICE_ACTORS, InvoiceDatabaseError } from "./read-postgres.mjs";

export const API_ROUTE_PATH = "/api/invoices";

export const API_ALLOWED_FIELDS = Object.freeze(["id", "reference", "amount_cents"]);

export const API_SCENARIOS = Object.freeze([
  "correct",
  "api-leak",
  "missing-owner",
  "unexpected-field",
  "deny-all",
]);

const API_SCENARIO_SET = new Set(API_SCENARIOS);
const OBSERVATION_ACTOR_IDS = Object.freeze(["alice", "bob", "visitor"]);
const AUTHENTICATED_ACTOR_IDS = Object.freeze(["alice", "bob"]);

const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_RESPONSE_BYTES = 64 * 1024;
const BEARER_HEADER_RE = /^Bearer ([A-Za-z0-9_-]{16,128})$/;
const FIELD_NAME_RE = /^[a-zA-Z0-9_.-]{1,64}$/;

const SAFE_READ_ERROR_CODES = new Set([
  "MISSING_PREREQUISITES",
  "INVALID_ROLE",
  "MISSING_SEED",
  "INVALID_SESSION",
  "QUERY_FAILED",
  "CLUSTER_ERROR",
  "DATABASE_CLOSED",
  "INVALID_ACTOR",
]);

const SAFE_OBSERVATION_ERROR_CODES = new Set([
  ...SAFE_READ_ERROR_CODES,
  "READ_FAILED",
  "API_ERROR",
  "NOT_FOUND",
  "METHOD_NOT_ALLOWED",
]);

export class InvoiceApiError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = "InvoiceApiError";
    this.code = code;
  }
}

function hashToken(token) {
  return createHash("sha256").update(token, "utf8").digest();
}

function mintSyntheticSessions() {
  const sessions = new Map();
  const tokens = {
    alice: randomBytes(32).toString("base64url"),
    bob: randomBytes(32).toString("base64url"),
    visitor: null,
  };
  for (const identityId of AUTHENTICATED_ACTOR_IDS) {
    const actor = INVOICE_ACTORS[identityId];
    sessions.set(identityId, Object.freeze({
      identityId: actor.id,
      userId: actor.sub,
      role: actor.role,
      tokenHash: hashToken(tokens[identityId]),
    }));
  }
  return {
    sessions,
    tokens: Object.freeze(tokens),
  };
}

function verifyRequestSession(req, sessions) {
  const header = req.headers.authorization;
  if (header === undefined) {
    return { ok: true, session: null };
  }
  if (typeof header !== "string") {
    return { ok: false, reason: "INVALID_SESSION" };
  }
  const match = BEARER_HEADER_RE.exec(header);
  if (!match) {
    return { ok: false, reason: "INVALID_SESSION" };
  }
  const presentedHash = hashToken(match[1]);
  let matchedSession = null;
  let matchCount = 0;
  for (const session of sessions.values()) {
    const isMatch =
      session.tokenHash.length === presentedHash.length &&
      timingSafeEqual(session.tokenHash, presentedHash);
    if (isMatch) {
      matchedSession = session;
      matchCount += 1;
    }
  }
  if (
    matchCount !== 1 ||
    !matchedSession ||
    matchedSession.role !== "authenticated" ||
    typeof matchedSession.userId !== "string" ||
    matchedSession.userId.length === 0
  ) {
    return { ok: false, reason: "INVALID_SESSION" };
  }
  return { ok: true, session: matchedSession };
}

function sendJson(res, statusCode, body, extraHeaders = {}) {
  const serialized = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Length": Buffer.byteLength(serialized, "utf8"),
    ...extraHeaders,
  });
  res.end(serialized);
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function validateAndNormalizeRows(rows) {
  if (!Array.isArray(rows)) {
    throw new InvoiceApiError("READ_FAILED", "Reader did not return an array of invoice rows.");
  }
  return rows.map((row) => {
    if (
      !isPlainObject(row) ||
      typeof row.id !== "string" ||
      row.id.length === 0 ||
      typeof row.user_id !== "string" ||
      row.user_id.length === 0 ||
      typeof row.reference !== "string" ||
      typeof row.amount_cents !== "number" ||
      !Number.isInteger(row.amount_cents)
    ) {
      throw new InvoiceApiError("READ_FAILED", "Reader returned a malformed invoice row.");
    }
    return {
      id: row.id,
      user_id: row.user_id,
      reference: row.reference,
      amount_cents: row.amount_cents,
    };
  });
}

function classifyReadError(error) {
  if (error instanceof InvoiceDatabaseError && SAFE_READ_ERROR_CODES.has(error.code)) {
    return error.code;
  }
  return "READ_FAILED";
}

function projectPublicInvoice(row) {
  return {
    id: row.id,
    reference: row.reference,
    amount_cents: row.amount_cents,
  };
}

function projectInvoiceWithOwnerId(row) {
  return {
    id: row.id,
    user_id: row.user_id,
    reference: row.reference,
    amount_cents: row.amount_cents,
  };
}

function assertValidReader(read) {
  if (typeof read !== "function") {
    throw new InvoiceApiError("INVALID_READER", "Expected a read(actor) function.");
  }
}

function assertValidScenario(scenario) {
  if (typeof scenario !== "string" || !API_SCENARIO_SET.has(scenario)) {
    throw new InvoiceApiError(
      "INVALID_SCENARIO",
      `Unknown scenario "${String(scenario)}". Expected one of: ${API_SCENARIOS.join(", ")}.`,
    );
  }
}

async function readRowsForActor(read, actorId) {
  const rows = await read(actorId);
  return validateAndNormalizeRows(rows);
}

async function handleInvoiceScenario(read, scenario, session) {
  if (scenario === "api-leak" && session.identityId === "bob") {
    const aliceRows = await readRowsForActor(read, "alice");
    const bobRows = await readRowsForActor(read, "bob");
    const mergedById = new Map();
    for (const row of [...aliceRows, ...bobRows]) {
      if (!mergedById.has(row.id)) {
        mergedById.set(row.id, row);
      }
    }
    return [...mergedById.values()]
      .sort((a, b) => a.id.localeCompare(b.id))
      .map(projectPublicInvoice);
  }

  const rawRows = await readRowsForActor(read, session.identityId);
  const ownedRows = rawRows
    .filter((row) => row.user_id === session.userId)
    .sort((a, b) => a.id.localeCompare(b.id));

  if (scenario === "correct" || scenario === "api-leak") {
    return ownedRows.map(projectPublicInvoice);
  }
  if (scenario === "missing-owner") {
    return session.identityId === "alice" ? [] : ownedRows.map(projectPublicInvoice);
  }
  if (scenario === "unexpected-field") {
    return ownedRows.map(projectInvoiceWithOwnerId);
  }
  if (scenario === "deny-all") {
    return [];
  }
  throw new InvoiceApiError("INVALID_SCENARIO", `Unsupported scenario "${scenario}".`);
}

function incompleteObservation(identityId, reason) {
  return {
    identityId,
    layer: "api",
    status: "incomplete",
    reason,
  };
}

/**
 * Create a disposable local HTTP server exposing GET /api/invoices for synthetic actors.
 * The server is returned in a non-listening state; bind it strictly to 127.0.0.1 with port 0.
 */
export function createInvoiceApiServer({ read, scenario = "correct", sessions }) {
  assertValidReader(read);
  assertValidScenario(scenario);
  if (!(sessions instanceof Map)) {
    throw new InvoiceApiError("INVALID_SESSION", "Expected a Map of synthetic sessions.");
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (req.url !== API_ROUTE_PATH) {
        sendJson(res, 404, { error: "NOT_FOUND" });
        return;
      }
      if (req.method !== "GET") {
        sendJson(res, 405, { error: "METHOD_NOT_ALLOWED" }, { Allow: "GET" });
        return;
      }

      const authResult = verifyRequestSession(req, sessions);
      if (!authResult.ok) {
        sendJson(res, 401, { error: authResult.reason });
        return;
      }
      if (authResult.session === null) {
        sendJson(res, 401, { invoices: [] });
        return;
      }

      const invoices = await handleInvoiceScenario(read, scenario, authResult.session);
      sendJson(res, 200, { invoices });
    } catch (error) {
      const code = classifyReadError(error);
      const status = code === "INVALID_SESSION" ? 401 : 500;
      if (!res.headersSent) {
        sendJson(res, status, { error: code });
      } else {
        res.destroy();
      }
    }
  });

  server.headersTimeout = 5_000;
  server.requestTimeout = 5_000;
  server.keepAliveTimeout = 1_000;
  return server;
}

function listenLoopback(server) {
  return new Promise((resolve, reject) => {
    const onError = (error) => {
      server.removeListener("listening", onListening);
      reject(new InvoiceApiError("SERVER_ERROR", "Failed to start loopback invoice API server.", { cause: error }));
    };
    const onListening = () => {
      server.removeListener("error", onError);
      const address = server.address();
      if (!address || typeof address !== "object" || address.address !== "127.0.0.1" || address.port <= 0) {
        reject(new InvoiceApiError("SERVER_ERROR", "Invoice API server failed to bind to loopback 127.0.0.1."));
        return;
      }
      resolve(address.port);
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen({ host: "127.0.0.1", port: 0, exclusive: true });
  });
}

function closeServer(server) {
  return new Promise((resolve, reject) => {
    if (!server.listening) {
      resolve();
      return;
    }
    server.closeAllConnections?.();
    server.close((error) => {
      if (error) {
        reject(new InvoiceApiError("CLEANUP_ERROR", "Failed to close loopback invoice API server.", { cause: error }));
        return;
      }
      resolve();
    });
  });
}

function isJsonContentType(headerValue) {
  if (typeof headerValue !== "string") return false;
  const mediaType = headerValue.split(";", 1)[0].trim().toLowerCase();
  return mediaType === "application/json";
}

function parseApiObservationPayload(identityId, statusCode, bodyText, token) {
  if (!bodyText) {
    return incompleteObservation(identityId, "INVALID_RESPONSE_BODY");
  }
  let payload;
  try {
    payload = JSON.parse(bodyText);
  } catch {
    return incompleteObservation(identityId, "INVALID_RESPONSE_BODY");
  }
  if (!isPlainObject(payload)) {
    return incompleteObservation(identityId, "INVALID_RESPONSE_BODY");
  }
  if (typeof payload.error === "string" && !Object.hasOwn(payload, "invoices")) {
    if (SAFE_OBSERVATION_ERROR_CODES.has(payload.error)) {
      return incompleteObservation(identityId, payload.error);
    }
    return incompleteObservation(identityId, statusCode === 401 ? "INVALID_SESSION" : "API_ERROR");
  }
  if (statusCode >= 500 || !Array.isArray(payload.invoices)) {
    return incompleteObservation(identityId, "INVALID_RESPONSE_BODY");
  }

  const rowIdSet = new Set();
  const fieldSet = new Set();
  for (const item of payload.invoices) {
    if (!isPlainObject(item)) {
      return incompleteObservation(identityId, "INVALID_RESPONSE_BODY");
    }
    if (
      typeof item.id !== "string" ||
      item.id.length === 0 ||
      item.id.length > 128 ||
      /\s/.test(item.id)
    ) {
      return incompleteObservation(identityId, "INVALID_RESPONSE_BODY");
    }
    if (typeof token === "string" && token.length > 0 && item.id.includes(token)) {
      return incompleteObservation(identityId, "INVALID_RESPONSE_BODY");
    }
    rowIdSet.add(item.id);
    for (const key of Object.keys(item)) {
      if (!FIELD_NAME_RE.test(key)) {
        return incompleteObservation(identityId, "INVALID_RESPONSE_BODY");
      }
      if (typeof token === "string" && token.length > 0 && key.includes(token)) {
        return incompleteObservation(identityId, "INVALID_RESPONSE_BODY");
      }
      fieldSet.add(key);
    }
  }

  return {
    identityId,
    layer: "api",
    status: "observed",
    rowIds: [...rowIdSet].sort(),
    httpStatus: statusCode,
    fields: [...fieldSet].sort(),
  };
}

/**
 * Send one bounded GET /api/invoices request strictly to 127.0.0.1 without following redirects.
 * Returns a redacted API observation matching the shared observation contract.
 */
export function requestInvoiceObservation({
  port,
  identityId,
  token = null,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxBytes = DEFAULT_MAX_RESPONSE_BYTES,
}) {
  if (!OBSERVATION_ACTOR_IDS.includes(identityId)) {
    return Promise.reject(new InvoiceApiError("INVALID_ACTOR", `Unknown actor "${String(identityId)}".`));
  }
  if (!Number.isInteger(port) || port <= 0 || port > 65_535) {
    return Promise.resolve(incompleteObservation(identityId, "REQUEST_FAILED"));
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (observation) => {
      if (settled) return;
      settled = true;
      resolve(observation);
    };

    const headers = {
      Accept: "application/json",
      Connection: "close",
    };
    if (typeof token === "string" && token.length > 0) {
      headers.Authorization = `Bearer ${token}`;
    }

    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        path: API_ROUTE_PATH,
        method: "GET",
        agent: false,
        timeout: timeoutMs,
        headers,
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        if (statusCode >= 300 && statusCode < 400) {
          finish(incompleteObservation(identityId, "REDIRECT_REJECTED"));
          res.destroy();
          return;
        }
        if (!isJsonContentType(res.headers["content-type"])) {
          finish(incompleteObservation(identityId, "INVALID_CONTENT_TYPE"));
          res.destroy();
          return;
        }
        const rawContentLength = res.headers["content-length"];
        if (typeof rawContentLength === "string" && /^\d+$/.test(rawContentLength.trim())) {
          if (Number(rawContentLength.trim()) > maxBytes) {
            finish(incompleteObservation(identityId, "RESPONSE_TOO_LARGE"));
            res.destroy();
            return;
          }
        }

        const chunks = [];
        let totalBytes = 0;

        res.on("data", (chunk) => {
          if (settled) return;
          totalBytes += chunk.length;
          if (totalBytes > maxBytes) {
            finish(incompleteObservation(identityId, "RESPONSE_TOO_LARGE"));
            res.destroy();
            return;
          }
          chunks.push(chunk);
        });

        res.on("error", () => {
          finish(incompleteObservation(identityId, "REQUEST_FAILED"));
        });

        res.on("aborted", () => {
          finish(incompleteObservation(identityId, "REQUEST_FAILED"));
        });

        res.on("end", () => {
          if (settled) return;
          const bodyText = Buffer.concat(chunks).toString("utf8");
          finish(parseApiObservationPayload(identityId, statusCode, bodyText, token));
        });
      },
    );

    req.on("timeout", () => {
      finish(incompleteObservation(identityId, "REQUEST_TIMEOUT"));
      req.destroy();
    });

    req.on("error", () => {
      finish(incompleteObservation(identityId, "REQUEST_FAILED"));
    });

    req.end();
  });
}

/**
 * Start a disposable loopback invoice API server, mint ephemeral synthetic sessions,
 * run the callback, and guarantee server shutdown even when the callback throws.
 */
export async function withInvoiceApiServer({ read, scenario = "correct" }, callback) {
  assertValidReader(read);
  assertValidScenario(scenario);
  if (typeof callback !== "function") {
    throw new InvoiceApiError("INVALID_CALLBACK", "Expected a callback function.");
  }

  const { sessions, tokens } = mintSyntheticSessions();
  const server = createInvoiceApiServer({ read, scenario, sessions });
  let callbackFailed = false;
  let result;

  try {
    const port = await listenLoopback(server);
    const request = (identityId, options = {}) => {
      const token = Object.hasOwn(options, "token") ? options.token : tokens[identityId] ?? null;
      return requestInvoiceObservation({
        port,
        identityId,
        token,
        timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        maxBytes: options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
      });
    };
    try {
      result = await callback({ server, port, tokens, request });
    } catch (error) {
      callbackFailed = true;
      throw error;
    }
  } finally {
    try {
      await closeServer(server);
    } catch (cleanupError) {
      if (!callbackFailed) {
        throw cleanupError;
      }
    }
  }

  return result;
}

/**
 * Observe GET /api/invoices across alice, bob, and visitor on a disposable loopback server.
 * Always shuts down the server and returns three redacted API observations.
 */
export async function observeInvoiceApi(read, scenario = "correct") {
  assertValidReader(read);
  assertValidScenario(scenario);

  return withInvoiceApiServer({ read, scenario }, async ({ request }) => {
    const observations = [];
    for (const identityId of OBSERVATION_ACTOR_IDS) {
      observations.push(await request(identityId));
    }
    return observations;
  });
}
