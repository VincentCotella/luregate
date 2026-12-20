import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import test from "node:test";

import {
  API_ALLOWED_FIELDS,
  API_ROUTE_PATH,
  API_SCENARIOS,
  InvoiceApiError,
  observeInvoiceApi,
  requestInvoiceObservation,
  withInvoiceApiServer,
} from "./read-api.mjs";
import { InvoiceDatabaseError, SEEDED_INVOICES } from "./read-postgres.mjs";

const ALICE_ROW = SEEDED_INVOICES[0];
const BOB_ROW = SEEDED_INVOICES[1];
const EXPECTED_PUBLIC_FIELDS = ["amount_cents", "id", "reference"];
const EXPECTED_LEAKED_FIELDS = ["amount_cents", "id", "reference", "user_id"];

function createFixtureReader(rowsByActor) {
  const calls = [];
  const read = (actorId) => {
    calls.push(actorId);
    const entry = rowsByActor[actorId];
    if (typeof entry === "function") return entry();
    if (!entry) return [];
    return entry.map((row) => ({ ...row }));
  };
  return { read, calls };
}

function fixedRlsReader() {
  return createFixtureReader({
    alice: [ALICE_ROW],
    bob: [BOB_ROW],
    visitor: [],
  });
}

function brokenRlsReader() {
  return createFixtureReader({
    alice: [ALICE_ROW, BOB_ROW],
    bob: [ALICE_ROW, BOB_ROW],
    visitor: [],
  });
}

function denyAllRlsReader() {
  return createFixtureReader({
    alice: [],
    bob: [],
    visitor: [],
  });
}

function assertNoSensitiveValues(observations, extraSecrets = []) {
  const serialized = JSON.stringify(observations);
  const forbidden = [
    ALICE_ROW.user_id,
    BOB_ROW.user_id,
    ALICE_ROW.reference,
    BOB_ROW.reference,
    String(ALICE_ROW.amount_cents),
    String(BOB_ROW.amount_cents),
    ...extraSecrets,
  ];
  for (const secret of forbidden) {
    assert.equal(serialized.includes(secret), false, `observation must not leak "${secret}"`);
  }
}

function rawLoopbackRequest({ port, method = "GET", path = API_ROUTE_PATH, headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port,
        method,
        path,
        agent: false,
        headers,
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    req.end();
  });
}

function assertPortClosed(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ host: "127.0.0.1", port });
    socket.once("connect", () => {
      socket.destroy();
      resolve(false);
    });
    socket.once("error", () => {
      resolve(true);
    });
  }).then((closed) => {
    assert.equal(closed, true, `expected loopback port ${port} to be closed`);
  });
}

async function withCustomLoopbackServer(handler, fn) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen({ host: "127.0.0.1", port: 0, exclusive: true }, resolve));
  const address = server.address();
  try {
    return await fn({ server, port: address.port });
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
}

test("exports expected demo API constants", () => {
  assert.equal(API_ROUTE_PATH, "/api/invoices");
  assert.deepEqual(API_ALLOWED_FIELDS, ["id", "reference", "amount_cents"]);
  assert.deepEqual(API_SCENARIOS, [
    "correct",
    "api-leak",
    "missing-owner",
    "unexpected-field",
    "deny-all",
  ]);
});

test("scenario 'correct' isolates owners on both fixed and broken DB reads and denies visitor with 401", async () => {
  for (const fixture of [fixedRlsReader(), brokenRlsReader()]) {
    const observations = await observeInvoiceApi(fixture.read, "correct");
    assert.deepEqual(observations, [
      {
        identityId: "alice",
        layer: "api",
        status: "observed",
        rowIds: [ALICE_ROW.id],
        httpStatus: 200,
        fields: EXPECTED_PUBLIC_FIELDS,
      },
      {
        identityId: "bob",
        layer: "api",
        status: "observed",
        rowIds: [BOB_ROW.id],
        httpStatus: 200,
        fields: EXPECTED_PUBLIC_FIELDS,
      },
      {
        identityId: "visitor",
        layer: "api",
        status: "observed",
        rowIds: [],
        httpStatus: 401,
        fields: [],
      },
    ]);
    assert.deepEqual(fixture.calls, ["alice", "bob"]);
    assertNoSensitiveValues(observations);
  }
});

test("scenario 'correct' returns empty observed lists when DB reader returns empty lists", async () => {
  const fixture = denyAllRlsReader();
  const observations = await observeInvoiceApi(fixture.read, "correct");
  assert.deepEqual(observations, [
    { identityId: "alice", layer: "api", status: "observed", rowIds: [], httpStatus: 200, fields: [] },
    { identityId: "bob", layer: "api", status: "observed", rowIds: [], httpStatus: 200, fields: [] },
    { identityId: "visitor", layer: "api", status: "observed", rowIds: [], httpStatus: 401, fields: [] },
  ]);
  assert.deepEqual(fixture.calls, ["alice", "bob"]);
  assertNoSensitiveValues(observations);
});

test("scenario 'api-leak' exposes both invoices to Bob from the injected fixture while keeping Alice and visitor unchanged", async () => {
  const fixture = fixedRlsReader();
  const observations = await observeInvoiceApi(fixture.read, "api-leak");
  assert.deepEqual(observations, [
    {
      identityId: "alice",
      layer: "api",
      status: "observed",
      rowIds: [ALICE_ROW.id],
      httpStatus: 200,
      fields: EXPECTED_PUBLIC_FIELDS,
    },
    {
      identityId: "bob",
      layer: "api",
      status: "observed",
      rowIds: [ALICE_ROW.id, BOB_ROW.id].sort(),
      httpStatus: 200,
      fields: EXPECTED_PUBLIC_FIELDS,
    },
    {
      identityId: "visitor",
      layer: "api",
      status: "observed",
      rowIds: [],
      httpStatus: 401,
      fields: [],
    },
  ]);
  assert.deepEqual(fixture.calls, ["alice", "alice", "bob"]);
  assertNoSensitiveValues(observations);

  // Confirm 'api-leak' derives leaked rows from the injected read fixture, not hardcoded constants.
  const customAlice = { ...ALICE_ROW, id: "cccccccc-cccc-cccc-cccc-cccccccccccc" };
  const customFixture = createFixtureReader({ alice: [customAlice], bob: [BOB_ROW], visitor: [] });
  const customObservations = await observeInvoiceApi(customFixture.read, "api-leak");
  assert.deepEqual(customObservations[1].rowIds, [BOB_ROW.id, customAlice.id].sort());
});

test("scenario 'missing-owner' drops one owner row while keeping the other owner and visitor status intact", async () => {
  const fixture = fixedRlsReader();
  const observations = await observeInvoiceApi(fixture.read, "missing-owner");
  assert.deepEqual(observations, [
    { identityId: "alice", layer: "api", status: "observed", rowIds: [], httpStatus: 200, fields: [] },
    {
      identityId: "bob",
      layer: "api",
      status: "observed",
      rowIds: [BOB_ROW.id],
      httpStatus: 200,
      fields: EXPECTED_PUBLIC_FIELDS,
    },
    { identityId: "visitor", layer: "api", status: "observed", rowIds: [], httpStatus: 401, fields: [] },
  ]);
  assertNoSensitiveValues(observations);
});

test("scenario 'unexpected-field' surfaces user_id field name without leaking its value", async () => {
  const fixture = fixedRlsReader();
  const observations = await observeInvoiceApi(fixture.read, "unexpected-field");
  assert.deepEqual(observations, [
    {
      identityId: "alice",
      layer: "api",
      status: "observed",
      rowIds: [ALICE_ROW.id],
      httpStatus: 200,
      fields: EXPECTED_LEAKED_FIELDS,
    },
    {
      identityId: "bob",
      layer: "api",
      status: "observed",
      rowIds: [BOB_ROW.id],
      httpStatus: 200,
      fields: EXPECTED_LEAKED_FIELDS,
    },
    { identityId: "visitor", layer: "api", status: "observed", rowIds: [], httpStatus: 401, fields: [] },
  ]);
  assertNoSensitiveValues(observations);
});

test("scenario 'deny-all' empties both owner lists while still invoking the reader", async () => {
  const fixture = fixedRlsReader();
  const observations = await observeInvoiceApi(fixture.read, "deny-all");
  assert.deepEqual(observations, [
    { identityId: "alice", layer: "api", status: "observed", rowIds: [], httpStatus: 200, fields: [] },
    { identityId: "bob", layer: "api", status: "observed", rowIds: [], httpStatus: 200, fields: [] },
    { identityId: "visitor", layer: "api", status: "observed", rowIds: [], httpStatus: 401, fields: [] },
  ]);
  assert.deepEqual(fixture.calls, ["alice", "bob"]);
  assertNoSensitiveValues(observations);

  // If the reader fails during deny-all, observation must be incomplete rather than an empty pass.
  const failing = createFixtureReader({
    alice: () => {
      throw new InvoiceDatabaseError("MISSING_SEED", "secret-seed-details");
    },
    bob: [BOB_ROW],
    visitor: [],
  });
  const failingObservations = await observeInvoiceApi(failing.read, "deny-all");
  assert.deepEqual(failingObservations[0], {
    identityId: "alice",
    layer: "api",
    status: "incomplete",
    reason: "MISSING_SEED",
  });
  assertNoSensitiveValues(failingObservations, ["secret-seed-details"]);
});

test("supports async read(actor) functions", async () => {
  const asyncRead = async (actorId) => {
    await Promise.resolve();
    if (actorId === "alice") return [ALICE_ROW];
    if (actorId === "bob") return [BOB_ROW];
    return [];
  };
  const observations = await observeInvoiceApi(asyncRead, "correct");
  assert.equal(observations[0].rowIds[0], ALICE_ROW.id);
  assert.equal(observations[1].rowIds[0], BOB_ROW.id);
  assert.equal(observations[2].httpStatus, 401);
});

test("rejects invalid session tokens without echoing them and maps reader errors to stable incomplete codes", async () => {
  const fixture = fixedRlsReader();
  const forgedToken = "FORGED-TOKEN-SENTINEL-0123456789";

  await withInvoiceApiServer({ read: fixture.read, scenario: "correct" }, async ({ port, request, tokens }) => {
    // Raw HTTP checks for malformed/forged Authorization headers and route/method guards.
    for (const authHeader of [`Bearer ${forgedToken}`, "Basic dXNlcjpwYXNz", "Bearer short"]) {
      const res = await rawLoopbackRequest({
        port,
        headers: { Authorization: authHeader },
      });
      assert.equal(res.statusCode, 401);
      assert.equal(res.headers["cache-control"], "no-store");
      assert.deepEqual(JSON.parse(res.body), { error: "INVALID_SESSION" });
      assert.equal(res.body.includes(forgedToken), false);
    }

    const postRes = await rawLoopbackRequest({ port, method: "POST" });
    assert.equal(postRes.statusCode, 405);
    assert.equal(postRes.headers.allow, "GET");

    const badPathRes = await rawLoopbackRequest({ port, path: "/api/invoices?all=1" });
    assert.equal(badPathRes.statusCode, 404);

    // Observer check with forged token reports incomplete INVALID_SESSION and never leaks tokens.
    const invalidObs = await request("alice", { token: forgedToken });
    assert.deepEqual(invalidObs, {
      identityId: "alice",
      layer: "api",
      status: "incomplete",
      reason: "INVALID_SESSION",
    });
    assertNoSensitiveValues([invalidObs], [forgedToken, tokens.alice, tokens.bob]);

    // Valid token still succeeds and never leaks the session token.
    const validObs = await request("alice");
    assert.equal(validObs.status, "observed");
    assert.deepEqual(validObs.rowIds, [ALICE_ROW.id]);
    assertNoSensitiveValues([validObs], [tokens.alice, tokens.bob]);
  });

  // Reader throwing INVALID_SESSION, generic error, or malformed row produces incomplete observations.
  const errorSecret = "INTERNAL-SECRET-DETAIL-XYZ";
  const errorCases = [
    [() => { throw new InvoiceDatabaseError("INVALID_SESSION", errorSecret); }, "INVALID_SESSION"],
    [() => { throw new Error(errorSecret); }, "READ_FAILED"],
    [() => "not-an-array", "READ_FAILED"],
    [() => [{ id: ALICE_ROW.id, user_id: errorSecret, reference: "X", amount_cents: "100" }], "READ_FAILED"],
  ];

  for (const [aliceHandler, expectedReason] of errorCases) {
    const reader = createFixtureReader({ alice: aliceHandler, bob: [BOB_ROW], visitor: [] });
    const observations = await observeInvoiceApi(reader.read, "correct");
    assert.deepEqual(observations[0], {
      identityId: "alice",
      layer: "api",
      status: "incomplete",
      reason: expectedReason,
    });
    assert.equal(observations[1].status, "observed");
    assert.equal(observations[2].status, "observed");
    assertNoSensitiveValues(observations, [errorSecret]);
  }
});

test("returns incomplete on unreadable responses, redirects, oversized bodies, timeouts, and socket drops", async () => {
  // Redirect target must never be contacted.
  let redirectTargetHits = 0;
  await withCustomLoopbackServer((req, res) => {
    redirectTargetHits += 1;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ invoices: [] }));
  }, async ({ port: targetPort }) => {
    await withCustomLoopbackServer((req, res) => {
      res.writeHead(302, { Location: `http://127.0.0.1:${targetPort}/api/invoices` });
      res.end();
    }, async ({ port }) => {
      const obs = await requestInvoiceObservation({ port, identityId: "alice" });
      assert.deepEqual(obs, {
        identityId: "alice",
        layer: "api",
        status: "incomplete",
        reason: "REDIRECT_REJECTED",
      });
    });
  });
  assert.equal(redirectTargetHits, 0);

  const responseCases = [
    [
      "malformed JSON",
      (req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("{not-json-SECRET");
      },
      "INVALID_RESPONSE_BODY",
    ],
    [
      "non-JSON content type",
      (req, res) => {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("ok");
      },
      "INVALID_CONTENT_TYPE",
    ],
    [
      "missing invoices array",
      (req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ items: [] }));
      },
      "INVALID_RESPONSE_BODY",
    ],
    [
      "malformed invoice row",
      (req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ invoices: [{ id: 123, reference: "SECRET" }] }));
      },
      "INVALID_RESPONSE_BODY",
    ],
    [
      "invalid field name",
      (req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ invoices: [{ id: ALICE_ROW.id, "bad field SECRET": "x" }] }));
      },
      "INVALID_RESPONSE_BODY",
    ],
    [
      "oversized response",
      (req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ invoices: [], pad: "x".repeat(2048) }));
      },
      "RESPONSE_TOO_LARGE",
      { maxBytes: 256 },
    ],
    [
      "oversized chunked response",
      (req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.write('{"invoices":[],"pad":"');
        res.write("x".repeat(512));
        res.end('"}');
      },
      "RESPONSE_TOO_LARGE",
      { maxBytes: 256 },
    ],
    [
      "timeout",
      (req, res) => {
        setTimeout(() => {
          if (!res.destroyed) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ invoices: [] }));
          }
        }, 300).unref();
      },
      "REQUEST_TIMEOUT",
      { timeoutMs: 50 },
    ],
    [
      "abrupt socket close",
      (req, res) => {
        req.socket.destroy();
      },
      "REQUEST_FAILED",
    ],
  ];

  for (const [label, handler, expectedReason, extraOpts = {}] of responseCases) {
    await withCustomLoopbackServer(handler, async ({ port }) => {
      const obs = await requestInvoiceObservation({ port, identityId: "alice", ...extraOpts });
      assert.deepEqual(obs, {
        identityId: "alice",
        layer: "api",
        status: "incomplete",
        reason: expectedReason,
      }, label);
      assertNoSensitiveValues([obs], ["SECRET"]);
    });
  }
});

test("rejects invalid reader or scenario and closes loopback server cleanly on callback failure", async () => {
  await assert.rejects(
    () => observeInvoiceApi(null, "correct"),
    (err) => err instanceof InvoiceApiError && err.code === "INVALID_READER",
  );

  for (const badScenario of ["unknown", "", null, "constructor", "__proto__"]) {
    await assert.rejects(
      () => observeInvoiceApi(() => [], badScenario),
      (err) => err instanceof InvoiceApiError && err.code === "INVALID_SCENARIO",
    );
  }

  let closedEventFired = false;
  let capturedPort = 0;
  let capturedServer = null;
  const boom = new Error("callback failure");

  await assert.rejects(
    () => withInvoiceApiServer({ read: fixedRlsReader().read, scenario: "correct" }, ({ server, port }) => {
      capturedServer = server;
      capturedPort = port;
      server.once("close", () => {
        closedEventFired = true;
      });
      throw boom;
    }),
    (err) => err === boom,
  );

  assert.equal(closedEventFired, true, "server close event must fire after callback failure");
  assert.equal(capturedServer.listening, false, "server must stop listening after callback failure");
  await assertPortClosed(capturedPort);
});
