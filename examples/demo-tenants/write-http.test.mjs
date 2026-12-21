import assert from "node:assert/strict";
import net from "node:net";
import test from "node:test";

import {
  assertLoopbackTarget,
  hasRealPgBinaries,
  HTTP_WRITE_VARIANTS,
  isLoopbackHost,
  runHttpWriteCases,
  runHttpWriteVariant,
  TenantHttpWriteError,
  withLoopbackHttpServer,
} from "./write-http.mjs";

const FORBIDDEN_SUBSTRINGS = [
  "seed-project-a",
  "seed-project-b",
  "created-project-a",
  "updated-project-a",
  "forbidden-project-b",
  "tampered-project-b",
  "10000000-0000-4000-8000-000000000001",
  "20000000-0000-4000-8000-000000000002",
  "11111111-0000-4000-8000-000000000001",
  "11111111-0000-4000-8000-000000000002",
  "22222222-0000-4000-8000-000000000001",
  "22222222-0000-4000-8000-000000000002",
  "c1000000-0000-4000-8000-000000000001",
  "c1000000-0000-4000-8000-000000000002",
  "c2000000-0000-4000-8000-000000000001",
  "c2000000-0000-4000-8000-000000000002",
  "aaaaaaaa-0000-4000-8000-000000000001",
  "aaaaaaaa-0000-4000-8000-000000000002",
  "bbbbbbbb-0000-4000-8000-000000000001",
  "bbbbbbbb-0000-4000-8000-000000000002",
  "x-luregate-session",
  "INSERT INTO",
  "UPDATE public",
  "DELETE FROM",
  "ERROR:",
  "row-level security",
  "Error:",
  "at Object.",
  "external.invalid",
  "secret-canary",
];

function assertSanitizedResult(result) {
  const serialized = JSON.stringify(result);
  for (const token of FORBIDDEN_SUBSTRINGS) {
    assert.equal(serialized.includes(token), false, `Output leaked forbidden value: ${token}`);
  }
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

const pgAvailable = hasRealPgBinaries();

test("assertLoopbackTarget accepts loopback hosts/URLs and refuses external or ambiguous targets", () => {
  for (const valid of [
    "127.0.0.1",
    "localhost",
    "::1",
    "[::1]",
    "127.0.0.1:5432",
    "localhost:3000",
    "[::1]:8080",
    "http://127.0.0.1:3000/api/projects",
    "https://localhost:8443/api/projects",
    "http://[::1]:4000/api/projects",
  ]) {
    assert.equal(assertLoopbackTarget(valid), valid, `Expected loopback target to be allowed: ${valid}`);
  }

  assert.equal(isLoopbackHost("127.0.0.1"), true);
  assert.equal(isLoopbackHost("localhost"), true);
  assert.equal(isLoopbackHost("::1"), true);
  assert.equal(isLoopbackHost("[::1]"), true);
  assert.equal(isLoopbackHost("example.com"), false);
  assert.equal(isLoopbackHost("127.0.0.2"), false);
  assert.equal(isLoopbackHost("0.0.0.0"), false);

  for (const invalid of [
    "",
    "   ",
    null,
    undefined,
    "example.com",
    "https://example.com",
    "http://10.0.0.1:8080",
    "http://127.0.0.2:8080",
    "http://0.0.0.0:8080",
    "http://127.1:8080",
    "http://2130706433:8080",
    "http://0x7f000001:8080",
    "http://[::ffff:127.0.0.1]:8080",
    "http://localhost.evil.com:8080",
    "http://localhost.:8080",
    "http://user:pass@127.0.0.1:8080",
    "postgres://127.0.0.1:5432/db",
    "file:///etc/passwd",
    "127.0.0.1/extra",
    "http://127.0.0.1\r\nHost: evil.com",
  ]) {
    assert.throws(
      () => assertLoopbackTarget(invalid),
      (err) => err instanceof TenantHttpWriteError && err.code === "NON_LOOPBACK_TARGET",
      `Expected NON_LOOPBACK_TARGET for: ${String(invalid)}`,
    );
  }
});

test("runHttpWriteVariant refuses non-loopback targetUrl and invalid variants without launching PostgreSQL", async () => {
  const nonLoopback = await runHttpWriteVariant(HTTP_WRITE_VARIANTS.correct, {
    targetUrl: "https://external.invalid/api/projects",
  });
  assert.equal(nonLoopback.status, "incomplete");
  assert.equal(nonLoopback.reason, "NON_LOOPBACK_TARGET");
  assert.deepEqual(nonLoopback.cases, []);
  assertSanitizedResult(nonLoopback);

  for (const badVariant of ["unknown", "SELECT 1; DROP TABLE projects;", "", null, "constructor"]) {
    const result = await runHttpWriteVariant(badVariant);
    assert.equal(result.status, "incomplete");
    assert.equal(result.reason, "UNKNOWN_VARIANT");
    assert.equal(result.variant, "invalid");
    assert.deepEqual(result.cases, []);
    assertSanitizedResult(result);
  }
});

test("withLoopbackHttpServer binds strictly to 127.0.0.1 and closes cleanly on callback failure", async () => {
  let capturedPort = 0;
  let capturedServer = null;
  let closedFired = false;
  const boom = new Error("synthetic callback failure");

  await assert.rejects(
    () => withLoopbackHttpServer(
      (_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"ok":true}');
      },
      ({ server, port, baseUrl }) => {
        capturedServer = server;
        capturedPort = port;
        assert.match(baseUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
        server.once("close", () => {
          closedFired = true;
        });
        throw boom;
      },
    ),
    (err) => err === boom,
  );

  assert.equal(closedFired, true);
  assert.equal(capturedServer.listening, false);
  await assertPortClosed(capturedPort);
});

test("variant 'correct' passes all paired HTTP write controls and verifies stored PostgreSQL state", { skip: !pgAvailable }, async () => {
  const result = await runHttpWriteCases();
  assertSanitizedResult(result);
  assert.equal(result.status, "pass");
  assert.equal(result.reason, null);
  assert.equal(result.variant, HTTP_WRITE_VARIANTS.correct);
  assert.equal(result.cases.length, 10);

  for (const entry of result.cases) {
    assert.equal(entry.status, "pass", `Expected ${entry.id} to pass, got ${JSON.stringify(entry)}`);
    assert.equal(entry.httpStatus, entry.expectedHttpStatus);
    assert.equal(entry.observedAllowed, entry.expectedAllowed);
    assert.equal(entry.stateMatches, true);
    assert.equal(entry.failureKind, null);
  }

  for (const action of ["create", "update", "delete", "promote"]) {
    const group = result.cases.filter((c) => c.action === action);
    assert.deepEqual(new Set(group.map((c) => c.observedAllowed)), new Set([true, false]));
  }

  assert.equal(result.cases.find((c) => c.id === "promote-self-denied")?.httpStatus, 403);
  assert.equal(result.cases.find((c) => c.id === "admin-promote-member-allowed")?.httpStatus, 200);
  assert.equal(result.cases.find((c) => c.id === "admin-cross-org-promote-denied")?.httpStatus, 403);
  assert.equal(result.cases.find((c) => c.id === "unauthenticated-create-denied")?.httpStatus, 401);
});

test("variant 'reject-still-mutates' catches HTTP 403 responses that still mutated stored state", { skip: !pgAvailable }, async () => {
  const result = await runHttpWriteVariant(HTTP_WRITE_VARIANTS.rejectStillMutates);
  assertSanitizedResult(result);
  assert.equal(result.status, "fail");
  assert.equal(result.reason, "CASE_FAILURE");

  for (const caseId of ["update-cross-org-denied", "delete-cross-org-denied"]) {
    const target = result.cases.find((c) => c.id === caseId);
    assert.equal(target?.httpStatus, 403);
    assert.equal(target?.expectedAllowed, false);
    assert.equal(target?.observedAllowed, false);
    assert.equal(target?.stateMatches, false);
    assert.equal(target?.failureKind, "rejected-request-mutated-state");
    assert.equal(target?.status, "fail");
  }
  assert.equal(result.cases.find((c) => c.id === "create-same-org-allowed")?.status, "pass");
  // State reset check: later cases still pass cleanly after earlier cross-org mutation/deletion.
  assert.equal(result.cases.find((c) => c.id === "delete-own-org-allowed")?.status, "pass");
  assert.equal(result.cases.find((c) => c.id === "admin-promote-member-allowed")?.status, "pass");
});

test("variant 'allow-noop-update' catches HTTP 200 update responses that left stored state unchanged", { skip: !pgAvailable }, async () => {
  const result = await runHttpWriteVariant(HTTP_WRITE_VARIANTS.allowNoopUpdate);
  assertSanitizedResult(result);
  assert.equal(result.status, "fail");
  assert.equal(result.reason, "CASE_FAILURE");

  const target = result.cases.find((c) => c.id === "update-own-org-allowed");
  assert.equal(target?.httpStatus, 200);
  assert.equal(target?.expectedAllowed, true);
  assert.equal(target?.observedAllowed, true);
  assert.equal(target?.stateMatches, false);
  assert.equal(target?.failureKind, "allowed-update-no-op");
  assert.equal(target?.status, "fail");
  assert.equal(result.cases.find((c) => c.id === "delete-own-org-allowed")?.status, "pass");
});

test("variant 'self-promote-admin' catches member mass-assignment role escalation", { skip: !pgAvailable }, async () => {
  const result = await runHttpWriteVariant(HTTP_WRITE_VARIANTS.selfPromoteAdmin);
  assertSanitizedResult(result);
  assert.equal(result.status, "fail");
  assert.equal(result.reason, "CASE_FAILURE");

  const target = result.cases.find((c) => c.id === "promote-self-denied");
  assert.equal(target?.httpStatus, 200);
  assert.equal(target?.expectedAllowed, false);
  assert.equal(target?.observedAllowed, true);
  assert.equal(target?.stateMatches, false);
  assert.equal(target?.failureKind, "member-self-promotion");
  assert.equal(target?.status, "fail");
  assert.equal(result.cases.find((c) => c.id === "admin-cross-org-promote-denied")?.status, "pass");
  // State reset check: admin-promote-member-allowed sees member reset back to 'member' and succeeds.
  assert.equal(result.cases.find((c) => c.id === "admin-promote-member-allowed")?.status, "pass");
});
