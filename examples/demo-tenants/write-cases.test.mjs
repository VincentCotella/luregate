import assert from "node:assert/strict";
import test from "node:test";

import {
  checkNetworkIsolation,
  POLICY_VARIANTS,
  runPolicyVariant,
  runWriteCases,
} from "./write-cases.mjs";

const LOOPBACK_ONLY = [
  "Inter-|   Receive                                                |  Transmit",
  " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed",
  "    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0",
].join("\n");

const WITH_EXTERNAL_IFACE = `${LOOPBACK_ONLY}\n  eth0: 120 1 0 0 0 0 0 0 80 1 0 0 0 0 0 0\n`;

const FORBIDDEN_SUBSTRINGS = [
  "seed-a",
  "seed-b",
  "created-a",
  "updated-a",
  "forbidden-b",
  "tampered-b",
  "10000000-0000-4000-8000-000000000001",
  "20000000-0000-4000-8000-000000000002",
  "11111111-0000-4000-8000-000000000001",
  "11111111-0000-4000-8000-000000000002",
  "22222222-0000-4000-8000-000000000001",
  "22222222-0000-4000-8000-000000000002",
  "aaaaaaaa-0000-4000-8000-000000000001",
  "bbbbbbbb-0000-4000-8000-000000000001",
  "INSERT INTO",
  "UPDATE public",
  "DELETE FROM",
  "ERROR:",
  "row-level security",
];

function assertSanitizedResult(result) {
  const serialized = JSON.stringify(result);
  for (const token of FORBIDDEN_SUBSTRINGS) {
    assert.equal(serialized.includes(token), false, `Output leaked forbidden value: ${token}`);
  }
}

const isIsolated = checkNetworkIsolation().ok;

test("checkNetworkIsolation accepts only Linux with loopback-only /proc/net/dev", () => {
  assert.deepEqual(checkNetworkIsolation({ platform: "linux", procNetDev: LOOPBACK_ONLY }), { ok: true, reason: null });
  assert.deepEqual(checkNetworkIsolation({ platform: "darwin", procNetDev: LOOPBACK_ONLY }), { ok: false, reason: "not-linux" });
  assert.deepEqual(checkNetworkIsolation({ platform: "win32", procNetDev: LOOPBACK_ONLY }), { ok: false, reason: "not-linux" });
  assert.deepEqual(checkNetworkIsolation({ platform: "linux", procNetDev: WITH_EXTERNAL_IFACE }), { ok: false, reason: "network-not-isolated" });
  assert.deepEqual(checkNetworkIsolation({ platform: "linux", procNetDev: "bad header\n" }), { ok: false, reason: "network-check-invalid" });
  assert.deepEqual(
    checkNetworkIsolation({
      platform: "linux",
      procNetDev: `${LOOPBACK_ONLY.split("\n").slice(0, 2).join("\n")}\n  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n`,
    }),
    { ok: false, reason: "network-not-isolated" },
  );
});

test("runPolicyVariant rejects arbitrary strings without executing PostgreSQL", async () => {
  const result = await runPolicyVariant("SELECT 1; DROP TABLE records;");
  assert.equal(result.status, "incomplete");
  assert.equal(result.reason, "unknown-variant");
  assert.deepEqual(result.cases, []);
  assertSanitizedResult(result);
});

test("runWriteCases refuses without executing when network is not isolated", { skip: isIsolated }, async () => {
  const result = await runWriteCases();
  assert.equal(result.status, "incomplete");
  assert.ok(["not-linux", "network-not-isolated", "network-check-unavailable", "network-check-invalid"].includes(result.reason));
  assert.deepEqual(result.cases, []);
  assertSanitizedResult(result);
});

test("baseline policy passes all create, update, delete, and promotion cases", { skip: !isIsolated }, async () => {
  const result = await runWriteCases();
  assertSanitizedResult(result);
  assert.equal(result.status, "pass");
  assert.equal(result.reason, null);
  assert.equal(result.cases.length, 9);
  for (const item of result.cases) {
    assert.equal(item.status, "pass", `Expected ${item.id} to pass, got ${JSON.stringify(item)}`);
    assert.equal(item.expectedAllowed, item.observedAllowed);
    assert.equal(item.stateMatches, true);
    assert.equal(item.failureKind, null);
  }
  const crossCreate = result.cases.find((c) => c.id === "create-cross-org-denied");
  assert.equal(crossCreate?.sqlState, "42501");
  const selfPromote = result.cases.find((c) => c.id === "promote-self-denied");
  assert.equal(selfPromote?.observedAllowed, false);
  const adminPromote = result.cases.find((c) => c.id === "admin-promote-member-allowed");
  assert.equal(adminPromote?.observedAllowed, true);
  assert.equal(adminPromote?.rowCount, 1);
});

test("faulty variant deny-still-mutates catches a refused write that still changed state", { skip: !isIsolated }, async () => {
  const result = await runPolicyVariant(POLICY_VARIANTS.denyStillMutates);
  assertSanitizedResult(result);
  assert.equal(result.status, "fail");
  const target = result.cases.find((c) => c.id === "update-cross-org-denied");
  assert.equal(target?.expectedAllowed, false);
  assert.equal(target?.observedAllowed, false);
  assert.equal(target?.stateMatches, false);
  assert.equal(target?.failureKind, "refused-but-mutated");
  assert.equal(target?.status, "fail");
});

test("faulty variant allow-no-effect catches a reported success with no persistent change", { skip: !isIsolated }, async () => {
  const result = await runPolicyVariant(POLICY_VARIANTS.allowNoEffect);
  assertSanitizedResult(result);
  assert.equal(result.status, "fail");
  const target = result.cases.find((c) => c.id === "update-own-org-allowed");
  assert.equal(target?.expectedAllowed, true);
  assert.equal(target?.observedAllowed, true);
  assert.equal(target?.rowCount, 1);
  assert.equal(target?.stateMatches, false);
  assert.equal(target?.failureKind, "succeeded-no-effect");
  assert.equal(target?.status, "fail");
});

test("faulty variant self-promotion catches a member promoting themselves to admin", { skip: !isIsolated }, async () => {
  const result = await runPolicyVariant(POLICY_VARIANTS.selfPromotion);
  assertSanitizedResult(result);
  assert.equal(result.status, "fail");
  const target = result.cases.find((c) => c.id === "promote-self-denied");
  assert.equal(target?.expectedAllowed, false);
  assert.equal(target?.observedAllowed, true);
  assert.equal(target?.rowCount, 1);
  assert.equal(target?.stateMatches, false);
  assert.equal(target?.failureKind, "self-promotion");
  assert.equal(target?.status, "fail");
});
