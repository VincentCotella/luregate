import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import {
  ACCESS_COMPARISON_SCHEMA_VERSION,
  compareAccess,
  type AccessComparison,
  type AccessComparisonChange,
} from "./access-comparison.js";
import { previewAccessRule, type ApprovedAccessRule } from "./access-rule.js";
import type { AccessLayer, AccessObservation } from "./access-verdict.js";

const DEMO_FIXTURE_PATH = resolve(import.meta.dirname, "../../../examples/demo-invoices/access-rule.json");

const ALICE_ROW = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_ROW = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const UNKNOWN_ROW = "cccccccc-cccc-cccc-cccc-cccccccccccc";
const ALLOWED_FIELDS = ["id", "reference", "amount_cents"] as const;

function loadDemoRule(): ApprovedAccessRule {
  return JSON.parse(readFileSync(DEMO_FIXTURE_PATH, "utf8")) as ApprovedAccessRule;
}

function cleanObservations(): AccessObservation[] {
  return [
    { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_ROW] },
    {
      identityId: "alice",
      layer: "api",
      status: "observed",
      rowIds: [ALICE_ROW],
      httpStatus: 200,
      fields: [...ALLOWED_FIELDS],
    },
    { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_ROW] },
    {
      identityId: "bob",
      layer: "api",
      status: "observed",
      rowIds: [BOB_ROW],
      httpStatus: 200,
      fields: [...ALLOWED_FIELDS],
    },
    { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
    {
      identityId: "visitor",
      layer: "api",
      status: "observed",
      rowIds: [],
      httpStatus: 401,
      fields: [],
    },
  ];
}

function bobApiLeakObservations(): AccessObservation[] {
  const obs = cleanObservations();
  obs[3] = {
    identityId: "bob",
    layer: "api",
    status: "observed",
    rowIds: [BOB_ROW, ALICE_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS],
  };
  return obs;
}

function blanketDenialObservations(): AccessObservation[] {
  return [
    { identityId: "alice", layer: "database", status: "observed", rowIds: [] },
    { identityId: "alice", layer: "api", status: "observed", rowIds: [], httpStatus: 200, fields: [] },
    { identityId: "bob", layer: "database", status: "observed", rowIds: [] },
    { identityId: "bob", layer: "api", status: "observed", rowIds: [], httpStatus: 200, fields: [] },
    { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
    { identityId: "visitor", layer: "api", status: "observed", rowIds: [], httpStatus: 401, fields: [] },
  ];
}

function getChange(
  comparison: AccessComparison,
  identityId: string,
  layer: AccessLayer,
): AccessComparisonChange {
  const entry = comparison.changes.find(
    (item) => item.identityId === identityId && item.layer === layer,
  );
  assert.ok(entry, `Expected change entry for ${identityId}/${layer}.`);
  return entry;
}

function hasIssue(
  issues: ReadonlyArray<{
    code: string;
    side?: string;
    identityId?: string;
    layer?: string;
    reason?: string;
  }>,
  code: string,
  match?: { side?: string; identityId?: string; layer?: string; reason?: string },
): boolean {
  return issues.some(
    (issue) =>
      issue.code === code &&
      (match?.side === undefined || issue.side === match.side) &&
      (match?.identityId === undefined || issue.identityId === match.identityId) &&
      (match?.layer === undefined || issue.layer === match.layer) &&
      (match?.reason === undefined || issue.reason === match.reason),
  );
}

test("passes clean base vs clean head with zero deltas and immutable inputs", () => {
  const rule = loadDemoRule();
  const base = cleanObservations();
  const head = cleanObservations();
  head[0] = {
    identityId: "alice",
    layer: "database",
    status: "observed",
    rowIds: [ALICE_ROW.toUpperCase()],
  };
  const ruleSnapshot = structuredClone(rule);
  const baseSnapshot = structuredClone(base);
  const headSnapshot = structuredClone(head);

  const comparison = compareAccess(rule, base, head);

  assert.deepEqual(rule, ruleSnapshot);
  assert.deepEqual(base, baseSnapshot);
  assert.deepEqual(head, headSnapshot);
  assert.equal(comparison.schemaVersion, ACCESS_COMPARISON_SCHEMA_VERSION);
  assert.equal(comparison.ruleId, "demo-invoices-read");
  assert.equal(comparison.ruleStatus, "approved");
  assert.equal(comparison.status, "pass");
  assert.equal(comparison.base.status, "pass");
  assert.equal(comparison.head.status, "pass");
  assert.deepEqual(comparison.issues, []);
  assert.deepEqual(comparison.guarantees, {
    pure: true,
    sameRuleEnforced: true,
    rawPayloadsIncluded: false,
    protectedFieldValuesIncluded: false,
    rawErrorsIncluded: false,
    emptyResultAcceptedAsIsolation: false,
    incompleteOverridesFail: true,
  });
  assert.deepEqual(comparison.summary, {
    totalPairs: 6,
    comparablePairs: 6,
    incomparablePairs: 0,
    changedPairs: 0,
    unchangedPairs: 6,
    newFailures: 0,
    preexistingFailures: 0,
    resolvedFailures: 0,
    gainedRowCount: 0,
    lostRowCount: 0,
    httpStatusChanges: 0,
    addedFieldCount: 0,
    removedFieldCount: 0,
    baseComplete: true,
    headComplete: true,
    hasDelta: false,
  });

  const aliceDb = getChange(comparison, "alice", "database");
  assert.equal(aliceDb.comparable, true);
  assert.equal(aliceDb.changed, false);
  assert.deepEqual(aliceDb.gainedRowIds, []);
  assert.deepEqual(aliceDb.lostRowIds, []);
  assert.equal(aliceDb.httpStatus, null);
  assert.equal(aliceDb.fields, null);

  const visitorApi = getChange(comparison, "visitor", "api");
  assert.equal(visitorApi.comparable, true);
  assert.equal(visitorApi.changed, false);
  assert.deepEqual(visitorApi.httpStatus, { before: 401, after: 401, changed: false });
  assert.deepEqual(visitorApi.fields, { added: [], removed: [] });
});

test("detects invoice API leak regression for Bob while DB remains pass", () => {
  const rule = loadDemoRule();
  const comparison = compareAccess(rule, cleanObservations(), bobApiLeakObservations());

  assert.equal(comparison.status, "fail");
  assert.equal(comparison.base.status, "pass");
  assert.equal(comparison.head.status, "fail");
  assert.deepEqual(comparison.head.layers, { database: "pass", api: "fail" });
  assert.equal(comparison.summary.newFailures, 1);
  assert.equal(comparison.summary.preexistingFailures, 0);
  assert.equal(comparison.summary.resolvedFailures, 0);
  assert.equal(comparison.summary.changedPairs, 1);
  assert.equal(comparison.summary.gainedRowCount, 1);
  assert.equal(comparison.summary.lostRowCount, 0);
  assert.equal(comparison.summary.hasDelta, true);

  const bobApi = getChange(comparison, "bob", "api");
  assert.equal(bobApi.comparable, true);
  assert.equal(bobApi.baseStatus, "pass");
  assert.equal(bobApi.headStatus, "fail");
  assert.equal(bobApi.changed, true);
  assert.deepEqual(bobApi.gainedRowIds, [ALICE_ROW]);
  assert.deepEqual(bobApi.lostRowIds, []);
  assert.deepEqual(bobApi.httpStatus, { before: 200, after: 200, changed: false });
  assert.deepEqual(bobApi.fields, { added: [], removed: [] });

  const bobDb = getChange(comparison, "bob", "database");
  assert.equal(bobDb.changed, false);
  assert.equal(bobDb.baseStatus, "pass");
  assert.equal(bobDb.headStatus, "pass");

  assert.equal(
    hasIssue(comparison.issues, "REGRESSION_DETECTED", {
      side: "head",
      identityId: "bob",
      layer: "api",
    }),
    true,
  );
});

test("detects database-only regression and reports layer-specific delta", () => {
  const rule = loadDemoRule();
  const head = cleanObservations();
  head[2] = {
    identityId: "bob",
    layer: "database",
    status: "observed",
    rowIds: [ALICE_ROW, BOB_ROW],
  };

  const comparison = compareAccess(rule, cleanObservations(), head);
  assert.equal(comparison.status, "fail");
  assert.deepEqual(comparison.head.layers, { database: "fail", api: "pass" });

  const bobDb = getChange(comparison, "bob", "database");
  assert.equal(bobDb.changed, true);
  assert.deepEqual(bobDb.gainedRowIds, [ALICE_ROW]);
  assert.deepEqual(bobDb.lostRowIds, []);
  assert.equal(bobDb.httpStatus, null);
  assert.equal(bobDb.fields, null);

  assert.equal(getChange(comparison, "bob", "api").changed, false);
});

test("tracks HTTP status and exposed field additions/removals accurately", () => {
  const rule = loadDemoRule();

  // Visitor goes from 401 [] to 200 [ALICE_ROW] with allowed + forbidden fields.
  const head = cleanObservations();
  head[5] = {
    identityId: "visitor",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW],
    httpStatus: 200,
    fields: ["id", "reference", "amount_cents", "user_id", "internal_note"],
  };
  const c1 = compareAccess(rule, cleanObservations(), head);
  assert.equal(c1.status, "fail");
  assert.equal(c1.summary.httpStatusChanges, 1);
  assert.equal(c1.summary.addedFieldCount, 5);
  assert.equal(c1.summary.removedFieldCount, 0);

  const visitorApi = getChange(c1, "visitor", "api");
  assert.equal(visitorApi.changed, true);
  assert.deepEqual(visitorApi.gainedRowIds, [ALICE_ROW]);
  assert.deepEqual(visitorApi.lostRowIds, []);
  assert.deepEqual(visitorApi.httpStatus, { before: 401, after: 200, changed: true });
  assert.deepEqual(visitorApi.fields, {
    added: ["amount_cents", "id", "internal_note", "reference", "user_id"],
    removed: [],
  });

  // Owner loses invoice with 200 -> 401 and all fields removed.
  const aliceDenied = cleanObservations();
  aliceDenied[1] = {
    identityId: "alice",
    layer: "api",
    status: "observed",
    rowIds: [],
    httpStatus: 401,
    fields: [],
  };
  const c2 = compareAccess(rule, cleanObservations(), aliceDenied);
  assert.equal(c2.status, "fail");
  const aliceApi = getChange(c2, "alice", "api");
  assert.equal(aliceApi.changed, true);
  assert.deepEqual(aliceApi.gainedRowIds, []);
  assert.deepEqual(aliceApi.lostRowIds, [ALICE_ROW]);
  assert.deepEqual(aliceApi.httpStatus, { before: 200, after: 401, changed: true });
  assert.deepEqual(aliceApi.fields, {
    added: [],
    removed: ["amount_cents", "id", "reference"],
  });

  // Visitor status-only change 401 -> 200 with empty rows still fails.
  const statusOnlyHead = cleanObservations();
  statusOnlyHead[5] = {
    identityId: "visitor",
    layer: "api",
    status: "observed",
    rowIds: [],
    httpStatus: 200,
    fields: [],
  };
  const c3 = compareAccess(rule, cleanObservations(), statusOnlyHead);
  assert.equal(c3.status, "fail");
  const sVisitor = getChange(c3, "visitor", "api");
  assert.equal(sVisitor.changed, true);
  assert.deepEqual(sVisitor.httpStatus, { before: 401, after: 200, changed: true });
  assert.deepEqual(sVisitor.gainedRowIds, []);
  assert.deepEqual(sVisitor.lostRowIds, []);
});

test("rejects deny-all (blanket denial) against both clean and leaking bases", () => {
  const rule = loadDemoRule();

  const fromClean = compareAccess(rule, cleanObservations(), blanketDenialObservations());
  assert.equal(fromClean.status, "fail");
  assert.equal(fromClean.head.summary.blanketDenialDetected, true);
  assert.equal(fromClean.summary.newFailures, 4);
  assert.equal(fromClean.summary.lostRowCount, 4);
  assert.deepEqual(getChange(fromClean, "alice", "database").lostRowIds, [ALICE_ROW]);
  assert.deepEqual(getChange(fromClean, "alice", "api").lostRowIds, [ALICE_ROW]);
  assert.deepEqual(getChange(fromClean, "bob", "database").lostRowIds, [BOB_ROW]);
  assert.deepEqual(getChange(fromClean, "bob", "api").lostRowIds, [BOB_ROW]);
  assert.deepEqual(getChange(fromClean, "alice", "api").fields, {
    added: [],
    removed: ["amount_cents", "id", "reference"],
  });

  // Attempting to "fix" Bob's API leak by emptying all lists must still fail.
  const fromLeak = compareAccess(rule, bobApiLeakObservations(), blanketDenialObservations());
  assert.equal(fromLeak.status, "fail");
  assert.equal(fromLeak.base.status, "fail");
  assert.equal(fromLeak.head.status, "fail");
  assert.equal(fromLeak.head.summary.blanketDenialDetected, true);
  assert.equal(fromLeak.summary.preexistingFailures, 1);
  assert.equal(fromLeak.summary.newFailures, 3);
  assert.deepEqual(getChange(fromLeak, "bob", "api").lostRowIds, [ALICE_ROW, BOB_ROW]);
  assert.deepEqual(getChange(fromLeak, "alice", "api").lostRowIds, [ALICE_ROW]);
});

test("passes when head fixes a base violation (rows, fields, or HTTP status)", () => {
  const rule = loadDemoRule();

  // Fix Bob API leak.
  const fixLeak = compareAccess(rule, bobApiLeakObservations(), cleanObservations());
  assert.equal(fixLeak.status, "pass");
  assert.equal(fixLeak.base.status, "fail");
  assert.equal(fixLeak.head.status, "pass");
  assert.equal(fixLeak.summary.resolvedFailures, 1);
  assert.equal(fixLeak.summary.newFailures, 0);
  assert.equal(fixLeak.summary.preexistingFailures, 0);
  assert.equal(fixLeak.summary.lostRowCount, 1);
  assert.equal(fixLeak.summary.gainedRowCount, 0);
  const bobApi = getChange(fixLeak, "bob", "api");
  assert.equal(bobApi.baseStatus, "fail");
  assert.equal(bobApi.headStatus, "pass");
  assert.equal(bobApi.changed, true);
  assert.deepEqual(bobApi.lostRowIds, [ALICE_ROW]);
  assert.deepEqual(bobApi.gainedRowIds, []);
  assert.deepEqual(bobApi.httpStatus, { before: 200, after: 200, changed: false });

  // Fix forbidden field exposure.
  const fieldLeakBase = cleanObservations();
  fieldLeakBase[1] = {
    identityId: "alice",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS, "user_id"],
  };
  const fixField = compareAccess(rule, fieldLeakBase, cleanObservations());
  assert.equal(fixField.status, "pass");
  assert.deepEqual(getChange(fixField, "alice", "api").fields, {
    added: [],
    removed: ["user_id"],
  });

  // Fix visitor HTTP 200 leak.
  const visitorLeakBase = cleanObservations();
  visitorLeakBase[5] = {
    identityId: "visitor",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS],
  };
  const fixVisitor = compareAccess(rule, visitorLeakBase, cleanObservations());
  assert.equal(fixVisitor.status, "pass");
  const visitorApi = getChange(fixVisitor, "visitor", "api");
  assert.deepEqual(visitorApi.lostRowIds, [ALICE_ROW]);
  assert.deepEqual(visitorApi.httpStatus, { before: 200, after: 401, changed: true });
  assert.deepEqual(visitorApi.fields, {
    added: [],
    removed: ["amount_cents", "id", "reference"],
  });

  // Partial fix (Bob API fixed, Bob DB still leaking) must still fail.
  const bothLeakBase = bobApiLeakObservations();
  bothLeakBase[2] = { identityId: "bob", layer: "database", status: "observed", rowIds: [ALICE_ROW, BOB_ROW] };
  const dbOnlyLeakHead = cleanObservations();
  dbOnlyLeakHead[2] = { identityId: "bob", layer: "database", status: "observed", rowIds: [ALICE_ROW, BOB_ROW] };
  const partialFix = compareAccess(rule, bothLeakBase, dbOnlyLeakHead);
  assert.equal(partialFix.status, "fail");
  assert.equal(partialFix.summary.resolvedFailures, 1);
  assert.equal(partialFix.summary.preexistingFailures, 1);

  // Fixing one bug while regressing another identity must still fail.
  const mixedFixAndRegressionHead = cleanObservations();
  mixedFixAndRegressionHead[1] = {
    identityId: "alice",
    layer: "api",
    status: "observed",
    rowIds: [],
    httpStatus: 200,
    fields: [],
  };
  const mixedFix = compareAccess(rule, bobApiLeakObservations(), mixedFixAndRegressionHead);
  assert.equal(mixedFix.status, "fail");
  assert.equal(mixedFix.summary.resolvedFailures, 1);
  assert.equal(mixedFix.summary.newFailures, 1);
  assert.deepEqual(getChange(mixedFix, "bob", "api").lostRowIds, [ALICE_ROW]);
  assert.deepEqual(getChange(mixedFix, "alice", "api").lostRowIds, [ALICE_ROW]);
});

test("fails on preexisting unchanged violations even when diff is empty", () => {
  const rule = loadDemoRule();

  const sameLeak = compareAccess(rule, bobApiLeakObservations(), bobApiLeakObservations());
  assert.equal(sameLeak.status, "fail");
  assert.equal(sameLeak.base.status, "fail");
  assert.equal(sameLeak.head.status, "fail");
  assert.equal(sameLeak.summary.hasDelta, false);
  assert.equal(sameLeak.summary.changedPairs, 0);
  assert.equal(sameLeak.summary.unchangedPairs, 6);
  assert.equal(sameLeak.summary.preexistingFailures, 1);
  assert.equal(sameLeak.summary.newFailures, 0);
  assert.equal(sameLeak.summary.resolvedFailures, 0);

  const bobApi = getChange(sameLeak, "bob", "api");
  assert.equal(bobApi.comparable, true);
  assert.equal(bobApi.changed, false);
  assert.equal(bobApi.baseStatus, "fail");
  assert.equal(bobApi.headStatus, "fail");
  assert.deepEqual(bobApi.gainedRowIds, []);
  assert.deepEqual(bobApi.lostRowIds, []);
  assert.equal(
    hasIssue(sameLeak.issues, "PREEXISTING_FAILURE", {
      side: "both",
      identityId: "bob",
      layer: "api",
    }),
    true,
  );

  // Unchanged forbidden field exposure.
  const fieldLeak = cleanObservations();
  fieldLeak[1] = {
    identityId: "alice",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS, "user_id"],
  };
  const sameFieldLeak = compareAccess(rule, fieldLeak, fieldLeak);
  assert.equal(sameFieldLeak.status, "fail");
  assert.equal(sameFieldLeak.summary.hasDelta, false);
  assert.equal(sameFieldLeak.summary.preexistingFailures, 1);

  // Unchanged blanket denial.
  const sameDenyAll = compareAccess(rule, blanketDenialObservations(), blanketDenialObservations());
  assert.equal(sameDenyAll.status, "fail");
  assert.equal(sameDenyAll.summary.hasDelta, false);
  assert.equal(sameDenyAll.summary.preexistingFailures, 4);
});

test("prioritizes incomplete over fail and prevents false deltas on partial evidence", () => {
  const rule = loadDemoRule();

  // Missing Bob API observation in base while head leaks Alice: incomplete, NO false gainedRowIds!
  const missingBase = cleanObservations().filter(
    (entry) => !(entry.identityId === "bob" && entry.layer === "api"),
  );
  const cMissingBase = compareAccess(rule, missingBase, bobApiLeakObservations());
  assert.equal(cMissingBase.status, "incomplete");
  assert.equal(cMissingBase.summary.baseComplete, false);
  assert.equal(cMissingBase.summary.headComplete, true);
  assert.equal(cMissingBase.summary.incomparablePairs, 1);
  assert.equal(cMissingBase.summary.hasDelta, false);
  const mbBobApi = getChange(cMissingBase, "bob", "api");
  assert.equal(mbBobApi.comparable, false);
  assert.equal(mbBobApi.changed, false);
  assert.equal(mbBobApi.reason, "OBSERVATION_MISSING_LAYER");
  assert.deepEqual(mbBobApi.gainedRowIds, []);
  assert.deepEqual(mbBobApi.lostRowIds, []);
  assert.deepEqual(mbBobApi.httpStatus, { before: null, after: null, changed: false });
  assert.deepEqual(mbBobApi.fields, { added: [], removed: [] });
  assert.equal(hasIssue(cMissingBase.issues, "BASE_INCOMPLETE", { side: "base" }), true);
  assert.equal(
    hasIssue(cMissingBase.issues, "PAIR_INCOMPARABLE", {
      side: "base",
      identityId: "bob",
      layer: "api",
      reason: "OBSERVATION_MISSING_LAYER",
    }),
    true,
  );
  // Underlying head report still preserves the known leak.
  const headBob = cMissingBase.head.identities.find((id) => id.identityId === "bob")!;
  assert.deepEqual(headBob.api.gainedRowIds, [ALICE_ROW]);

  // Missing layer in head while base fails: incomplete, NO false lostRowIds!
  const missingHead = cleanObservations().filter(
    (entry) => !(entry.identityId === "bob" && entry.layer === "api"),
  );
  const cMissingHead = compareAccess(rule, bobApiLeakObservations(), missingHead);
  assert.equal(cMissingHead.status, "incomplete");
  assert.equal(cMissingHead.summary.hasDelta, false);
  assert.equal(getChange(cMissingHead, "bob", "api").comparable, false);
  assert.deepEqual(getChange(cMissingHead, "bob", "api").lostRowIds, []);

  // Incomplete DB layer in head overrides confirmed API leak in head!
  const mixedHead = bobApiLeakObservations();
  mixedHead[2] = {
    identityId: "bob",
    layer: "database",
    status: "incomplete",
    reason: "INVALID_SESSION",
  };
  const cMixed = compareAccess(rule, cleanObservations(), mixedHead);
  assert.equal(cMixed.head.status, "fail"); // evaluateAccess preserves fail
  assert.equal(cMixed.status, "incomplete"); // compareAccess prioritizes incomplete
  assert.equal(cMixed.summary.headComplete, false);
  assert.equal(getChange(cMixed, "bob", "database").comparable, false);
  assert.equal(getChange(cMixed, "bob", "database").reason, "INVALID_SESSION");
  assert.deepEqual(getChange(cMixed, "bob", "database").lostRowIds, []);
  // Independent complete pair (bob/api) still reports the real regression accurately.
  assert.equal(getChange(cMixed, "bob", "api").comparable, true);
  assert.deepEqual(getChange(cMixed, "bob", "api").gainedRowIds, [ALICE_ROW]);
  assert.equal(cMixed.summary.newFailures, 1);

  // Duplicate observation in base must NOT produce a false delta.
  const dupBase = cleanObservations();
  dupBase.push({
    identityId: "bob",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW, BOB_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS, "user_id"],
  });
  const cDup = compareAccess(rule, dupBase, cleanObservations());
  assert.equal(cDup.status, "incomplete");
  assert.equal(cDup.summary.hasDelta, false);
  const dupChange = getChange(cDup, "bob", "api");
  assert.equal(dupChange.comparable, false);
  assert.equal(dupChange.reason, "OBSERVATION_DUPLICATE");
  assert.deepEqual(dupChange.lostRowIds, []);
  assert.deepEqual(dupChange.fields, { added: [], removed: [] });

  // Unknown row UUID in head must yield incomplete with no false delta.
  const unknownHead = cleanObservations();
  unknownHead[2] = {
    identityId: "bob",
    layer: "database",
    status: "observed",
    rowIds: [BOB_ROW, UNKNOWN_ROW],
  };
  const cUnknownRow = compareAccess(rule, cleanObservations(), unknownHead);
  assert.equal(cUnknownRow.status, "incomplete");
  assert.equal(cUnknownRow.summary.hasDelta, false);
  const unkChange = getChange(cUnknownRow, "bob", "database");
  assert.equal(unkChange.comparable, false);
  assert.equal(unkChange.reason, "OBSERVATION_UNKNOWN_ROW_ID");
  assert.deepEqual(unkChange.gainedRowIds, []);

  // Incompatible/inconsistent observations (DB with httpStatus, API missing fields, empty rows w/ fields).
  const dbWithHttp = cleanObservations();
  dbWithHttp[0] = {
    identityId: "alice",
    layer: "database",
    status: "observed",
    rowIds: [ALICE_ROW],
    httpStatus: 200,
  };
  const cInconsistentDb = compareAccess(rule, cleanObservations(), dbWithHttp);
  assert.equal(cInconsistentDb.status, "incomplete");
  assert.equal(getChange(cInconsistentDb, "alice", "database").comparable, false);

  const apiMissingFields = cleanObservations();
  apiMissingFields[3] = {
    identityId: "bob",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW, BOB_ROW],
    httpStatus: 200,
  };
  const cMissingFields = compareAccess(rule, cleanObservations(), apiMissingFields);
  assert.equal(cMissingFields.status, "incomplete");
  assert.equal(getChange(cMissingFields, "bob", "api").comparable, false);
  assert.deepEqual(getChange(cMissingFields, "bob", "api").gainedRowIds, []);

  // Empty observations array on either side fails closed with zero false deltas.
  const emptyBase = compareAccess(rule, [], bobApiLeakObservations());
  assert.equal(emptyBase.status, "incomplete");
  assert.equal(emptyBase.summary.incomparablePairs, 6);
  assert.equal(emptyBase.summary.comparablePairs, 0);
  assert.equal(emptyBase.summary.hasDelta, false);
  assert.equal(emptyBase.changes.every((c) => !c.comparable && !c.changed && c.gainedRowIds.length === 0 && c.lostRowIds.length === 0), true);

  // Duplicate observation in head must NOT produce a false delta.
  const dupHead = cleanObservations();
  dupHead.push({
    identityId: "bob",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW, BOB_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS, "user_id"],
  });
  const cDupHead = compareAccess(rule, cleanObservations(), dupHead);
  assert.equal(cDupHead.status, "incomplete");
  assert.equal(cDupHead.summary.hasDelta, false);
  assert.equal(getChange(cDupHead, "bob", "api").comparable, false);
  assert.equal(getChange(cDupHead, "bob", "api").reason, "OBSERVATION_DUPLICATE");

  // Unknown row UUID in base must also yield incomplete with no false delta.
  const unknownBase = cleanObservations();
  unknownBase[2] = {
    identityId: "bob",
    layer: "database",
    status: "observed",
    rowIds: [BOB_ROW, UNKNOWN_ROW],
  };
  const cUnknownBase = compareAccess(rule, unknownBase, cleanObservations());
  assert.equal(cUnknownBase.status, "incomplete");
  assert.equal(cUnknownBase.summary.hasDelta, false);
  assert.equal(getChange(cUnknownBase, "bob", "database").comparable, false);
  assert.equal(getChange(cUnknownBase, "bob", "database").reason, "OBSERVATION_UNKNOWN_ROW_ID");
  assert.deepEqual(getChange(cUnknownBase, "bob", "database").lostRowIds, []);

  // Empty rowIds with non-empty fields on API is inconsistent -> incomplete, no false delta.
  const emptyRowsWithField = cleanObservations();
  emptyRowsWithField[5] = {
    identityId: "visitor",
    layer: "api",
    status: "observed",
    rowIds: [],
    httpStatus: 401,
    fields: ["user_id"],
  };
  const cEmptyWithField = compareAccess(rule, cleanObservations(), emptyRowsWithField);
  assert.equal(cEmptyWithField.status, "incomplete");
  assert.equal(getChange(cEmptyWithField, "visitor", "api").comparable, false);
  assert.deepEqual(getChange(cEmptyWithField, "visitor", "api").fields, { added: [], removed: [] });

  // Observed entry with reason or incomplete entry with rowIds is inconsistent.
  const observedWithReason = cleanObservations();
  observedWithReason[0] = {
    identityId: "alice",
    layer: "database",
    status: "observed",
    rowIds: [ALICE_ROW],
    reason: "UNEXPECTED",
  } as unknown as AccessObservation;
  assert.equal(compareAccess(rule, cleanObservations(), observedWithReason).status, "incomplete");

  // Duplicate rowIds inside a single observation.
  const dupRowIds = cleanObservations();
  dupRowIds[0] = {
    identityId: "alice",
    layer: "database",
    status: "observed",
    rowIds: [ALICE_ROW, ALICE_ROW.toUpperCase()],
  };
  assert.equal(compareAccess(rule, cleanObservations(), dupRowIds).status, "incomplete");
});

test("returns incomplete for missing, draft, invalid, or mutating rules", () => {
  const base = cleanObservations();
  const head = cleanObservations();

  const missing = compareAccess(undefined, base, head);
  assert.equal(missing.status, "incomplete");
  assert.equal(missing.ruleStatus, "missing");
  assert.deepEqual(missing.changes, []);
  assert.equal(hasIssue(missing.issues, "RULE_UNAVAILABLE", { reason: "RULE_MISSING" }), true);

  const draft = previewAccessRule({
    ruleId: "invoices-draft",
    schema: { schema: "public", table: "invoices", columns: ["id", "user_id", "reference", "amount_cents"] },
    route: { method: "GET", path: "/api/invoices", collectionKey: "invoices", responseFields: [...ALLOWED_FIELDS] },
  });
  const cDraft = compareAccess(draft.rule, base, head);
  assert.equal(cDraft.status, "incomplete");
  assert.equal(cDraft.ruleStatus, "draft");
  assert.deepEqual(cDraft.changes, []);
  assert.equal(hasIssue(cDraft.issues, "RULE_UNAVAILABLE", { reason: "RULE_DRAFT" }), true);

  const invalidRule = structuredClone(loadDemoRule()) as unknown as Record<string, unknown>;
  (invalidRule.source as Record<string, unknown>).derivedFromPolicyOrResponse = true;
  (invalidRule.identities as Array<Record<string, unknown>>)[0]!.accessToken = "super-secret-rule-token";
  const cInvalid = compareAccess(invalidRule, base, head);
  assert.equal(cInvalid.status, "incomplete");
  assert.equal(cInvalid.ruleStatus, "invalid");
  assert.deepEqual(cInvalid.changes, []);
  assert.equal(JSON.stringify(cInvalid).includes("super-secret-rule-token"), false);

  // Adversarial stateful getter that changes api.path between the base and head evaluations.
  const baseRule = loadDemoRule();
  let pathGets = 0;
  const mutatingApi = new Proxy(baseRule.api, {
    get(target, prop, receiver) {
      if (prop === "path") {
        pathGets += 1;
        return pathGets === 1 ? target.path : "/api/other-invoices";
      }
      return Reflect.get(target, prop, receiver);
    },
  });
  const mismatchedRule = { ...baseRule, api: mutatingApi };
  const cMismatch = compareAccess(mismatchedRule, base, head);
  assert.equal(cMismatch.status, "incomplete");
  assert.equal(hasIssue(cMismatch.issues, "RULE_INCOMPATIBLE"), true);
  assert.deepEqual(cMismatch.changes, []);
  assert.equal(cMismatch.base.resource?.apiPath, "/api/invoices");
  assert.equal(cMismatch.head.resource?.apiPath, "/api/other-invoices");
});

test("never leaks raw payloads, credentials, owner IDs, unknown identities, or invalid layers", () => {
  const rule = loadDemoRule();
  const secrets = [
    "11111111-1111-1111-1111-111111111111",
    "22222222-2222-2222-2222-222222222222",
    "FAC-ALICE-001",
    "FAC-BOB-001",
    "120000",
    "synthetic-demo-reviewer",
    "sb_secret_fake1234567890",
    "pg password auth failed",
    "secret-identity-name",
    "evil-layer-name",
    "not-a-uuid-raw-value",
    "bad=field:value",
  ];

  // Even a clean comparison must not disclose owner IDs, references, or reviewer name.
  const cleanSerialized = JSON.stringify(compareAccess(rule, cleanObservations(), bobApiLeakObservations()));
  for (const secret of [
    "11111111-1111-1111-1111-111111111111",
    "22222222-2222-2222-2222-222222222222",
    "FAC-ALICE-001",
    "FAC-BOB-001",
    "synthetic-demo-reviewer",
  ]) {
    assert.equal(cleanSerialized.includes(secret), false, `Clean comparison leaked "${secret}"`);
  }

  const badHead: unknown[] = [
    null,
    {
      identityId: "alice",
      layer: "database",
      status: "observed",
      rowIds: [ALICE_ROW, "not-a-uuid-raw-value"],
      rawRows: [{ reference: "FAC-ALICE-001", amount_cents: 120000, secret: "sb_secret_fake1234567890" }],
    },
    {
      identityId: "bob",
      layer: "api",
      status: "observed",
      rowIds: [BOB_ROW],
      httpStatus: 200,
      fields: ["id", "reference", "amount_cents", "bad=field:value"],
      payload: { reference: "FAC-BOB-001" },
    },
    {
      identityId: "bob",
      layer: "database",
      status: "incomplete",
      reason: "Error: pg password auth failed for FAC-ALICE-001",
      rawError: "sb_secret_fake1234567890",
    },
    { identityId: "secret-identity-name", layer: "database", status: "observed", rowIds: [] },
    { identityId: "visitor", layer: "evil-layer-name", status: "observed", rowIds: [] },
    { identityId: "visitor", layer: "api", status: "incomplete", reason: "QUERY_FAILED", rowIds: [ALICE_ROW] },
  ];

  const comparison = compareAccess(
    rule,
    cleanObservations(),
    badHead as unknown as readonly AccessObservation[],
  );
  assert.equal(comparison.status, "incomplete");
  assert.equal(comparison.summary.headComplete, false);
  assert.equal(comparison.summary.hasDelta, false);

  const serialized = JSON.stringify(comparison);
  for (const secret of secrets) {
    assert.equal(serialized.includes(secret), false, `Comparison leaked forbidden text: "${secret}"`);
  }

  // Non-array observations input fails closed as incomplete without leaking contents.
  const nonArray = compareAccess(
    rule,
    { bad: "sb_secret_fake1234567890" } as unknown as readonly AccessObservation[],
    cleanObservations(),
  );
  assert.equal(nonArray.status, "incomplete");
  assert.equal(nonArray.summary.baseComplete, false);
  assert.equal(JSON.stringify(nonArray).includes("sb_secret_fake1234567890"), false);

  // Unknown identity alongside otherwise valid observations still forces incomplete overall.
  const withUnknownIdentity = cleanObservations();
  withUnknownIdentity.push({
    identityId: "secret-identity-name",
    layer: "database",
    status: "observed",
    rowIds: [],
  });
  const cUnknownId = compareAccess(rule, cleanObservations(), withUnknownIdentity);
  assert.equal(cUnknownId.status, "incomplete");
  assert.equal(JSON.stringify(cUnknownId).includes("secret-identity-name"), false);
  assert.equal(cUnknownId.changes.length, 6);
});
