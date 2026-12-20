import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import { previewAccessRule, type ApprovedAccessRule } from "./access-rule.js";
import {
  ACCESS_VERDICT_SCHEMA_VERSION,
  evaluateAccess,
  type AccessObservation,
  type AccessVerdictReport,
} from "./access-verdict.js";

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

function getIdentity(report: AccessVerdictReport, identityId: string) {
  const entry = report.identities.find((item) => item.identityId === identityId);
  assert.ok(entry, `Expected identity "${identityId}" in report.`);
  return entry;
}

function hasIssue(
  issues: ReadonlyArray<{ code: string; identityId?: string; layer?: string; reason?: string }>,
  code: string,
  match?: { identityId?: string; layer?: string; reason?: string },
): boolean {
  return issues.some(
    (issue) =>
      issue.code === code &&
      (match?.identityId === undefined || issue.identityId === match.identityId) &&
      (match?.layer === undefined || issue.layer === match.layer) &&
      (match?.reason === undefined || issue.reason === match.reason),
  );
}

test("passes a clean demo run across all actors and both layers without leaking owner IDs", () => {
  const rule = loadDemoRule();
  const observations = cleanObservations();
  // Verify case-insensitive UUID normalization and input immutability.
  observations[0] = {
    identityId: "alice",
    layer: "database",
    status: "observed",
    rowIds: [ALICE_ROW.toUpperCase()],
  };
  const snapshotRule = structuredClone(rule);
  const snapshotObservations = structuredClone(observations);

  const report = evaluateAccess(rule, observations);

  assert.deepEqual(rule, snapshotRule);
  assert.deepEqual(observations, snapshotObservations);
  assert.equal(report.schemaVersion, ACCESS_VERDICT_SCHEMA_VERSION);
  assert.equal(report.ruleId, "demo-invoices-read");
  assert.equal(report.ruleStatus, "approved");
  assert.equal(report.status, "pass");
  assert.deepEqual(report.layers, { database: "pass", api: "pass" });
  assert.deepEqual(report.summary, {
    totalChecks: 6,
    passed: 6,
    failed: 0,
    incomplete: 0,
    ownerReadControlPassed: true,
    blanketDenialDetected: false,
    complete: true,
    hasDiscrepancies: false,
  });
  assert.deepEqual(report.issues, []);
  assert.deepEqual(report.ruleIssues, []);
  assert.deepEqual(report.guarantees, {
    pure: true,
    rawPayloadsIncluded: false,
    protectedFieldValuesIncluded: false,
    rawErrorsIncluded: false,
    emptyResultAcceptedAsIsolation: false,
  });

  const alice = getIdentity(report, "alice");
  assert.deepEqual(alice.database.observedRowIds, [ALICE_ROW]);
  assert.deepEqual(alice.api.observedFields, ["amount_cents", "id", "reference"]);
  assert.equal(alice.api.observedHttpStatus, 200);
  assert.equal(alice.api.statusMismatch, false);

  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes("11111111-1111-1111-1111-111111111111"), false);
  assert.equal(serialized.includes("22222222-2222-2222-2222-222222222222"), false);
  assert.equal(serialized.includes("FAC-ALICE-001"), false);
  assert.equal(serialized.includes("FAC-BOB-001"), false);
  assert.equal(serialized.includes("synthetic-demo-reviewer"), false);
});

test("flags HTTP 200 leak for Bob only while database layer stays pass", () => {
  const rule = loadDemoRule();
  const observations = cleanObservations();
  observations[3] = {
    identityId: "bob",
    layer: "api",
    status: "observed",
    rowIds: [BOB_ROW, ALICE_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS],
  };

  const report = evaluateAccess(rule, observations);
  assert.equal(report.status, "fail");
  assert.deepEqual(report.layers, { database: "pass", api: "fail" });
  assert.equal(report.summary.passed, 5);
  assert.equal(report.summary.failed, 1);
  assert.equal(report.summary.incomplete, 0);
  assert.equal(report.summary.ownerReadControlPassed, true);
  assert.equal(report.summary.blanketDenialDetected, false);
  assert.equal(report.summary.hasDiscrepancies, true);

  const bob = getIdentity(report, "bob");
  assert.equal(bob.status, "fail");
  assert.equal(bob.database.status, "pass");
  assert.equal(bob.api.status, "fail");
  assert.deepEqual(bob.api.gainedRowIds, [ALICE_ROW]);
  assert.deepEqual(bob.api.missingRowIds, []);
  assert.equal(bob.api.observedHttpStatus, 200);
  assert.equal(bob.api.expectedHttpStatus, 200);
  assert.equal(bob.api.statusMismatch, false);
  assert.deepEqual(bob.api.forbiddenFields, []);
  assert.deepEqual(bob.api.unexpectedFields, []);
  assert.equal(hasIssue(bob.api.issues, "UNEXPECTED_ROW_GAINED", { identityId: "bob", layer: "api" }), true);
});

test("flags database-only regression while API layer stays pass", () => {
  const rule = loadDemoRule();
  const observations = cleanObservations();
  observations[2] = {
    identityId: "bob",
    layer: "database",
    status: "observed",
    rowIds: [ALICE_ROW, BOB_ROW],
  };

  const report = evaluateAccess(rule, observations);
  assert.equal(report.status, "fail");
  assert.deepEqual(report.layers, { database: "fail", api: "pass" });

  const bob = getIdentity(report, "bob");
  assert.equal(bob.database.status, "fail");
  assert.deepEqual(bob.database.gainedRowIds, [ALICE_ROW]);
  assert.equal(bob.api.status, "pass");
});

test("flags visitor leak on API (status and rows) and database", () => {
  const rule = loadDemoRule();
  const observations = cleanObservations();
  observations[4] = {
    identityId: "visitor",
    layer: "database",
    status: "observed",
    rowIds: [BOB_ROW],
  };
  observations[5] = {
    identityId: "visitor",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS],
  };

  const report = evaluateAccess(rule, observations);
  assert.equal(report.status, "fail");
  const visitor = getIdentity(report, "visitor");
  assert.equal(visitor.database.status, "fail");
  assert.deepEqual(visitor.database.gainedRowIds, [BOB_ROW]);
  assert.equal(visitor.api.status, "fail");
  assert.deepEqual(visitor.api.gainedRowIds, [ALICE_ROW]);
  assert.equal(visitor.api.expectedHttpStatus, 401);
  assert.equal(visitor.api.observedHttpStatus, 200);
  assert.equal(visitor.api.statusMismatch, true);
  assert.equal(hasIssue(visitor.api.issues, "UNEXPECTED_HTTP_STATUS"), true);
  assert.equal(hasIssue(visitor.api.issues, "UNEXPECTED_ROW_GAINED"), true);

  // Even without leaked rows, returning HTTP 200 instead of 401 to visitor fails.
  const statusOnlyObs = cleanObservations();
  statusOnlyObs[5] = {
    identityId: "visitor",
    layer: "api",
    status: "observed",
    rowIds: [],
    httpStatus: 200,
    fields: [],
  };
  const statusOnlyReport = evaluateAccess(rule, statusOnlyObs);
  assert.equal(statusOnlyReport.status, "fail");
  const statusVisitor = getIdentity(statusOnlyReport, "visitor");
  assert.equal(statusVisitor.api.status, "fail");
  assert.equal(statusVisitor.api.statusMismatch, true);
  assert.deepEqual(statusVisitor.api.gainedRowIds, []);
});

test("flags missing owner row as fail without treating it as blanket denial", () => {
  const rule = loadDemoRule();
  const observations = cleanObservations();
  observations[1] = {
    identityId: "alice",
    layer: "api",
    status: "observed",
    rowIds: [],
    httpStatus: 200,
    fields: [],
  };

  const report = evaluateAccess(rule, observations);
  assert.equal(report.status, "fail");
  assert.equal(report.summary.ownerReadControlPassed, false);
  assert.equal(report.summary.blanketDenialDetected, false);
  const alice = getIdentity(report, "alice");
  assert.equal(alice.api.status, "fail");
  assert.deepEqual(alice.api.missingRowIds, [ALICE_ROW]);
  assert.deepEqual(alice.api.gainedRowIds, []);
  assert.equal(hasIssue(alice.api.issues, "MISSING_EXPECTED_ROW"), true);
});

test("flags forbidden protected field user_id and unexpected fields without values", () => {
  const rule = loadDemoRule();
  const observations = cleanObservations();
  observations[1] = {
    identityId: "alice",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW],
    httpStatus: 200,
    fields: ["id", "reference", "amount_cents", "user_id", "internal_note"],
  };

  const report = evaluateAccess(rule, observations);
  assert.equal(report.status, "fail");
  assert.deepEqual(report.layers, { database: "pass", api: "fail" });

  const alice = getIdentity(report, "alice");
  assert.equal(alice.api.status, "fail");
  assert.deepEqual(alice.api.gainedRowIds, []);
  assert.deepEqual(alice.api.missingRowIds, []);
  assert.deepEqual(alice.api.forbiddenFields, ["user_id"]);
  assert.deepEqual(alice.api.unexpectedFields, ["internal_note"]);
  assert.equal(hasIssue(alice.api.issues, "FORBIDDEN_FIELD_EXPOSED"), true);
  assert.equal(hasIssue(alice.api.issues, "UNEXPECTED_FIELD_EXPOSED"), true);
});

test("rejects blanket denial (all lists empty under valid sessions) as fail, never proof of isolation", () => {
  const rule = loadDemoRule();
  const observations: AccessObservation[] = [
    { identityId: "alice", layer: "database", status: "observed", rowIds: [] },
    { identityId: "alice", layer: "api", status: "observed", rowIds: [], httpStatus: 200, fields: [] },
    { identityId: "bob", layer: "database", status: "observed", rowIds: [] },
    { identityId: "bob", layer: "api", status: "observed", rowIds: [], httpStatus: 200, fields: [] },
    { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
    { identityId: "visitor", layer: "api", status: "observed", rowIds: [], httpStatus: 401, fields: [] },
  ];

  const report = evaluateAccess(rule, observations);
  assert.equal(report.status, "fail");
  assert.deepEqual(report.layers, { database: "fail", api: "fail" });
  assert.equal(report.summary.ownerReadControlPassed, false);
  assert.equal(report.summary.blanketDenialDetected, true);
  assert.equal(report.summary.failed, 4);
  assert.equal(report.summary.passed, 2); // visitor only
  assert.equal(hasIssue(report.issues, "BLANKET_DENIAL", { layer: "database" }), true);
  assert.equal(hasIssue(report.issues, "BLANKET_DENIAL", { layer: "api" }), true);
  assert.deepEqual(getIdentity(report, "alice").database.missingRowIds, [ALICE_ROW]);
  assert.deepEqual(getIdentity(report, "bob").api.missingRowIds, [BOB_ROW]);
});

test("returns incomplete for missing, draft, and invalid rules", () => {
  const observations = cleanObservations();

  const missing = evaluateAccess(undefined, observations);
  assert.equal(missing.status, "incomplete");
  assert.equal(missing.ruleStatus, "missing");
  assert.equal(missing.ruleId, null);
  assert.equal(hasIssue(missing.issues, "RULE_MISSING"), true);

  const preview = previewAccessRule({
    ruleId: "invoices-draft",
    schema: { schema: "public", table: "invoices", columns: ["id", "user_id", "reference", "amount_cents"] },
    route: { method: "GET", path: "/api/invoices", collectionKey: "invoices", responseFields: [...ALLOWED_FIELDS] },
  });
  const draft = evaluateAccess(preview.rule, observations);
  assert.equal(draft.status, "incomplete");
  assert.equal(draft.ruleStatus, "draft");
  assert.equal(draft.ruleId, "invoices-draft");
  assert.equal(hasIssue(draft.issues, "RULE_DRAFT"), true);

  const invalidRule = structuredClone(loadDemoRule()) as unknown as Record<string, unknown>;
  (invalidRule.source as Record<string, unknown>).derivedFromPolicyOrResponse = true;
  (invalidRule.identities as Array<Record<string, unknown>>)[0]!.accessToken = "super-secret-rule-token";
  const invalid = evaluateAccess(invalidRule, observations);
  assert.equal(invalid.status, "incomplete");
  assert.equal(invalid.ruleStatus, "invalid");
  assert.equal(hasIssue(invalid.issues, "RULE_INVALID"), true);
  assert.equal(JSON.stringify(invalid).includes("super-secret-rule-token"), false);
});

test("returns incomplete for invalid session, missing seed, and omitted layer", () => {
  const rule = loadDemoRule();

  const badSession = cleanObservations();
  badSession[0] = {
    identityId: "alice",
    layer: "database",
    status: "incomplete",
    reason: "INVALID_SESSION",
  };
  const r1 = evaluateAccess(rule, badSession);
  assert.equal(r1.status, "incomplete");
  assert.deepEqual(r1.layers, { database: "incomplete", api: "pass" });
  assert.equal(r1.summary.complete, false);
  assert.equal(r1.summary.ownerReadControlPassed, false);
  assert.equal(getIdentity(r1, "alice").database.reason, "INVALID_SESSION");

  const badSeed = cleanObservations();
  badSeed[2] = {
    identityId: "bob",
    layer: "database",
    status: "incomplete",
    reason: "MISSING_SEED",
  };
  const r2 = evaluateAccess(rule, badSeed);
  assert.equal(r2.status, "incomplete");
  assert.equal(getIdentity(r2, "bob").database.reason, "MISSING_SEED");

  const omittedLayer = cleanObservations().filter(
    (entry) => !(entry.identityId === "bob" && entry.layer === "database"),
  );
  const r3 = evaluateAccess(rule, omittedLayer);
  assert.equal(r3.status, "incomplete");
  assert.deepEqual(r3.layers, { database: "incomplete", api: "pass" });
  const bobDb = getIdentity(r3, "bob").database;
  assert.equal(bobDb.status, "incomplete");
  assert.equal(bobDb.observationStatus, "missing");
  assert.equal(bobDb.reason, "OBSERVATION_MISSING_LAYER");
  assert.equal(bobDb.observedRowIds, null);
});

test("marks duplicate and inconsistent observations incomplete while preserving known discrepancies", () => {
  const rule = loadDemoRule();

  // Duplicate Bob API observation: first clean, second leaking Alice + user_id.
  const withDuplicate = cleanObservations();
  withDuplicate.push({
    identityId: "bob",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW, BOB_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS, "user_id"],
  });
  const dupReport = evaluateAccess(rule, withDuplicate);
  assert.equal(dupReport.status, "incomplete");
  const dupBobApi = getIdentity(dupReport, "bob").api;
  assert.equal(dupBobApi.status, "incomplete");
  assert.equal(hasIssue(dupBobApi.issues, "OBSERVATION_DUPLICATE"), true);
  assert.deepEqual(dupBobApi.gainedRowIds, [ALICE_ROW]);
  assert.deepEqual(dupBobApi.forbiddenFields, ["user_id"]);
  assert.equal(dupReport.summary.hasDiscrepancies, true);

  // API observation missing fields still preserves Bob's leaked row ID.
  const missingFields = cleanObservations();
  missingFields[3] = {
    identityId: "bob",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW, BOB_ROW],
    httpStatus: 200,
  };
  const missingFieldsReport = evaluateAccess(rule, missingFields);
  assert.equal(missingFieldsReport.status, "incomplete");
  const mfBobApi = getIdentity(missingFieldsReport, "bob").api;
  assert.equal(mfBobApi.status, "incomplete");
  assert.equal(hasIssue(mfBobApi.issues, "OBSERVATION_INCONSISTENT"), true);
  assert.deepEqual(mfBobApi.gainedRowIds, [ALICE_ROW]);

  // Empty rowIds with non-empty forbidden field is inconsistent AND preserves user_id.
  const emptyRowsWithField = cleanObservations();
  emptyRowsWithField[5] = {
    identityId: "visitor",
    layer: "api",
    status: "observed",
    rowIds: [],
    httpStatus: 401,
    fields: ["user_id"],
  };
  const emptyFieldReport = evaluateAccess(rule, emptyRowsWithField);
  assert.equal(emptyFieldReport.status, "incomplete");
  const efVisitorApi = getIdentity(emptyFieldReport, "visitor").api;
  assert.equal(hasIssue(efVisitorApi.issues, "OBSERVATION_INCONSISTENT"), true);
  assert.deepEqual(efVisitorApi.forbiddenFields, ["user_id"]);

  // Non-empty rowIds with empty fields on API is inconsistent.
  const rowsWithoutFields = cleanObservations();
  rowsWithoutFields[1] = {
    identityId: "alice",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW],
    httpStatus: 200,
    fields: [],
  };
  assert.equal(evaluateAccess(rule, rowsWithoutFields).status, "incomplete");

  // Database observation with httpStatus/fields is inconsistent.
  const dbWithHttp = cleanObservations();
  dbWithHttp[0] = {
    identityId: "alice",
    layer: "database",
    status: "observed",
    rowIds: [ALICE_ROW],
    httpStatus: 200,
  };
  assert.equal(evaluateAccess(rule, dbWithHttp).status, "incomplete");

  // Unknown seeded UUID is incomplete AND preserved in unknownRowIds/gainedRowIds.
  const unknownSeedRow = cleanObservations();
  unknownSeedRow[2] = {
    identityId: "bob",
    layer: "database",
    status: "observed",
    rowIds: [BOB_ROW, UNKNOWN_ROW],
  };
  const unknownRowReport = evaluateAccess(rule, unknownSeedRow);
  assert.equal(unknownRowReport.status, "incomplete");
  const unkBobDb = getIdentity(unknownRowReport, "bob").database;
  assert.equal(hasIssue(unkBobDb.issues, "OBSERVATION_UNKNOWN_ROW_ID"), true);
  assert.deepEqual(unkBobDb.unknownRowIds, [UNKNOWN_ROW]);
  assert.deepEqual(unkBobDb.gainedRowIds, [UNKNOWN_ROW]);

  // Duplicate rowIds in one observation is inconsistent.
  const dupRowIds = cleanObservations();
  dupRowIds[0] = {
    identityId: "alice",
    layer: "database",
    status: "observed",
    rowIds: [ALICE_ROW, ALICE_ROW.toUpperCase()],
  };
  assert.equal(evaluateAccess(rule, dupRowIds).status, "incomplete");

  // Confirmed API leak is preserved alongside an incomplete DB layer (fail wins, complete=false).
  const mixed = cleanObservations();
  mixed[2] = {
    identityId: "bob",
    layer: "database",
    status: "incomplete",
    reason: "INVALID_SESSION",
  };
  mixed[3] = {
    identityId: "bob",
    layer: "api",
    status: "observed",
    rowIds: [ALICE_ROW, BOB_ROW],
    httpStatus: 200,
    fields: [...ALLOWED_FIELDS],
  };
  const mixedReport = evaluateAccess(rule, mixed);
  assert.equal(mixedReport.status, "fail");
  assert.deepEqual(mixedReport.layers, { database: "incomplete", api: "fail" });
  assert.equal(mixedReport.summary.complete, false);
  assert.equal(mixedReport.summary.incomplete, 1);
  assert.equal(mixedReport.summary.failed, 1);
  assert.equal(mixedReport.summary.hasDiscrepancies, true);
  assert.equal(getIdentity(mixedReport, "bob").database.reason, "INVALID_SESSION");
  assert.deepEqual(getIdentity(mixedReport, "bob").api.gainedRowIds, [ALICE_ROW]);
});

test("never discloses raw payload values, raw error details, or unreadable inputs", () => {
  const rule = loadDemoRule();
  const secrets = [
    "FAC-ALICE-001",
    "120000",
    "sb_secret_fake1234567890",
    "pg password auth failed",
    "secret-identity-name",
    "evil-layer-name",
    "not-a-uuid-raw-value",
    "bad=field:value",
  ];

  const badObservations: unknown[] = [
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
      payload: { reference: "FAC-ALICE-001" },
    },
    {
      identityId: "bob",
      layer: "database",
      status: "incomplete",
      reason: "Error: pg password auth failed for FAC-ALICE-001",
      rawError: "sb_secret_fake1234567890",
    },
    {
      identityId: "secret-identity-name",
      layer: "database",
      status: "observed",
      rowIds: [],
    },
    {
      identityId: "visitor",
      layer: "evil-layer-name",
      status: "observed",
      rowIds: [],
    },
    {
      identityId: "visitor",
      layer: "api",
      status: "incomplete",
      reason: "QUERY_FAILED",
      rowIds: [ALICE_ROW],
    },
  ];

  const report = evaluateAccess(rule, badObservations);
  assert.equal(report.status, "incomplete");
  assert.equal(report.summary.complete, false);

  const serialized = JSON.stringify(report);
  for (const secret of secrets) {
    assert.equal(serialized.includes(secret), false, `Report leaked forbidden text: "${secret}"`);
  }

  assert.equal(hasIssue(report.issues, "OBSERVATION_RAW_DATA_FORBIDDEN"), true);
  assert.equal(hasIssue(report.issues, "OBSERVATION_REASON_INVALID"), true);
  assert.equal(hasIssue(report.issues, "OBSERVATION_UNKNOWN_IDENTITY"), true);
  assert.equal(hasIssue(report.issues, "OBSERVATION_INVALID_LAYER"), true);
  assert.equal(hasIssue(report.issues, "OBSERVATION_UNREADABLE"), true);
  assert.equal(hasIssue(report.issues, "OBSERVATION_INCONSISTENT"), true);
  assert.equal(getIdentity(report, "bob").database.reason, "OBSERVATION_REASON_REDACTED");

  // Non-array observations fails closed as incomplete.
  const nonArray = evaluateAccess(rule, { bad: "sb_secret_fake1234567890" });
  assert.equal(nonArray.status, "incomplete");
  assert.equal(hasIssue(nonArray.issues, "OBSERVATIONS_INVALID"), true);
  assert.equal(JSON.stringify(nonArray).includes("sb_secret_fake1234567890"), false);
});
