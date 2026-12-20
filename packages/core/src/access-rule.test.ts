import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import {
  ACCESS_RULE_CONFIRMATION_SECTIONS,
  ACCESS_RULE_SCHEMA_VERSION,
  isApprovedAccessRule,
  previewAccessRule,
  validateAccessRule,
  validateApprovedAccessRule,
  type ApprovedAccessRule,
} from "./access-rule.js";

const DEMO_FIXTURE_PATH = resolve(import.meta.dirname, "../../../examples/demo-invoices/access-rule.json");

function loadDemoFixture(): Record<string, unknown> {
  return JSON.parse(readFileSync(DEMO_FIXTURE_PATH, "utf8")) as Record<string, unknown>;
}

function clone<T>(value: T): T {
  return structuredClone(value);
}

function hasIssue(
  result: { valid: boolean; issues: Array<{ code: string; path: string }> },
  code: string,
  pathPrefix?: string,
): boolean {
  return result.issues.some(
    (issue) => issue.code === code && (pathPrefix === undefined || issue.path.startsWith(pathPrefix)),
  );
}

test("validates the reference demo-invoices approved fixture against seed.sql conventions", () => {
  const fixture = loadDemoFixture();

  const general = validateAccessRule(fixture);
  assert.equal(general.valid, true, JSON.stringify(general.issues, null, 2));
  assert.ok(general.rule);
  assert.equal(isApprovedAccessRule(general.rule), true);

  const approvedResult = validateApprovedAccessRule(fixture);
  assert.equal(approvedResult.valid, true, JSON.stringify(approvedResult.issues, null, 2));
  const rule: ApprovedAccessRule = approvedResult.rule!;

  assert.equal(rule.schemaVersion, ACCESS_RULE_SCHEMA_VERSION);
  assert.equal(rule.ruleId, "demo-invoices-read");
  assert.equal(rule.status, "approved");
  assert.equal(rule.operation, "read");
  assert.deepEqual(rule.resource, {
    name: "invoices",
    schema: "public",
    table: "invoices",
    idColumn: "id",
    ownerColumn: "user_id",
  });
  assert.deepEqual(rule.api, {
    method: "GET",
    path: "/api/invoices",
    collectionKey: "invoices",
    allowedFields: ["id", "reference", "amount_cents"],
    protectedFields: ["user_id"],
  });
  assert.deepEqual(
    rule.identities.map((id) => id.id),
    ["alice", "bob", "visitor"],
  );
  assert.equal(rule.source.derivedFromPolicyOrResponse, false);
  assert.equal(rule.approval.confirmationSource, "explicit-human");
  assert.equal(rule.approval.confirmedBy, "synthetic-demo-reviewer");
  assert.equal(rule.approval.confirmedAt, "2026-12-20T00:00:00Z");
  assert.deepEqual(rule.pendingConfirmations, []);
});

test("previewAccessRule produces an unapproved draft and validates cleanly as a draft only", () => {
  const preview = previewAccessRule({
    ruleId: "invoices-preview",
    schema: {
      schema: "public",
      table: "invoices",
      columns: ["id", "user_id", "reference", "amount_cents"],
      sourceFile: "examples/demo-invoices/revisions/03-fixed-rls/supabase/migrations/001_invoices.sql",
    },
    route: {
      method: "GET",
      path: "/api/invoices",
      collectionKey: "invoices",
      responseFields: ["id", "reference", "amount_cents"],
      sourceFile: "examples/demo-invoices/app/api/invoices/route.ts",
    },
  });

  assert.equal(preview.rule.status, "draft");
  assert.equal(preview.rule.approval, null);
  assert.deepEqual(preview.rule.identities, []);
  assert.deepEqual(preview.rule.records, []);
  assert.deepEqual(preview.rule.expectations, []);
  assert.equal(preview.rule.source.kind, "preview-from-local-metadata");
  assert.equal(preview.rule.source.derivedFromPolicyOrResponse, false);
  assert.deepEqual(preview.rule.pendingConfirmations, [...ACCESS_RULE_CONFIRMATION_SECTIONS]);
  assert.deepEqual(preview.guarantees, {
    pure: true,
    codeExecuted: false,
    filesWritten: false,
    autoApproved: false,
    derivedFromPolicyOrResponse: false,
  });
  assert.deepEqual(preview.missingInputs, []);
  assert.deepEqual(
    preview.confirmationChecklist.map((item) => item.section),
    [...ACCESS_RULE_CONFIRMATION_SECTIONS],
  );
  assert.equal(
    preview.confirmationChecklist.every((item) => item.required && !item.confirmed),
    true,
  );
  const protectedChecklist = preview.confirmationChecklist.find((c) => c.section === "protectedFields");
  assert.deepEqual(protectedChecklist?.candidates, ["user_id"]);
  assert.deepEqual(preview.rule.api.protectedFields, []);

  const draftValidation = validateAccessRule(preview.rule);
  assert.equal(draftValidation.valid, true, JSON.stringify(draftValidation.issues, null, 2));
  assert.equal(isApprovedAccessRule(draftValidation.rule!), false);

  const approvedValidation = validateApprovedAccessRule(preview.rule);
  assert.equal(approvedValidation.valid, false);
  assert.equal(hasIssue(approvedValidation, "ACCESS-RULE-NOT-APPROVED", "status"), true);
});

test("never auto-approves or derives expectations even with permissive USING (true) policy or observed 200", () => {
  const preview = previewAccessRule({
    schema: {
      schema: "public",
      table: "invoices",
      columns: ["id", "user_id", "reference", "amount_cents"],
      rlsEnabled: true,
      policies: [
        {
          name: "allow_authenticated_read_invoices",
          command: "SELECT",
          roles: ["authenticated"],
          usingExpr: "true",
        },
        {
          name: "allow_anon_read_invoices",
          command: "ALL",
          roles: ["anon"],
          usingExpr: "auth.uid() = user_id",
        },
      ],
    },
    route: {
      method: "GET",
      path: "/api/invoices",
      collectionKey: "invoices",
      responseFields: ["id", "reference", "amount_cents"],
      observedStatuses: [200, 401],
    },
  });

  assert.equal(preview.rule.status, "draft");
  assert.equal(preview.rule.approval, null);
  assert.deepEqual(preview.rule.expectations, []);
  assert.deepEqual(preview.rule.pendingConfirmations, [...ACCESS_RULE_CONFIRMATION_SECTIONS]);
  assert.equal(preview.guarantees.autoApproved, false);
  assert.equal(preview.guarantees.derivedFromPolicyOrResponse, false);

  assert.equal(preview.policySignals.length, 2);
  assert.equal(preview.policySignals[0]!.permissiveRisk, "always-true");
  assert.equal(preview.policySignals[0]!.binding, false);
  assert.equal(preview.policySignals[0]!.autoApproved, false);
  assert.equal(preview.policySignals[1]!.permissiveRisk, "anon-or-public");
  assert.equal(preview.policySignals[1]!.binding, false);
  assert.equal(preview.policySignals[1]!.autoApproved, false);

  assert.equal(preview.routeSignals.length, 1);
  assert.equal(preview.routeSignals[0]!.binding, false);
  assert.equal(preview.routeSignals[0]!.autoApproved, false);
  assert.deepEqual(preview.routeSignals[0]!.observedStatuses, [200, 401]);
});

test("previewAccessRule refuses implicit writes and flags missing or ambiguous metadata", () => {
  const writePreview = previewAccessRule({
    route: {
      method: "POST",
      path: "/api/invoices",
    },
  });

  assert.equal(writePreview.rule.operation, "read");
  assert.equal(writePreview.rule.api.method, null);
  assert.equal(writePreview.rule.status, "draft");
  assert.equal(writePreview.missingInputs.includes("schema"), true);
  assert.equal(writePreview.missingInputs.includes("api.method"), true);
  assert.equal(writePreview.missingInputs.includes("api.collectionKey"), true);
  assert.equal(writePreview.missingInputs.includes("api.allowedFields"), true);
  assert.equal(
    writePreview.warnings.some((w) => /refusing implicit write/i.test(w)),
    true,
  );

  const ambiguousOwnerPreview = previewAccessRule({
    schema: {
      table: "invoices",
      columns: ["id", "user_id", "owner_id", "amount_cents"],
    },
  });
  assert.equal(ambiguousOwnerPreview.rule.resource.ownerColumn, null);
  assert.equal(ambiguousOwnerPreview.missingInputs.includes("resource.ownerColumn"), true);
  const ownerChecklist = ambiguousOwnerPreview.confirmationChecklist.find((c) => c.section === "owner");
  assert.deepEqual(ownerChecklist?.candidates, ["user_id", "owner_id"]);
});

test("rejects missing data and incomplete approvals", () => {
  const missingResource = loadDemoFixture();
  (missingResource.resource as Record<string, unknown>).ownerColumn = null;
  const r1 = validateAccessRule(missingResource);
  assert.equal(r1.valid, false);
  assert.equal(hasIssue(r1, "ACCESS-RULE-MISSING-FIELD", "resource.ownerColumn"), true);

  const missingConfirmationSection = loadDemoFixture();
  (missingConfirmationSection.approval as Record<string, unknown>).confirmedSections = [
    "resource",
    "owner",
    "identities",
    "expectedRows",
    "statuses",
  ];
  const r2 = validateAccessRule(missingConfirmationSection);
  assert.equal(r2.valid, false);
  assert.equal(hasIssue(r2, "ACCESS-RULE-APPROVAL-INCOMPLETE", "approval.confirmedSections"), true);

  const pendingOnApproved = loadDemoFixture();
  pendingOnApproved.pendingConfirmations = ["protectedFields"];
  const r3 = validateAccessRule(pendingOnApproved);
  assert.equal(r3.valid, false);
  assert.equal(hasIssue(r3, "ACCESS-RULE-APPROVAL-INCOMPLETE", "pendingConfirmations"), true);

  const missingVisitorExpectation = loadDemoFixture();
  missingVisitorExpectation.expectations = (missingVisitorExpectation.expectations as unknown[]).slice(0, 2);
  const r4 = validateAccessRule(missingVisitorExpectation);
  assert.equal(r4.valid, false);
  assert.equal(hasIssue(r4, "ACCESS-RULE-MISSING-FIELD", "expectations"), true);

  const missingApproval = loadDemoFixture();
  missingApproval.approval = null;
  const r5 = validateAccessRule(missingApproval);
  assert.equal(r5.valid, false);
  assert.equal(hasIssue(r5, "ACCESS-RULE-APPROVAL-INCOMPLETE", "approval"), true);
});

test("rejects ambiguous identities, records, and expectations", () => {
  // Duplicate userId across two identities
  const dupUserId = loadDemoFixture();
  (dupUserId.identities as Array<Record<string, unknown>>)[1]!.userId =
    "11111111-1111-1111-1111-111111111111";
  const r1 = validateAccessRule(dupUserId);
  assert.equal(r1.valid, false);
  assert.equal(hasIssue(r1, "ACCESS-RULE-AMBIGUOUS", "identities[1].userId"), true);

  // Duplicate identity id
  const dupIdentityId = loadDemoFixture();
  (dupIdentityId.identities as Array<Record<string, unknown>>)[1]!.id = "alice";
  const r2 = validateAccessRule(dupIdentityId);
  assert.equal(r2.valid, false);
  assert.equal(hasIssue(r2, "ACCESS-RULE-AMBIGUOUS", "identities[1].id"), true);

  // Duplicate record UUID (case-insensitive)
  const dupRecord = loadDemoFixture();
  (dupRecord.records as Array<Record<string, unknown>>)[1]!.id =
    "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA";
  const r3 = validateAccessRule(dupRecord);
  assert.equal(r3.valid, false);
  assert.equal(hasIssue(r3, "ACCESS-RULE-AMBIGUOUS", "records[1].id"), true);

  // Duplicate expectation for alice
  const dupExpectation = loadDemoFixture();
  const expectations = dupExpectation.expectations as Array<Record<string, unknown>>;
  expectations.push(clone(expectations[0]!));
  const r4 = validateAccessRule(dupExpectation);
  assert.equal(r4.valid, false);
  assert.equal(hasIssue(r4, "ACCESS-RULE-AMBIGUOUS", "expectations[3].identityId"), true);

  // Duplicate expected row UUID
  const dupExpectedRow = loadDemoFixture();
  (
    (dupExpectedRow.expectations as Array<Record<string, unknown>>)[0]!.api as Record<string, unknown>
  ).expectedRowIds = [
    "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
  ];
  const r5 = validateAccessRule(dupExpectedRow);
  assert.equal(r5.valid, false);
  assert.equal(hasIssue(r5, "ACCESS-RULE-AMBIGUOUS", "expectations[0].api.expectedRowIds"), true);
});

test("rejects contradictory fields, identities, layers, and ownerless rules", () => {
  // Field both allowed and protected
  const fieldOverlap = loadDemoFixture();
  (fieldOverlap.api as Record<string, unknown>).protectedFields = ["user_id", "amount_cents"];
  const r1 = validateAccessRule(fieldOverlap);
  assert.equal(r1.valid, false);
  assert.equal(hasIssue(r1, "ACCESS-RULE-CONTRADICTION", "api.protectedFields"), true);

  // Anonymous identity with a userId
  const anonWithUid = loadDemoFixture();
  (anonWithUid.identities as Array<Record<string, unknown>>)[2]!.userId =
    "33333333-3333-3333-3333-333333333333";
  const r2 = validateAccessRule(anonWithUid);
  assert.equal(r2.valid, false);
  assert.equal(hasIssue(r2, "ACCESS-RULE-CONTRADICTION", "identities[2].userId"), true);

  // Record owned by anonymous identity
  const anonOwner = loadDemoFixture();
  (anonOwner.records as Array<Record<string, unknown>>)[0]!.ownerIdentityId = "visitor";
  const r3 = validateAccessRule(anonOwner);
  assert.equal(r3.valid, false);
  assert.equal(hasIssue(r3, "ACCESS-RULE-CONTRADICTION", "records[0].ownerIdentityId"), true);

  // Deny status 401 with non-empty expectedRowIds
  const denyWithRows = loadDemoFixture();
  const visitorExp = (denyWithRows.expectations as Array<Record<string, unknown>>)[2]!;
  (visitorExp.api as Record<string, unknown>).expectedRowIds = [
    "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  ];
  const r4 = validateAccessRule(denyWithRows);
  assert.equal(r4.valid, false);
  assert.equal(hasIssue(r4, "ACCESS-RULE-CONTRADICTION", "expectations[2].api.expectedRowIds"), true);

  // Mismatched DB vs API expectedRowIds on HTTP 200
  const layerMismatch = loadDemoFixture();
  const aliceExp = (layerMismatch.expectations as Array<Record<string, unknown>>)[0]!;
  (aliceExp.api as Record<string, unknown>).expectedRowIds = [
    "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
  ];
  const r5 = validateAccessRule(layerMismatch);
  assert.equal(r5.valid, false);
  assert.equal(hasIssue(r5, "ACCESS-RULE-CONTRADICTION", "expectations[0].api.expectedRowIds"), true);

  // Blanket denial (no owner positive read control)
  const blanketDeny = loadDemoFixture();
  blanketDeny.expectations = [
    {
      identityId: "alice",
      database: { expectedRowIds: [] },
      api: { expectedStatus: 401, expectedRowIds: [] },
    },
    {
      identityId: "bob",
      database: { expectedRowIds: [] },
      api: { expectedStatus: 401, expectedRowIds: [] },
    },
    {
      identityId: "visitor",
      database: { expectedRowIds: [] },
      api: { expectedStatus: 401, expectedRowIds: [] },
    },
  ];
  const r6 = validateAccessRule(blanketDeny);
  assert.equal(r6.valid, false);
  assert.equal(hasIssue(r6, "ACCESS-RULE-MISSING-OWNER-CONTROL", "expectations"), true);

  // Draft carrying approval metadata
  const draftWithApproval = clone(loadDemoFixture());
  draftWithApproval.status = "draft";
  draftWithApproval.pendingConfirmations = ["protectedFields"];
  const r7 = validateAccessRule(draftWithApproval);
  assert.equal(r7.valid, false);
  assert.equal(hasIssue(r7, "ACCESS-RULE-CONTRADICTION", "approval"), true);
});

test("rejects auto-approval, policy/response-derived expectations, implicit writes, and embedded secrets", () => {
  const autoApproved = loadDemoFixture();
  (autoApproved.approval as Record<string, unknown>).confirmationSource = "policy";
  const r1 = validateAccessRule(autoApproved);
  assert.equal(r1.valid, false);
  assert.equal(hasIssue(r1, "ACCESS-RULE-AUTO-APPROVAL-FORBIDDEN", "approval.confirmationSource"), true);

  const derivedRule = loadDemoFixture();
  (derivedRule.source as Record<string, unknown>).derivedFromPolicyOrResponse = true;
  const r2 = validateAccessRule(derivedRule);
  assert.equal(r2.valid, false);
  assert.equal(
    hasIssue(r2, "ACCESS-RULE-DERIVED-EXPECTATION-FORBIDDEN", "source.derivedFromPolicyOrResponse"),
    true,
  );

  const writeOp = loadDemoFixture();
  writeOp.operation = "write";
  const r3 = validateAccessRule(writeOp);
  assert.equal(r3.valid, false);
  assert.equal(hasIssue(r3, "ACCESS-RULE-WRITE-NOT-ALLOWED", "operation"), true);

  const writeMethod = loadDemoFixture();
  (writeMethod.api as Record<string, unknown>).method = "POST";
  const r4 = validateAccessRule(writeMethod);
  assert.equal(r4.valid, false);
  assert.equal(hasIssue(r4, "ACCESS-RULE-WRITE-NOT-ALLOWED", "api.method"), true);

  const withSecret = loadDemoFixture();
  (withSecret.identities as Array<Record<string, unknown>>)[0]!.accessToken = "super-secret-value";
  const r5 = validateAccessRule(withSecret);
  assert.equal(r5.valid, false);
  assert.equal(hasIssue(r5, "ACCESS-RULE-SECRET-FORBIDDEN", "identities[0].accessToken"), true);
  assert.equal(JSON.stringify(r5.issues).includes("super-secret-value"), false);

  const withUnknownRecord = loadDemoFixture();
  (
    (withUnknownRecord.expectations as Array<Record<string, unknown>>)[0]!.database as Record<string, unknown>
  ).expectedRowIds = ["cccccccc-cccc-cccc-cccc-cccccccccccc"];
  const r6 = validateAccessRule(withUnknownRecord);
  assert.equal(r6.valid, false);
  assert.equal(hasIssue(r6, "ACCESS-RULE-UNKNOWN-RECORD", "expectations[0].database.expectedRowIds"), true);

  const invalidTimestamp = loadDemoFixture();
  (invalidTimestamp.approval as Record<string, unknown>).confirmedAt = "2026-02-30T00:00:00Z";
  const r7 = validateAccessRule(invalidTimestamp);
  assert.equal(r7.valid, false);
  assert.equal(hasIssue(r7, "ACCESS-RULE-INVALID-FIELD", "approval.confirmedAt"), true);
});
