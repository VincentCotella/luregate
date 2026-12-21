import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import test, { after, before } from "node:test";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";
import {
  compareAccess,
  type AccessLayerVerdict,
  type AccessObservation,
  type AccessRule,
  type AccessVerdictReport,
  type AccessVerdictStatus,
} from "@luregate/core";
import { createElement, type FunctionComponent } from "react";
import { renderToStaticMarkup } from "react-dom/server";

const ALICE_ROW = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_ROW = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

const UI_DIR = resolve(import.meta.dirname, "../ui");
const MODEL_ENTRY = join(UI_DIR, "access-compare-model.ts");
const VIEW_ENTRY = join(UI_DIR, "access-compare-view.tsx");

interface LoadedUiModules {
  parseCompareReport: (input: unknown) =>
    | { ok: true; report: Record<string, unknown> }
    | { ok: false; errors: Array<{ code: string; path: string; message: string }> };
  parseCompareReportJson: (rawText: string) =>
    | { ok: true; report: Record<string, unknown> }
    | { ok: false; errors: Array<{ code: string; path: string; message: string }> };
  analyzeAccessCompare: (report: unknown) => {
    classification: string;
    resourceLabel: string | null;
    ruleId: string | null;
    ruleChange: {
      baseDigest: string;
      headDigest: string;
      headApproved: boolean;
      changedSections: string[];
    } | null;
    ruleChangeNotice: {
      kind: string;
      title: string;
      message: string;
      effectiveStatus: string;
      baseRuleComparisonStatus: string | null;
    } | null;
    hasIncompleteEvidence: boolean;
    ruleReviewRequired: boolean;
    ruleDriftReasons: string[];
    blanketDenialBase: boolean;
    blanketDenialHead: boolean;
    ownerControlBrokenHead: boolean;
    identities: Array<{
      identityId: string;
      resource: string | null;
      classification: string;
      presence: string;
      database: Record<string, unknown>;
      api: Record<string, unknown>;
    }>;
    totals: {
      newViolations: number;
      unchangedViolations: number;
      resolvedViolations: number;
      incompleteLayers: number;
      observedRowGains: number;
      observedRowLosses: number;
      headForbiddenFields: number;
      headUnexpectedFields: number;
      headHttpMismatches: number;
      rawChangesCount: number;
    };
  };
  AccessComparePanel: FunctionComponent<Record<string, unknown>>;
  AccessCompareView: FunctionComponent;
}

let tempDir = "";
let ui: LoadedUiModules;

before(async () => {
  tempDir = mkdtempSync(join(import.meta.dirname, ".ui-access-test-"));
  const modelOut = join(tempDir, "model.mjs");
  const viewOut = join(tempDir, "view.mjs");

  await build({
    entryPoints: [MODEL_ENTRY],
    outfile: modelOut,
    bundle: true,
    format: "esm",
    platform: "node",
    target: "node22",
  });

  await build({
    entryPoints: [VIEW_ENTRY],
    outfile: viewOut,
    bundle: true,
    format: "esm",
    platform: "node",
    target: "node22",
    jsx: "automatic",
    external: ["react", "react-dom", "react/jsx-runtime", "lucide-react"],
  });

  const modelMod = await import(pathToFileURL(modelOut).href);
  const viewMod = await import(pathToFileURL(viewOut).href);
  ui = {
    parseCompareReport: modelMod.parseCompareReport,
    parseCompareReportJson: modelMod.parseCompareReportJson,
    analyzeAccessCompare: modelMod.analyzeAccessCompare,
    AccessComparePanel: viewMod.AccessComparePanel,
    AccessCompareView: viewMod.AccessCompareView,
  };
});

after(() => {
  if (tempDir) {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

function combineStatuses(statuses: AccessVerdictStatus[]): AccessVerdictStatus {
  if (statuses.includes("fail")) return "fail";
  if (statuses.includes("incomplete")) return "incomplete";
  return "pass";
}

function makeLayer(
  layer: "database" | "api",
  expectedRowIds: string[],
  overrides: Partial<AccessLayerVerdict> = {},
): AccessLayerVerdict {
  const observedRowIds = overrides.observedRowIds !== undefined ? overrides.observedRowIds : [...expectedRowIds];
  const observationStatus = overrides.observationStatus ?? "observed";
  const expectedSet = new Set(expectedRowIds);
  const observedSet = new Set(observedRowIds ?? []);
  const gainedRowIds = overrides.gainedRowIds ?? (observedRowIds ? observedRowIds.filter((id) => !expectedSet.has(id)) : []);
  const missingRowIds = overrides.missingRowIds ?? (observedRowIds ? expectedRowIds.filter((id) => !observedSet.has(id)) : []);
  const unknownRowIds = overrides.unknownRowIds ?? [];
  const expectedHttpStatus = overrides.expectedHttpStatus ?? (layer === "api" ? (expectedRowIds.length > 0 ? 200 : 401) : undefined);
  const observedHttpStatus = overrides.observedHttpStatus ?? expectedHttpStatus;
  const statusMismatch = overrides.statusMismatch ?? (layer === "api" && expectedHttpStatus !== observedHttpStatus);
  const forbiddenFields = overrides.forbiddenFields ?? [];
  const unexpectedFields = overrides.unexpectedFields ?? [];
  const hasDiscrepancy =
    gainedRowIds.length > 0 ||
    missingRowIds.length > 0 ||
    unknownRowIds.length > 0 ||
    statusMismatch ||
    forbiddenFields.length > 0 ||
    unexpectedFields.length > 0;
  const status = overrides.status ?? (observationStatus !== "observed" ? "incomplete" : hasDiscrepancy ? "fail" : "pass");

  return {
    layer,
    status,
    observationStatus,
    ...(overrides.reason ? { reason: overrides.reason } : {}),
    expectedRowIds,
    observedRowIds,
    gainedRowIds,
    missingRowIds,
    unknownRowIds,
    ...(layer === "api" && expectedHttpStatus !== undefined ? { expectedHttpStatus } : {}),
    ...(layer === "api" && observedHttpStatus !== undefined ? { observedHttpStatus } : {}),
    statusMismatch,
    ...(layer === "api" ? { observedFields: overrides.observedFields ?? ["id", "reference", "amount_cents"] } : {}),
    forbiddenFields,
    unexpectedFields,
    issues: overrides.issues ?? [],
  };
}

function makeScenarioVerdict(
  scenario: "correct" | "database-leak" | "api-leak" | "missing-owner" | "unexpected-field" | "deny-all",
  overrides: Partial<AccessVerdictReport> = {},
): AccessVerdictReport {
  const aliceDb = makeLayer("database", [ALICE_ROW], scenario === "database-leak"
    ? { observedRowIds: [ALICE_ROW, BOB_ROW], issues: [{ code: "UNEXPECTED_ROW_GAINED", message: "raw-ignored-msg" }] }
    : scenario === "deny-all"
      ? { observedRowIds: [], issues: [{ code: "MISSING_EXPECTED_ROW", message: "raw-ignored-msg" }] }
      : {});
  const aliceApi = makeLayer("api", [ALICE_ROW], scenario === "api-leak"
    ? { observedRowIds: [ALICE_ROW, BOB_ROW], issues: [{ code: "UNEXPECTED_ROW_GAINED", message: "raw-ignored-msg" }] }
    : scenario === "missing-owner"
      ? { observedRowIds: [], observedHttpStatus: 403, issues: [{ code: "UNEXPECTED_HTTP_STATUS", message: "raw-ignored-msg" }, { code: "MISSING_EXPECTED_ROW", message: "raw-ignored-msg" }] }
      : scenario === "unexpected-field"
        ? {
            observedFields: ["id", "reference", "amount_cents", "user_id", "debug_note"],
            forbiddenFields: ["user_id"],
            unexpectedFields: ["debug_note"],
            issues: [
              { code: "FORBIDDEN_FIELD_EXPOSED", message: "raw-ignored-msg" },
              { code: "UNEXPECTED_FIELD_EXPOSED", message: "raw-ignored-msg" },
            ],
          }
        : scenario === "deny-all"
          ? { observedRowIds: [], observedHttpStatus: 403, issues: [{ code: "MISSING_EXPECTED_ROW", message: "raw-ignored-msg" }, { code: "UNEXPECTED_HTTP_STATUS", message: "raw-ignored-msg" }] }
          : {});

  const bobDb = makeLayer("database", [BOB_ROW], scenario === "database-leak"
    ? { observedRowIds: [ALICE_ROW, BOB_ROW], issues: [{ code: "UNEXPECTED_ROW_GAINED", message: "raw-ignored-msg" }] }
    : scenario === "deny-all"
      ? { observedRowIds: [], issues: [{ code: "MISSING_EXPECTED_ROW", message: "raw-ignored-msg" }] }
      : {});
  const bobApi = makeLayer("api", [BOB_ROW], scenario === "api-leak"
    ? { observedRowIds: [ALICE_ROW, BOB_ROW], issues: [{ code: "UNEXPECTED_ROW_GAINED", message: "raw-ignored-msg" }] }
    : scenario === "deny-all"
      ? { observedRowIds: [], observedHttpStatus: 403, issues: [{ code: "MISSING_EXPECTED_ROW", message: "raw-ignored-msg" }, { code: "UNEXPECTED_HTTP_STATUS", message: "raw-ignored-msg" }] }
      : {});

  const visitorDb = makeLayer("database", []);
  const visitorApi = makeLayer("api", [], { observedFields: [] });

  const identities = overrides.identities ?? [
    { identityId: "alice", kind: "authenticated" as const, status: combineStatuses([aliceDb.status, aliceApi.status]), database: aliceDb, api: aliceApi },
    { identityId: "bob", kind: "authenticated" as const, status: combineStatuses([bobDb.status, bobApi.status]), database: bobDb, api: bobApi },
    { identityId: "visitor", kind: "anonymous" as const, status: combineStatuses([visitorDb.status, visitorApi.status]), database: visitorDb, api: visitorApi },
  ];

  const layers = identities.flatMap((id) => [id.database, id.api]);
  const passed = layers.filter((l) => l.status === "pass").length;
  const failed = layers.filter((l) => l.status === "fail").length;
  const incomplete = layers.filter((l) => l.status === "incomplete").length;
  const dbStatus = combineStatuses(identities.map((id) => id.database.status));
  const apiStatus = combineStatuses(identities.map((id) => id.api.status));
  const status = overrides.status ?? combineStatuses([dbStatus, apiStatus]);

  return {
    schemaVersion: "0.1.0",
    ruleId: "demo-invoices-read",
    ruleStatus: "approved",
    resource: {
      name: "invoices",
      schema: "public",
      table: "invoices",
      apiMethod: "GET",
      apiPath: "/api/invoices",
    },
    status,
    layers: { database: dbStatus, api: apiStatus },
    summary: {
      totalChecks: passed + failed + incomplete,
      passed,
      failed,
      incomplete,
      ownerReadControlPassed: scenario !== "deny-all" && scenario !== "missing-owner",
      blanketDenialDetected: scenario === "deny-all",
      complete: incomplete === 0,
      hasDiscrepancies: failed > 0,
    },
    identities,
    issues: [],
    ruleIssues: [],
    guarantees: {
      pure: true,
      rawPayloadsIncluded: false,
      protectedFieldValuesIncluded: false,
      rawErrorsIncluded: false,
      emptyResultAcceptedAsIsolation: false,
    },
    ...overrides,
  };
}

function makeComparePayload(
  baseScenario: "correct" | "database-leak" | "api-leak" | "missing-owner" | "unexpected-field" | "deny-all",
  headScenario: "correct" | "database-leak" | "api-leak" | "missing-owner" | "unexpected-field" | "deny-all",
  extra: Record<string, unknown> = {},
) {
  const base = makeScenarioVerdict(baseScenario);
  const head = makeScenarioVerdict(headScenario);
  return {
    contractVersion: "1.0",
    command: "compare",
    demo: "invoices",
    status: head.status,
    ruleChanged: false,
    baseScenario,
    headScenario,
    comparison: {
      base,
      head,
      changes: [],
    },
    ...extra,
  };
}

test("compare viewer detects database regression with exact gained IDs per identity and layer", () => {
  const payload = makeComparePayload("correct", "database-leak");
  const parsed = ui.parseCompareReport(payload);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const analysis = ui.analyzeAccessCompare(parsed.report);
  assert.equal(analysis.classification, "regression");
  assert.equal(analysis.ruleReviewRequired, false);
  assert.equal(analysis.totals.observedRowGains, 2);
  assert.equal(analysis.totals.observedRowLosses, 0);
  assert.equal(analysis.totals.newViolations, 2);

  const alice = analysis.identities.find((i) => i.identityId === "alice");
  assert.ok(alice);
  assert.equal(alice.database.classification, "regression");
  assert.equal(alice.api.classification, "unchanged-pass");
  assert.deepEqual(alice.database.observedGainedRowIds, [BOB_ROW]);
  assert.deepEqual(alice.database.newGainedRowIds, [BOB_ROW]);

  const html = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", fileName: "compare.json", fileSize: 1234, analysis },
  }));
  assert.match(html, /New access violations detected/);
  assert.match(html, /bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/);
  assert.doesNotMatch(html, /style="/);
  assert.doesNotMatch(html, /<script/i);
});

test("compare viewer detects verified fix when database leak is resolved without rule change", () => {
  const payload = makeComparePayload("database-leak", "correct");
  const parsed = ui.parseCompareReport(payload);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const analysis = ui.analyzeAccessCompare(parsed.report);
  assert.equal(analysis.classification, "fixed");
  assert.equal(analysis.ruleReviewRequired, false);
  assert.equal(analysis.totals.observedRowLosses, 2);
  assert.equal(analysis.totals.resolvedViolations, 2);
  assert.equal(analysis.totals.newViolations, 0);

  const html = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis },
  }));
  assert.match(html, /Base violations resolved/);
  assert.match(html, /Fixed/);
});

test("compare viewer detects HTTP status mismatch, forbidden fields, and unexpected fields", () => {
  const fieldPayload = makeComparePayload("correct", "unexpected-field");
  const fieldParsed = ui.parseCompareReport(fieldPayload);
  assert.equal(fieldParsed.ok, true);
  if (!fieldParsed.ok) return;

  const fieldAnalysis = ui.analyzeAccessCompare(fieldParsed.report);
  assert.equal(fieldAnalysis.classification, "regression");
  assert.equal(fieldAnalysis.totals.headForbiddenFields, 1);
  assert.equal(fieldAnalysis.totals.headUnexpectedFields, 1);
  const aliceFields = fieldAnalysis.identities.find((i) => i.identityId === "alice")?.api;
  assert.deepEqual(aliceFields?.newForbiddenFields, ["user_id"]);
  assert.deepEqual(aliceFields?.newUnexpectedFields, ["debug_note"]);

  const httpPayload = makeComparePayload("correct", "missing-owner");
  const httpParsed = ui.parseCompareReport(httpPayload);
  assert.equal(httpParsed.ok, true);
  if (!httpParsed.ok) return;

  const httpAnalysis = ui.analyzeAccessCompare(httpParsed.report);
  assert.equal(httpAnalysis.totals.headHttpMismatches, 1);
  assert.equal(httpAnalysis.ownerControlBrokenHead, true);
  const aliceHttp = httpAnalysis.identities.find((i) => i.identityId === "alice")?.api;
  assert.equal(aliceHttp?.httpStatusTransition, "regression");
  assert.equal(aliceHttp?.baseObservedHttpStatus, 200);
  assert.equal(aliceHttp?.headObservedHttpStatus, 403);

  const html = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis: fieldAnalysis },
  }));
  assert.match(html, /user_id/);
  assert.match(html, /debug_note/);
  assert.match(html, /New forbidden fields/);
});

test("compare viewer detects unchanged violations and blanket denial", () => {
  const sameLeak = makeComparePayload("database-leak", "database-leak");
  const sameParsed = ui.parseCompareReport(sameLeak);
  assert.equal(sameParsed.ok, true);
  if (!sameParsed.ok) return;

  const sameAnalysis = ui.analyzeAccessCompare(sameParsed.report);
  assert.equal(sameAnalysis.classification, "unchanged-fail");
  assert.equal(sameAnalysis.totals.unchangedViolations, 2);
  assert.equal(sameAnalysis.totals.newViolations, 0);
  assert.equal(sameAnalysis.totals.resolvedViolations, 0);

  const denyPayload = makeComparePayload("correct", "deny-all");
  const denyParsed = ui.parseCompareReport(denyPayload);
  assert.equal(denyParsed.ok, true);
  if (!denyParsed.ok) return;

  const denyAnalysis = ui.analyzeAccessCompare(denyParsed.report);
  assert.equal(denyAnalysis.blanketDenialHead, true);
  assert.equal(denyAnalysis.classification, "regression");

  const denyHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis: denyAnalysis },
  }));
  assert.match(denyHtml, /blanket denial/i);
  assert.match(denyHtml, /Empty results are never proof of isolation/);
});

test("compare viewer detects mixed transitions across layers", () => {
  const payload = makeComparePayload("database-leak", "api-leak");
  const parsed = ui.parseCompareReport(payload);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const analysis = ui.analyzeAccessCompare(parsed.report);
  assert.equal(analysis.classification, "mixed");
  assert.equal(analysis.totals.newViolations, 2);
  assert.equal(analysis.totals.resolvedViolations, 2);
});

test("ruleChanged and silent rule drift always trigger independent review without false green pass", () => {
  const declared = makeComparePayload("database-leak", "correct", { ruleChanged: true });
  const parsedDeclared = ui.parseCompareReport(declared);
  assert.equal(parsedDeclared.ok, true);
  if (!parsedDeclared.ok) return;

  const analysisDeclared = ui.analyzeAccessCompare(parsedDeclared.report);
  assert.equal(analysisDeclared.classification, "review-required");
  assert.equal(analysisDeclared.ruleReviewRequired, true);
  assert.ok(analysisDeclared.ruleDriftReasons.includes("declared-rule-changed"));

  const html = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis: analysisDeclared },
  }));
  assert.match(html, /Independent review required/);
  assert.match(html, /Rule changed between runs/);
  assert.match(html, /pass \(review required\)/);
  assert.doesNotMatch(html, /Base violations resolved/);
  assert.doesNotMatch(html, /Access fix verified/);

  const silentDrift = makeComparePayload("correct", "correct", {
    ruleChanged: false,
    comparison: {
      base: makeScenarioVerdict("correct", { ruleId: "demo-invoices-v1" }),
      head: makeScenarioVerdict("correct", { ruleId: "demo-invoices-v2" }),
      changes: [],
    },
  });
  const parsedDrift = ui.parseCompareReport(silentDrift);
  assert.equal(parsedDrift.ok, true);
  if (!parsedDrift.ok) return;

  const driftAnalysis = ui.analyzeAccessCompare(parsedDrift.report);
  assert.equal(driftAnalysis.classification, "review-required");
  assert.ok(driftAnalysis.ruleDriftReasons.includes("rule-id-changed"));
});

test("raw unvalidated text inside changes, issue messages, and extra root keys never renders", () => {
  const sentinelChanges = "<img src=x onerror=alert(1)>RAW_CHANGES_SENTINEL";
  const sentinelIssue = "<script>RAW_ISSUE_SENTINEL</script>";
  const sentinelExtra = "RAW_EXTRA_ROOT_SENTINEL";

  const base = makeScenarioVerdict("correct");
  const head = makeScenarioVerdict("database-leak");
  head.identities[0]!.database.issues = [{ code: "UNEXPECTED_ROW_GAINED", message: sentinelIssue }];

  const payload = {
    contractVersion: "1.0",
    command: "compare",
    demo: "invoices",
    status: "fail",
    ruleChanged: false,
    baseScenario: "correct",
    headScenario: "database-leak",
    extraUntrusted: sentinelExtra,
    comparison: {
      base,
      head,
      changes: [sentinelChanges, { summary: sentinelChanges }],
    },
  };

  const parsed = ui.parseCompareReport(payload);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const analysis = ui.analyzeAccessCompare(parsed.report);
  assert.equal(analysis.totals.rawChangesCount, 2);

  const html = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", fileName: "<evil>.json", analysis },
  }));
  assert.doesNotMatch(html, /RAW_CHANGES_SENTINEL/);
  assert.doesNotMatch(html, /RAW_ISSUE_SENTINEL/);
  assert.doesNotMatch(html, /RAW_EXTRA_ROOT_SENTINEL/);
  assert.doesNotMatch(html, /<evil>/);
  assert.match(html, /selected-report\.json/);
  assert.match(html, /Raw <code>changes<\/code> entries ignored: 2/);
  assert.match(html, /Unexpected record exposed/);
});

test("comparison: null is accepted for incomplete and rejected for false pass", () => {
  const incompleteNull = {
    contractVersion: "1.0",
    command: "compare",
    demo: "invoices",
    status: "incomplete",
    ruleChanged: false,
    baseScenario: "correct",
    headScenario: "database-leak",
    comparison: null,
  };
  const okIncomplete = ui.parseCompareReport(incompleteNull);
  assert.equal(okIncomplete.ok, true);
  if (okIncomplete.ok) {
    const analysis = ui.analyzeAccessCompare(okIncomplete.report);
    assert.equal(analysis.classification, "unavailable");
    const html = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
      state: { kind: "loaded", analysis },
    }));
    assert.match(html, /comparison: null/);
  }

  const falsePassNull = { ...incompleteNull, status: "pass" };
  const rejected = ui.parseCompareReport(falsePassNull);
  assert.equal(rejected.ok, false);
  if (!rejected.ok) {
    assert.ok(rejected.errors.some((e) => e.code === "FALSE_PASS_NO_COMPARISON"));
  }
});

test("strict validator rejects invalid JSON, bad contract fields, prototype pollution, unsafe text, and contradictory passes", () => {
  const badJson = ui.parseCompareReportJson("{not-json SECRET_RAW_FRAGMENT");
  assert.equal(badJson.ok, false);
  if (!badJson.ok) {
    assert.equal(badJson.errors[0]?.code, "INVALID_JSON");
    assert.doesNotMatch(badJson.errors[0]?.message ?? "", /SECRET_RAW_FRAGMENT/);
  }

  assert.equal(ui.parseCompareReportJson("").ok, false);
  assert.equal(ui.parseCompareReportJson(" ".repeat(5 * 1024 * 1024 + 10)).ok, false);

  const wrongVersion = makeComparePayload("correct", "correct", { contractVersion: "2.0" });
  assert.equal(ui.parseCompareReport(wrongVersion).ok, false);

  const wrongDemo = makeComparePayload("correct", "correct", { demo: "other" });
  assert.equal(ui.parseCompareReport(wrongDemo).ok, false);

  const unsafeScenario = makeComparePayload("correct", "correct", { headScenario: "correct<script>" });
  assert.equal(ui.parseCompareReport(unsafeScenario).ok, false);

  const protoPayload = ui.parseCompareReportJson(
    JSON.stringify(makeComparePayload("correct", "correct")).replace("{", '{"__proto__":{},'),
  );
  assert.equal(protoPayload.ok, false);

  const badHeadStatus = makeComparePayload("correct", "database-leak", { status: "pass" });
  const badHeadParsed = ui.parseCompareReport(badHeadStatus);
  assert.equal(badHeadParsed.ok, false);
  if (!badHeadParsed.ok) {
    assert.ok(badHeadParsed.errors.some((e) => e.code === "FALSE_PASS_HEAD_MISMATCH"));
  }

  const falsePassLayer = makeComparePayload("correct", "correct");
  falsePassLayer.comparison.head.identities[0]!.database.gainedRowIds = [BOB_ROW];
  const falsePassLayerParsed = ui.parseCompareReport(falsePassLayer);
  assert.equal(falsePassLayerParsed.ok, false);
  if (!falsePassLayerParsed.ok) {
    assert.ok(falsePassLayerParsed.errors.some((e) => e.code === "FALSE_PASS_LAYER"));
  }

  const badGuarantees = makeComparePayload("correct", "correct");
  (badGuarantees.comparison.head.guarantees as unknown as Record<string, unknown>).rawPayloadsIncluded = true;
  assert.equal(ui.parseCompareReport(badGuarantees).ok, false);

  const badReason = makeComparePayload("correct", "correct");
  badReason.comparison.head.identities[0]!.database.reason = "raw freeform prose";
  assert.equal(ui.parseCompareReport(badReason).ok, false);

  const badSummary = makeComparePayload("correct", "correct");
  badSummary.comparison.head.summary.totalChecks = 99;
  assert.equal(ui.parseCompareReport(badSummary).ok, false);
});

test("SSR empty and invalid states are accessible, CSP-safe, and free of false success copy", () => {
  const emptyHtml = renderToStaticMarkup(createElement(ui.AccessCompareView));
  assert.match(emptyHtml, /type="file"/);
  assert.match(emptyHtml, /accept="\.json,application\/json"/);
  assert.match(emptyHtml, /No upload/);
  assert.match(emptyHtml, /no persistence/i);
  assert.doesNotMatch(emptyHtml, /style="/);

  const invalidHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: {
      kind: "invalid",
      fileName: "broken.json",
      errors: [{ code: "INVALID_CONTRACT_VERSION", path: "$.contractVersion", message: "contractVersion must be \"1.0\"." }],
    },
  }));
  assert.match(invalidHtml, /role="alert"/);
  assert.match(invalidHtml, /Report rejected/);
  assert.match(invalidHtml, /INVALID_CONTRACT_VERSION/);
  assert.doesNotMatch(invalidHtml, /Checks passed/);
  assert.doesNotMatch(invalidHtml, /Base violations resolved/);
  assert.doesNotMatch(invalidHtml, /style="/);
});

function makeSyntheticRule(ruleId = "synthetic-orders-read"): AccessRule {
  return {
    schemaVersion: "0.1.0",
    ruleId,
    status: "approved",
    operation: "read",
    resource: {
      name: "orders",
      schema: "public",
      table: "orders",
      idColumn: "id",
      ownerColumn: "owner_id",
    },
    api: {
      method: "GET",
      path: "/api/orders",
      collectionKey: "orders",
      allowedFields: ["id", "total_cents"],
      protectedFields: ["owner_id"],
    },
    identities: [
      { id: "alice", kind: "authenticated", dbRole: "authenticated", userId: "11111111-1111-1111-1111-111111111111" },
      { id: "bob", kind: "authenticated", dbRole: "authenticated", userId: "22222222-2222-2222-2222-222222222222" },
      { id: "visitor", kind: "anonymous", dbRole: "anon" },
    ],
    records: [
      { id: ALICE_ROW, ownerIdentityId: "alice" },
      { id: BOB_ROW, ownerIdentityId: "bob" },
    ],
    expectations: [
      { identityId: "alice", database: { expectedRowIds: [ALICE_ROW] }, api: { expectedStatus: 200, expectedRowIds: [ALICE_ROW] } },
      { identityId: "bob", database: { expectedRowIds: [BOB_ROW] }, api: { expectedStatus: 200, expectedRowIds: [BOB_ROW] } },
      { identityId: "visitor", database: { expectedRowIds: [] }, api: { expectedStatus: 401, expectedRowIds: [] } },
    ],
    source: {
      kind: "human-authored",
      schemaFiles: ["synthetic/orders.sql"],
      derivedFromPolicyOrResponse: false,
    },
    approval: {
      status: "approved",
      confirmedBy: "synthetic-reviewer",
      confirmedAt: "2026-12-21T00:00:00Z",
      confirmationSource: "explicit-human",
      confirmedSections: ["resource", "owner", "identities", "expectedRows", "statuses", "protectedFields"],
    },
    pendingConfirmations: [],
  };
}

function makeSyntheticObservations(
  mode: "clean" | "bob-api-leak" | "incomplete-api",
): AccessObservation[] {
  return [
    { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_ROW] },
    { identityId: "alice", layer: "api", status: "observed", rowIds: [ALICE_ROW], httpStatus: 200, fields: ["id", "total_cents"] },
    { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_ROW] },
    mode === "incomplete-api"
      ? { identityId: "bob", layer: "api", status: "incomplete", reason: "OBSERVATION_UNREADABLE" }
      : {
          identityId: "bob",
          layer: "api",
          status: "observed",
          rowIds: mode === "bob-api-leak" ? [BOB_ROW, ALICE_ROW] : [BOB_ROW],
          httpStatus: 200,
          fields: ["id", "total_cents"],
        },
    { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
    { identityId: "visitor", layer: "api", status: "observed", rowIds: [], httpStatus: 401, fields: [] },
  ];
}

function makeImportedPayload(
  comparison: ReturnType<typeof compareAccess> | null,
  overrides: Record<string, unknown> = {},
) {
  const status = (overrides.status as AccessVerdictStatus | undefined) ?? comparison?.status ?? "incomplete";
  const exitCode = status === "pass" ? 0 : status === "fail" ? 1 : 2;
  const outcome = status === "pass" ? "ok" : status === "fail" ? "finding" : "incomplete";
  return {
    contractVersion: "1.0",
    command: "rule compare",
    source: "imported-observations",
    status,
    outcome,
    exitCode,
    comparison,
    ...overrides,
  };
}

test("imported-observations format parses real compareAccess results without demo fields or demo commands", () => {
  const rule = makeSyntheticRule();
  const cleanObs = makeSyntheticObservations("clean");
  const leakObs = makeSyntheticObservations("bob-api-leak");
  const incompleteObs = makeSyntheticObservations("incomplete-api");

  // Fix reported (fail -> pass)
  const fixComparison = compareAccess(rule, leakObs, cleanObs);
  assert.equal(fixComparison.status, "pass");
  const fixParsed = ui.parseCompareReport(makeImportedPayload(fixComparison));
  assert.equal(fixParsed.ok, true);
  if (!fixParsed.ok) return;
  assert.equal(fixParsed.report.command, "rule compare");
  assert.equal(fixParsed.report.source, "imported-observations");
  assert.equal("demo" in fixParsed.report, false);
  assert.equal("ruleChanged" in fixParsed.report, false);
  assert.equal("baseScenario" in fixParsed.report, false);
  assert.equal("headScenario" in fixParsed.report, false);

  const fixAnalysis = ui.analyzeAccessCompare(fixParsed.report);
  assert.equal(fixAnalysis.classification, "fixed");
  assert.equal(fixAnalysis.ruleReviewRequired, false);
  assert.equal(fixAnalysis.totals.resolvedViolations, 1);

  const fixHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", fileName: "imported-fix.json", analysis: fixAnalysis },
  }));
  assert.match(fixHtml, /Base/);
  assert.match(fixHtml, /Head/);
  assert.match(fixHtml, /Unauthenticated imported observations/);
  assert.match(fixHtml, /source imported-observations \(unauthenticated\)/);
  assert.match(fixHtml, /Reported violations cleared/);
  assert.doesNotMatch(fixHtml, /Access fix verified/);
  assert.doesNotMatch(fixHtml, /luregate compare|--demo|demo invoices/i);
  assert.doesNotMatch(fixHtml, /style="/);
  assert.doesNotMatch(fixHtml, /<script/i);

  // Unchanged pass
  const passComparison = compareAccess(rule, cleanObs, cleanObs);
  const passParsed = ui.parseCompareReport(makeImportedPayload(passComparison));
  assert.equal(passParsed.ok, true);
  if (passParsed.ok) {
    const passAnalysis = ui.analyzeAccessCompare(passParsed.report);
    assert.equal(passAnalysis.classification, "unchanged-pass");
    const passHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
      state: { kind: "loaded", analysis: passAnalysis },
    }));
    assert.match(passHtml, /No violations in imported data/);
    assert.doesNotMatch(passHtml, /luregate compare|--demo|demo invoices/i);
  }

  // Regression (pass -> fail)
  const failComparison = compareAccess(rule, cleanObs, leakObs);
  assert.equal(failComparison.status, "fail");
  const failParsed = ui.parseCompareReport(makeImportedPayload(failComparison));
  assert.equal(failParsed.ok, true);
  if (failParsed.ok) {
    const failAnalysis = ui.analyzeAccessCompare(failParsed.report);
    assert.equal(failAnalysis.classification, "regression");
    assert.equal(failAnalysis.totals.newViolations, 1);
    const failHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
      state: { kind: "loaded", analysis: failAnalysis },
    }));
    assert.match(failHtml, /New access violations detected/);
    assert.match(failHtml, /aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/);
    assert.match(failHtml, /outcome finding/);
    assert.match(failHtml, /exitCode 1/);
    assert.doesNotMatch(failHtml, /luregate compare|--demo|demo invoices/i);
  }

  // Incomplete observation overrides fail/pass
  const incComparison = compareAccess(rule, cleanObs, incompleteObs);
  assert.equal(incComparison.status, "incomplete");
  const incParsed = ui.parseCompareReport(makeImportedPayload(incComparison));
  assert.equal(incParsed.ok, true);
  if (incParsed.ok) {
    const incAnalysis = ui.analyzeAccessCompare(incParsed.report);
    assert.equal(incAnalysis.classification, "incomplete");
    const incHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
      state: { kind: "loaded", analysis: incAnalysis },
    }));
    assert.match(incHtml, /Verification incomplete/);
    assert.match(incHtml, /outcome incomplete/);
    assert.match(incHtml, /exitCode 2/);
    assert.doesNotMatch(incHtml, /luregate compare|--demo|demo invoices/i);
  }
});

test("imported-observations handles null comparison with error code, strips raw error messages, and flags outer incomplete or drift", () => {
  const sentinelMsg = "<script>RAW_IMPORTED_ERROR_SENTINEL</script>";
  const errorPayload = makeImportedPayload(null, {
    status: "incomplete",
    outcome: "error",
    exitCode: 2,
    error: { code: "INVALID_OBSERVATIONS", message: sentinelMsg },
  });
  const parsedError = ui.parseCompareReport(errorPayload);
  assert.equal(parsedError.ok, true);
  if (!parsedError.ok) return;

  assert.deepEqual(parsedError.report.error, { code: "INVALID_OBSERVATIONS" });
  const errorAnalysis = ui.analyzeAccessCompare(parsedError.report);
  assert.equal(errorAnalysis.classification, "unavailable");
  const errorHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis: errorAnalysis },
  }));
  assert.match(errorHtml, /INVALID_OBSERVATIONS/);
  assert.match(errorHtml, /comparison: null/);
  assert.match(errorHtml, /Unauthenticated imported observations/);
  assert.doesNotMatch(errorHtml, /RAW_IMPORTED_ERROR_SENTINEL/);
  assert.doesNotMatch(errorHtml, /luregate compare|--demo|demo invoices/i);

  // Outer incomplete around a passing comparison never produces a false pass
  const rule = makeSyntheticRule();
  const cleanComparison = compareAccess(rule, makeSyntheticObservations("clean"), makeSyntheticObservations("clean"));
  const downgraded = makeImportedPayload(cleanComparison, {
    status: "incomplete",
    outcome: "incomplete",
    exitCode: 2,
  });
  const parsedDowngraded = ui.parseCompareReport(downgraded);
  assert.equal(parsedDowngraded.ok, true);
  if (parsedDowngraded.ok) {
    assert.equal(ui.analyzeAccessCompare(parsedDowngraded.report).classification, "incomplete");
  }

  // Raw text inside comparison.issues is never rendered
  const sentinelIssue = "RAW_COMPARISON_ISSUE_SENTINEL";
  const withIssueSentinel = {
    ...cleanComparison,
    issues: [{ code: "BASE_INCOMPLETE", message: sentinelIssue }],
  };
  const parsedIssue = ui.parseCompareReport(makeImportedPayload(withIssueSentinel as ReturnType<typeof compareAccess>));
  assert.equal(parsedIssue.ok, true);
  if (parsedIssue.ok) {
    const html = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
      state: { kind: "loaded", analysis: ui.analyzeAccessCompare(parsedIssue.report) },
    }));
    assert.doesNotMatch(html, /RAW_COMPARISON_ISSUE_SENTINEL/);
  }
});

test("imported-observations rejects demo fields, invalid envelopes, contradictory passes, and bad comparison metadata", () => {
  const rule = makeSyntheticRule();
  const cleanObs = makeSyntheticObservations("clean");
  const leakObs = makeSyntheticObservations("bob-api-leak");
  const passComparison = compareAccess(rule, cleanObs, cleanObs);
  const failComparison = compareAccess(rule, cleanObs, leakObs);
  const incComparison = compareAccess(rule, cleanObs, makeSyntheticObservations("incomplete-api"));

  for (const [key, value] of [
    ["demo", "invoices"],
    ["baseScenario", "correct"],
    ["headScenario", "correct"],
  ] as const) {
    const res = ui.parseCompareReport(makeImportedPayload(passComparison, { [key]: value }));
    assert.equal(res.ok, false, `Expected rejection when ${key} is present`);
    if (!res.ok) assert.ok(res.errors.some((e) => e.code === "UNEXPECTED_FIELD" && e.path === `$.${key}`));
  }

  assert.equal(ui.parseCompareReport(makeImportedPayload(passComparison, { source: "demo" })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(passComparison, { outcome: "ok-with-skips" })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(passComparison, { exitCode: 1 })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(passComparison, { error: { code: "SOME_ERR" } })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(null, { status: "pass", outcome: "ok", exitCode: 0 })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(null, { status: "fail", outcome: "finding", exitCode: 1 })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(failComparison, { status: "pass", outcome: "ok", exitCode: 0 })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(incComparison, { status: "fail", outcome: "finding", exitCode: 1 })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(incComparison, { status: "pass", outcome: "ok", exitCode: 0 })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(null, { error: { code: "bad code<>" } })).ok, false);
  assert.equal(ui.parseCompareReport(makeImportedPayload(null, { error: null })).ok, false);

  const badGuarantees = {
    ...passComparison,
    guarantees: { ...passComparison.guarantees, incompleteOverridesFail: false },
  };
  assert.equal(ui.parseCompareReport(makeImportedPayload(badGuarantees as ReturnType<typeof compareAccess>)).ok, false);

  const badSummary = {
    ...passComparison,
    summary: { ...passComparison.summary, totalPairs: 99 },
  };
  assert.equal(ui.parseCompareReport(makeImportedPayload(badSummary)).ok, false);
});

test("compare demo invoices with ruleChanged: true distinguishes passing downgraded to incomplete vs failing remaining fail", () => {
  const passingDowngraded = makeComparePayload("database-leak", "correct", {
    ruleChanged: true,
    status: "incomplete",
    replayCommand: "luregate compare --demo invoices --base abc1234 --head def5678",
  });
  const parsedPass = ui.parseCompareReport(passingDowngraded);
  assert.equal(parsedPass.ok, true);
  if (!parsedPass.ok) return;
  assert.equal(parsedPass.report.replayCommand, "luregate compare --demo invoices --base abc1234 --head def5678");

  const passAnalysis = ui.analyzeAccessCompare(parsedPass.report);
  assert.equal(passAnalysis.classification, "review-required");
  assert.equal(passAnalysis.resourceLabel, "invoices");
  assert.equal(passAnalysis.hasIncompleteEvidence, true);
  assert.ok(passAnalysis.ruleChangeNotice);
  assert.equal(passAnalysis.ruleChangeNotice.kind, "passing-downgraded-to-incomplete");
  assert.equal(passAnalysis.ruleChangeNotice.effectiveStatus, "incomplete");
  assert.equal(passAnalysis.ruleChangeNotice.baseRuleComparisonStatus, "pass");

  const passHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis: passAnalysis },
  }));
  assert.match(passHtml, /Proposed rule change — explicit review required/);
  assert.match(passHtml, /Effective status: incomplete/);
  assert.match(passHtml, /downgraded to incomplete/i);
  assert.match(passHtml, /Resource: invoices/);
  assert.match(passHtml, /luregate compare --demo invoices --base abc1234 --head def5678/);
  assert.doesNotMatch(passHtml, /Checks passed/);
  assert.doesNotMatch(passHtml, /Base violations resolved/);
  assert.doesNotMatch(passHtml, /Access fix verified/);

  const failingRuleChanged = makeComparePayload("correct", "database-leak", {
    ruleChanged: true,
    status: "fail",
    replayCommand: "luregate compare --demo invoices; rm -rf /",
  });
  const parsedFail = ui.parseCompareReport(failingRuleChanged);
  assert.equal(parsedFail.ok, true);
  if (!parsedFail.ok) return;
  assert.equal("replayCommand" in parsedFail.report, false);

  const failAnalysis = ui.analyzeAccessCompare(parsedFail.report);
  assert.equal(failAnalysis.classification, "review-required");
  assert.ok(failAnalysis.ruleChangeNotice);
  assert.equal(failAnalysis.ruleChangeNotice.kind, "failing-under-base-rule");
  assert.equal(failAnalysis.ruleChangeNotice.effectiveStatus, "fail");
  assert.equal(failAnalysis.ruleChangeNotice.baseRuleComparisonStatus, "fail");

  const failHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis: failAnalysis },
  }));
  assert.match(failHtml, /Proposed rule change — explicit review required/);
  assert.match(failHtml, /Effective status: fail/);
  assert.match(failHtml, /remain fail under the base rule/i);
  assert.doesNotMatch(failHtml, /rm -rf/);
});

test("imported rule compare validates optional ruleChange metadata and safely rejects invalid or malicious values", () => {
  const rule = makeSyntheticRule();
  const cleanObs = makeSyntheticObservations("clean");
  const passComparison = compareAccess(rule, cleanObs, cleanObs);
  const baseDigest = `sha256:${"1".repeat(64)}`;
  const headDigest = `sha256:${"2".repeat(64)}`;

  // Valid changed + unapproved ruleChange triggers review banner
  const withChangedRule = makeImportedPayload(passComparison, {
    ruleChange: {
      baseDigest,
      headDigest,
      headApproved: false,
      changedSections: ["protectedFields", "expectedRows"],
      extraNote: "<script>RAW_RULE_CHANGE_SENTINEL</script>",
    },
  });
  const parsedChanged = ui.parseCompareReport(withChangedRule);
  assert.equal(parsedChanged.ok, true);
  if (!parsedChanged.ok) return;

  const changedAnalysis = ui.analyzeAccessCompare(parsedChanged.report);
  assert.equal(changedAnalysis.classification, "review-required");
  assert.equal(changedAnalysis.ruleReviewRequired, true);
  assert.equal(changedAnalysis.resourceLabel, "orders");
  assert.ok(changedAnalysis.ruleDriftReasons.includes("rule-digest-changed"));
  assert.ok(changedAnalysis.ruleDriftReasons.includes("head-rule-unapproved"));
  assert.deepEqual(changedAnalysis.ruleChange, {
    baseDigest,
    headDigest,
    headApproved: false,
    changedSections: ["expectedRows", "protectedFields"],
  });
  assert.ok(changedAnalysis.ruleChangeNotice);
  assert.equal(changedAnalysis.ruleChangeNotice.effectiveStatus, "incomplete");

  const changedHtml = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis: changedAnalysis },
  }));
  assert.match(changedHtml, /Unverified imported observation/);
  assert.match(changedHtml, /Proposed rule change — explicit review required/);
  assert.match(changedHtml, /Head rule unapproved/);
  assert.match(changedHtml, /expectedRows/);
  assert.match(changedHtml, /protectedFields/);
  assert.match(changedHtml, new RegExp(baseDigest));
  assert.match(changedHtml, new RegExp(headDigest));
  assert.doesNotMatch(changedHtml, /RAW_RULE_CHANGE_SENTINEL/);
  assert.doesNotMatch(changedHtml, /No violations in imported data/);

  // Valid unchanged + approved ruleChange stays clean pass
  const withUnchangedRule = makeImportedPayload(passComparison, {
    ruleChange: {
      baseDigest,
      headDigest: baseDigest,
      headApproved: true,
      changedSections: [],
    },
  });
  const parsedUnchanged = ui.parseCompareReport(withUnchangedRule);
  assert.equal(parsedUnchanged.ok, true);
  if (!parsedUnchanged.ok) return;
  const unchangedAnalysis = ui.analyzeAccessCompare(parsedUnchanged.report);
  assert.equal(unchangedAnalysis.classification, "unchanged-pass");
  assert.equal(unchangedAnalysis.ruleReviewRequired, false);
  assert.equal(unchangedAnalysis.ruleChangeNotice, null);

  // Invalid or malicious ruleChange payloads are rejected
  const invalidRuleChanges: unknown[] = [
    null,
    "changed",
    { baseDigest: "not-a-digest", headDigest, headApproved: true, changedSections: [] },
    { baseDigest, headDigest: `sha256:${"Z".repeat(64)}`, headApproved: true, changedSections: [] },
    { baseDigest, headDigest, headApproved: "true", changedSections: [] },
    { baseDigest, headDigest, headApproved: true, changedSections: ["<script>alert(1)</script>"] },
    { baseDigest, headDigest, headApproved: true, changedSections: ["__proto__"] },
    { baseDigest, headDigest, headApproved: true, changedSections: "owner" },
    {
      baseDigest,
      headDigest,
      headApproved: true,
      changedSections: Array.from({ length: 33 }, (_, i) => `section${i}`),
    },
  ];
  for (const ruleChange of invalidRuleChanges) {
    const res = ui.parseCompareReport(makeImportedPayload(passComparison, { ruleChange }));
    assert.equal(res.ok, false, `Expected rejection for invalid ruleChange: ${JSON.stringify(ruleChange)}`);
  }

  const protoRuleChange = ui.parseCompareReportJson(
    JSON.stringify(withUnchangedRule).replace('"baseDigest"', '"__proto__":{},"baseDigest"'),
  );
  assert.equal(protoRuleChange.ok, false);
});

test("unchanged violation is explicitly flagged even when base equals head", () => {
  const payload = makeComparePayload("database-leak", "database-leak");
  const parsed = ui.parseCompareReport(payload);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const analysis = ui.analyzeAccessCompare(parsed.report);
  const aliceDb = analysis.identities.find((i) => i.identityId === "alice")?.database;
  assert.ok(aliceDb);
  assert.equal(aliceDb.changed, false);
  assert.equal(aliceDb.isUnchangedViolation, true);
  assert.equal(aliceDb.classification, "unchanged-violation");
  assert.equal(aliceDb.resource, "invoices");

  const html = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis },
  }));
  assert.match(html, /Unchanged violation/);
  assert.match(html, /Violations unchanged/);
});

test("incomplete evidence with empty deltas is never labeled as no regressions or isolated", () => {
  const aliceDb = makeLayer("database", [ALICE_ROW], {
    observationStatus: "incomplete",
    observedRowIds: null,
    gainedRowIds: [],
    missingRowIds: [],
    unknownRowIds: [],
    reason: "OBSERVATION_UNREADABLE",
  });
  const aliceApi = makeLayer("api", [ALICE_ROW], {
    observationStatus: "incomplete",
    observedRowIds: null,
    gainedRowIds: [],
    missingRowIds: [],
    unknownRowIds: [],
    observedFields: [],
    forbiddenFields: [],
    unexpectedFields: [],
    reason: "OBSERVATION_UNREADABLE",
  });
  const base = makeScenarioVerdict("correct", {
    status: "incomplete",
    identities: [{ identityId: "alice", kind: "authenticated", status: "incomplete", database: aliceDb, api: aliceApi }],
  });
  const head = makeScenarioVerdict("correct", {
    status: "incomplete",
    identities: [{ identityId: "alice", kind: "authenticated", status: "incomplete", database: aliceDb, api: aliceApi }],
  });

  const parsed = ui.parseCompareReport({
    contractVersion: "1.0",
    command: "compare",
    demo: "invoices",
    status: "incomplete",
    ruleChanged: false,
    baseScenario: "correct",
    headScenario: "correct",
    comparison: { base, head, changes: [] },
  });
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const analysis = ui.analyzeAccessCompare(parsed.report);
  assert.equal(analysis.classification, "incomplete");
  assert.equal(analysis.hasIncompleteEvidence, true);

  const html = renderToStaticMarkup(createElement(ui.AccessComparePanel, {
    state: { kind: "loaded", analysis },
  }));
  assert.match(html, /Incomplete evidence/);
  assert.match(html, /do not prove isolation or no regressions/i);
  assert.match(html, /empty row delta does not prove isolation or no regressions/i);
  assert.match(html, /empty field delta does not prove isolation or no regressions/i);
  assert.doesNotMatch(html, /No row ID changes or violations on this layer/);
  assert.doesNotMatch(html, /No forbidden, unexpected, or changed fields/);
  assert.doesNotMatch(html, /No access violations/);
});

test("imported reports accept ruleChanged with matching ruleChange metadata and reject false pass when ruleChanged is true", () => {
  const rule = makeSyntheticRule();
  const cleanObs = makeSyntheticObservations("clean");
  const passComparison = compareAccess(rule, cleanObs, cleanObs);
  const baseDigest = `sha256:${"a".repeat(64)}`;
  const headDigest = `sha256:${"b".repeat(64)}`;

  const validIncomplete = makeImportedPayload(passComparison, {
    status: "incomplete",
    outcome: "incomplete",
    exitCode: 2,
    ruleChanged: true,
    ruleChange: {
      baseDigest,
      headDigest,
      headApproved: true,
      changedSections: ["identities"],
    },
  });
  const parsedValid = ui.parseCompareReport(validIncomplete);
  assert.equal(parsedValid.ok, true);
  if (!parsedValid.ok) return;
  const analysis = ui.analyzeAccessCompare(parsedValid.report);
  assert.equal(analysis.ruleReviewRequired, true);
  assert.equal(analysis.ruleChangeNotice?.kind, "passing-downgraded-to-incomplete");

  const falsePass = makeImportedPayload(passComparison, {
    status: "pass",
    outcome: "ok",
    exitCode: 0,
    ruleChanged: true,
  });
  assert.equal(ui.parseCompareReport(falsePass).ok, false);

  const nonBool = makeImportedPayload(passComparison, { ruleChanged: "true" });
  assert.equal(ui.parseCompareReport(nonBool).ok, false);
});

test("new UI modules perform zero network calls, zero persistence, and zero raw HTML injection", () => {
  const modelSource = readFileSync(MODEL_ENTRY, "utf8");
  const viewSource = readFileSync(VIEW_ENTRY, "utf8");
  for (const source of [modelSource, viewSource]) {
    assert.doesNotMatch(source, /\bfetch\s*\(/);
    assert.doesNotMatch(source, /XMLHttpRequest|WebSocket|sendBeacon/);
    assert.doesNotMatch(source, /localStorage|sessionStorage|indexedDB|document\.cookie/);
    assert.doesNotMatch(source, /dangerouslySetInnerHTML|innerHTML|outerHTML/);
  }
});
