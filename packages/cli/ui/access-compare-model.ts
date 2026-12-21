import type {
  AccessIdentityVerdict,
  AccessLayer,
  AccessLayerVerdict,
  AccessRuleIdentityKind,
  AccessVerdictGuarantees,
  AccessVerdictIssue,
  AccessVerdictIssueCode,
  AccessVerdictReport,
  AccessVerdictRuleIssue,
  AccessVerdictRuleStatus,
  AccessVerdictStatus,
} from "@luregate/core";

export const ACCESS_COMPARE_MAX_FILE_BYTES = 5 * 1024 * 1024;
export const ACCESS_COMPARE_DEMO = "invoices" as const;
export const ACCESS_COMPARE_COMMAND = "compare" as const;
export const ACCESS_RULE_COMPARE_COMMAND = "rule compare" as const;
export const ACCESS_IMPORTED_OBSERVATIONS_SOURCE = "imported-observations" as const;
export const ACCESS_COMPARE_CONTRACT_VERSION = "1.0" as const;
export const ACCESS_VERDICT_SCHEMA_VERSION = "0.1.0" as const;

export type AccessImportedOutcome = "ok" | "finding" | "incomplete" | "error";

export interface AccessCompareComparisonPayload {
  base: AccessVerdictReport;
  head: AccessVerdictReport;
  changes: unknown[];
}

export interface AccessImportedComparisonPayload extends AccessCompareComparisonPayload {
  status: AccessVerdictStatus;
}

export interface AccessRuleChangeMetadata {
  baseDigest: string;
  headDigest: string;
  headApproved: boolean;
  changedSections: string[];
}

export type RuleChangeNoticeKind =
  | "passing-downgraded-to-incomplete"
  | "failing-under-base-rule"
  | "incomplete-under-base-rule";

export interface RuleChangeNotice {
  kind: RuleChangeNoticeKind;
  title: string;
  message: string;
  effectiveStatus: AccessVerdictStatus;
  baseRuleComparisonStatus: AccessVerdictStatus | null;
}

export interface AccessCompareReport {
  contractVersion: typeof ACCESS_COMPARE_CONTRACT_VERSION;
  command: typeof ACCESS_COMPARE_COMMAND;
  demo: typeof ACCESS_COMPARE_DEMO;
  status: AccessVerdictStatus;
  ruleChanged: boolean;
  baseScenario: string;
  headScenario: string;
  replayCommand?: string;
  comparison: AccessCompareComparisonPayload | null;
}

export interface AccessImportedCompareReport {
  contractVersion: typeof ACCESS_COMPARE_CONTRACT_VERSION;
  command: typeof ACCESS_RULE_COMPARE_COMMAND;
  source: typeof ACCESS_IMPORTED_OBSERVATIONS_SOURCE;
  status: AccessVerdictStatus;
  outcome: AccessImportedOutcome;
  exitCode: 0 | 1 | 2;
  ruleChanged?: boolean;
  ruleChange?: AccessRuleChangeMetadata;
  comparison: AccessImportedComparisonPayload | null;
  error?: { code: string };
}

export type AnyAccessCompareReport = AccessCompareReport | AccessImportedCompareReport;

export function isImportedCompareReport(
  report: AnyAccessCompareReport,
): report is AccessImportedCompareReport {
  return report.command === ACCESS_RULE_COMPARE_COMMAND;
}

export interface AccessValidationError {
  code: string;
  path: string;
  message: string;
}

export type ParseAccessCompareResult =
  | { ok: true; report: AnyAccessCompareReport }
  | { ok: false; errors: AccessValidationError[] };

export type LayerChangeKind =
  | "regression"
  | "mixed"
  | "unchanged-violation"
  | "partial-fix"
  | "fixed"
  | "unchanged-pass"
  | "incomplete"
  | "missing-identity";

export type OverallCompareClassification =
  | "unavailable"
  | "review-required"
  | "regression"
  | "mixed"
  | "incomplete"
  | "unchanged-fail"
  | "partial-fix"
  | "fixed"
  | "unchanged-pass";

export interface AccessLayerDiff {
  identityId: string;
  kind: AccessRuleIdentityKind;
  resource: string | null;
  layer: AccessLayer;
  presence: "both" | "base-only" | "head-only";
  classification: LayerChangeKind;
  changed: boolean;
  isUnchangedViolation: boolean;
  baseStatus: AccessVerdictStatus | null;
  headStatus: AccessVerdictStatus | null;
  baseObservationStatus: AccessLayerVerdict["observationStatus"] | null;
  headObservationStatus: AccessLayerVerdict["observationStatus"] | null;
  baseReason: string | null;
  headReason: string | null;
  expectedRowIdsChanged: boolean;
  baseExpectedRowIds: string[];
  headExpectedRowIds: string[];
  baseObservedRowIds: string[] | null;
  headObservedRowIds: string[] | null;
  observedGainedRowIds: string[];
  observedLostRowIds: string[];
  observedRetainedRowIds: string[];
  newGainedRowIds: string[];
  unchangedGainedRowIds: string[];
  resolvedGainedRowIds: string[];
  newMissingRowIds: string[];
  unchangedMissingRowIds: string[];
  resolvedMissingRowIds: string[];
  newUnknownRowIds: string[];
  unchangedUnknownRowIds: string[];
  resolvedUnknownRowIds: string[];
  baseExpectedHttpStatus: number | null;
  headExpectedHttpStatus: number | null;
  baseObservedHttpStatus: number | null;
  headObservedHttpStatus: number | null;
  baseStatusMismatch: boolean;
  headStatusMismatch: boolean;
  httpStatusChanged: boolean;
  httpStatusTransition: "none" | "regression" | "unchanged-violation" | "fixed" | "changed" | "incomplete";
  newForbiddenFields: string[];
  unchangedForbiddenFields: string[];
  resolvedForbiddenFields: string[];
  newUnexpectedFields: string[];
  unchangedUnexpectedFields: string[];
  resolvedUnexpectedFields: string[];
  observedFieldsAdded: string[];
  observedFieldsRemoved: string[];
  headIssueCodes: AccessVerdictIssueCode[];
  baseIssueCodes: AccessVerdictIssueCode[];
  newViolationCount: number;
  unchangedViolationCount: number;
  resolvedViolationCount: number;
  hasIdDelta: boolean;
  hasHttpDelta: boolean;
  hasFieldDelta: boolean;
}

export interface AccessIdentityDiff {
  identityId: string;
  kind: AccessRuleIdentityKind;
  resource: string | null;
  presence: "both" | "base-only" | "head-only";
  baseStatus: AccessVerdictStatus | null;
  headStatus: AccessVerdictStatus | null;
  classification: LayerChangeKind;
  database: AccessLayerDiff;
  api: AccessLayerDiff;
}

export type RuleDriftKind =
  | "declared-rule-changed"
  | "rule-digest-changed"
  | "head-rule-unapproved"
  | "rule-id-changed"
  | "resource-changed"
  | "identities-changed"
  | "expected-rows-changed"
  | "expected-http-status-changed";

export interface AccessCompareTotals {
  identitiesCompared: number;
  layersCompared: number;
  newViolations: number;
  unchangedViolations: number;
  resolvedViolations: number;
  regressionLayers: number;
  mixedLayers: number;
  unchangedViolationLayers: number;
  fixedLayers: number;
  incompleteLayers: number;
  observedRowGains: number;
  observedRowLosses: number;
  headForbiddenFields: number;
  headUnexpectedFields: number;
  headHttpMismatches: number;
  rawChangesCount: number;
}

export interface AccessCompareAnalysis {
  report: AnyAccessCompareReport;
  classification: OverallCompareClassification;
  resourceLabel: string | null;
  ruleId: string | null;
  ruleChange: AccessRuleChangeMetadata | null;
  ruleChangeNotice: RuleChangeNotice | null;
  hasIncompleteEvidence: boolean;
  ruleReviewRequired: boolean;
  ruleDriftReasons: RuleDriftKind[];
  blanketDenialBase: boolean;
  blanketDenialHead: boolean;
  ownerControlBrokenBase: boolean;
  ownerControlBrokenHead: boolean;
  identities: AccessIdentityDiff[];
  totals: AccessCompareTotals;
}

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SAFE_SCENARIO_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/i;
const SAFE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const SAFE_RULE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/i;
const SAFE_RULE_DIGEST_RE = /^(?:sha256:)?[0-9a-f]{64}$/;
const SAFE_RULE_SECTION_RE = /^[a-z][a-zA-Z0-9._-]{0,63}$/;
const SAFE_DEMO_REPLAY_CMD_RE = /^luregate compare --demo invoices(?: --(?:base|head|base-scenario|head-scenario) [a-zA-Z0-9][a-zA-Z0-9._-]{0,63}){0,4}$/;
const MAX_CHANGED_SECTIONS = 32;
const SAFE_DB_IDENT_RE = /^[a-z_][a-z0-9_-]{0,63}$/i;
const SAFE_API_PATH_RE = /^\/[a-zA-Z0-9/_:-]{0,127}$/;
const SAFE_FIELD_NAME_RE = /^[a-z_][a-z0-9_-]{0,127}$/i;
const SAFE_REASON_CODE_RE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/;
const SAFE_RULE_ISSUE_CODE_RE = /^[A-Z][A-Z0-9_-]{1,63}$/;
const SAFE_ERROR_CODE_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/;
const SAFE_RULE_PATH_RE = /^[a-zA-Z0-9_[\].-]{0,128}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const VALID_STATUSES = new Set<string>(["pass", "fail", "incomplete"]);
const VALID_IMPORTED_OUTCOMES = new Set<string>(["ok", "finding", "incomplete", "error"]);
const DEMO_ONLY_KEYS = ["demo", "baseScenario", "headScenario"] as const;
const COMPARISON_COUNT_KEYS = [
  "totalPairs",
  "comparablePairs",
  "incomparablePairs",
  "changedPairs",
  "unchangedPairs",
  "newFailures",
  "preexistingFailures",
  "resolvedFailures",
  "gainedRowCount",
  "lostRowCount",
  "httpStatusChanges",
  "addedFieldCount",
  "removedFieldCount",
] as const;
const VALID_RULE_STATUSES = new Set<string>(["approved", "draft", "missing", "invalid"]);
const VALID_IDENTITY_KINDS = new Set<string>(["authenticated", "anonymous"]);
const VALID_LAYERS = new Set<string>(["database", "api"]);
const VALID_OBSERVATION_STATUSES = new Set<string>(["observed", "incomplete", "missing"]);

export const KNOWN_VERDICT_ISSUE_CODES = new Set<AccessVerdictIssueCode>([
  "RULE_MISSING",
  "RULE_DRAFT",
  "RULE_INVALID",
  "OBSERVATIONS_INVALID",
  "OBSERVATION_UNREADABLE",
  "OBSERVATION_RAW_DATA_FORBIDDEN",
  "OBSERVATION_UNKNOWN_IDENTITY",
  "OBSERVATION_INVALID_LAYER",
  "OBSERVATION_DUPLICATE",
  "OBSERVATION_MISSING_LAYER",
  "OBSERVATION_INCOMPLETE",
  "OBSERVATION_REASON_INVALID",
  "OBSERVATION_INCONSISTENT",
  "OBSERVATION_UNKNOWN_ROW_ID",
  "UNEXPECTED_ROW_GAINED",
  "MISSING_EXPECTED_ROW",
  "UNEXPECTED_HTTP_STATUS",
  "FORBIDDEN_FIELD_EXPOSED",
  "UNEXPECTED_FIELD_EXPOSED",
  "BLANKET_DENIAL",
]);

export const VERDICT_ISSUE_LABELS: Record<AccessVerdictIssueCode, string> = Object.freeze({
  RULE_MISSING: "Approved access rule is missing",
  RULE_DRAFT: "Access rule is still a draft",
  RULE_INVALID: "Access rule failed validation",
  OBSERVATIONS_INVALID: "Observations payload is invalid",
  OBSERVATION_UNREADABLE: "Observation could not be read",
  OBSERVATION_RAW_DATA_FORBIDDEN: "Raw payload data rejected",
  OBSERVATION_UNKNOWN_IDENTITY: "Unknown identity observed",
  OBSERVATION_INVALID_LAYER: "Invalid observation layer",
  OBSERVATION_DUPLICATE: "Duplicate observation detected",
  OBSERVATION_MISSING_LAYER: "Layer observation missing",
  OBSERVATION_INCOMPLETE: "Observation incomplete",
  OBSERVATION_REASON_INVALID: "Invalid observation reason code",
  OBSERVATION_INCONSISTENT: "Observation data inconsistent",
  OBSERVATION_UNKNOWN_ROW_ID: "Unknown row ID observed",
  UNEXPECTED_ROW_GAINED: "Unexpected record exposed",
  MISSING_EXPECTED_ROW: "Expected record missing",
  UNEXPECTED_HTTP_STATUS: "Unexpected HTTP status",
  FORBIDDEN_FIELD_EXPOSED: "Forbidden field exposed",
  UNEXPECTED_FIELD_EXPOSED: "Undeclared field exposed",
  BLANKET_DENIAL: "Blanket denial detected (all owner reads empty)",
});

export const RULE_DRIFT_LABELS: Record<RuleDriftKind, string> = Object.freeze({
  "declared-rule-changed": "Report declares ruleChanged = true",
  "rule-digest-changed": "Rule digest or sections changed between base and head",
  "head-rule-unapproved": "Proposed head rule is not approved",
  "rule-id-changed": "Rule ID changed between base and head",
  "resource-changed": "Target resource or API route changed",
  "identities-changed": "Declared identities differ between base and head",
  "expected-rows-changed": "Expected row IDs differ for at least one identity",
  "expected-http-status-changed": "Expected HTTP status differs for at least one identity",
});

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasForbiddenKey(record: Record<string, unknown>): boolean {
  for (const key of Object.getOwnPropertyNames(record)) {
    if (FORBIDDEN_KEYS.has(key)) return true;
  }
  return false;
}

function hasOwn(record: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(record, key);
}

function isNonNegativeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && Number.isSafeInteger(value) && value >= 0;
}

function isHttpStatus(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 100 && value <= 599;
}

function isSafeString(value: unknown, pattern: RegExp): value is string {
  return typeof value === "string" && pattern.test(value);
}

function isSafeFieldName(value: unknown): value is string {
  return typeof value === "string" && !FORBIDDEN_KEYS.has(value) && SAFE_FIELD_NAME_RE.test(value);
}

function isSafeReasonCode(value: unknown): value is string {
  return typeof value === "string" && value.length >= 2 && value.length <= 64 && SAFE_REASON_CODE_RE.test(value);
}

function compareLex(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sortUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort(compareLex);
}

function pushError(errors: AccessValidationError[], code: string, path: string, message: string): void {
  if (errors.length < 24) {
    errors.push({ code, path, message });
  }
}

function validateStringArray(
  value: unknown,
  path: string,
  check: (item: unknown) => item is string,
  code: string,
  itemDesc: string,
  errors: AccessValidationError[],
  normalize?: (item: string) => string,
): string[] | null {
  if (!Array.isArray(value)) {
    pushError(errors, code, path, `Expected an array of ${itemDesc}.`);
    return null;
  }
  const out: string[] = [];
  for (let i = 0; i < value.length; i += 1) {
    const item = value[i];
    if (!check(item)) {
      pushError(errors, code, `${path}[${i}]`, `Contains an invalid ${itemDesc}.`);
      return null;
    }
    out.push(normalize ? normalize(item) : item);
  }
  return sortUnique(out);
}

function validateIssue(
  value: unknown,
  path: string,
  errors: AccessValidationError[],
): AccessVerdictIssue | null {
  if (!isPlainRecord(value) || hasForbiddenKey(value)) {
    pushError(errors, "INVALID_ISSUE", path, "Issue entry must be a plain object.");
    return null;
  }
  if (typeof value.code !== "string" || !KNOWN_VERDICT_ISSUE_CODES.has(value.code as AccessVerdictIssueCode)) {
    pushError(errors, "INVALID_ISSUE_CODE", `${path}.code`, "Unknown or invalid verdict issue code.");
    return null;
  }
  const issue: AccessVerdictIssue = {
    code: value.code as AccessVerdictIssueCode,
    // Never retain or render untrusted raw issue message text.
    message: VERDICT_ISSUE_LABELS[value.code as AccessVerdictIssueCode],
  };
  if (hasOwn(value, "identityId") && value.identityId !== undefined) {
    if (!isSafeString(value.identityId, SAFE_ID_RE)) {
      pushError(errors, "INVALID_ISSUE_IDENTITY", `${path}.identityId`, "Invalid identity identifier.");
      return null;
    }
    issue.identityId = value.identityId;
  }
  if (hasOwn(value, "layer") && value.layer !== undefined) {
    if (typeof value.layer !== "string" || !VALID_LAYERS.has(value.layer)) {
      pushError(errors, "INVALID_ISSUE_LAYER", `${path}.layer`, "Layer must be \"database\" or \"api\".");
      return null;
    }
    issue.layer = value.layer as AccessLayer;
  }
  if (hasOwn(value, "reason") && value.reason !== undefined) {
    if (!isSafeReasonCode(value.reason)) {
      pushError(errors, "INVALID_ISSUE_REASON", `${path}.reason`, "Invalid observation reason code.");
      return null;
    }
    issue.reason = value.reason;
  }
  return issue;
}

function validateRuleIssue(
  value: unknown,
  path: string,
  errors: AccessValidationError[],
): AccessVerdictRuleIssue | null {
  if (!isPlainRecord(value) || hasForbiddenKey(value)) {
    pushError(errors, "INVALID_RULE_ISSUE", path, "Rule issue entry must be a plain object.");
    return null;
  }
  if (!isSafeString(value.code, SAFE_RULE_ISSUE_CODE_RE)) {
    pushError(errors, "INVALID_RULE_ISSUE_CODE", `${path}.code`, "Invalid rule issue code.");
    return null;
  }
  if (typeof value.path !== "string" || !SAFE_RULE_PATH_RE.test(value.path)) {
    pushError(errors, "INVALID_RULE_ISSUE_PATH", `${path}.path`, "Invalid rule issue path.");
    return null;
  }
  return {
    code: value.code as AccessVerdictRuleIssue["code"],
    path: value.path,
  };
}

function validateLayerVerdict(
  value: unknown,
  expectedLayer: AccessLayer,
  path: string,
  errors: AccessValidationError[],
): AccessLayerVerdict | null {
  if (!isPlainRecord(value) || hasForbiddenKey(value)) {
    pushError(errors, "INVALID_LAYER", path, `Layer verdict for "${expectedLayer}" must be a plain object.`);
    return null;
  }
  if (value.layer !== expectedLayer) {
    pushError(errors, "LAYER_MISMATCH", `${path}.layer`, `Expected layer "${expectedLayer}".`);
    return null;
  }
  if (typeof value.status !== "string" || !VALID_STATUSES.has(value.status)) {
    pushError(errors, "INVALID_LAYER_STATUS", `${path}.status`, "Layer status must be pass, fail, or incomplete.");
    return null;
  }
  if (typeof value.observationStatus !== "string" || !VALID_OBSERVATION_STATUSES.has(value.observationStatus)) {
    pushError(errors, "INVALID_OBSERVATION_STATUS", `${path}.observationStatus`, "Observation status must be observed, incomplete, or missing.");
    return null;
  }

  let reason: string | undefined;
  if (hasOwn(value, "reason") && value.reason !== undefined) {
    if (!isSafeReasonCode(value.reason)) {
      pushError(errors, "INVALID_REASON_CODE", `${path}.reason`, "Observation reason must be a stable uppercase code.");
      return null;
    }
    reason = value.reason;
  }

  const normalizeUuid = (id: string) => id.toLowerCase();
  const isUuid = (item: unknown): item is string => typeof item === "string" && UUID_RE.test(item);

  const expectedRowIds = validateStringArray(value.expectedRowIds, `${path}.expectedRowIds`, isUuid, "INVALID_ROW_IDS", "UUID row IDs", errors, normalizeUuid);
  const observedRowIds = value.observedRowIds === null
    ? null
    : validateStringArray(value.observedRowIds, `${path}.observedRowIds`, isUuid, "INVALID_ROW_IDS", "UUID row IDs", errors, normalizeUuid);
  const gainedRowIds = validateStringArray(value.gainedRowIds, `${path}.gainedRowIds`, isUuid, "INVALID_ROW_IDS", "UUID row IDs", errors, normalizeUuid);
  const missingRowIds = validateStringArray(value.missingRowIds, `${path}.missingRowIds`, isUuid, "INVALID_ROW_IDS", "UUID row IDs", errors, normalizeUuid);
  const unknownRowIds = validateStringArray(value.unknownRowIds, `${path}.unknownRowIds`, isUuid, "INVALID_ROW_IDS", "UUID row IDs", errors, normalizeUuid);

  let expectedHttpStatus: number | undefined;
  if (hasOwn(value, "expectedHttpStatus") && value.expectedHttpStatus !== undefined) {
    if (!isHttpStatus(value.expectedHttpStatus)) {
      pushError(errors, "INVALID_HTTP_STATUS", `${path}.expectedHttpStatus`, "Expected HTTP status must be an integer between 100 and 599.");
      return null;
    }
    expectedHttpStatus = value.expectedHttpStatus;
  }

  let observedHttpStatus: number | undefined;
  if (hasOwn(value, "observedHttpStatus") && value.observedHttpStatus !== undefined) {
    if (!isHttpStatus(value.observedHttpStatus)) {
      pushError(errors, "INVALID_HTTP_STATUS", `${path}.observedHttpStatus`, "Observed HTTP status must be an integer between 100 and 599.");
      return null;
    }
    observedHttpStatus = value.observedHttpStatus;
  }

  if (typeof value.statusMismatch !== "boolean") {
    pushError(errors, "INVALID_STATUS_MISMATCH", `${path}.statusMismatch`, "statusMismatch must be a boolean.");
    return null;
  }

  let observedFields: string[] | undefined;
  if (hasOwn(value, "observedFields") && value.observedFields !== undefined) {
    const parsed = validateStringArray(value.observedFields, `${path}.observedFields`, isSafeFieldName, "INVALID_FIELD_NAME", "field names", errors);
    if (!parsed) return null;
    observedFields = parsed;
  }

  const forbiddenFields = validateStringArray(value.forbiddenFields, `${path}.forbiddenFields`, isSafeFieldName, "INVALID_FIELD_NAME", "field names", errors);
  const unexpectedFields = validateStringArray(value.unexpectedFields, `${path}.unexpectedFields`, isSafeFieldName, "INVALID_FIELD_NAME", "field names", errors);

  if (!Array.isArray(value.issues)) {
    pushError(errors, "INVALID_ISSUES", `${path}.issues`, "issues must be an array.");
    return null;
  }
  const issues: AccessVerdictIssue[] = [];
  for (let i = 0; i < value.issues.length; i += 1) {
    const parsedIssue = validateIssue(value.issues[i], `${path}.issues[${i}]`, errors);
    if (!parsedIssue) return null;
    issues.push(parsedIssue);
  }

  if (!expectedRowIds || !gainedRowIds || !missingRowIds || !unknownRowIds || !forbiddenFields || !unexpectedFields) {
    return null;
  }
  if (value.observedRowIds !== null && observedRowIds === null) {
    return null;
  }

  const status = value.status as AccessVerdictStatus;
  const observationStatus = value.observationStatus as AccessLayerVerdict["observationStatus"];

  // Prevent contradictory false-pass layer verdicts.
  if (status === "pass") {
    const hasDiscrepancy =
      gainedRowIds.length > 0 ||
      missingRowIds.length > 0 ||
      unknownRowIds.length > 0 ||
      value.statusMismatch ||
      forbiddenFields.length > 0 ||
      unexpectedFields.length > 0;
    if (observationStatus !== "observed" || observedRowIds === null || hasDiscrepancy) {
      pushError(
        errors,
        "FALSE_PASS_LAYER",
        path,
        "Layer status cannot be \"pass\" when observations are incomplete or discrepancies are present.",
      );
      return null;
    }
  }

  return {
    layer: expectedLayer,
    status,
    observationStatus,
    ...(reason !== undefined ? { reason } : {}),
    expectedRowIds,
    observedRowIds,
    gainedRowIds,
    missingRowIds,
    unknownRowIds,
    ...(expectedHttpStatus !== undefined ? { expectedHttpStatus } : {}),
    ...(observedHttpStatus !== undefined ? { observedHttpStatus } : {}),
    statusMismatch: value.statusMismatch,
    ...(observedFields !== undefined ? { observedFields } : {}),
    forbiddenFields,
    unexpectedFields,
    issues,
  };
}

function validateResource(
  value: unknown,
  path: string,
  errors: AccessValidationError[],
): AccessVerdictReport["resource"] | undefined {
  if (value === null) return null;
  if (!isPlainRecord(value) || hasForbiddenKey(value)) {
    pushError(errors, "INVALID_RESOURCE", path, "resource must be null or a plain object.");
    return undefined;
  }
  if (
    !isSafeString(value.name, SAFE_DB_IDENT_RE) ||
    !isSafeString(value.schema, SAFE_DB_IDENT_RE) ||
    !isSafeString(value.table, SAFE_DB_IDENT_RE) ||
    value.apiMethod !== "GET" ||
    !isSafeString(value.apiPath, SAFE_API_PATH_RE)
  ) {
    pushError(errors, "INVALID_RESOURCE", path, "resource fields failed strict validation.");
    return undefined;
  }
  return {
    name: value.name,
    schema: value.schema,
    table: value.table,
    apiMethod: "GET",
    apiPath: value.apiPath,
  };
}

function validateVerdictReport(
  value: unknown,
  path: string,
  errors: AccessValidationError[],
): AccessVerdictReport | null {
  if (!isPlainRecord(value) || hasForbiddenKey(value)) {
    pushError(errors, "INVALID_VERDICT", path, "Verdict report must be a plain object.");
    return null;
  }
  if (value.schemaVersion !== ACCESS_VERDICT_SCHEMA_VERSION) {
    pushError(errors, "INVALID_VERDICT_SCHEMA", `${path}.schemaVersion`, `Verdict schemaVersion must be "${ACCESS_VERDICT_SCHEMA_VERSION}".`);
    return null;
  }
  if (value.ruleId !== null && !isSafeString(value.ruleId, SAFE_RULE_ID_RE)) {
    pushError(errors, "INVALID_RULE_ID", `${path}.ruleId`, "ruleId must be null or a safe identifier.");
    return null;
  }
  if (typeof value.ruleStatus !== "string" || !VALID_RULE_STATUSES.has(value.ruleStatus)) {
    pushError(errors, "INVALID_RULE_STATUS", `${path}.ruleStatus`, "ruleStatus must be approved, draft, missing, or invalid.");
    return null;
  }

  const resource = validateResource(value.resource, `${path}.resource`, errors);
  if (resource === undefined) return null;

  if (typeof value.status !== "string" || !VALID_STATUSES.has(value.status)) {
    pushError(errors, "INVALID_VERDICT_STATUS", `${path}.status`, "Verdict status must be pass, fail, or incomplete.");
    return null;
  }

  if (!isPlainRecord(value.layers) || hasForbiddenKey(value.layers)) {
    pushError(errors, "INVALID_LAYERS", `${path}.layers`, "layers must be a plain object.");
    return null;
  }
  if (
    typeof value.layers.database !== "string" || !VALID_STATUSES.has(value.layers.database) ||
    typeof value.layers.api !== "string" || !VALID_STATUSES.has(value.layers.api)
  ) {
    pushError(errors, "INVALID_LAYERS", `${path}.layers`, "layers.database and layers.api must be pass, fail, or incomplete.");
    return null;
  }

  if (!isPlainRecord(value.summary) || hasForbiddenKey(value.summary)) {
    pushError(errors, "INVALID_SUMMARY", `${path}.summary`, "summary must be a plain object.");
    return null;
  }
  const s = value.summary;
  if (
    !isNonNegativeInt(s.totalChecks) ||
    !isNonNegativeInt(s.passed) ||
    !isNonNegativeInt(s.failed) ||
    !isNonNegativeInt(s.incomplete) ||
    typeof s.ownerReadControlPassed !== "boolean" ||
    typeof s.blanketDenialDetected !== "boolean" ||
    typeof s.complete !== "boolean" ||
    typeof s.hasDiscrepancies !== "boolean"
  ) {
    pushError(errors, "INVALID_SUMMARY", `${path}.summary`, "summary counts or flags are invalid.");
    return null;
  }
  if (s.totalChecks !== s.passed + s.failed + s.incomplete) {
    pushError(errors, "SUMMARY_TOTAL_MISMATCH", `${path}.summary`, "summary.totalChecks does not match passed + failed + incomplete.");
    return null;
  }

  if (!Array.isArray(value.identities)) {
    pushError(errors, "INVALID_IDENTITIES", `${path}.identities`, "identities must be an array.");
    return null;
  }
  const seenIdentities = new Set<string>();
  const identities: AccessIdentityVerdict[] = [];
  for (let i = 0; i < value.identities.length; i += 1) {
    const entry = value.identities[i];
    const idPath = `${path}.identities[${i}]`;
    if (!isPlainRecord(entry) || hasForbiddenKey(entry)) {
      pushError(errors, "INVALID_IDENTITY", idPath, "Identity entry must be a plain object.");
      return null;
    }
    if (!isSafeString(entry.identityId, SAFE_ID_RE)) {
      pushError(errors, "INVALID_IDENTITY_ID", `${idPath}.identityId`, "Invalid identity identifier.");
      return null;
    }
    if (seenIdentities.has(entry.identityId)) {
      pushError(errors, "DUPLICATE_IDENTITY_ID", `${idPath}.identityId`, "Duplicate identity identifier in verdict.");
      return null;
    }
    seenIdentities.add(entry.identityId);
    if (typeof entry.kind !== "string" || !VALID_IDENTITY_KINDS.has(entry.kind)) {
      pushError(errors, "INVALID_IDENTITY_KIND", `${idPath}.kind`, "Identity kind must be authenticated or anonymous.");
      return null;
    }
    if (typeof entry.status !== "string" || !VALID_STATUSES.has(entry.status)) {
      pushError(errors, "INVALID_IDENTITY_STATUS", `${idPath}.status`, "Identity status must be pass, fail, or incomplete.");
      return null;
    }
    const database = validateLayerVerdict(entry.database, "database", `${idPath}.database`, errors);
    const api = validateLayerVerdict(entry.api, "api", `${idPath}.api`, errors);
    if (!database || !api) return null;
    identities.push({
      identityId: entry.identityId,
      kind: entry.kind as AccessRuleIdentityKind,
      status: entry.status as AccessVerdictStatus,
      database,
      api,
    });
  }

  if (!Array.isArray(value.issues)) {
    pushError(errors, "INVALID_ISSUES", `${path}.issues`, "issues must be an array.");
    return null;
  }
  const issues: AccessVerdictIssue[] = [];
  for (let i = 0; i < value.issues.length; i += 1) {
    const parsedIssue = validateIssue(value.issues[i], `${path}.issues[${i}]`, errors);
    if (!parsedIssue) return null;
    issues.push(parsedIssue);
  }

  if (!Array.isArray(value.ruleIssues)) {
    pushError(errors, "INVALID_RULE_ISSUES", `${path}.ruleIssues`, "ruleIssues must be an array.");
    return null;
  }
  const ruleIssues: AccessVerdictRuleIssue[] = [];
  for (let i = 0; i < value.ruleIssues.length; i += 1) {
    const parsedRuleIssue = validateRuleIssue(value.ruleIssues[i], `${path}.ruleIssues[${i}]`, errors);
    if (!parsedRuleIssue) return null;
    ruleIssues.push(parsedRuleIssue);
  }

  if (!isPlainRecord(value.guarantees) || hasForbiddenKey(value.guarantees)) {
    pushError(errors, "INVALID_GUARANTEES", `${path}.guarantees`, "guarantees must be a plain object.");
    return null;
  }
  const g = value.guarantees;
  if (
    g.pure !== true ||
    g.rawPayloadsIncluded !== false ||
    g.protectedFieldValuesIncluded !== false ||
    g.rawErrorsIncluded !== false ||
    g.emptyResultAcceptedAsIsolation !== false
  ) {
    pushError(errors, "INVALID_GUARANTEES", `${path}.guarantees`, "Verdict redaction and purity guarantees do not match the expected contract.");
    return null;
  }

  const verdictStatus = value.status as AccessVerdictStatus;
  const dbLayerStatus = value.layers.database as AccessVerdictStatus;
  const apiLayerStatus = value.layers.api as AccessVerdictStatus;

  // Reject contradictory false-pass verdict reports.
  if (verdictStatus === "pass") {
    const allLayersPass =
      dbLayerStatus === "pass" &&
      apiLayerStatus === "pass" &&
      identities.length > 0 &&
      identities.every((id) => id.status === "pass" && id.database.status === "pass" && id.api.status === "pass");
    if (
      value.ruleStatus !== "approved" ||
      !s.complete ||
      s.failed > 0 ||
      s.incomplete > 0 ||
      s.blanketDenialDetected ||
      !s.ownerReadControlPassed ||
      s.hasDiscrepancies ||
      !allLayersPass
    ) {
      pushError(
        errors,
        "FALSE_PASS_VERDICT",
        path,
        "Verdict status cannot be \"pass\" when rule approval, owner controls, completeness, or layer checks fail.",
      );
      return null;
    }
  }

  return {
    schemaVersion: ACCESS_VERDICT_SCHEMA_VERSION,
    ruleId: value.ruleId as string | null,
    ruleStatus: value.ruleStatus as AccessVerdictRuleStatus,
    resource,
    status: verdictStatus,
    layers: {
      database: dbLayerStatus,
      api: apiLayerStatus,
    },
    summary: {
      totalChecks: s.totalChecks,
      passed: s.passed,
      failed: s.failed,
      incomplete: s.incomplete,
      ownerReadControlPassed: s.ownerReadControlPassed,
      blanketDenialDetected: s.blanketDenialDetected,
      complete: s.complete,
      hasDiscrepancies: s.hasDiscrepancies,
    },
    identities,
    issues,
    ruleIssues,
    guarantees: {
      pure: true,
      rawPayloadsIncluded: false,
      protectedFieldValuesIncluded: false,
      rawErrorsIncluded: false,
      emptyResultAcceptedAsIsolation: false,
    } satisfies AccessVerdictGuarantees,
  };
}

function validateImportedComparison(
  value: unknown,
  path: string,
  errors: AccessValidationError[],
): AccessImportedComparisonPayload | null {
  if (!isPlainRecord(value) || hasForbiddenKey(value)) {
    pushError(errors, "INVALID_COMPARISON", path, "comparison must be null or a plain object.");
    return null;
  }
  if (value.schemaVersion !== ACCESS_VERDICT_SCHEMA_VERSION) {
    pushError(errors, "INVALID_COMPARISON_SCHEMA", `${path}.schemaVersion`, `Comparison schemaVersion must be "${ACCESS_VERDICT_SCHEMA_VERSION}".`);
  }
  if (value.ruleId !== null && !isSafeString(value.ruleId, SAFE_RULE_ID_RE)) {
    pushError(errors, "INVALID_RULE_ID", `${path}.ruleId`, "ruleId must be null or a safe identifier.");
  }
  if (typeof value.ruleStatus !== "string" || !VALID_RULE_STATUSES.has(value.ruleStatus)) {
    pushError(errors, "INVALID_RULE_STATUS", `${path}.ruleStatus`, "ruleStatus must be approved, draft, missing, or invalid.");
  }
  validateResource(value.resource, `${path}.resource`, errors);
  if (typeof value.status !== "string" || !VALID_STATUSES.has(value.status)) {
    pushError(errors, "INVALID_COMPARISON_STATUS", `${path}.status`, "comparison.status must be pass, fail, or incomplete.");
  }

  const base = validateVerdictReport(value.base, `${path}.base`, errors);
  const head = validateVerdictReport(value.head, `${path}.head`, errors);
  if (!Array.isArray(value.changes)) {
    pushError(errors, "INVALID_CHANGES", `${path}.changes`, "comparison.changes must be an array.");
  }
  if (!Array.isArray(value.issues)) {
    pushError(errors, "INVALID_ISSUES", `${path}.issues`, "comparison.issues must be an array.");
  }

  let summaryValid = false;
  if (!isPlainRecord(value.summary) || hasForbiddenKey(value.summary)) {
    pushError(errors, "INVALID_COMPARISON_SUMMARY", `${path}.summary`, "comparison.summary must be a plain object.");
  } else {
    const s = value.summary;
    const countsOk = COMPARISON_COUNT_KEYS.every((key) => isNonNegativeInt(s[key]));
    const flagsOk =
      typeof s.baseComplete === "boolean" &&
      typeof s.headComplete === "boolean" &&
      typeof s.hasDelta === "boolean";
    if (!countsOk || !flagsOk) {
      pushError(errors, "INVALID_COMPARISON_SUMMARY", `${path}.summary`, "comparison.summary counts or flags are invalid.");
    } else if (
      s.totalPairs !== (s.comparablePairs as number) + (s.incomparablePairs as number) ||
      s.comparablePairs !== (s.changedPairs as number) + (s.unchangedPairs as number)
    ) {
      pushError(errors, "COMPARISON_SUMMARY_MISMATCH", `${path}.summary`, "comparison.summary pair totals are inconsistent.");
    } else {
      summaryValid = true;
    }
  }

  if (!isPlainRecord(value.guarantees) || hasForbiddenKey(value.guarantees)) {
    pushError(errors, "INVALID_COMPARISON_GUARANTEES", `${path}.guarantees`, "comparison.guarantees must be a plain object.");
  } else {
    const g = value.guarantees;
    if (
      g.pure !== true ||
      g.sameRuleEnforced !== true ||
      g.rawPayloadsIncluded !== false ||
      g.protectedFieldValuesIncluded !== false ||
      g.rawErrorsIncluded !== false ||
      g.emptyResultAcceptedAsIsolation !== false ||
      g.incompleteOverridesFail !== true
    ) {
      pushError(errors, "INVALID_COMPARISON_GUARANTEES", `${path}.guarantees`, "Comparison redaction and purity guarantees do not match the expected contract.");
    }
  }

  if (base && head && summaryValid && isPlainRecord(value.summary) && value.status === "pass") {
    const s = value.summary;
    if (
      value.ruleStatus !== "approved" ||
      head.status !== "pass" ||
      base.status === "incomplete" ||
      base.ruleId !== head.ruleId ||
      base.ruleStatus !== head.ruleStatus ||
      (s.incomparablePairs as number) > 0 ||
      !s.baseComplete ||
      !s.headComplete
    ) {
      pushError(
        errors,
        "FALSE_PASS_COMPARISON",
        path,
        "comparison.status cannot be \"pass\" when rule approval, completeness, or head status fails.",
      );
    }
  }

  if (!base || !head || !Array.isArray(value.changes) || typeof value.status !== "string" || !VALID_STATUSES.has(value.status)) {
    return null;
  }

  return {
    status: value.status as AccessVerdictStatus,
    base,
    head,
    // Never render untrusted items from changes or issues directly.
    changes: value.changes,
  };
}

function isSafeRuleSection(value: unknown): value is string {
  return typeof value === "string" && !FORBIDDEN_KEYS.has(value) && SAFE_RULE_SECTION_RE.test(value);
}

function validateRuleChangeMetadata(
  value: unknown,
  path: string,
  errors: AccessValidationError[],
): AccessRuleChangeMetadata | null {
  if (!isPlainRecord(value) || hasForbiddenKey(value)) {
    pushError(errors, "INVALID_RULE_CHANGE", path, "ruleChange metadata must be a plain object.");
    return null;
  }
  if (!isSafeString(value.baseDigest, SAFE_RULE_DIGEST_RE)) {
    pushError(errors, "INVALID_RULE_CHANGE_DIGEST", `${path}.baseDigest`, "baseDigest must be a lowercase SHA-256 hex digest.");
    return null;
  }
  if (!isSafeString(value.headDigest, SAFE_RULE_DIGEST_RE)) {
    pushError(errors, "INVALID_RULE_CHANGE_DIGEST", `${path}.headDigest`, "headDigest must be a lowercase SHA-256 hex digest.");
    return null;
  }
  if (typeof value.headApproved !== "boolean") {
    pushError(errors, "INVALID_RULE_CHANGE_APPROVED", `${path}.headApproved`, "headApproved must be a boolean.");
    return null;
  }
  if (!Array.isArray(value.changedSections) || value.changedSections.length > MAX_CHANGED_SECTIONS) {
    pushError(errors, "INVALID_RULE_CHANGE_SECTIONS", `${path}.changedSections`, `changedSections must be an array of at most ${MAX_CHANGED_SECTIONS} section names.`);
    return null;
  }
  const changedSections = validateStringArray(
    value.changedSections,
    `${path}.changedSections`,
    isSafeRuleSection,
    "INVALID_RULE_CHANGE_SECTIONS",
    "rule section names",
    errors,
  );
  if (!changedSections) return null;

  return {
    baseDigest: value.baseDigest,
    headDigest: value.headDigest,
    headApproved: value.headApproved,
    changedSections,
  };
}

function parseImportedCompareReport(input: Record<string, unknown>, errors: AccessValidationError[]): ParseAccessCompareResult {
  if (input.contractVersion !== ACCESS_COMPARE_CONTRACT_VERSION) {
    pushError(errors, "INVALID_CONTRACT_VERSION", "$.contractVersion", `contractVersion must be "${ACCESS_COMPARE_CONTRACT_VERSION}".`);
  }
  if (input.source !== ACCESS_IMPORTED_OBSERVATIONS_SOURCE) {
    pushError(errors, "INVALID_SOURCE", "$.source", `source must be "${ACCESS_IMPORTED_OBSERVATIONS_SOURCE}".`);
  }
  for (const key of DEMO_ONLY_KEYS) {
    if (hasOwn(input, key)) {
      pushError(errors, "UNEXPECTED_FIELD", `$.${key}`, `Field "${key}" is not allowed in imported-observations reports.`);
    }
  }

  const statusOk = typeof input.status === "string" && VALID_STATUSES.has(input.status);
  if (!statusOk) {
    pushError(errors, "INVALID_STATUS", "$.status", "status must be \"pass\", \"fail\", or \"incomplete\".");
  }
  const outcomeOk = typeof input.outcome === "string" && VALID_IMPORTED_OUTCOMES.has(input.outcome);
  if (!outcomeOk) {
    pushError(errors, "INVALID_OUTCOME", "$.outcome", "outcome must be \"ok\", \"finding\", \"incomplete\", or \"error\".");
  }
  const exitCodeOk = input.exitCode === 0 || input.exitCode === 1 || input.exitCode === 2;
  if (!exitCodeOk) {
    pushError(errors, "INVALID_EXIT_CODE", "$.exitCode", "exitCode must be 0, 1, or 2.");
  }

  let ruleChanged: boolean | undefined;
  if (hasOwn(input, "ruleChanged") && input.ruleChanged !== undefined) {
    if (typeof input.ruleChanged !== "boolean") {
      pushError(errors, "INVALID_RULE_CHANGED", "$.ruleChanged", "ruleChanged must be a boolean when provided.");
    } else {
      ruleChanged = input.ruleChanged;
    }
  }

  let ruleChange: AccessRuleChangeMetadata | undefined;
  if (hasOwn(input, "ruleChange") && input.ruleChange !== undefined) {
    const parsedRuleChange = validateRuleChangeMetadata(input.ruleChange, "$.ruleChange", errors);
    if (parsedRuleChange) {
      ruleChange = parsedRuleChange;
    }
  }

  let error: { code: string } | undefined;
  if (hasOwn(input, "error") && input.error !== undefined) {
    if (!isPlainRecord(input.error) || hasForbiddenKey(input.error)) {
      pushError(errors, "INVALID_ERROR", "$.error", "error must be a plain object.");
    } else if (!isSafeString(input.error.code, SAFE_ERROR_CODE_RE)) {
      pushError(errors, "INVALID_ERROR_CODE", "$.error.code", "error.code must be a safe identifier.");
    } else if (hasOwn(input.error, "message") && input.error.message !== undefined && typeof input.error.message !== "string") {
      pushError(errors, "INVALID_ERROR_MESSAGE", "$.error.message", "error.message must be a string when provided.");
    } else {
      // Never retain or render untrusted raw error message text.
      error = { code: input.error.code };
    }
  }

  if (statusOk && outcomeOk && exitCodeOk) {
    const status = input.status as AccessVerdictStatus;
    const outcome = input.outcome as AccessImportedOutcome;
    const exitCode = input.exitCode as 0 | 1 | 2;
    if (status === "pass" && (outcome !== "ok" || exitCode !== 0 || error !== undefined || ruleChanged === true)) {
      pushError(errors, "FALSE_PASS_ENVELOPE", "$.status", "Imported report cannot claim \"pass\" unless outcome is \"ok\", exitCode is 0, no error is present, and ruleChanged is not true.");
    } else if (status === "fail" && (outcome !== "finding" || exitCode !== 1 || error !== undefined)) {
      pushError(errors, "INCONSISTENT_ENVELOPE", "$.status", "Imported report with status \"fail\" requires outcome \"finding\", exitCode 1, and no error.");
    } else if (status === "incomplete" && ((outcome !== "incomplete" && outcome !== "error") || exitCode !== 2)) {
      pushError(errors, "INCONSISTENT_ENVELOPE", "$.status", "Imported report with status \"incomplete\" requires outcome \"incomplete\" or \"error\" and exitCode 2.");
    }
  }

  let comparison: AccessImportedComparisonPayload | null = null;
  if (input.comparison === null) {
    if (input.status === "pass") {
      pushError(errors, "FALSE_PASS_NO_COMPARISON", "$.status", "Report status cannot be \"pass\" when comparison is null.");
    } else if (input.status === "fail") {
      pushError(errors, "FAIL_NO_COMPARISON", "$.status", "Report status cannot be \"fail\" when comparison is null.");
    }
  } else {
    comparison = validateImportedComparison(input.comparison, "$.comparison", errors);
    if (comparison) {
      if (input.status === "pass" && (comparison.status !== "pass" || comparison.head.status !== "pass" || comparison.base.status === "incomplete")) {
        pushError(errors, "FALSE_PASS_HEAD_MISMATCH", "$.status", "Report status cannot be \"pass\" when the comparison or head verdict did not pass.");
      } else if (input.status === "fail" && (comparison.status !== "fail" || comparison.head.status !== "fail")) {
        pushError(errors, "STATUS_COMPARISON_MISMATCH", "$.status", "Report status \"fail\" must match a failing comparison and head verdict.");
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    report: {
      contractVersion: ACCESS_COMPARE_CONTRACT_VERSION,
      command: ACCESS_RULE_COMPARE_COMMAND,
      source: ACCESS_IMPORTED_OBSERVATIONS_SOURCE,
      status: input.status as AccessVerdictStatus,
      outcome: input.outcome as AccessImportedOutcome,
      exitCode: input.exitCode as 0 | 1 | 2,
      ...(ruleChanged !== undefined ? { ruleChanged } : {}),
      ...(ruleChange ? { ruleChange } : {}),
      comparison,
      ...(error ? { error } : {}),
    },
  };
}

export function parseCompareReport(input: unknown): ParseAccessCompareResult {
  const errors: AccessValidationError[] = [];
  if (!isPlainRecord(input) || hasForbiddenKey(input)) {
    return {
      ok: false,
      errors: [{ code: "INVALID_ROOT", path: "$", message: "Report root must be a plain JSON object." }],
    };
  }

  if (input.command === ACCESS_RULE_COMPARE_COMMAND) {
    return parseImportedCompareReport(input, errors);
  }

  if (input.contractVersion !== ACCESS_COMPARE_CONTRACT_VERSION) {
    pushError(errors, "INVALID_CONTRACT_VERSION", "$.contractVersion", `contractVersion must be "${ACCESS_COMPARE_CONTRACT_VERSION}".`);
  }
  if (input.command !== ACCESS_COMPARE_COMMAND) {
    pushError(errors, "INVALID_COMMAND", "$.command", `command must be "${ACCESS_COMPARE_COMMAND}".`);
  }
  if (input.demo !== ACCESS_COMPARE_DEMO) {
    pushError(errors, "INVALID_DEMO", "$.demo", `demo must be "${ACCESS_COMPARE_DEMO}".`);
  }
  if (typeof input.status !== "string" || !VALID_STATUSES.has(input.status)) {
    pushError(errors, "INVALID_STATUS", "$.status", "status must be \"pass\", \"fail\", or \"incomplete\".");
  }
  if (typeof input.ruleChanged !== "boolean") {
    pushError(errors, "INVALID_RULE_CHANGED", "$.ruleChanged", "ruleChanged must be a boolean.");
  }
  if (!isSafeString(input.baseScenario, SAFE_SCENARIO_RE)) {
    pushError(errors, "INVALID_BASE_SCENARIO", "$.baseScenario", "baseScenario must be a safe scenario identifier.");
  }
  if (!isSafeString(input.headScenario, SAFE_SCENARIO_RE)) {
    pushError(errors, "INVALID_HEAD_SCENARIO", "$.headScenario", "headScenario must be a safe scenario identifier.");
  }

  let comparison: AccessCompareComparisonPayload | null = null;
  if (input.comparison === null) {
    comparison = null;
    if (input.status === "pass") {
      pushError(errors, "FALSE_PASS_NO_COMPARISON", "$.status", "Report status cannot be \"pass\" when comparison is null.");
    }
  } else if (isPlainRecord(input.comparison) && !hasForbiddenKey(input.comparison)) {
    const base = validateVerdictReport(input.comparison.base, "$.comparison.base", errors);
    const head = validateVerdictReport(input.comparison.head, "$.comparison.head", errors);
    if (!Array.isArray(input.comparison.changes)) {
      pushError(errors, "INVALID_CHANGES", "$.comparison.changes", "comparison.changes must be an array.");
    }
    if (base && head && Array.isArray(input.comparison.changes)) {
      comparison = {
        base,
        head,
        // Never render untrusted items from changes directly; preserve only the array length/structure.
        changes: input.comparison.changes,
      };
      if (input.status === "pass" && head.status !== "pass") {
        pushError(errors, "FALSE_PASS_HEAD_MISMATCH", "$.status", "Report status cannot be \"pass\" when the head verdict did not pass.");
      }
    }
  } else {
    pushError(errors, "INVALID_COMPARISON", "$.comparison", "comparison must be null or a plain object.");
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const replayCommand =
    hasOwn(input, "replayCommand") &&
    typeof input.replayCommand === "string" &&
    SAFE_DEMO_REPLAY_CMD_RE.test(input.replayCommand)
      ? input.replayCommand
      : undefined;

  return {
    ok: true,
    report: {
      contractVersion: ACCESS_COMPARE_CONTRACT_VERSION,
      command: ACCESS_COMPARE_COMMAND,
      demo: ACCESS_COMPARE_DEMO,
      status: input.status as AccessVerdictStatus,
      ruleChanged: input.ruleChanged as boolean,
      baseScenario: input.baseScenario as string,
      headScenario: input.headScenario as string,
      ...(replayCommand ? { replayCommand } : {}),
      comparison,
    },
  };
}

export function parseCompareReportJson(rawText: string): ParseAccessCompareResult {
  if (typeof rawText !== "string") {
    return {
      ok: false,
      errors: [{ code: "INVALID_INPUT", path: "$", message: "Input must be UTF-8 JSON text." }],
    };
  }
  const byteLength = new TextEncoder().encode(rawText).byteLength;
  if (byteLength === 0) {
    return {
      ok: false,
      errors: [{ code: "EMPTY_FILE", path: "$", message: "Selected file is empty." }],
    };
  }
  if (byteLength > ACCESS_COMPARE_MAX_FILE_BYTES) {
    return {
      ok: false,
      errors: [{ code: "FILE_TOO_LARGE", path: "$", message: "Selected file exceeds the 5 MB local limit." }],
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    // Do not leak raw parser details or file fragments.
    return {
      ok: false,
      errors: [{ code: "INVALID_JSON", path: "$", message: "Selected file is not valid JSON." }],
    };
  }
  return parseCompareReport(parsed);
}

function diffSets(baseList: readonly string[], headList: readonly string[]): {
  added: string[];
  unchanged: string[];
  removed: string[];
} {
  const baseSet = new Set(baseList);
  const headSet = new Set(headList);
  const added: string[] = [];
  const unchanged: string[] = [];
  const removed: string[] = [];
  for (const item of headSet) {
    if (baseSet.has(item)) unchanged.push(item);
    else added.push(item);
  }
  for (const item of baseSet) {
    if (!headSet.has(item)) removed.push(item);
  }
  return {
    added: added.sort(compareLex),
    unchanged: unchanged.sort(compareLex),
    removed: removed.sort(compareLex),
  };
}

function sameSortedList(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function resourcesEqual(a: AccessVerdictReport["resource"], b: AccessVerdictReport["resource"]): boolean {
  if (a === null && b === null) return true;
  if (a === null || b === null) return false;
  return (
    a.name === b.name &&
    a.schema === b.schema &&
    a.table === b.table &&
    a.apiMethod === b.apiMethod &&
    a.apiPath === b.apiPath
  );
}

function buildMissingLayerDiff(
  identityId: string,
  kind: AccessRuleIdentityKind,
  resource: string | null,
  layer: AccessLayer,
  presence: "base-only" | "head-only",
  existing: AccessLayerVerdict,
): AccessLayerDiff {
  const isBase = presence === "base-only";
  const observedRows = existing.observedRowIds;
  const issueCodes = sortUnique(existing.issues.map((i) => i.code)) as AccessVerdictIssueCode[];
  return {
    identityId,
    kind,
    resource,
    layer,
    presence,
    classification: "missing-identity",
    changed: true,
    isUnchangedViolation: false,
    baseStatus: isBase ? existing.status : null,
    headStatus: isBase ? null : existing.status,
    baseObservationStatus: isBase ? existing.observationStatus : null,
    headObservationStatus: isBase ? null : existing.observationStatus,
    baseReason: isBase ? (existing.reason ?? null) : null,
    headReason: isBase ? null : (existing.reason ?? null),
    expectedRowIdsChanged: true,
    baseExpectedRowIds: isBase ? existing.expectedRowIds : [],
    headExpectedRowIds: isBase ? [] : existing.expectedRowIds,
    baseObservedRowIds: isBase ? observedRows : null,
    headObservedRowIds: isBase ? null : observedRows,
    observedGainedRowIds: isBase ? [] : (observedRows ?? []),
    observedLostRowIds: isBase ? (observedRows ?? []) : [],
    observedRetainedRowIds: [],
    newGainedRowIds: isBase ? [] : existing.gainedRowIds,
    unchangedGainedRowIds: [],
    resolvedGainedRowIds: isBase ? existing.gainedRowIds : [],
    newMissingRowIds: isBase ? [] : existing.missingRowIds,
    unchangedMissingRowIds: [],
    resolvedMissingRowIds: isBase ? existing.missingRowIds : [],
    newUnknownRowIds: isBase ? [] : existing.unknownRowIds,
    unchangedUnknownRowIds: [],
    resolvedUnknownRowIds: isBase ? existing.unknownRowIds : [],
    baseExpectedHttpStatus: isBase ? (existing.expectedHttpStatus ?? null) : null,
    headExpectedHttpStatus: isBase ? null : (existing.expectedHttpStatus ?? null),
    baseObservedHttpStatus: isBase ? (existing.observedHttpStatus ?? null) : null,
    headObservedHttpStatus: isBase ? null : (existing.observedHttpStatus ?? null),
    baseStatusMismatch: isBase ? existing.statusMismatch : false,
    headStatusMismatch: isBase ? false : existing.statusMismatch,
    httpStatusChanged: false,
    httpStatusTransition: isBase ? "none" : (existing.statusMismatch ? "regression" : "none"),
    newForbiddenFields: isBase ? [] : existing.forbiddenFields,
    unchangedForbiddenFields: [],
    resolvedForbiddenFields: isBase ? existing.forbiddenFields : [],
    newUnexpectedFields: isBase ? [] : existing.unexpectedFields,
    unchangedUnexpectedFields: [],
    resolvedUnexpectedFields: isBase ? existing.unexpectedFields : [],
    observedFieldsAdded: isBase ? [] : (existing.observedFields ?? []),
    observedFieldsRemoved: isBase ? (existing.observedFields ?? []) : [],
    baseIssueCodes: isBase ? issueCodes : [],
    headIssueCodes: isBase ? [] : issueCodes,
    newViolationCount: isBase ? 0 : (
      existing.gainedRowIds.length +
      existing.missingRowIds.length +
      existing.unknownRowIds.length +
      (existing.statusMismatch ? 1 : 0) +
      existing.forbiddenFields.length +
      existing.unexpectedFields.length
    ),
    unchangedViolationCount: 0,
    resolvedViolationCount: 0,
    hasIdDelta: Boolean(observedRows && observedRows.length > 0) || existing.gainedRowIds.length > 0 || existing.missingRowIds.length > 0 || existing.unknownRowIds.length > 0,
    hasHttpDelta: layer === "api" && (existing.observedHttpStatus !== undefined || existing.statusMismatch),
    hasFieldDelta: existing.forbiddenFields.length > 0 || existing.unexpectedFields.length > 0 || Boolean(existing.observedFields?.length),
  };
}

function buildLayerDiff(
  identityId: string,
  kind: AccessRuleIdentityKind,
  resource: string | null,
  layer: AccessLayer,
  base: AccessLayerVerdict,
  head: AccessLayerVerdict,
): AccessLayerDiff {
  const observedDelta = base.observedRowIds !== null && head.observedRowIds !== null
    ? diffSets(base.observedRowIds, head.observedRowIds)
    : { added: [], unchanged: [], removed: [] };

  const gainedDelta = diffSets(base.gainedRowIds, head.gainedRowIds);
  const missingDelta = diffSets(base.missingRowIds, head.missingRowIds);
  const unknownDelta = diffSets(base.unknownRowIds, head.unknownRowIds);
  const forbiddenDelta = diffSets(base.forbiddenFields, head.forbiddenFields);
  const unexpectedDelta = diffSets(base.unexpectedFields, head.unexpectedFields);
  const observedFieldsDelta = base.observedFields !== undefined && head.observedFields !== undefined
    ? diffSets(base.observedFields, head.observedFields)
    : { added: [], unchanged: [], removed: [] };

  const baseExpectedHttpStatus = base.expectedHttpStatus ?? null;
  const headExpectedHttpStatus = head.expectedHttpStatus ?? null;
  const baseObservedHttpStatus = base.observedHttpStatus ?? null;
  const headObservedHttpStatus = head.observedHttpStatus ?? null;
  const httpStatusChanged = baseObservedHttpStatus !== headObservedHttpStatus;

  let httpStatusTransition: AccessLayerDiff["httpStatusTransition"] = "none";
  if (layer === "api") {
    if (base.status === "incomplete" || head.status === "incomplete") {
      if (head.statusMismatch && !base.statusMismatch) httpStatusTransition = "regression";
      else if (head.statusMismatch && base.statusMismatch) httpStatusTransition = "unchanged-violation";
      else httpStatusTransition = "incomplete";
    } else if (!base.statusMismatch && head.statusMismatch) {
      httpStatusTransition = "regression";
    } else if (base.statusMismatch && head.statusMismatch) {
      httpStatusTransition = httpStatusChanged ? "changed" : "unchanged-violation";
    } else if (base.statusMismatch && !head.statusMismatch) {
      httpStatusTransition = "fixed";
    } else if (httpStatusChanged) {
      httpStatusTransition = "changed";
    }
  }

  const httpNewViolation = !base.statusMismatch && head.statusMismatch ? 1 : 0;
  const httpUnchangedViolation = base.statusMismatch && head.statusMismatch ? 1 : 0;
  const httpResolvedViolation = base.statusMismatch && !head.statusMismatch ? 1 : 0;

  const newViolationCount =
    gainedDelta.added.length +
    missingDelta.added.length +
    unknownDelta.added.length +
    forbiddenDelta.added.length +
    unexpectedDelta.added.length +
    httpNewViolation;

  const unchangedViolationCount =
    gainedDelta.unchanged.length +
    missingDelta.unchanged.length +
    unknownDelta.unchanged.length +
    forbiddenDelta.unchanged.length +
    unexpectedDelta.unchanged.length +
    httpUnchangedViolation;

  const resolvedViolationCount =
    gainedDelta.removed.length +
    missingDelta.removed.length +
    unknownDelta.removed.length +
    forbiddenDelta.removed.length +
    unexpectedDelta.removed.length +
    httpResolvedViolation;

  let classification: LayerChangeKind;
  if (base.status === "incomplete" || head.status === "incomplete" || base.observationStatus !== "observed" || head.observationStatus !== "observed") {
    if (newViolationCount > 0) {
      classification = resolvedViolationCount > 0 ? "mixed" : "regression";
    } else {
      classification = "incomplete";
    }
  } else if (base.status === "pass" && head.status === "pass") {
    classification = "unchanged-pass";
  } else if (base.status === "fail" && head.status === "pass") {
    classification = "fixed";
  } else if (base.status === "pass" && head.status === "fail") {
    classification = "regression";
  } else {
    // fail -> fail
    if (newViolationCount > 0 && resolvedViolationCount > 0) classification = "mixed";
    else if (newViolationCount > 0) classification = "regression";
    else if (resolvedViolationCount > 0) classification = "partial-fix";
    else classification = "unchanged-violation";
  }

  const hasIdDelta =
    observedDelta.added.length > 0 ||
    observedDelta.removed.length > 0 ||
    gainedDelta.added.length > 0 ||
    gainedDelta.unchanged.length > 0 ||
    gainedDelta.removed.length > 0 ||
    missingDelta.added.length > 0 ||
    missingDelta.unchanged.length > 0 ||
    missingDelta.removed.length > 0 ||
    unknownDelta.added.length > 0 ||
    unknownDelta.unchanged.length > 0 ||
    unknownDelta.removed.length > 0;

  const hasHttpDelta = layer === "api" && (httpStatusChanged || base.statusMismatch || head.statusMismatch || baseExpectedHttpStatus !== headExpectedHttpStatus);
  const hasFieldDelta =
    forbiddenDelta.added.length > 0 ||
    forbiddenDelta.unchanged.length > 0 ||
    forbiddenDelta.removed.length > 0 ||
    unexpectedDelta.added.length > 0 ||
    unexpectedDelta.unchanged.length > 0 ||
    unexpectedDelta.removed.length > 0 ||
    observedFieldsDelta.added.length > 0 ||
    observedFieldsDelta.removed.length > 0;

  const changed =
    base.status !== head.status ||
    base.observationStatus !== head.observationStatus ||
    observedDelta.added.length > 0 ||
    observedDelta.removed.length > 0 ||
    gainedDelta.added.length > 0 ||
    gainedDelta.removed.length > 0 ||
    missingDelta.added.length > 0 ||
    missingDelta.removed.length > 0 ||
    unknownDelta.added.length > 0 ||
    unknownDelta.removed.length > 0 ||
    httpStatusChanged ||
    base.statusMismatch !== head.statusMismatch ||
    forbiddenDelta.added.length > 0 ||
    forbiddenDelta.removed.length > 0 ||
    unexpectedDelta.added.length > 0 ||
    unexpectedDelta.removed.length > 0 ||
    observedFieldsDelta.added.length > 0 ||
    observedFieldsDelta.removed.length > 0;
  const isUnchangedViolation = head.status === "fail" && !changed;

  return {
    identityId,
    kind,
    resource,
    layer,
    presence: "both",
    classification,
    changed,
    isUnchangedViolation,
    baseStatus: base.status,
    headStatus: head.status,
    baseObservationStatus: base.observationStatus,
    headObservationStatus: head.observationStatus,
    baseReason: base.reason ?? null,
    headReason: head.reason ?? null,
    expectedRowIdsChanged: !sameSortedList(base.expectedRowIds, head.expectedRowIds),
    baseExpectedRowIds: base.expectedRowIds,
    headExpectedRowIds: head.expectedRowIds,
    baseObservedRowIds: base.observedRowIds,
    headObservedRowIds: head.observedRowIds,
    observedGainedRowIds: observedDelta.added,
    observedLostRowIds: observedDelta.removed,
    observedRetainedRowIds: observedDelta.unchanged,
    newGainedRowIds: gainedDelta.added,
    unchangedGainedRowIds: gainedDelta.unchanged,
    resolvedGainedRowIds: gainedDelta.removed,
    newMissingRowIds: missingDelta.added,
    unchangedMissingRowIds: missingDelta.unchanged,
    resolvedMissingRowIds: missingDelta.removed,
    newUnknownRowIds: unknownDelta.added,
    unchangedUnknownRowIds: unknownDelta.unchanged,
    resolvedUnknownRowIds: unknownDelta.removed,
    baseExpectedHttpStatus,
    headExpectedHttpStatus,
    baseObservedHttpStatus,
    headObservedHttpStatus,
    baseStatusMismatch: base.statusMismatch,
    headStatusMismatch: head.statusMismatch,
    httpStatusChanged,
    httpStatusTransition,
    newForbiddenFields: forbiddenDelta.added,
    unchangedForbiddenFields: forbiddenDelta.unchanged,
    resolvedForbiddenFields: forbiddenDelta.removed,
    newUnexpectedFields: unexpectedDelta.added,
    unchangedUnexpectedFields: unexpectedDelta.unchanged,
    resolvedUnexpectedFields: unexpectedDelta.removed,
    observedFieldsAdded: observedFieldsDelta.added,
    observedFieldsRemoved: observedFieldsDelta.removed,
    baseIssueCodes: sortUnique(base.issues.map((i) => i.code)) as AccessVerdictIssueCode[],
    headIssueCodes: sortUnique(head.issues.map((i) => i.code)) as AccessVerdictIssueCode[],
    newViolationCount,
    unchangedViolationCount,
    resolvedViolationCount,
    hasIdDelta,
    hasHttpDelta,
    hasFieldDelta,
  };
}

function combineLayerClassifications(a: LayerChangeKind, b: LayerChangeKind): LayerChangeKind {
  const pair = [a, b];
  if (pair.includes("missing-identity")) return "missing-identity";
  if (pair.includes("mixed")) return "mixed";
  const hasReg = pair.includes("regression");
  const hasFix = pair.includes("fixed") || pair.includes("partial-fix");
  if (hasReg && hasFix) return "mixed";
  if (hasReg) return "regression";
  if (pair.includes("incomplete")) return "incomplete";
  if (pair.includes("unchanged-violation")) return "unchanged-violation";
  if (pair.includes("partial-fix")) return "partial-fix";
  if (pair.includes("fixed")) return "fixed";
  return "unchanged-pass";
}

function buildRuleChangeNotice(
  baseRuleComparisonStatus: AccessVerdictStatus | null,
): RuleChangeNotice {
  if (baseRuleComparisonStatus === "pass") {
    return {
      kind: "passing-downgraded-to-incomplete",
      title: "Proposed rule change — explicit review required",
      message:
        "Passing observations under the base rule were downgraded to incomplete because the rule changed. Passing observations cannot approve a changed rule.",
      effectiveStatus: "incomplete",
      baseRuleComparisonStatus,
    };
  }
  if (baseRuleComparisonStatus === "fail") {
    return {
      kind: "failing-under-base-rule",
      title: "Proposed rule change — explicit review required",
      message:
        "Failing observations remain fail under the base rule. Only the base rule was evaluated; review the proposed rule change separately.",
      effectiveStatus: "fail",
      baseRuleComparisonStatus,
    };
  }
  return {
    kind: "incomplete-under-base-rule",
    title: "Proposed rule change — explicit review required",
    message:
      "Only the base rule was evaluated and observations are incomplete. Empty or missing deltas do not prove isolation; review the proposed rule change separately.",
    effectiveStatus: "incomplete",
    baseRuleComparisonStatus,
  };
}

export function analyzeAccessCompare(report: AnyAccessCompareReport): AccessCompareAnalysis {
  const isImported = isImportedCompareReport(report);
  const declaredRuleChanged = report.ruleChanged === true;
  const ruleChange: AccessRuleChangeMetadata | null = isImported ? (report.ruleChange ?? null) : null;
  const ruleChangeDigestChanged =
    ruleChange !== null && (ruleChange.baseDigest !== ruleChange.headDigest || ruleChange.changedSections.length > 0);
  const headRuleUnapproved = ruleChange !== null && !ruleChange.headApproved;
  const driftSet = new Set<RuleDriftKind>();
  if (declaredRuleChanged) {
    driftSet.add("declared-rule-changed");
  }
  if (ruleChangeDigestChanged) {
    driftSet.add("rule-digest-changed");
  }
  if (headRuleUnapproved) {
    driftSet.add("head-rule-unapproved");
  }
  const hasProposedRuleChange = declaredRuleChanged || ruleChangeDigestChanged || headRuleUnapproved;

  if (!report.comparison) {
    const resourceLabel = !isImported ? report.demo : null;
    const ruleChangeNotice = hasProposedRuleChange ? buildRuleChangeNotice(null) : null;
    return {
      report,
      classification: hasProposedRuleChange ? "review-required" : "unavailable",
      resourceLabel,
      ruleId: null,
      ruleChange,
      ruleChangeNotice,
      hasIncompleteEvidence: true,
      ruleReviewRequired: hasProposedRuleChange,
      ruleDriftReasons: [...driftSet],
      blanketDenialBase: false,
      blanketDenialHead: false,
      ownerControlBrokenBase: false,
      ownerControlBrokenHead: false,
      identities: [],
      totals: {
        identitiesCompared: 0,
        layersCompared: 0,
        newViolations: 0,
        unchangedViolations: 0,
        resolvedViolations: 0,
        regressionLayers: 0,
        mixedLayers: 0,
        unchangedViolationLayers: 0,
        fixedLayers: 0,
        incompleteLayers: 0,
        observedRowGains: 0,
        observedRowLosses: 0,
        headForbiddenFields: 0,
        headUnexpectedFields: 0,
        headHttpMismatches: 0,
        rawChangesCount: 0,
      },
    };
  }

  const { base, head, changes } = report.comparison;
  const ruleId = head.ruleId ?? base.ruleId ?? null;
  const resourceLabel =
    head.resource?.name ??
    base.resource?.name ??
    ruleId ??
    (!isImported ? report.demo : null);
  const baseRuleComparisonStatus: AccessVerdictStatus =
    base.status === "incomplete" || head.status === "incomplete"
      ? "incomplete"
      : head.status === "fail"
        ? "fail"
        : base.status === "pass" || head.status === "pass"
          ? "pass"
          : "incomplete";
  const ruleChangeNotice = hasProposedRuleChange ? buildRuleChangeNotice(baseRuleComparisonStatus) : null;

  if (base.ruleId !== head.ruleId) {
    driftSet.add("rule-id-changed");
  }
  if (!resourcesEqual(base.resource, head.resource)) {
    driftSet.add("resource-changed");
  }

  const baseMap = new Map(base.identities.map((entry) => [entry.identityId, entry]));
  const headMap = new Map(head.identities.map((entry) => [entry.identityId, entry]));
  const allIds = sortUnique([...baseMap.keys(), ...headMap.keys()]);

  const identities: AccessIdentityDiff[] = [];
  const totals: AccessCompareTotals = {
    identitiesCompared: allIds.length,
    layersCompared: allIds.length * 2,
    newViolations: 0,
    unchangedViolations: 0,
    resolvedViolations: 0,
    regressionLayers: 0,
    mixedLayers: 0,
    unchangedViolationLayers: 0,
    fixedLayers: 0,
    incompleteLayers: 0,
    observedRowGains: 0,
    observedRowLosses: 0,
    headForbiddenFields: 0,
    headUnexpectedFields: 0,
    headHttpMismatches: 0,
    rawChangesCount: changes.length,
  };

  for (const identityId of allIds) {
    const baseEntry = baseMap.get(identityId);
    const headEntry = headMap.get(identityId);
    let diff: AccessIdentityDiff;

    if (baseEntry && headEntry) {
      if (baseEntry.kind !== headEntry.kind) {
        driftSet.add("identities-changed");
      }
      const database = buildLayerDiff(identityId, headEntry.kind, resourceLabel, "database", baseEntry.database, headEntry.database);
      const api = buildLayerDiff(identityId, headEntry.kind, resourceLabel, "api", baseEntry.api, headEntry.api);
      if (database.expectedRowIdsChanged || api.expectedRowIdsChanged) {
        driftSet.add("expected-rows-changed");
      }
      if (api.baseExpectedHttpStatus !== api.headExpectedHttpStatus) {
        driftSet.add("expected-http-status-changed");
      }
      diff = {
        identityId,
        kind: headEntry.kind,
        resource: resourceLabel,
        presence: "both",
        baseStatus: baseEntry.status,
        headStatus: headEntry.status,
        classification: combineLayerClassifications(database.classification, api.classification),
        database,
        api,
      };
    } else if (baseEntry) {
      driftSet.add("identities-changed");
      const database = buildMissingLayerDiff(identityId, baseEntry.kind, resourceLabel, "database", "base-only", baseEntry.database);
      const api = buildMissingLayerDiff(identityId, baseEntry.kind, resourceLabel, "api", "base-only", baseEntry.api);
      diff = {
        identityId,
        kind: baseEntry.kind,
        resource: resourceLabel,
        presence: "base-only",
        baseStatus: baseEntry.status,
        headStatus: null,
        classification: "missing-identity",
        database,
        api,
      };
    } else {
      const onlyHead = headEntry!;
      driftSet.add("identities-changed");
      const database = buildMissingLayerDiff(identityId, onlyHead.kind, resourceLabel, "database", "head-only", onlyHead.database);
      const api = buildMissingLayerDiff(identityId, onlyHead.kind, resourceLabel, "api", "head-only", onlyHead.api);
      diff = {
        identityId,
        kind: onlyHead.kind,
        resource: resourceLabel,
        presence: "head-only",
        baseStatus: null,
        headStatus: onlyHead.status,
        classification: "missing-identity",
        database,
        api,
      };
    }

    identities.push(diff);
    for (const layerDiff of [diff.database, diff.api]) {
      totals.newViolations += layerDiff.newViolationCount;
      totals.unchangedViolations += layerDiff.unchangedViolationCount;
      totals.resolvedViolations += layerDiff.resolvedViolationCount;
      totals.observedRowGains += layerDiff.observedGainedRowIds.length;
      totals.observedRowLosses += layerDiff.observedLostRowIds.length;
      if (layerDiff.classification === "regression") totals.regressionLayers += 1;
      else if (layerDiff.classification === "mixed") totals.mixedLayers += 1;
      else if (layerDiff.classification === "unchanged-violation") totals.unchangedViolationLayers += 1;
      else if (layerDiff.classification === "fixed") totals.fixedLayers += 1;
      else if (layerDiff.classification === "incomplete" || layerDiff.classification === "missing-identity") {
        totals.incompleteLayers += 1;
      }
      if (layerDiff.layer === "api") {
        totals.headForbiddenFields += layerDiff.newForbiddenFields.length + layerDiff.unchangedForbiddenFields.length;
        totals.headUnexpectedFields += layerDiff.newUnexpectedFields.length + layerDiff.unchangedUnexpectedFields.length;
        if (layerDiff.headStatusMismatch) totals.headHttpMismatches += 1;
      }
    }
  }

  const ruleDriftReasons = [...driftSet];
  const ruleReviewRequired = ruleDriftReasons.length > 0;

  let classification: OverallCompareClassification;
  if (ruleReviewRequired) {
    classification = "review-required";
  } else if (totals.mixedLayers > 0 || (totals.newViolations > 0 && totals.resolvedViolations > 0)) {
    classification = "mixed";
  } else if (totals.regressionLayers > 0 || totals.newViolations > 0) {
    classification = "regression";
  } else if (
    report.status === "incomplete" ||
    (isImported && report.comparison.status === "incomplete") ||
    base.status === "incomplete" ||
    head.status === "incomplete" ||
    totals.incompleteLayers > 0
  ) {
    classification = "incomplete";
  } else if (base.status === "fail" && head.status === "pass" && report.status === "pass") {
    classification = "fixed";
  } else if (head.status === "fail" && totals.resolvedViolations > 0) {
    classification = "partial-fix";
  } else if (head.status === "fail" && base.status === "fail") {
    classification = "unchanged-fail";
  } else if (base.status === "pass" && head.status === "pass" && report.status === "pass") {
    classification = "unchanged-pass";
  } else {
    classification = "incomplete";
  }

  const hasIncompleteEvidence =
    report.status === "incomplete" ||
    (isImported && report.comparison.status === "incomplete") ||
    base.status === "incomplete" ||
    head.status === "incomplete" ||
    totals.incompleteLayers > 0 ||
    ruleChangeNotice?.effectiveStatus === "incomplete";

  return {
    report,
    classification,
    resourceLabel,
    ruleId,
    ruleChange,
    ruleChangeNotice,
    hasIncompleteEvidence,
    ruleReviewRequired,
    ruleDriftReasons,
    blanketDenialBase: base.summary.blanketDenialDetected,
    blanketDenialHead: head.summary.blanketDenialDetected,
    ownerControlBrokenBase: !base.summary.ownerReadControlPassed,
    ownerControlBrokenHead: !head.summary.ownerReadControlPassed,
    identities,
    totals,
  };
}
