import {
  validateApprovedAccessRule,
  type AccessRule,
  type AccessRuleIdentityKind,
  type AccessRuleValidationIssueCode,
  type ApprovedAccessRule,
} from "./access-rule.js";
import { compareCodePoint, redactSecretText } from "./config-redact.js";
import type { CheckStatus } from "./types.js";

/**
 * Pure read-access verdict evaluator (Milestone A): validates an explicitly human-approved
 * AccessRule via `access-rule.ts`, validates database and API observations against the shared
 * synthetic observation contract, and emits a redacted pass/fail/incomplete report without
 * raw payloads, protected field values, or raw error details.
 *
 * This module performs zero I/O, never reads environment variables or the clock, and never
 * derives expectations from observations or policies.
 */

export const ACCESS_VERDICT_SCHEMA_VERSION = "0.1.0" as const;
export type AccessVerdictSchemaVersion = typeof ACCESS_VERDICT_SCHEMA_VERSION;

export const ACCESS_VERDICT_LAYERS = Object.freeze(["database", "api"] as const);
export type AccessLayer = (typeof ACCESS_VERDICT_LAYERS)[number];

export type AccessVerdictStatus = CheckStatus;
export type AccessVerdictRuleStatus = "approved" | "draft" | "missing" | "invalid";

export interface ObservedAccessObservation {
  identityId: string;
  layer: AccessLayer;
  status: "observed";
  rowIds: readonly string[];
  httpStatus?: number;
  fields?: readonly string[];
}

export interface IncompleteAccessObservation {
  identityId: string;
  layer: AccessLayer;
  status: "incomplete";
  reason: string;
}

export type AccessObservation = ObservedAccessObservation | IncompleteAccessObservation;

export type AccessVerdictIssueCode =
  | "RULE_MISSING"
  | "RULE_DRAFT"
  | "RULE_INVALID"
  | "OBSERVATIONS_INVALID"
  | "OBSERVATION_UNREADABLE"
  | "OBSERVATION_RAW_DATA_FORBIDDEN"
  | "OBSERVATION_UNKNOWN_IDENTITY"
  | "OBSERVATION_INVALID_LAYER"
  | "OBSERVATION_DUPLICATE"
  | "OBSERVATION_MISSING_LAYER"
  | "OBSERVATION_INCOMPLETE"
  | "OBSERVATION_REASON_INVALID"
  | "OBSERVATION_INCONSISTENT"
  | "OBSERVATION_UNKNOWN_ROW_ID"
  | "UNEXPECTED_ROW_GAINED"
  | "MISSING_EXPECTED_ROW"
  | "UNEXPECTED_HTTP_STATUS"
  | "FORBIDDEN_FIELD_EXPOSED"
  | "UNEXPECTED_FIELD_EXPOSED"
  | "BLANKET_DENIAL";

export interface AccessVerdictIssue {
  code: AccessVerdictIssueCode;
  message: string;
  identityId?: string;
  layer?: AccessLayer;
  reason?: string;
}

export interface AccessVerdictRuleIssue {
  code: AccessRuleValidationIssueCode;
  path: string;
}

export interface AccessLayerVerdict {
  layer: AccessLayer;
  status: AccessVerdictStatus;
  observationStatus: "observed" | "incomplete" | "missing";
  reason?: string;
  expectedRowIds: string[];
  observedRowIds: string[] | null;
  gainedRowIds: string[];
  missingRowIds: string[];
  unknownRowIds: string[];
  expectedHttpStatus?: number;
  observedHttpStatus?: number;
  statusMismatch: boolean;
  observedFields?: string[];
  forbiddenFields: string[];
  unexpectedFields: string[];
  issues: AccessVerdictIssue[];
}

export interface AccessIdentityVerdict {
  identityId: string;
  kind: AccessRuleIdentityKind;
  status: AccessVerdictStatus;
  database: AccessLayerVerdict;
  api: AccessLayerVerdict;
}

export interface AccessVerdictLayerSummary {
  database: AccessVerdictStatus;
  api: AccessVerdictStatus;
}

export interface AccessVerdictSummary {
  totalChecks: number;
  passed: number;
  failed: number;
  incomplete: number;
  ownerReadControlPassed: boolean;
  blanketDenialDetected: boolean;
  complete: boolean;
  hasDiscrepancies: boolean;
}

export interface AccessVerdictGuarantees {
  pure: true;
  rawPayloadsIncluded: false;
  protectedFieldValuesIncluded: false;
  rawErrorsIncluded: false;
  emptyResultAcceptedAsIsolation: false;
}

export interface AccessVerdictReport {
  schemaVersion: AccessVerdictSchemaVersion;
  ruleId: string | null;
  ruleStatus: AccessVerdictRuleStatus;
  resource: {
    name: string;
    schema: string;
    table: string;
    apiMethod: "GET";
    apiPath: string;
  } | null;
  status: AccessVerdictStatus;
  layers: AccessVerdictLayerSummary;
  summary: AccessVerdictSummary;
  identities: AccessIdentityVerdict[];
  issues: AccessVerdictIssue[];
  ruleIssues: AccessVerdictRuleIssue[];
  guarantees: AccessVerdictGuarantees;
}

const VERDICT_GUARANTEES: AccessVerdictGuarantees = Object.freeze({
  pure: true,
  rawPayloadsIncluded: false,
  protectedFieldValuesIncluded: false,
  rawErrorsIncluded: false,
  emptyResultAcceptedAsIsolation: false,
});

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FIELD_NAME_RE = /^[a-z_][a-z0-9_-]*$/i;
const STABLE_REASON_CODE_RE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/;
const SAFE_PATH_SEGMENT_RE = /^[a-zA-Z0-9_[\]-]{1,64}$/;
const MAX_REASON_CODE_LENGTH = 64;
const REDACTED_REASON_CODE = "OBSERVATION_REASON_REDACTED";
const FORBIDDEN_FIELD_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const OBSERVED_ALLOWED_KEYS = new Set([
  "identityId",
  "layer",
  "status",
  "rowIds",
  "httpStatus",
  "fields",
]);

const INCOMPLETE_ALLOWED_KEYS = new Set(["identityId", "layer", "status", "reason"]);

const INCOMPLETE_FORBIDDEN_OBSERVED_KEYS = new Set(["rowIds", "httpStatus", "fields"]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isAccessLayer(value: unknown): value is AccessLayer {
  return value === "database" || value === "api";
}

function isValidUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_RE.test(value);
}

function isValidFieldName(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 128 &&
    !FORBIDDEN_FIELD_KEYS.has(value) &&
    FIELD_NAME_RE.test(value)
  );
}

function isValidHttpStatus(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 100 && value <= 599;
}

function isStableReasonCode(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length >= 2 &&
    value.length <= MAX_REASON_CODE_LENGTH &&
    STABLE_REASON_CODE_RE.test(value) &&
    redactSecretText(value) === value
  );
}

function sanitizeRulePath(path: string): string {
  if (!path) return "";
  const redacted = redactSecretText(path);
  return redacted
    .split(".")
    .map((segment) => (SAFE_PATH_SEGMENT_RE.test(segment) ? segment : "[REDACTED]"))
    .join(".");
}

function sortUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort(compareCodePoint);
}

function combineStatuses(statuses: readonly AccessVerdictStatus[]): AccessVerdictStatus {
  if (statuses.some((status) => status === "fail")) return "fail";
  if (statuses.some((status) => status === "incomplete")) return "incomplete";
  if (statuses.length === 0) return "incomplete";
  return "pass";
}

function makeIssue(
  code: AccessVerdictIssueCode,
  message: string,
  extra?: { identityId?: string; layer?: AccessLayer; reason?: string },
): AccessVerdictIssue {
  const issue: AccessVerdictIssue = { code, message };
  if (extra?.identityId !== undefined) issue.identityId = extra.identityId;
  if (extra?.layer !== undefined) issue.layer = extra.layer;
  if (extra?.reason !== undefined) issue.reason = extra.reason;
  return issue;
}

function buildRuleFailureReport(
  ruleStatus: Exclude<AccessVerdictRuleStatus, "approved">,
  ruleId: string | null,
  issues: AccessVerdictIssue[],
  ruleIssues: AccessVerdictRuleIssue[],
): AccessVerdictReport {
  return {
    schemaVersion: ACCESS_VERDICT_SCHEMA_VERSION,
    ruleId,
    ruleStatus,
    resource: null,
    status: "incomplete",
    layers: {
      database: "incomplete",
      api: "incomplete",
    },
    summary: {
      totalChecks: 0,
      passed: 0,
      failed: 0,
      incomplete: 0,
      ownerReadControlPassed: false,
      blanketDenialDetected: false,
      complete: false,
      hasDiscrepancies: false,
    },
    identities: [],
    issues,
    ruleIssues,
    guarantees: VERDICT_GUARANTEES,
  };
}

interface ParsedObservation {
  observationStatus: "observed" | "incomplete";
  incomplete: boolean;
  reason?: string;
  rowIds: string[] | null;
  hasDuplicateRowIds: boolean;
  httpStatus?: number;
  fields: string[] | null;
  issues: AccessVerdictIssue[];
}

function parseSingleObservation(
  raw: Record<string, unknown>,
  identityId: string,
  layer: AccessLayer,
): ParsedObservation {
  const issues: AccessVerdictIssue[] = [];
  const rawStatus = raw.status;

  if (rawStatus === "incomplete") {
    let incompleteReason = REDACTED_REASON_CODE;
    let hasRawData = false;
    let hasInconsistency = false;

    for (const key of Object.keys(raw)) {
      if (INCOMPLETE_ALLOWED_KEYS.has(key)) continue;
      if (INCOMPLETE_FORBIDDEN_OBSERVED_KEYS.has(key)) {
        if (raw[key] !== undefined) {
          hasInconsistency = true;
        }
      } else {
        hasRawData = true;
      }
    }

    if (hasRawData) {
      issues.push(
        makeIssue(
          "OBSERVATION_RAW_DATA_FORBIDDEN",
          "Observation contains disallowed extra fields.",
          { identityId, layer },
        ),
      );
    }
    if (hasInconsistency) {
      issues.push(
        makeIssue(
          "OBSERVATION_INCONSISTENT",
          "Incomplete observation must not include rowIds, httpStatus, or fields.",
          { identityId, layer },
        ),
      );
    }

    if (isStableReasonCode(raw.reason)) {
      incompleteReason = raw.reason;
    } else {
      issues.push(
        makeIssue(
          "OBSERVATION_REASON_INVALID",
          "Incomplete observation reason is not a valid stable error code.",
          { identityId, layer },
        ),
      );
    }

    issues.push(
      makeIssue(
        "OBSERVATION_INCOMPLETE",
        "Observation reported incomplete evidence.",
        { identityId, layer, reason: incompleteReason },
      ),
    );

    return {
      observationStatus: "incomplete",
      incomplete: true,
      reason: incompleteReason,
      rowIds: null,
      hasDuplicateRowIds: false,
      fields: null,
      issues,
    };
  }

  if (rawStatus !== "observed") {
    issues.push(
      makeIssue(
        "OBSERVATION_UNREADABLE",
        "Observation status must be \"observed\" or \"incomplete\".",
        { identityId, layer },
      ),
    );
    return {
      observationStatus: "incomplete",
      incomplete: true,
      reason: "OBSERVATION_UNREADABLE",
      rowIds: null,
      hasDuplicateRowIds: false,
      fields: null,
      issues,
    };
  }

  let incomplete = false;
  let hasRawData = false;
  let hasInconsistency = false;

  for (const key of Object.keys(raw)) {
    if (OBSERVED_ALLOWED_KEYS.has(key)) continue;
    if (key === "reason") {
      if (raw.reason !== undefined) {
        hasInconsistency = true;
      }
    } else {
      hasRawData = true;
    }
  }

  if (hasRawData) {
    incomplete = true;
    issues.push(
      makeIssue(
        "OBSERVATION_RAW_DATA_FORBIDDEN",
        "Observation contains disallowed extra fields.",
        { identityId, layer },
      ),
    );
  }
  if (hasInconsistency) {
    incomplete = true;
    issues.push(
      makeIssue(
        "OBSERVATION_INCONSISTENT",
        "Observed entry must not include a reason field.",
        { identityId, layer },
      ),
    );
  }

  // rowIds validation (preserves valid synthetic UUIDs even if another element is unreadable)
  let rowIds: string[] | null = null;
  let hasDuplicateRowIds = false;
  let hasInvalidRowId = false;
  if (!Array.isArray(raw.rowIds)) {
    incomplete = true;
    issues.push(
      makeIssue(
        "OBSERVATION_UNREADABLE",
        "Observed entry must include a rowIds array.",
        { identityId, layer },
      ),
    );
  } else {
    const seen = new Set<string>();
    const validIds: string[] = [];
    for (const entry of raw.rowIds) {
      if (!isValidUuid(entry)) {
        hasInvalidRowId = true;
        continue;
      }
      const normalized = entry.toLowerCase();
      if (seen.has(normalized)) {
        hasDuplicateRowIds = true;
        continue;
      }
      seen.add(normalized);
      validIds.push(normalized);
    }
    validIds.sort(compareCodePoint);
    rowIds = validIds;

    if (hasInvalidRowId) {
      incomplete = true;
      issues.push(
        makeIssue(
          "OBSERVATION_UNREADABLE",
          "Observed rowIds contains an invalid UUID.",
          { identityId, layer },
        ),
      );
    }
    if (hasDuplicateRowIds) {
      incomplete = true;
      issues.push(
        makeIssue(
          "OBSERVATION_INCONSISTENT",
          "Observed rowIds contains duplicate record identifiers.",
          { identityId, layer },
        ),
      );
    }
  }

  // Layer-specific validation for httpStatus and fields
  let httpStatus: number | undefined;
  let fields: string[] | null = null;

  if (layer === "database") {
    if (raw.httpStatus !== undefined || raw.fields !== undefined) {
      incomplete = true;
      issues.push(
        makeIssue(
          "OBSERVATION_INCONSISTENT",
          "Database observations must not include httpStatus or fields.",
          { identityId, layer },
        ),
      );
    }
  } else {
    // api layer requires both httpStatus and fields
    if (raw.httpStatus === undefined) {
      incomplete = true;
      issues.push(
        makeIssue(
          "OBSERVATION_INCONSISTENT",
          "API observations require httpStatus.",
          { identityId, layer },
        ),
      );
    } else if (!isValidHttpStatus(raw.httpStatus)) {
      incomplete = true;
      issues.push(
        makeIssue(
          "OBSERVATION_UNREADABLE",
          "API observation httpStatus must be an integer between 100 and 599.",
          { identityId, layer },
        ),
      );
    } else {
      httpStatus = raw.httpStatus;
    }

    if (raw.fields === undefined) {
      incomplete = true;
      issues.push(
        makeIssue(
          "OBSERVATION_INCONSISTENT",
          "API observations require fields.",
          { identityId, layer },
        ),
      );
    } else if (!Array.isArray(raw.fields)) {
      incomplete = true;
      issues.push(
        makeIssue(
          "OBSERVATION_UNREADABLE",
          "API observation fields must be an array of field names.",
          { identityId, layer },
        ),
      );
    } else {
      let hasInvalidField = false;
      const validFields = new Set<string>();
      for (const entry of raw.fields) {
        if (!isValidFieldName(entry)) {
          hasInvalidField = true;
          continue;
        }
        validFields.add(entry);
      }
      fields = [...validFields].sort(compareCodePoint);
      if (hasInvalidField) {
        incomplete = true;
        issues.push(
          makeIssue(
            "OBSERVATION_UNREADABLE",
            "API observation fields contains an invalid field name.",
            { identityId, layer },
          ),
        );
      }
      if (
        !hasInvalidRowId &&
        !hasInvalidField &&
        rowIds !== null &&
        ((rowIds.length === 0 && fields.length > 0) ||
          (rowIds.length > 0 && fields.length === 0))
      ) {
        incomplete = true;
        issues.push(
          makeIssue(
            "OBSERVATION_INCONSISTENT",
            "API observation fields must be empty if and only if rowIds is empty.",
            { identityId, layer },
          ),
        );
      }
    }
  }

  return {
    observationStatus: "observed",
    incomplete,
    rowIds,
    hasDuplicateRowIds,
    httpStatus,
    fields,
    issues,
  };
}

function evaluateLayerBucket(params: {
  identityId: string;
  layer: AccessLayer;
  expectedRowIds: string[];
  expectedHttpStatus?: number;
  declaredRecordIds: Set<string>;
  allowedFields: Set<string>;
  protectedFields: Set<string>;
  entries: ParsedObservation[];
}): AccessLayerVerdict {
  const {
    identityId,
    layer,
    expectedRowIds,
    expectedHttpStatus,
    declaredRecordIds,
    allowedFields,
    protectedFields,
    entries,
  } = params;

  const expectedSet = new Set(expectedRowIds);

  if (entries.length === 0) {
    return {
      layer,
      status: "incomplete",
      observationStatus: "missing",
      reason: "OBSERVATION_MISSING_LAYER",
      expectedRowIds,
      observedRowIds: null,
      gainedRowIds: [],
      missingRowIds: [],
      unknownRowIds: [],
      ...(layer === "api" && expectedHttpStatus !== undefined ? { expectedHttpStatus } : {}),
      statusMismatch: false,
      forbiddenFields: [],
      unexpectedFields: [],
      issues: [
        makeIssue(
          "OBSERVATION_MISSING_LAYER",
          "Required observation for this identity and layer is missing.",
          { identityId, layer, reason: "OBSERVATION_MISSING_LAYER" },
        ),
      ],
    };
  }

  const issues: AccessVerdictIssue[] = [];
  const issueKeys = new Set<string>();
  const addIssue = (issue: AccessVerdictIssue): void => {
    const key = `${issue.code}|${issue.identityId ?? ""}|${issue.layer ?? ""}|${issue.reason ?? ""}|${issue.message}`;
    if (issueKeys.has(key)) return;
    issueKeys.add(key);
    issues.push(issue);
  };

  let incomplete = false;
  let hasObservedEntry = false;
  let incompleteReason: string | undefined;

  if (entries.length > 1) {
    incomplete = true;
    incompleteReason = "OBSERVATION_DUPLICATE";
    addIssue(
      makeIssue(
        "OBSERVATION_DUPLICATE",
        "Multiple observations were provided for the same identity and layer.",
        { identityId, layer, reason: "OBSERVATION_DUPLICATE" },
      ),
    );
  }

  const allObservedRowIds = new Set<string>();
  let anyRowIdsParsed = false;
  const gainedRowIds = new Set<string>();
  const missingRowIds = new Set<string>();
  const unknownRowIds = new Set<string>();
  const observedStatuses = new Set<number>();
  let statusMismatch = false;
  const allObservedFields = new Set<string>();
  let anyFieldsParsed = false;
  const forbiddenFields = new Set<string>();
  const unexpectedFields = new Set<string>();

  for (const entry of entries) {
    for (const issue of entry.issues) {
      addIssue(issue);
    }

    if (entry.incomplete) {
      incomplete = true;
      if (!incompleteReason) {
        incompleteReason = entry.reason ?? entry.issues[0]?.code;
      }
    }

    if (entry.observationStatus === "observed") {
      hasObservedEntry = true;
    }

    // Preserve known row discrepancies even when incomplete or duplicated.
    if (entry.rowIds !== null) {
      anyRowIdsParsed = true;
      const entryRowSet = new Set(entry.rowIds);
      for (const rowId of entry.rowIds) {
        allObservedRowIds.add(rowId);
        if (!declaredRecordIds.has(rowId)) {
          unknownRowIds.add(rowId);
          gainedRowIds.add(rowId);
        } else if (!expectedSet.has(rowId)) {
          gainedRowIds.add(rowId);
        }
      }
      for (const expectedId of expectedRowIds) {
        if (!entryRowSet.has(expectedId)) {
          missingRowIds.add(expectedId);
        }
      }
    }

    if (layer === "api") {
      if (entry.httpStatus !== undefined) {
        observedStatuses.add(entry.httpStatus);
        if (expectedHttpStatus !== undefined && entry.httpStatus !== expectedHttpStatus) {
          statusMismatch = true;
        }
      }
      if (entry.fields !== null) {
        anyFieldsParsed = true;
        for (const field of entry.fields) {
          allObservedFields.add(field);
          if (protectedFields.has(field)) {
            forbiddenFields.add(field);
          } else if (!allowedFields.has(field)) {
            unexpectedFields.add(field);
          }
        }
      }
    }
  }

  const sortedUnknownRows = sortUnique(unknownRowIds);
  const sortedGainedRows = sortUnique(gainedRowIds);
  const sortedMissingRows = sortUnique(missingRowIds);
  const sortedForbiddenFields = sortUnique(forbiddenFields);
  const sortedUnexpectedFields = sortUnique(unexpectedFields);

  if (sortedUnknownRows.length > 0) {
    incomplete = true;
    if (!incompleteReason) incompleteReason = "OBSERVATION_UNKNOWN_ROW_ID";
    addIssue(
      makeIssue(
        "OBSERVATION_UNKNOWN_ROW_ID",
        "Observation returned a record UUID not declared in the approved rule seed.",
        { identityId, layer, reason: "OBSERVATION_UNKNOWN_ROW_ID" },
      ),
    );
  }

  if (sortedGainedRows.length > 0) {
    addIssue(
      makeIssue(
        "UNEXPECTED_ROW_GAINED",
        "Identity gained access to one or more unexpected records.",
        { identityId, layer },
      ),
    );
  }

  if (sortedMissingRows.length > 0) {
    addIssue(
      makeIssue(
        "MISSING_EXPECTED_ROW",
        "Identity lost access to one or more expected records.",
        { identityId, layer },
      ),
    );
  }

  if (statusMismatch) {
    addIssue(
      makeIssue(
        "UNEXPECTED_HTTP_STATUS",
        "API observation returned an unexpected HTTP status code.",
        { identityId, layer },
      ),
    );
  }

  if (sortedForbiddenFields.length > 0) {
    addIssue(
      makeIssue(
        "FORBIDDEN_FIELD_EXPOSED",
        "API observation exposed one or more protected fields.",
        { identityId, layer },
      ),
    );
  }

  if (sortedUnexpectedFields.length > 0) {
    addIssue(
      makeIssue(
        "UNEXPECTED_FIELD_EXPOSED",
        "API observation exposed one or more undeclared fields.",
        { identityId, layer },
      ),
    );
  }

  const hasDiscrepancy =
    sortedGainedRows.length > 0 ||
    sortedMissingRows.length > 0 ||
    statusMismatch ||
    sortedForbiddenFields.length > 0 ||
    sortedUnexpectedFields.length > 0;

  let status: AccessVerdictStatus;
  if (incomplete) {
    status = "incomplete";
  } else if (hasDiscrepancy) {
    status = "fail";
  } else {
    status = "pass";
  }

  const observedHttpStatus =
    observedStatuses.size === 1 ? [...observedStatuses][0] : undefined;

  const verdict: AccessLayerVerdict = {
    layer,
    status,
    observationStatus: hasObservedEntry ? "observed" : "incomplete",
    ...(incomplete && incompleteReason ? { reason: incompleteReason } : {}),
    expectedRowIds,
    observedRowIds: anyRowIdsParsed ? sortUnique(allObservedRowIds) : null,
    gainedRowIds: sortedGainedRows,
    missingRowIds: sortedMissingRows,
    unknownRowIds: sortedUnknownRows,
    ...(layer === "api" && expectedHttpStatus !== undefined ? { expectedHttpStatus } : {}),
    ...(layer === "api" && observedHttpStatus !== undefined ? { observedHttpStatus } : {}),
    statusMismatch,
    ...(layer === "api" && anyFieldsParsed
      ? { observedFields: sortUnique(allObservedFields) }
      : {}),
    forbiddenFields: sortedForbiddenFields,
    unexpectedFields: sortedUnexpectedFields,
    issues,
  };

  return verdict;
}

/**
 * Evaluates database and API read observations against an explicitly approved AccessRule.
 *
 * Returns a deterministic, redacted report covering every declared identity and both layers
 * (`database` and `api`). Known discrepancies (gained rows, missing rows, status mismatches,
 * forbidden or unexpected field names) are preserved even when evidence is incomplete.
 * Missing/draft/invalid rules, invalid sessions or seeds, omitted layers, duplicate or
 * unreadable observations, and inconsistencies always fail closed as `incomplete`.
 * Expected-row loss and empty owner lists under valid observations are `fail`, never proof
 * of isolation.
 */
export function evaluateAccess(
  rule: AccessRule | null | undefined,
  observations: readonly AccessObservation[] | null | undefined,
): AccessVerdictReport;
export function evaluateAccess(rule: unknown, observations: unknown): AccessVerdictReport;
export function evaluateAccess(rule: unknown, observations: unknown): AccessVerdictReport {
  if (rule === null || rule === undefined) {
    return buildRuleFailureReport(
      "missing",
      null,
      [makeIssue("RULE_MISSING", "Approved access rule is missing.")],
      [],
    );
  }

  const validation = validateApprovedAccessRule(rule);
  if (!validation.valid || !validation.rule) {
    const isDraftOnly =
      validation.issues.length === 1 && validation.issues[0]?.code === "ACCESS-RULE-NOT-APPROVED";
    const ruleIssues: AccessVerdictRuleIssue[] = validation.issues.map((issue) => ({
      code: issue.code,
      path: sanitizeRulePath(issue.path),
    }));

    if (isDraftOnly) {
      const candidateRuleId =
        isPlainRecord(rule) && typeof rule.ruleId === "string" ? rule.ruleId : null;
      return buildRuleFailureReport(
        "draft",
        candidateRuleId,
        [
          makeIssue(
            "RULE_DRAFT",
            "Access rule is a draft and has not been explicitly approved.",
          ),
        ],
        ruleIssues,
      );
    }

    return buildRuleFailureReport(
      "invalid",
      null,
      [
        makeIssue(
          "RULE_INVALID",
          "Access rule failed strict approval validation.",
        ),
      ],
      ruleIssues,
    );
  }

  const approved: ApprovedAccessRule = validation.rule;
  const declaredIdentities = new Set(approved.identities.map((identity) => identity.id));
  const declaredRecordIds = new Set(approved.records.map((record) => record.id.toLowerCase()));
  const recordOwnerById = new Map(
    approved.records.map((record) => [record.id.toLowerCase(), record.ownerIdentityId]),
  );
  const expectationByIdentity = new Map(
    approved.expectations.map((expectation) => [expectation.identityId, expectation]),
  );
  const allowedFields = new Set(approved.api.allowedFields);
  const protectedFields = new Set(approved.api.protectedFields);

  const buckets = new Map<string, ParsedObservation[]>();
  const bucketKey = (identityId: string, layer: AccessLayer): string => `${identityId}\0${layer}`;
  const reportIssues: AccessVerdictIssue[] = [];
  let hasUnscopedIncomplete = false;

  if (!Array.isArray(observations)) {
    hasUnscopedIncomplete = true;
    reportIssues.push(
      makeIssue(
        "OBSERVATIONS_INVALID",
        "Observations input must be an array.",
      ),
    );
  } else {
    for (const raw of observations) {
      if (!isPlainRecord(raw)) {
        hasUnscopedIncomplete = true;
        reportIssues.push(
          makeIssue(
            "OBSERVATION_UNREADABLE",
            "Observation entry must be a plain object.",
          ),
        );
        continue;
      }

      const rawIdentityId = raw.identityId;
      const rawLayer = raw.layer;
      const hasValidIdentity =
        typeof rawIdentityId === "string" && declaredIdentities.has(rawIdentityId);
      const hasValidLayer = isAccessLayer(rawLayer);

      if (!hasValidIdentity) {
        hasUnscopedIncomplete = true;
        reportIssues.push(
          makeIssue(
            "OBSERVATION_UNKNOWN_IDENTITY",
            "Observation references an identity not declared in the approved rule.",
            hasValidLayer ? { layer: rawLayer } : undefined,
          ),
        );
        continue;
      }

      if (!hasValidLayer) {
        hasUnscopedIncomplete = true;
        reportIssues.push(
          makeIssue(
            "OBSERVATION_INVALID_LAYER",
            "Observation layer must be \"database\" or \"api\".",
            { identityId: rawIdentityId },
          ),
        );
        continue;
      }

      const parsed = parseSingleObservation(raw, rawIdentityId, rawLayer);
      const key = bucketKey(rawIdentityId, rawLayer);
      const existing = buckets.get(key);
      if (existing) {
        existing.push(parsed);
      } else {
        buckets.set(key, [parsed]);
      }
    }
  }

  const identityVerdicts: AccessIdentityVerdict[] = [];
  let passed = 0;
  let failed = 0;
  let incomplete = 0;
  let ownerReadControlPassed = true;
  let blanketDenialDetected = false;
  let hasDiscrepancies = false;

  for (const identity of approved.identities) {
    const expectation = expectationByIdentity.get(identity.id)!;
    const expectedDbRows = sortUnique(expectation.database.expectedRowIds.map((id) => id.toLowerCase()));
    const expectedApiRows = sortUnique(expectation.api.expectedRowIds.map((id) => id.toLowerCase()));

    const dbVerdict = evaluateLayerBucket({
      identityId: identity.id,
      layer: "database",
      expectedRowIds: expectedDbRows,
      declaredRecordIds,
      allowedFields,
      protectedFields,
      entries: buckets.get(bucketKey(identity.id, "database")) ?? [],
    });

    const apiVerdict = evaluateLayerBucket({
      identityId: identity.id,
      layer: "api",
      expectedRowIds: expectedApiRows,
      expectedHttpStatus: expectation.api.expectedStatus,
      declaredRecordIds,
      allowedFields,
      protectedFields,
      entries: buckets.get(bucketKey(identity.id, "api")) ?? [],
    });

    for (const layerVerdict of [dbVerdict, apiVerdict]) {
      if (layerVerdict.status === "pass") passed += 1;
      else if (layerVerdict.status === "fail") failed += 1;
      else incomplete += 1;

      if (
        layerVerdict.gainedRowIds.length > 0 ||
        layerVerdict.missingRowIds.length > 0 ||
        layerVerdict.statusMismatch ||
        layerVerdict.forbiddenFields.length > 0 ||
        layerVerdict.unexpectedFields.length > 0
      ) {
        hasDiscrepancies = true;
      }

      reportIssues.push(...layerVerdict.issues);

      if (identity.kind === "authenticated") {
        const ownedExpectedRows = layerVerdict.expectedRowIds.filter(
          (rowId) => recordOwnerById.get(rowId) === identity.id,
        );
        if (ownedExpectedRows.length > 0) {
          const observedSet = new Set(layerVerdict.observedRowIds ?? []);
          const controlOk =
            layerVerdict.status !== "incomplete" &&
            layerVerdict.observationStatus === "observed" &&
            !layerVerdict.statusMismatch &&
            ownedExpectedRows.every((rowId) => observedSet.has(rowId));
          if (!controlOk) {
            ownerReadControlPassed = false;
          }
        }
      }
    }

    identityVerdicts.push({
      identityId: identity.id,
      kind: identity.kind,
      status: combineStatuses([dbVerdict.status, apiVerdict.status]),
      database: dbVerdict,
      api: apiVerdict,
    });
  }

  // Detect blanket denial per layer: every authenticated identity expecting rows got []
  // under observed (non-missing) responses. Empty lists are failures, never proof of isolation.
  for (const layer of ACCESS_VERDICT_LAYERS) {
    const ownerLayerVerdicts = identityVerdicts
      .filter((entry) => entry.kind === "authenticated")
      .map((entry) => entry[layer])
      .filter((verdict) => verdict.expectedRowIds.length > 0);

    if (
      ownerLayerVerdicts.length > 0 &&
      ownerLayerVerdicts.every(
        (verdict) =>
          verdict.observationStatus === "observed" &&
          verdict.observedRowIds !== null &&
          verdict.observedRowIds.length === 0,
      )
    ) {
      blanketDenialDetected = true;
      reportIssues.push(
        makeIssue(
          "BLANKET_DENIAL",
          "All authenticated owner reads returned empty lists; empty results are never proof of isolation.",
          { layer },
        ),
      );
    }
  }

  const dbLayerStatus = combineStatuses(identityVerdicts.map((entry) => entry.database.status));
  const apiLayerStatus = combineStatuses(identityVerdicts.map((entry) => entry.api.status));

  let overallStatus = combineStatuses([dbLayerStatus, apiLayerStatus]);
  if (overallStatus === "pass" && hasUnscopedIncomplete) {
    overallStatus = "incomplete";
  }

  const complete = incomplete === 0 && !hasUnscopedIncomplete;

  return {
    schemaVersion: ACCESS_VERDICT_SCHEMA_VERSION,
    ruleId: approved.ruleId,
    ruleStatus: "approved",
    resource: {
      name: approved.resource.name,
      schema: approved.resource.schema,
      table: approved.resource.table,
      apiMethod: approved.api.method,
      apiPath: approved.api.path,
    },
    status: overallStatus,
    layers: {
      database: dbLayerStatus,
      api: apiLayerStatus,
    },
    summary: {
      totalChecks: passed + failed + incomplete,
      passed,
      failed,
      incomplete,
      ownerReadControlPassed,
      blanketDenialDetected,
      complete,
      hasDiscrepancies,
    },
    identities: identityVerdicts,
    issues: reportIssues,
    ruleIssues: [],
    guarantees: VERDICT_GUARANTEES,
  };
}
