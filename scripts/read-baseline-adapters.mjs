// Offline normalization adapters for Milestone 1b read-comparison baseline tools.
// Converts synthetic or previously captured read-check outputs from pinned revisions of
// pgrls, rlsautotest, and TenantCheck into Luregate AccessObservation[] arrays and
// scripts/access-trials.mjs-compatible trial records.
//
// Guarantees:
// - Pure, offline, zero network calls, zero subprocess execution, zero third-party installs.
// - Never executes pgrls, rlsautotest, or TenantCheck.
// - Never silently marks an unsupported layer as pass or missed regression.
// - Downgrades static-only checks, policy-as-oracle runs, and status-code-only HTTP checks
//   to "incomplete".
// - Never echoes unknown field names or secret-like payloads in errors or outputs.
import { sanitizeComparisonReport } from "./benchmark-comparison.mjs";

export const ADAPTER_SCHEMA_VERSION = "0.1.0";
export const UNSUPPORTED_LAYER_REASON = "LAYER_NOT_SUPPORTED_BY_TOOL";

/**
 * Exact pinned revisions documented in docs/read-baselines.md (pinned 2026-12-21).
 */
export const PINNED_TOOL_REVISIONS = Object.freeze({
  pgrls: Object.freeze({
    tool: "pgrls",
    repo: "pgrls/pgrls",
    revision: "0b8a4b383446d3952f0e7bd37b6986f0a82764a8",
    supportedLayer: "database",
    unsupportedLayer: "api",
    license: "MIT",
  }),
  rlsautotest: Object.freeze({
    tool: "rlsautotest",
    repo: "unitautogen/rlsautotest",
    revision: "f02033178eef5483c17785d2e4bd58fda54eaee7",
    supportedLayer: "database",
    unsupportedLayer: "api",
    license: "Apache-2.0",
  }),
  TenantCheck: Object.freeze({
    tool: "TenantCheck",
    repo: "AvivShpak/tenantcheck",
    revision: "fcb93dd33eb605cd9f65d71f524dc395fa1939ab",
    supportedLayer: "api",
    unsupportedLayer: "database",
    license: "MIT",
  }),
});

const SAFE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SHA1_HEX_RE = /^[a-f0-9]{40}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FIELD_NAME_RE = /^[a-z_][a-z0-9_-]*$/i;
const STABLE_REASON_CODE_RE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/;
const MAX_REASON_CODE_LENGTH = 64;
const MAX_FIELD_NAME_LENGTH = 128;

const FORBIDDEN_FIELD_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const VALID_CHECK_STATUSES = new Set(["observed", "incomplete", "error"]);
const VALID_VERDICTS = new Set(["pass", "fail"]);
const VALID_SOURCE_OF_TRUTH = new Set(["independent", "current-policy"]);
const VALID_ARMS = new Set(["luregate", "direct", "combined"]);
const VALID_TARGET_LAYERS = new Set(["database", "api", "both"]);

// Mirrors packages/core/src/config-redact.ts so scripts stay runnable without dist/.
const SECRET_VALUE_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g,
  /\bsb_secret_[A-Za-z0-9_-]{8,}\b/g,
  /\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];

const BASE_COMMON_REQUIRED_KEYS = [
  "fixtureId",
  "ruleId",
  "taskLabel",
  "pinnedRevision",
  "synthetic",
  "checkStatus",
  "verdict",
  "observations",
];

const PGRLS_REQUIRED_KEYS = new Set([
  ...BASE_COMMON_REQUIRED_KEYS,
  "staticOnly",
  "databaseResultChecked",
]);
const PGRLS_ALLOWED_KEYS = new Set([...PGRLS_REQUIRED_KEYS, "reason"]);

const RLSAUTOTEST_REQUIRED_KEYS = new Set([
  ...BASE_COMMON_REQUIRED_KEYS,
  "sourceOfTruth",
  "pgTapExecuted",
]);
const RLSAUTOTEST_ALLOWED_KEYS = new Set([...RLSAUTOTEST_REQUIRED_KEYS, "reason"]);

const TENANTCHECK_REQUIRED_KEYS = new Set([
  ...BASE_COMMON_REQUIRED_KEYS,
  "exactRowSetVerified",
  "forbiddenFieldsChecked",
]);
const TENANTCHECK_ALLOWED_KEYS = new Set([
  ...TENANTCHECK_REQUIRED_KEYS,
  "reason",
  "requireExactRowSet",
  "requireForbiddenFields",
]);

const DB_OBSERVED_KEYS = new Set(["identityId", "status", "rowIds"]);
const API_OBSERVED_REQUIRED_KEYS = new Set(["identityId", "status", "httpStatus"]);
const API_OBSERVED_ALLOWED_KEYS = new Set([
  "identityId",
  "status",
  "httpStatus",
  "rowIds",
  "fields",
]);
const INCOMPLETE_OBS_KEYS = new Set(["identityId", "status", "reason"]);
const COMBINE_ALLOWED_KEYS = new Set(["database", "api"]);
const TRIAL_OPTION_ALLOWED_KEYS = new Set([
  "arm",
  "trialLabel",
  "targetLayer",
  "expectationSeconds",
  "fixtureSeconds",
  "fixVerified",
  "timeToVerifiedFixSeconds",
  "commands",
  "retries",
]);

function compareCodePoint(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function isPlainObject(value) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Redacts embedded credentials, tokens, private keys, and sensitive key/value pairs.
 * Mirrors packages/core/src/config-redact.ts and pairs with sanitizeComparisonReport.
 */
export function redactSecretText(input) {
  let out = String(input);
  out = out.replace(
    /\b([a-z][a-z0-9+.-]*):\/\/([^/\s"'@:]+):([^/\s"'@]+)@/gi,
    "$1://[REDACTED]@",
  );
  out = out.replace(
    /\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{4,}\b/gi,
    "$1 [REDACTED]",
  );
  out = out.replace(
    /("(?:aliceToken|bobToken|secret|token|password|apiKey|api_key|privateKey|private_key|authorization|credential|credentials|signingSecret)"\s*:\s*)"(?:\\.|[^"\\])*"/gi,
    '$1"[REDACTED]"',
  );
  out = out.replace(
    /\b(aliceToken|bobToken|secret|token|password|api_?key|authorization|credential)\s*=\s*([^\s,;&"'}\]]+)/gi,
    "$1=[REDACTED]",
  );
  for (const pattern of SECRET_VALUE_PATTERNS) {
    out = out.replace(pattern, "[REDACTED]");
  }
  return sanitizeComparisonReport(out);
}

/**
 * Returns true if the string contains any secret-like token, credential, email, or absolute path.
 */
export function hasSecretLikeText(value) {
  if (typeof value !== "string") return false;
  return redactSecretText(value) !== value;
}

function assertExactAllowedKeys(obj, requiredKeys, allowedKeys, path) {
  if (!isPlainObject(obj)) {
    throw new Error(`${path}: must be a plain JSON object.`);
  }
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_FIELD_KEYS.has(key) || !allowedKeys.has(key)) {
      throw new Error(`${path}: unexpected field.`);
    }
  }
  for (const key of requiredKeys) {
    if (!Object.hasOwn(obj, key)) {
      throw new Error(`${path}.${key}: required field is missing.`);
    }
  }
}

function assertSafeId(value, path) {
  if (typeof value !== "string" || !SAFE_ID_RE.test(value)) {
    throw new Error(`${path}: must be a safe identifier matching ${SAFE_ID_RE}.`);
  }
  if (value.includes("..") || hasSecretLikeText(value)) {
    throw new Error(`${path}: identifier contains disallowed path or sensitive data.`);
  }
  return value;
}

function assertBoolean(value, path) {
  if (typeof value !== "boolean") {
    throw new Error(`${path}: must be a boolean.`);
  }
  return value;
}

function assertPinnedRevision(toolName, value, path) {
  const expected = PINNED_TOOL_REVISIONS[toolName].revision;
  if (typeof value !== "string" || !SHA1_HEX_RE.test(value) || value !== expected) {
    throw new Error(
      `${path}: must match the pinned revision for ${toolName} (${expected}).`,
    );
  }
  return value;
}

function assertStableReasonCode(value, path) {
  if (
    typeof value !== "string" ||
    value.length < 2 ||
    value.length > MAX_REASON_CODE_LENGTH ||
    !STABLE_REASON_CODE_RE.test(value) ||
    hasSecretLikeText(value)
  ) {
    throw new Error(`${path}: must be a valid stable UPPER_SNAKE_CASE reason code.`);
  }
  return value;
}

function assertUuidList(value, path) {
  if (!Array.isArray(value)) {
    throw new Error(`${path}: must be an array of UUID strings.`);
  }
  const seen = new Set();
  const normalized = [];
  for (let i = 0; i < value.length; i += 1) {
    const entry = value[i];
    if (typeof entry !== "string" || !UUID_RE.test(entry)) {
      throw new Error(`${path}[${i}]: must be a valid UUID string.`);
    }
    const lower = entry.toLowerCase();
    if (seen.has(lower)) {
      throw new Error(`${path}[${i}]: duplicate rowId is not allowed.`);
    }
    seen.add(lower);
    normalized.push(lower);
  }
  normalized.sort(compareCodePoint);
  return normalized;
}

function assertFieldList(value, path) {
  if (!Array.isArray(value)) {
    throw new Error(`${path}: must be an array of field names.`);
  }
  const seen = new Set();
  const out = [];
  for (let i = 0; i < value.length; i += 1) {
    const entry = value[i];
    if (
      typeof entry !== "string" ||
      entry.length === 0 ||
      entry.length > MAX_FIELD_NAME_LENGTH ||
      FORBIDDEN_FIELD_KEYS.has(entry) ||
      !FIELD_NAME_RE.test(entry) ||
      hasSecretLikeText(entry)
    ) {
      throw new Error(`${path}[${i}]: invalid field name.`);
    }
    if (!seen.has(entry)) {
      seen.add(entry);
      out.push(entry);
    }
  }
  out.sort(compareCodePoint);
  return out;
}

function assertHttpStatus(value, path) {
  if (!Number.isInteger(value) || value < 100 || value > 599) {
    throw new Error(`${path}: must be an integer HTTP status code between 100 and 599.`);
  }
  return value;
}

function assertNonNegativeNumber(value, path, { allowNull = false } = {}) {
  if (allowNull && value === null) return null;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new Error(`${path}: must be ${allowNull ? "null or " : ""}a finite non-negative number.`);
  }
  return value;
}

function assertNonNegativeInt(value, path) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${path}: must be a non-negative safe integer.`);
  }
  return value;
}

function validateCommonHeader(input, toolName, path) {
  const fixtureId = assertSafeId(input.fixtureId, `${path}.fixtureId`);
  const ruleId = assertSafeId(input.ruleId, `${path}.ruleId`);
  const taskLabel = assertSafeId(input.taskLabel, `${path}.taskLabel`);
  const pinnedRevision = assertPinnedRevision(toolName, input.pinnedRevision, `${path}.pinnedRevision`);
  const synthetic = assertBoolean(input.synthetic, `${path}.synthetic`);

  if (typeof input.checkStatus !== "string" || !VALID_CHECK_STATUSES.has(input.checkStatus)) {
    throw new Error(`${path}.checkStatus: must be "observed", "incomplete", or "error".`);
  }

  if (input.checkStatus === "observed") {
    if (typeof input.verdict !== "string" || !VALID_VERDICTS.has(input.verdict)) {
      throw new Error(`${path}.verdict: must be "pass" or "fail" when checkStatus is "observed".`);
    }
    if (Object.hasOwn(input, "reason") && input.reason !== null && input.reason !== undefined) {
      throw new Error(`${path}.reason: must be null or omitted when checkStatus is "observed".`);
    }
  } else {
    if (input.verdict !== null) {
      throw new Error(`${path}.verdict: must be null unless checkStatus is "observed".`);
    }
    if (!Object.hasOwn(input, "reason") || input.reason === null || input.reason === undefined) {
      throw new Error(`${path}.reason: required when checkStatus is "${input.checkStatus}".`);
    }
    assertStableReasonCode(input.reason, `${path}.reason`);
  }

  if (!Array.isArray(input.observations)) {
    throw new Error(`${path}.observations: must be an array.`);
  }

  return {
    fixtureId,
    ruleId,
    taskLabel,
    pinnedRevision,
    synthetic,
    checkStatus: input.checkStatus,
    verdict: input.verdict,
    reason: input.checkStatus === "observed" ? null : input.reason,
  };
}

function parseDatabaseObservations(rawList, path) {
  const seenIdentities = new Set();
  const parsed = [];
  for (let i = 0; i < rawList.length; i += 1) {
    const entry = rawList[i];
    const itemPath = `${path}[${i}]`;
    if (!isPlainObject(entry)) {
      throw new Error(`${itemPath}: must be a plain JSON object.`);
    }
    const status = entry.status;
    if (status === "observed") {
      assertExactAllowedKeys(entry, DB_OBSERVED_KEYS, DB_OBSERVED_KEYS, itemPath);
      const identityId = assertSafeId(entry.identityId, `${itemPath}.identityId`);
      if (seenIdentities.has(identityId)) {
        throw new Error(`${itemPath}.identityId: duplicate identity observation.`);
      }
      seenIdentities.add(identityId);
      const rowIds = assertUuidList(entry.rowIds, `${itemPath}.rowIds`);
      parsed.push({ identityId, layer: "database", status: "observed", rowIds });
    } else if (status === "incomplete") {
      assertExactAllowedKeys(entry, INCOMPLETE_OBS_KEYS, INCOMPLETE_OBS_KEYS, itemPath);
      const identityId = assertSafeId(entry.identityId, `${itemPath}.identityId`);
      if (seenIdentities.has(identityId)) {
        throw new Error(`${itemPath}.identityId: duplicate identity observation.`);
      }
      seenIdentities.add(identityId);
      const reason = assertStableReasonCode(entry.reason, `${itemPath}.reason`);
      parsed.push({ identityId, layer: "database", status: "incomplete", reason });
    } else {
      throw new Error(`${itemPath}.status: must be "observed" or "incomplete".`);
    }
  }
  parsed.sort((a, b) => compareCodePoint(a.identityId, b.identityId));
  return parsed;
}

function parseApiObservations(rawList, path, { requireFullRowAndFieldCheck }) {
  const seenIdentities = new Set();
  const parsed = [];
  for (let i = 0; i < rawList.length; i += 1) {
    const entry = rawList[i];
    const itemPath = `${path}[${i}]`;
    if (!isPlainObject(entry)) {
      throw new Error(`${itemPath}: must be a plain JSON object.`);
    }
    const status = entry.status;
    if (status === "observed") {
      assertExactAllowedKeys(
        entry,
        API_OBSERVED_REQUIRED_KEYS,
        API_OBSERVED_ALLOWED_KEYS,
        itemPath,
      );
      const identityId = assertSafeId(entry.identityId, `${itemPath}.identityId`);
      if (seenIdentities.has(identityId)) {
        throw new Error(`${itemPath}.identityId: duplicate identity observation.`);
      }
      seenIdentities.add(identityId);
      const httpStatus = assertHttpStatus(entry.httpStatus, `${itemPath}.httpStatus`);

      const hasRowIds = Object.hasOwn(entry, "rowIds");
      const hasFields = Object.hasOwn(entry, "fields");

      if (requireFullRowAndFieldCheck) {
        if (!hasRowIds) {
          throw new Error(`${itemPath}.rowIds: required when exact row-set verification is enabled.`);
        }
        if (!hasFields) {
          throw new Error(`${itemPath}.fields: required when forbidden-field checking is enabled.`);
        }
      }

      const rowIds = hasRowIds ? assertUuidList(entry.rowIds, `${itemPath}.rowIds`) : null;
      const fields = hasFields ? assertFieldList(entry.fields, `${itemPath}.fields`) : null;

      if (
        requireFullRowAndFieldCheck &&
        rowIds !== null &&
        fields !== null &&
        ((rowIds.length === 0 && fields.length > 0) ||
          (rowIds.length > 0 && fields.length === 0))
      ) {
        throw new Error(
          `${itemPath}.fields: must be empty if and only if rowIds is empty.`,
        );
      }

      parsed.push({
        identityId,
        layer: "api",
        status: "observed",
        httpStatus,
        ...(rowIds !== null ? { rowIds } : {}),
        ...(fields !== null ? { fields } : {}),
      });
    } else if (status === "incomplete") {
      assertExactAllowedKeys(entry, INCOMPLETE_OBS_KEYS, INCOMPLETE_OBS_KEYS, itemPath);
      const identityId = assertSafeId(entry.identityId, `${itemPath}.identityId`);
      if (seenIdentities.has(identityId)) {
        throw new Error(`${itemPath}.identityId: duplicate identity observation.`);
      }
      seenIdentities.add(identityId);
      const reason = assertStableReasonCode(entry.reason, `${itemPath}.reason`);
      parsed.push({ identityId, layer: "api", status: "incomplete", reason });
    } else {
      throw new Error(`${itemPath}.status: must be "observed" or "incomplete".`);
    }
  }
  parsed.sort((a, b) => compareCodePoint(a.identityId, b.identityId));
  return parsed;
}

function buildDowngradedObservations(parsedObs, layer, reason) {
  return parsedObs.map((obs) => ({
    identityId: obs.identityId,
    layer,
    status: "incomplete",
    reason,
  }));
}

function finalizeSingleLayerResult({
  meta,
  header,
  parsedObs,
  downgradeReasons,
  forceDowngradeToIncomplete = false,
  extraMeta = {},
}) {
  const { tool, supportedLayer, unsupportedLayer } = meta;
  const incompleteObsReasons = parsedObs
    .filter((obs) => obs.status === "incomplete")
    .map((obs) => obs.reason);

  const reasons = [...new Set(downgradeReasons)];
  let status;
  let primaryReason = null;
  let downgraded = false;
  let observations;

  if (header.checkStatus === "error") {
    status = "error";
    primaryReason = header.reason;
    reasons.push(header.reason);
    observations = buildDowngradedObservations(parsedObs, supportedLayer, header.reason);
  } else if (header.checkStatus === "incomplete") {
    status = "incomplete";
    primaryReason = header.reason;
    reasons.push(header.reason);
    observations = buildDowngradedObservations(parsedObs, supportedLayer, header.reason);
  } else if (reasons.length > 0 && forceDowngradeToIncomplete) {
    status = "incomplete";
    primaryReason = reasons[0];
    downgraded = true;
    observations = buildDowngradedObservations(parsedObs, supportedLayer, primaryReason);
  } else if (parsedObs.length === 0) {
    status = "incomplete";
    primaryReason = "NO_OBSERVATIONS_RECORDED";
    reasons.push(primaryReason);
    downgraded = true;
    observations = [];
  } else if (incompleteObsReasons.length > 0) {
    reasons.push(...incompleteObsReasons);
    primaryReason = incompleteObsReasons[0];
    observations = parsedObs;
    if (header.verdict === "fail") {
      status = "fail";
    } else {
      status = "incomplete";
      downgraded = true;
    }
  } else {
    status = header.verdict;
    observations = parsedObs;
  }

  const uniqueReasons = [...new Set(reasons)];
  const complete =
    (status === "pass" || status === "fail") && incompleteObsReasons.length === 0 && !downgraded;

  const layers = {
    [supportedLayer]: {
      layer: supportedLayer,
      status,
      ...(primaryReason !== null ? { reason: primaryReason } : {}),
    },
    [unsupportedLayer]: {
      layer: unsupportedLayer,
      status: "unsupported",
      reason: UNSUPPORTED_LAYER_REASON,
    },
  };

  return sanitizeComparisonReport({
    schemaVersion: ADAPTER_SCHEMA_VERSION,
    kind: "single-layer",
    tool,
    pinnedRevision: header.pinnedRevision,
    synthetic: header.synthetic,
    fixtureId: header.fixtureId,
    ruleId: header.ruleId,
    taskLabel: header.taskLabel,
    supportedLayer,
    unsupportedLayer,
    status,
    complete,
    downgraded,
    reason: primaryReason,
    reasons: uniqueReasons,
    layers,
    observations,
    provenance: {
      [supportedLayer]: {
        tool,
        pinnedRevision: header.pinnedRevision,
        synthetic: header.synthetic,
        sourceStatus: status,
        downgraded,
        reasons: uniqueReasons,
        ...extraMeta,
      },
      [unsupportedLayer]: {
        tool: null,
        pinnedRevision: null,
        synthetic: header.synthetic,
        sourceStatus: "unsupported",
        downgraded: false,
        reasons: [UNSUPPORTED_LAYER_REASON],
      },
    },
  });
}

/**
 * Normalizes a synthetic or captured pgrls database-layer read-check result.
 * HTTP/API layer is always emitted explicitly as "unsupported".
 */
export function adaptPgrlsResult(input) {
  assertExactAllowedKeys(input, PGRLS_REQUIRED_KEYS, PGRLS_ALLOWED_KEYS, "pgrls");
  const header = validateCommonHeader(input, "pgrls", "pgrls");
  const staticOnly = assertBoolean(input.staticOnly, "pgrls.staticOnly");
  const databaseResultChecked = assertBoolean(
    input.databaseResultChecked,
    "pgrls.databaseResultChecked",
  );
  const parsedObs = parseDatabaseObservations(input.observations, "pgrls.observations");

  const downgradeReasons = [];
  if (staticOnly) downgradeReasons.push("STATIC_ONLY_CHECK");
  if (!databaseResultChecked) downgradeReasons.push("DATABASE_RESULT_NOT_CHECKED");

  return finalizeSingleLayerResult({
    meta: PINNED_TOOL_REVISIONS.pgrls,
    header,
    parsedObs,
    downgradeReasons,
    forceDowngradeToIncomplete: downgradeReasons.length > 0,
    extraMeta: { staticOnly, databaseResultChecked },
  });
}

/**
 * Normalizes a synthetic or captured rlsautotest pgTAP / per-identity database-layer result.
 * HTTP/API layer is always emitted explicitly as "unsupported".
 * Runs with sourceOfTruth: "current-policy" are downgraded to "incomplete" (POLICY_AS_ORACLE).
 */
export function adaptRlsAutoTestResult(input) {
  assertExactAllowedKeys(
    input,
    RLSAUTOTEST_REQUIRED_KEYS,
    RLSAUTOTEST_ALLOWED_KEYS,
    "rlsautotest",
  );
  const header = validateCommonHeader(input, "rlsautotest", "rlsautotest");
  if (
    typeof input.sourceOfTruth !== "string" ||
    !VALID_SOURCE_OF_TRUTH.has(input.sourceOfTruth)
  ) {
    throw new Error('rlsautotest.sourceOfTruth: must be "independent" or "current-policy".');
  }
  const pgTapExecuted = assertBoolean(input.pgTapExecuted, "rlsautotest.pgTapExecuted");
  const parsedObs = parseDatabaseObservations(input.observations, "rlsautotest.observations");

  const downgradeReasons = [];
  if (input.sourceOfTruth === "current-policy") {
    downgradeReasons.push("POLICY_AS_ORACLE");
  }
  if (!pgTapExecuted) {
    downgradeReasons.push("PGTAP_NOT_EXECUTED");
  }

  return finalizeSingleLayerResult({
    meta: PINNED_TOOL_REVISIONS.rlsautotest,
    header,
    parsedObs,
    downgradeReasons,
    forceDowngradeToIncomplete: downgradeReasons.length > 0,
    extraMeta: { sourceOfTruth: input.sourceOfTruth, pgTapExecuted },
  });
}

/**
 * Normalizes a synthetic or captured TenantCheck HTTP/API-layer matrix result.
 * Database layer is always emitted explicitly as "unsupported".
 * Missing exact row-set or forbidden-field verification is downgraded to "incomplete".
 */
export function adaptTenantCheckResult(input) {
  assertExactAllowedKeys(
    input,
    TENANTCHECK_REQUIRED_KEYS,
    TENANTCHECK_ALLOWED_KEYS,
    "TenantCheck",
  );
  const header = validateCommonHeader(input, "TenantCheck", "TenantCheck");
  const exactRowSetVerified = assertBoolean(
    input.exactRowSetVerified,
    "TenantCheck.exactRowSetVerified",
  );
  const forbiddenFieldsChecked = assertBoolean(
    input.forbiddenFieldsChecked,
    "TenantCheck.forbiddenFieldsChecked",
  );
  const requireExactRowSet = Object.hasOwn(input, "requireExactRowSet")
    ? assertBoolean(input.requireExactRowSet, "TenantCheck.requireExactRowSet")
    : true;
  const requireForbiddenFields = Object.hasOwn(input, "requireForbiddenFields")
    ? assertBoolean(input.requireForbiddenFields, "TenantCheck.requireForbiddenFields")
    : true;

  const downgradeReasons = [];
  if (requireExactRowSet && !exactRowSetVerified) {
    downgradeReasons.push("EXACT_ROW_SET_NOT_VERIFIED");
  }
  if (requireForbiddenFields && !forbiddenFieldsChecked) {
    downgradeReasons.push("FORBIDDEN_FIELDS_NOT_CHECKED");
  }

  const parsedObs = parseApiObservations(input.observations, "TenantCheck.observations", {
    requireFullRowAndFieldCheck: downgradeReasons.length === 0 && header.checkStatus === "observed",
  });

  return finalizeSingleLayerResult({
    meta: PINNED_TOOL_REVISIONS.TenantCheck,
    header,
    parsedObs,
    downgradeReasons,
    forceDowngradeToIncomplete: downgradeReasons.length > 0,
    extraMeta: {
      exactRowSetVerified,
      forbiddenFieldsChecked,
      requireExactRowSet,
      requireForbiddenFields,
    },
  });
}

function assertSingleLayerAdapterResult(value, expectedLayer, path) {
  if (!isPlainObject(value) || value.kind !== "single-layer") {
    throw new Error(`${path}: must be a normalized single-layer adapter result.`);
  }
  if (value.supportedLayer !== expectedLayer) {
    throw new Error(`${path}: expected supportedLayer "${expectedLayer}".`);
  }
  const toolSpec = PINNED_TOOL_REVISIONS[value.tool];
  if (!toolSpec || toolSpec.supportedLayer !== expectedLayer) {
    throw new Error(`${path}: tool does not match supportedLayer "${expectedLayer}".`);
  }
  assertPinnedRevision(value.tool, value.pinnedRevision, `${path}.pinnedRevision`);
  assertSafeId(value.fixtureId, `${path}.fixtureId`);
  assertSafeId(value.ruleId, `${path}.ruleId`);
  assertSafeId(value.taskLabel, `${path}.taskLabel`);
  assertBoolean(value.synthetic, `${path}.synthetic`);
}

function buildIncompleteCombined({ reason, reasons, database, api }) {
  return sanitizeComparisonReport({
    schemaVersion: ADAPTER_SCHEMA_VERSION,
    kind: "combined",
    tool: "combined",
    pinnedRevision: null,
    synthetic:
      database && api
        ? Boolean(database.synthetic || api.synthetic)
        : Boolean(database?.synthetic ?? api?.synthetic ?? false),
    fixtureId: database?.fixtureId ?? api?.fixtureId ?? null,
    ruleId: database?.ruleId ?? api?.ruleId ?? null,
    taskLabel: database?.taskLabel ?? api?.taskLabel ?? null,
    status: "incomplete",
    complete: false,
    downgraded: false,
    reason,
    reasons,
    detectedLayers: [],
    layers: {
      database: database
        ? database.layers.database
        : { layer: "database", status: "incomplete", reason: "MISSING_DATABASE_LAYER" },
      api: api
        ? api.layers.api
        : { layer: "api", status: "incomplete", reason: "MISSING_API_LAYER" },
    },
    observations: [],
    provenance: {
      database: database ? database.provenance.database : null,
      api: api ? api.provenance.api : null,
    },
  });
}

/**
 * Combines one database-layer adapter result (pgrls or rlsautotest) and one API-layer
 * adapter result (TenantCheck) into a unified paired task verdict with per-layer provenance.
 * Missing layers or mismatched fixtureId/ruleId/taskLabel/synthetic flags fail closed as incomplete.
 */
export function combineLayerAdapters(input) {
  assertExactAllowedKeys(input, new Set(), COMBINE_ALLOWED_KEYS, "combineLayerAdapters");

  const hasDb = input.database !== null && input.database !== undefined;
  const hasApi = input.api !== null && input.api !== undefined;

  if (!hasDb && !hasApi) {
    return buildIncompleteCombined({
      reason: "MISSING_BOTH_LAYERS",
      reasons: ["MISSING_BOTH_LAYERS"],
      database: null,
      api: null,
    });
  }

  const database = hasDb
    ? (assertSingleLayerAdapterResult(input.database, "database", "combineLayerAdapters.database"),
      input.database)
    : null;
  const api = hasApi
    ? (assertSingleLayerAdapterResult(input.api, "api", "combineLayerAdapters.api"), input.api)
    : null;

  if (!database) {
    return buildIncompleteCombined({
      reason: "MISSING_DATABASE_LAYER",
      reasons: ["MISSING_DATABASE_LAYER"],
      database: null,
      api,
    });
  }
  if (!api) {
    return buildIncompleteCombined({
      reason: "MISSING_API_LAYER",
      reasons: ["MISSING_API_LAYER"],
      database,
      api: null,
    });
  }

  const mismatchReasons = [];
  if (database.fixtureId !== api.fixtureId) mismatchReasons.push("FIXTURE_ID_MISMATCH");
  if (database.ruleId !== api.ruleId) mismatchReasons.push("RULE_ID_MISMATCH");
  if (database.taskLabel !== api.taskLabel) mismatchReasons.push("TASK_LABEL_MISMATCH");
  if (database.synthetic !== api.synthetic) mismatchReasons.push("PROVENANCE_SYNTHETIC_MISMATCH");

  if (mismatchReasons.length > 0) {
    return buildIncompleteCombined({
      reason: mismatchReasons[0],
      reasons: mismatchReasons,
      database,
      api,
    });
  }

  const dbStatus = database.layers.database.status;
  const apiStatus = api.layers.api.status;
  const detectedLayers = [];
  if (dbStatus === "fail") detectedLayers.push("database");
  if (apiStatus === "fail") detectedLayers.push("api");

  let status;
  if (dbStatus === "fail" || apiStatus === "fail") {
    status = "fail";
  } else if (dbStatus === "pass" && apiStatus === "pass") {
    status = "pass";
  } else {
    status = "incomplete";
  }

  const complete = database.complete === true && api.complete === true;
  const combinedReasons = [...new Set([...database.reasons, ...api.reasons])];
  const primaryReason = status === "pass" ? null : (combinedReasons[0] ?? null);

  return sanitizeComparisonReport({
    schemaVersion: ADAPTER_SCHEMA_VERSION,
    kind: "combined",
    tool: "combined",
    pinnedRevision: null,
    synthetic: database.synthetic,
    fixtureId: database.fixtureId,
    ruleId: database.ruleId,
    taskLabel: database.taskLabel,
    status,
    complete,
    downgraded: database.downgraded || api.downgraded,
    reason: primaryReason,
    reasons: combinedReasons,
    detectedLayers,
    layers: {
      database: database.layers.database,
      api: api.layers.api,
    },
    observations: [...database.observations, ...api.observations],
    provenance: {
      database: database.provenance.database,
      api: api.provenance.api,
    },
  });
}

/**
 * Converts a normalized single-layer or combined adapter result into a record matching
 * the exact trial schema expected by scripts/access-trials.mjs.
 */
export function toAccessTrialRecord(adapterResult, options) {
  if (!isPlainObject(adapterResult)) {
    throw new Error("adapterResult: must be a normalized adapter result object.");
  }
  if (adapterResult.kind !== "single-layer" && adapterResult.kind !== "combined") {
    throw new Error('adapterResult.kind: must be "single-layer" or "combined".');
  }
  assertExactAllowedKeys(
    options,
    new Set(["arm", "trialLabel"]),
    TRIAL_OPTION_ALLOWED_KEYS,
    "toAccessTrialRecord.options",
  );

  if (typeof options.arm !== "string" || !VALID_ARMS.has(options.arm)) {
    throw new Error('toAccessTrialRecord.options.arm: must be "luregate", "direct", or "combined".');
  }
  const trialLabel = assertSafeId(options.trialLabel, "toAccessTrialRecord.options.trialLabel");
  const taskLabel = assertSafeId(adapterResult.taskLabel, "adapterResult.taskLabel");

  const targetLayer = Object.hasOwn(options, "targetLayer")
    ? options.targetLayer
    : adapterResult.kind === "single-layer"
      ? adapterResult.supportedLayer
      : "both";
  if (typeof targetLayer !== "string" || !VALID_TARGET_LAYERS.has(targetLayer)) {
    throw new Error(
      'toAccessTrialRecord.options.targetLayer: must be "database", "api", or "both".',
    );
  }

  const expectationSeconds = Object.hasOwn(options, "expectationSeconds")
    ? assertNonNegativeNumber(
        options.expectationSeconds,
        "toAccessTrialRecord.options.expectationSeconds",
        { allowNull: true },
      )
    : null;
  const fixtureSeconds = Object.hasOwn(options, "fixtureSeconds")
    ? assertNonNegativeNumber(
        options.fixtureSeconds,
        "toAccessTrialRecord.options.fixtureSeconds",
        { allowNull: true },
      )
    : null;
  const requestedFixVerified = Object.hasOwn(options, "fixVerified")
    ? assertBoolean(options.fixVerified, "toAccessTrialRecord.options.fixVerified")
    : false;
  const requestedFixSeconds = Object.hasOwn(options, "timeToVerifiedFixSeconds")
    ? assertNonNegativeNumber(
        options.timeToVerifiedFixSeconds,
        "toAccessTrialRecord.options.timeToVerifiedFixSeconds",
        { allowNull: true },
      )
    : null;
  const commands = Object.hasOwn(options, "commands")
    ? assertNonNegativeInt(options.commands, "toAccessTrialRecord.options.commands")
    : 0;
  const retries = Object.hasOwn(options, "retries")
    ? assertNonNegativeInt(options.retries, "toAccessTrialRecord.options.retries")
    : 0;

  let status;
  let observedVerdict = null;
  let verifiedAccessLayer = false;
  const staticOnly =
    Array.isArray(adapterResult.reasons) && adapterResult.reasons.includes("STATIC_ONLY_CHECK");

  if (adapterResult.kind === "single-layer") {
    if (targetLayer !== adapterResult.supportedLayer) {
      status = "unsupported";
    } else if (
      adapterResult.complete === true &&
      (adapterResult.status === "pass" || adapterResult.status === "fail")
    ) {
      status = "observed";
      observedVerdict = adapterResult.status;
      verifiedAccessLayer = true;
    } else if (adapterResult.status === "error") {
      status = "error";
    } else {
      status = "incomplete";
    }
  } else {
    if (
      adapterResult.complete === true &&
      (adapterResult.status === "pass" || adapterResult.status === "fail")
    ) {
      status = "observed";
      observedVerdict = adapterResult.status;
      verifiedAccessLayer = true;
    } else {
      status = "incomplete";
    }
  }

  const fixVerified =
    requestedFixVerified &&
    status === "observed" &&
    observedVerdict === "fail" &&
    verifiedAccessLayer &&
    !staticOnly;
  const timeToVerifiedFixSeconds = fixVerified ? requestedFixSeconds : null;
  if (fixVerified && timeToVerifiedFixSeconds === null) {
    throw new Error(
      "toAccessTrialRecord.options.timeToVerifiedFixSeconds: required when fixVerified is true.",
    );
  }

  return sanitizeComparisonReport({
    trialLabel,
    taskLabel,
    arm: options.arm,
    status,
    observedVerdict,
    verifiedAccessLayer,
    staticOnly,
    expectationSeconds,
    fixtureSeconds,
    fixVerified,
    timeToVerifiedFixSeconds,
    commands,
    retries,
  });
}
