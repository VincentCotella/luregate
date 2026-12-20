import { isSensitiveFieldName, redactSecretText } from "./config-redact.js";

/**
 * Versioned AccessRule contract (Milestone A): pure types, strict fail-closed validation,
 * and a side-effect-free preview builder from local declarative schema and route metadata.
 *
 * This module never touches the filesystem, executes code, reads environment variables,
 * performs network calls, or runs database/API verdict checks.
 */

export const ACCESS_RULE_SCHEMA_VERSION = "0.1.0" as const;
export type AccessRuleSchemaVersion = typeof ACCESS_RULE_SCHEMA_VERSION;

export const ACCESS_RULE_OPERATION = "read" as const;
export type AccessRuleOperation = typeof ACCESS_RULE_OPERATION;

export const ACCESS_RULE_HTTP_METHODS = Object.freeze(["GET"] as const);
export type AccessRuleHttpMethod = (typeof ACCESS_RULE_HTTP_METHODS)[number];

export const ACCESS_RULE_STATUSES = Object.freeze(["draft", "approved"] as const);
export type AccessRuleStatus = (typeof ACCESS_RULE_STATUSES)[number];

export const ACCESS_RULE_IDENTITY_KINDS = Object.freeze(["authenticated", "anonymous"] as const);
export type AccessRuleIdentityKind = (typeof ACCESS_RULE_IDENTITY_KINDS)[number];

export const ACCESS_RULE_SOURCE_KINDS = Object.freeze([
  "human-authored",
  "preview-from-local-metadata",
] as const);
export type AccessRuleSourceKind = (typeof ACCESS_RULE_SOURCE_KINDS)[number];

export const ACCESS_RULE_ALLOWED_API_STATUSES = Object.freeze([200, 401, 403, 404] as const);
export type AccessRuleAllowedApiStatus = (typeof ACCESS_RULE_ALLOWED_API_STATUSES)[number];

const DENY_API_STATUSES = new Set<number>([401, 403, 404]);

export const ACCESS_RULE_CONFIRMATION_SECTIONS = Object.freeze([
  "resource",
  "owner",
  "identities",
  "expectedRows",
  "statuses",
  "protectedFields",
] as const);
export type AccessRuleConfirmationSection = (typeof ACCESS_RULE_CONFIRMATION_SECTIONS)[number];

export interface AccessRuleResource {
  name: string;
  schema: string;
  table: string;
  idColumn: string;
  ownerColumn: string;
}

export interface DraftAccessRuleResource {
  name: string | null;
  schema: string | null;
  table: string | null;
  idColumn: string | null;
  ownerColumn: string | null;
}

export interface AccessRuleApiRoute {
  method: AccessRuleHttpMethod;
  path: string;
  collectionKey: string;
  allowedFields: string[];
  protectedFields: string[];
}

export interface DraftAccessRuleApiRoute {
  method: AccessRuleHttpMethod | null;
  path: string | null;
  collectionKey: string | null;
  allowedFields: string[];
  protectedFields: string[];
}

export interface AccessRuleIdentity {
  id: string;
  kind: AccessRuleIdentityKind;
  dbRole: string;
  userId?: string;
}

export interface AccessRuleSyntheticRecord {
  id: string;
  ownerIdentityId: string;
}

export interface AccessRuleDatabaseExpectation {
  expectedRowIds: string[];
}

export interface AccessRuleApiExpectation {
  expectedStatus: AccessRuleAllowedApiStatus;
  expectedRowIds: string[];
}

export interface AccessRuleExpectation {
  identityId: string;
  database: AccessRuleDatabaseExpectation;
  api: AccessRuleApiExpectation;
}

export interface AccessRuleSource {
  kind: AccessRuleSourceKind;
  schemaFiles?: string[];
  routeFiles?: string[];
  derivedFromPolicyOrResponse: false;
}

export interface AccessRuleApproval {
  status: "approved";
  confirmedBy: string;
  confirmedAt: string;
  confirmationSource: "explicit-human";
  confirmedSections: AccessRuleConfirmationSection[];
}

export interface DraftAccessRule {
  schemaVersion: AccessRuleSchemaVersion;
  ruleId: string;
  status: "draft";
  operation: AccessRuleOperation;
  resource: DraftAccessRuleResource;
  api: DraftAccessRuleApiRoute;
  identities: AccessRuleIdentity[];
  records: AccessRuleSyntheticRecord[];
  expectations: AccessRuleExpectation[];
  source: AccessRuleSource;
  approval: null;
  pendingConfirmations: AccessRuleConfirmationSection[];
}

export interface ApprovedAccessRule {
  schemaVersion: AccessRuleSchemaVersion;
  ruleId: string;
  status: "approved";
  operation: AccessRuleOperation;
  resource: AccessRuleResource;
  api: AccessRuleApiRoute;
  identities: AccessRuleIdentity[];
  records: AccessRuleSyntheticRecord[];
  expectations: AccessRuleExpectation[];
  source: AccessRuleSource;
  approval: AccessRuleApproval;
  pendingConfirmations: [];
}

export type AccessRule = DraftAccessRule | ApprovedAccessRule;

export type AccessRuleValidationIssueCode =
  | "ACCESS-RULE-TYPE"
  | "ACCESS-RULE-UNKNOWN-KEY"
  | "ACCESS-RULE-SECRET-FORBIDDEN"
  | "ACCESS-RULE-VERSION"
  | "ACCESS-RULE-MISSING-FIELD"
  | "ACCESS-RULE-INVALID-FIELD"
  | "ACCESS-RULE-WRITE-NOT-ALLOWED"
  | "ACCESS-RULE-AMBIGUOUS"
  | "ACCESS-RULE-CONTRADICTION"
  | "ACCESS-RULE-UNKNOWN-IDENTITY"
  | "ACCESS-RULE-UNKNOWN-RECORD"
  | "ACCESS-RULE-DERIVED-EXPECTATION-FORBIDDEN"
  | "ACCESS-RULE-AUTO-APPROVAL-FORBIDDEN"
  | "ACCESS-RULE-APPROVAL-INCOMPLETE"
  | "ACCESS-RULE-MISSING-OWNER-CONTROL"
  | "ACCESS-RULE-NOT-APPROVED";

export interface AccessRuleValidationIssue {
  code: AccessRuleValidationIssueCode;
  path: string;
  message: string;
}

export interface AccessRuleValidationResult<T extends AccessRule = AccessRule> {
  valid: boolean;
  rule?: T;
  issues: AccessRuleValidationIssue[];
}

export interface LocalTablePolicyMetadata {
  name: string;
  command: "SELECT" | "ALL" | "INSERT" | "UPDATE" | "DELETE";
  roles: string[];
  usingExpr?: string;
}

export interface LocalTableSchemaMetadata {
  schema?: string;
  table: string;
  columns: string[];
  primaryKeyColumn?: string;
  ownerColumnCandidate?: string;
  rlsEnabled?: boolean;
  policies?: LocalTablePolicyMetadata[];
  sourceFile?: string;
}

export interface LocalRouteMetadata {
  method: string;
  path: string;
  collectionKey?: string;
  responseFields?: string[];
  observedStatuses?: number[];
  sourceFile?: string;
}

export interface AccessRulePreviewInput {
  ruleId?: string;
  schema?: LocalTableSchemaMetadata;
  route?: LocalRouteMetadata;
}

export interface AccessRulePolicySignal {
  policyName: string;
  command: LocalTablePolicyMetadata["command"];
  roles: string[];
  permissiveRisk: "always-true" | "anon-or-public" | "missing-using" | "none";
  binding: false;
  autoApproved: false;
  note: string;
}

export interface AccessRuleRouteSignal {
  method: string;
  path: string;
  observedStatuses: number[];
  binding: false;
  autoApproved: false;
  note: string;
}

export interface AccessRuleConfirmationItem {
  section: AccessRuleConfirmationSection;
  required: true;
  confirmed: false;
  prompt: string;
  candidates: string[];
}

export interface AccessRulePreviewGuarantees {
  pure: true;
  codeExecuted: false;
  filesWritten: false;
  autoApproved: false;
  derivedFromPolicyOrResponse: false;
}

export interface AccessRulePreviewResult {
  rule: DraftAccessRule;
  missingInputs: string[];
  warnings: string[];
  confirmationChecklist: AccessRuleConfirmationItem[];
  policySignals: AccessRulePolicySignal[];
  routeSignals: AccessRuleRouteSignal[];
  guarantees: AccessRulePreviewGuarantees;
}

const PREVIEW_GUARANTEES: AccessRulePreviewGuarantees = Object.freeze({
  pure: true,
  codeExecuted: false,
  filesWritten: false,
  autoApproved: false,
  derivedFromPolicyOrResponse: false,
});

const RULE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,127}$/i;
const IDENTITY_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const SQL_IDENT_RE = /^[a-z_][a-z0-9_]*$/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FIELD_NAME_RE = /^[a-z_][a-z0-9_-]*$/i;
const RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-](\d{2}):(\d{2}))$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

const FORBIDDEN_FIELD_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const WRITE_OPERATIONS = new Set(["write", "create", "insert", "update", "delete", "mutate", "all"]);
const WRITE_HTTP_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const COMMON_OWNER_COLUMNS = new Set(["user_id", "owner_id"]);

const TOP_LEVEL_KEYS = new Set([
  "schemaVersion",
  "ruleId",
  "status",
  "operation",
  "resource",
  "api",
  "identities",
  "records",
  "expectations",
  "source",
  "approval",
  "pendingConfirmations",
]);

const RESOURCE_KEYS = new Set(["name", "schema", "table", "idColumn", "ownerColumn"]);
const API_KEYS = new Set(["method", "path", "collectionKey", "allowedFields", "protectedFields"]);
const IDENTITY_KEYS = new Set(["id", "kind", "dbRole", "userId"]);
const RECORD_KEYS = new Set(["id", "ownerIdentityId"]);
const EXPECTATION_KEYS = new Set(["identityId", "database", "api"]);
const DB_EXPECTATION_KEYS = new Set(["expectedRowIds"]);
const API_EXPECTATION_KEYS = new Set(["expectedStatus", "expectedRowIds"]);
const SOURCE_KEYS = new Set(["kind", "schemaFiles", "routeFiles", "derivedFromPolicyOrResponse"]);
const APPROVAL_KEYS = new Set([
  "status",
  "confirmedBy",
  "confirmedAt",
  "confirmationSource",
  "confirmedSections",
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function safeMessage(message: string): string {
  return redactSecretText(message);
}

function pushIssue(
  issues: AccessRuleValidationIssue[],
  code: AccessRuleValidationIssueCode,
  path: string,
  message: string,
): void {
  issues.push({ code, path, message: safeMessage(message) });
}

function checkAllowedKeys(
  obj: Record<string, unknown>,
  allowed: Set<string>,
  basePath: string,
  issues: AccessRuleValidationIssue[],
): void {
  for (const key of Object.keys(obj)) {
    if (allowed.has(key)) continue;
    const keyPath = basePath ? `${basePath}.${key}` : key;
    if (isSensitiveFieldName(key)) {
      pushIssue(
        issues,
        "ACCESS-RULE-SECRET-FORBIDDEN",
        keyPath,
        `Sensitive field "${key}" is not allowed inside an access rule.`,
      );
    } else {
      pushIssue(
        issues,
        "ACCESS-RULE-UNKNOWN-KEY",
        keyPath,
        `Unknown property "${key}" is not allowed in AccessRule ${ACCESS_RULE_SCHEMA_VERSION}.`,
      );
    }
  }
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

function isValidSqlIdentifier(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 128 && SQL_IDENT_RE.test(value);
}

function isValidApiPath(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 256) return false;
  if (!value.startsWith("/")) return false;
  if (CONTROL_CHAR_RE.test(value) || /\s/.test(value)) return false;
  if (value.includes("://") || value.includes("?") || value.includes("#")) return false;
  if (value.includes("\\") || value.split("/").includes("..")) return false;
  return true;
}

function isValidRelativePath(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 512) return false;
  if (CONTROL_CHAR_RE.test(value)) return false;
  if (value.startsWith("/") || value.startsWith("\\") || /^[a-zA-Z]:/.test(value)) return false;
  if (value.includes("://") || value.includes("\\")) return false;
  const segments = value.split("/");
  return segments.every((segment) => segment.length > 0 && segment !== "..");
}

function isValidUuid(value: unknown): value is string {
  return typeof value === "string" && UUID_RE.test(value);
}

function isValidRfc3339Timestamp(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const match = RFC3339_RE.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const tz = match[7];
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > 31) return false;
  if (hour > 23 || minute > 59 || second > 59) return false;
  if (tz !== "Z") {
    const offHour = Number(match[8]);
    const offMinute = Number(match[9]);
    if (offHour > 23 || offMinute > 59) return false;
  }
  const probe = new Date(Date.UTC(year, month - 1, day));
  return (
    probe.getUTCFullYear() === year &&
    probe.getUTCMonth() === month - 1 &&
    probe.getUTCDate() === day
  );
}

function isAlwaysTruePolicyExpr(expr: string | undefined): boolean {
  if (!expr) return false;
  const compact = expr.replace(/\s+/g, " ").trim().toLowerCase();
  return (
    compact === "true" ||
    compact === "(true)" ||
    compact === "1 = 1" ||
    compact === "1=1"
  );
}

function isValidConfirmationSection(value: unknown): value is AccessRuleConfirmationSection {
  return (
    typeof value === "string" &&
    (ACCESS_RULE_CONFIRMATION_SECTIONS as readonly string[]).includes(value)
  );
}

function setsEqual(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  const setB = new Set(b);
  return a.every((item) => setB.has(item));
}

function validateStringList(
  value: unknown,
  path: string,
  issues: AccessRuleValidationIssue[],
  itemValidator: (entry: unknown) => entry is string,
  itemLabel: string,
  options?: { allowEmpty?: boolean; caseInsensitiveUnique?: boolean },
): string[] {
  if (!Array.isArray(value)) {
    pushIssue(issues, "ACCESS-RULE-TYPE", path, `${path} must be an array.`);
    return [];
  }
  if (!options?.allowEmpty && value.length === 0) {
    pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", path, `${path} must not be empty.`);
    return [];
  }
  const seen = new Set<string>();
  const validEntries: string[] = [];
  for (let i = 0; i < value.length; i++) {
    const entry = value[i];
    const itemPath = `${path}[${i}]`;
    if (!itemValidator(entry)) {
      pushIssue(issues, "ACCESS-RULE-INVALID-FIELD", itemPath, `Invalid ${itemLabel} at ${itemPath}.`);
      continue;
    }
    const key = options?.caseInsensitiveUnique ? entry.toLowerCase() : entry;
    if (seen.has(key)) {
      pushIssue(issues, "ACCESS-RULE-AMBIGUOUS", itemPath, `Duplicate ${itemLabel} "${entry}" in ${path}.`);
      continue;
    }
    seen.add(key);
    validEntries.push(entry);
  }
  return validEntries;
}

/**
 * Type guard narrowing a validated AccessRule to an explicitly human-approved rule.
 */
export function isApprovedAccessRule(rule: AccessRule): rule is ApprovedAccessRule {
  return rule.status === "approved" && rule.approval !== null && rule.pendingConfirmations.length === 0;
}

/**
 * Pure strict validator for draft and approved AccessRule objects (version 0.1.0).
 * Rejects unknown keys, embedded secrets, implicit writes, auto-approvals, policy- or
 * response-derived expectations, missing required fields, ambiguous duplicates and
 * contradictions across resource, API, identities, records and expectations.
 */
export function validateAccessRule(input: unknown): AccessRuleValidationResult<AccessRule> {
  const issues: AccessRuleValidationIssue[] = [];

  if (!isPlainRecord(input)) {
    pushIssue(issues, "ACCESS-RULE-TYPE", "", "AccessRule must be a plain JSON object.");
    return { valid: false, issues };
  }

  checkAllowedKeys(input, TOP_LEVEL_KEYS, "", issues);

  // schemaVersion
  if (input.schemaVersion !== ACCESS_RULE_SCHEMA_VERSION) {
    pushIssue(
      issues,
      "ACCESS-RULE-VERSION",
      "schemaVersion",
      `Expected schemaVersion "${ACCESS_RULE_SCHEMA_VERSION}".`,
    );
  }

  // ruleId
  let ruleId = "";
  if (typeof input.ruleId !== "string" || input.ruleId.trim().length === 0) {
    pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", "ruleId", "ruleId is required.");
  } else if (!RULE_ID_RE.test(input.ruleId)) {
    pushIssue(
      issues,
      "ACCESS-RULE-INVALID-FIELD",
      "ruleId",
      `ruleId "${input.ruleId}" must match ${RULE_ID_RE.source}.`,
    );
  } else {
    ruleId = input.ruleId;
  }

  // status
  let status: AccessRuleStatus | undefined;
  if (input.status === "draft" || input.status === "approved") {
    status = input.status;
  } else if (input.status === undefined) {
    pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", "status", 'status must be "draft" or "approved".');
  } else {
    pushIssue(issues, "ACCESS-RULE-INVALID-FIELD", "status", 'status must be "draft" or "approved".');
  }

  // operation (read-only in 0.1.0)
  if (input.operation === undefined) {
    pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", "operation", 'operation must be "read".');
  } else if (typeof input.operation !== "string") {
    pushIssue(issues, "ACCESS-RULE-TYPE", "operation", 'operation must be the string "read".');
  } else if (WRITE_OPERATIONS.has(input.operation.toLowerCase())) {
    pushIssue(
      issues,
      "ACCESS-RULE-WRITE-NOT-ALLOWED",
      "operation",
      `Operation "${input.operation}" is not allowed in AccessRule ${ACCESS_RULE_SCHEMA_VERSION}; only "read" is supported.`,
    );
  } else if (input.operation !== ACCESS_RULE_OPERATION) {
    pushIssue(issues, "ACCESS-RULE-INVALID-FIELD", "operation", 'operation must be "read".');
  }

  // resource
  const draftResource: DraftAccessRuleResource = {
    name: null,
    schema: null,
    table: null,
    idColumn: null,
    ownerColumn: null,
  };
  if (!isPlainRecord(input.resource)) {
    pushIssue(issues, "ACCESS-RULE-TYPE", "resource", "resource must be an object.");
  } else {
    checkAllowedKeys(input.resource, RESOURCE_KEYS, "resource", issues);

    const checkResString = (
      key: keyof DraftAccessRuleResource,
      validator: (v: unknown) => v is string,
      label: string,
    ): void => {
      const val = input.resource && (input.resource as Record<string, unknown>)[key];
      if (val === null) {
        if (status === "approved") {
          pushIssue(
            issues,
            "ACCESS-RULE-MISSING-FIELD",
            `resource.${key}`,
            `resource.${key} is required for an approved rule.`,
          );
        }
        return;
      }
      if (val === undefined) {
        pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", `resource.${key}`, `resource.${key} is required.`);
        return;
      }
      if (!validator(val)) {
        pushIssue(
          issues,
          "ACCESS-RULE-INVALID-FIELD",
          `resource.${key}`,
          `Invalid ${label} at resource.${key}.`,
        );
        return;
      }
      draftResource[key] = val;
    };

    checkResString("name", isValidFieldName, "resource name");
    checkResString("schema", isValidSqlIdentifier, "SQL schema identifier");
    checkResString("table", isValidSqlIdentifier, "SQL table identifier");
    checkResString("idColumn", isValidSqlIdentifier, "SQL column identifier");
    checkResString("ownerColumn", isValidSqlIdentifier, "SQL column identifier");

    if (
      draftResource.idColumn !== null &&
      draftResource.ownerColumn !== null &&
      draftResource.idColumn.toLowerCase() === draftResource.ownerColumn.toLowerCase()
    ) {
      pushIssue(
        issues,
        "ACCESS-RULE-CONTRADICTION",
        "resource.ownerColumn",
        "resource.ownerColumn must differ from resource.idColumn.",
      );
    }
  }

  // api
  const draftApi: DraftAccessRuleApiRoute = {
    method: null,
    path: null,
    collectionKey: null,
    allowedFields: [],
    protectedFields: [],
  };
  if (!isPlainRecord(input.api)) {
    pushIssue(issues, "ACCESS-RULE-TYPE", "api", "api must be an object.");
  } else {
    checkAllowedKeys(input.api, API_KEYS, "api", issues);

    // api.method
    const methodVal = input.api.method;
    if (methodVal === null) {
      if (status === "approved") {
        pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", "api.method", 'api.method must be "GET" for an approved rule.');
      }
    } else if (methodVal === undefined) {
      pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", "api.method", "api.method is required.");
    } else if (typeof methodVal !== "string") {
      pushIssue(issues, "ACCESS-RULE-TYPE", "api.method", 'api.method must be "GET".');
    } else if (WRITE_HTTP_METHODS.has(methodVal.toUpperCase())) {
      pushIssue(
        issues,
        "ACCESS-RULE-WRITE-NOT-ALLOWED",
        "api.method",
        `HTTP method "${methodVal}" is not allowed in AccessRule ${ACCESS_RULE_SCHEMA_VERSION}; only "GET" is supported.`,
      );
    } else if (methodVal !== "GET") {
      pushIssue(issues, "ACCESS-RULE-INVALID-FIELD", "api.method", 'api.method must be "GET".');
    } else {
      draftApi.method = "GET";
    }

    // api.path
    const pathVal = input.api.path;
    if (pathVal === null) {
      if (status === "approved") {
        pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", "api.path", "api.path is required for an approved rule.");
      }
    } else if (pathVal === undefined) {
      pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", "api.path", "api.path is required.");
    } else if (!isValidApiPath(pathVal)) {
      pushIssue(
        issues,
        "ACCESS-RULE-INVALID-FIELD",
        "api.path",
        "api.path must be a relative route starting with / without query string, fragment, host, or traversal.",
      );
    } else {
      draftApi.path = pathVal;
    }

    // api.collectionKey
    const collectionKeyVal = input.api.collectionKey;
    if (collectionKeyVal === null) {
      if (status === "approved") {
        pushIssue(
          issues,
          "ACCESS-RULE-MISSING-FIELD",
          "api.collectionKey",
          "api.collectionKey is required for an approved rule.",
        );
      }
    } else if (collectionKeyVal === undefined) {
      pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", "api.collectionKey", "api.collectionKey is required.");
    } else if (!isValidFieldName(collectionKeyVal)) {
      pushIssue(
        issues,
        "ACCESS-RULE-INVALID-FIELD",
        "api.collectionKey",
        "Invalid JSON property name for api.collectionKey.",
      );
    } else {
      draftApi.collectionKey = collectionKeyVal;
    }

    // api.allowedFields & api.protectedFields
    draftApi.allowedFields = validateStringList(
      input.api.allowedFields,
      "api.allowedFields",
      issues,
      isValidFieldName,
      "field name",
      { allowEmpty: status !== "approved" },
    );
    draftApi.protectedFields = validateStringList(
      input.api.protectedFields,
      "api.protectedFields",
      issues,
      isValidFieldName,
      "field name",
      { allowEmpty: true },
    );

    const allowedSet = new Set(draftApi.allowedFields);
    for (const field of draftApi.protectedFields) {
      if (allowedSet.has(field)) {
        pushIssue(
          issues,
          "ACCESS-RULE-CONTRADICTION",
          "api.protectedFields",
          `Field "${field}" cannot appear in both api.allowedFields and api.protectedFields.`,
        );
      }
    }
  }

  // identities
  const identities: AccessRuleIdentity[] = [];
  const identityById = new Map<string, AccessRuleIdentity>();
  const userIdOwners = new Map<string, string>();
  if (!Array.isArray(input.identities)) {
    pushIssue(issues, "ACCESS-RULE-TYPE", "identities", "identities must be an array.");
  } else {
    if (status === "approved" && input.identities.length === 0) {
      pushIssue(
        issues,
        "ACCESS-RULE-MISSING-FIELD",
        "identities",
        "An approved rule must declare at least one identity.",
      );
    }
    for (let i = 0; i < input.identities.length; i++) {
      const raw = input.identities[i];
      const base = `identities[${i}]`;
      if (!isPlainRecord(raw)) {
        pushIssue(issues, "ACCESS-RULE-TYPE", base, `${base} must be an object.`);
        continue;
      }
      checkAllowedKeys(raw, IDENTITY_KEYS, base, issues);

      const id = raw.id;
      const kind = raw.kind;
      const dbRole = raw.dbRole;
      const userId = raw.userId;

      if (typeof id !== "string" || !IDENTITY_ID_RE.test(id)) {
        pushIssue(issues, "ACCESS-RULE-INVALID-FIELD", `${base}.id`, `Invalid identity id at ${base}.id.`);
        continue;
      }
      if (identityById.has(id)) {
        pushIssue(
          issues,
          "ACCESS-RULE-AMBIGUOUS",
          `${base}.id`,
          `Duplicate identity id "${id}".`,
        );
        continue;
      }

      if (kind !== "authenticated" && kind !== "anonymous") {
        pushIssue(
          issues,
          "ACCESS-RULE-INVALID-FIELD",
          `${base}.kind`,
          `${base}.kind must be "authenticated" or "anonymous".`,
        );
        continue;
      }

      if (!isValidSqlIdentifier(dbRole)) {
        pushIssue(
          issues,
          "ACCESS-RULE-INVALID-FIELD",
          `${base}.dbRole`,
          `Invalid SQL role identifier at ${base}.dbRole.`,
        );
        continue;
      }

      if (kind === "authenticated") {
        if (!isValidUuid(userId)) {
          pushIssue(
            issues,
            "ACCESS-RULE-MISSING-FIELD",
            `${base}.userId`,
            `Authenticated identity "${id}" requires a valid UUID userId.`,
          );
          continue;
        }
        const normalizedUserId = userId.toLowerCase();
        const existingOwner = userIdOwners.get(normalizedUserId);
        if (existingOwner) {
          pushIssue(
            issues,
            "ACCESS-RULE-AMBIGUOUS",
            `${base}.userId`,
            `userId "${userId}" is assigned to both "${existingOwner}" and "${id}".`,
          );
          continue;
        }
        userIdOwners.set(normalizedUserId, id);
        const identity: AccessRuleIdentity = { id, kind, dbRole, userId };
        identities.push(identity);
        identityById.set(id, identity);
      } else {
        if (userId !== undefined) {
          pushIssue(
            issues,
            "ACCESS-RULE-CONTRADICTION",
            `${base}.userId`,
            `Anonymous identity "${id}" must not define a userId.`,
          );
          continue;
        }
        const identity: AccessRuleIdentity = { id, kind, dbRole };
        identities.push(identity);
        identityById.set(id, identity);
      }
    }

    if (
      status === "approved" &&
      identities.length > 0 &&
      !identities.some((entry) => entry.kind === "authenticated")
    ) {
      pushIssue(
        issues,
        "ACCESS-RULE-MISSING-OWNER-CONTROL",
        "identities",
        "An approved rule must include at least one authenticated identity for the owner read control.",
      );
    }
  }

  // records
  const records: AccessRuleSyntheticRecord[] = [];
  const recordOwnerByNormalizedId = new Map<string, string>();
  if (!Array.isArray(input.records)) {
    pushIssue(issues, "ACCESS-RULE-TYPE", "records", "records must be an array.");
  } else {
    if (status === "approved" && input.records.length === 0) {
      pushIssue(
        issues,
        "ACCESS-RULE-MISSING-FIELD",
        "records",
        "An approved rule must declare at least one synthetic record.",
      );
    }
    for (let i = 0; i < input.records.length; i++) {
      const raw = input.records[i];
      const base = `records[${i}]`;
      if (!isPlainRecord(raw)) {
        pushIssue(issues, "ACCESS-RULE-TYPE", base, `${base} must be an object.`);
        continue;
      }
      checkAllowedKeys(raw, RECORD_KEYS, base, issues);

      const id = raw.id;
      const ownerIdentityId = raw.ownerIdentityId;

      if (!isValidUuid(id)) {
        pushIssue(issues, "ACCESS-RULE-INVALID-FIELD", `${base}.id`, `Record id at ${base}.id must be a valid UUID.`);
        continue;
      }
      const normalizedId = id.toLowerCase();
      if (recordOwnerByNormalizedId.has(normalizedId)) {
        pushIssue(issues, "ACCESS-RULE-AMBIGUOUS", `${base}.id`, `Duplicate synthetic record id "${id}".`);
        continue;
      }

      if (typeof ownerIdentityId !== "string" || ownerIdentityId.length === 0) {
        pushIssue(
          issues,
          "ACCESS-RULE-MISSING-FIELD",
          `${base}.ownerIdentityId`,
          `${base}.ownerIdentityId is required.`,
        );
        continue;
      }
      const ownerIdentity = identityById.get(ownerIdentityId);
      if (!ownerIdentity) {
        pushIssue(
          issues,
          "ACCESS-RULE-UNKNOWN-IDENTITY",
          `${base}.ownerIdentityId`,
          `Record "${id}" references unknown ownerIdentityId "${ownerIdentityId}".`,
        );
        continue;
      }
      if (ownerIdentity.kind !== "authenticated") {
        pushIssue(
          issues,
          "ACCESS-RULE-CONTRADICTION",
          `${base}.ownerIdentityId`,
          `Record "${id}" cannot be owned by anonymous identity "${ownerIdentityId}".`,
        );
        continue;
      }

      recordOwnerByNormalizedId.set(normalizedId, ownerIdentityId);
      records.push({ id, ownerIdentityId });
    }
  }

  // expectations
  const expectations: AccessRuleExpectation[] = [];
  const seenExpectationIdentities = new Set<string>();
  let hasOwnerPositiveControl = false;
  if (!Array.isArray(input.expectations)) {
    pushIssue(issues, "ACCESS-RULE-TYPE", "expectations", "expectations must be an array.");
  } else {
    if (status === "approved" && input.expectations.length === 0) {
      pushIssue(
        issues,
        "ACCESS-RULE-MISSING-FIELD",
        "expectations",
        "An approved rule must declare explicit expectations for every identity.",
      );
    }

    for (let i = 0; i < input.expectations.length; i++) {
      const raw = input.expectations[i];
      const base = `expectations[${i}]`;
      if (!isPlainRecord(raw)) {
        pushIssue(issues, "ACCESS-RULE-TYPE", base, `${base} must be an object.`);
        continue;
      }
      checkAllowedKeys(raw, EXPECTATION_KEYS, base, issues);

      const identityId = raw.identityId;
      if (typeof identityId !== "string" || identityId.length === 0) {
        pushIssue(issues, "ACCESS-RULE-MISSING-FIELD", `${base}.identityId`, `${base}.identityId is required.`);
        continue;
      }
      const identity = identityById.get(identityId);
      if (!identity) {
        pushIssue(
          issues,
          "ACCESS-RULE-UNKNOWN-IDENTITY",
          `${base}.identityId`,
          `Expectation references unknown identityId "${identityId}".`,
        );
        continue;
      }
      if (seenExpectationIdentities.has(identityId)) {
        pushIssue(
          issues,
          "ACCESS-RULE-AMBIGUOUS",
          `${base}.identityId`,
          `Duplicate expectation for identity "${identityId}".`,
        );
        continue;
      }
      seenExpectationIdentities.add(identityId);

      // database expectation
      let dbRowIds: string[] = [];
      let dbValid = false;
      if (!isPlainRecord(raw.database)) {
        pushIssue(issues, "ACCESS-RULE-TYPE", `${base}.database`, `${base}.database must be an object.`);
      } else {
        checkAllowedKeys(raw.database, DB_EXPECTATION_KEYS, `${base}.database`, issues);
        const beforeDbIssues = issues.length;
        dbRowIds = validateStringList(
          raw.database.expectedRowIds,
          `${base}.database.expectedRowIds`,
          issues,
          isValidUuid,
          "UUID",
          { allowEmpty: true, caseInsensitiveUnique: true },
        );
        for (const rowId of dbRowIds) {
          if (!recordOwnerByNormalizedId.has(rowId.toLowerCase())) {
            pushIssue(
              issues,
              "ACCESS-RULE-UNKNOWN-RECORD",
              `${base}.database.expectedRowIds`,
              `Expected DB row "${rowId}" does not match any declared record in records.`,
            );
          }
        }
        dbValid = issues.length === beforeDbIssues;
      }

      // api expectation
      let apiStatus: AccessRuleAllowedApiStatus | undefined;
      let apiRowIds: string[] = [];
      let apiValid = false;
      if (!isPlainRecord(raw.api)) {
        pushIssue(issues, "ACCESS-RULE-TYPE", `${base}.api`, `${base}.api must be an object.`);
      } else {
        checkAllowedKeys(raw.api, API_EXPECTATION_KEYS, `${base}.api`, issues);
        const beforeApiIssues = issues.length;
        const rawStatus = raw.api.expectedStatus;
        if (
          typeof rawStatus !== "number" ||
          !Number.isInteger(rawStatus) ||
          !(ACCESS_RULE_ALLOWED_API_STATUSES as readonly number[]).includes(rawStatus)
        ) {
          pushIssue(
            issues,
            "ACCESS-RULE-INVALID-FIELD",
            `${base}.api.expectedStatus`,
            `${base}.api.expectedStatus must be one of ${ACCESS_RULE_ALLOWED_API_STATUSES.join(", ")}.`,
          );
        } else {
          apiStatus = rawStatus as AccessRuleAllowedApiStatus;
        }
        apiRowIds = validateStringList(
          raw.api.expectedRowIds,
          `${base}.api.expectedRowIds`,
          issues,
          isValidUuid,
          "UUID",
          { allowEmpty: true, caseInsensitiveUnique: true },
        );
        for (const rowId of apiRowIds) {
          if (!recordOwnerByNormalizedId.has(rowId.toLowerCase())) {
            pushIssue(
              issues,
              "ACCESS-RULE-UNKNOWN-RECORD",
              `${base}.api.expectedRowIds`,
              `Expected API row "${rowId}" does not match any declared record in records.`,
            );
          }
        }
        apiValid = issues.length === beforeApiIssues;
      }

      if (apiStatus !== undefined && dbValid && apiValid) {
        const normalizedDb = dbRowIds.map((r) => r.toLowerCase());
        const normalizedApi = apiRowIds.map((r) => r.toLowerCase());
        if (DENY_API_STATUSES.has(apiStatus)) {
          if (apiRowIds.length > 0) {
            pushIssue(
              issues,
              "ACCESS-RULE-CONTRADICTION",
              `${base}.api.expectedRowIds`,
              `Identity "${identityId}" expects deny status ${apiStatus} but lists non-empty api.expectedRowIds.`,
            );
          }
          if (dbRowIds.length > 0) {
            pushIssue(
              issues,
              "ACCESS-RULE-CONTRADICTION",
              `${base}.database.expectedRowIds`,
              `Identity "${identityId}" expects API deny status ${apiStatus} while expecting non-empty database.expectedRowIds.`,
            );
          }
        } else if (!setsEqual(normalizedDb, normalizedApi)) {
          pushIssue(
            issues,
            "ACCESS-RULE-CONTRADICTION",
            `${base}.api.expectedRowIds`,
            `Identity "${identityId}" has mismatched database.expectedRowIds and api.expectedRowIds for HTTP ${apiStatus}.`,
          );
        } else if (
          identity.kind === "authenticated" &&
          normalizedDb.some((rowId) => recordOwnerByNormalizedId.get(rowId) === identityId)
        ) {
          hasOwnerPositiveControl = true;
        }
      }

      if (apiStatus !== undefined) {
        expectations.push({
          identityId,
          database: { expectedRowIds: dbRowIds },
          api: { expectedStatus: apiStatus, expectedRowIds: apiRowIds },
        });
      }
    }

    if (status === "approved") {
      for (const identity of identities) {
        if (!seenExpectationIdentities.has(identity.id)) {
          pushIssue(
            issues,
            "ACCESS-RULE-MISSING-FIELD",
            "expectations",
            `Approved rule is missing explicit expectation for identity "${identity.id}".`,
          );
        }
      }
      if (identities.length > 0 && records.length > 0 && expectations.length > 0 && !hasOwnerPositiveControl) {
        pushIssue(
          issues,
          "ACCESS-RULE-MISSING-OWNER-CONTROL",
          "expectations",
          "Approved rule must include at least one authenticated owner with HTTP 200 and their own record expected in both database and API layers.",
        );
      }
    }
  }

  // source
  let source: AccessRuleSource = {
    kind: "human-authored",
    derivedFromPolicyOrResponse: false,
  };
  if (!isPlainRecord(input.source)) {
    pushIssue(issues, "ACCESS-RULE-TYPE", "source", "source must be an object.");
  } else {
    checkAllowedKeys(input.source, SOURCE_KEYS, "source", issues);
    if (
      typeof input.source.kind !== "string" ||
      !(ACCESS_RULE_SOURCE_KINDS as readonly string[]).includes(input.source.kind)
    ) {
      pushIssue(
        issues,
        "ACCESS-RULE-INVALID-FIELD",
        "source.kind",
        `source.kind must be one of ${ACCESS_RULE_SOURCE_KINDS.join(", ")}.`,
      );
    } else {
      source.kind = input.source.kind as AccessRuleSourceKind;
    }

    if (input.source.derivedFromPolicyOrResponse !== false) {
      pushIssue(
        issues,
        "ACCESS-RULE-DERIVED-EXPECTATION-FORBIDDEN",
        "source.derivedFromPolicyOrResponse",
        "source.derivedFromPolicyOrResponse must be false; existing policies and current responses cannot define expected access.",
      );
    }

    if (input.source.schemaFiles !== undefined) {
      source.schemaFiles = validateStringList(
        input.source.schemaFiles,
        "source.schemaFiles",
        issues,
        isValidRelativePath,
        "relative path",
        { allowEmpty: true },
      );
    }
    if (input.source.routeFiles !== undefined) {
      source.routeFiles = validateStringList(
        input.source.routeFiles,
        "source.routeFiles",
        issues,
        isValidRelativePath,
        "relative path",
        { allowEmpty: true },
      );
    }
  }

  // pendingConfirmations
  const pendingConfirmations = validateStringList(
    input.pendingConfirmations,
    "pendingConfirmations",
    issues,
    isValidConfirmationSection,
    "confirmation section",
    { allowEmpty: true },
  ) as AccessRuleConfirmationSection[];

  // approval & draft/approved invariants
  let approval: AccessRuleApproval | null = null;
  if (status === "draft") {
    if (input.approval !== null) {
      pushIssue(
        issues,
        "ACCESS-RULE-CONTRADICTION",
        "approval",
        'A draft AccessRule must set approval to null; use status "approved" with explicit human confirmation.',
      );
    }
    if (Array.isArray(input.pendingConfirmations) && pendingConfirmations.length === 0) {
      pushIssue(
        issues,
        "ACCESS-RULE-CONTRADICTION",
        "pendingConfirmations",
        "A draft AccessRule must list at least one pending confirmation section.",
      );
    }
  } else if (status === "approved") {
    if (pendingConfirmations.length > 0) {
      pushIssue(
        issues,
        "ACCESS-RULE-APPROVAL-INCOMPLETE",
        "pendingConfirmations",
        `Approved AccessRule cannot have pending confirmations: ${pendingConfirmations.join(", ")}.`,
      );
    }

    if (!isPlainRecord(input.approval)) {
      pushIssue(
        issues,
        "ACCESS-RULE-APPROVAL-INCOMPLETE",
        "approval",
        "Approved AccessRule requires explicit human approval metadata.",
      );
    } else {
      checkAllowedKeys(input.approval, APPROVAL_KEYS, "approval", issues);

      if (input.approval.status !== "approved") {
        pushIssue(
          issues,
          "ACCESS-RULE-CONTRADICTION",
          "approval.status",
          'approval.status must be "approved" on an approved AccessRule.',
        );
      }

      const confirmedBy = input.approval.confirmedBy;
      if (
        typeof confirmedBy !== "string" ||
        confirmedBy.trim().length === 0 ||
        confirmedBy.length > 128 ||
        CONTROL_CHAR_RE.test(confirmedBy)
      ) {
        pushIssue(
          issues,
          "ACCESS-RULE-MISSING-FIELD",
          "approval.confirmedBy",
          "approval.confirmedBy must be a non-empty human reviewer identifier.",
        );
      }

      const confirmedAt = input.approval.confirmedAt;
      if (!isValidRfc3339Timestamp(confirmedAt)) {
        pushIssue(
          issues,
          "ACCESS-RULE-INVALID-FIELD",
          "approval.confirmedAt",
          "approval.confirmedAt must be a valid RFC 3339 timestamp with explicit timezone.",
        );
      }

      if (input.approval.confirmationSource !== "explicit-human") {
        pushIssue(
          issues,
          "ACCESS-RULE-AUTO-APPROVAL-FORBIDDEN",
          "approval.confirmationSource",
          'approval.confirmationSource must be "explicit-human"; automatic or inferred approval is forbidden.',
        );
      }

      const confirmedSections = validateStringList(
        input.approval.confirmedSections,
        "approval.confirmedSections",
        issues,
        isValidConfirmationSection,
        "confirmation section",
      ) as AccessRuleConfirmationSection[];

      const confirmedSet = new Set(confirmedSections);
      const missingSections = ACCESS_RULE_CONFIRMATION_SECTIONS.filter((s) => !confirmedSet.has(s));
      if (missingSections.length > 0) {
        pushIssue(
          issues,
          "ACCESS-RULE-APPROVAL-INCOMPLETE",
          "approval.confirmedSections",
          `Explicit confirmation is missing required sections: ${missingSections.join(", ")}.`,
        );
      }

      if (
        typeof confirmedBy === "string" &&
        isValidRfc3339Timestamp(confirmedAt) &&
        input.approval.confirmationSource === "explicit-human" &&
        missingSections.length === 0
      ) {
        approval = {
          status: "approved",
          confirmedBy: confirmedBy.trim(),
          confirmedAt,
          confirmationSource: "explicit-human",
          confirmedSections,
        };
      }
    }
  }

  if (issues.length > 0) {
    return { valid: false, issues };
  }

  if (status === "approved") {
    const approvedRule: ApprovedAccessRule = {
      schemaVersion: ACCESS_RULE_SCHEMA_VERSION,
      ruleId,
      status: "approved",
      operation: ACCESS_RULE_OPERATION,
      resource: {
        name: draftResource.name!,
        schema: draftResource.schema!,
        table: draftResource.table!,
        idColumn: draftResource.idColumn!,
        ownerColumn: draftResource.ownerColumn!,
      },
      api: {
        method: draftApi.method!,
        path: draftApi.path!,
        collectionKey: draftApi.collectionKey!,
        allowedFields: draftApi.allowedFields,
        protectedFields: draftApi.protectedFields,
      },
      identities,
      records,
      expectations,
      source,
      approval: approval!,
      pendingConfirmations: [],
    };
    return { valid: true, rule: approvedRule, issues: [] };
  }

  const draftRule: DraftAccessRule = {
    schemaVersion: ACCESS_RULE_SCHEMA_VERSION,
    ruleId,
    status: "draft",
    operation: ACCESS_RULE_OPERATION,
    resource: draftResource,
    api: draftApi,
    identities,
    records,
    expectations,
    source,
    approval: null,
    pendingConfirmations,
  };
  return { valid: true, rule: draftRule, issues: [] };
}

/**
 * Validates an AccessRule and additionally requires explicit human approval.
 * Returns a narrowed ApprovedAccessRule on success.
 */
export function validateApprovedAccessRule(
  input: unknown,
): AccessRuleValidationResult<ApprovedAccessRule> {
  const result = validateAccessRule(input);
  if (!result.valid || !result.rule) {
    return { valid: false, issues: result.issues };
  }
  if (!isApprovedAccessRule(result.rule)) {
    return {
      valid: false,
      issues: [
        {
          code: "ACCESS-RULE-NOT-APPROVED",
          path: "status",
          message:
            "AccessRule is a draft and has not received explicit human approval across all required sections.",
        },
      ],
    };
  }
  return { valid: true, rule: result.rule, issues: [] };
}

/**
 * Builds an unapproved draft preview from declarative local schema and route metadata.
 * Never executes code, never derives expectations from policies or observed responses,
 * and never marks the rule as approved — even when a policy looks permissive or safe.
 */
export function previewAccessRule(input: AccessRulePreviewInput): AccessRulePreviewResult {
  const missingInputs: string[] = [];
  const warnings: string[] = [];
  const policySignals: AccessRulePolicySignal[] = [];
  const routeSignals: AccessRuleRouteSignal[] = [];

  const schema = input.schema;
  const route = input.route;

  const resource: DraftAccessRuleResource = {
    name: null,
    schema: null,
    table: null,
    idColumn: null,
    ownerColumn: null,
  };

  let ownerCandidates: string[] = [];
  let protectedFieldCandidates: string[] = [];

  if (!schema) {
    missingInputs.push("schema");
  } else {
    const schemaName = schema.schema ?? "public";
    if (isValidSqlIdentifier(schemaName)) {
      resource.schema = schemaName;
    } else {
      warnings.push(`Ignoring invalid SQL schema identifier "${schemaName}".`);
      missingInputs.push("resource.schema");
    }

    if (isValidSqlIdentifier(schema.table)) {
      resource.table = schema.table;
      if (isValidFieldName(schema.table)) {
        resource.name = schema.table;
      }
    } else {
      warnings.push(`Ignoring invalid SQL table identifier "${schema.table}".`);
      missingInputs.push("resource.table");
    }

    const columns = schema.columns.filter((col) => isValidSqlIdentifier(col));
    if (columns.length === 0) {
      missingInputs.push("schema.columns");
    }

    // idColumn candidate
    if (schema.primaryKeyColumn && isValidSqlIdentifier(schema.primaryKeyColumn)) {
      if (columns.length === 0 || columns.includes(schema.primaryKeyColumn)) {
        resource.idColumn = schema.primaryKeyColumn;
      } else {
        warnings.push(
          `Declared primaryKeyColumn "${schema.primaryKeyColumn}" is not listed in schema.columns.`,
        );
        missingInputs.push("resource.idColumn");
      }
    } else {
      const idMatch = columns.find((col) => col.toLowerCase() === "id");
      if (idMatch) {
        resource.idColumn = idMatch;
      } else {
        missingInputs.push("resource.idColumn");
      }
    }

    // ownerColumn candidate (never treated as confirmed)
    if (schema.ownerColumnCandidate && isValidSqlIdentifier(schema.ownerColumnCandidate)) {
      if (columns.length === 0 || columns.includes(schema.ownerColumnCandidate)) {
        ownerCandidates = [schema.ownerColumnCandidate];
        resource.ownerColumn = schema.ownerColumnCandidate;
      } else {
        warnings.push(
          `Declared ownerColumnCandidate "${schema.ownerColumnCandidate}" is not listed in schema.columns.`,
        );
        missingInputs.push("resource.ownerColumn");
      }
    } else {
      ownerCandidates = columns.filter((col) => COMMON_OWNER_COLUMNS.has(col.toLowerCase()));
      if (ownerCandidates.length === 1) {
        resource.ownerColumn = ownerCandidates[0]!;
      } else if (ownerCandidates.length > 1) {
        warnings.push(
          `Multiple owner column candidates found (${ownerCandidates.join(", ")}); human confirmation required.`,
        );
        missingInputs.push("resource.ownerColumn");
      } else {
        missingInputs.push("resource.ownerColumn");
      }
    }

    if (resource.ownerColumn) {
      protectedFieldCandidates = [resource.ownerColumn];
    } else if (ownerCandidates.length > 0) {
      protectedFieldCandidates = [...ownerCandidates];
    }

    // Non-binding policy observations (NEVER auto-approve or derive expectations)
    for (const policy of schema.policies ?? []) {
      const roles = policy.roles.map((r) => r.toLowerCase());
      const appliesToRead = policy.command === "SELECT" || policy.command === "ALL";
      const hasAnonOrPublic = roles.includes("anon") || roles.includes("public");

      let permissiveRisk: AccessRulePolicySignal["permissiveRisk"] = "none";
      let note =
        "Informational policy metadata only; never used to derive expected access or approve the rule.";

      if (appliesToRead && (!policy.usingExpr || policy.usingExpr.trim().length === 0)) {
        permissiveRisk = "missing-using";
        note =
          "Policy has no USING expression. This observation cannot define expectations or approve the rule.";
      } else if (appliesToRead && isAlwaysTruePolicyExpr(policy.usingExpr)) {
        permissiveRisk = "always-true";
        note =
          "Policy appears permissive (always-true USING expression). No automatic approval was granted and expectations remain empty pending human confirmation.";
      } else if (appliesToRead && hasAnonOrPublic) {
        permissiveRisk = "anon-or-public";
        note =
          "Policy targets anon or public roles. No automatic approval was granted and expectations remain empty pending human confirmation.";
      }

      policySignals.push({
        policyName: policy.name,
        command: policy.command,
        roles: [...policy.roles],
        permissiveRisk,
        binding: false,
        autoApproved: false,
        note,
      });
    }
  }

  const api: DraftAccessRuleApiRoute = {
    method: null,
    path: null,
    collectionKey: null,
    allowedFields: [],
    protectedFields: [],
  };

  let statusCandidates: string[] = [];

  if (!route) {
    missingInputs.push("route");
  } else {
    const normalizedMethod = route.method.trim().toUpperCase();
    if (normalizedMethod === "GET") {
      api.method = "GET";
    } else if (WRITE_HTTP_METHODS.has(normalizedMethod)) {
      warnings.push(
        `Only GET read routes are supported in AccessRule ${ACCESS_RULE_SCHEMA_VERSION}; refusing implicit write preview for method "${route.method}".`,
      );
      missingInputs.push("api.method");
    } else {
      warnings.push(`Unsupported HTTP method "${route.method}" for read AccessRule preview.`);
      missingInputs.push("api.method");
    }

    if (isValidApiPath(route.path)) {
      api.path = route.path;
    } else {
      warnings.push(`Ignoring invalid relative API route path "${route.path}".`);
      missingInputs.push("api.path");
    }

    if (route.collectionKey !== undefined) {
      if (isValidFieldName(route.collectionKey)) {
        api.collectionKey = route.collectionKey;
      } else {
        warnings.push(`Ignoring invalid collectionKey "${route.collectionKey}".`);
        missingInputs.push("api.collectionKey");
      }
    } else {
      missingInputs.push("api.collectionKey");
    }

    const seenFields = new Set<string>();
    for (const field of route.responseFields ?? []) {
      if (!isValidFieldName(field)) {
        warnings.push(`Ignoring invalid response field name "${field}".`);
        continue;
      }
      if (!seenFields.has(field)) {
        seenFields.add(field);
        api.allowedFields.push(field);
      }
    }
    if (api.allowedFields.length === 0) {
      missingInputs.push("api.allowedFields");
    }

    if (route.observedStatuses && route.observedStatuses.length > 0) {
      const uniqueStatuses = [...new Set(route.observedStatuses)];
      statusCandidates = uniqueStatuses.map(String);
      routeSignals.push({
        method: route.method,
        path: route.path,
        observedStatuses: uniqueStatuses,
        binding: false,
        autoApproved: false,
        note: "Observed HTTP statuses are informational only and never define expected access or approve the rule.",
      });
    }
  }

  const rawRuleId =
    input.ruleId ??
    (resource.name ? `${resource.name}-read` : "draft-read-rule");
  const ruleId = RULE_ID_RE.test(rawRuleId) ? rawRuleId : "draft-read-rule";
  if (!RULE_ID_RE.test(rawRuleId)) {
    warnings.push(`Invalid ruleId "${rawRuleId}"; fell back to "draft-read-rule".`);
  }

  const schemaFiles =
    schema?.sourceFile && isValidRelativePath(schema.sourceFile)
      ? [schema.sourceFile]
      : undefined;
  const routeFiles =
    route?.sourceFile && isValidRelativePath(route.sourceFile)
      ? [route.sourceFile]
      : undefined;

  const source: AccessRuleSource = {
    kind: "preview-from-local-metadata",
    ...(schemaFiles ? { schemaFiles } : {}),
    ...(routeFiles ? { routeFiles } : {}),
    derivedFromPolicyOrResponse: false,
  };

  const rule: DraftAccessRule = {
    schemaVersion: ACCESS_RULE_SCHEMA_VERSION,
    ruleId,
    status: "draft",
    operation: ACCESS_RULE_OPERATION,
    resource,
    api,
    identities: [],
    records: [],
    expectations: [],
    source,
    approval: null,
    pendingConfirmations: [...ACCESS_RULE_CONFIRMATION_SECTIONS],
  };

  const resourceCandidates: string[] = [];
  if (resource.schema && resource.table) {
    resourceCandidates.push(`${resource.schema}.${resource.table}`);
  }
  if (api.method && api.path) {
    resourceCandidates.push(`${api.method} ${api.path}`);
  }

  const confirmationChecklist: AccessRuleConfirmationItem[] = [
    {
      section: "resource",
      required: true,
      confirmed: false,
      prompt: "Confirm the database table, primary identifier column, and API read route.",
      candidates: resourceCandidates,
    },
    {
      section: "owner",
      required: true,
      confirmed: false,
      prompt: "Confirm which column identifies the owning user.",
      candidates: ownerCandidates,
    },
    {
      section: "identities",
      required: true,
      confirmed: false,
      prompt: "Explicitly declare synthetic authenticated and anonymous test identities.",
      candidates: [],
    },
    {
      section: "expectedRows",
      required: true,
      confirmed: false,
      prompt: "Explicitly declare synthetic seed records and exact expected row IDs per identity for both DB and API layers.",
      candidates: [],
    },
    {
      section: "statuses",
      required: true,
      confirmed: false,
      prompt: "Explicitly confirm the expected HTTP status code for each identity (never copied from current responses).",
      candidates: statusCandidates,
    },
    {
      section: "protectedFields",
      required: true,
      confirmed: false,
      prompt: "Explicitly confirm which fields must never appear in API responses.",
      candidates: protectedFieldCandidates,
    },
  ];

  return {
    rule,
    missingInputs,
    warnings,
    confirmationChecklist,
    policySignals,
    routeSignals,
    guarantees: PREVIEW_GUARANTEES,
  };
}
