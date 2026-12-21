import {
  ACCESS_VERDICT_LAYERS,
  evaluateAccess,
  type AccessLayer,
  type AccessLayerVerdict,
  type AccessObservation,
  type AccessVerdictReport,
  type AccessVerdictRuleStatus,
  type AccessVerdictStatus,
} from "./access-verdict.js";
import { compareCodePoint } from "./config-redact.js";

/**
 * Pure read-access comparison evaluator (Milestone B): evaluates both `base` and `head`
 * observations against the SAME explicitly approved AccessRule using `evaluateAccess`,
 * reports per-identity/per-layer deltas without fabricating false deltas from partial or
 * incompatible evidence, and returns a redacted pass/fail/incomplete comparison report.
 *
 * Precedence rules:
 * 1. `incomplete` always wins over `fail` and `pass` when the rule is unavailable/incompatible
 *    or either side has missing, duplicate, incompatible, unreadable, or unknown observations.
 * 2. Otherwise `fail` wins whenever `head` fails — including preexisting unchanged violations
 *    and blanket denials (empty owner lists).
 * 3. `pass` is returned only when both evaluations are complete, compatible, and `head` passes.
 */

export const ACCESS_COMPARISON_SCHEMA_VERSION = "0.1.0" as const;
export type AccessComparisonSchemaVersion = typeof ACCESS_COMPARISON_SCHEMA_VERSION;

export type AccessComparisonStatus = AccessVerdictStatus;

export type AccessComparisonIssueCode =
  | "RULE_UNAVAILABLE"
  | "RULE_INCOMPATIBLE"
  | "BASE_INCOMPLETE"
  | "HEAD_INCOMPLETE"
  | "PAIR_INCOMPARABLE"
  | "REGRESSION_DETECTED"
  | "PREEXISTING_FAILURE";

export interface AccessComparisonIssue {
  code: AccessComparisonIssueCode;
  message: string;
  side?: "base" | "head" | "both";
  identityId?: string;
  layer?: AccessLayer;
  reason?: string;
}

export interface AccessHttpStatusChange {
  before: number | null;
  after: number | null;
  changed: boolean;
}

export interface AccessFieldChanges {
  added: string[];
  removed: string[];
}

export interface AccessComparisonChange {
  identityId: string;
  layer: AccessLayer;
  comparable: boolean;
  baseStatus: AccessVerdictStatus;
  headStatus: AccessVerdictStatus;
  changed: boolean;
  gainedRowIds: string[];
  lostRowIds: string[];
  httpStatus: AccessHttpStatusChange | null;
  fields: AccessFieldChanges | null;
  reason?: string;
}

export interface AccessComparisonSummary {
  totalPairs: number;
  comparablePairs: number;
  incomparablePairs: number;
  changedPairs: number;
  unchangedPairs: number;
  newFailures: number;
  preexistingFailures: number;
  resolvedFailures: number;
  gainedRowCount: number;
  lostRowCount: number;
  httpStatusChanges: number;
  addedFieldCount: number;
  removedFieldCount: number;
  baseComplete: boolean;
  headComplete: boolean;
  hasDelta: boolean;
}

export interface AccessComparisonGuarantees {
  pure: true;
  sameRuleEnforced: true;
  rawPayloadsIncluded: false;
  protectedFieldValuesIncluded: false;
  rawErrorsIncluded: false;
  emptyResultAcceptedAsIsolation: false;
  incompleteOverridesFail: true;
}

export interface AccessComparison {
  schemaVersion: AccessComparisonSchemaVersion;
  ruleId: string | null;
  ruleStatus: AccessVerdictRuleStatus;
  resource: AccessVerdictReport["resource"];
  status: AccessComparisonStatus;
  base: AccessVerdictReport;
  head: AccessVerdictReport;
  changes: AccessComparisonChange[];
  summary: AccessComparisonSummary;
  issues: AccessComparisonIssue[];
  guarantees: AccessComparisonGuarantees;
}

const COMPARISON_GUARANTEES: AccessComparisonGuarantees = Object.freeze({
  pure: true,
  sameRuleEnforced: true,
  rawPayloadsIncluded: false,
  protectedFieldValuesIncluded: false,
  rawErrorsIncluded: false,
  emptyResultAcceptedAsIsolation: false,
  incompleteOverridesFail: true,
});

function stringArraysEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function setDifference(source: readonly string[], excluded: readonly string[]): string[] {
  const excludedSet = new Set(excluded);
  const diff: string[] = [];
  for (const item of new Set(source)) {
    if (!excludedSet.has(item)) {
      diff.push(item);
    }
  }
  return diff.sort(compareCodePoint);
}

function resourcesEqual(
  a: AccessVerdictReport["resource"],
  b: AccessVerdictReport["resource"],
): boolean {
  if (a === null || b === null) return a === b;
  return (
    a.name === b.name &&
    a.schema === b.schema &&
    a.table === b.table &&
    a.apiMethod === b.apiMethod &&
    a.apiPath === b.apiPath
  );
}

function hasCompatibleReports(base: AccessVerdictReport, head: AccessVerdictReport): boolean {
  if (base.ruleStatus !== head.ruleStatus) return false;
  if (base.ruleId !== head.ruleId) return false;
  if (!resourcesEqual(base.resource, head.resource)) return false;
  if (base.identities.length !== head.identities.length) return false;

  const seenIdentities = new Set<string>();
  for (let i = 0; i < base.identities.length; i += 1) {
    const baseIdentity = base.identities[i]!;
    const headIdentity = head.identities[i]!;
    if (
      baseIdentity.identityId !== headIdentity.identityId ||
      baseIdentity.kind !== headIdentity.kind ||
      seenIdentities.has(baseIdentity.identityId)
    ) {
      return false;
    }
    seenIdentities.add(baseIdentity.identityId);
  }

  return true;
}

function isLayerComparable(
  layer: AccessLayer,
  baseLayer: AccessLayerVerdict,
  headLayer: AccessLayerVerdict,
): { comparable: boolean; expectedMismatch: boolean } {
  const expectedMismatch =
    !stringArraysEqual(baseLayer.expectedRowIds, headLayer.expectedRowIds) ||
    baseLayer.expectedHttpStatus !== headLayer.expectedHttpStatus;
  if (expectedMismatch) {
    return { comparable: false, expectedMismatch: true };
  }

  if (
    baseLayer.status === "incomplete" ||
    headLayer.status === "incomplete" ||
    baseLayer.observationStatus !== "observed" ||
    headLayer.observationStatus !== "observed" ||
    baseLayer.observedRowIds === null ||
    headLayer.observedRowIds === null
  ) {
    return { comparable: false, expectedMismatch: false };
  }

  if (
    layer === "api" &&
    (baseLayer.observedHttpStatus === undefined ||
      headLayer.observedHttpStatus === undefined ||
      baseLayer.observedFields === undefined ||
      headLayer.observedFields === undefined)
  ) {
    return { comparable: false, expectedMismatch: false };
  }

  return { comparable: true, expectedMismatch: false };
}

function pickIncomparableReason(
  baseLayer: AccessLayerVerdict,
  headLayer: AccessLayerVerdict,
  expectedMismatch: boolean,
): string {
  if (expectedMismatch) return "RULE_INCOMPATIBLE";
  if (headLayer.status === "incomplete") {
    return headLayer.reason ?? headLayer.issues[0]?.code ?? "OBSERVATION_INCOMPLETE";
  }
  if (baseLayer.status === "incomplete") {
    return baseLayer.reason ?? baseLayer.issues[0]?.code ?? "OBSERVATION_INCOMPLETE";
  }
  return "OBSERVATION_INCOMPATIBLE";
}

function pickIncomparableSide(
  baseLayer: AccessLayerVerdict,
  headLayer: AccessLayerVerdict,
  expectedMismatch: boolean,
): "base" | "head" | "both" {
  if (expectedMismatch) return "both";
  const baseIncomplete =
    baseLayer.status === "incomplete" ||
    baseLayer.observationStatus !== "observed" ||
    baseLayer.observedRowIds === null;
  const headIncomplete =
    headLayer.status === "incomplete" ||
    headLayer.observationStatus !== "observed" ||
    headLayer.observedRowIds === null;
  if (baseIncomplete && headIncomplete) return "both";
  if (headIncomplete) return "head";
  if (baseIncomplete) return "base";
  return "both";
}

function emptySummary(baseComplete: boolean, headComplete: boolean): AccessComparisonSummary {
  return {
    totalPairs: 0,
    comparablePairs: 0,
    incomparablePairs: 0,
    changedPairs: 0,
    unchangedPairs: 0,
    newFailures: 0,
    preexistingFailures: 0,
    resolvedFailures: 0,
    gainedRowCount: 0,
    lostRowCount: 0,
    httpStatusChanges: 0,
    addedFieldCount: 0,
    removedFieldCount: 0,
    baseComplete,
    headComplete,
    hasDelta: false,
  };
}

/**
 * Compares `base` and `head` read observations against the same approved AccessRule.
 *
 * Returns a deterministic, redacted comparison report containing both underlying
 * `AccessVerdictReport` objects and per-`(identityId, layer)` deltas (`gainedRowIds`,
 * `lostRowIds`, HTTP status before/after, and added/removed exposed fields).
 *
 * When evidence is missing, duplicate, incompatible, unreadable, or unknown on either
 * side, the affected pair is marked `comparable: false` with empty delta arrays to prevent
 * false deltas, and the overall comparison status is `incomplete` (taking priority over
 * `fail`). When evidence is complete and compatible, `head` failures — including unchanged
 * preexisting violations and blanket denials — yield `fail`, and a clean or fixed `head`
 * yields `pass`.
 */
export function compareAccess(
  rule: unknown,
  base: readonly AccessObservation[],
  head: readonly AccessObservation[],
): AccessComparison {
  const baseReport = evaluateAccess(rule, base);
  const headReport = evaluateAccess(rule, head);
  const issues: AccessComparisonIssue[] = [];

  if (baseReport.ruleStatus !== "approved" || headReport.ruleStatus !== "approved") {
    const unavailableReport =
      baseReport.ruleStatus !== "approved" ? baseReport : headReport;
    const ruleIssueCode = unavailableReport.issues[0]?.code ?? "RULE_INVALID";
    issues.push({
      code: "RULE_UNAVAILABLE",
      message: "Both base and head must be evaluated against the same approved access rule.",
      side:
        baseReport.ruleStatus !== "approved" && headReport.ruleStatus !== "approved"
          ? "both"
          : baseReport.ruleStatus !== "approved"
            ? "base"
            : "head",
      reason: ruleIssueCode,
    });

    return {
      schemaVersion: ACCESS_COMPARISON_SCHEMA_VERSION,
      ruleId: unavailableReport.ruleId,
      ruleStatus: unavailableReport.ruleStatus,
      resource: null,
      status: "incomplete",
      base: baseReport,
      head: headReport,
      changes: [],
      summary: emptySummary(baseReport.summary.complete, headReport.summary.complete),
      issues,
      guarantees: COMPARISON_GUARANTEES,
    };
  }

  if (!hasCompatibleReports(baseReport, headReport)) {
    issues.push({
      code: "RULE_INCOMPATIBLE",
      message: "Base and head evaluations did not resolve to the same approved rule and identities.",
      side: "both",
      reason: "RULE_INCOMPATIBLE",
    });

    return {
      schemaVersion: ACCESS_COMPARISON_SCHEMA_VERSION,
      ruleId: null,
      ruleStatus: "invalid",
      resource: null,
      status: "incomplete",
      base: baseReport,
      head: headReport,
      changes: [],
      summary: emptySummary(false, false),
      issues,
      guarantees: COMPARISON_GUARANTEES,
    };
  }

  if (!baseReport.summary.complete) {
    issues.push({
      code: "BASE_INCOMPLETE",
      message: "Base observation evidence is incomplete.",
      side: "base",
    });
  }

  if (!headReport.summary.complete) {
    issues.push({
      code: "HEAD_INCOMPLETE",
      message: "Head observation evidence is incomplete.",
      side: "head",
    });
  }

  const changes: AccessComparisonChange[] = [];
  let comparablePairs = 0;
  let incomparablePairs = 0;
  let changedPairs = 0;
  let unchangedPairs = 0;
  let newFailures = 0;
  let preexistingFailures = 0;
  let resolvedFailures = 0;
  let gainedRowCount = 0;
  let lostRowCount = 0;
  let httpStatusChanges = 0;
  let addedFieldCount = 0;
  let removedFieldCount = 0;

  for (let i = 0; i < baseReport.identities.length; i += 1) {
    const baseIdentity = baseReport.identities[i]!;
    const headIdentity = headReport.identities[i]!;

    for (const layer of ACCESS_VERDICT_LAYERS) {
      const baseLayer = baseIdentity[layer];
      const headLayer = headIdentity[layer];
      const { comparable, expectedMismatch } = isLayerComparable(layer, baseLayer, headLayer);

      if (!comparable) {
        incomparablePairs += 1;
        const reason = pickIncomparableReason(baseLayer, headLayer, expectedMismatch);
        const side = pickIncomparableSide(baseLayer, headLayer, expectedMismatch);

        changes.push({
          identityId: baseIdentity.identityId,
          layer,
          comparable: false,
          baseStatus: baseLayer.status,
          headStatus: headLayer.status,
          changed: false,
          gainedRowIds: [],
          lostRowIds: [],
          httpStatus:
            layer === "api" ? { before: null, after: null, changed: false } : null,
          fields: layer === "api" ? { added: [], removed: [] } : null,
          reason,
        });

        issues.push({
          code: expectedMismatch ? "RULE_INCOMPATIBLE" : "PAIR_INCOMPARABLE",
          message: expectedMismatch
            ? "Base and head resolved to incompatible expectations for this identity and layer."
            : "Observations for this identity and layer cannot be compared safely.",
          side,
          identityId: baseIdentity.identityId,
          layer,
          reason,
        });
        continue;
      }

      comparablePairs += 1;
      const baseRows = baseLayer.observedRowIds!;
      const headRows = headLayer.observedRowIds!;
      const gainedRowIds = setDifference(headRows, baseRows);
      const lostRowIds = setDifference(baseRows, headRows);

      let httpStatus: AccessHttpStatusChange | null = null;
      let fields: AccessFieldChanges | null = null;

      if (layer === "api") {
        const before = baseLayer.observedHttpStatus!;
        const after = headLayer.observedHttpStatus!;
        httpStatus = {
          before,
          after,
          changed: before !== after,
        };
        const added = setDifference(headLayer.observedFields!, baseLayer.observedFields!);
        const removed = setDifference(baseLayer.observedFields!, headLayer.observedFields!);
        fields = { added, removed };

        if (httpStatus.changed) httpStatusChanges += 1;
        addedFieldCount += added.length;
        removedFieldCount += removed.length;
      }

      gainedRowCount += gainedRowIds.length;
      lostRowCount += lostRowIds.length;

      const changed =
        gainedRowIds.length > 0 ||
        lostRowIds.length > 0 ||
        (httpStatus?.changed ?? false) ||
        (fields !== null && (fields.added.length > 0 || fields.removed.length > 0));

      if (changed) changedPairs += 1;
      else unchangedPairs += 1;

      if (baseLayer.status === "pass" && headLayer.status === "fail") {
        newFailures += 1;
        issues.push({
          code: "REGRESSION_DETECTED",
          message: "Head introduced an access violation compared to base.",
          side: "head",
          identityId: baseIdentity.identityId,
          layer,
        });
      } else if (baseLayer.status === "fail" && headLayer.status === "fail") {
        preexistingFailures += 1;
        issues.push({
          code: "PREEXISTING_FAILURE",
          message: "Head remains in violation of the approved rule.",
          side: "both",
          identityId: baseIdentity.identityId,
          layer,
        });
      } else if (baseLayer.status === "fail" && headLayer.status === "pass") {
        resolvedFailures += 1;
      }

      changes.push({
        identityId: baseIdentity.identityId,
        layer,
        comparable: true,
        baseStatus: baseLayer.status,
        headStatus: headLayer.status,
        changed,
        gainedRowIds,
        lostRowIds,
        httpStatus,
        fields,
      });
    }
  }

  const isIncomplete =
    !baseReport.summary.complete ||
    !headReport.summary.complete ||
    baseReport.status === "incomplete" ||
    headReport.status === "incomplete" ||
    incomparablePairs > 0;

  let status: AccessComparisonStatus;
  if (isIncomplete) {
    status = "incomplete";
  } else if (headReport.status === "fail") {
    status = "fail";
  } else {
    status = "pass";
  }

  return {
    schemaVersion: ACCESS_COMPARISON_SCHEMA_VERSION,
    ruleId: baseReport.ruleId,
    ruleStatus: baseReport.ruleStatus,
    resource: baseReport.resource,
    status,
    base: baseReport,
    head: headReport,
    changes,
    summary: {
      totalPairs: changes.length,
      comparablePairs,
      incomparablePairs,
      changedPairs,
      unchangedPairs,
      newFailures,
      preexistingFailures,
      resolvedFailures,
      gainedRowCount,
      lostRowCount,
      httpStatusChanges,
      addedFieldCount,
      removedFieldCount,
      baseComplete: baseReport.summary.complete,
      headComplete: headReport.summary.complete,
      hasDelta: changedPairs > 0,
    },
    issues,
    guarantees: COMPARISON_GUARANTEES,
  };
}
