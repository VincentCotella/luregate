import { useEffect, useId, useRef, useState, type ChangeEvent, type DragEvent } from "react";
import {
  ArrowRight, Check, CircleAlert, CircleCheck, CircleDashed, CircleX, Copy,
  Database, FileJson, FolderOpen, GitCompareArrows, Globe, Info, Scale, Search,
  ShieldAlert, ShieldCheck, ShieldX, Trash2, TriangleAlert, Upload, X,
} from "lucide-react";
import type { AccessLayer, AccessVerdictIssueCode, AccessVerdictReport, AccessVerdictStatus } from "@luregate/core";
import {
  ACCESS_COMPARE_MAX_FILE_BYTES,
  RULE_DRIFT_LABELS,
  VERDICT_ISSUE_LABELS,
  analyzeAccessCompare,
  isImportedCompareReport,
  parseCompareReportJson,
  type AccessCompareAnalysis,
  type AccessIdentityDiff,
  type AccessLayerDiff,
  type AccessValidationError,
  type LayerChangeKind,
  type OverallCompareClassification,
} from "./access-compare-model.js";
import { GateArt } from "./gate-art.js";

const REPLAY_COMPARE_CMD = "luregate compare --demo invoices --json > compare.json";
const SAFE_FILENAME_RE = /^[a-zA-Z0-9._()-]{1,80}$/;

type FilterKey = "all" | "regression" | "unchanged" | "fixed" | "incomplete" | "ids" | "http" | "fields";
type LayerFilter = "all" | AccessLayer;

const STATUS_META: Record<AccessVerdictStatus, { label: string; Icon: typeof CircleCheck }> = {
  pass: { label: "Passed", Icon: CircleCheck },
  fail: { label: "Failed", Icon: CircleX },
  incomplete: { label: "Incomplete", Icon: CircleAlert },
};

const OVERALL_META: Record<
  OverallCompareClassification,
  {
    tone: AccessVerdictStatus;
    eyebrow: string;
    title: string;
    description: string;
    ArtStatus: AccessVerdictStatus;
    Icon: typeof ShieldCheck;
  }
> = {
  unavailable: {
    tone: "incomplete",
    eyebrow: "Comparison unavailable",
    title: "Verdicts incomplete",
    description: "Both base and head verdicts are missing from this report, so no delta can be verified.",
    ArtStatus: "incomplete",
    Icon: ShieldAlert,
  },
  "review-required": {
    tone: "incomplete",
    eyebrow: "Independent review required",
    title: "Rule changed between runs",
    description: "The access rule or its expected scope differs between base and head. Review independently before trusting any pass or fix.",
    ArtStatus: "incomplete",
    Icon: ShieldAlert,
  },
  regression: {
    tone: "fail",
    eyebrow: "Access regression",
    title: "New access violations detected",
    description: "Head introduced one or more new violations compared to base. Review the affected identities and layers below.",
    ArtStatus: "fail",
    Icon: ShieldX,
  },
  mixed: {
    tone: "fail",
    eyebrow: "Mixed access diff",
    title: "Fixes and new violations",
    description: "Head resolved some base violations while introducing new ones. Check every identity and layer carefully.",
    ArtStatus: "fail",
    Icon: ShieldX,
  },
  "unchanged-fail": {
    tone: "fail",
    eyebrow: "Persistent failure",
    title: "Violations unchanged",
    description: "Head reproduces the same access violations observed in base.",
    ArtStatus: "fail",
    Icon: ShieldX,
  },
  "partial-fix": {
    tone: "fail",
    eyebrow: "Partial fix",
    title: "Some violations remain",
    description: "Head resolved part of the base violations, but at least one check is still failing.",
    ArtStatus: "fail",
    Icon: ShieldX,
  },
  incomplete: {
    tone: "incomplete",
    eyebrow: "Verification incomplete",
    title: "Cannot confirm access change",
    description: "One or more layer observations are incomplete or missing. Empty or missing deltas are never proof of isolation or no regressions.",
    ArtStatus: "incomplete",
    Icon: ShieldAlert,
  },
  fixed: {
    tone: "pass",
    eyebrow: "Access fix verified",
    title: "Base violations resolved",
    description: "All base violations cleared in head with complete observations and an unchanged rule.",
    ArtStatus: "pass",
    Icon: ShieldCheck,
  },
  "unchanged-pass": {
    tone: "pass",
    eyebrow: "Checks passed",
    title: "No access violations",
    description: "Both base and head passed all declared database and API read checks under the same rule.",
    ArtStatus: "pass",
    Icon: ShieldCheck,
  },
};

const LAYER_CHANGE_META: Record<LayerChangeKind, { label: string; badgeClass: string }> = {
  regression: { label: "Regression", badgeClass: "new" },
  mixed: { label: "Mixed", badgeClass: "new" },
  "unchanged-violation": { label: "Unchanged violation", badgeClass: "persistent" },
  "partial-fix": { label: "Partial fix", badgeClass: "caution" },
  fixed: { label: "Fixed", badgeClass: "pass no-dot" },
  "unchanged-pass": { label: "Unchanged pass", badgeClass: "pass no-dot" },
  incomplete: { label: "Incomplete", badgeClass: "caution" },
  "missing-identity": { label: "Scope changed", badgeClass: "caution" },
};

const HTTP_TRANSITION_LABELS: Record<AccessLayerDiff["httpStatusTransition"], { label: string; badgeClass: string }> = {
  none: { label: "Unchanged", badgeClass: "neutral" },
  regression: { label: "HTTP regression", badgeClass: "new" },
  "unchanged-violation": { label: "Persistent mismatch", badgeClass: "persistent" },
  fixed: { label: "HTTP fixed", badgeClass: "pass no-dot" },
  changed: { label: "Status changed", badgeClass: "caution" },
  incomplete: { label: "Incomplete", badgeClass: "caution" },
};

function sanitizeDisplayFilename(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const base = raw.split(/[\\/]/).pop() ?? "";
  return SAFE_FILENAME_RE.test(base) ? base : "selected-report.json";
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function AccessMeter({ segments, label }: {
  segments: Array<{ key: string; value: number; className: string }>;
  label: string;
}) {
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  if (total <= 0) return null;
  let offset = 0;
  return <div className="meter-wrap">
    <svg className="meter" viewBox="0 0 100 4" preserveAspectRatio="none" role="img" aria-label={label}>
      {segments.filter(s => s.value > 0).map(s => {
        const width = (s.value / total) * 100;
        const x = offset;
        offset += width;
        return <rect key={s.key} x={x} y={0} width={width} height={4} className={s.className} />;
      })}
    </svg>
  </div>;
}

function CommandCopy({ text }: { text: string }) {
  const [state, setState] = useState<"" | "ok" | "fail">("");
  useEffect(() => {
    if (!state) return;
    const timer = setTimeout(() => setState(""), 2200);
    return () => clearTimeout(timer);
  }, [state]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("ok");
    } catch {
      setState("fail");
    }
  }

  return <button type="button" className="secondary compact" onClick={copy}>
    {state === "ok" ? <Check /> : <Copy />}
    <span aria-live="polite">{state === "ok" ? "Copied" : state === "fail" ? "Select manually" : "Copy command"}</span>
  </button>;
}

function TagList({
  title,
  items,
  tone,
  prefix = "",
  mono = true,
}: {
  title: string;
  items: readonly string[];
  tone: "danger" | "warn" | "good" | "neutral";
  prefix?: string;
  mono?: boolean;
}) {
  if (items.length === 0) return null;
  return <div className="access-tag-group">
    <span className="access-tag-label">{title}</span>
    <ul className="access-tag-list">
      {items.map(item => (
        <li key={item} className={`access-chip is-${tone}${mono ? " is-mono" : ""}`}>
          {prefix ? `${prefix}${item}` : item}
        </li>
      ))}
    </ul>
  </div>;
}

function VerdictSummaryCard({
  label,
  scenario,
  report,
}: {
  label: "Base" | "Head";
  scenario?: string;
  report: AccessVerdictReport;
}) {
  const statusMeta = STATUS_META[report.status];
  const StatusIcon = statusMeta.Icon;
  const dbMeta = STATUS_META[report.layers.database];
  const apiMeta = STATUS_META[report.layers.api];
  return <section className={`access-verdict-mini ${report.status}`} aria-label={`${label} verdict summary`}>
    <div className="access-verdict-mini-head">
      <div>
        <span className="access-tag-label">{label} verdict</span>
        <div className="access-scenario-row">
          {scenario && <code className="access-scenario-pill">{scenario}</code>}
          {report.ruleId && <code className="access-rule-id">{report.ruleId}</code>}
          <span className="badge neutral">{report.ruleStatus}</span>
        </div>
      </div>
      <span className={`badge ${report.status}`}>
        <StatusIcon size={12} aria-hidden="true" />
        {statusMeta.label}
      </span>
    </div>
    <dl className="access-mini-grid">
      <div>
        <dt>Database</dt>
        <dd><span className={`badge ${report.layers.database}`}>{dbMeta.label}</span></dd>
      </div>
      <div>
        <dt>API</dt>
        <dd><span className={`badge ${report.layers.api}`}>{apiMeta.label}</span></dd>
      </div>
      <div>
        <dt>Checks</dt>
        <dd className="access-tabular">
          <span className="tone-pass-text">{report.summary.passed} pass</span>
          {" · "}
          <span className="tone-fail-text">{report.summary.failed} fail</span>
          {" · "}
          <span className="tone-inc-text">{report.summary.incomplete} inc</span>
        </dd>
      </div>
      <div>
        <dt>Owner control</dt>
        <dd>{report.summary.ownerReadControlPassed ? "Passed" : "Failed"}</dd>
      </div>
    </dl>
  </section>;
}

function LayerDiffPanel({
  diff,
  ruleReviewRequired,
}: {
  diff: AccessLayerDiff;
  ruleReviewRequired: boolean;
}) {
  const Icon = diff.layer === "database" ? Database : Globe;
  const layerLabel = diff.layer === "database" ? "Database" : "API";
  const isRuleGuardedFix = ruleReviewRequired && (diff.classification === "fixed" || diff.classification === "partial-fix");
  const changeMeta = diff.isUnchangedViolation
    ? LAYER_CHANGE_META["unchanged-violation"]
    : isRuleGuardedFix
      ? { label: "Review required", badgeClass: "caution" }
      : LAYER_CHANGE_META[diff.classification];
  const httpMeta = HTTP_TRANSITION_LABELS[diff.httpStatusTransition];
  const isIncompleteLayer =
    diff.classification === "incomplete" ||
    diff.classification === "missing-identity" ||
    diff.baseStatus === "incomplete" ||
    diff.headStatus === "incomplete" ||
    diff.baseObservationStatus !== "observed" ||
    diff.headObservationStatus !== "observed" ||
    diff.baseObservedRowIds === null ||
    diff.headObservedRowIds === null;

  const baseStatusLabel = diff.baseStatus ? STATUS_META[diff.baseStatus].label : "Absent";
  const headStatusLabel = diff.headStatus ? STATUS_META[diff.headStatus].label : "Absent";
  const baseObsLabel = diff.baseObservationStatus ?? "missing";
  const headObsLabel = diff.headObservationStatus ?? "missing";

  const hasAnyRowDetails =
    diff.observedGainedRowIds.length > 0 ||
    diff.observedLostRowIds.length > 0 ||
    diff.newGainedRowIds.length > 0 ||
    diff.unchangedGainedRowIds.length > 0 ||
    diff.resolvedGainedRowIds.length > 0 ||
    diff.newMissingRowIds.length > 0 ||
    diff.unchangedMissingRowIds.length > 0 ||
    diff.resolvedMissingRowIds.length > 0 ||
    diff.newUnknownRowIds.length > 0 ||
    diff.unchangedUnknownRowIds.length > 0 ||
    diff.resolvedUnknownRowIds.length > 0;

  const hasAnyFieldDetails =
    diff.newForbiddenFields.length > 0 ||
    diff.unchangedForbiddenFields.length > 0 ||
    diff.resolvedForbiddenFields.length > 0 ||
    diff.newUnexpectedFields.length > 0 ||
    diff.unchangedUnexpectedFields.length > 0 ||
    diff.resolvedUnexpectedFields.length > 0 ||
    diff.observedFieldsAdded.length > 0 ||
    diff.observedFieldsRemoved.length > 0;

  const allIssueCodes = [...new Set<AccessVerdictIssueCode>([...diff.baseIssueCodes, ...diff.headIssueCodes])];

  return <div className={`access-layer-card is-${isRuleGuardedFix ? "incomplete" : diff.classification}`}>
    <div className="access-layer-head">
      <div className="access-layer-title">
        <Icon size={15} aria-hidden="true" />
        <strong>{layerLabel}</strong>
        <span className="access-status-flow access-tabular">
          {baseStatusLabel} <ArrowRight size={12} aria-hidden="true" /> {headStatusLabel}
        </span>
      </div>
      <span className={`badge ${changeMeta.badgeClass}`}>{changeMeta.label}</span>
    </div>

    <div className="access-layer-obs">
      {diff.resource && <span>Resource: <code>{diff.resource}</code></span>}
      <span>Observation: <code>{baseObsLabel}</code> <ArrowRight size={11} aria-hidden="true" /> <code>{headObsLabel}</code></span>
      {diff.expectedRowIdsChanged && <span className="badge caution">Expected rows changed</span>}
      {(diff.baseReason || diff.headReason) && (
        <span className="access-reason">
          Reason: {diff.baseReason ? <code>{diff.baseReason}</code> : <span>none</span>}
          {" → "}
          {diff.headReason ? <code>{diff.headReason}</code> : <span>none</span>}
        </span>
      )}
    </div>

    {isRuleGuardedFix && (
      <p className="access-inline-note">
        Rule drift detected between base and head — confirm this improvement through independent review.
      </p>
    )}

    {diff.layer === "api" && (
      <div className="access-block">
        <div className="access-block-head">
          <span>HTTP status</span>
          <span className={`badge ${httpMeta.badgeClass}`}>{httpMeta.label}</span>
        </div>
        <div className="access-http-grid">
          <span>
            Expected: <code className="access-tabular">{diff.baseExpectedHttpStatus ?? "—"}</code>
            {" → "}
            <code className="access-tabular">{diff.headExpectedHttpStatus ?? "—"}</code>
          </span>
          <span>
            Observed: <code className="access-tabular">{diff.baseObservedHttpStatus ?? "—"}</code>
            {" → "}
            <code className="access-tabular">{diff.headObservedHttpStatus ?? "—"}</code>
          </span>
        </div>
      </div>
    )}

    <div className="access-block">
      <div className="access-block-head">
        <span>Row IDs delta</span>
        <span className="access-tabular access-block-meta">
          {diff.baseObservedRowIds === null || diff.headObservedRowIds === null
            ? "Partial / unavailable"
            : `${diff.baseObservedRowIds.length} → ${diff.headObservedRowIds.length} observed`}
        </span>
      </div>

      {hasAnyRowDetails ? (
        <div className="access-tags-stack">
          <TagList title="Observed gained (head only)" items={diff.observedGainedRowIds} prefix="+" tone="neutral" />
          <TagList title="Observed lost (base only)" items={diff.observedLostRowIds} prefix="-" tone="neutral" />
          <TagList title="New unexpected row leak" items={diff.newGainedRowIds} tone="danger" />
          <TagList title="Unchanged unexpected row leak" items={diff.unchangedGainedRowIds} tone="warn" />
          <TagList title="Resolved unexpected row leak" items={diff.resolvedGainedRowIds} tone="good" />
          <TagList title="New missing expected row" items={diff.newMissingRowIds} tone="danger" />
          <TagList title="Unchanged missing expected row" items={diff.unchangedMissingRowIds} tone="warn" />
          <TagList title="Resolved missing expected row" items={diff.resolvedMissingRowIds} tone="good" />
          <TagList title="New unknown row ID" items={diff.newUnknownRowIds} tone="danger" />
          <TagList title="Unchanged unknown row ID" items={diff.unchangedUnknownRowIds} tone="warn" />
          <TagList title="Resolved unknown row ID" items={diff.resolvedUnknownRowIds} tone="good" />
        </div>
      ) : (
        <p className="access-subtle">
          {isIncompleteLayer
            ? "Incomplete evidence — empty row delta does not prove isolation or no regressions."
            : "No row ID changes or violations on this layer."}
        </p>
      )}
    </div>

    {diff.layer === "api" && (
      <div className="access-block">
        <div className="access-block-head">
          <span>Fields</span>
          <span className="access-tabular access-block-meta">
            {diff.newForbiddenFields.length + diff.unchangedForbiddenFields.length} forbidden ·{" "}
            {diff.newUnexpectedFields.length + diff.unchangedUnexpectedFields.length} unexpected
          </span>
        </div>
        {hasAnyFieldDetails ? (
          <div className="access-tags-stack">
            <TagList title="New forbidden fields" items={diff.newForbiddenFields} tone="danger" />
            <TagList title="Unchanged forbidden fields" items={diff.unchangedForbiddenFields} tone="warn" />
            <TagList title="Resolved forbidden fields" items={diff.resolvedForbiddenFields} tone="good" />
            <TagList title="New unexpected fields" items={diff.newUnexpectedFields} tone="danger" />
            <TagList title="Unchanged unexpected fields" items={diff.unchangedUnexpectedFields} tone="warn" />
            <TagList title="Resolved unexpected fields" items={diff.resolvedUnexpectedFields} tone="good" />
            <TagList title="Observed fields added" items={diff.observedFieldsAdded} prefix="+" tone="neutral" />
            <TagList title="Observed fields removed" items={diff.observedFieldsRemoved} prefix="-" tone="neutral" />
          </div>
        ) : (
          <p className="access-subtle">
            {isIncompleteLayer
              ? "Incomplete evidence — empty field delta does not prove isolation or no regressions."
              : "No forbidden, unexpected, or changed fields."}
          </p>
        )}
      </div>
    )}

    {allIssueCodes.length > 0 && (
      <div className="access-block">
        <div className="access-block-head"><span>Validated issue codes</span></div>
        <ul className="access-issue-list">
          {allIssueCodes.map(code => {
            const inBase = diff.baseIssueCodes.includes(code);
            const inHead = diff.headIssueCodes.includes(code);
            const state = inBase && inHead ? "persistent" : inHead ? "new" : "fixed";
            return <li key={code}>
              <code>{code}</code>
              <span>{VERDICT_ISSUE_LABELS[code]}</span>
              <span className={`badge ${state === "fixed" ? "pass no-dot" : state}`}>
                {state === "persistent" ? "Persistent" : state === "new" ? "Head" : "Base only"}
              </span>
            </li>;
          })}
        </ul>
      </div>
    )}
  </div>;
}

function matchesFilter(diff: AccessLayerDiff, filter: FilterKey, query: string): boolean {
  if (filter === "regression" && diff.classification !== "regression" && diff.classification !== "mixed") return false;
  if (filter === "unchanged" && diff.classification !== "unchanged-violation") return false;
  if (filter === "fixed" && diff.classification !== "fixed" && diff.classification !== "partial-fix") return false;
  if (filter === "incomplete" && diff.classification !== "incomplete" && diff.classification !== "missing-identity") return false;
  if (filter === "ids" && !diff.hasIdDelta) return false;
  if (filter === "http" && !diff.hasHttpDelta) return false;
  if (filter === "fields" && !diff.hasFieldDelta) return false;

  if (!query) return true;
  const tokens = [
    diff.identityId,
    diff.kind,
    diff.resource ?? "",
    diff.layer,
    diff.baseReason ?? "",
    diff.headReason ?? "",
    diff.baseObservedHttpStatus !== null ? String(diff.baseObservedHttpStatus) : "",
    diff.headObservedHttpStatus !== null ? String(diff.headObservedHttpStatus) : "",
    ...diff.observedGainedRowIds,
    ...diff.observedLostRowIds,
    ...diff.newGainedRowIds,
    ...diff.unchangedGainedRowIds,
    ...diff.resolvedGainedRowIds,
    ...diff.newMissingRowIds,
    ...diff.unchangedMissingRowIds,
    ...diff.resolvedMissingRowIds,
    ...diff.newForbiddenFields,
    ...diff.unchangedForbiddenFields,
    ...diff.resolvedForbiddenFields,
    ...diff.newUnexpectedFields,
    ...diff.unchangedUnexpectedFields,
    ...diff.resolvedUnexpectedFields,
    ...diff.baseIssueCodes,
    ...diff.headIssueCodes,
  ].join(" ").toLowerCase();
  return tokens.includes(query);
}

function IdentityCard({
  identity,
  showDatabase,
  showApi,
  ruleReviewRequired,
}: {
  identity: AccessIdentityDiff;
  showDatabase: boolean;
  showApi: boolean;
  ruleReviewRequired: boolean;
}) {
  const isRuleGuardedFix =
    ruleReviewRequired && (identity.classification === "fixed" || identity.classification === "partial-fix");
  const meta = isRuleGuardedFix
    ? { label: "Review required", badgeClass: "caution" }
    : LAYER_CHANGE_META[identity.classification];

  return <section className="glass access-identity-card" aria-label={`Identity ${identity.identityId}`}>
    <header className="access-identity-head">
      <div className="access-identity-title">
        <h3><code>{identity.identityId}</code></h3>
        <span className="meta-cat">{identity.kind}</span>
        {identity.resource && <span className="meta-cat">{identity.resource}</span>}
        {identity.presence !== "both" && (
          <span className="badge caution">{identity.presence === "base-only" ? "Removed in head" : "Added in head"}</span>
        )}
      </div>
      <div className="access-identity-meta">
        <span className="access-status-flow access-tabular">
          {identity.baseStatus ? STATUS_META[identity.baseStatus].label : "Absent"}
          <ArrowRight size={12} aria-hidden="true" />
          {identity.headStatus ? STATUS_META[identity.headStatus].label : "Absent"}
        </span>
        <span className={`badge ${meta.badgeClass}`}>{meta.label}</span>
      </div>
    </header>
    <div className={`access-layer-grid${showDatabase && showApi ? " is-two-col" : ""}`}>
      {showDatabase && <LayerDiffPanel diff={identity.database} ruleReviewRequired={ruleReviewRequired} />}
      {showApi && <LayerDiffPanel diff={identity.api} ruleReviewRequired={ruleReviewRequired} />}
    </div>
  </section>;
}

export interface AccessComparePanelProps {
  state:
    | { kind: "empty" }
    | { kind: "invalid"; fileName?: string; errors: AccessValidationError[] }
    | { kind: "loaded"; fileName?: string; fileSize?: number; analysis: AccessCompareAnalysis };
  filter?: FilterKey;
  layerFilter?: LayerFilter;
  search?: string;
  dragging?: boolean;
  onFilterChange?: (next: FilterKey) => void;
  onLayerFilterChange?: (next: LayerFilter) => void;
  onSearchChange?: (next: string) => void;
  onPickFile?: () => void;
  onClear?: () => void;
  onDragOver?: (event: DragEvent<HTMLDivElement>) => void;
  onDragLeave?: () => void;
  onDrop?: (event: DragEvent<HTMLDivElement>) => void;
  fileInputId?: string;
}

export function AccessComparePanel({
  state,
  filter = "all",
  layerFilter = "all",
  search = "",
  dragging = false,
  onFilterChange,
  onLayerFilterChange,
  onSearchChange,
  onPickFile,
  onClear,
  onDragOver,
  onDragLeave,
  onDrop,
  fileInputId = "access-compare-file-input",
}: AccessComparePanelProps) {
  const safeFileName = state.kind === "empty" ? undefined : sanitizeDisplayFilename(state.fileName);

  if (state.kind === "empty") {
    return <section className="glass access-empty-card" aria-label="Open local compare report">
      <div
        className={`access-dropzone${dragging ? " is-dragging" : ""}`}
        onDragOver={onDragOver}
        onDragLeave={onDragLeave}
        onDrop={onDrop}
      >
        <div className="access-empty-icon" aria-hidden="true">
          <FileJson size={24} />
        </div>
        <h2>Inspect a local compare JSON report</h2>
        <p>
          Load a local JSON report from either a <code>luregate compare --demo invoices --json</code> demo trial
          or an unauthenticated <code>rule compare</code> imported-observations file directly in memory.
          No network request is sent and nothing is saved in browser storage.
        </p>
        <div className="access-empty-actions">
          <label htmlFor={fileInputId} className="primary access-file-btn">
            <Upload aria-hidden="true" />
            <span>Choose JSON file</span>
          </label>
        </div>
        <div className="insight-cmd access-cmd-box">
          <span className="insight-cmd-text">
            <code>{REPLAY_COMPARE_CMD}</code>
          </span>
          <CommandCopy text={REPLAY_COMPARE_CMD} />
        </div>
        <dl className="access-contract-note">
          <div>
            <dt>Accepted contracts</dt>
            <dd>
              <code>contractVersion: "1.0"</code> · <code>command: "compare"</code> · <code>demo: "invoices"</code>
              <br />
              <code>contractVersion: "1.0"</code> · <code>command: "rule compare"</code> · <code>source: "imported-observations"</code>
            </dd>
          </div>
          <div>
            <dt>Privacy & validation</dt>
            <dd>Strict client-side schema check · max {formatBytes(ACCESS_COMPARE_MAX_FILE_BYTES)} · no raw unvalidated text displayed</dd>
          </div>
        </dl>
      </div>
    </section>;
  }

  if (state.kind === "invalid") {
    return <section className="glass access-error-card" role="alert" aria-live="assertive">
      <div className="access-error-head">
        <div className="eyebrow fail"><ShieldX size={15} aria-hidden="true" /> Invalid compare report</div>
        <h2>Report rejected — no pass claimed</h2>
        <p>
          {safeFileName ? <>File <code>{safeFileName}</code> </> : "The selected file "}
          failed strict contract validation. Raw file contents are intentionally not displayed.
        </p>
      </div>
      <ul className="access-validation-list">
        {state.errors.map((err, index) => (
          <li key={`${err.code}-${err.path}-${index}`}>
            <CircleX size={14} aria-hidden="true" />
            <div className="access-validation-body">
              <div className="access-validation-meta">
                <code>{err.code}</code>
                <code className="access-validation-path">{err.path}</code>
              </div>
              <span>{err.message}</span>
            </div>
          </li>
        ))}
      </ul>
      <div className="access-error-actions">
        <label htmlFor={fileInputId} className="primary access-file-btn">
          <FolderOpen aria-hidden="true" />
          <span>Choose another file</span>
        </label>
        {onClear && (
          <button type="button" className="secondary" onClick={onClear}>
            <Trash2 aria-hidden="true" />
            <span>Reset</span>
          </button>
        )}
      </div>
    </section>;
  }

  const { analysis } = state;
  const { report, totals } = analysis;
  const isImported = isImportedCompareReport(report);
  const baseMeta = OVERALL_META[analysis.classification];
  const meta = isImported && analysis.classification === "fixed"
    ? {
        ...baseMeta,
        eyebrow: "Imported observations · Fix reported",
        title: "Reported violations cleared",
        description: "Imported head observations clear the imported base violations under the same rule. Observations are unauthenticated and were not executed by this viewer.",
      }
    : isImported && analysis.classification === "unchanged-pass"
      ? {
          ...baseMeta,
          eyebrow: "Imported observations · Passed",
          title: "No violations in imported data",
          description: "Both imported Base and Head observation sets passed under the same rule. Observations are unauthenticated and were not executed by this viewer.",
        }
      : baseMeta;
  const HeroIcon = meta.Icon;
  const query = search.trim().toLowerCase();

  const filterOptions: Array<{ key: FilterKey; label: string; count: number }> = [
    { key: "all", label: "All", count: totals.layersCompared },
    {
      key: "regression",
      label: "Regressions",
      count: totals.regressionLayers + totals.mixedLayers,
    },
    { key: "unchanged", label: "Unchanged violations", count: totals.unchangedViolationLayers },
    {
      key: "fixed",
      label: "Fixed / improved",
      count: analysis.identities.flatMap(i => [i.database, i.api])
        .filter(d => d.classification === "fixed" || d.classification === "partial-fix").length,
    },
    { key: "incomplete", label: "Incomplete", count: totals.incompleteLayers },
    {
      key: "ids",
      label: "ID changes",
      count: analysis.identities.flatMap(i => [i.database, i.api]).filter(d => d.hasIdDelta).length,
    },
    {
      key: "http",
      label: "HTTP",
      count: analysis.identities.flatMap(i => [i.database, i.api]).filter(d => d.hasHttpDelta).length,
    },
    {
      key: "fields",
      label: "Fields",
      count: analysis.identities.flatMap(i => [i.database, i.api]).filter(d => d.hasFieldDelta).length,
    },
  ];

  const visibleIdentities = analysis.identities
    .map(identity => ({
      identity,
      showDatabase: layerFilter !== "api" && matchesFilter(identity.database, filter, query),
      showApi: layerFilter !== "database" && matchesFilter(identity.api, filter, query),
    }))
    .filter(item => item.showDatabase || item.showApi);

  const hasIncompleteObservations = report.comparison !== null && (
    report.status === "incomplete" ||
    (isImported && report.comparison.status === "incomplete") ||
    report.comparison.base.status === "incomplete" ||
    report.comparison.head.status === "incomplete" ||
    totals.incompleteLayers > 0
  );
  const meterLabel = `${totals.newViolations} new violations, ${totals.unchangedViolations} unchanged violations, ${totals.resolvedViolations} resolved violations, ${totals.incompleteLayers} incomplete layers`;

  return <div className="access-loaded">
    <section aria-live="polite" className={`verdict glass ${meta.tone}`}>
      <GateArt status={meta.ArtStatus} />
      <div className="verdict-text">
        <div className="eyebrow"><HeroIcon size={15} aria-hidden="true" /> {meta.eyebrow}</div>
        <h2>{meta.title}</h2>
        <p>{meta.description}</p>
        <div className="access-hero-badges">
          {isImported ? (
            <>
              <span className="access-scenario-pill">Base</span>
              <ArrowRight size={13} aria-hidden="true" />
              <span className="access-scenario-pill">Head</span>
              <span className="badge caution">Unverified imported observation</span>
            </>
          ) : (
            <>
              <code className="access-scenario-pill">{report.baseScenario}</code>
              <ArrowRight size={13} aria-hidden="true" />
              <code className="access-scenario-pill">{report.headScenario}</code>
              <span className="badge neutral">Demo trial · {report.demo}</span>
            </>
          )}
          {analysis.resourceLabel && (
            <span className="badge neutral">Resource: {analysis.resourceLabel}</span>
          )}
          <span className={`badge ${analysis.ruleReviewRequired && report.status === "pass" ? "caution" : report.status}`}>
            Root status: {analysis.ruleReviewRequired && report.status === "pass" ? "pass (review required)" : report.status}
          </span>
          <span className={`badge ${analysis.ruleReviewRequired ? "caution" : "neutral"}`}>
            <Scale size={11} aria-hidden="true" />
            {analysis.ruleReviewRequired ? "Rule changed" : "Rule unchanged"}
          </span>
          {safeFileName && (
            <span className="badge neutral">
              {safeFileName}{state.fileSize !== undefined ? ` · ${formatBytes(state.fileSize)}` : ""}
            </span>
          )}
        </div>
        <div className="stats">
          <div className={`fail${totals.newViolations === 0 ? " is-zero" : ""}`}>
            <span><CircleX size={14} aria-hidden="true" />New violations</span>
            <strong>{totals.newViolations}</strong>
          </div>
          <div className={`incomplete${totals.unchangedViolations === 0 ? " is-zero" : ""}`}>
            <span><TriangleAlert size={14} aria-hidden="true" />Unchanged</span>
            <strong>{totals.unchangedViolations}</strong>
          </div>
          <div className={`pass${totals.resolvedViolations === 0 ? " is-zero" : ""}`}>
            <span><CircleCheck size={14} aria-hidden="true" />Resolved</span>
            <strong>{totals.resolvedViolations}</strong>
          </div>
          <div className={`incomplete${totals.incompleteLayers === 0 ? " is-zero" : ""}`}>
            <span><CircleDashed size={14} aria-hidden="true" />Incomplete layers</span>
            <strong>{totals.incompleteLayers}</strong>
          </div>
        </div>
        <AccessMeter
          label={meterLabel}
          segments={[
            { key: "resolved", value: totals.resolvedViolations, className: "meter-pass" },
            { key: "new", value: totals.newViolations, className: "meter-fail" },
            { key: "unchanged", value: totals.unchangedViolations, className: "meter-incomplete" },
            { key: "incomplete", value: totals.incompleteLayers, className: "meter-skipped" },
          ]}
        />
      </div>
    </section>

    <div className="access-kpi-strip" role="group" aria-label="Comparison quick metrics">
      <div className="access-kpi">
        <span>Observed IDs gained</span>
        <strong className="access-tabular">+{totals.observedRowGains}</strong>
      </div>
      <div className="access-kpi">
        <span>Observed IDs lost</span>
        <strong className="access-tabular">-{totals.observedRowLosses}</strong>
      </div>
      <div className={`access-kpi${totals.headHttpMismatches > 0 ? " is-danger" : ""}`}>
        <span>HTTP mismatches (head)</span>
        <strong className="access-tabular">{totals.headHttpMismatches}</strong>
      </div>
      <div className={`access-kpi${totals.headForbiddenFields > 0 ? " is-danger" : ""}`}>
        <span>Forbidden fields (head)</span>
        <strong className="access-tabular">{totals.headForbiddenFields}</strong>
      </div>
      <div className={`access-kpi${totals.headUnexpectedFields > 0 ? " is-warn" : ""}`}>
        <span>Unexpected fields (head)</span>
        <strong className="access-tabular">{totals.headUnexpectedFields}</strong>
      </div>
    </div>

    {isImported && (
      <section className="access-banner is-warn" role="status" aria-label="Imported observations provenance">
        <Info size={16} aria-hidden="true" />
        <div>
          <strong>Unauthenticated imported observations</strong>
          <p>
            This report comes from imported observations (<code>source: {report.source}</code>), separate from local demo trials.
            Observations are not authenticated, executed, or verified against a live database or API by this viewer.
            {report.error && <> Error code: <code>{report.error.code}</code>.</>}
          </p>
        </div>
      </section>
    )}

    {analysis.ruleChangeNotice ? (
      <section className="access-banner is-warn" role="region" aria-label="Proposed rule change — explicit review required">
        <Scale size={16} aria-hidden="true" />
        <div>
          <h3>{analysis.ruleChangeNotice.title}</h3>
          <div className="access-hero-badges">
            <span className={`badge ${analysis.ruleChangeNotice.effectiveStatus === "fail" ? "fail" : "caution"}`}>
              Effective status: {analysis.ruleChangeNotice.effectiveStatus}
            </span>
            {analysis.ruleChangeNotice.baseRuleComparisonStatus && (
              <span className="badge neutral">
                Base-rule observations: {analysis.ruleChangeNotice.baseRuleComparisonStatus}
              </span>
            )}
            <span className="badge caution">Independent review required</span>
          </div>
          <p>{analysis.ruleChangeNotice.message}</p>
          {analysis.ruleChange && (
            <div className="access-block">
              <div className="access-block-head">
                <span>Rule change metadata</span>
                <span className={`badge ${analysis.ruleChange.headApproved ? "pass no-dot" : "caution"}`}>
                  {analysis.ruleChange.headApproved ? "Head rule approved" : "Head rule unapproved"}
                </span>
              </div>
              <div className="access-http-grid">
                <span>Base digest: <code>{analysis.ruleChange.baseDigest}</code></span>
                <span>Head digest: <code>{analysis.ruleChange.headDigest}</code></span>
              </div>
              {analysis.ruleChange.changedSections.length > 0 && (
                <TagList title="Changed sections" items={analysis.ruleChange.changedSections} tone="warn" />
              )}
            </div>
          )}
          <ul>
            {analysis.ruleDriftReasons.map(reason => (
              <li key={reason}>{RULE_DRIFT_LABELS[reason]}</li>
            ))}
          </ul>
        </div>
      </section>
    ) : analysis.ruleReviewRequired && (
      <section className="access-banner is-warn" role="status">
        <Scale size={16} aria-hidden="true" />
        <div>
          <strong>Independent human review required</strong>
          <p>
            Rule or expected scope changed between base and head. Do not rely on this diff as an automated pass or verified fix.
          </p>
          <ul>
            {analysis.ruleDriftReasons.map(reason => (
              <li key={reason}>{RULE_DRIFT_LABELS[reason]}</li>
            ))}
          </ul>
        </div>
      </section>
    )}

    {hasIncompleteObservations && (
      <section className="access-banner is-warn" role="status" aria-label="Incomplete evidence notice">
        <CircleAlert size={16} aria-hidden="true" />
        <div>
          <strong>Incomplete evidence</strong>
          <p>
            One or more observations or verdicts are incomplete. Empty or missing deltas do not prove isolation or no regressions.
          </p>
        </div>
      </section>
    )}

    {(analysis.blanketDenialHead || analysis.blanketDenialBase || analysis.ownerControlBrokenHead) && (
      <section className="access-banner is-danger" role="status">
        <TriangleAlert size={16} aria-hidden="true" />
        <div>
          <strong>Owner read control alert</strong>
          <p>
            {analysis.blanketDenialHead
              ? "Head triggered blanket denial (all authenticated owner reads returned empty lists). Empty results are never proof of isolation."
              : analysis.blanketDenialBase
                ? "Base triggered blanket denial (all authenticated owner reads returned empty lists)."
                : "At least one authenticated owner read control failed in head."}
          </p>
        </div>
      </section>
    )}

    {report.comparison ? (
      <>
        <div className="access-verdict-pair">
          <VerdictSummaryCard label="Base" scenario={isImported ? undefined : report.baseScenario} report={report.comparison.base} />
          <VerdictSummaryCard label="Head" scenario={isImported ? undefined : report.headScenario} report={report.comparison.head} />
        </div>

        {(report.comparison.base.ruleIssues.length > 0 || report.comparison.head.ruleIssues.length > 0) && (
          <section className="glass access-rule-issues" aria-label="Rule validation issues">
            <header>
              <div className="panel-title">
                <Info size={15} aria-hidden="true" />
                <h2>Rule validation issues</h2>
              </div>
            </header>
            <div className="access-rule-issues-body">
              {([["Base", report.comparison.base.ruleIssues], ["Head", report.comparison.head.ruleIssues]] as const)
                .filter(([, list]) => list.length > 0)
                .map(([side, list]) => (
                  <div key={side}>
                    <span className="access-tag-label">{side}</span>
                    <ul className="access-issue-list">
                      {list.map((issue, idx) => (
                        <li key={`${side}-${issue.code}-${issue.path}-${idx}`}>
                          <code>{issue.code}</code>
                          <span>{issue.path || "$"}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
            </div>
          </section>
        )}

        <section className="glass access-filters-card" aria-label="Filter identity and layer diffs">
          <div className="filters access-filters">
            <div className="filters-row">
              <label className="search-wrap">
                <Search aria-hidden="true" />
                <input
                  type="search"
                  aria-label="Search identity, layer, row ID, field, or HTTP status"
                  placeholder="Search identity, UUID, field, reason, or HTTP status"
                  value={search}
                  onChange={event => onSearchChange?.(event.target.value)}
                />
                {search && (
                  <button type="button" className="icon ghost" aria-label="Clear search" onClick={() => onSearchChange?.("")}>
                    <X aria-hidden="true" />
                  </button>
                )}
              </label>
              <div className="access-layer-switch" role="group" aria-label="Filter by layer">
                {([
                  ["all", "All layers"],
                  ["database", "Database"],
                  ["api", "API"],
                ] as const).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className="tab-pill"
                    aria-pressed={layerFilter === key}
                    onClick={() => onLayerFilterChange?.(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="filter-chips" role="group" aria-label="Filter by comparison outcome">
              {filterOptions.map(opt => (
                <button
                  key={opt.key}
                  type="button"
                  className="tab-pill"
                  aria-pressed={filter === opt.key}
                  onClick={() => onFilterChange?.(opt.key)}
                >
                  <span>{opt.label}</span>
                  <span className="chip-count">{opt.count}</span>
                </button>
              ))}
            </div>
          </div>
        </section>

        {visibleIdentities.length > 0 ? (
          <div className="access-identity-list">
            {visibleIdentities.map(({ identity, showDatabase, showApi }) => (
              <IdentityCard
                key={identity.identityId}
                identity={identity}
                showDatabase={showDatabase}
                showApi={showApi}
                ruleReviewRequired={analysis.ruleReviewRequired}
              />
            ))}
          </div>
        ) : (
          <div className="glass empty empty-stack">
            <GitCompareArrows aria-hidden="true" />
            <p>No identity or layer matches the current filters.</p>
            {onFilterChange && onLayerFilterChange && onSearchChange && (
              <button
                type="button"
                className="secondary compact"
                onClick={() => {
                  onFilterChange("all");
                  onLayerFilterChange("all");
                  onSearchChange("");
                }}
              >
                Clear filters
              </button>
            )}
          </div>
        )}
      </>
    ) : (
      <section className="glass empty empty-stack" role="status">
        <CircleAlert aria-hidden="true" />
        <p>The report contains <code>comparison: null</code>. Both base and head verdicts are required to diff IDs, HTTP statuses, and fields.</p>
      </section>
    )}

    <section className="glass access-guarantees" aria-label="Report guarantees and provenance">
      <div className="access-guarantees-row">
        <span><Info size={14} aria-hidden="true" /> Diff derived exclusively from <code>comparison.base</code> and <code>comparison.head</code></span>
        <span className="access-tabular">Raw <code>changes</code> entries ignored: {totals.rawChangesCount}</span>
      </div>
      <div className="access-guarantees-pills">
        <span className="badge neutral">In-memory only</span>
        <span className="badge neutral">No network requests</span>
        <span className="badge neutral">No browser storage</span>
        <span className="badge neutral">contractVersion {report.contractVersion}</span>
        {isImported ? (
          <>
            <span className="badge neutral">command {report.command}</span>
            <span className="badge caution">source {report.source} (unauthenticated)</span>
            <span className="badge neutral">outcome {report.outcome}</span>
            <span className="badge neutral">exitCode {report.exitCode}</span>
            {report.error && <span className="badge fail">error {report.error.code}</span>}
          </>
        ) : (
          <span className="badge neutral">demo {report.demo}</span>
        )}
        {report.comparison && (
          <span className="badge neutral">verdict schema {report.comparison.head.schemaVersion}</span>
        )}
        {analysis.ruleChange && !analysis.ruleChangeNotice && (
          <span className="badge neutral">
            rule digest unchanged · {analysis.ruleChange.headApproved ? "approved" : "unapproved"}
          </span>
        )}
      </div>
      {!isImported && report.replayCommand && (
        <div className="insight-cmd access-cmd-box">
          <span className="insight-cmd-text">
            <code>{report.replayCommand}</code>
          </span>
          <CommandCopy text={report.replayCommand} />
        </div>
      )}
      {onPickFile && onClear && (
        <div className="access-footer-actions">
          <button type="button" className="secondary compact" onClick={onPickFile}>
            <FolderOpen aria-hidden="true" />
            <span>Open another report</span>
          </button>
          <button type="button" className="secondary compact" onClick={onClear}>
            <Trash2 aria-hidden="true" />
            <span>Clear from memory</span>
          </button>
        </div>
      )}
    </section>
  </div>;
}

export function AccessCompareView() {
  const inputId = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [state, setState] = useState<AccessComparePanelProps["state"]>({ kind: "empty" });
  const [filter, setFilter] = useState<FilterKey>("all");
  const [layerFilter, setLayerFilter] = useState<LayerFilter>("all");
  const [search, setSearch] = useState("");
  const [dragging, setDragging] = useState(false);

  async function loadFile(file: File | undefined) {
    if (!file) return;
    // Clear previous state immediately so an invalid new file never leaves a stale valid report on screen.
    setFilter("all");
    setLayerFilter("all");
    setSearch("");

    const safeName = sanitizeDisplayFilename(file.name);
    if (file.size > ACCESS_COMPARE_MAX_FILE_BYTES) {
      setState({
        kind: "invalid",
        fileName: safeName,
        errors: [{
          code: "FILE_TOO_LARGE",
          path: "$",
          message: "Selected file exceeds the 5 MB local limit.",
        }],
      });
      return;
    }

    try {
      const text = await file.text();
      const result = parseCompareReportJson(text);
      if (!result.ok) {
        setState({ kind: "invalid", fileName: safeName, errors: result.errors });
        return;
      }
      setState({
        kind: "loaded",
        fileName: safeName,
        fileSize: file.size,
        analysis: analyzeAccessCompare(result.report),
      });
    } catch {
      setState({
        kind: "invalid",
        fileName: safeName,
        errors: [{
          code: "FILE_READ_FAILED",
          path: "$",
          message: "Could not read the selected local file in memory.",
        }],
      });
    }
  }

  function handleChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    // Allow selecting the same file path again after edits.
    event.target.value = "";
    void loadFile(file);
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
    void loadFile(file);
  }

  function handleDragOver(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    setDragging(true);
  }

  function clearReport() {
    setState({ kind: "empty" });
    setFilter("all");
    setLayerFilter("all");
    setSearch("");
  }

  return <div className="access-view">
    <input
      ref={inputRef}
      id={inputId}
      type="file"
      accept=".json,application/json"
      className="sr-only"
      aria-label="Open local luregate compare JSON report"
      onChange={handleChange}
    />
    <div className="heading">
      <div>
        <h1>Access compare</h1>
        <div className="heading-meta">
          <span><GitCompareArrows aria-hidden="true" /> In-memory local JSON report viewer</span>
          <span className="ratio">No upload · no persistence</span>
        </div>
      </div>
      <div className="access-heading-actions">
        {state.kind !== "empty" && (
          <button type="button" className="secondary" onClick={clearReport}>
            <Trash2 aria-hidden="true" />
            <span>Clear</span>
          </button>
        )}
        <label htmlFor={inputId} className="primary access-file-btn">
          <FolderOpen aria-hidden="true" />
          <span>{state.kind === "loaded" ? "Open another JSON" : "Open JSON report"}</span>
        </label>
      </div>
    </div>

    <AccessComparePanel
      state={state}
      filter={filter}
      layerFilter={layerFilter}
      search={search}
      dragging={dragging}
      fileInputId={inputId}
      onFilterChange={setFilter}
      onLayerFilterChange={setLayerFilter}
      onSearchChange={setSearch}
      onPickFile={() => inputRef.current?.click()}
      onClear={clearReport}
      onDragOver={handleDragOver}
      onDragLeave={() => setDragging(false)}
      onDrop={handleDrop}
    />
  </div>;
}
