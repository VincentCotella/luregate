import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ArrowRight, Check, ChevronDown, ChevronLeft, ChevronRight, ChevronUp, CircleAlert, CircleCheck, CircleDashed, CircleX,
  Clock3, Copy, Database, Download, FileCode2, FileKey2, FolderGit2, GitCompareArrows, Globe,
  Info, LayoutDashboard, LoaderCircle, Play, ScanLine, Search, Settings2,
  ShieldAlert, ShieldCheck, ShieldX, Terminal, TriangleAlert, X, type LucideIcon,
} from "lucide-react";
import type { CheckCoverage, CheckEvidenceKind, CheckReport, Finding, FindingCategory, FindingStatus } from "@luregate/core";
import {
  compareReports, isSameProject, recordValidReport,
  type ComparisonHistory, type CoverageComparisonEntry, type FailureComparisonItem, type ReportComparison,
} from "../src/ui-comparison.js";
import { buildFindingInsight } from "../src/ui-insights.js";
import { AccessCompareView } from "./access-compare-view.js";
import { GateArt } from "./gate-art.js";
import "./app.css";

const pages = { Overview: LayoutDashboard, Findings: TriangleAlert, Coverage: ScanLine, "Access diff": GitCompareArrows };
type Page = keyof typeof pages;

const statuses = {
  fail: ["Failed", CircleX, "failed"],
  pass: ["Passed", CircleCheck, "passed"],
  incomplete: ["Incomplete", CircleAlert, "incomplete"],
  skipped: ["Skipped", CircleDashed, "skipped"],
} as const;

const order: FindingStatus[] = ["fail", "incomplete", "skipped", "pass"];

const verdicts = {
  fail: ["Delivery blocked", ShieldX],
  pass: ["Local checks passed", ShieldCheck],
  incomplete: ["Check incomplete", ShieldAlert],
} as const;

const methods: Record<CheckEvidenceKind, [string, LucideIcon]> = {
  "static-sql": ["Static SQL analysis", FileCode2],
  "live-database": ["Live database tests", Database],
  "secret-scan": ["Secret scan", FileKey2],
  "http-status": ["HTTP status checks", Globe],
  "external-scanner": ["External scanner", ScanLine],
  configuration: ["Configuration", Settings2],
};

const categoryLabels: Record<FindingCategory, string> = {
  rls: "RLS",
  secrets: "Secrets",
  "api-auth": "API auth",
  scanner: "Scanner",
  config: "Config",
};

const coverageLabels = {
  ran: "Ran",
  "not-run": "Not run",
  "needs-configuration": "Needs setup",
  skipped: "Skipped",
  incomplete: "Incomplete",
};

const coverageChangeLabels = {
  unchanged: "Unchanged",
  reduced: "Reduced",
  expanded: "Expanded",
  changed: "Changed",
  removed: "Removed",
  added: "Added",
} as const;

const verdictLabels = {
  fail: "Failed",
  pass: "Passed",
  incomplete: "Incomplete",
} as const;

// Remove the token from the address bar once this tab can reload without it.
function sessionToken() {
  const fragment = location.hash.slice(1);
  try {
    if (!fragment) return sessionStorage.getItem("luregate-token");
    sessionStorage.setItem("luregate-token", fragment);
    history.replaceState(null, "", "/");
  } catch {
    // With browser storage disabled the original private link still works.
  }
  return fragment;
}
const token = sessionToken();
const timeFormat = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeStyle: "medium" });
const shortTimeFormat = new Intl.DateTimeFormat("en", { timeStyle: "medium" });

type ComparisonTab = "all" | "new" | "persistent" | "not-found" | "coverage";

interface MeterSegment {
  key: string;
  value: number;
  className: string;
}

/** CSP-safe segmented horizontal meter rendered with SVG attributes (no inline styles). */
function Meter({ segments, label }: { segments: MeterSegment[]; label: string }) {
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

function isValidReport(data: unknown): data is CheckReport {
  if (!data || typeof data !== "object") return false;
  const candidate = data as Record<string, unknown>;
  const summary = candidate.summary as Record<string, unknown> | undefined;
  return candidate.contractVersion === "1.0"
    && typeof candidate.overallStatus === "string"
    && Object.hasOwn(verdicts, candidate.overallStatus)
    && Array.isArray(candidate.findings)
    && Array.isArray(candidate.coverageLimits)
    && typeof candidate.generatedAt === "string"
    && typeof candidate.targetDir === "string"
    && typeof candidate.projectName === "string"
    && typeof candidate.toolVersion === "string"
    && Boolean(summary)
    && typeof summary?.failed === "number"
    && typeof summary?.passed === "number"
    && typeof summary?.incomplete === "number"
    && typeof summary?.skipped === "number";
}

function formatCoverageStatus(status: CheckCoverage["status"] | undefined) {
  return status ? coverageLabels[status] : "Absent";
}

function formatDuplicateNote(item: FailureComparisonItem) {
  if (item.previousCount <= 1 && item.currentCount <= 1) return undefined;
  if (item.previousCount === item.currentCount) {
    return `Copy ${item.occurrence} of ${item.currentCount}`;
  }
  return `Count ${item.previousCount} → ${item.currentCount}`;
}

function source(f: Finding) {
  return f.file ? f.file + (f.line ? `:${f.line}` : "") : f.sourceTool ?? (f.evidenceKind && methods[f.evidenceKind][0]);
}

function Badge({ finding }: { finding: Finding }) {
  return <span className={`badge ${finding.status}`}>
    {finding.status === "fail" ? finding.severity : statuses[finding.status][0]}
  </span>;
}

function CopyButton({ text, label, doneLabel = "Copied" }: { text: string; label: string; doneLabel?: string }) {
  const [state, setState] = useState<"" | "ok" | "fail">("");
  useEffect(() => {
    if (!state) return;
    const timer = setTimeout(() => setState(""), 2200);
    return () => clearTimeout(timer);
  }, [state]);
  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("ok");
    } catch {
      setState("fail");
    }
  }
  return <button type="button" className="secondary compact" onClick={handleCopy}>
    {state === "ok" ? <Check /> : <Copy />}
    <span aria-live="polite">{state === "ok" ? doneLabel : state === "fail" ? "Select text manually" : label}</span>
  </button>;
}

function Verdict({ report }: { report: CheckReport }) {
  const { overallStatus, summary } = report;
  const [title, Icon] = verdicts[overallStatus];
  const description = {
    fail: `${summary.failed} ${summary.failed === 1 ? "check" : "checks"} failed. Review the findings before deploying.`,
    pass: "Review coverage to see which checks ran and what remains untested.",
    incomplete: "Gate needs more information to complete the local checks.",
  };
  const meterLabel = `${summary.passed} passed, ${summary.failed} failed, ${summary.incomplete} incomplete, ${summary.skipped} skipped`;
  return <section aria-live="polite" className={`verdict glass ${overallStatus}`}>
    <GateArt status={overallStatus} />
    <div className="verdict-text">
      <div className="eyebrow"><Icon size={15} /> Gate verdict</div>
      <h2>{title}</h2>
      <p>{description[overallStatus]}</p>
      <div className="stats">
        {(["pass", "fail", "incomplete", "skipped"] as const).map(status => {
          const [name, Mark, key] = statuses[status];
          const value = summary[key];
          return <div key={status} className={`${status}${value === 0 ? " is-zero" : ""}`}>
            <span><Mark size={14} />{name}</span><strong>{value}</strong>
          </div>;
        })}
      </div>
      <Meter
        label={meterLabel}
        segments={[
          { key: "pass", value: summary.passed, className: "meter-pass" },
          { key: "fail", value: summary.failed, className: "meter-fail" },
          { key: "incomplete", value: summary.incomplete, className: "meter-incomplete" },
          { key: "skipped", value: summary.skipped, className: "meter-skipped" },
        ]}
      />
    </div>
  </section>;
}

function Coverage({ report, overview }: { report: CheckReport; overview: boolean }) {
  const entries = report.coverage ?? [];
  const visible = overview ? entries.slice(0, 5) : entries;
  const ran = entries.filter(e => e.status === "ran").length;
  const needs = entries.filter(e => e.status === "needs-configuration" || e.status === "incomplete").length;
  const notRun = entries.filter(e => e.status === "not-run" || e.status === "skipped").length;

  function row({ kind, tool, status, detail }: CheckCoverage, i: number) {
    const [label, Icon] = methods[kind];
    return <li key={i}>
      <div className="method">
        <Icon size={16} />
        <span>{tool ?? label}</span>
        <span className={`method-status ${status}`}>{coverageLabels[status]}</span>
      </div>
      {!overview && detail && <p>{detail}</p>}
    </li>;
  }

  return <>
    {!overview && entries.length > 0 && <div className="coverage-summary">
      <div className="coverage-metrics">
        <div className={`coverage-metric${ran === 0 ? " is-zero" : ""}`}>
          <span>Ran</span><strong>{ran}</strong>
        </div>
        <div className={`coverage-metric needs${needs === 0 ? " is-zero" : ""}`}>
          <span>Needs attention</span><strong className={needs === 0 ? "is-zero" : ""}>{needs}</strong>
        </div>
        <div className={`coverage-metric${notRun === 0 ? " is-zero" : ""}`}>
          <span>Not run / skipped</span><strong>{notRun}</strong>
        </div>
      </div>
      <div className="coverage-meter">
        <Meter
          label={`${ran} ran, ${needs} need attention, ${notRun} not run or skipped`}
          segments={[
            { key: "ran", value: ran, className: "meter-ran" },
            { key: "needs", value: needs, className: "meter-setup" },
            { key: "not-run", value: notRun, className: "meter-not-run" },
          ]}
        />
      </div>
    </div>}
    <ul className="methods">{visible.map(row)}</ul>
    {!entries.length && <p className="empty">Coverage unavailable.</p>}
    {!overview && <div className="limits">
      <div className="limits-header"><Info /><h3>Coverage limits</h3></div>
      <ul>{report.coverageLimits.map((text, i) => <li key={i}>{text}</li>)}</ul>
    </div>}
  </>;
}

function Details({
  finding: f,
  close,
  previousRun,
  nav,
}: {
  finding: Finding;
  close: () => void;
  previousRun?: boolean;
  nav?: { index: number; total: number; onPrev: () => void; onNext: () => void };
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => { dialog.current?.showModal(); }, []);
  useEffect(() => {
    if (!nav || nav.total <= 1) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT")) return;
      if (event.key === "ArrowLeft" && nav!.index > 0) {
        event.preventDefault();
        nav!.onPrev();
      } else if (event.key === "ArrowRight" && nav!.index < nav!.total - 1) {
        event.preventDefault();
        nav!.onNext();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [nav]);

  const locationText = source(f);
  const insight = buildFindingInsight(f);
  const hasStructuredEvidence = insight.facts.length > 0 || Boolean(insight.diff);

  return <dialog ref={dialog} onClose={close} aria-labelledby="finding-title"
    onClick={event => { if (event.target === dialog.current) dialog.current.close(); }}>
    <article className={f.status}>
      <header>
        <div className="detail-meta">
          <Badge finding={f} />
          <code>{f.ruleId}</code>
          <span className="meta-cat">{categoryLabels[f.category]}</span>
          {previousRun && <span className="badge neutral">Previous run</span>}
        </div>
        <div className="detail-actions">
          {nav && nav.total > 1 && <div className="detail-nav" role="group" aria-label="Browse findings">
            <button type="button" className="icon ghost" aria-label="Previous finding" disabled={nav.index <= 0} onClick={nav.onPrev}>
              <ChevronLeft />
            </button>
            <span className="detail-pos">{nav.index + 1}/{nav.total}</span>
            <button type="button" className="icon ghost" aria-label="Next finding" disabled={nav.index >= nav.total - 1} onClick={nav.onNext}>
              <ChevronRight />
            </button>
          </div>}
          <button type="button" className="icon ghost" aria-label="Close details" onClick={() => dialog.current?.close()}>
            <X />
          </button>
        </div>
      </header>

      <div className="detail-heading">
        <h2 id="finding-title">{f.title}</h2>
        {locationText && <div className="detail-location">
          <code>{locationText}</code>
          <CopyButton text={locationText} label="Copy path" />
        </div>}
      </div>

      <div className={`insight-verify${insight.verification.staticOnly ? " is-static" : ""}`}>
        <Info />
        <div>
          <strong>{insight.verification.label}</strong>
          <span>{insight.verification.note}</span>
        </div>
      </div>

      <div className="insight-impact">
        <h3>Why it matters</h3>
        <p>{insight.impact}</p>
      </div>

      {insight.facts.length > 0 && <dl className="insight-facts">
        {insight.facts.map((fact, idx) =>
          <div key={idx} className={fact.tone ? `tone-${fact.tone}` : undefined}>
            <dt>{fact.label}</dt>
            <dd className={fact.mono ? "mono" : undefined}>{fact.value}</dd>
          </div>
        )}
      </dl>}

      {insight.diff && <div className="insight-diff" role="group" aria-label="Current versus expected pattern">
        <div className="insight-diff-col is-current">
          <span className="insight-diff-label">{insight.diff.currentLabel}</span>
          <code>{insight.diff.currentValue}</code>
        </div>
        <div className="insight-diff-arrow" aria-hidden="true"><ArrowRight /></div>
        <div className="insight-diff-col is-expected">
          <span className="insight-diff-label">{insight.diff.expectedLabel}</span>
          <code>{insight.diff.expectedValue}</code>
        </div>
      </div>}

      <div className="detail-section">
        <h3>What to do next</h3>
        <ol className="insight-steps">
          {insight.steps.map((step, i) => <li key={i}>{step}</li>)}
        </ol>
        <div className="insight-cmd">
          <span className="insight-cmd-text"><Terminal /><code>{insight.verifyCommand}</code></span>
          <CopyButton text={insight.verifyCommand} label="Copy command" />
        </div>
      </div>

      {f.assistantPrompt && <div className="fix-card">
        <div className="detail-section">
          <header>
            <h3>Suggested fix prompt</h3>
            <CopyButton text={f.assistantPrompt} label="Copy fix prompt" />
          </header>
          <p>{f.assistantPrompt}</p>
        </div>
      </div>}

      <details className="raw-evidence" open={!hasStructuredEvidence}>
        <summary>
          <span>Raw evidence & summary</span>
          <ChevronDown />
        </summary>
        <div className="raw-evidence-body">
          <p className="detail-summary">{f.summary}</p>
          <div className="detail-section">
            <header>
              <h3>Evidence</h3>
              {f.evidence && <CopyButton text={f.evidence} label="Copy" />}
            </header>
            <pre>{f.evidence}</pre>
          </div>
        </div>
      </details>

      {insight.caveat && <p className="insight-caveat">{insight.caveat}</p>}
    </article>
  </dialog>;
}

function ComparisonRow({
  item,
  kind,
  onSelect,
}: {
  item: FailureComparisonItem;
  kind: "new" | "persistent" | "not-found";
  onSelect: (finding: Finding, previousRun: boolean) => void;
}) {
  const f = item.finding;
  const dupNote = formatDuplicateNote(item);
  const chipLabel = kind === "new" ? "New" : kind === "persistent" ? "Persistent" : (item.notFoundLabel ?? "Not found");
  const chipTone = kind === "new"
    ? "new"
    : kind === "persistent"
      ? "persistent"
      : item.notFoundReason === "absence-of-signal"
        ? "not-found"
        : "caution";
  const rowTone = kind === "new" ? "fail" : kind === "persistent" ? "incomplete" : "skipped";
  return <button type="button" className={`diff-row ${rowTone}`} onClick={() => onSelect(f, kind === "not-found")}>
    <span className="finding-content">
      <span className="meta">
        <span className={`badge ${chipTone}`}>{chipLabel}</span>
        <code>{f.ruleId}</code>
        {item.severityChanged
          ? <span className="diff-note">{item.severityChanged.from} → {item.severityChanged.to}</span>
          : f.status === "fail" && <span className="diff-note">{f.severity}</span>}
        {dupNote && <span className="diff-note">{dupNote}</span>}
        {item.fromExpandedCoverage && <span className="diff-note">Scope newly ran</span>}
      </span>
      <strong>{f.title}</strong>
      {source(f) && <code className="path" title={source(f)}>{source(f)}</code>}
      {kind === "not-found" && item.notFoundDetail && <span className="diff-detail">{item.notFoundDetail}</span>}
    </span>
    <ChevronRight />
  </button>;
}

function ComparisonCoverageRow({ entry }: { entry: CoverageComparisonEntry }) {
  const [label, Icon] = methods[entry.kind];
  const tone = entry.change === "reduced" || entry.change === "removed"
    ? "caution"
    : entry.change === "expanded" || entry.change === "added"
      ? "expanded"
      : entry.change === "changed"
        ? "persistent"
        : "neutral";
  return <li className="diff-coverage-row">
    <div className="method">
      <Icon size={16} />
      <span>{entry.tool ?? label}</span>
      {entry.duplicateCount && entry.duplicateCount > 1 && <span className="diff-note">×{entry.duplicateCount}</span>}
      <span className="diff-coverage-states">
        {formatCoverageStatus(entry.previousStatus)} → {formatCoverageStatus(entry.currentStatus)}
      </span>
      <span className={`badge ${tone}`}>{coverageChangeLabels[entry.change]}</span>
    </div>
  </li>;
}

function Comparison({
  comparison,
  expanded,
  setExpanded,
}: {
  comparison: ReportComparison;
  expanded: boolean;
  setExpanded: (next: boolean) => void;
}) {
  const [tab, setTab] = useState<ComparisonTab>("all");
  const [selected, setSelected] = useState<{ finding: Finding; previousRun: boolean }>();

  useEffect(() => { setSelected(undefined); }, [comparison.currentGeneratedAt]);

  const hasCoverageIssue = comparison.coverageStatus !== "comparable";
  const statusPill = hasCoverageIssue
    ? {
        label: comparison.coverageStatus === "incomparable" ? "Coverage incomparable" : "Coverage reduced",
        tone: "caution",
      }
    : comparison.identical
      ? { label: "No changes", tone: "neutral" }
      : comparison.verdictChanged
        ? {
            label: `${verdictLabels[comparison.previousOverallStatus]} → ${verdictLabels[comparison.currentOverallStatus]}`,
            tone: "neutral",
          }
        : { label: "Coverage matched", tone: "neutral" };

  const liveAnnouncement = comparison.identical
    ? "Rerun matched the previous run with no changes."
    : `Comparison ready: ${comparison.newFailures.length} new, ${comparison.persistentFailures.length} persistent, ${comparison.notFoundFailures.length} not found.${hasCoverageIssue ? ` ${comparison.coverageMessage}` : ""}`;

  function openTab(next: ComparisonTab) {
    if (expanded && tab === next) {
      setExpanded(false);
      return;
    }
    setTab(next);
    setExpanded(true);
  }

  const totalFailuresChanged = comparison.newFailures.length + comparison.persistentFailures.length + comparison.notFoundFailures.length;
  const changedCoverageCount = comparison.coverageChanges.filter(c => c.change !== "unchanged").length;

  return <section aria-label="Changes since previous run" className={`glass comparison${hasCoverageIssue ? " has-warning" : ""}`}>
    <div className="comparison-top">
      <div className="comparison-title">
        <div className="eyebrow neutral"><GitCompareArrows size={14} /> Since previous run</div>
        <div className="comparison-meta">
          <time dateTime={comparison.previousGeneratedAt}>{shortTimeFormat.format(new Date(comparison.previousGeneratedAt))}</time>
          <span aria-hidden="true">→</span>
          <time dateTime={comparison.currentGeneratedAt}>{shortTimeFormat.format(new Date(comparison.currentGeneratedAt))}</time>
          <span className={`badge ${statusPill.tone}`}>{statusPill.label}</span>
        </div>
      </div>
      <div className="comparison-metrics" role="group" aria-label="Failure change summary">
        <button type="button" className={`diff-stat${comparison.newFailures.length > 0 ? " is-new" : ""}`}
          onClick={() => openTab("new")} aria-pressed={expanded && tab === "new"}>
          <span>New</span><strong>{comparison.newFailures.length}</strong>
        </button>
        <button type="button" className={`diff-stat${comparison.persistentFailures.length > 0 ? " is-persistent" : ""}`}
          onClick={() => openTab("persistent")} aria-pressed={expanded && tab === "persistent"}>
          <span>Persistent</span><strong>{comparison.persistentFailures.length}</strong>
        </button>
        <button type="button" className={`diff-stat${comparison.notFoundFailures.length > 0 ? " is-not-found" : ""}`}
          onClick={() => openTab("not-found")} aria-pressed={expanded && tab === "not-found"}>
          <span>Not found</span><strong>{comparison.notFoundFailures.length}</strong>
        </button>
      </div>
      <button
        type="button"
        className="secondary comparison-toggle"
        aria-expanded={expanded}
        aria-controls="comparison-details"
        onClick={() => setExpanded(!expanded)}
      >
        <span>{expanded ? "Hide details" : "View details"}</span>
        {expanded ? <ChevronUp /> : <ChevronDown />}
      </button>
    </div>

    <span className="sr-only" aria-live="polite">{liveAnnouncement}</span>

    {comparison.warnings.length > 0 && <ul className="comparison-warnings" role="status">
      {comparison.warnings.map((warning, i) => <li key={i}><TriangleAlert size={14} /><span>{warning}</span></li>)}
    </ul>}

    <p className="comparison-caveat">{comparison.caveat}</p>

    {expanded && <div id="comparison-details" className="comparison-details">
      <div className="comparison-tabs" role="group" aria-label="Filter comparison details">
        {([
          ["all", "All", totalFailuresChanged],
          ["new", "New", comparison.newFailures.length],
          ["persistent", "Persistent", comparison.persistentFailures.length],
          ["not-found", "Not found", comparison.notFoundFailures.length],
          ["coverage", "Coverage", changedCoverageCount || comparison.coverageChanges.length],
        ] as const).map(([key, label, qty]) =>
          <button key={key} type="button" className="tab-pill" aria-pressed={tab === key} onClick={() => setTab(key)}>
            <span>{label}</span><span className="chip-count">{qty}</span>
          </button>
        )}
      </div>

      {tab !== "coverage" && <>
        {(tab === "all" || tab === "new") && comparison.newFailures.map(item =>
          <ComparisonRow key={`new-${item.key}-${item.occurrence}`} item={item} kind="new"
            onSelect={(finding, previousRun) => setSelected({ finding, previousRun })} />
        )}
        {(tab === "all" || tab === "not-found") && comparison.notFoundFailures.map(item =>
          <ComparisonRow key={`nf-${item.key}-${item.occurrence}`} item={item} kind="not-found"
            onSelect={(finding, previousRun) => setSelected({ finding, previousRun })} />
        )}
        {(tab === "all" || tab === "persistent") && comparison.persistentFailures.map(item =>
          <ComparisonRow key={`pers-${item.key}-${item.occurrence}`} item={item} kind="persistent"
            onSelect={(finding, previousRun) => setSelected({ finding, previousRun })} />
        )}
        {tab === "all" && totalFailuresChanged === 0 && <p className="empty diff-empty">No failures reported in either run.</p>}
        {tab === "new" && !comparison.newFailures.length && <p className="empty diff-empty">No new failures in this run.</p>}
        {tab === "persistent" && !comparison.persistentFailures.length && <p className="empty diff-empty">No persistent failures across both runs.</p>}
        {tab === "not-found" && !comparison.notFoundFailures.length && <p className="empty diff-empty">No previous failures disappeared in this run.</p>}
      </>}

      {(tab === "coverage" || (tab === "all" && changedCoverageCount > 0)) && <div className="diff-coverage">
        {tab === "all" && <h3>Coverage changes</h3>}
        {comparison.coverageChanges.length > 0
          ? <ul className="diff-coverage-list">
              {(tab === "coverage" ? comparison.coverageChanges : comparison.coverageChanges.filter(c => c.change !== "unchanged"))
                .map(entry => <ComparisonCoverageRow key={entry.key} entry={entry} />)}
            </ul>
          : <p className="empty diff-empty">Coverage metadata is unavailable in one or both reports.</p>}
      </div>}
    </div>}

    {selected && <Details finding={selected.finding} previousRun={selected.previousRun} close={() => setSelected(undefined)} />}
  </section>;
}

function Findings({
  report,
  overview,
  onViewAll,
}: {
  report: CheckReport;
  overview: boolean;
  onViewAll?: () => void;
}) {
  const [filter, setFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [selectedIndex, selectIndex] = useState<number>();
  const searchInput = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (overview) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key !== "/" || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (target && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable)) return;
      if (document.querySelector("dialog[open]")) return;
      event.preventDefault();
      searchInput.current?.focus();
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [overview]);

  const severities = [...new Set(report.findings.filter(f => f.status === "fail").map(f => f.severity))];
  const chipOptions: Array<{ key: string; label: string; count: number }> = [
    { key: "all", label: "All", count: report.findings.length },
    ...severities.map(level => ({
      key: level,
      label: `${level[0]?.toUpperCase()}${level.slice(1)}`,
      count: report.findings.filter(f => f.status === "fail" && f.severity === level).length,
    })),
    ...order
      .map(status => ({
        key: status,
        label: statuses[status][0],
        count: report.findings.filter(f => f.status === status).length,
      }))
      .filter(opt => opt.count > 0),
  ];

  const query = search.trim().toLowerCase();
  const matches = report.findings.filter(f => {
    if (overview) return f.status === "fail" || f.status === "incomplete";
    if (filter !== "all" && filter !== f.status && !(f.status === "fail" && f.severity === filter)) return false;
    if (!query) return true;
    return [f.title, source(f), f.ruleId, categoryLabels[f.category]].join(" ").toLowerCase().includes(query);
  }).sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));

  const visible = overview ? matches.slice(0, 4) : matches;
  const hasActiveFilter = filter !== "all" || query.length > 0;

  return <>
    {!overview && <div className="filters">
      <div className="filters-row">
        <label className="search-wrap">
          <Search />
          <input
            ref={searchInput}
            type="search"
            aria-label="Search findings"
            placeholder="Search title, file, rule or category"
            value={search}
            onChange={event => setSearch(event.target.value)}
          />
          {search
            ? <button type="button" className="icon ghost" aria-label="Clear search" onClick={() => setSearch("")}><X /></button>
            : <kbd className="kbd" aria-hidden="true">/</kbd>}
        </label>
        <span className="filter-summary" aria-live="polite">
          {matches.length} of {report.findings.length}
        </span>
      </div>
      <div className="filter-chips" role="group" aria-label="Filter findings by status or severity">
        {chipOptions.map(opt =>
          <button
            key={opt.key}
            type="button"
            className="tab-pill"
            aria-pressed={filter === opt.key}
            onClick={() => setFilter(opt.key)}
          >
            <span>{opt.label}</span>
            <span className="chip-count">{opt.count}</span>
          </button>
        )}
      </div>
    </div>}

    {visible.map((f, index) =>
      <button type="button" className={`finding ${f.status}`} key={index} onClick={() => selectIndex(index)}>
        <span className="finding-content">
          <span className="meta">
            <Badge finding={f} />
            <code>{f.ruleId}</code>
            <span className="meta-cat">{categoryLabels[f.category]}</span>
          </span>
          <strong>{f.title}</strong>
          {source(f) && <code className="path" title={source(f)}>{source(f)}</code>}
        </span>
        <ChevronRight />
      </button>
    )}

    {overview && matches.length > visible.length && onViewAll && <div className="panel-footer">
      <span>Showing {visible.length} of {matches.length} active findings</span>
      <button type="button" onClick={onViewAll}>View all <ArrowRight /></button>
    </div>}

    {!matches.length && <div className="empty empty-stack">
      {overview ? <ShieldCheck /> : <Search />}
      <p>{overview ? "No failed or incomplete checks." : "No results match these filters."}</p>
      {!overview && hasActiveFilter && <button type="button" className="secondary compact" onClick={() => { setFilter("all"); setSearch(""); }}>
        Clear filters
      </button>}
    </div>}

    {selectedIndex !== undefined && visible[selectedIndex] && <Details
      finding={visible[selectedIndex]!}
      close={() => selectIndex(undefined)}
      nav={{
        index: selectedIndex,
        total: visible.length,
        onPrev: () => selectIndex(i => (i !== undefined && i > 0 ? i - 1 : i)),
        onNext: () => selectIndex(i => (i !== undefined && i < visible.length - 1 ? i + 1 : i)),
      }}
    />}
  </>;
}

function download(report: CheckReport) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: "application/json" }));
  link.download = "luregate-local.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function App() {
  const [page, navigate] = useState<Page>("Overview");
  const [runState, setRunState] = useState<{
    history: ComparisonHistory;
    projectChanged: boolean;
    comparisonExpanded: boolean;
  }>({
    history: {},
    projectChanged: false,
    comparisonExpanded: false,
  });
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const { history, projectChanged, comparisonExpanded } = runState;
  const setComparisonExpanded = (next: boolean) =>
    setRunState(prev => (prev.comparisonExpanded === next ? prev : { ...prev, comparisonExpanded: next }));
  const report = history.current;
  const comparison = compareReports(history.previous, history.current);

  async function run() {
    setBusy(true);
    setError("");
    try {
      if (!token) throw new Error();
      const response = await fetch("/api/report", { method: "POST", headers: { Authorization: `Bearer ${token}` } });
      if (!response.ok) throw new Error();
      const data: unknown = await response.json();
      if (!isValidReport(data)) throw new Error();
      setRunState(prev => {
        const changed = Boolean(prev.history.current && !isSameProject(prev.history.current, data));
        return {
          history: recordValidReport(prev.history, data),
          projectChanged: changed,
          comparisonExpanded: changed ? false : prev.comparisonExpanded,
        };
      });
    } catch {
      setError(
        history.current
          ? "Could not re-run local checks. Showing the previous valid report. Check that the server is running and try again."
          : "Could not load a local report. Check that the server is running and open the full private URL from your terminal.",
      );
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => { void run(); }, []);

  const overview = page === "Overview";
  const accessDiff = page === "Access diff";
  const count = report ? report.summary.failed + report.summary.incomplete : 0;
  const countTone = report?.summary.failed ? " has-fail" : report?.summary.incomplete ? " has-incomplete" : "";
  const coverageEntries = report?.coverage ?? [];
  const ranCount = coverageEntries.filter(c => c.status === "ran").length;
  const activeFindingsCount = report ? report.findings.filter(f => f.status === "fail" || f.status === "incomplete").length : 0;

  return <>
    <header className="top">
      <div className="wrap">
        <div className="identity">
          <div className="brand"><img src="/logo.svg" width="25" height="25" alt="" />Luregate</div>
          {report && <div className="project" title={report.targetDir}><FolderGit2 /><span>{report.projectName}</span></div>}
        </div>
        <div className="toolbar">
          <span className="local"><span className="local-dot" aria-hidden="true" />Local only</span>
          <button type="button" className="secondary export" disabled={!report || busy} onClick={() => report && download(report)} aria-label="Export JSON report">
            <Download /><span>Export JSON</span>
          </button>
        </div>
        <nav aria-label="Report">
          {(Object.keys(pages) as Page[]).map(name => {
            const Icon = pages[name];
            return <button type="button" key={name} onClick={() => navigate(name)} aria-current={page === name ? "page" : undefined}>
              <Icon />{name}{name === "Findings" && !!count && <span className={`count${countTone}`}>{count}</span>}
            </button>;
          })}
        </nav>
      </div>
    </header>

    <main className="wrap">
      {accessDiff ? (
        <div key="Access diff" className="view-enter">
          <AccessCompareView />
        </div>
      ) : <>
      <div className="heading">
        <div>
          <h1>{overview ? "Gate overview" : page}</h1>
          {report && <div className="heading-meta">
            <span><Clock3 />Last run <time dateTime={report.generatedAt}>{timeFormat.format(new Date(report.generatedAt))}</time></span>
            {coverageEntries.length > 0 && <span className="ratio">{ranCount}/{coverageEntries.length} checks ran</span>}
          </div>}
        </div>
        <button type="button" className="primary" onClick={run} disabled={busy}>
          {busy ? <LoaderCircle className="spin" /> : <Play fill="currentColor" />} {busy ? "Running…" : "Run checks"}
        </button>
      </div>

      {busy && !report && <p className="glass empty" role="status">Running local checks…</p>}
      {error && (report
        ? <p role="alert" className="rerun-error"><TriangleAlert /><span>{error}</span></p>
        : <p role="alert" className="glass empty">{error}</p>)}

      {report && <div key={page} className="view-enter" aria-busy={busy}>
        {overview && <Verdict report={report} />}
        {overview && (comparison
          ? <Comparison comparison={comparison} expanded={comparisonExpanded} setExpanded={setComparisonExpanded} />
          : <p className="comparison-hint" role="status">
              <GitCompareArrows />
              <span>
                {projectChanged
                  ? "Project changed — comparison baseline reset for this project."
                  : "Run checks again after a change to compare results in this tab."}
              </span>
            </p>)}
        <div className={overview ? "panels" : ""}>
          {page !== "Coverage" && <section className="glass">
            {overview && <header>
              <div className="panel-title">
                <h2>Findings</h2>
                {activeFindingsCount > 0 && <span className="panel-count">{activeFindingsCount}</span>}
              </div>
              <button type="button" onClick={() => navigate("Findings")}>View all <ArrowRight /></button>
            </header>}
            <Findings report={report} overview={overview} onViewAll={() => navigate("Findings")} key={page + report.generatedAt} />
          </section>}
          {page !== "Findings" && <section className="glass">
            {overview && <header>
              <div className="panel-title">
                <h2>Coverage</h2>
                {coverageEntries.length > 0 && <span className="panel-count">{ranCount}/{coverageEntries.length}</span>}
              </div>
              <button type="button" onClick={() => navigate("Coverage")}>Details <ArrowRight /></button>
            </header>}
            <Coverage report={report} overview={overview} />
            {overview && coverageEntries.length > 5 && <div className="panel-footer">
              <span>Showing 5 of {coverageEntries.length} checks</span>
              <button type="button" onClick={() => navigate("Coverage")}>Details <ArrowRight /></button>
            </div>}
          </section>}
        </div>
        <footer>
          <span>Luregate v{report.toolVersion}</span>
          <span>Built-in offline checks only</span>
        </footer>
      </div>}
      </>}
    </main>
  </>;
}

createRoot(document.getElementById("root")!).render(<App />);
