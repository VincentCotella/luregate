import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ArrowRight, Check, ChevronDown, ChevronRight, CircleAlert, CircleCheck, CircleDashed, CircleX,
  Clock3, Copy, Database, Download, FileCode2, FileKey2, FolderGit2, GitCompareArrows, Globe,
  LayoutDashboard, ListFilter, LoaderCircle, Monitor, Play, ScanLine, Search, Settings2,
  ShieldAlert, ShieldCheck, ShieldX, TriangleAlert, X, type LucideIcon,
} from "lucide-react";
import type { CheckCoverage, CheckEvidenceKind, CheckReport, Finding, FindingStatus } from "@luregate/core";
import {
  compareReports, isSameProject, recordValidReport,
  type ComparisonHistory, type CoverageComparisonEntry, type FailureComparisonItem, type ReportComparison,
} from "../src/ui-comparison.js";
import { GateArt } from "./gate-art.js";
import "./app.css";

const pages = { Overview: LayoutDashboard, Findings: TriangleAlert, Coverage: ScanLine };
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
const coverageLabels = {
  ran: "Ran", "not-run": "Not run", "needs-configuration": "Needs setup",
  skipped: "Skipped", incomplete: "Incomplete",
};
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

function Verdict({ report }: { report: CheckReport }) {
  const { overallStatus, summary } = report;
  const [title, Icon] = verdicts[overallStatus];
  const description = {
    fail: `${summary.failed} ${summary.failed === 1 ? "check" : "checks"} failed. Review the findings before deploying.`,
    pass: "Review coverage to see which checks ran and what remains untested.",
    incomplete: "Gate needs more information to complete the local checks.",
  };
  return <section aria-live="polite" className={`verdict glass ${overallStatus}`}>
    <GateArt status={overallStatus} />
    <div className="verdict-text">
      <div className="eyebrow"><Icon size={17} /> Gate verdict</div>
      <h2>{title}</h2>
      <p>{description[overallStatus]}</p>
      <div className="stats">
        {(["pass", "fail", "incomplete", "skipped"] as const).map(status => {
          const [name, Mark, key] = statuses[status];
          return <div key={status} className={status}>
            <span><Mark size={15} />{name}</span><strong>{summary[key]}</strong>
          </div>;
        })}
      </div>
    </div>
  </section>;
}

function Coverage({ report, overview }: { report: CheckReport; overview: boolean }) {
  const entries = report.coverage ?? [];
  function row({ kind, tool, status, detail }: CheckCoverage, i: number) {
    const [label, Icon] = methods[kind];
    return <li key={i}>
      <div className="method"><Icon size={17} />{tool ?? label}
        <span className={`method-status ${status}`}>{coverageLabels[status]}</span>
      </div>
      {!overview && detail && <p>{detail}</p>}
    </li>;
  }
  return <>
    <ul className="methods">{(overview ? entries.slice(0, 5) : entries).map(row)}</ul>
    {!entries.length && <p className="empty">Coverage unavailable.</p>}
    {!overview && <div className="limits"><h3>Coverage limits</h3>
      <ul>{report.coverageLimits.map((text, i) => <li key={i}>{text}</li>)}</ul>
    </div>}
  </>;
}

function source(f: Finding) {
  return f.file ? f.file + (f.line ? `:${f.line}` : "") : f.sourceTool ?? (f.evidenceKind && methods[f.evidenceKind][0]);
}

function Badge({ finding }: { finding: Finding }) {
  return <span className={`badge ${finding.status}`}>
    {finding.status === "fail" ? finding.severity : statuses[finding.status][0]}
  </span>;
}

const coverageChangeLabels = {
  unchanged: "Unchanged",
  reduced: "Reduced",
  expanded: "Expanded",
  changed: "Changed",
  removed: "Removed",
  added: "Added",
} as const;
const shortTimeFormat = new Intl.DateTimeFormat("en", { timeStyle: "medium" });
const verdictLabels = {
  fail: "Failed",
  pass: "Passed",
  incomplete: "Incomplete",
} as const;

type ComparisonTab = "all" | "new" | "persistent" | "not-found" | "coverage";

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

function Details({ finding: f, close, previousRun }: { finding: Finding; close: () => void; previousRun?: boolean }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [result, setResult] = useState("");
  useEffect(() => { dialog.current?.showModal(); }, []);
  async function copy() {
    try {
      await navigator.clipboard.writeText(f.assistantPrompt!);
      setResult("Copied");
    } catch {
      setResult("Select and copy the prompt below");
    }
  }
  return <dialog ref={dialog} onClose={close} aria-labelledby="finding-title"
    onClick={event => { if (event.target === dialog.current) dialog.current.close(); }}>
    <article>
      <header><Badge finding={f} /><code>{f.ruleId}</code>
        {previousRun && <span className="pill neutral">Previous run</span>}
        <button type="button" className="icon" aria-label="Close details" onClick={() => dialog.current?.close()}><X /></button>
      </header>
      <h2 id="finding-title">{f.title}</h2>
      <code>{source(f)}</code>
      <p>{f.summary}</p>
      <h3>Evidence</h3>
      <pre>{f.evidence}</pre>
      {f.assistantPrompt && <>
        <header><h3>Suggested fix</h3><button type="button" className="secondary" onClick={copy}>
          {result === "Copied" ? <Check /> : <Copy />}<span aria-live="polite">{result || "Copy fix prompt"}</span>
        </button></header>
        <p>{f.assistantPrompt}</p>
      </>}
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
  return <button type="button" className="diff-row" onClick={() => onSelect(f, kind === "not-found")}>
    <span className="finding-content">
      <span className="meta">
        <span className={`pill ${chipTone}`}>{chipLabel}</span>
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
      <span className={`pill ${tone}`}>{coverageChangeLabels[entry.change]}</span>
    </div>
  </li>;
}

function Comparison({ comparison }: { comparison: ReportComparison }) {
  const [expanded, setExpanded] = useState(false);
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
        <div className="eyebrow neutral"><GitCompareArrows size={15} /> Since previous run</div>
        <div className="comparison-meta">
          <time dateTime={comparison.previousGeneratedAt}>{shortTimeFormat.format(new Date(comparison.previousGeneratedAt))}</time>
          <span aria-hidden="true">→</span>
          <time dateTime={comparison.currentGeneratedAt}>{shortTimeFormat.format(new Date(comparison.currentGeneratedAt))}</time>
          <span className={`pill ${statusPill.tone}`}>{statusPill.label}</span>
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
        onClick={() => setExpanded(value => !value)}
      >
        <span>{expanded ? "Hide details" : "View details"}</span>
        <ChevronDown className={expanded ? "rotated" : ""} />
      </button>
    </div>

    <span className="sr-only" aria-live="polite">{liveAnnouncement}</span>

    {comparison.warnings.length > 0 && <ul className="comparison-warnings" role="status">
      {comparison.warnings.map((warning, i) => <li key={i}><TriangleAlert size={15} /><span>{warning}</span></li>)}
    </ul>}

    <p className="comparison-caveat">{comparison.caveat}</p>

    {expanded && <div id="comparison-details" className="comparison-details">
      <div className="comparison-tabs" role="group" aria-label="Filter comparison details">
        {([
          ["all", `All (${totalFailuresChanged})`],
          ["new", `New (${comparison.newFailures.length})`],
          ["persistent", `Persistent (${comparison.persistentFailures.length})`],
          ["not-found", `Not found (${comparison.notFoundFailures.length})`],
          ["coverage", `Coverage (${changedCoverageCount || comparison.coverageChanges.length})`],
        ] as const).map(([key, label]) =>
          <button key={key} type="button" className="tab-pill" aria-pressed={tab === key} onClick={() => setTab(key)}>
            {label}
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

function Findings({ report, overview }: { report: CheckReport; overview: boolean }) {
  const [filter, setFilter] = useState("all");
  const severities = [...new Set(report.findings.filter(f => f.status === "fail").map(f => f.severity))];
  const [search, setSearch] = useState("");
  const [selected, select] = useState<Finding>();
  const matches = report.findings.filter(f => {
    if (overview) return f.status === "fail" || f.status === "incomplete";
    if (filter !== "all" && filter !== f.status && !(f.status === "fail" && f.severity === filter)) return false;
    return [f.title, source(f), f.ruleId].join(" ").toLowerCase().includes(search.trim().toLowerCase());
  }).sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status));
  return <>
    {!overview && <div className="filters">
      <label><Search /><input type="search" aria-label="Search findings" placeholder="Search title, file or rule" value={search}
        onChange={event => setSearch(event.target.value)} /></label>
      <label><ListFilter /><select value={filter} aria-label="Filter results" onChange={event => setFilter(event.target.value)}>
        <option value="all">All results</option>
        {severities.map(level => <option key={level} value={level}>{level[0]?.toUpperCase()}{level.slice(1)} failures</option>)}
        {order.map(status => <option key={status} value={status}>{statuses[status][0]}</option>)}
      </select></label>
    </div>}
    {(overview ? matches.slice(0, 4) : matches).map((f, index) =>
      <button className="finding" key={index} onClick={() => select(f)}>
        <span className="finding-content">
          <span className="meta"><Badge finding={f}/><code>{f.ruleId}</code></span>
          <strong>{f.title}</strong>
          <code className="path" title={source(f)}>{source(f)}</code>
        </span>
        <ChevronRight />
      </button>
    )}
    {!matches.length && <p className="empty">{overview ? "No failed or incomplete checks." : "No results match these filters."}</p>}
    {selected && <Details finding={selected} close={() => select(undefined)} />}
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
  const [runState, setRunState] = useState<{ history: ComparisonHistory; projectChanged: boolean }>({
    history: {},
    projectChanged: false,
  });
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  const { history, projectChanged } = runState;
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
      setRunState(prev => ({
        history: recordValidReport(prev.history, data),
        projectChanged: Boolean(prev.history.current && !isSameProject(prev.history.current, data)),
      }));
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
  const count = report && report.summary.failed + report.summary.incomplete;
  return <>
    <header className="top">
      <div className="wrap">
        <div className="identity">
          <div className="brand"><img src="/logo.svg" width="27" height="27" alt="" />Luregate</div>
          {report && <div className="project" title={report.targetDir}><FolderGit2 /><span>{report.projectName}</span></div>}
        </div>
        <div className="toolbar">
          <span className="local"><Monitor />Local only</span>
          <button type="button" className="secondary export" disabled={!report || busy} onClick={() => report && download(report)} aria-label="Export JSON report">
            <Download /><span>Export JSON</span>
          </button>
        </div>
        <nav aria-label="Report">
          {(Object.keys(pages) as Page[]).map(name => {
            const Icon = pages[name];
            return <button type="button" key={name} onClick={() => navigate(name)} aria-current={page === name ? "page" : undefined}>
              <Icon />{name}{name === "Findings" && !!count && <span className="count">{count}</span>}
            </button>;
          })}
        </nav>
      </div>
    </header>
    <main className="wrap">
      <div className="heading">
        <div>
          <h1>{overview ? "Gate overview" : page}</h1>
          {report && <p><Clock3 />Last run <time dateTime={report.generatedAt}>{timeFormat.format(new Date(report.generatedAt))}</time></p>}
        </div>
        <button type="button" className="primary" onClick={run} disabled={busy}>
          {busy ? <LoaderCircle className="spin"/> : <Play fill="currentColor" />} {busy ? "Running…" : "Run checks"}
        </button>
      </div>
      {busy && !report && <p className="glass empty" role="status">Running local checks…</p>}
      {error && (report
        ? <p role="alert" className="rerun-error"><TriangleAlert /><span>{error}</span></p>
        : <p role="alert" className="glass empty">{error}</p>)}
      {report && <div aria-busy={busy}>
        {overview && <Verdict report={report} />}
        {overview && (comparison
          ? <Comparison comparison={comparison} />
          : <p className="comparison-hint" role="status">
              {projectChanged
                ? "Project changed — comparison baseline reset for this project."
                : "Run checks again after a change to compare results in this tab."}
            </p>)}
        <div className={overview ? "panels" : ""}>
          {page !== "Coverage" && <section className="glass">
            {overview && <header><h2>Findings</h2>
              <button onClick={() => navigate("Findings")}>View all <ArrowRight /></button>
            </header>}
            <Findings report={report} overview={overview} key={page + report.generatedAt}/>
          </section>}
          {page !== "Findings" && <section className="glass">
            {overview && <header><h2>Coverage</h2>
              <button onClick={() => navigate("Coverage")}>Details <ArrowRight /></button>
            </header>}
            <Coverage report={report} overview={overview} />
          </section>}
        </div>
        <footer><span>Luregate v{report.toolVersion}</span><span>Built-in offline checks only</span></footer>
      </div>}
    </main>
  </>;
}

createRoot(document.getElementById("root")!).render(<App />);
