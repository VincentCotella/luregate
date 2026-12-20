import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ArrowRight, Check, ChevronRight, CircleAlert, CircleCheck, CircleDashed, CircleX,
  Clock3, Copy, Database, Download, FileCode2, FileKey2, FolderGit2, Globe, LayoutDashboard,
  ListFilter, LoaderCircle, Monitor, Play, ScanLine, Search, Settings2, ShieldAlert,
  ShieldCheck, ShieldX, TriangleAlert, X, type LucideIcon,
} from "lucide-react";
import type { CheckCoverage, CheckEvidenceKind, CheckReport, Finding, FindingStatus } from "@luregate/core";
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

function Details({ finding: f, close }: { finding: Finding; close: () => void }) {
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
        <button className="icon" aria-label="Close details" onClick={() => dialog.current?.close()}><X /></button>
      </header>
      <h2 id="finding-title">{f.title}</h2>
      <code>{source(f)}</code>
      <p>{f.summary}</p>
      <h3>Evidence</h3>
      <pre>{f.evidence}</pre>
      {f.assistantPrompt && <>
        <header><h3>Suggested fix</h3><button className="secondary" onClick={copy}>
          {result === "Copied" ? <Check /> : <Copy />}<span aria-live="polite">{result || "Copy fix prompt"}</span>
        </button></header>
        <p>{f.assistantPrompt}</p>
      </>}
    </article>
  </dialog>;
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
  const [report, setReport] = useState<CheckReport>();
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");
  async function run() {
    setBusy(true);
    setError("");
    try {
      if (!token) throw new Error();
      const response = await fetch("/api/report", { method: "POST", headers: { Authorization: `Bearer ${token}` } });
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (data.contractVersion !== "1.0" || !Object.hasOwn(verdicts, data.overallStatus) || !Array.isArray(data.findings)) throw new Error();
      setReport(data);
    } catch {
      setReport(undefined);
      setError("Could not load a local report. Check that the server is running and open the full private URL from your terminal.");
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
          <button className="secondary export" disabled={!report || busy} onClick={() => report && download(report)} aria-label="Export JSON report">
            <Download /><span>Export JSON</span>
          </button>
        </div>
        <nav aria-label="Report">
          {(Object.keys(pages) as Page[]).map(name => {
            const Icon = pages[name];
            return <button key={name} onClick={() => navigate(name)} aria-current={page === name ? "page" : undefined}>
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
        <button className="primary" onClick={run} disabled={busy}>
          {busy ? <LoaderCircle className="spin"/> : <Play fill="currentColor" />} {busy ? "Running…" : "Run checks"}
        </button>
      </div>
      {busy && !report && <p className="glass empty" role="status">Running local checks…</p>}
      {error && <p role="alert" className="glass empty">{error}</p>}
      {report && <div aria-busy={busy}>
        {overview && <Verdict report={report} />}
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
