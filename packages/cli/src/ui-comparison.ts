import type { CheckCoverage, CheckEvidenceKind, CheckReport, CheckStatus, Finding, FindingCategory, Severity } from "@luregate/core";

export type CoverageComparisonStatus = "comparable" | "reduced" | "incomparable";

export type CoverageChangeKind = "unchanged" | "reduced" | "expanded" | "changed" | "removed" | "added";

export type NotFoundReason =
  | "coverage-incomparable"
  | "check-incomplete"
  | "check-skipped"
  | "check-not-run"
  | "check-disappeared"
  | "absence-of-signal";

export interface ComparisonHistory {
  previous?: CheckReport;
  current?: CheckReport;
}

export interface FailureComparisonItem {
  key: string;
  occurrence: number;
  previousCount: number;
  currentCount: number;
  finding: Finding;
  previousFinding?: Finding;
  severityChanged?: { from: Severity; to: Severity };
  fromExpandedCoverage?: boolean;
  notFoundReason?: NotFoundReason;
  notFoundLabel?: string;
  notFoundDetail?: string;
}

export interface CoverageComparisonEntry {
  key: string;
  kind: CheckEvidenceKind;
  tool?: string;
  previousStatus?: CheckCoverage["status"];
  currentStatus?: CheckCoverage["status"];
  change: CoverageChangeKind;
  duplicateCount?: number;
}

export interface ReportComparison {
  projectName: string;
  previousGeneratedAt: string;
  currentGeneratedAt: string;
  previousOverallStatus: CheckStatus;
  currentOverallStatus: CheckStatus;
  verdictChanged: boolean;
  identical: boolean;
  summaryDelta: {
    failed: number;
    passed: number;
    incomplete: number;
    skipped: number;
  };
  newFailures: FailureComparisonItem[];
  persistentFailures: FailureComparisonItem[];
  notFoundFailures: FailureComparisonItem[];
  coverageStatus: CoverageComparisonStatus;
  coverageMessage: string;
  coverageChanges: CoverageComparisonEntry[];
  warnings: string[];
  caveat: string;
}

const WEAKEST_COVERAGE_ORDER: CheckCoverage["status"][] = [
  "incomplete",
  "skipped",
  "needs-configuration",
  "not-run",
  "ran",
];

function normalizeDir(value: string): string {
  const slashed = value.trim().replace(/\\/g, "/");
  if (slashed === "/") return "/";
  return slashed.replace(/\/+$/, "");
}

function normalizePath(filePath: string | undefined): string {
  if (typeof filePath !== "string") return "";
  const trimmed = filePath.trim();
  if (!trimmed) return "";
  const slashed = trimmed.replace(/\\/g, "/");
  const isAbsolute = slashed.startsWith("/");
  const segments: string[] = [];
  for (const segment of slashed.split("/")) {
    if (!segment || segment === ".") continue;
    if (segment === "..") {
      if (segments.length > 0 && segments[segments.length - 1] !== "..") {
        segments.pop();
      } else if (!isAbsolute) {
        segments.push("..");
      }
      continue;
    }
    segments.push(segment);
  }
  return (isAbsolute ? "/" : "") + segments.join("/");
}

function resolveEvidenceKind(category: FindingCategory, evidenceKind?: CheckEvidenceKind): CheckEvidenceKind {
  if (evidenceKind) return evidenceKind;
  switch (category) {
    case "rls": return "static-sql";
    case "secrets": return "secret-scan";
    case "api-auth": return "http-status";
    case "scanner": return "external-scanner";
    case "config": return "configuration";
  }
}

export function projectIdentity(report: Pick<CheckReport, "targetDir" | "projectName">): string {
  return JSON.stringify([normalizeDir(report.targetDir), report.projectName.trim()]);
}

export function isSameProject(a: Pick<CheckReport, "targetDir" | "projectName">, b: Pick<CheckReport, "targetDir" | "projectName">): boolean {
  return projectIdentity(a) === projectIdentity(b);
}

/**
 * Keeps at most the two most recent valid reports for the active project in tab memory.
 * Switching projects discards the previous baseline so cross-project diffs are never shown.
 */
export function recordValidReport(history: ComparisonHistory, next: CheckReport): ComparisonHistory {
  if (!history.current || !isSameProject(history.current, next)) {
    return { current: next };
  }
  return { previous: history.current, current: next };
}

/**
 * Builds a deterministic, secret-free matching key for a finding.
 * Never incorporates raw evidence prose, assistant prompts, timestamps, or target directories.
 */
export function findingComparisonKey(finding: Finding): string {
  return JSON.stringify([
    finding.ruleId.trim(),
    finding.category,
    finding.sourceTool?.trim() || "luregate",
    resolveEvidenceKind(finding.category, finding.evidenceKind),
    normalizePath(finding.file),
    finding.line ?? null,
    finding.title.trim(),
  ]);
}

function coverageEntryKey(entry: CheckCoverage): string {
  return JSON.stringify([entry.kind, entry.tool?.trim() ?? ""]);
}

function coverageKindOnlyKey(kind: CheckEvidenceKind): string {
  return JSON.stringify([kind, ""]);
}

function aggregateCoverage(entries: CheckCoverage[]): Map<string, { entry: CheckCoverage; count: number }> {
  const map = new Map<string, { entry: CheckCoverage; count: number }>();
  for (const entry of entries) {
    const key = coverageEntryKey(entry);
    const existing = map.get(key);
    if (!existing) {
      map.set(key, { entry, count: 1 });
      continue;
    }
    const existingRank = WEAKEST_COVERAGE_ORDER.indexOf(existing.entry.status);
    const nextRank = WEAKEST_COVERAGE_ORDER.indexOf(entry.status);
    map.set(key, {
      entry: nextRank < existingRank ? entry : existing.entry,
      count: existing.count + 1,
    });
  }
  return map;
}

function findCoverageEntry(
  coverageMap: Map<string, { entry: CheckCoverage; count: number }> | undefined,
  finding: Finding,
): CheckCoverage | undefined {
  if (!coverageMap) return undefined;
  const kind = resolveEvidenceKind(finding.category, finding.evidenceKind);
  const tool = finding.sourceTool?.trim() ?? "";
  const exact = coverageMap.get(JSON.stringify([kind, tool]));
  if (exact) return exact.entry;
  if (tool) {
    const fallback = coverageMap.get(coverageKindOnlyKey(kind));
    if (fallback) return fallback.entry;
  }
  return undefined;
}

function groupByKey(findings: Finding[]): Map<string, Finding[]> {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const key = findingComparisonKey(finding);
    const list = groups.get(key);
    if (list) list.push(finding);
    else groups.set(key, [finding]);
  }
  return groups;
}

function sameScope(candidate: Finding, target: Finding): boolean {
  const candidateKind = resolveEvidenceKind(candidate.category, candidate.evidenceKind);
  const targetKind = resolveEvidenceKind(target.category, target.evidenceKind);
  if (candidateKind !== targetKind) return false;
  const targetTool = target.sourceTool?.trim();
  if (targetTool && candidate.sourceTool?.trim() && candidate.sourceTool.trim() !== targetTool) {
    return false;
  }
  return true;
}

function sameScopeAndFile(candidate: Finding, target: Finding): boolean {
  if (!sameScope(candidate, target)) return false;
  const targetFile = normalizePath(target.file);
  if (!targetFile) return true;
  return normalizePath(candidate.file) === targetFile;
}

function classifyNotFound(
  finding: Finding,
  previous: CheckReport,
  current: CheckReport,
  currentCoverage: Map<string, { entry: CheckCoverage; count: number }> | undefined,
  currentGroups: {
    incomplete: Map<string, Finding[]>;
    skipped: Map<string, Finding[]>;
  },
  key: string,
): { reason: NotFoundReason; label: string; detail: string } {
  if (!Array.isArray(previous.coverage) || !Array.isArray(current.coverage)) {
    return {
      reason: "coverage-incomparable",
      label: "Coverage incomparable",
      detail: "Coverage data is missing from one or both reports, so Gate cannot confirm this check ran again.",
    };
  }

  if (currentGroups.incomplete.has(key)) {
    return {
      reason: "check-incomplete",
      label: "Now incomplete",
      detail: "This check is incomplete in the current run. Do not treat this failure as fixed.",
    };
  }

  if (currentGroups.skipped.has(key)) {
    return {
      reason: "check-skipped",
      label: "Now skipped",
      detail: "This check was skipped in the current run. Do not treat this failure as fixed.",
    };
  }

  const coverageEntry = findCoverageEntry(currentCoverage, finding);
  if (!coverageEntry) {
    return {
      reason: "check-disappeared",
      label: "Check missing",
      detail: "No coverage entry remains for this check in the current run. Do not treat this failure as fixed.",
    };
  }

  if (coverageEntry.status === "skipped") {
    return {
      reason: "check-skipped",
      label: "Check skipped",
      detail: "This check's scope was skipped in the current run. Do not treat this failure as fixed.",
    };
  }

  if (coverageEntry.status === "incomplete") {
    return {
      reason: "check-incomplete",
      label: "Check incomplete",
      detail: "This check's scope is incomplete in the current run. Do not treat this failure as fixed.",
    };
  }

  if (coverageEntry.status === "needs-configuration" || coverageEntry.status === "not-run") {
    return {
      reason: "check-not-run",
      label: "Check not run",
      detail: `This check's scope is "${coverageEntry.status}" in the current run. Do not treat this failure as fixed.`,
    };
  }

  const scopeIncomplete = current.findings.some(f => f.status === "incomplete" && sameScopeAndFile(f, finding));
  if (scopeIncomplete) {
    return {
      reason: "check-incomplete",
      label: "Scope incomplete",
      detail: "A check for this scope and file is incomplete in the current run. Do not treat this failure as fixed.",
    };
  }

  const scopeSkipped = current.findings.some(f => f.status === "skipped" && sameScopeAndFile(f, finding));
  if (scopeSkipped) {
    return {
      reason: "check-skipped",
      label: "Scope skipped",
      detail: "A check for this scope and file was skipped in the current run. Do not treat this failure as fixed.",
    };
  }

  const hasAnyCurrentInScope = current.findings.some(f => {
    if (!sameScope(f, finding)) return false;
    const kind = resolveEvidenceKind(finding.category, finding.evidenceKind);
    if (kind === "static-sql" && f.file && finding.file) {
      return normalizePath(f.file) === normalizePath(finding.file);
    }
    return true;
  });
  if (!hasAnyCurrentInScope) {
    return {
      reason: "check-disappeared",
      label: "Check not reported",
      detail: "No finding for this check remains in the current run. Do not treat this failure as fixed.",
    };
  }

  const kind = resolveEvidenceKind(finding.category, finding.evidenceKind);
  if (kind === "secret-scan") {
    return {
      reason: "absence-of-signal",
      label: "Not reported",
      detail: "Not reported while secret scan ran. Absence of signal does not prove a fix or a revoked secret.",
    };
  }
  if (kind === "static-sql") {
    return {
      reason: "absence-of-signal",
      label: "Not reported",
      detail: "Not reported while static SQL analysis ran. No live database test verified access rules.",
    };
  }
  return {
    reason: "absence-of-signal",
    label: "Not reported",
    detail: "Not reported while this check scope ran. Absence of signal does not prove a fix.",
  };
}

function compareCoverage(previous: CheckReport, current: CheckReport): {
  status: CoverageComparisonStatus;
  message: string;
  changes: CoverageComparisonEntry[];
  previousMap?: Map<string, { entry: CheckCoverage; count: number }>;
  currentMap?: Map<string, { entry: CheckCoverage; count: number }>;
  expandedKeys: Set<string>;
} {
  if (!Array.isArray(previous.coverage) || !Array.isArray(current.coverage)) {
    return {
      status: "incomparable",
      message: "Coverage is incomparable because coverage metadata is missing from one or both reports.",
      changes: [],
      expandedKeys: new Set(),
    };
  }

  const previousMap = aggregateCoverage(previous.coverage);
  const currentMap = aggregateCoverage(current.coverage);
  const allKeys = [...new Set([...previousMap.keys(), ...currentMap.keys()])].sort();
  const changes: CoverageComparisonEntry[] = [];
  const expandedKeys = new Set<string>();
  let hasReduced = false;
  let hasRemovedRan = false;
  let hasAddedOrRemoved = false;

  for (const key of allKeys) {
    const prev = previousMap.get(key);
    const curr = currentMap.get(key);
    const sample = curr?.entry ?? prev!.entry;
    const prevStatus = prev?.entry.status;
    const currStatus = curr?.entry.status;
    const duplicateCount = Math.max(prev?.count ?? 0, curr?.count ?? 0);

    let change: CoverageChangeKind = "unchanged";
    if (!curr) {
      hasAddedOrRemoved = true;
      if (prevStatus === "ran") {
        hasRemovedRan = true;
        change = "reduced";
      } else {
        change = "removed";
      }
    } else if (!prev) {
      hasAddedOrRemoved = true;
      if (currStatus === "ran") {
        change = "expanded";
        expandedKeys.add(key);
      } else {
        change = "added";
      }
    } else if (prevStatus === "ran" && currStatus !== "ran") {
      hasReduced = true;
      change = "reduced";
    } else if (prevStatus !== "ran" && currStatus === "ran") {
      change = "expanded";
      expandedKeys.add(key);
    } else if (prevStatus !== currStatus) {
      change = "changed";
    }

    changes.push({
      key,
      kind: sample.kind,
      ...(sample.tool ? { tool: sample.tool } : {}),
      ...(prevStatus ? { previousStatus: prevStatus } : {}),
      ...(currStatus ? { currentStatus: currStatus } : {}),
      change,
      ...(duplicateCount > 1 ? { duplicateCount } : {}),
    });
  }

  if (hasRemovedRan) {
    return {
      status: "incomparable",
      message: "Coverage is incomparable because a check scope that previously ran is missing from the current report.",
      changes,
      previousMap,
      currentMap,
      expandedKeys,
    };
  }

  if (hasReduced) {
    return {
      status: "reduced",
      message: "Coverage decreased since the previous run. Missing failures may reflect checks that no longer ran.",
      changes,
      previousMap,
      currentMap,
      expandedKeys,
    };
  }

  if (hasAddedOrRemoved) {
    return {
      status: "incomparable",
      message: "Check scope changed between runs. Compare new and missing failures with care.",
      changes,
      previousMap,
      currentMap,
      expandedKeys,
    };
  }

  const hasExpanded = expandedKeys.size > 0;
  return {
    status: "comparable",
    message: hasExpanded
      ? "Coverage expanded since the previous run. Newly run scopes may report pre-existing issues."
      : "Coverage scopes match the previous run.",
    changes,
    previousMap,
    currentMap,
    expandedKeys,
  };
}

/**
 * Compares two valid CheckReports for the same project.
 * Returns undefined if either report is missing or they belong to different projects.
 */
export function compareReports(
  previous: CheckReport | undefined,
  current: CheckReport | undefined,
): ReportComparison | undefined {
  if (!previous || !current || !isSameProject(previous, current)) {
    return undefined;
  }

  const coverage = compareCoverage(previous, current);

  const prevFailGroups = groupByKey(previous.findings.filter(f => f.status === "fail"));
  const currFailGroups = groupByKey(current.findings.filter(f => f.status === "fail"));
  const currIncompleteGroups = groupByKey(current.findings.filter(f => f.status === "incomplete"));
  const currSkippedGroups = groupByKey(current.findings.filter(f => f.status === "skipped"));

  const allFailKeys = [...new Set([...prevFailGroups.keys(), ...currFailGroups.keys()])].sort();
  const newFailures: FailureComparisonItem[] = [];
  const persistentFailures: FailureComparisonItem[] = [];
  const notFoundFailures: FailureComparisonItem[] = [];

  for (const key of allFailKeys) {
    const prevList = prevFailGroups.get(key) ?? [];
    const currList = currFailGroups.get(key) ?? [];
    const paired = Math.min(prevList.length, currList.length);

    for (let i = 0; i < paired; i++) {
      const prevFinding = prevList[i]!;
      const currFinding = currList[i]!;
      const severityChanged = prevFinding.severity !== currFinding.severity
        ? { from: prevFinding.severity, to: currFinding.severity }
        : undefined;
      persistentFailures.push({
        key,
        occurrence: i + 1,
        previousCount: prevList.length,
        currentCount: currList.length,
        finding: currFinding,
        previousFinding: prevFinding,
        ...(severityChanged ? { severityChanged } : {}),
      });
    }

    for (let i = paired; i < currList.length; i++) {
      const currFinding = currList[i]!;
      const kind = resolveEvidenceKind(currFinding.category, currFinding.evidenceKind);
      const tool = currFinding.sourceTool?.trim() ?? "";
      const fromExpandedCoverage =
        coverage.expandedKeys.has(JSON.stringify([kind, tool])) ||
        (Boolean(tool) && coverage.expandedKeys.has(coverageKindOnlyKey(kind)));
      newFailures.push({
        key,
        occurrence: i + 1,
        previousCount: prevList.length,
        currentCount: currList.length,
        finding: currFinding,
        ...(fromExpandedCoverage ? { fromExpandedCoverage: true } : {}),
      });
    }

    for (let i = paired; i < prevList.length; i++) {
      const prevFinding = prevList[i]!;
      const info = classifyNotFound(
        prevFinding,
        previous,
        current,
        coverage.currentMap,
        { incomplete: currIncompleteGroups, skipped: currSkippedGroups },
        key,
      );
      notFoundFailures.push({
        key,
        occurrence: i + 1,
        previousCount: prevList.length,
        currentCount: currList.length,
        finding: prevFinding,
        notFoundReason: info.reason,
        notFoundLabel: info.label,
        notFoundDetail: info.detail,
      });
    }
  }

  const summaryDelta = {
    failed: current.summary.failed - previous.summary.failed,
    passed: current.summary.passed - previous.summary.passed,
    incomplete: current.summary.incomplete - previous.summary.incomplete,
    skipped: current.summary.skipped - previous.summary.skipped,
  };

  const warnings: string[] = [];
  if (coverage.status !== "comparable") {
    warnings.push(coverage.message);
  }
  if (summaryDelta.incomplete > 0) {
    warnings.push(`${summaryDelta.incomplete} more incomplete ${summaryDelta.incomplete === 1 ? "check" : "checks"} than the previous run.`);
  }
  if (summaryDelta.skipped > 0) {
    warnings.push(`${summaryDelta.skipped} more skipped ${summaryDelta.skipped === 1 ? "check" : "checks"} than the previous run.`);
  }
  if (newFailures.some(item => item.fromExpandedCoverage)) {
    warnings.push("Some new failures come from check scopes that did not run previously.");
  }

  const verdictChanged = previous.overallStatus !== current.overallStatus;
  const hasCoverageChange = coverage.changes.some(c => c.change !== "unchanged");
  const hasSeverityChange = persistentFailures.some(p => Boolean(p.severityChanged));
  const identical =
    newFailures.length === 0 &&
    notFoundFailures.length === 0 &&
    !hasSeverityChange &&
    coverage.status === "comparable" &&
    !hasCoverageChange &&
    summaryDelta.incomplete === 0 &&
    summaryDelta.skipped === 0 &&
    !verdictChanged;

  const caveat = notFoundFailures.length > 0
    ? "Not found does not prove a fix. Local comparison only reflects the checks executed in these two runs."
    : coverage.status !== "comparable"
      ? "Coverage changed between runs; treat missing signals cautiously."
      : "Local comparison reflects only the checks executed in these two runs.";

  return {
    projectName: current.projectName,
    previousGeneratedAt: previous.generatedAt,
    currentGeneratedAt: current.generatedAt,
    previousOverallStatus: previous.overallStatus,
    currentOverallStatus: current.overallStatus,
    verdictChanged,
    identical,
    summaryDelta,
    newFailures,
    persistentFailures,
    notFoundFailures,
    coverageStatus: coverage.status,
    coverageMessage: coverage.message,
    coverageChanges: coverage.changes,
    warnings,
    caveat,
  };
}
