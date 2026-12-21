import { resolve } from "node:path";
import { parseArgs } from "node:util";
import {
  compareAccess,
  type AccessComparison,
  type AccessObservation,
  type AccessVerdictStatus,
} from "@luregate/core";
import {
  InvoiceSnapshotError,
  readInvoiceSnapshots,
  type InvoiceSnapshotErrorCode,
  type InvoiceSnapshots,
} from "./invoice-snapshots.js";
import {
  classifySafeError,
  isVerifyDemoScenario,
  loadTrustedDemoAdapters,
  observeInvoiceScenario,
  VERIFY_DEMO_SCENARIOS,
  type DemoInvoiceAdapters,
  type VerifyDemoScenario,
} from "./verify.js";

const command = "luregate compare --demo invoices";
const usage = command + " [--base <commit> --head <commit> | --base-scenario <name> --head-scenario <name>] [--json | --markdown]";
const SAFE_CODE_RE = /^[A-Za-z0-9_.:-]+$/;

const COMPARE_FALLBACK_ERROR = Object.freeze({
  code: "OBSERVATION_FAILED",
  message: "Local invoice comparison failed. Check local PostgreSQL binaries (PG_BIN_DIR) and the trusted invoice demo.",
});

const SNAPSHOT_ERROR_MESSAGES: Record<InvoiceSnapshotErrorCode, string> = Object.freeze({
  INVALID_ARGUMENTS: "Invalid local repository or revision arguments. Run from a trusted Luregate checkout with --base <commit> --head <commit>.",
  INVALID_REVISION: "Local base or head commit could not be resolved. Pass valid local commit references and retry.",
  NOT_A_GIT_REPO: "The checkout containing this CLI is not a local Git repository root. Run from a trusted local Git checkout.",
  GIT_UNAVAILABLE: "Git executable is unavailable. Install Git locally and retry.",
  GIT_FAILED: "Local Git inspection failed while reading commit objects. Verify repository integrity and retry.",
  MISSING_FILE: "A required file or directory (including examples/demo-invoices/revision.json) is missing in the local commit or checkout.",
  SYMLINK_REJECTED: "Symbolic links are rejected in the trusted checkout and compared commits. Replace them with regular files and retry.",
  UNSUPPORTED_ENTRY: "An unsupported Git or filesystem entry was found in the trusted demo fixtures. Use regular files and directories only.",
  FILE_TOO_LARGE: "A revision manifest or trusted fixture exceeds the maximum allowed size. Restore the expected file size and retry.",
  INVALID_MANIFEST: "examples/demo-invoices/revision.json must contain only {\"scenario\":\"<supported-name>\"} in both commits.",
  HARNESS_MISMATCH: "A trusted adapter, test, seed, migration, or base access rule differs from the trusted checkout. Do not modify grading fixtures.",
  HARNESS_REDUCED: "A required trusted adapter, test, seed, or migration was removed in one of the compared commits. Restore the grading fixtures.",
});

class CompareArgumentError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CompareArgumentError";
  }
}

export interface RunCompareCommandDeps {
  loadAdapters?: () => Promise<DemoInvoiceAdapters>;
  observeScenario?: (
    adapters: DemoInvoiceAdapters,
    scenario: VerifyDemoScenario,
  ) => Promise<AccessObservation[]>;
  readSnapshots?: (root: string, base: string, head: string) => InvoiceSnapshots;
  writeStdout?: (line: string) => void;
}

function safeCode(value: string | undefined): string | null {
  if (!value || !SAFE_CODE_RE.test(value)) return null;
  return value;
}

export function escapeMarkdownCell(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/[\r\n]+/g, " ");
}

function formatComparisonIssues(result: AccessComparison): string[] {
  const lines: string[] = [];
  if (result.changes.length === 0 && result.issues.length > 0) {
    for (const issue of result.issues) {
      const code = safeCode(issue.code) ?? "COMPARISON_ISSUE";
      const reason = safeCode(issue.reason);
      const side = safeCode(issue.side);
      const meta = [side, reason ? `reason=${reason}` : null].filter(Boolean).join(", ");
      lines.push(meta ? `${code} (${meta})` : code);
      if (code === "RULE_UNAVAILABLE") {
        lines.push("Check examples/demo-invoices/access-rule.json in the trusted checkout.");
      } else if (code === "RULE_INCOMPATIBLE") {
        lines.push("Ensure both sides are evaluated against the same approved rule and identities.");
      }
    }
  }
  return lines;
}

function formatMarkdownReport(options: {
  status: AccessVerdictStatus;
  pair: ReturnType<typeof resolvePair> | undefined;
  ruleChanged: boolean;
  comparison: AccessComparison | null;
  error: { code: string; message: string } | undefined;
}): string {
  const { status, pair, ruleChanged, comparison, error } = options;
  const resourceName = escapeMarkdownCell(comparison?.resource?.name ?? "invoices");
  const lines: string[] = [
    `### Luregate · Invoice read comparison · **${status.toUpperCase()}**`,
    "",
    `- **Resource:** \`${resourceName}\``,
  ];
  if (pair?.base && pair.head) {
    lines.push(`- **Commits:** \`${escapeMarkdownCell(pair.base)}\` → \`${escapeMarkdownCell(pair.head)}\``);
  }
  if (pair) {
    lines.push(`- **Scenarios:** \`${escapeMarkdownCell(pair.baseScenario)}\` → \`${escapeMarkdownCell(pair.headScenario)}\``);
  }
  if (comparison) {
    lines.push(`- **Database:** \`${escapeMarkdownCell(comparison.base.layers.database)}\` → \`${escapeMarkdownCell(comparison.head.layers.database)}\``);
    lines.push(`- **API:** \`${escapeMarkdownCell(comparison.base.layers.api)}\` → \`${escapeMarkdownCell(comparison.head.layers.api)}\``);
  }
  if (ruleChanged) {
    const ruleDetail = comparison?.status === "pass"
      ? "Verdict is held at `INCOMPLETE` (exit 2) until the rule diff is reviewed separately."
      : "Findings remain evaluated against the trusted base rule.";
    lines.push(
      "",
      "#### Proposed rule change — explicit review required",
      "",
      `> **Warning:** Rule changed. Review separately. Only the base rule was used. Passing observations cannot silently approve a changed rule. ${ruleDetail}`,
    );
  }
  if (error) {
    lines.push("", `- **Error:** \`${escapeMarkdownCell(error.code)}\` — ${escapeMarkdownCell(error.message)}`);
  }
  if (comparison) {
    const issues = formatComparisonIssues(comparison);
    if (issues.length > 0) {
      lines.push("");
      for (const issueLine of issues) {
        lines.push(`- ${escapeMarkdownCell(issueLine)}`);
      }
    }
    if (comparison.changes.length > 0) {
      lines.push(
        "",
        "| Identity | Layer | Base | Head | HTTP | Gained / Lost rows | Fields / Violations |",
        "| --- | --- | :---: | :---: | :---: | --- | --- |",
      );
      for (const change of comparison.changes) {
        const http = change.comparable && change.httpStatus
          ? `${change.httpStatus.before ?? "—"} → ${change.httpStatus.after ?? "—"}`
          : "—";
        const rowParts: string[] = [];
        const detailParts: string[] = [];
        if (!change.comparable) {
          const reason = safeCode(change.reason);
          detailParts.push(reason ? `incomplete evidence (${reason})` : "incomplete evidence");
        } else {
          for (const id of change.gainedRowIds) rowParts.push(`gained ${escapeMarkdownCell(id)}`);
          for (const id of change.lostRowIds) rowParts.push(`lost ${escapeMarkdownCell(id)}`);
          for (const field of change.fields?.added ?? []) detailParts.push(`added field ${escapeMarkdownCell(field)}`);
          for (const field of change.fields?.removed ?? []) detailParts.push(`removed field ${escapeMarkdownCell(field)}`);
          const verdict = comparison.head.identities.find((i) => i.identityId === change.identityId)?.[change.layer];
          if (verdict) {
            for (const id of verdict.gainedRowIds) detailParts.push(`unexpected row ${escapeMarkdownCell(id)}`);
            for (const id of verdict.missingRowIds) detailParts.push(`missing row ${escapeMarkdownCell(id)}`);
            for (const field of verdict.forbiddenFields) detailParts.push(`forbidden field ${escapeMarkdownCell(field)}`);
            for (const field of verdict.unexpectedFields) detailParts.push(`unexpected field ${escapeMarkdownCell(field)}`);
            if (verdict.statusMismatch) {
              detailParts.push(`expected HTTP ${verdict.expectedHttpStatus ?? "?"}, got ${verdict.observedHttpStatus ?? "?"}`);
            }
          }
          if (change.headStatus === "fail" && !change.changed) detailParts.push("unchanged violation");
        }
        const rowsCell = change.comparable ? (rowParts.length > 0 ? rowParts.join("; ") : "none") : "—";
        const detailsCell = detailParts.length > 0 ? detailParts.join("; ") : "none";
        lines.push(
          `| ${escapeMarkdownCell(change.identityId)} | ${escapeMarkdownCell(change.layer)} | ${escapeMarkdownCell(change.baseStatus)} | ${escapeMarkdownCell(change.headStatus)} | ${escapeMarkdownCell(http)} | ${rowsCell} | ${detailsCell} |`,
        );
      }
    }
    const notes: string[] = [];
    if (comparison.head.summary.blanketDenialDetected) notes.push("- **Warning:** Blanket denial detected.");
    if (comparison.status === "incomplete") {
      notes.push("- Incomplete evidence: empty deltas do not establish isolation. Re-run in a trusted checkout with complete observations.");
    }
    if (notes.length > 0) {
      lines.push("", ...notes);
    }
  }
  if (pair) {
    const safeReplay = pair.replayCommand.replace(/[\r\n`]+/g, " ");
    lines.push("", "#### Replay", "", "```sh", safeReplay, "```");
  }
  return lines.join("\n");
}

function classifySnapshotError(error: InvoiceSnapshotError): { code: string; message: string } {
  const message = Object.hasOwn(SNAPSHOT_ERROR_MESSAGES, error.code)
    ? SNAPSHOT_ERROR_MESSAGES[error.code]
    : "Check both local commits, the scenario manifests, and the unchanged trusted fixtures.";
  return { code: error.code, message };
}

function detectOutputFormat(args: string[]): "json" | "markdown" | "text" {
  const end = args.indexOf("--");
  const flags = end < 0 ? args : args.slice(0, end);
  if (flags.includes("--json")) return "json";
  return flags.includes("--markdown") ? "markdown" : "text";
}

function resolvePair(
  args: string[],
  readSnapshots: (root: string, base: string, head: string) => InvoiceSnapshots,
) {
  const { values, tokens } = parseArgs({
    args, tokens: true,
    options: {
      demo: { type: "string" }, json: { type: "boolean" }, markdown: { type: "boolean" },
      base: { type: "string" }, head: { type: "string" },
      "base-scenario": { type: "string" }, "head-scenario": { type: "string" },
    },
  });
  const seenFlags = new Set<string>();
  for (const token of tokens) {
    if (token.kind !== "option") continue;
    if (seenFlags.has(token.name)) {
      throw new CompareArgumentError(`Duplicate option is not allowed. Usage: ${usage}`);
    }
    seenFlags.add(token.name);
    if (typeof token.value === "string") {
      const value = token.value;
      if (value.length === 0 || (token.inlineValue !== true && value.startsWith("-"))) {
        throw new CompareArgumentError(`Missing or invalid option value. Usage: ${usage}`);
      }
    }
  }
  if (values.json && values.markdown) {
    throw new CompareArgumentError(`Choose either --json or --markdown, not both. Usage: ${usage}`);
  }
  if (values.demo !== "invoices") {
    throw new CompareArgumentError(`Missing or unsupported --demo value. Expected "--demo invoices". Usage: ${usage}`);
  }
  const left = values["base-scenario"];
  const right = values["head-scenario"];
  if (values.base !== undefined || values.head !== undefined) {
    if (left !== undefined || right !== undefined) {
      throw new CompareArgumentError(`Do not mix --base/--head with --base-scenario/--head-scenario. Usage: ${usage}`);
    }
    if (!values.base || !values.head) {
      throw new CompareArgumentError(`Supply both --base and --head commits. Usage: ${usage}`);
    }
    // Load only from the checkout containing this CLI, never from an arbitrary cwd.
    const pair = readSnapshots(resolve(import.meta.dirname, "../../.."), values.base, values.head);
    return { ...pair, replayCommand: `${command} --base ${pair.base} --head ${pair.head}` };
  }
  if ((left === undefined) !== (right === undefined)) {
    throw new CompareArgumentError(`Supply both --base-scenario and --head-scenario, or neither. Usage: ${usage}`);
  }
  const baseScenario = left ?? "correct";
  const headScenario = right ?? "api-leak";
  if (!isVerifyDemoScenario(baseScenario) || !isVerifyDemoScenario(headScenario)) {
    throw new CompareArgumentError(`Invalid scenario name. Expected one of: ${VERIFY_DEMO_SCENARIOS.join(", ")}.`);
  }
  return {
    base: null, head: null, baseScenario, headScenario, ruleChanged: false,
    replayCommand: `${command} --base-scenario ${baseScenario} --head-scenario ${headScenario}`,
  };
}

function describeComparison(result: AccessComparison): string[] {
  const lines = [
    `Database  ${result.base.layers.database} → ${result.head.layers.database}`,
    `API       ${result.base.layers.api} → ${result.head.layers.api}`,
    ...formatComparisonIssues(result),
  ];
  for (const change of result.changes) {
    const details = [`${change.identityId} · ${change.layer} · ${change.baseStatus} → ${change.headStatus}`];
    if (!change.comparable) {
      const reason = safeCode(change.reason);
      details.push(reason ? `incomplete evidence (${reason})` : "incomplete evidence");
    } else {
      if (change.httpStatus) details.push(`HTTP ${change.httpStatus.before} → ${change.httpStatus.after}`);
      for (const id of change.gainedRowIds) details.push(`gained ${id}`);
      for (const id of change.lostRowIds) details.push(`lost ${id}`);
      for (const field of change.fields?.added ?? []) details.push(`added field ${field}`);
      for (const field of change.fields?.removed ?? []) details.push(`removed field ${field}`);
      const verdict = result.head.identities.find(i => i.identityId === change.identityId)?.[change.layer];
      if (verdict) {
        for (const id of verdict.gainedRowIds) details.push(`unexpected row ${id}`);
        for (const id of verdict.missingRowIds) details.push(`missing row ${id}`);
        for (const field of verdict.forbiddenFields) details.push(`forbidden field ${field}`);
        for (const field of verdict.unexpectedFields) details.push(`unexpected field ${field}`);
      }
      if (change.headStatus === "fail" && !change.changed) details.push("unchanged violation");
    }
    lines.push(details.join("  "));
  }
  if (result.head.summary.blanketDenialDetected) lines.push("Blanket denial detected.");
  if (result.status === "incomplete") {
    lines.push("Incomplete evidence: empty deltas do not establish isolation. Re-run in a trusted checkout with complete observations.");
  }
  return lines;
}

export async function runCompareCommand(
  args: string[],
  deps: RunCompareCommandDeps = {},
): Promise<number> {
  const readSnapshots = deps.readSnapshots ?? readInvoiceSnapshots;
  const loadAdapters = deps.loadAdapters ?? loadTrustedDemoAdapters;
  const observeScenario = deps.observeScenario ?? observeInvoiceScenario;
  const writeStdout = deps.writeStdout ?? ((line: string) => console.log(line));
  const format = detectOutputFormat(args);

  let pair: ReturnType<typeof resolvePair> | undefined;
  let comparison: AccessComparison | null = null;
  let error: { code: string; message: string } | undefined;
  try {
    pair = resolvePair(args, readSnapshots);
    const adapters = await loadAdapters();
    const base = await observeScenario(adapters, pair.baseScenario);
    const head = await observeScenario(adapters, pair.headScenario);
    comparison = compareAccess(adapters.rule, base, head);
  } catch (e) {
    if (e instanceof CompareArgumentError) {
      error = { code: "INVALID_ARGUMENTS", message: e.message };
    } else if (e instanceof InvoiceSnapshotError) {
      error = classifySnapshotError(e);
    } else if (pair) {
      error = classifySafeError(e, COMPARE_FALLBACK_ERROR);
    } else {
      error = { code: "INVALID_ARGUMENTS", message: usage };
    }
  }
  // An unreviewed rule cannot turn a passing observation into a passing PR.
  const status: AccessVerdictStatus = pair?.ruleChanged && comparison?.status === "pass"
    ? "incomplete" : comparison?.status ?? "incomplete";
  const exitCode = status === "pass" ? 0 : status === "fail" ? 1 : 2;
  const report = {
    contractVersion: "1.0", command: "compare", demo: "invoices", status, exitCode,
    outcome: error?.code === "INVALID_ARGUMENTS" ? "error" : exitCode === 0 ? "ok" : exitCode === 1 ? "finding" : "incomplete",
    ...(pair ?? { base: null, head: null, baseScenario: "unavailable", headScenario: "unavailable",
      ruleChanged: false, replayCommand: "" }),
    comparison, error,
  };
  if (format === "json") writeStdout(JSON.stringify(report, null, 2));
  else if (format === "markdown") {
    writeStdout(formatMarkdownReport({ status, pair, ruleChanged: report.ruleChanged, comparison, error }));
  } else {
    const lines = [`Invoice read comparison · ${status.toUpperCase()}`];
    if (pair) lines.push(`${pair.baseScenario} → ${pair.headScenario}`);
    if (report.ruleChanged) {
      lines.push(
        comparison?.status === "pass"
          ? "Rule changed. Review separately. Only the base rule was used. Passing observations cannot approve a changed rule."
          : "Rule changed. Review separately. Only the base rule was used.",
      );
    }
    if (error) lines.push(error.code, error.message);
    if (comparison) lines.push(...describeComparison(comparison));
    if (pair) lines.push("", "Replay", pair.replayCommand);
    writeStdout(lines.join("\n"));
  }
  return exitCode;
}
