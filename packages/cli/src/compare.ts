import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { compareAccess, type AccessComparison, type AccessVerdictStatus } from "@luregate/core";
import { InvoiceSnapshotError, readInvoiceSnapshots } from "./invoice-snapshots.js";
import { isVerifyDemoScenario, loadTrustedDemoAdapters, observeInvoiceScenario } from "./verify.js";

const command = "luregate compare --demo invoices";
const usage = command + " [--base <commit> --head <commit> | --base-scenario <name> --head-scenario <name>] [--json | --markdown]";

function resolvePair(args: string[]) {
  const { values, tokens } = parseArgs({
    args, tokens: true,
    options: {
      demo: { type: "string" }, json: { type: "boolean" }, markdown: { type: "boolean" },
      base: { type: "string" }, head: { type: "string" },
      "base-scenario": { type: "string" }, "head-scenario": { type: "string" },
    },
  });
  const flags = tokens.filter(t => t.kind === "option").map(t => t.name);
  if (new Set(flags).size !== flags.length || values.demo !== "invoices" ||
      (values.json && values.markdown)) throw new Error();
  const left = values["base-scenario"];
  const right = values["head-scenario"];
  if (values.base !== undefined || values.head !== undefined) {
    if (!values.base || !values.head || left !== undefined || right !== undefined) throw new Error();
    // Load only from the checkout containing this CLI, never from an arbitrary cwd.
    const pair = readInvoiceSnapshots(resolve(import.meta.dirname, "../../.."), values.base, values.head);
    return { ...pair, replayCommand: `${command} --base ${pair.base} --head ${pair.head}` };
  }
  if ((left === undefined) !== (right === undefined)) throw new Error();
  const baseScenario = left ?? "correct";
  const headScenario = right ?? "api-leak";
  if (!isVerifyDemoScenario(baseScenario) || !isVerifyDemoScenario(headScenario)) throw new Error();
  return {
    base: null, head: null, baseScenario, headScenario, ruleChanged: false,
    replayCommand: `${command} --base-scenario ${baseScenario} --head-scenario ${headScenario}`,
  };
}

function describeComparison(result: AccessComparison): string[] {
  const lines = [
    `Database  ${result.base.layers.database} → ${result.head.layers.database}`,
    `API       ${result.base.layers.api} → ${result.head.layers.api}`,
  ];
  for (const change of result.changes) {
    const details = [`${change.identityId} · ${change.layer} · ${change.baseStatus} → ${change.headStatus}`];
    if (!change.comparable) details.push("incomplete evidence");
    else {
      if (change.httpStatus) details.push(`HTTP ${change.httpStatus.before} → ${change.httpStatus.after}`);
      for (const id of change.gainedRowIds) details.push(`gained ${id}`);
      for (const id of change.lostRowIds) details.push(`lost ${id}`);
      for (const field of change.fields?.added ?? []) details.push(`added field ${field}`);
      for (const field of change.fields?.removed ?? []) details.push(`removed field ${field}`);
      const verdict = result.head.identities.find(i => i.identityId === change.identityId)![change.layer];
      for (const id of verdict.gainedRowIds) details.push(`unexpected row ${id}`);
      for (const id of verdict.missingRowIds) details.push(`missing row ${id}`);
      for (const field of verdict.forbiddenFields) details.push(`forbidden field ${field}`);
      for (const field of verdict.unexpectedFields) details.push(`unexpected field ${field}`);
      if (change.headStatus === "fail" && !change.changed) details.push("unchanged violation");
    }
    lines.push(details.join("  "));
  }
  if (result.head.summary.blanketDenialDetected) lines.push("Blanket denial detected.");
  return lines;
}

export async function runCompareCommand(args: string[]): Promise<number> {
  let pair: ReturnType<typeof resolvePair> | undefined;
  let comparison: AccessComparison | null = null;
  let error: { code: string; message: string } | undefined;
  try {
    pair = resolvePair(args);
    const adapters = await loadTrustedDemoAdapters();
    const base = await observeInvoiceScenario(adapters, pair.baseScenario);
    const head = await observeInvoiceScenario(adapters, pair.headScenario);
    comparison = compareAccess(adapters.rule, base, head);
  } catch (e) {
    error = e instanceof InvoiceSnapshotError
      ? { code: e.code, message: "Check both local commits, the scenario manifests and the unchanged trusted fixtures." }
      : pair
        ? { code: "OBSERVATION_FAILED", message: "Check local PostgreSQL binaries (PG_BIN_DIR) and the trusted invoice demo." }
        : { code: "INVALID_ARGUMENTS", message: usage };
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
  if (args.includes("--json")) console.log(JSON.stringify(report, null, 2));
  else {
    const lines = [`Invoice read comparison · ${status.toUpperCase()}`];
    if (pair) lines.push(`${pair.baseScenario} → ${pair.headScenario}`);
    if (report.ruleChanged) lines.push("Rule changed. Review separately. Only the base rule was used.");
    if (error) lines.push(error.code, error.message);
    if (comparison) lines.push(...describeComparison(comparison));
    if (pair) lines.push("", "Replay", pair.replayCommand);
    if (args.includes("--markdown")) console.log(["### Luregate · Invoice demo", "", "```text", ...lines, "```"].join("\n"));
    else console.log(lines.join("\n"));
  }
  return exitCode;
}
