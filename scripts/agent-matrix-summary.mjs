import { appendFileSync, existsSync, readFileSync } from "node:fs";
const summaryPath = process.env.GITHUB_STEP_SUMMARY;
if (!summaryPath) process.exit(0);
const reportPath = process.env.REPORT_PATH;
const outcome = process.env.MATRIX_OUTCOME || "unknown";
const oneLine = (value) => String(value ?? "").replace(/\|/g, "\\|").replace(/[\r\n]+/g, " ");
const lines = ["### Agent Workflow Matrix & Budgets", ""];
if (!reportPath || !existsSync(reportPath)) {
  lines.push(`- Verdict: **FAIL** (step outcome: \`${oneLine(outcome)}\`; report file was not generated)`);
  lines.push("- Stdin: closed (`< /dev/null`)");
  lines.push("- Budgets: `p95 <= 3000 ms`, `output <= 32768 B`");
  lines.push("- Pinned baseline: none (no baseline committed yet)");
  appendFileSync(summaryPath, lines.join("\n") + "\n", "utf8");
  process.exit(0);
}
const report = JSON.parse(readFileSync(reportPath, "utf8"));
const verdict = report.ok && outcome === "success" ? "PASS" : "FAIL";
const budgetVerdict = report.budgets?.ok ? "PASS" : "FAIL";
lines.push(`- Verdict: **${verdict}** (exit \`${oneLine(report.exitCode)}\`, step outcome: \`${oneLine(outcome)}\`)`);
lines.push(`- Runtime: CLI v${oneLine(report.versions?.cli ?? "unknown")} · Node ${oneLine(report.versions?.node ?? "unknown")} · ${oneLine(report.versions?.platform ?? "unknown")}/${oneLine(report.versions?.arch ?? "unknown")} · samples=${oneLine(report.config?.samples ?? "?")}`);
lines.push(`- Isolation: stdin=\`${oneLine(report.environment?.stdin ?? "unknown")}\`, CI=\`${oneLine(report.environment?.ci)}\`, NO_COLOR=\`${oneLine(report.environment?.noColor)}\``);
lines.push(`- Coverage: ${oneLine(report.coverage?.passedWorkflows ?? 0)}/${oneLine(report.coverage?.totalWorkflows ?? 0)} (${oneLine(report.coverage?.coveragePct ?? 0)}%)`);
lines.push(`- Budgets: p95 <= \`${oneLine(report.budgets?.budgetMs)}\` ms, output <= \`${oneLine(report.budgets?.budgetBytes)}\` B (**${budgetVerdict}**)`);
lines.push(`- Pinned baseline: ${report.baselineComparison ? `${oneLine(report.config?.baselineFile ?? "baseline")} (${report.baselineComparison.ok ? "PASS" : "REGRESSION"})` : "none (absolute budgets only)"}`);
lines.push("");
lines.push("| Workflow | Status | Expected exit | Median ms | p95 ms | Out B | Err B |");
lines.push("| --- | :---: | :---: | ---: | ---: | ---: | ---: |");
for (const wf of report.workflows ?? []) {
  const med = typeof wf.elapsedMs?.median === "number" ? wf.elapsedMs.median.toFixed(1) : "-";
  const p95 = typeof wf.elapsedMs?.p95 === "number" ? wf.elapsedMs.p95.toFixed(1) : "-";
  lines.push(`| \`${oneLine(wf.id)}\` | ${wf.ok ? "PASS" : "FAIL"} | \`${oneLine(wf.expected?.exitCode ?? "-")}\` | ${med} | ${p95} | ${oneLine(wf.outputBytes?.stdout?.max ?? "-")} | ${oneLine(wf.outputBytes?.stderr?.max ?? "-")} |`);
}
if (Array.isArray(report.budgets?.violations) && report.budgets.violations.length > 0) {
  lines.push("", "#### Budget Violations", "");
  for (const v of report.budgets.violations) {
    lines.push(`- \`${oneLine(v.workflowId)}\` (${oneLine(v.metric)}): ${oneLine(v.reason)}`);
  }
}
const failed = (report.workflows ?? []).filter((wf) => !wf.ok);
if (failed.length > 0) {
  lines.push("", "#### Workflow Failures", "");
  for (const wf of failed) {
    for (const msg of wf.failures ?? []) {
      lines.push(`- \`${oneLine(wf.id)}\`: ${oneLine(msg)}`);
    }
  }
}
appendFileSync(summaryPath, lines.join("\n") + "\n", "utf8");
