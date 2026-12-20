import { statSync } from "node:fs";
import { join, resolve } from "node:path";
import { runChecks } from "@luregate/core";
import { sanitizeJsonValue } from "./agent-json.js";
import { renderCheckReport } from "./check.js";
import { startUiServer } from "./ui-server.js";

export function localReport(targetDir: string): string {
  const report = runChecks({ targetDir, disableExternalScanners: true });
  for (const entry of report.coverage ?? []) {
    if (entry.kind === "http-status" && entry.status === "not-run") {
      entry.detail = "The local UI runs offline. Use the CLI to check configured HTTP routes.";
    }
  }
  report.coverageLimits.unshift("Local UI runs only built-in offline checks. External scanners and HTTP checks are disabled.");
  return renderCheckReport(sanitizeJsonValue(report), "json");
}

export async function runUiCommand(args: string[]): Promise<number> {
  if (args.length > 1 || args[0]?.startsWith("-")) {
    console.error("Usage: luregate ui [dir]");
    return 2;
  }
  const targetDir = resolve(args[0] ?? ".");
  if (!statSync(targetDir, { throwIfNoEntry: false })?.isDirectory()) {
    console.error("Choose an existing project directory.");
    return 2;
  }
  const { url } = await startUiServer({
    assetsDir: join(import.meta.dirname, "ui"),
    getReport: async () => localReport(targetDir),
  });
  console.log(`Luregate · Built-in offline checks only\nOpen this private URL in your browser: ${url}\nPress Ctrl+C to stop.`);
  return 0;
}
