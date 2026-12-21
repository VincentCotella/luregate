// Fixed local exercise. The parent never opens a database or accepts a connection string.
import { spawnSync } from "node:child_process";
import { readlinkSync } from "node:fs";
import { runWriteCases } from "./write-cases.mjs";

const args = process.argv.slice(2);
const json = args.includes("--json");
const failed = reason => ({ status: "incomplete", reason, cases: [] });

function isolatedRun() {
  if (process.platform !== "linux") return failed("linux-required");
  if (process.getuid() === 0) return failed("unprivileged-user-required");
  const outer = readlinkSync("/proc/self/ns/net");
  const { PATH, PG_BIN_DIR } = process.env;
  const child = spawnSync("unshare", [
    "--user", "--map-current-user", "--net", "--",
    process.execPath, import.meta.filename, "--disposable", "--isolated", outer,
  ], {
    env: { PATH, PG_BIN_DIR, LANG: "C", TMPDIR: "/tmp" },
    stdio: ["ignore", "pipe", "ignore"], encoding: "utf8",
  });
  if (child.status !== 0 || !child.stdout) return failed("isolation-or-worker-unavailable");
  return JSON.parse(child.stdout);
}

if (args.length === 3 && args[0] === "--disposable" && args[1] === "--isolated" && /^net:\[\d+\]$/.test(args[2])) {
  if (readlinkSync("/proc/self/ns/net") === args[2]) process.exitCode = 2;
  else console.log(JSON.stringify(await runWriteCases()));
} else if (args.length === 1 && args[0] === "--help") {
  console.log("Usage: node examples/demo-tenants/write.mjs --disposable [--json]");
} else {
  let report;
  try {
    report = args.includes("--disposable") && args.length === (json ? 2 : 1)
      ? isolatedRun() : failed("expected-disposable-only");
  } catch {
    report = failed("isolation-or-worker-unavailable");
  }
  process.exitCode = report.status === "pass" ? 0 : report.status === "fail" ? 1 : 2;
  if (json) console.log(JSON.stringify(report, null, 2));
  else {
    console.log("Tenant writes", report.status, report.reason ?? "");
    for (const entry of report.cases) console.log(entry.id, entry.status, entry.failureKind ?? "");
  }
}
