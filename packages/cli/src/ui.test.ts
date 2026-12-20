import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import test from "node:test";
import { runChecks, type CheckReport } from "@luregate/core";
import { localReport } from "./ui.js";

test("local UI disables HTTP and external scanners without reporting skipped checks as passed", t => {
  const dir = mkdtempSync(join(tmpdir(), "luregate-ui-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  assert.equal(JSON.parse(localReport(dir)).outcome, "incomplete");
  writeFileSync(join(dir, "luregate.config.json"), JSON.stringify({
    projectName: "offline",
    apiAuth: { routes: [{ name: "test", path: "/test", owner: "alice" }] },
    scanners: [{ tool: "trivy", required: false }, { tool: "gitleaks" }],
  }));
  runChecks({
    targetDir: dir, disableExternalScanners: true,
    scannerCommandRunner: () => assert.fail("unexpected scanner"),
    fetchFn: () => assert.fail("unexpected HTTP call"),
  });
  const result = JSON.parse(localReport(dir)) as CheckReport;
  assert.equal(result.overallStatus, "incomplete");
  assert.equal(result.summary.skipped, 1);
  assert.equal(result.summary.incomplete, 2); // Required scanner and configured HTTP checks.
  assert.equal(result.coverage?.find(c => c.kind === "http-status")?.status, "not-run");
  assert.equal(result.coverage?.find(c => c.tool === "trivy")?.status, "skipped");
  assert.equal(result.coverage?.find(c => c.tool === "gitleaks")?.status, "incomplete");
});

test("luregate ui serves the packaged app and rereads the selected directory", { timeout: 15000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), "luregate-ui-"));
  const child = spawn(process.execPath, [resolve(import.meta.dirname, "bin.js"), "ui", dir]);
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = once(child, "exit");
      child.kill();
      await exited;
    }
    rmSync(dir, { recursive: true, force: true });
  });
  const lines = createInterface({ input: child.stdout });
  let address: string | undefined;
  for await (const line of lines) {
    address = line.match(/http:\/\/127\.0\.0\.1:\d+\/#\w+/)?.[0];
    if (address) break;
  }
  assert.ok(address);
  const { origin, hash } = new URL(address);
  for (const path of ["/", "/app.js", "/app.css", "/logo.svg"]) {
    const response = await fetch(origin + path);
    assert.equal(response.status, 200);
    assert.ok((await response.text()).length > 0);
  }
  async function check() {
    const response = await fetch(origin + "/api/report", {
      method: "POST", headers: { Origin: origin, Authorization: "Bearer " + hash.slice(1) },
    });
    assert.equal(response.status, 200);
    return await response.json() as CheckReport;
  }
  assert.equal((await check()).overallStatus, "incomplete");
  writeFileSync(join(dir, "luregate.config.json"), JSON.stringify({ projectName: "test" }));
  assert.equal((await check()).overallStatus, "pass");
  const secret = "sb_secret_" + "abcdefghijklmno123456789012345";
  writeFileSync(join(dir, ".env.example"), "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=" + secret);
  const report = await check();
  assert.equal(report.overallStatus, "fail");
  assert.equal(JSON.stringify(report).includes(secret), false);
});
