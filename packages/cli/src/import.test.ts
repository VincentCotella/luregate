import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { Ajv2020 } from "ajv/dist/2020.js";
import type { CheckReport } from "@luregate/core";
import { MAX_IMPORT_REPORT_BYTES, parseImportArgs, runImportCommand } from "./import.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const CLI_BIN = resolve(import.meta.dirname, "bin.js");
const CHECK_REPORT_SCHEMA = JSON.parse(
  readFileSync(resolve(REPO_ROOT, "schemas/luregate.check-report.0.1.0.schema.json"), "utf8"),
);
const ajv = new Ajv2020({ strict: true, allErrors: true });
const validateCheckReport = ajv.compile(CHECK_REPORT_SCHEMA);

const SYNTHETIC_SECRET = ["sk_live_", "cliImportTestFakeSecret9876543210"].join("");

function runCliOffline(args: string[], cwd: string) {
  const res = spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd,
    env: {
      PATH: `${dirname(process.execPath)}:/usr/bin:/bin`,
      NO_COLOR: "1",
      LANG: "C.UTF-8",
      HTTP_PROXY: "http://127.0.0.1:1",
      HTTPS_PROXY: "http://127.0.0.1:1",
      ALL_PROXY: "http://127.0.0.1:1",
      NO_PROXY: "",
    },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null);
  return res;
}

describe("luregate import CLI", () => {
  test("imports clean report (exit 0), validates --json against CheckReport schema, and writes --sarif-out / --markdown-out", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-cli-import-ok-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    writeFileSync(join(dir, "gitleaks.json"), "[]", "utf8");
    const sarifOut = join(dir, "out/report.sarif");
    const mdOut = join(dir, "out/report.md");

    const res = runCliOffline(
      [
        "import",
        "--tool",
        "gitleaks",
        "--input",
        "gitleaks.json",
        "--project",
        "demo-import",
        "--json",
        "--sarif-out",
        sarifOut,
        "--markdown-out",
        mdOut,
      ],
      dir,
    );
    assert.equal(res.status, 0, res.stderr);
    assert.equal(res.stderr, "");

    const json = JSON.parse(res.stdout) as CheckReport;
    assert.equal(
      validateCheckReport(json),
      true,
      `Schema errors: ${JSON.stringify(validateCheckReport.errors, null, 2)}`,
    );
    assert.equal(json.overallStatus, "pass");
    assert.equal(json.projectName, "demo-import");
    assert.equal(json.findings[0]?.ruleId, "EXT-GITLEAKS-IMPORT-OK");
    assert.match(json.findings[0]!.evidence, /imported from a saved report, not executed by Luregate/i);

    assert.ok(existsSync(sarifOut));
    const sarif = JSON.parse(readFileSync(sarifOut, "utf8")) as {
      version: string;
      runs: Array<{ results: unknown[]; invocations: Array<{ executionSuccessful: boolean }> }>;
    };
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0]?.results.length, 0);
    assert.equal(sarif.runs[0]?.invocations[0]?.executionSuccessful, true);

    assert.ok(existsSync(mdOut));
    const md = readFileSync(mdOut, "utf8");
    assert.match(md, /EXT-GITLEAKS-IMPORT-OK/);
    assert.match(md, /did not execute the scanners/i);
  });

  test("exits 1 on findings, redacts secrets, and renders --markdown and --sarif", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-cli-import-fail-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    writeFileSync(
      join(dir, "gitleaks.json"),
      JSON.stringify([
        {
          RuleID: "stripe-secret",
          Description: `Hardcoded ${SYNTHETIC_SECRET}`,
          File: "src/billing.ts",
          StartLine: 5,
          Secret: SYNTHETIC_SECRET,
        },
      ]),
      "utf8",
    );

    const mdRes = runCliOffline(
      ["import", "--tool", "gitleaks", "--input", "gitleaks.json", "--markdown"],
      dir,
    );
    assert.equal(mdRes.status, 1);
    assert.match(mdRes.stdout, /DELIVERY BLOCKED/);
    assert.match(mdRes.stdout, /EXT-GITLEAKS-stripe-secret/);
    assert.equal(mdRes.stdout.includes(SYNTHETIC_SECRET), false);

    const sarifRes = runCliOffline(
      ["import", "--tool", "gitleaks", "--input", "gitleaks.json", "--sarif"],
      dir,
    );
    assert.equal(sarifRes.status, 1);
    assert.equal(sarifRes.stdout.includes(SYNTHETIC_SECRET), false);
    const sarif = JSON.parse(sarifRes.stdout) as {
      runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
    };
    assert.equal(sarif.runs[0]?.results[0]?.ruleId, "EXT-GITLEAKS-stripe-secret");
    assert.equal(sarif.runs[0]?.results[0]?.level, "error");
  });

  test("handles partial reports (exit 2 without fail, exit 1 with fail) and multi-report --from aggregation", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-cli-import-multi-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    writeFileSync(join(dir, "gitleaks-ok.json"), "[]", "utf8");
    writeFileSync(
      join(dir, "opengrep-partial.json"),
      JSON.stringify({
        results: [],
        errors: [{ level: "error", code: 2, message: "syntax error" }],
      }),
      "utf8",
    );
    writeFileSync(
      join(dir, "trivy-fail.json"),
      JSON.stringify({
        SchemaVersion: 2,
        Results: [
          {
            Target: "package-lock.json",
            Vulnerabilities: [{ VulnerabilityID: "CVE-2026-4242", PkgName: "bad", Severity: "HIGH" }],
          },
        ],
      }),
      "utf8",
    );

    // pass + partial -> exit 2 (incomplete)
    const partialRes = runCliOffline(
      [
        "import",
        "--from",
        "gitleaks:gitleaks-ok.json",
        "--from",
        "opengrep:opengrep-partial.json",
        "--json",
      ],
      dir,
    );
    assert.equal(partialRes.status, 2);
    const partialJson = JSON.parse(partialRes.stdout) as CheckReport;
    assert.equal(validateCheckReport(partialJson), true);
    assert.equal(partialJson.overallStatus, "incomplete");
    assert.equal(partialJson.summary.passed, 1);
    assert.equal(partialJson.summary.incomplete, 1);

    // pass + partial + fail -> exit 1 (fail > incomplete > pass)
    const failRes = runCliOffline(
      [
        "import",
        "--from",
        "gitleaks:gitleaks-ok.json",
        "--from",
        "opengrep:opengrep-partial.json",
        "--from",
        "trivy:trivy-fail.json",
        "--json",
      ],
      dir,
    );
    assert.equal(failRes.status, 1);
    const failJson = JSON.parse(failRes.stdout) as CheckReport;
    assert.equal(validateCheckReport(failJson), true);
    assert.equal(failJson.overallStatus, "fail");
    assert.equal(failJson.summary.passed, 1);
    assert.equal(failJson.summary.incomplete, 1);
    assert.equal(failJson.summary.failed, 1);
  });

  test("rejects malformed, empty, missing, directory, symlink, and oversized files with exit 2", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-cli-import-bad-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    // Malformed
    writeFileSync(join(dir, "bad.json"), `{invalid ${SYNTHETIC_SECRET}`, "utf8");
    const badRes = runCliOffline(
      ["import", "--tool", "trivy", "--input", "bad.json", "--json"],
      dir,
    );
    assert.equal(badRes.status, 2);
    assert.equal(badRes.stdout.includes(SYNTHETIC_SECRET), false);
    const badJson = JSON.parse(badRes.stdout) as CheckReport;
    assert.equal(validateCheckReport(badJson), true);
    assert.equal(badJson.overallStatus, "incomplete");
    assert.equal(badJson.findings[0]?.ruleId, "EXT-TRIVY-INVALID-REPORT");

    // Empty (including nuclei)
    writeFileSync(join(dir, "empty.jsonl"), "", "utf8");
    const emptyRes = runCliOffline(
      ["import", "--tool", "nuclei", "--input", "empty.jsonl", "--json"],
      dir,
    );
    assert.equal(emptyRes.status, 2);
    const emptyJson = JSON.parse(emptyRes.stdout) as CheckReport;
    assert.equal(emptyJson.overallStatus, "incomplete");
    assert.equal(emptyJson.findings[0]?.ruleId, "EXT-NUCLEI-INVALID-REPORT");

    // Missing file
    const missingRes = runCliOffline(
      ["import", "--tool", "gitleaks", "--input", "nope.json"],
      dir,
    );
    assert.equal(missingRes.status, 2);
    assert.match(missingRes.stderr, /Cannot read report file/);

    // Directory
    mkdirSync(join(dir, "a-dir"));
    const dirRes = runCliOffline(
      ["import", "--tool", "gitleaks", "--input", "a-dir"],
      dir,
    );
    assert.equal(dirRes.status, 2);
    assert.match(dirRes.stderr, /not a regular file/);

    // Symlink
    writeFileSync(join(dir, "real.json"), "[]", "utf8");
    symlinkSync(join(dir, "real.json"), join(dir, "link.json"));
    const linkRes = runCliOffline(
      ["import", "--tool", "gitleaks", "--input", "link.json"],
      dir,
    );
    assert.equal(linkRes.status, 2);
    assert.match(linkRes.stderr, /symbolic link/i);

    // Oversized (> 16 MiB)
    const bigPath = join(dir, "big.json");
    writeFileSync(bigPath, Buffer.alloc(MAX_IMPORT_REPORT_BYTES + 1, 0x20));
    const bigRes = runCliOffline(
      ["import", "--tool", "gitleaks", "--input", "big.json", "--json"],
      dir,
    );
    assert.equal(bigRes.status, 2);
    const bigJson = JSON.parse(bigRes.stdout) as { ok: boolean; error: { code: string; message: string } };
    assert.equal(bigJson.ok, false);
    assert.equal(bigJson.error.code, "IMPORT_FILE_ERROR");
    assert.match(bigJson.error.message, /exceeds maximum size/);
  });

  test("handles export write errors (exit 2 on pass, exit 1 preserved on fail)", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-cli-import-export-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const occupiedDir = join(dir, "occupied");
    mkdirSync(occupiedDir);
    writeFileSync(join(dir, "clean.json"), "[]", "utf8");
    writeFileSync(
      join(dir, "fail.json"),
      JSON.stringify([{ RuleID: "leak", File: "a.ts", StartLine: 1, Secret: SYNTHETIC_SECRET }]),
      "utf8",
    );

    const passErrs: string[] = [];
    const passCode = runImportCommand(
      ["--tool", "gitleaks", "--input", "clean.json", "--sarif-out", occupiedDir],
      { cwd: dir, writeStdout: () => {}, writeStderr: (l) => passErrs.push(l) },
    );
    assert.equal(passCode, 2);
    assert.ok(passErrs.some((l) => l.includes("Failed to write sarif report")));

    const failErrs: string[] = [];
    const failCode = runImportCommand(
      ["--tool", "gitleaks", "--input", "fail.json", "--sarif-out", occupiedDir],
      { cwd: dir, writeStdout: () => {}, writeStderr: (l) => failErrs.push(l) },
    );
    assert.equal(failCode, 1);
    assert.ok(failErrs.some((l) => l.includes("Failed to write sarif report")));
  });

  test("parseImportArgs rejects invalid combinations and help lists luregate import", (t) => {
    const invalidCases = [
      [],
      ["--tool", "trivy"],
      ["--input", "report.json"],
      ["--tool", "trivy", "--input", "a.json", "--from", "gitleaks:b.json"],
      ["--tool", "invalidtool", "--input", "a.json"],
      ["--from", "nocolon"],
      ["--from", "trivy:"],
      ["--from", "trivy:a.json", "--min-severity", "low"],
      ["--from", "trivy:a.json", "--json-out", "out.txt", "--sarif-out", "out.txt"],
      ["--from", "trivy:a.json", "--unknown"],
      ["unexpected-pos"],
    ];

    for (const args of invalidCases) {
      assert.equal(parseImportArgs(args).ok, false, `Expected invalid args: ${JSON.stringify(args)}`);
    }

    const dir = mkdtempSync(join(tmpdir(), "luregate-cli-import-help-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const helpRes = runCliOffline(["help"], dir);
    assert.equal(helpRes.status, 0);
    assert.match(helpRes.stdout, /luregate import /);
  });
});
