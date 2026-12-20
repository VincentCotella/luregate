import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { FetchLike } from "./checks/api-auth.js";
import { executeExternalScanners, type ScannerCommandRunner } from "./checks/scanners.js";
import {
  SCANNER_DB_AGE_DAY_MS,
  buildReport,
  runChecks,
  runChecksAsync,
  runExternalScanners,
  type ExternalScannerTool,
  type ScannerDbAgeMap,
} from "./index.js";

const FIXED_NOW_ISO = "2026-12-20T12:00:00.000Z";
const FIXED_NOW_MS = Date.parse(FIXED_NOW_ISO);

function withTempDir<T>(prefix: string, fn: (dir: string) => T | Promise<T>): T | Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  let isAsync = false;
  try {
    const result = fn(dir);
    if (result && typeof (result as Promise<T>).then === "function") {
      isAsync = true;
      return (result as Promise<T>).finally(() => {
        rmSync(dir, { recursive: true, force: true });
      });
    }
    return result;
  } finally {
    if (!isAsync) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}

function withNoFetch<T>(fn: () => T | Promise<T>): T | Promise<T> {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (() => {
    throw new Error("Network access via fetch() is forbidden in scanner-db-age wiring tests");
  }) as typeof fetch;
  let isAsync = false;
  try {
    const result = fn();
    if (result && typeof (result as Promise<T>).then === "function") {
      isAsync = true;
      return (result as Promise<T>).finally(() => {
        globalThis.fetch = originalFetch;
      });
    }
    return result;
  } finally {
    if (!isAsync) {
      globalThis.fetch = originalFetch;
    }
  }
}

function findOutputPath(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--report-path" || arg === "--output" || arg === "-o") {
      return args[i + 1];
    }
  }
  return undefined;
}

function makeCleanRunner(calls: string[]): ScannerCommandRunner {
  return (command, args) => {
    calls.push(`${command} ${args[0] ?? ""}`.trim());
    if (args[0] === "--version") {
      return { status: 0, stdout: `${command} 1.0.0` };
    }
    const outPath = findOutputPath(args);
    assert.ok(outPath, `Expected output file argument for ${command}`);
    if (command === "trivy") {
      writeFileSync(outPath, '{"SchemaVersion":2,"Results":[]}', "utf8");
    } else if (command === "opengrep" || command === "semgrep") {
      writeFileSync(outPath, '{"results":[],"errors":[]}', "utf8");
    } else if (command === "nuclei") {
      writeFileSync(outPath, "", "utf8");
    } else {
      writeFileSync(outPath, "[]", "utf8");
    }
    return { status: 0 };
  };
}

function writeMetadata(dir: string, relPath: string, content: unknown): string {
  const fullPath = join(dir, relPath);
  const parent = fullPath.slice(0, fullPath.lastIndexOf("/"));
  if (parent.length > dir.length) {
    mkdirSync(parent, { recursive: true });
  }
  const raw = typeof content === "string" ? content : JSON.stringify(content);
  writeFileSync(fullPath, raw, "utf8");
  return fullPath;
}

function assertNoPathLeak(text: string, forbidden: string[]): void {
  for (const item of forbidden) {
    assert.equal(
      text.includes(item),
      false,
      `Expected output not to leak "${item}", got: ${text}`,
    );
  }
}

test("fresh metadata authorizes scanner execution without counting as a passing check on its own", () => {
  withNoFetch(() => {
    withTempDir("luregate-db-age-fresh-", (dir) => {
      const maxAgeMs = 24 * 60 * 60 * 1000;
      writeMetadata(dir, "cache/trivy/metadata.json", {
        UpdatedAt: new Date(FIXED_NOW_MS - maxAgeMs).toISOString(),
      });

      // 1. Exact boundary (ageMs === maxAgeMs) allows execution and emits only the scanner's own single pass.
      const calls: string[] = [];
      const findings = executeExternalScanners(
        dir,
        [{ tool: "trivy", required: true }],
        {
          runCommand: makeCleanRunner(calls),
          scannerDbAge: { trivy: { metadataPath: "cache/trivy/metadata.json", maxAgeMs } },
          now: FIXED_NOW_ISO,
        },
      );

      assert.deepEqual(calls, ["trivy --version", "trivy fs"]);
      assert.deepEqual(
        findings.map((f) => [f.ruleId, f.status, f.sourceTool]),
        [["EXT-TRIVY-OK", "pass", "trivy"]],
      );

      // 2. Fresh metadata with missing optional binary yields skipped (never pass) -> overall incomplete.
      const missingCalls: string[] = [];
      const missingRunner: ScannerCommandRunner = (command, args) => {
        missingCalls.push(`${command} ${args[0] ?? ""}`.trim());
        const err = new Error(`spawnSync ${command} ENOENT`) as NodeJS.ErrnoException;
        err.code = "ENOENT";
        return { status: null, error: err };
      };
      const optionalFindings = runExternalScanners(
        dir,
        [{ tool: "trivy", required: false }],
        {
          runCommand: missingRunner,
          scannerDbAge: { trivy: { metadataPath: "./cache/trivy/metadata.json", maxAgeMs } },
          now: FIXED_NOW_MS,
        },
      );

      assert.deepEqual(missingCalls, ["trivy --version"]);
      assert.deepEqual(
        optionalFindings.map((f) => [f.ruleId, f.status, f.sourceTool]),
        [["EXT-TRIVY-MISSING", "skipped", "trivy"]],
      );
      const report = buildReport({ targetDir: dir, projectName: "fresh-skipped", findings: optionalFindings });
      assert.equal(report.overallStatus, "incomplete");
      assert.equal(report.summary.passed, 0);
      assert.equal(report.summary.skipped, 1);

      // 3. Fresh metadata with failing scanner execution still fails/incomplete without inflated pass count.
      const errorFindings = runExternalScanners(
        dir,
        [{ tool: "trivy", required: true }],
        {
          runCommand: (_cmd, args) =>
            args[0] === "--version" ? { status: 0, stdout: "trivy 1.0.0" } : { status: 2, stderr: "boom" },
          scannerDbAge: { trivy: { metadataPath: "cache/trivy/metadata.json", maxAgeMs } },
          now: new Date(FIXED_NOW_MS),
        },
      );
      assert.deepEqual(
        errorFindings.map((f) => [f.ruleId, f.status]),
        [["EXT-TRIVY-ERR", "incomplete"]],
      );
    });
  });
});

test("stale, missing, and invalid metadata return incomplete without probing or running the scanner (even when optional)", () => {
  withNoFetch(() => {
    withTempDir("luregate-db-age-block-", (dir) => {
      withTempDir("luregate-db-age-outside-", (outsideDir) => {
        const maxAgeMs = 24 * 60 * 60 * 1000;
        const fakeSecret = ["sk", "live", "1234567890abcdefghijklmnop"].join("_");

        writeMetadata(dir, "cache/stale.json", {
          UpdatedAt: new Date(FIXED_NOW_MS - maxAgeMs - 1).toISOString(),
        });
        writeMetadata(dir, "cache/default-stale.json", {
          UpdatedAt: new Date(FIXED_NOW_MS - 7 * SCANNER_DB_AGE_DAY_MS - 1).toISOString(),
        });
        const noTsPath = writeMetadata(dir, "cache/no-timestamp.json", { Version: 2 });
        utimesSync(noTsPath, new Date(FIXED_NOW_MS), new Date(FIXED_NOW_MS));

        const nonJsonFreshMtime = writeMetadata(dir, "cache/meta.txt", "not json content");
        utimesSync(nonJsonFreshMtime, new Date(FIXED_NOW_MS), new Date(FIXED_NOW_MS));

        writeMetadata(dir, "cache/bad-json.json", `{"secret":"${fakeSecret}`);
        writeMetadata(dir, "cache/array.json", [FIXED_NOW_ISO]);
        writeMetadata(dir, "cache/future.json", {
          UpdatedAt: new Date(FIXED_NOW_MS + 1000).toISOString(),
        });
        writeMetadata(dir, "cache/oversized.json", {
          UpdatedAt: FIXED_NOW_ISO,
          pad: "x".repeat(70 * 1024),
        });
        const validAbsInside = writeMetadata(dir, "cache/valid.json", {
          UpdatedAt: FIXED_NOW_ISO,
        });

        const outsideMeta = writeMetadata(outsideDir, "outside.json", {
          UpdatedAt: FIXED_NOW_ISO,
        });
        symlinkSync(outsideMeta, join(dir, "cache/symlink-leaf.json"));
        symlinkSync(outsideDir, join(dir, "cache/symlink-dir"));

        const cases: Array<{
          name: string;
          scannerDbAge: ScannerDbAgeMap;
          now?: Date | number | string;
          expectedRuleId: string;
        }> = [
          {
            name: "stale explicit maxAgeMs + 1",
            scannerDbAge: { trivy: { metadataPath: "cache/stale.json", maxAgeMs } },
            expectedRuleId: "EXT-TRIVY-DB-STALE",
          },
          {
            name: "stale default trivy policy (7d + 1ms)",
            scannerDbAge: { trivy: { metadataPath: "cache/default-stale.json" } },
            expectedRuleId: "EXT-TRIVY-DB-STALE",
          },
          {
            name: "missing file",
            scannerDbAge: { trivy: { metadataPath: "cache/does-not-exist.json" } },
            expectedRuleId: "EXT-TRIVY-DB-UNKNOWN",
          },
          {
            name: "JSON missing timestamp despite fresh mtime",
            scannerDbAge: { trivy: { metadataPath: "cache/no-timestamp.json" } },
            expectedRuleId: "EXT-TRIVY-DB-UNKNOWN",
          },
          {
            name: "non-.json file is parsed strictly as JSON (no mtime fallback)",
            scannerDbAge: { trivy: { metadataPath: "cache/meta.txt" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "malformed JSON",
            scannerDbAge: { trivy: { metadataPath: "cache/bad-json.json" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "non-object JSON root",
            scannerDbAge: { trivy: { metadataPath: "cache/array.json" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "future timestamp",
            scannerDbAge: { trivy: { metadataPath: "cache/future.json" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "oversized JSON",
            scannerDbAge: { trivy: { metadataPath: "cache/oversized.json" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "invalid maxAgeMs",
            scannerDbAge: { trivy: { metadataPath: "cache/valid.json", maxAgeMs: -1 } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "invalid now clock",
            scannerDbAge: { trivy: { metadataPath: "cache/valid.json" } },
            now: "not-a-timestamp",
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "relative path traversal",
            scannerDbAge: { trivy: { metadataPath: "../outside/outside.json" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "absolute path outside targetDir",
            scannerDbAge: { trivy: { metadataPath: outsideMeta } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "absolute path even when inside targetDir",
            scannerDbAge: { trivy: { metadataPath: validAbsInside } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "dot path",
            scannerDbAge: { trivy: { metadataPath: "." } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "backslash path",
            scannerDbAge: { trivy: { metadataPath: "cache\\valid.json" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "NUL byte in path",
            scannerDbAge: { trivy: { metadataPath: "cache/valid.json\0.txt" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "symlink leaf",
            scannerDbAge: { trivy: { metadataPath: "cache/symlink-leaf.json" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "intermediate symlink directory",
            scannerDbAge: { trivy: { metadataPath: "cache/symlink-dir/outside.json" } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "malformed entry object",
            scannerDbAge: { trivy: null as unknown as { metadataPath: string } },
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
          {
            name: "malformed scannerDbAge map",
            scannerDbAge: [] as unknown as ScannerDbAgeMap,
            expectedRuleId: "EXT-TRIVY-DB-INVALID",
          },
        ];

        for (const tc of cases) {
          let runnerCalls = 0;
          const runner: ScannerCommandRunner = () => {
            runnerCalls += 1;
            throw new Error(`Probe/scanner must not run for case: ${tc.name}`);
          };

          const findings = runExternalScanners(
            dir,
            [{ tool: "trivy", required: false }],
            {
              runCommand: runner,
              scannerDbAge: tc.scannerDbAge,
              now: "now" in tc ? tc.now : FIXED_NOW_ISO,
            },
          );

          assert.equal(runnerCalls, 0, `${tc.name}: expected zero runner calls`);
          assert.equal(findings.length, 1, `${tc.name}: expected single finding`);
          assert.equal(findings[0]?.ruleId, tc.expectedRuleId, tc.name);
          assert.equal(findings[0]?.status, "incomplete", tc.name);
          assert.equal(findings[0]?.sourceTool, "trivy", tc.name);
          assert.equal(findings[0]?.evidenceKind, "external-scanner", tc.name);

          const serialized = JSON.stringify(findings);
          assertNoPathLeak(serialized, [dir, outsideDir, outsideMeta, validAbsInside, fakeSecret]);
        }
      });
    });
  });
});

test("mixed scanners enforce freshness per tool while leaving unconfigured tools unaffected", () => {
  withNoFetch(() => {
    withTempDir("luregate-db-age-mixed-", (dir) => {
      writeMetadata(dir, "cache/trivy.json", {
        UpdatedAt: new Date(FIXED_NOW_MS - 10 * SCANNER_DB_AGE_DAY_MS).toISOString(),
      });
      writeMetadata(dir, "cache/opengrep.json", {
        updatedAt: FIXED_NOW_ISO,
      });

      const calls: string[] = [];
      const findings = executeExternalScanners(
        dir,
        [
          { tool: "gitleaks", required: true },
          { tool: "trivy", required: true },
          { tool: "opengrep", required: true },
        ],
        {
          runCommand: makeCleanRunner(calls),
          scannerDbAge: {
            trivy: { metadataPath: "cache/trivy.json" },
            opengrep: { metadataPath: "cache/opengrep.json" },
          },
          now: FIXED_NOW_ISO,
        },
      );

      assert.deepEqual(calls, [
        "gitleaks --version",
        "gitleaks detect",
        "opengrep --version",
        "opengrep scan",
      ]);
      assert.deepEqual(
        findings.map((f) => [f.sourceTool, f.ruleId, f.status]),
        [
          ["gitleaks", "EXT-GITLEAKS-OK", "pass"],
          ["trivy", "EXT-TRIVY-DB-STALE", "incomplete"],
          ["opengrep", "EXT-OPENGREP-OK", "pass"],
        ],
      );

      const report = buildReport({ targetDir: dir, projectName: "mixed-db-age", findings });
      assert.equal(report.overallStatus, "incomplete");
      assert.deepEqual(report.summary, {
        totalChecks: 3,
        passed: 2,
        failed: 0,
        incomplete: 1,
        skipped: 0,
      });
    });
  });
});

test("runChecksAsync and runChecks wire scannerDbAge and have no effect by default or in offline/disabled mode", async () => {
  await withNoFetch(async () => {
    await withTempDir("luregate-db-age-orchestration-", async (dir) => {
      writeFileSync(join(dir, "app.ts"), "export const ok = true;\n", "utf8");
      writeFileSync(
        join(dir, "luregate.config.json"),
        JSON.stringify({
          schemaVersion: "0.1.0",
          projectName: "db-age-wiring",
          secrets: { enabled: true },
          scanners: [
            { tool: "trivy", required: true },
            { tool: "gitleaks", required: false },
          ],
          apiAuth: {
            baseUrl: "https://staging.example.invalid",
            aliceTokenEnv: "TEST_ALICE",
            bobTokenEnv: "TEST_BOB",
            routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
          },
        }),
      );

      const stubFetch: FetchLike = async (_input, init) => {
        const headers = init?.headers as Record<string, string> | undefined;
        return new Response(null, {
          status: headers?.authorization === "Bearer alice-tok" ? 200 : 403,
        });
      };
      const env = { TEST_ALICE: "alice-tok", TEST_BOB: "bob-tok" };

      // 1. Default (no scannerDbAge option): runs normally even when no metadata file exists.
      const defaultCalls: string[] = [];
      const defaultAsync = await runChecksAsync({
        targetDir: dir,
        env,
        fetchFn: stubFetch,
        scannerCommandRunner: makeCleanRunner(defaultCalls),
      });
      assert.equal(defaultAsync.overallStatus, "pass");
      assert.deepEqual(defaultCalls, [
        "trivy --version",
        "trivy fs",
        "gitleaks --version",
        "gitleaks detect",
      ]);

      // 2. Offline mode with malformed/missing scannerDbAge: zero reads, zero runner calls, identical offline findings.
      let offlineRunnerCalls = 0;
      const offlineRunner: ScannerCommandRunner = () => {
        offlineRunnerCalls += 1;
        throw new Error("Runner must never be called offline");
      };
      const offlineReport = await runChecksAsync({
        targetDir: dir,
        offline: true,
        scannerCommandRunner: offlineRunner,
        scannerDbAge: {
          trivy: { metadataPath: "cache/missing.json" },
          gitleaks: { metadataPath: "../escape.json" },
        },
        now: "invalid-clock-ignored-offline",
      });
      assert.equal(offlineRunnerCalls, 0);
      assert.equal(offlineReport.overallStatus, "incomplete");
      assert.deepEqual(
        offlineReport.findings.map((f) => [f.ruleId, f.status]),
        [
          ["SEC-OK", "pass"],
          ["EXT-TRIVY-OFFLINE", "incomplete"],
          ["EXT-GITLEAKS-OFFLINE", "skipped"],
          ["AUTH-00", "incomplete"],
        ],
      );

      // 3. disableExternalScanners with scannerDbAge: zero reads, zero runner calls, identical disabled findings.
      const disabledReport = runChecks({
        targetDir: dir,
        disableExternalScanners: true,
        scannerCommandRunner: offlineRunner,
        scannerDbAge: {
          trivy: { metadataPath: "cache/missing.json" },
        },
        now: "invalid-clock-ignored-disabled",
      });
      assert.equal(offlineRunnerCalls, 0);
      assert.deepEqual(
        disabledReport.findings.map((f) => [f.ruleId, f.status]),
        [
          ["SEC-OK", "pass"],
          ["EXT-TRIVY-DISABLED", "incomplete"],
          ["EXT-GITLEAKS-DISABLED", "skipped"],
          ["CFG-02", "incomplete"],
        ],
      );

      // 4. Stale metadata in runChecksAsync blocks trivy probe/run while gitleaks and apiAuth run normally.
      writeMetadata(dir, "cache/trivy/metadata.json", {
        UpdatedAt: new Date(FIXED_NOW_MS - 3 * SCANNER_DB_AGE_DAY_MS).toISOString(),
      });
      const staleCalls: string[] = [];
      const staleAsync = await runChecksAsync({
        targetDir: dir,
        env,
        fetchFn: stubFetch,
        scannerCommandRunner: makeCleanRunner(staleCalls),
        scannerDbAge: {
          trivy: {
            metadataPath: "cache/trivy/metadata.json",
            maxAgeMs: 24 * 60 * 60 * 1000,
          },
        },
        now: FIXED_NOW_ISO,
      });
      assert.equal(staleAsync.overallStatus, "incomplete");
      assert.deepEqual(staleCalls, ["gitleaks --version", "gitleaks detect"]);
      assert.deepEqual(
        staleAsync.findings.map((f) => [f.ruleId, f.status]),
        [
          ["SEC-OK", "pass"],
          ["EXT-TRIVY-DB-STALE", "incomplete"],
          ["EXT-GITLEAKS-OK", "pass"],
          ["AUTH-OK", "pass"],
        ],
      );
      assert.equal(
        staleAsync.findings.find((f) => f.ruleId === "EXT-TRIVY-DB-STALE")?.file,
        "cache/trivy/metadata.json",
      );

      // 5. Fresh metadata in runChecksAsync authorizes trivy without adding an extra pass finding.
      writeMetadata(dir, "cache/trivy/metadata.json", {
        UpdatedAt: FIXED_NOW_ISO,
      });
      const freshCalls: string[] = [];
      const freshAsync = await runChecksAsync({
        targetDir: dir,
        env,
        fetchFn: stubFetch,
        scannerCommandRunner: makeCleanRunner(freshCalls),
        scannerDbAge: {
          trivy: {
            metadataPath: "cache/trivy/metadata.json",
            maxAgeMs: 24 * 60 * 60 * 1000,
          },
        },
        now: FIXED_NOW_ISO,
      });
      assert.equal(freshAsync.overallStatus, "pass");
      assert.deepEqual(freshCalls, [
        "trivy --version",
        "trivy fs",
        "gitleaks --version",
        "gitleaks detect",
      ]);
      assert.deepEqual(
        freshAsync.findings.map((f) => [f.ruleId, f.status]),
        [
          ["SEC-OK", "pass"],
          ["EXT-TRIVY-OK", "pass"],
          ["EXT-GITLEAKS-OK", "pass"],
          ["AUTH-OK", "pass"],
        ],
      );
      assert.equal(freshAsync.summary.passed, 4);
      assert.ok(
        freshAsync.coverage?.some(
          (entry) => entry.kind === "external-scanner" && entry.tool === "trivy" && entry.status === "ran",
        ),
      );
    });
  });
});

test("prototype keys in scannerDbAge never affect registered scanners", () => {
  withNoFetch(() => {
    withTempDir("luregate-db-age-proto-", (dir) => {
      const inherited = Object.create({
        trivy: { metadataPath: "cache/missing.json" },
      }) as ScannerDbAgeMap;
      const calls: string[] = [];
      const findings = executeExternalScanners(
        dir,
        [{ tool: "trivy" as ExternalScannerTool, required: true }],
        {
          runCommand: makeCleanRunner(calls),
          scannerDbAge: inherited,
          now: FIXED_NOW_ISO,
        },
      );
      assert.deepEqual(calls, ["trivy --version", "trivy fs"]);
      assert.deepEqual(
        findings.map((f) => [f.ruleId, f.status]),
        [["EXT-TRIVY-OK", "pass"]],
      );
    });
  });
});
