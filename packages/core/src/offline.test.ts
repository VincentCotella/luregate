import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type { FetchLike } from "./checks/api-auth.js";
import {
  BUILTIN_NATIVE_CHECKS,
  createNativeCheckRegistry,
  defineAsyncNativeCheck,
  executeChecks,
  executeChecksAsync,
} from "./checks/registry.js";
import {
  BUILTIN_EXTERNAL_SCANNER_REGISTRY,
  createExternalScannerRegistry,
  type ScannerCommandRunner,
} from "./checks/scanners.js";
import { formatMarkdownReport } from "./report.js";
import { formatSarifReport } from "./sarif.js";
import { runChecks, runChecksAsync } from "./index.js";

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

function makeSyntheticSentinels() {
  const suffix = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  return {
    names: {
      stagingUrl: "LUREGATE_OFFLINE_TEST_STAGING_URL",
      aliceToken: "LUREGATE_OFFLINE_TEST_ALICE_TOKEN",
      bobToken: "LUREGATE_OFFLINE_TEST_BOB_TOKEN",
      nucleiUrl: "LUREGATE_OFFLINE_TEST_NUCLEI_URL",
    },
    values: {
      stagingUrl: `https://sentinel-staging-${suffix}.example.invalid`,
      aliceToken: `dummy_alice_${suffix}`,
      bobToken: `dummy_bob_${suffix}`,
      nucleiUrl: `https://sentinel-nuclei-${suffix}.example.invalid`,
      inlineAlice: `dummy_inline_alice_${suffix}`,
      inlineBob: `dummy_inline_bob_${suffix}`,
      inlineUrl: `https://user-${suffix}:pass-${suffix}@inline-${suffix}.example.invalid/api?token=q_${suffix}`,
      extraArgSecret: `dummy_arg_${suffix}`,
    },
  };
}

function assertNoSentinelLeak(text: string, values: Record<string, string>, label: string): void {
  for (const [name, value] of Object.entries(values)) {
    assert.equal(
      text.includes(value),
      false,
      `${label}: synthetic sentinel "${name}" leaked into output.`,
    );
  }
}

function createHostileEnvProxy(onAccess: (trap: string, prop: string | symbol) => void): Record<string, string | undefined> {
  return new Proxy({} as Record<string, string | undefined>, {
    get(_target, prop) {
      onAccess("get", prop);
      throw new Error(`Unexpected env read via get(${String(prop)})`);
    },
    has(_target, prop) {
      onAccess("has", prop);
      throw new Error(`Unexpected env read via has(${String(prop)})`);
    },
    ownKeys() {
      onAccess("ownKeys", "*");
      throw new Error("Unexpected env enumeration via ownKeys()");
    },
    getOwnPropertyDescriptor(_target, prop) {
      onAccess("getOwnPropertyDescriptor", prop);
      throw new Error(`Unexpected env inspection via getOwnPropertyDescriptor(${String(prop)})`);
    },
    getPrototypeOf() {
      onAccess("getPrototypeOf", "*");
      throw new Error("Unexpected env inspection via getPrototypeOf()");
    },
  });
}

function withAmbientEnvProxy<T>(
  entries: Record<string, string>,
  onRead: (trap: string, name: string | symbol) => void,
  fn: () => T | Promise<T>,
): T | Promise<T> {
  const originalEnvDesc = Object.getOwnPropertyDescriptor(process, "env");
  const originalEnv = process.env;
  const backedEnv: Record<string, string | undefined> = { ...originalEnv, ...entries };
  const watchedKeys = new Set<PropertyKey>(Object.keys(entries));
  const proxyEnv = new Proxy(backedEnv, {
    get(target, prop, receiver) {
      if (watchedKeys.has(prop)) onRead("get", prop);
      return Reflect.get(target, prop, receiver);
    },
    has(target, prop) {
      if (watchedKeys.has(prop)) onRead("has", prop);
      return Reflect.has(target, prop);
    },
    ownKeys(target) {
      onRead("ownKeys", "*");
      return Reflect.ownKeys(target);
    },
    getOwnPropertyDescriptor(target, prop) {
      if (watchedKeys.has(prop)) onRead("getOwnPropertyDescriptor", prop);
      return Reflect.getOwnPropertyDescriptor(target, prop);
    },
  });

  Object.defineProperty(process, "env", {
    configurable: true,
    enumerable: true,
    writable: true,
    value: proxyEnv,
  });

  const restore = () => {
    if (originalEnvDesc) {
      Object.defineProperty(process, "env", originalEnvDesc);
    }
  };

  let isAsync = false;
  try {
    const result = fn();
    if (result && typeof (result as Promise<T>).then === "function") {
      isAsync = true;
      return (result as Promise<T>).finally(restore);
    }
    return result;
  } finally {
    if (!isAsync) {
      restore();
    }
  }
}

function withGlobalFetchSpy<T>(
  onFetch: (input: RequestInfo | URL) => Response,
  fn: () => T | Promise<T>,
): T | Promise<T> {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => onFetch(input)) as FetchLike;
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

function writeFullUntrustedConfig(dir: string, sentinels: ReturnType<typeof makeSyntheticSentinels>): void {
  mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
  writeFileSync(
    join(dir, "supabase/migrations/001_init.sql"),
    `CREATE TABLE public.invoices (id uuid, user_id uuid);
     ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
     CREATE POLICY "owner_only" ON public.invoices FOR SELECT TO authenticated USING ((select auth.uid()) = user_id);`,
  );
  writeFileSync(join(dir, "app.ts"), "export const ok = true;\n");
  writeFileSync(
    join(dir, "luregate.config.json"),
    JSON.stringify(
      {
        schemaVersion: "0.1.0",
        projectName: "offline-boundary-fixture",
        // Untrusted attempts to lift the caller-enforced offline boundary:
        offline: false,
        network: true,
        permissions: { network: true, env: true, subprocess: true },
        profile: "staging",
        profiles: { staging: { network: true } },
        migrationsDir: "supabase/migrations",
        privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
        secrets: { enabled: true },
        scanners: [
          {
            tool: "nuclei",
            required: true,
            targetUrl: sentinels.values.inlineUrl,
            targetUrlEnv: sentinels.names.nucleiUrl,
            extraArgs: ["--header", `Authorization: Bearer ${sentinels.values.extraArgSecret}`],
          },
          { tool: "gitleaks", required: false },
          { tool: "trivy", required: true, minSeverity: "high" },
        ],
        apiAuth: {
          baseUrl: sentinels.values.inlineUrl,
          baseUrlEnv: sentinels.names.stagingUrl,
          aliceToken: sentinels.values.inlineAlice,
          aliceTokenEnv: sentinels.names.aliceToken,
          bobToken: sentinels.values.inlineBob,
          bobTokenEnv: sentinels.names.bobToken,
          routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
        },
      },
      null,
      2,
    ),
  );
}

test("offline mode blocks api-auth, binary probes, external scanners, and env reads in both sync and async Core runners", async () => {
  await withTempDir("luregate-core-offline-", async (dir) => {
    const sentinels = makeSyntheticSentinels();
    writeFullUntrustedConfig(dir, sentinels);

    const envTraps: string[] = [];
    const ambientReads: string[] = [];
    let injectedFetchCalls = 0;
    let globalFetchCalls = 0;
    let runnerCalls = 0;

    const hostileEnv = createHostileEnvProxy((trap, prop) => {
      envTraps.push(`${trap}:${String(prop)}`);
    });
    const spyFetch: FetchLike = async () => {
      injectedFetchCalls += 1;
      throw new Error("fetchFn must never be called in offline mode");
    };
    const spyRunner: ScannerCommandRunner = (command, args) => {
      runnerCalls += 1;
      throw new Error(`scannerCommandRunner must never be called in offline mode (${command} ${args.join(" ")})`);
    };

    const ambientEntries = {
      LUREGATE_STAGING_URL: sentinels.values.stagingUrl,
      LUREGATE_ALICE_TOKEN: sentinels.values.aliceToken,
      LUREGATE_BOB_TOKEN: sentinels.values.bobToken,
      [sentinels.names.stagingUrl]: sentinels.values.stagingUrl,
      [sentinels.names.aliceToken]: sentinels.values.aliceToken,
      [sentinels.names.bobToken]: sentinels.values.bobToken,
      [sentinels.names.nucleiUrl]: sentinels.values.nucleiUrl,
    };

    await withAmbientEnvProxy(
      ambientEntries,
      (trap, name) => ambientReads.push(`${trap}:${String(name)}`),
      async () => {
        await withGlobalFetchSpy(
          () => {
            globalFetchCalls += 1;
            return new Response(null, { status: 200 });
          },
          async () => {
            const syncReport = runChecks({
              targetDir: dir,
              offline: true,
              env: hostileEnv,
              fetchFn: spyFetch,
              scannerCommandRunner: spyRunner,
            });
            const asyncReport = await runChecksAsync({
              targetDir: dir,
              offline: true,
              env: hostileEnv,
              fetchFn: spyFetch,
              scannerCommandRunner: spyRunner,
            });

            // Also test omitting options.env so process.env fallback is never triggered.
            const syncAmbientReport = runChecks({
              targetDir: dir,
              offline: true,
              scannerCommandRunner: spyRunner,
            });
            // The stricter offline policy wins when a caller also disables external scanners.
            const asyncAmbientReport = await runChecksAsync({
              targetDir: dir,
              disableExternalScanners: true,
              offline: true,
              scannerCommandRunner: spyRunner,
            });

            assert.deepEqual(envTraps, [], "Injected env proxy must never be touched");
            assert.deepEqual(ambientReads, [], "Ambient process.env getters must never be read");
            assert.equal(injectedFetchCalls, 0);
            assert.equal(globalFetchCalls, 0);
            assert.equal(runnerCalls, 0);

            for (const [label, report] of [
              ["sync", syncReport],
              ["async", asyncReport],
              ["sync-ambient", syncAmbientReport],
              ["async-ambient", asyncAmbientReport],
            ] as const) {
              assert.equal(report.overallStatus, "incomplete", `${label}: expected incomplete verdict`);
              assert.deepEqual(
                report.findings.map((f) => [f.ruleId, f.status]),
                [
                  ["RLS-OK", "pass"],
                  ["SEC-OK", "pass"],
                  ["EXT-NUCLEI-OFFLINE", "incomplete"],
                  ["EXT-GITLEAKS-OFFLINE", "skipped"],
                  ["EXT-TRIVY-OFFLINE", "incomplete"],
                  ["AUTH-00", "incomplete"],
                ],
                `${label}: unexpected finding matrix`,
              );
              assert.deepEqual(report.summary, {
                totalChecks: 6,
                passed: 2,
                failed: 0,
                incomplete: 3,
                skipped: 1,
              });

              const authFinding = report.findings.find((f) => f.ruleId === "AUTH-00");
              assert.equal(authFinding?.needsConfiguration, undefined);

              assert.deepEqual(
                report.coverage,
                [
                  { kind: "static-sql", status: "ran" },
                  { kind: "secret-scan", status: "ran" },
                  { kind: "external-scanner", status: "incomplete", tool: "nuclei" },
                  { kind: "external-scanner", status: "skipped", tool: "gitleaks" },
                  { kind: "external-scanner", status: "incomplete", tool: "trivy" },
                  { kind: "http-status", status: "incomplete" },
                  { kind: "live-database", status: "not-run" },
                ],
                `${label}: coverage must reflect blocked/skipped checks honestly`,
              );
              assert.ok(
                report.coverageLimits.some((l) => /caller-enforced offline mode/i.test(l)),
                `${label}: coverageLimits must record offline mode`,
              );

              const jsonText = JSON.stringify(report);
              const mdText = formatMarkdownReport(report);
              const sarifText = formatSarifReport(report);
              assertNoSentinelLeak(jsonText, sentinels.values, `${label}-json`);
              assertNoSentinelLeak(mdText, sentinels.values, `${label}-markdown`);
              assertNoSentinelLeak(sarifText, sentinels.values, `${label}-sarif`);
              assert.equal(jsonText.includes(sentinels.names.stagingUrl), false);
              assert.equal(jsonText.includes(sentinels.names.aliceToken), false);
              assert.equal(jsonText.includes(sentinels.names.bobToken), false);
              assert.equal(jsonText.includes(sentinels.names.nucleiUrl), false);

              const sarif = JSON.parse(sarifText) as {
                runs: Array<{
                  invocations: Array<{
                    executionSuccessful: boolean;
                    toolExecutionNotifications: Array<{ descriptor: { id: string }; level: string }>;
                  }>;
                  results: Array<{ ruleId: string; level: string }>;
                }>;
              };
              assert.equal(sarif.runs[0]?.invocations[0]?.executionSuccessful, false);
              assert.deepEqual(
                sarif.runs[0]?.invocations[0]?.toolExecutionNotifications.map((n) => [n.descriptor.id, n.level]),
                [["EXT-GITLEAKS-OFFLINE", "note"]],
              );
              assert.deepEqual(
                sarif.runs[0]?.results.map((r) => r.ruleId),
                ["EXT-NUCLEI-OFFLINE", "EXT-TRIVY-OFFLINE", "AUTH-00"],
              );
            }
          },
        );
      },
    );
  });
});

test("without offline option, runChecks and runChecksAsync preserve existing behavior", async () => {
  await withTempDir("luregate-core-online-compat-", async (dir) => {
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001_init.sql"),
      `CREATE TABLE public.invoices (id uuid, user_id uuid);
       ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
       CREATE POLICY "owner_only" ON public.invoices FOR SELECT TO authenticated USING ((select auth.uid()) = user_id);`,
    );
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "online-compat-fixture",
        migrationsDir: "supabase/migrations",
        privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
        secrets: { enabled: true },
        scanners: [{ tool: "gitleaks", required: true }],
        apiAuth: {
          baseUrl: "https://compat.example.invalid",
          aliceTokenEnv: "COMPAT_ALICE",
          bobTokenEnv: "COMPAT_BOB",
          routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
        },
      }),
    );

    const runnerCalls: string[] = [];
    const stubRunner: ScannerCommandRunner = (command, args) => {
      runnerCalls.push(`${command} ${args[0]}`);
      if (args[0] === "--version") return { status: 0, stdout: `${command} 1.0.0` };
      const outIdx = args.indexOf("--report-path");
      assert.ok(outIdx >= 0 && args[outIdx + 1]);
      writeFileSync(args[outIdx + 1]!, "[]", "utf8");
      return { status: 0 };
    };

    let fetchCalls = 0;
    const stubFetch: FetchLike = async (_input, init) => {
      fetchCalls += 1;
      const headers = init?.headers as Record<string, string> | undefined;
      return new Response(null, {
        status: headers?.authorization === "Bearer compat-alice" ? 200 : 403,
      });
    };

    const env = { COMPAT_ALICE: "compat-alice", COMPAT_BOB: "compat-bob" };

    const syncReport = runChecks({
      targetDir: dir,
      env,
      fetchFn: stubFetch,
      scannerCommandRunner: stubRunner,
    });
    assert.equal(syncReport.overallStatus, "incomplete");
    assert.deepEqual(runnerCalls, ["gitleaks --version", "gitleaks detect"]);
    assert.equal(fetchCalls, 0);
    assert.deepEqual(
      syncReport.findings.map((f) => f.ruleId),
      ["RLS-OK", "SEC-OK", "EXT-GITLEAKS-OK", "CFG-02"],
    );

    runnerCalls.length = 0;
    const asyncReport = await runChecksAsync({
      targetDir: dir,
      offline: false,
      env,
      fetchFn: stubFetch,
      scannerCommandRunner: stubRunner,
    });
    assert.equal(asyncReport.overallStatus, "pass");
    assert.deepEqual(runnerCalls, ["gitleaks --version", "gitleaks detect"]);
    assert.equal(fetchCalls, 3);
    assert.deepEqual(
      asyncReport.findings.map((f) => f.ruleId),
      ["RLS-OK", "SEC-OK", "EXT-GITLEAKS-OK", "AUTH-OK"],
    );
  });
});

test("offline mode blocks custom network/env native checks, allows capability-free async checks, and fails closed on unregistered scanners", async () => {
  await withTempDir("luregate-core-offline-registry-", async (dir) => {
    // 1. Secret-like unsupported scanner tool is rejected by loadConfig (CFG-01) with zero leak/runner calls
    const secretLikeTool = "sk_live_FAKE_SENTINEL_12345678901234";
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "registry-unsupported-scanner",
        secrets: { enabled: true },
        scanners: [{ tool: secretLikeTool, required: false }],
      }),
    );

    let runnerCalls = 0;
    const spyRunner: ScannerCommandRunner = () => {
      runnerCalls += 1;
      return { status: 0 };
    };
    const hostileEnv = createHostileEnvProxy(() => {});
    const unsupportedReport = await runChecksAsync({
      targetDir: dir,
      offline: true,
      env: hostileEnv,
      scannerCommandRunner: spyRunner,
    });
    assert.equal(runnerCalls, 0);
    assert.equal(unsupportedReport.overallStatus, "incomplete");
    assert.equal(unsupportedReport.findings[0]?.ruleId, "CFG-01");
    assert.equal(JSON.stringify(unsupportedReport).includes(secretLikeTool), false);

    // 2. Valid config scanner IDs missing from the injected scannerRegistry fail closed as incomplete (never skipped)
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "registry-offline-fixture",
        secrets: { enabled: true },
        scanners: [{ tool: "gitleaks", required: false }],
      }),
    );

    let netCheckRan = false;
    let envCheckRan = false;
    let localAsyncContextKeys: string[] | undefined;

    const netAsync = defineAsyncNativeCheck({
      id: "custom-net",
      mode: "async",
      capabilities: { filesystem: "none", network: true, subprocess: false, env: false },
      select: () => true,
      async run() {
        netCheckRan = true;
        return [];
      },
    });
    const envAsync = defineAsyncNativeCheck({
      id: "custom-env",
      mode: "async",
      capabilities: { filesystem: "none", network: false, subprocess: false, env: true },
      select: () => true,
      async run() {
        envCheckRan = true;
        return [];
      },
    });
    const localAsync = defineAsyncNativeCheck({
      id: "custom-local-async",
      mode: "async",
      capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
      select: () => true,
      async run(_sel, ctx) {
        localAsyncContextKeys = Object.keys(ctx);
        assert.equal(Object.isFrozen(ctx), true);
        return [
          {
            ruleId: "LOCAL-ASYNC-OK",
            category: "secrets",
            status: "pass",
            severity: "info",
            title: "Local async ok",
            summary: "Capability-free async check ran offline.",
            evidence: "synthetic local async check",
          },
        ];
      },
    });

    const nativeRegistry = createNativeCheckRegistry([
      ...BUILTIN_NATIVE_CHECKS,
      netAsync,
      envAsync,
      localAsync,
    ]);
    const scannerRegistry = createExternalScannerRegistry([]);

    const syncReport = executeChecks(
      { targetDir: dir, offline: true, env: hostileEnv, scannerCommandRunner: spyRunner },
      nativeRegistry,
      scannerRegistry,
    );
    assert.equal(runnerCalls, 0);
    assert.equal(netCheckRan, false);
    assert.equal(envCheckRan, false);
    assert.equal(localAsyncContextKeys, undefined);
    assert.equal(syncReport.overallStatus, "incomplete");
    assert.deepEqual(
      syncReport.findings.map((f) => [f.ruleId, f.status, f.sourceTool]),
      [
        ["SEC-OK", "pass", "luregate-secrets"],
        ["EXT-GITLEAKS-ERR", "incomplete", "gitleaks"],
        ["CFG-OFFLINE", "incomplete", "custom-net"],
        ["CFG-OFFLINE", "incomplete", "custom-env"],
        ["CFG-02", "incomplete", undefined],
      ],
    );

    const asyncReport = await executeChecksAsync(
      { targetDir: dir, offline: true, env: hostileEnv, scannerCommandRunner: spyRunner },
      nativeRegistry,
      scannerRegistry,
    );
    assert.equal(runnerCalls, 0);
    assert.equal(netCheckRan, false);
    assert.equal(envCheckRan, false);
    assert.deepEqual(localAsyncContextKeys, []);
    assert.equal(asyncReport.overallStatus, "incomplete");
    assert.deepEqual(
      asyncReport.findings.map((f) => [f.ruleId, f.status, f.sourceTool]),
      [
        ["SEC-OK", "pass", "luregate-secrets"],
        ["EXT-GITLEAKS-ERR", "incomplete", "gitleaks"],
        ["CFG-OFFLINE", "incomplete", "custom-net"],
        ["CFG-OFFLINE", "incomplete", "custom-env"],
        ["LOCAL-ASYNC-OK", "pass", undefined],
      ],
    );
    assert.equal(BUILTIN_EXTERNAL_SCANNER_REGISTRY.size >= 6, true);
  });
});

test("offline mode never turns all-skipped optional scanners into pass and lets real local findings fail", async () => {
  await withTempDir("luregate-core-offline-verdicts-", async (dir) => {
    // 1. secrets disabled + only optional scanner -> incomplete (CFG-02), never pass
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "offline-all-skipped",
        secrets: { enabled: false },
        scanners: [{ tool: "gitleaks", required: false }],
      }),
    );

    const allSkippedSync = runChecks({ targetDir: dir, offline: true });
    const allSkippedAsync = await runChecksAsync({ targetDir: dir, offline: true });
    for (const report of [allSkippedSync, allSkippedAsync]) {
      assert.equal(report.overallStatus, "incomplete");
      assert.deepEqual(
        report.findings.map((f) => [f.ruleId, f.status]),
        [
          ["EXT-GITLEAKS-OFFLINE", "skipped"],
          ["CFG-02", "incomplete"],
        ],
      );
    }

    // 2. Local secret finding still fails (exit-1 precedence) even with blocked required api-auth/scanner
    const dummyToken = "sb_secret_OFFLINE_FAKE_TEST_ONLY_0123456789";
    writeFileSync(join(dir, ".env.local"), `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${dummyToken}\n`);
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "offline-local-fail",
        secrets: { enabled: true },
        scanners: [{ tool: "trivy", required: true }],
        apiAuth: {
          baseUrl: "https://blocked.example.invalid",
          aliceTokenEnv: "BLOCKED_ALICE",
          bobTokenEnv: "BLOCKED_BOB",
          routes: [{ name: "r", path: "/r", owner: "alice" }],
        },
      }),
    );

    let runnerCalls = 0;
    let fetchCalls = 0;
    const failReport = await runChecksAsync({
      targetDir: dir,
      offline: true,
      env: createHostileEnvProxy(() => {}),
      fetchFn: async () => {
        fetchCalls += 1;
        return new Response(null, { status: 200 });
      },
      scannerCommandRunner: () => {
        runnerCalls += 1;
        return { status: 0 };
      },
    });
    assert.equal(runnerCalls, 0);
    assert.equal(fetchCalls, 0);
    assert.equal(failReport.overallStatus, "fail");
    assert.ok(failReport.findings.some((f) => f.ruleId === "SEC-01" && f.status === "fail"));
    assert.ok(failReport.findings.some((f) => f.ruleId === "EXT-TRIVY-OFFLINE" && f.status === "incomplete"));
    assert.ok(failReport.findings.some((f) => f.ruleId === "AUTH-00" && f.status === "incomplete"));
    assert.equal(JSON.stringify(failReport).includes(dummyToken), false);
  });
});

test("offline mode succeeds cleanly when only local static checks are configured", async () => {
  await withTempDir("luregate-core-offline-pass-", async (dir) => {
    mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
    writeFileSync(
      join(dir, "supabase/migrations/001_init.sql"),
      `CREATE TABLE public.notes (id uuid, owner_id uuid);
       ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
       CREATE POLICY "owner_only" ON public.notes FOR SELECT TO authenticated USING ((select auth.uid()) = owner_id);`,
    );
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "offline-local-pass",
        migrationsDir: "supabase/migrations",
        privateTables: [{ table: "notes", ownerColumn: "owner_id" }],
        secrets: { enabled: true },
      }),
    );

    const report = await runChecksAsync({
      targetDir: dir,
      offline: true,
      env: createHostileEnvProxy(() => {}),
    });
    assert.equal(report.overallStatus, "pass");
    assert.deepEqual(
      report.findings.map((f) => f.ruleId),
      ["RLS-OK", "SEC-OK"],
    );
    assert.equal(report.summary.passed, 2);
    assert.equal(report.summary.skipped, 0);
    assert.equal(report.summary.incomplete, 0);
  });
});
