import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import * as corePublic from "./index.js";
import {
  BUILTIN_NATIVE_CHECK_REGISTRY,
  BUILTIN_NATIVE_CHECKS,
  apiAuthNativeCheck,
  createNativeCheckRegistry,
  defineAsyncNativeCheck,
  defineSyncNativeCheck,
  executeChecks,
  executeChecksAsync,
  rlsNativeCheck,
  secretsNativeCheck,
  type AnyNativeCheckDefinition,
} from "./checks/registry.js";
import type { FetchLike } from "./checks/api-auth.js";
import {
  BUILTIN_EXTERNAL_SCANNER_ADAPTERS,
  BUILTIN_EXTERNAL_SCANNER_REGISTRY,
  ScannerInvalidReportError,
  betterleaksScannerAdapter,
  createExternalScannerRegistry,
  defineExternalScannerAdapter,
  executeExternalScanners,
  gitleaksScannerAdapter,
  nucleiScannerAdapter,
  opengrepScannerAdapter,
  semgrepScannerAdapter,
  trivyScannerAdapter,
  type AnyExternalScannerAdapterDefinition,
  type ScannerCommandRunner,
} from "./checks/scanners.js";
import type { ExternalScannerConfig, ExternalScannerTool, Finding } from "./types.js";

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

function findOutputPath(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--report-path" || arg === "--output" || arg === "-o") {
      return args[i + 1];
    }
  }
  return undefined;
}

function makeErrnoError(message: string, code: string): NodeJS.ErrnoException {
  const err = new Error(message) as NodeJS.ErrnoException;
  err.code = code;
  return err;
}

function writeFullFixture(dir: string): void {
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
    JSON.stringify({
      schemaVersion: "0.1.0",
      projectName: "registry-full-fixture",
      migrationsDir: "supabase/migrations",
      privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
      secrets: { enabled: true },
      scanners: [
        { tool: "gitleaks", required: true },
        { tool: "trivy", required: true, minSeverity: "high" },
      ],
      apiAuth: {
        baseUrl: "https://staging.example.invalid",
        aliceTokenEnv: "TEST_ALICE_TOKEN",
        bobTokenEnv: "TEST_BOB_TOKEN",
        routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
      },
    }),
  );
}

test("built-in native check registry is typed, deterministic, immutable, and stays internal", () => {
  assert.deepEqual(BUILTIN_NATIVE_CHECK_REGISTRY.ids(), ["rls", "secrets", "api-auth"]);
  assert.equal(BUILTIN_NATIVE_CHECK_REGISTRY.size, 3);
  assert.equal(BUILTIN_NATIVE_CHECK_REGISTRY.has("rls"), true);
  assert.equal(BUILTIN_NATIVE_CHECK_REGISTRY.has("secrets"), true);
  assert.equal(BUILTIN_NATIVE_CHECK_REGISTRY.has("api-auth"), true);
  assert.equal(BUILTIN_NATIVE_CHECK_REGISTRY.has("gitleaks"), false);

  const rls = BUILTIN_NATIVE_CHECK_REGISTRY.get("rls");
  const secrets = BUILTIN_NATIVE_CHECK_REGISTRY.get("secrets");
  const apiAuth = BUILTIN_NATIVE_CHECK_REGISTRY.get("api-auth");

  assert.equal(rls?.mode, "sync");
  assert.deepEqual(rls?.capabilities, {
    filesystem: "read",
    network: false,
    subprocess: false,
    env: false,
  });

  assert.equal(secrets?.mode, "sync");
  assert.deepEqual(secrets?.capabilities, {
    filesystem: "read",
    network: false,
    subprocess: false,
    env: false,
  });

  assert.equal(apiAuth?.mode, "async");
  assert.deepEqual(apiAuth?.capabilities, {
    filesystem: "none",
    network: true,
    subprocess: false,
    env: true,
  });

  assert.equal(Object.isFrozen(BUILTIN_NATIVE_CHECK_REGISTRY), true);
  assert.equal(Object.isFrozen(BUILTIN_NATIVE_CHECK_REGISTRY.list()), true);
  assert.equal(Object.isFrozen(BUILTIN_NATIVE_CHECK_REGISTRY.ids()), true);
  assert.equal(Object.isFrozen(rls), true);
  assert.equal(Object.isFrozen(rls?.capabilities), true);

  // Mutating caller-supplied arrays/objects must not mutate a created registry
  const mutableCaps = {
    filesystem: "read" as const,
    network: false as const,
    subprocess: false as const,
    env: false as const,
  };
  const customInput: AnyNativeCheckDefinition[] = [
    defineSyncNativeCheck({
      id: "mutable-test",
      mode: "sync",
      capabilities: mutableCaps,
      select: () => ({ ok: true }),
      run: () => [],
    }),
  ];
  const reg = createNativeCheckRegistry(customInput);
  customInput.push(secretsNativeCheck);
  (mutableCaps as { filesystem: string }).filesystem = "none";

  assert.deepEqual(reg.ids(), ["mutable-test"]);
  assert.equal(reg.get("mutable-test")?.capabilities.filesystem, "read");

  // Public @luregate/core surface must not leak internal registry or manifest APIs
  assert.equal("BUILTIN_NATIVE_CHECK_REGISTRY" in corePublic, false);
  assert.equal("createNativeCheckRegistry" in corePublic, false);
  assert.equal("executeChecks" in corePublic, false);
  assert.equal("executeChecksAsync" in corePublic, false);
});

test("registry rejects duplicate IDs, invalid IDs, and disallowed capabilities", () => {
  const duplicateRls = defineSyncNativeCheck({
    id: "rls",
    mode: "sync",
    capabilities: { filesystem: "read", network: false, subprocess: false, env: false },
    select: () => null,
    run: () => [],
  });

  assert.throws(
    () => createNativeCheckRegistry([rlsNativeCheck, duplicateRls]),
    /Duplicate native check id: "rls"/,
  );
  assert.throws(
    () => createNativeCheckRegistry([...BUILTIN_NATIVE_CHECKS, apiAuthNativeCheck]),
    /Duplicate native check id: "api-auth"/,
  );

  for (const badId of ["", "   ", "RLS", "api_auth", "../evil", "1check"]) {
    assert.throws(
      () =>
        createNativeCheckRegistry([
          {
            id: badId,
            mode: "sync",
            capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
            select: () => null,
            run: () => [],
          },
        ]),
      /Invalid native check id/,
      `Expected id ${JSON.stringify(badId)} to be rejected`,
    );
  }

  assert.throws(
    () =>
      createNativeCheckRegistry([
        {
          id: "bad-mode",
          mode: "streaming" as "sync",
          capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
          select: () => null,
          run: () => [],
        },
      ]),
    /Invalid mode/,
  );

  assert.throws(
    () =>
      createNativeCheckRegistry([
        {
          id: "write-fs",
          mode: "sync",
          capabilities: {
            filesystem: "write" as "read",
            network: false,
            subprocess: false,
            env: false,
          },
          select: () => null,
          run: () => [],
        },
      ]),
    /Invalid filesystem capability/,
  );

  assert.throws(
    () =>
      createNativeCheckRegistry([
        {
          id: "subproc-check",
          mode: "async",
          capabilities: {
            filesystem: "read",
            network: false,
            subprocess: true as unknown as false,
            env: false,
          },
          select: () => null,
          run: async () => [],
        },
      ]),
    /cannot declare subprocess capability/,
  );

  assert.throws(
    () =>
      createNativeCheckRegistry([
        {
          id: "sync-net",
          mode: "sync",
          capabilities: {
            filesystem: "none",
            network: true as unknown as false,
            subprocess: false,
            env: false,
          },
          select: () => null,
          run: () => [],
        },
      ]),
    /Synchronous native check "sync-net" cannot declare network capability/,
  );

  assert.throws(
    () =>
      createNativeCheckRegistry([
        {
          id: "sync-env",
          mode: "sync",
          capabilities: {
            filesystem: "none",
            network: false,
            subprocess: false,
            env: true as unknown as false,
          },
          select: () => null,
          run: () => [],
        },
      ]),
    /Synchronous native check "sync-env" cannot declare env capability/,
  );
});

test("adding an internal dummy sync or async check requires zero orchestrator changes and preserves exact ordering", async () => {
  await withTempDir("luregate-registry-dummy-", async (dir) => {
    writeFullFixture(dir);

    const trace: string[] = [];
    let dummySyncSelectCalls = 0;
    let dummyAsyncSelectCalls = 0;
    let dummyAsyncRunCalls = 0;

    const dummySync = defineSyncNativeCheck({
      id: "dummy-sync",
      mode: "sync",
      capabilities: {
        filesystem: "read",
        network: false,
        subprocess: false,
        env: false,
      },
      select(config) {
        dummySyncSelectCalls++;
        return { projectName: config.projectName };
      },
      run(selection, context) {
        trace.push(`dummy-sync:${context.targetDir}`);
        assert.deepEqual(Object.keys(context), ["targetDir"]);
        assert.equal("env" in context, false);
        assert.equal("fetchFn" in context, false);
        return [
          {
            ruleId: "DUMMY-SYNC-OK",
            category: "secrets",
            status: "pass",
            severity: "info",
            title: `Dummy sync passed for ${selection.projectName}`,
            summary: "Internal dummy sync check ran through the unchanged orchestrator.",
            evidence: "synthetic sync check",
          },
        ];
      },
    });

    const dummyAsync = defineAsyncNativeCheck({
      id: "dummy-async",
      mode: "async",
      capabilities: {
        filesystem: "none",
        network: true,
        subprocess: false,
        env: true,
      },
      select(config) {
        dummyAsyncSelectCalls++;
        return config.apiAuth ? { routeCount: config.apiAuth.routes.length } : null;
      },
      async run(selection, context) {
        dummyAsyncRunCalls++;
        trace.push(`dummy-async:${selection.routeCount}`);
        assert.deepEqual(Object.keys(context).sort(), ["env", "fetchFn"]);
        assert.equal("targetDir" in context, false);
        assert.equal(context.env.TEST_ALICE_TOKEN, "alice-secret");
        assert.equal(Object.isFrozen(context.env), true);
        const res = await context.fetchFn("https://staging.example.invalid/dummy-probe", {
          headers: { authorization: "Bearer alice-secret" },
        });
        assert.equal(res.status, 200);
        return [
          {
            ruleId: "DUMMY-ASYNC-OK",
            category: "api-auth",
            status: "pass",
            severity: "info",
            title: "Dummy async passed",
            summary: "Internal dummy async check ran through the unchanged orchestrator.",
            evidence: "synthetic async check",
          },
        ];
      },
    });

    const extendedRegistry = createNativeCheckRegistry([
      ...BUILTIN_NATIVE_CHECKS,
      dummySync,
      dummyAsync,
    ]);

    const scannerRunner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: `${command} 1.0.0` };
      trace.push(`scanner:${command}`);
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      writeFileSync(outPath, command === "gitleaks" ? "[]" : JSON.stringify({ Results: [] }), "utf8");
      return { status: 0 };
    };

    let fetchCalls = 0;
    const stubFetch: FetchLike = async (input, init) => {
      fetchCalls++;
      const url = String(input);
      trace.push(`fetch:${url}`);
      const headers = init?.headers as Record<string, string> | undefined;
      return new Response(null, {
        status: headers?.authorization === "Bearer alice-secret" ? 200 : 403,
      });
    };

    const env = {
      TEST_ALICE_TOKEN: "alice-secret",
      TEST_BOB_TOKEN: "bob-secret",
    };

    // 1. Sync run: dummy-sync runs before external scanners; neither api-auth nor dummy-async executes
    const syncReport = executeChecks(
      { targetDir: dir, env, fetchFn: stubFetch, scannerCommandRunner: scannerRunner },
      extendedRegistry,
    );

    assert.equal(dummySyncSelectCalls, 1);
    assert.equal(dummyAsyncSelectCalls, 1);
    assert.equal(dummyAsyncRunCalls, 0);
    assert.equal(fetchCalls, 0);
    assert.equal(syncReport.overallStatus, "incomplete");
    assert.deepEqual(
      syncReport.findings.map((f) => f.ruleId),
      ["RLS-OK", "SEC-OK", "DUMMY-SYNC-OK", "EXT-GITLEAKS-OK", "EXT-TRIVY-OK", "CFG-02"],
    );
    const syncCfg02 = syncReport.findings.at(-1);
    assert.match(syncCfg02?.summary ?? "", /api-auth, dummy-async/);
    assert.deepEqual(trace, [
      `dummy-sync:${dir}`,
      "scanner:gitleaks",
      "scanner:trivy",
    ]);

    // 2. Async run: rls -> secrets -> dummy-sync -> external scanners -> api-auth -> dummy-async
    trace.length = 0;
    const asyncReport = await executeChecksAsync(
      { targetDir: dir, env, fetchFn: stubFetch, scannerCommandRunner: scannerRunner },
      extendedRegistry,
    );

    assert.equal(dummySyncSelectCalls, 2);
    assert.equal(dummyAsyncSelectCalls, 2);
    assert.equal(dummyAsyncRunCalls, 1);
    assert.equal(fetchCalls, 4); // 3 api-auth probes + 1 dummy-async probe
    assert.equal(asyncReport.overallStatus, "pass");
    assert.deepEqual(
      asyncReport.findings.map((f) => f.ruleId),
      [
        "RLS-OK",
        "SEC-OK",
        "DUMMY-SYNC-OK",
        "EXT-GITLEAKS-OK",
        "EXT-TRIVY-OK",
        "AUTH-OK",
        "DUMMY-ASYNC-OK",
      ],
    );
    assert.equal(trace[0], `dummy-sync:${dir}`);
    assert.equal(trace[1], "scanner:gitleaks");
    assert.equal(trace[2], "scanner:trivy");
    assert.ok(trace.slice(3, 6).every((entry) => entry === "fetch:https://staging.example.invalid/api/invoices/1"));
    assert.equal(trace[6], "dummy-async:1");
    assert.equal(trace[7], "fetch:https://staging.example.invalid/dummy-probe");
  });
});

test("built-in registry preserves exact finding order, external scanner boundary, and parity with previous behavior", async () => {
  await withTempDir("luregate-registry-parity-", async (dir) => {
    writeFullFixture(dir);

    const scannerRunner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: `${command} 1.0.0` };
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      writeFileSync(outPath, command === "gitleaks" ? "[]" : JSON.stringify({ Results: [] }), "utf8");
      return { status: 0 };
    };

    let fetchCount = 0;
    const stubFetch: FetchLike = async (_input, init) => {
      fetchCount++;
      const headers = init?.headers as Record<string, string> | undefined;
      return new Response(null, {
        status: headers?.authorization === "Bearer alice" ? 200 : 403,
      });
    };

    const env = { TEST_ALICE_TOKEN: "alice", TEST_BOB_TOKEN: "bob" };

    // Sync run must never invoke fetch even when apiAuth is configured and fetchFn is injected
    const syncReport = corePublic.runChecks({
      targetDir: dir,
      env,
      fetchFn: stubFetch,
      scannerCommandRunner: scannerRunner,
    });
    assert.equal(fetchCount, 0);
    assert.equal(syncReport.overallStatus, "incomplete");
    assert.deepEqual(
      syncReport.findings.map((f) => f.ruleId),
      ["RLS-OK", "SEC-OK", "EXT-GITLEAKS-OK", "EXT-TRIVY-OK", "CFG-02"],
    );
    const cfg02 = syncReport.findings[4];
    assert.equal(cfg02?.title, "Configured HTTP checks were not executed");
    assert.equal(cfg02?.summary, "The synchronous runner cannot execute apiAuth routes.");
    assert.equal(
      syncReport.coverage?.find((c) => c.kind === "http-status")?.detail,
      "Requires runChecksAsync.",
    );

    // Async run executes in exact order: rls -> secrets -> external scanners -> api-auth
    const asyncReport = await corePublic.runChecksAsync({
      targetDir: dir,
      env,
      fetchFn: stubFetch,
      scannerCommandRunner: scannerRunner,
    });
    assert.equal(fetchCount, 3);
    assert.equal(asyncReport.overallStatus, "pass");
    assert.deepEqual(
      asyncReport.findings.map((f) => f.ruleId),
      ["RLS-OK", "SEC-OK", "EXT-GITLEAKS-OK", "EXT-TRIVY-OK", "AUTH-OK"],
    );
    assert.deepEqual(asyncReport.summary, {
      totalChecks: 5,
      passed: 5,
      failed: 0,
      incomplete: 0,
      skipped: 0,
    });

    // Direct executeChecksAsync with BUILTIN_NATIVE_CHECK_REGISTRY matches runChecksAsync identically
    const directAsync = await executeChecksAsync(
      { targetDir: dir, env, fetchFn: stubFetch, scannerCommandRunner: scannerRunner },
      BUILTIN_NATIVE_CHECK_REGISTRY,
    );
    assert.deepEqual(directAsync.findings, asyncReport.findings);
    assert.deepEqual(directAsync.summary, asyncReport.summary);
    assert.deepEqual(directAsync.coverage, asyncReport.coverage);
    assert.deepEqual(directAsync.coverageLimits, asyncReport.coverageLimits);
    assert.equal(directAsync.overallStatus, asyncReport.overallStatus);
  });
});

test("strict capability isolation and no unauthorized execution across unselected, invalid, offline, and env-isolated runs", async () => {
  await withTempDir("luregate-registry-isolation-", async (dir) => {
    let unselectedRunCalled = false;
    let minimalContextKeys: string[] = [];
    let staticContextKeys: string[] = [];
    let networkEnvSeen: Record<string, string | undefined> | undefined;
    let scannerRunnerCalled = false;
    let fetchCalled = false;

    const observedStaticCheck = defineSyncNativeCheck({
      id: "observed-static",
      mode: "sync",
      capabilities: { filesystem: "read", network: false, subprocess: false, env: false },
      select: () => ({ active: true }),
      run(_selection, context) {
        staticContextKeys = Object.keys(context);
        assert.equal(Object.isFrozen(context), true);
        assert.equal("env" in context, false);
        assert.equal("fetchFn" in context, false);
        assert.equal("scannerCommandRunner" in context, false);
        return [
          {
            ruleId: "SEC-OK",
            category: "secrets",
            status: "pass",
            severity: "info",
            title: "Static ok",
            summary: "ok",
            evidence: "ok",
          },
        ];
      },
    });

    const unselectedCheck = defineSyncNativeCheck({
      id: "unselected-check",
      mode: "sync",
      capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
      select: () => null,
      run() {
        unselectedRunCalled = true;
        return [];
      },
    });

    const zeroCapAsyncCheck = defineAsyncNativeCheck({
      id: "zero-cap-async",
      mode: "async",
      capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
      select: () => ({ active: true }),
      async run(_selection, context) {
        minimalContextKeys = Object.keys(context);
        assert.equal(Object.isFrozen(context), true);
        return [];
      },
    });

    const envOnlyAsyncCheck = defineAsyncNativeCheck({
      id: "env-only-async",
      mode: "async",
      capabilities: { filesystem: "none", network: false, subprocess: false, env: true },
      select: () => ({ active: true }),
      async run(_selection, context) {
        assert.deepEqual(Object.keys(context), ["env"]);
        assert.equal("targetDir" in context, false);
        assert.equal("fetchFn" in context, false);
        networkEnvSeen = { ...context.env };
        assert.throws(() => {
          (context.env as Record<string, string>).MUTATED = "nope";
        }, TypeError);
        return [];
      },
    });

    const registry = createNativeCheckRegistry([
      observedStaticCheck,
      unselectedCheck,
      zeroCapAsyncCheck,
      envOnlyAsyncCheck,
    ]);

    const spyScannerRunner: ScannerCommandRunner = () => {
      scannerRunnerCalled = true;
      return { status: null, error: makeErrnoError("unexpected", "ENOENT") };
    };
    const spyFetch: FetchLike = async () => {
      fetchCalled = true;
      return new Response(null, { status: 200 });
    };

    // 1. Missing config (CFG-01) must never invoke any check, scanner, or fetch
    const missingCfgReport = await executeChecksAsync(
      { targetDir: dir, env: {}, fetchFn: spyFetch, scannerCommandRunner: spyScannerRunner },
      registry,
    );
    assert.equal(missingCfgReport.overallStatus, "incomplete");
    assert.equal(missingCfgReport.findings[0]?.ruleId, "CFG-01");
    assert.equal(staticContextKeys.length, 0);
    assert.equal(unselectedRunCalled, false);
    assert.equal(scannerRunnerCalled, false);
    assert.equal(fetchCalled, false);

    // 2. Valid config without apiAuth or scanners: isolated env: {} must not leak ambient process.env
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({ schemaVersion: "0.1.0", projectName: "isolation-fixture" }),
    );
    const prevAmbient = process.env.LUREGATE_REGISTRY_TEST_AMBIENT;
    process.env.LUREGATE_REGISTRY_TEST_AMBIENT = "ambient-sentinel";
    try {
      const report = await executeChecksAsync(
        {
          targetDir: dir,
          env: {},
          fetchFn: spyFetch,
          scannerCommandRunner: spyScannerRunner,
        },
        registry,
      );

      assert.equal(report.overallStatus, "pass");
      assert.deepEqual(staticContextKeys, ["targetDir"]);
      assert.deepEqual(minimalContextKeys, []);
      assert.deepEqual(networkEnvSeen, {});
      assert.equal(networkEnvSeen?.LUREGATE_REGISTRY_TEST_AMBIENT, undefined);
      assert.equal(unselectedRunCalled, false);
      assert.equal(scannerRunnerCalled, false);
      assert.equal(fetchCalled, false);

      // 3. Built-in runChecksAsync without apiAuth must never invoke fetchFn
      const builtinReport = await corePublic.runChecksAsync({
        targetDir: dir,
        env: {},
        fetchFn: spyFetch,
        scannerCommandRunner: spyScannerRunner,
      });
      assert.equal(builtinReport.overallStatus, "pass");
      assert.equal(fetchCalled, false);
      assert.equal(scannerRunnerCalled, false);
    } finally {
      if (prevAmbient === undefined) {
        delete process.env.LUREGATE_REGISTRY_TEST_AMBIENT;
      } else {
        process.env.LUREGATE_REGISTRY_TEST_AMBIENT = prevAmbient;
      }
    }
  });
});

test("runtime limits and errors: empty registry fails closed, thenable sync checks and non-array returns throw", async () => {
  await withTempDir("luregate-registry-errors-", async (dir) => {
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({ schemaVersion: "0.1.0", projectName: "errors-fixture" }),
    );

    // Empty registry -> CFG-02 incomplete, never pass
    const emptyRegistry = createNativeCheckRegistry([]);
    const emptySync = executeChecks({ targetDir: dir }, emptyRegistry);
    assert.equal(emptySync.overallStatus, "incomplete");
    assert.equal(emptySync.findings[0]?.ruleId, "CFG-02");

    const emptyAsync = await executeChecksAsync({ targetDir: dir }, emptyRegistry);
    assert.equal(emptyAsync.overallStatus, "incomplete");
    assert.equal(emptyAsync.findings[0]?.ruleId, "CFG-02");

    // Sync check returning a Promise is rejected loudly
    const promiseReturningSync = createNativeCheckRegistry([
      defineSyncNativeCheck({
        id: "rogue-sync",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
        select: () => true,
        run: (() => Promise.resolve([])) as unknown as () => Finding[],
      }),
    ]);
    assert.throws(
      () => executeChecks({ targetDir: dir }, promiseReturningSync),
      /Synchronous native check "rogue-sync" returned a Promise/,
    );

    // Non-array finding return is rejected in both sync and async modes
    const badSyncReturn = createNativeCheckRegistry([
      defineSyncNativeCheck({
        id: "bad-sync-return",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
        select: () => true,
        run: (() => null) as unknown as () => Finding[],
      }),
    ]);
    assert.throws(
      () => executeChecks({ targetDir: dir }, badSyncReturn),
      /Native check "bad-sync-return" must return an array of findings/,
    );

    const badAsyncReturn = createNativeCheckRegistry([
      defineAsyncNativeCheck({
        id: "bad-async-return",
        mode: "async",
        capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
        select: () => true,
        run: (async () => ({ invalid: true })) as unknown as () => Promise<Finding[]>,
      }),
    ]);
    await assert.rejects(
      () => executeChecksAsync({ targetDir: dir }, badAsyncReturn),
      /Native check "bad-async-return" must return an array of findings/,
    );

    // Uncaught errors inside a check propagate (fail-closed, never turned into pass)
    const throwingCheck = createNativeCheckRegistry([
      defineSyncNativeCheck({
        id: "throwing-check",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
        select: () => true,
        run() {
          throw new Error("boom-from-check");
        },
      }),
    ]);
    assert.throws(
      () => executeChecks({ targetDir: dir }, throwingCheck),
      /boom-from-check/,
    );
  });
});

test("CFG-02 parity for empty plan, all-skipped scanners, and apiAuth-only sync vs async", async () => {
  await withTempDir("luregate-registry-cfg02-", async (dir) => {
    const missingRunner: ScannerCommandRunner = (cmd) => ({
      status: null,
      error: makeErrnoError(`spawnSync ${cmd} ENOENT`, "ENOENT"),
    });

    // All-skipped offline scanners + apiAuth configured in sync mode
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "skipped-plus-apiauth",
        secrets: { enabled: false },
        scanners: [{ tool: "gitleaks", required: false }],
        apiAuth: {
          baseUrl: "https://staging.example.invalid",
          aliceToken: "alice",
          bobToken: "bob",
          routes: [{ name: "r", path: "/r", owner: "alice" }],
        },
      }),
    );

    let fetchCalls = 0;
    const okFetch: FetchLike = async (_input, init) => {
      fetchCalls++;
      const headers = init?.headers as Record<string, string> | undefined;
      return new Response(null, { status: headers?.authorization === "Bearer alice" ? 200 : 403 });
    };

    const syncAllSkippedWithApi = corePublic.runChecks({
      targetDir: dir,
      scannerCommandRunner: missingRunner,
      fetchFn: okFetch,
    });
    assert.equal(fetchCalls, 0);
    assert.equal(syncAllSkippedWithApi.overallStatus, "incomplete");
    assert.deepEqual(
      syncAllSkippedWithApi.findings.map((f) => f.ruleId),
      ["EXT-GITLEAKS-MISSING", "CFG-02"],
    );
    assert.equal(
      syncAllSkippedWithApi.findings[1]?.summary,
      "All 1 offline check(s) were skipped; apiAuth routes require the async runner (runChecksAsync).",
    );

    const asyncWithSkippedAndApi = await corePublic.runChecksAsync({
      targetDir: dir,
      scannerCommandRunner: missingRunner,
      fetchFn: okFetch,
    });
    assert.equal(fetchCalls, 3);
    assert.equal(asyncWithSkippedAndApi.overallStatus, "pass");
    assert.deepEqual(
      asyncWithSkippedAndApi.findings.map((f) => f.ruleId),
      ["EXT-GITLEAKS-MISSING", "AUTH-OK"],
    );
  });
});

const SCANNER_FIXTURES_DIR = resolve(import.meta.dirname, "../test-fixtures/scanners");

function readScannerFixture(relPath: string): string {
  return readFileSync(resolve(SCANNER_FIXTURES_DIR, relPath), "utf8");
}

test("built-in external scanner registry registers all six adapters with strict capabilities, immutability, and stays internal", () => {
  const expectedIds = [
    "gitleaks",
    "betterleaks",
    "trivy",
    "opengrep",
    "semgrep",
    "nuclei",
  ] as const;

  assert.deepEqual(BUILTIN_EXTERNAL_SCANNER_REGISTRY.ids(), expectedIds);
  assert.equal(BUILTIN_EXTERNAL_SCANNER_REGISTRY.size, 6);
  for (const id of expectedIds) {
    assert.equal(BUILTIN_EXTERNAL_SCANNER_REGISTRY.has(id), true);
    assert.equal(BUILTIN_NATIVE_CHECK_REGISTRY.has(id), false);
  }
  assert.equal(BUILTIN_EXTERNAL_SCANNER_REGISTRY.has("rls"), false);
  assert.equal(BUILTIN_EXTERNAL_SCANNER_REGISTRY.has("secrets"), false);
  assert.equal(BUILTIN_EXTERNAL_SCANNER_REGISTRY.has("api-auth"), false);

  const expectedSpecs = [
    {
      id: "gitleaks",
      capabilities: { filesystem: "read", network: true, subprocess: true, env: false },
      defaultTimeoutMs: 120_000,
      reportFileName: "report.json",
      allowedExitCodes: [0, 1],
      usesMinSeverity: false,
      missingReportPolicy: "invalid-report",
      emptyExitOnePolicy: "invalid-report",
    },
    {
      id: "betterleaks",
      capabilities: { filesystem: "read", network: true, subprocess: true, env: false },
      defaultTimeoutMs: 120_000,
      reportFileName: "report.json",
      allowedExitCodes: [0, 1],
      usesMinSeverity: false,
      missingReportPolicy: "invalid-report",
      emptyExitOnePolicy: "invalid-report",
    },
    {
      id: "trivy",
      capabilities: { filesystem: "read", network: true, subprocess: true, env: false },
      defaultTimeoutMs: 180_000,
      reportFileName: "trivy.json",
      allowedExitCodes: [0, 1],
      usesMinSeverity: true,
      missingReportPolicy: "execution-error-on-nonzero",
      emptyExitOnePolicy: "execution-error",
    },
    {
      id: "opengrep",
      capabilities: { filesystem: "read", network: true, subprocess: true, env: false },
      defaultTimeoutMs: 180_000,
      reportFileName: "sast.json",
      allowedExitCodes: [0, 1],
      usesMinSeverity: true,
      missingReportPolicy: "execution-error-on-nonzero",
      emptyExitOnePolicy: "execution-error",
    },
    {
      id: "semgrep",
      capabilities: { filesystem: "read", network: true, subprocess: true, env: false },
      defaultTimeoutMs: 180_000,
      reportFileName: "sast.json",
      allowedExitCodes: [0, 1],
      usesMinSeverity: true,
      missingReportPolicy: "execution-error-on-nonzero",
      emptyExitOnePolicy: "execution-error",
    },
    {
      id: "nuclei",
      capabilities: { filesystem: "none", network: true, subprocess: true, env: true },
      defaultTimeoutMs: 180_000,
      reportFileName: "nuclei.jsonl",
      allowedExitCodes: [0],
      usesMinSeverity: true,
      missingReportPolicy: "invalid-report",
      emptyExitOnePolicy: undefined,
    },
  ] as const;

  for (const spec of expectedSpecs) {
    const adapter = BUILTIN_EXTERNAL_SCANNER_REGISTRY.get(spec.id);
    assert.ok(adapter, `Expected adapter "${spec.id}" to be registered`);
    assert.equal(adapter.kind, "external-scanner");
    assert.equal(adapter.mode, "sync");
    assert.equal(adapter.command, spec.id);
    assert.deepEqual(adapter.capabilities, spec.capabilities);
    assert.equal(adapter.defaultTimeoutMs, spec.defaultTimeoutMs);
    assert.equal(adapter.reportFileName, spec.reportFileName);
    assert.deepEqual(adapter.allowedExitCodes, spec.allowedExitCodes);
    assert.equal(adapter.usesMinSeverity, spec.usesMinSeverity);
    assert.equal(adapter.missingReportPolicy, spec.missingReportPolicy);
    assert.equal(adapter.emptyExitOnePolicy, spec.emptyExitOnePolicy);
    assert.equal(Object.isFrozen(adapter), true);
    assert.equal(Object.isFrozen(adapter.capabilities), true);
    assert.equal(Object.isFrozen(adapter.allowedExitCodes), true);
  }

  assert.equal(Object.isFrozen(BUILTIN_EXTERNAL_SCANNER_REGISTRY), true);
  assert.equal(Object.isFrozen(BUILTIN_EXTERNAL_SCANNER_REGISTRY.list()), true);
  assert.equal(Object.isFrozen(BUILTIN_EXTERNAL_SCANNER_REGISTRY.ids()), true);

  // Mutating caller-supplied arrays/objects must not mutate a created registry
  const mutableCaps = {
    filesystem: "read" as const,
    network: false as const,
    subprocess: true as const,
    env: false as const,
  };
  const mutableExitCodes = [0];
  const customInput: AnyExternalScannerAdapterDefinition[] = [
    defineExternalScannerAdapter({
      id: "mutable-scanner",
      kind: "external-scanner",
      mode: "sync",
      capabilities: mutableCaps,
      defaultTimeoutMs: 5_000,
      reportFileName: "out.json",
      allowedExitCodes: mutableExitCodes,
      usesMinSeverity: false,
      missingReportPolicy: "invalid-report",
      buildArgs: ({ outPath }) => ["-o", outPath],
      parseReport: () => [],
    }),
  ];
  const reg = createExternalScannerRegistry(customInput);
  customInput.push(gitleaksScannerAdapter);
  (mutableCaps as { filesystem: string }).filesystem = "none";
  mutableExitCodes.push(2);

  assert.deepEqual(reg.ids(), ["mutable-scanner"]);
  assert.equal(reg.get("mutable-scanner")?.capabilities.filesystem, "read");
  assert.deepEqual(reg.get("mutable-scanner")?.allowedExitCodes, [0]);

  // Public @luregate/core surface must not leak internal external scanner registry APIs
  assert.equal("BUILTIN_EXTERNAL_SCANNER_ADAPTERS" in corePublic, false);
  assert.equal("BUILTIN_EXTERNAL_SCANNER_REGISTRY" in corePublic, false);
  assert.equal("createExternalScannerRegistry" in corePublic, false);
  assert.equal("defineExternalScannerAdapter" in corePublic, false);
  assert.equal("executeExternalScanners" in corePublic, false);
});

test("external scanner registry rejects duplicates, cross-registry collisions, native checks, and invalid definitions", async () => {
  const duplicateGitleaks = defineExternalScannerAdapter({
    id: "gitleaks",
    kind: "external-scanner",
    mode: "sync",
    capabilities: { filesystem: "read", network: false, subprocess: true, env: false },
    defaultTimeoutMs: 1_000,
    reportFileName: "dup.json",
    allowedExitCodes: [0],
    usesMinSeverity: false,
    missingReportPolicy: "invalid-report",
    buildArgs: ({ outPath }) => [outPath],
    parseReport: () => [],
  });

  assert.throws(
    () => createExternalScannerRegistry([gitleaksScannerAdapter, duplicateGitleaks]),
    /Duplicate external scanner adapter id: "gitleaks"/,
  );
  assert.throws(
    () =>
      createExternalScannerRegistry([
        ...BUILTIN_EXTERNAL_SCANNER_ADAPTERS,
        nucleiScannerAdapter,
      ]),
    /Duplicate external scanner adapter id: "nuclei"/,
  );

  // Strict boundary: native checks cannot enter external registry, external adapters cannot enter native registry
  assert.throws(
    () =>
      createExternalScannerRegistry([
        rlsNativeCheck as unknown as AnyExternalScannerAdapterDefinition,
      ]),
    /Invalid kind for external scanner adapter/,
  );
  assert.throws(
    () =>
      createExternalScannerRegistry([
        {
          id: "fake-native",
          kind: "external-scanner",
          mode: "sync",
          capabilities: {
            filesystem: "read",
            network: false,
            subprocess: false as unknown as true,
            env: false,
          },
          defaultTimeoutMs: 1_000,
          reportFileName: "out.json",
          allowedExitCodes: [0],
          usesMinSeverity: false,
          missingReportPolicy: "invalid-report",
          buildArgs: ({ outPath }) => [outPath],
          parseReport: () => [],
        },
      ]),
    /must declare subprocess: true/,
  );
  assert.throws(
    () =>
      createNativeCheckRegistry([
        betterleaksScannerAdapter as unknown as AnyNativeCheckDefinition,
      ]),
    /cannot declare subprocess capability/,
  );

  const validBase = {
    id: "valid-scanner",
    kind: "external-scanner" as const,
    mode: "sync" as const,
    capabilities: { filesystem: "none" as const, network: false, subprocess: true as const, env: false },
    defaultTimeoutMs: 5_000,
    reportFileName: "out.json",
    allowedExitCodes: [0],
    usesMinSeverity: false,
    missingReportPolicy: "invalid-report" as const,
    buildArgs: ({ outPath }: { outPath: string }) => [outPath],
    parseReport: () => [],
  };

  for (const badId of ["", "   ", "Trivy", "my_tool", "../evil", "1tool"]) {
    assert.throws(
      () => createExternalScannerRegistry([{ ...validBase, id: badId }]),
      /Invalid external scanner adapter id/,
    );
  }
  for (const badCmd of ["", ".", "..", "../bin", "dir/bin", "bin arg"]) {
    assert.throws(
      () => createExternalScannerRegistry([{ ...validBase, command: badCmd }]),
      /Invalid command/,
    );
  }
  for (const badFile of ["", ".", "..", "../escape.json", "sub/out.json"]) {
    assert.throws(
      () => createExternalScannerRegistry([{ ...validBase, reportFileName: badFile }]),
      /Invalid reportFileName/,
    );
  }
  assert.throws(
    () => createExternalScannerRegistry([{ ...validBase, mode: "async" as "sync" }]),
    /Invalid mode/,
  );
  assert.throws(
    () => createExternalScannerRegistry([{ ...validBase, defaultTimeoutMs: 0 }]),
    /Invalid defaultTimeoutMs/,
  );
  assert.throws(
    () => createExternalScannerRegistry([{ ...validBase, defaultTimeoutMs: Number.POSITIVE_INFINITY }]),
    /Invalid defaultTimeoutMs/,
  );
  assert.throws(
    () => createExternalScannerRegistry([{ ...validBase, allowedExitCodes: [] }]),
    /Invalid allowedExitCodes/,
  );
  assert.throws(
    () => createExternalScannerRegistry([{ ...validBase, allowedExitCodes: [0, 1] }]),
    /must declare emptyExitOnePolicy/,
  );
  assert.throws(
    () =>
      createExternalScannerRegistry([
        {
          ...validBase,
          allowedExitCodes: [0, 1],
          emptyExitOnePolicy: "allow-empty" as "invalid-report",
        },
      ]),
    /Invalid emptyExitOnePolicy/,
  );
  assert.throws(
    () =>
      createExternalScannerRegistry([
        {
          ...validBase,
          missingReportPolicy: "ignore" as "invalid-report",
        },
      ]),
    /Invalid missingReportPolicy/,
  );
  assert.throws(
    () =>
      createExternalScannerRegistry([
        {
          ...validBase,
          prepare: "not-a-fn" as unknown as undefined,
        },
      ]),
    /Invalid prepare hook/,
  );

  // Cross-registry duplicate IDs must fail before config loading in both sync and async orchestrators
  await withTempDir("luregate-cross-registry-dup-", async (dir) => {
    const nativeCollidingWithScanner = createNativeCheckRegistry([
      defineSyncNativeCheck({
        id: "gitleaks",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: false, env: false },
        select: () => null,
        run: () => [],
      }),
    ]);
    assert.throws(
      () => executeChecks({ targetDir: dir }, nativeCollidingWithScanner, BUILTIN_EXTERNAL_SCANNER_REGISTRY),
      /Duplicate check id "gitleaks" across native and external scanner registries/,
    );
    await assert.rejects(
      () => executeChecksAsync({ targetDir: dir }, nativeCollidingWithScanner, BUILTIN_EXTERNAL_SCANNER_REGISTRY),
      /Duplicate check id "gitleaks" across native and external scanner registries/,
    );

    const scannerCollidingWithNative = createExternalScannerRegistry([
      defineExternalScannerAdapter({
        id: "rls",
        kind: "external-scanner",
        mode: "sync",
        capabilities: { filesystem: "read", network: false, subprocess: true, env: false },
        defaultTimeoutMs: 1_000,
        reportFileName: "rls.json",
        allowedExitCodes: [0],
        usesMinSeverity: false,
        missingReportPolicy: "invalid-report",
        buildArgs: ({ outPath }) => [outPath],
        parseReport: () => [],
      }),
    ]);
    assert.throws(
      () => executeChecks({ targetDir: dir }, BUILTIN_NATIVE_CHECK_REGISTRY, scannerCollidingWithNative),
      /Duplicate check id "rls" across native and external scanner registries/,
    );
    await assert.rejects(
      () => executeChecksAsync({ targetDir: dir }, BUILTIN_NATIVE_CHECK_REGISTRY, scannerCollidingWithNative),
      /Duplicate check id "rls" across native and external scanner registries/,
    );
  });
});

test("external scanner registry preserves configured order for all six tools, repeated entries, sync/async parity, and fails closed on unregistered tools", async () => {
  await withTempDir("luregate-scanner-registry-order-", async (dir) => {
    const reversedOrder: ExternalScannerTool[] = [
      "nuclei",
      "semgrep",
      "opengrep",
      "trivy",
      "betterleaks",
      "gitleaks",
    ];
    const emptyFixtures: Record<ExternalScannerTool, string> = {
      gitleaks: readScannerFixture("gitleaks/empty-null.json"),
      betterleaks: readScannerFixture("betterleaks/empty-array.json"),
      trivy: readScannerFixture("trivy/empty-no-results.json"),
      opengrep: readScannerFixture("opengrep/empty.json"),
      semgrep: readScannerFixture("semgrep/empty.json"),
      nuclei: readScannerFixture("nuclei/empty.jsonl"),
    };

    const execOrder: string[] = [];
    const seenExtraArgs: Array<{ tool: string; args: string[] }> = [];
    const runner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") {
        return { status: 0, stdout: `${command} 0.0.0-stub` };
      }
      execOrder.push(command);
      seenExtraArgs.push({ tool: command, args });
      const outPath = findOutputPath(args);
      assert.ok(outPath);
      writeFileSync(outPath, emptyFixtures[command as ExternalScannerTool], "utf8");
      return { status: 0 };
    };

    const scannersConfig: ExternalScannerConfig[] = reversedOrder.map((tool) =>
      tool === "nuclei"
        ? { tool, required: true, targetUrlEnv: "TEST_STAGING_URL", extraArgs: ["-duc"] }
        : { tool, required: true, minSeverity: "high" },
    );

    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "six-reversed-order",
        secrets: { enabled: true },
        scanners: scannersConfig,
        apiAuth: {
          baseUrl: "https://staging.example.invalid",
          aliceTokenEnv: "TEST_ALICE_TOKEN",
          bobTokenEnv: "TEST_BOB_TOKEN",
          routes: [{ name: "r", path: "/api/r", owner: "alice" }],
        },
      }),
    );

    const env = {
      TEST_STAGING_URL: "https://staging.example.invalid",
      TEST_ALICE_TOKEN: "alice",
      TEST_BOB_TOKEN: "bob",
    };
    const stubFetch: FetchLike = async (_input, init) => {
      const headers = init?.headers as Record<string, string> | undefined;
      return new Response(null, { status: headers?.authorization === "Bearer alice" ? 200 : 403 });
    };

    // 1. Sync run preserves secrets -> reversed 6 scanners -> CFG-02
    const syncReport = corePublic.runChecks({
      targetDir: dir,
      env,
      fetchFn: stubFetch,
      scannerCommandRunner: runner,
    });
    assert.deepEqual(execOrder, reversedOrder);
    assert.deepEqual(
      syncReport.findings.map((f) => f.ruleId),
      [
        "SEC-OK",
        ...reversedOrder.map((t) => `EXT-${t.toUpperCase()}-OK`),
        "CFG-02",
      ],
    );
    const directSync = executeChecks(
      { targetDir: dir, env, fetchFn: stubFetch, scannerCommandRunner: runner },
      BUILTIN_NATIVE_CHECK_REGISTRY,
      BUILTIN_EXTERNAL_SCANNER_REGISTRY,
    );
    assert.deepEqual(directSync.findings, syncReport.findings);
    assert.deepEqual(directSync.summary, syncReport.summary);
    assert.deepEqual(directSync.coverage, syncReport.coverage);

    // 2. Async run preserves secrets -> reversed 6 scanners -> api-auth
    execOrder.length = 0;
    const asyncReport = await corePublic.runChecksAsync({
      targetDir: dir,
      env,
      fetchFn: stubFetch,
      scannerCommandRunner: runner,
    });
    assert.equal(asyncReport.overallStatus, "pass");
    assert.deepEqual(execOrder, reversedOrder);
    assert.deepEqual(
      asyncReport.findings.map((f) => f.ruleId),
      [
        "SEC-OK",
        ...reversedOrder.map((t) => `EXT-${t.toUpperCase()}-OK`),
        "AUTH-OK",
      ],
    );

    // 3. Repeated entries preserve per-entry order and flags; unregistered tools fail closed without blocking siblings
    execOrder.length = 0;
    seenExtraArgs.length = 0;
    const syntheticLeak = ["sk-proj-", "SENTINEL_UNREGISTERED_1234567890abcdef"].join("");
    const mixedFindings = executeExternalScanners(
      dir,
      [
        { tool: "trivy", extraArgs: ["--first"] },
        { tool: "unregistered-tool" as ExternalScannerTool },
        { tool: syntheticLeak as ExternalScannerTool },
        { tool: "trivy", extraArgs: ["--second"] },
        { tool: "opengrep" },
      ],
      { runCommand: runner },
      createExternalScannerRegistry([trivyScannerAdapter, opengrepScannerAdapter]),
    );

    assert.deepEqual(execOrder, ["trivy", "trivy", "opengrep"]);
    assert.ok(seenExtraArgs[0]?.args.includes("--first"));
    assert.ok(seenExtraArgs[1]?.args.includes("--second"));
    assert.deepEqual(
      mixedFindings.map((f) => [f.ruleId, f.status, f.sourceTool]),
      [
        ["EXT-TRIVY-OK", "pass", "trivy"],
        ["EXT-UNREGISTERED-TOOL-ERR", "incomplete", "unregistered-tool"],
        ["EXT-UNKNOWN-ERR", "incomplete", "unknown"],
        ["EXT-TRIVY-OK", "pass", "trivy"],
        ["EXT-OPENGREP-OK", "pass", "opengrep"],
      ],
    );
    assert.equal(JSON.stringify(mixedFindings).includes(syntheticLeak), false);
  });
});

test("unregistered scanner IDs never echo a credential that also matches the slug grammar", () => {
  const credential = ["sk-proj-", "syntheticexample1234567890"].join("");
  const findings = executeExternalScanners(".", [{ tool: credential as ExternalScannerTool }], {
    runCommand: () => assert.fail("Unregistered tools must never be probed"),
  });
  assert.deepEqual(
    findings.map(({ status, ruleId, sourceTool }) => [status, ruleId, sourceTool]),
    [["incomplete", "EXT-UNKNOWN-ERR", "unknown"]],
  );
  assert.equal(JSON.stringify(findings).toLowerCase().includes(credential), false);
});

test("adding a fake external scanner adapter requires zero orchestrator changes, isolates capabilities, and enforces sync contracts", async () => {
  await withTempDir("luregate-fake-scanner-adapter-", async (dir) => {
    const trace: string[] = [];
    const createdDirs: string[] = [];
    let localPrepareKeys: string[] = [];
    let localArgsKeys: string[] = [];
    let remotePrepareKeys: string[] = [];
    let remoteArgsKeys: string[] = [];
    let remoteEnvSeen: Record<string, string | undefined> | undefined;

    const dummyLocal = defineExternalScannerAdapter({
      id: "dummy-local",
      kind: "external-scanner",
      mode: "sync",
      command: "dummy-local-bin",
      capabilities: {
        filesystem: "read",
        network: false,
        subprocess: true,
        env: false,
      },
      defaultTimeoutMs: 25_000,
      reportFileName: "dummy-local.json",
      allowedExitCodes: [0, 1],
      usesMinSeverity: true,
      missingReportPolicy: "invalid-report",
      emptyExitOnePolicy: "invalid-report",
      prepare(config, context) {
        trace.push("dummy-local:prepare");
        localPrepareKeys = Object.keys(context);
        assert.equal(Object.isFrozen(context), true);
        assert.equal(Object.isFrozen(config), true);
        if (config.extraArgs) {
          assert.equal(Object.isFrozen(config.extraArgs), true);
        }
        assert.equal("env" in context, false);
        return { ok: true, value: { scanRoot: context.targetDir } };
      },
      buildArgs(context) {
        trace.push("dummy-local:buildArgs");
        localArgsKeys = Object.keys(context).sort();
        assert.equal(Object.isFrozen(context), true);
        assert.equal("env" in context, false);
        assert.equal(context.targetDir, context.prepared.scanRoot);
        return ["scan", "--target", context.targetDir, "--out", context.outPath, ...(context.config.extraArgs ?? [])];
      },
      parseReport(rawReport, context) {
        trace.push(`dummy-local:parse:${context.minSeverity}`);
        assert.equal(Object.isFrozen(context), true);
        const parsed = JSON.parse(rawReport) as Array<{ id: string }>;
        return parsed.map((item) => ({
          ruleId: `EXT-DUMMY-LOCAL-${item.id}`,
          category: "scanner",
          status: "fail",
          severity: "high",
          sourceTool: "dummy-local",
          title: `Dummy finding ${item.id}`,
          summary: "Synthetic adapter finding.",
          evidence: "synthetic report",
        }));
      },
    });

    const dummyRemote = defineExternalScannerAdapter({
      id: "dummy-remote",
      kind: "external-scanner",
      mode: "sync",
      capabilities: {
        filesystem: "none",
        network: true,
        subprocess: true,
        env: true,
      },
      defaultTimeoutMs: 40_000,
      reportFileName: "dummy-remote.json",
      allowedExitCodes: [0],
      usesMinSeverity: false,
      missingReportPolicy: "invalid-report",
      prepare(config, context) {
        trace.push("dummy-remote:prepare");
        remotePrepareKeys = Object.keys(context);
        assert.equal(Object.isFrozen(context), true);
        assert.equal(Object.isFrozen(context.env), true);
        assert.equal("targetDir" in context, false);
        remoteEnvSeen = { ...context.env };
        const endpoint = config.targetUrlEnv ? context.env[config.targetUrlEnv] : undefined;
        if (!endpoint) {
          return {
            ok: false,
            findings: [
              {
                ruleId: "EXT-DUMMY-REMOTE-NOURL",
                needsConfiguration: true,
                category: "scanner",
                status: config.required === false ? "skipped" : "incomplete",
                severity: config.required === false ? "info" : "high",
                sourceTool: "dummy-remote",
                title: "Dummy remote URL missing",
                summary: "Set DUMMY_REMOTE_URL to run dummy-remote.",
                evidence: "missing dummy remote URL",
              },
            ],
          };
        }
        return { ok: true, value: { endpoint } };
      },
      buildArgs(context) {
        trace.push("dummy-remote:buildArgs");
        remoteArgsKeys = Object.keys(context).sort();
        assert.equal(Object.isFrozen(context), true);
        assert.equal("targetDir" in context, false);
        assert.equal("env" in context, false);
        return ["--url", context.prepared.endpoint, "--out", context.outPath];
      },
      parseReport(rawReport, context) {
        trace.push("dummy-remote:parse");
        assert.equal("minSeverity" in context, false);
        const items = JSON.parse(rawReport) as unknown[];
        return items.length === 0 ? [] : [
          {
            ruleId: "EXT-DUMMY-REMOTE-HIT",
            category: "scanner",
            status: "fail",
            severity: "high",
            sourceTool: "dummy-remote",
            title: "Dummy remote hit",
            summary: "Synthetic remote finding.",
            evidence: "synthetic remote report",
          },
        ];
      },
    });

    const extendedRegistry = createExternalScannerRegistry([
      ...BUILTIN_EXTERNAL_SCANNER_ADAPTERS,
      dummyLocal,
      dummyRemote,
    ]);

    const runner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") {
        return { status: 0, stdout: `${command} 1.0.0` };
      }
      trace.push(`exec:${command}`);
      const outPath = findOutputPath(args) ?? args[args.indexOf("--out") + 1];
      assert.ok(outPath);
      createdDirs.push(dirname(outPath));
      if (command === "gitleaks") {
        writeFileSync(outPath, "[]", "utf8");
        return { status: 0 };
      }
      if (command === "dummy-local-bin") {
        writeFileSync(outPath, JSON.stringify([{ id: "F1" }]), "utf8");
        return { status: 1 };
      }
      writeFileSync(outPath, "[]", "utf8");
      return { status: 0 };
    };

    const prevAmbient = process.env.LUREGATE_SCANNER_TEST_AMBIENT;
    process.env.LUREGATE_SCANNER_TEST_AMBIENT = "ambient-scanner-sentinel";
    try {
      // 1. Missing env var with isolated env: {} must not leak ambient process.env and must not create temp dir
      const findingsMissingUrl = executeExternalScanners(
        dir,
        [
          { tool: "gitleaks" },
          { tool: "dummy-local" as ExternalScannerTool, minSeverity: "medium", extraArgs: ["--fast"] },
          { tool: "dummy-remote" as ExternalScannerTool, required: false, targetUrlEnv: "DUMMY_REMOTE_URL" },
        ],
        { runCommand: runner, env: {} },
        extendedRegistry,
      );

      assert.deepEqual(
        findingsMissingUrl.map((f) => [f.ruleId, f.status, f.sourceTool]),
        [
          ["EXT-GITLEAKS-OK", "pass", "gitleaks"],
          ["EXT-DUMMY-LOCAL-F1", "fail", "dummy-local"],
          ["EXT-DUMMY-REMOTE-NOURL", "skipped", "dummy-remote"],
        ],
      );
      assert.deepEqual(localPrepareKeys, ["targetDir"]);
      assert.deepEqual(localArgsKeys, ["config", "outPath", "prepared", "targetDir"]);
      assert.deepEqual(remotePrepareKeys, ["env"]);
      assert.deepEqual(remoteEnvSeen, {});
      assert.equal(remoteEnvSeen?.LUREGATE_SCANNER_TEST_AMBIENT, undefined);
      assert.equal(createdDirs.length, 2);
      for (const tmpDir of createdDirs) {
        assert.equal(existsSync(tmpDir), false);
      }

      // 2. Configured remote URL runs end-to-end in exact configured order with strict args isolation
      trace.length = 0;
      createdDirs.length = 0;
      const findingsWithUrl = executeExternalScanners(
        dir,
        [
          { tool: "dummy-remote" as ExternalScannerTool, targetUrlEnv: "DUMMY_REMOTE_URL" },
          { tool: "gitleaks" },
        ],
        { runCommand: runner, env: { DUMMY_REMOTE_URL: "https://staging.example.invalid" } },
        extendedRegistry,
      );
      assert.deepEqual(
        findingsWithUrl.map((f) => f.ruleId),
        ["EXT-DUMMY-REMOTE-OK", "EXT-GITLEAKS-OK"],
      );
      assert.deepEqual(remoteArgsKeys, ["config", "outPath", "prepared"]);
      assert.deepEqual(trace, [
        "dummy-remote:prepare",
        "dummy-remote:buildArgs",
        "exec:dummy-remote",
        "dummy-remote:parse",
        "exec:gitleaks",
      ]);
      for (const tmpDir of createdDirs) {
        assert.equal(existsSync(tmpDir), false);
      }
    } finally {
      if (prevAmbient === undefined) {
        delete process.env.LUREGATE_SCANNER_TEST_AMBIENT;
      } else {
        process.env.LUREGATE_SCANNER_TEST_AMBIENT = prevAmbient;
      }
    }

    // 3. Built-in nuclei adapter vs local adapters capability isolation + executeChecks/executeChecksAsync injection
    const capturedDirs: string[] = [];
    const customTrivyOverride = defineExternalScannerAdapter({
      id: "trivy",
      kind: "external-scanner",
      mode: "sync",
      capabilities: { filesystem: "read", network: false, subprocess: true, env: false },
      defaultTimeoutMs: 10_000,
      reportFileName: "custom-trivy.json",
      allowedExitCodes: [0],
      usesMinSeverity: true,
      missingReportPolicy: "invalid-report",
      buildArgs: ({ outPath, targetDir }) => {
        capturedDirs.push(dirname(outPath));
        return ["--custom-trivy", outPath, targetDir];
      },
      parseReport: () => [
        {
          ruleId: "EXT-TRIVY-CUSTOM-ADAPTER",
          category: "scanner",
          status: "pass",
          severity: "info",
          sourceTool: "trivy",
          title: "Custom trivy adapter executed",
          summary: "Injected scanner registry ran inside unchanged orchestrator.",
          evidence: "synthetic adapter override",
        },
      ],
    });
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "custom-scanner-registry",
        secrets: { enabled: false },
        scanners: [{ tool: "trivy" }],
      }),
    );
    const customTrivyRunner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: `${command} 1.0.0` };
      const outPath = args[args.indexOf("--custom-trivy") + 1];
      assert.ok(outPath);
      writeFileSync(outPath, "{}", "utf8");
      return { status: 0 };
    };
    const injectedRegistry = createExternalScannerRegistry([customTrivyOverride]);
    const syncInjected = executeChecks(
      { targetDir: dir, scannerCommandRunner: customTrivyRunner },
      BUILTIN_NATIVE_CHECK_REGISTRY,
      injectedRegistry,
    );
    const asyncInjected = await executeChecksAsync(
      { targetDir: dir, scannerCommandRunner: customTrivyRunner },
      BUILTIN_NATIVE_CHECK_REGISTRY,
      injectedRegistry,
    );
    assert.deepEqual(syncInjected.findings.map((f) => f.ruleId), ["EXT-TRIVY-CUSTOM-ADAPTER"]);
    assert.deepEqual(asyncInjected.findings.map((f) => f.ruleId), ["EXT-TRIVY-CUSTOM-ADAPTER"]);
    assert.equal(capturedDirs.length, 2);
    for (const tmpDir of capturedDirs) {
      assert.equal(existsSync(tmpDir), false);
    }

    // 4. Built-in nuclei adapter excludes targetDir; built-in local adapters exclude env
    const nucleiPrep = nucleiScannerAdapter.prepare?.(
      { tool: "nuclei", targetUrlEnv: "U" },
      { env: Object.freeze({ U: "https://staging.example.invalid" }) },
      "3.11.1",
    );
    assert.deepEqual(nucleiPrep, { ok: true, value: { targetUrl: "https://staging.example.invalid" } });
    for (const adapter of [
      gitleaksScannerAdapter,
      betterleaksScannerAdapter,
      trivyScannerAdapter,
      opengrepScannerAdapter,
      semgrepScannerAdapter,
    ]) {
      assert.equal(adapter.capabilities.env, false);
      assert.equal(adapter.capabilities.network, true);
      assert.equal(adapter.capabilities.filesystem, "read");
      assert.equal(typeof adapter.prepare, adapter.id === "betterleaks" ? "function" : "undefined");
    }
    assert.equal(nucleiScannerAdapter.capabilities.env, true);
    assert.equal(nucleiScannerAdapter.capabilities.network, true);
    assert.equal(nucleiScannerAdapter.capabilities.filesystem, "none");

    // 5. Adapter runtime failures map to incomplete findings; contract violations throw loudly and clean up temp dirs
    const errorDirs: string[] = [];
    const okStubRunner: ScannerCommandRunner = (command, args) => {
      if (args[0] === "--version") return { status: 0, stdout: `${command} 1.0.0` };
      const outPath = args[args.indexOf("--out") + 1];
      if (outPath) {
        errorDirs.push(dirname(outPath));
        writeFileSync(outPath, "{}", "utf8");
      }
      return { status: 0 };
    };
    const failingAdapters = createExternalScannerRegistry([
      defineExternalScannerAdapter({
        id: "prep-throw",
        kind: "external-scanner",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: true, env: false },
        defaultTimeoutMs: 1_000,
        reportFileName: "out.json",
        allowedExitCodes: [0],
        usesMinSeverity: false,
        missingReportPolicy: "invalid-report",
        prepare() {
          throw new Error("prepare boom");
        },
        buildArgs: ({ outPath }) => ["--out", outPath],
        parseReport: () => [],
      }),
      defineExternalScannerAdapter({
        id: "parse-invalid",
        kind: "external-scanner",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: true, env: false },
        defaultTimeoutMs: 1_000,
        reportFileName: "out.json",
        allowedExitCodes: [0],
        usesMinSeverity: false,
        missingReportPolicy: "invalid-report",
        buildArgs: ({ outPath }) => ["--out", outPath],
        parseReport() {
          throw new ScannerInvalidReportError("bad format");
        },
      }),
      defineExternalScannerAdapter({
        id: "prep-promise",
        kind: "external-scanner",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: true, env: false },
        defaultTimeoutMs: 1_000,
        reportFileName: "out.json",
        allowedExitCodes: [0],
        usesMinSeverity: false,
        missingReportPolicy: "invalid-report",
        prepare: (() => Promise.resolve({ ok: true, value: undefined })) as unknown as () => {
          ok: true;
          value: undefined;
        },
        buildArgs: ({ outPath }) => ["--out", outPath],
        parseReport: () => [],
      }),
      defineExternalScannerAdapter({
        id: "prep-empty-fail",
        kind: "external-scanner",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: true, env: false },
        defaultTimeoutMs: 1_000,
        reportFileName: "out.json",
        allowedExitCodes: [0],
        usesMinSeverity: false,
        missingReportPolicy: "invalid-report",
        prepare: () => ({ ok: false, findings: [] }),
        buildArgs: ({ outPath }) => ["--out", outPath],
        parseReport: () => [],
      }),
      defineExternalScannerAdapter({
        id: "args-promise",
        kind: "external-scanner",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: true, env: false },
        defaultTimeoutMs: 1_000,
        reportFileName: "out.json",
        allowedExitCodes: [0],
        usesMinSeverity: false,
        missingReportPolicy: "invalid-report",
        buildArgs: (() => Promise.resolve([])) as unknown as () => string[],
        parseReport: () => [],
      }),
      defineExternalScannerAdapter({
        id: "args-bad-type",
        kind: "external-scanner",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: true, env: false },
        defaultTimeoutMs: 1_000,
        reportFileName: "out.json",
        allowedExitCodes: [0],
        usesMinSeverity: false,
        missingReportPolicy: "invalid-report",
        buildArgs: (() => [123]) as unknown as () => string[],
        parseReport: () => [],
      }),
      defineExternalScannerAdapter({
        id: "parse-promise",
        kind: "external-scanner",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: true, env: false },
        defaultTimeoutMs: 1_000,
        reportFileName: "out.json",
        allowedExitCodes: [0],
        usesMinSeverity: false,
        missingReportPolicy: "invalid-report",
        buildArgs: ({ outPath }) => ["--out", outPath],
        parseReport: (() => Promise.resolve([])) as unknown as () => Finding[],
      }),
      defineExternalScannerAdapter({
        id: "parse-bad-type",
        kind: "external-scanner",
        mode: "sync",
        capabilities: { filesystem: "none", network: false, subprocess: true, env: false },
        defaultTimeoutMs: 1_000,
        reportFileName: "out.json",
        allowedExitCodes: [0],
        usesMinSeverity: false,
        missingReportPolicy: "invalid-report",
        buildArgs: ({ outPath }) => ["--out", outPath],
        parseReport: (() => ({ bad: true })) as unknown as () => Finding[],
      }),
    ]);

    const runtimeErrorFindings = executeExternalScanners(
      dir,
      [
        { tool: "prep-throw" as ExternalScannerTool },
        { tool: "parse-invalid" as ExternalScannerTool },
      ],
      { runCommand: okStubRunner },
      failingAdapters,
    );
    assert.deepEqual(
      runtimeErrorFindings.map((f) => [f.ruleId, f.status]),
      [
        ["EXT-PREP-THROW-ERR", "incomplete"],
        ["EXT-PARSE-INVALID-INVALID-REPORT", "incomplete"],
      ],
    );

    assert.throws(
      () =>
        executeExternalScanners(
          dir,
          [{ tool: "prep-promise" as ExternalScannerTool }],
          { runCommand: okStubRunner },
          failingAdapters,
        ),
      /prepare\(\) returned a Promise/,
    );
    assert.throws(
      () =>
        executeExternalScanners(
          dir,
          [{ tool: "prep-empty-fail" as ExternalScannerTool }],
          { runCommand: okStubRunner },
          failingAdapters,
        ),
      /must return a non-empty findings array/,
    );
    assert.throws(
      () =>
        executeExternalScanners(
          dir,
          [{ tool: "args-promise" as ExternalScannerTool }],
          { runCommand: okStubRunner },
          failingAdapters,
        ),
      /buildArgs\(\) returned a Promise/,
    );
    assert.throws(
      () =>
        executeExternalScanners(
          dir,
          [{ tool: "args-bad-type" as ExternalScannerTool }],
          { runCommand: okStubRunner },
          failingAdapters,
        ),
      /buildArgs\(\) must return an array of strings/,
    );
    assert.throws(
      () =>
        executeExternalScanners(
          dir,
          [{ tool: "parse-promise" as ExternalScannerTool }],
          { runCommand: okStubRunner },
          failingAdapters,
        ),
      /parseReport\(\) returned a Promise/,
    );
    assert.throws(
      () =>
        executeExternalScanners(
          dir,
          [{ tool: "parse-bad-type" as ExternalScannerTool }],
          { runCommand: okStubRunner },
          failingAdapters,
        ),
      /parseReport\(\) must return an array of findings/,
    );

    for (const tmpDir of errorDirs) {
      assert.equal(existsSync(tmpDir), false);
    }
  });
});
