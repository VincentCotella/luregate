import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
import type { ScannerCommandRunner } from "./checks/scanners.js";
import type { Finding } from "./types.js";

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
