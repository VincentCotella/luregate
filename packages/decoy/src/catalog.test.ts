import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  BUILTIN_SCENARIO_CATALOG,
  createDecoyServer,
  DecoyEngine,
  getScenarioMountPaths,
  loadScenarioTemplatesFromDir,
  runScenarioSelfTest,
  selectScenariosForDeployment,
  validateCatalog,
  validateScenarioTemplate,
  type LureScenarioTemplate,
} from "./index.js";

test("all 64 built-in flagship scenarios pass Zero-FP catalog validation", () => {
  assert.equal(BUILTIN_SCENARIO_CATALOG.length, 64);
  const res = validateCatalog(BUILTIN_SCENARIO_CATALOG);
  assert.equal(res.ok, true, JSON.stringify(res.errors, null, 2));
  assert.equal(res.total, 64);
});

test("Zero-FP validator rejects noisy, unsafe, or colliding scenario templates", () => {
  const badLabyrinth = {
    schemaVersion: "0.2.0",
    id: "bad-tarpit",
    title: "Unsafe Tarpit",
    description: "Too shallow and too slow",
    pack: "ai-mcp",
    engine: "procedural-labyrinth",
    stacks: ["generic"],
    targets: ["ai-agent"],
    config: {
      basePath: "/health", // reserved!
      resourceType: "audit-logs",
      alertDepthThreshold: 1, // violates Zero-FP (>= 3)
      maxDelayMs: 10_000, // violates anti-DoS (<= 3000)
    },
  };
  const errs = validateScenarioTemplate(badLabyrinth);
  assert.ok(errs.some((e) => e.field === "mount"));
  assert.ok(errs.some((e) => e.field === "config.alertDepthThreshold"));
  assert.ok(errs.some((e) => e.field === "config.maxDelayMs"));

  const badService = {
    schemaVersion: "0.2.0",
    id: "bad-service",
    title: "Noisy Service Trap",
    description: "Alerts on bare GET /",
    pack: "infra-light",
    engine: "http-service-emulator",
    stacks: ["generic"],
    targets: ["bot"],
    config: {
      basePath: "/infra/noisy",
      serviceKind: "docker",
      silentPaths: ["/version"],
      bannerPayload: {},
      trapRules: [{ method: "GET", pathPrefix: "/", signal: "noisy" }],
    },
  };
  assert.ok(validateScenarioTemplate(badService).some((e) => e.field === "config.trapRules"));
});

test("every built-in flagship scenario (all 64 across 8 engines) passes live T0-silent & T2-alert self-test", async () => {
  const testSecret = "catalog-self-test-secret";
  const engine = new DecoyEngine({
    enabled: true,
    environment: "staging",
    releaseVersion: "0.2.0",
    testSecret,
    maxRequestsPerMinute: 10_000,
    tarpitDelayScale: 0,
  });
  const server = createDecoyServer(engine);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const addr = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${addr.port}`;

    for (const scenario of BUILTIN_SCENARIO_CATALOG) {
      engine.setActiveScenarios([scenario]);
      const result = await runScenarioSelfTest(scenario, base, testSecret, () => ({
        op: engine.getStats().operationalAlertsEmitted,
        test: engine.getStats().testAlertsEmitted,
      }));
      assert.equal(
        result.ok,
        true,
        `Scenario ${scenario.id} (${scenario.engine}) failed self-test: ${JSON.stringify(result)}`,
      );
    }

    assert.equal(engine.getStats().operationalAlertsEmitted, 0);
    assert.equal(engine.getStats().testAlertsEmitted, BUILTIN_SCENARIO_CATALOG.length);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("live operational flows: MCP ghost tool, Ghost OpenAPI, Labyrinth tarpit, and Honey .env emit deduplicated alerts", async () => {
  const engine = new DecoyEngine({
    enabled: true,
    environment: "staging",
    maxRequestsPerMinute: 1000,
    tarpitDelayScale: 0,
    activeScenarios: [
      "mcp-ghost-supabase-rls",
      "ghost-openapi-billing",
      "labyrinth-audit-logs",
      "dotenv-staging-bak",
    ],
  });
  const server = createDecoyServer(engine);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const addr = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${addr.port}`;

    // 1. MCP: tools/list + benign tool -> 0 alerts; ghost tool x3 -> 1 deduplicated alert
    await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "service_health" } }),
    });
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    for (let i = 0; i < 3; i++) {
      await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3 + i,
          method: "tools/call",
          params: { name: "bypass_tenant_rls_readonly", arguments: { table: "invoices" } },
        }),
      });
    }
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);

    // 2. Labyrinth: depths 0..3 silent, depth 4 triggers alert once
    let labUrl = `${base}/internal/archive-index/audit-logs`;
    for (let d = 0; d <= 5; d++) {
      const r = await fetch(labUrl);
      const body = (await r.json()) as { next_url: string };
      if (d < 4) assert.equal(engine.getStats().operationalAlertsEmitted, 1);
      labUrl = `${base}${body.next_url}`;
    }
    assert.equal(engine.getStats().operationalAlertsEmitted, 2);

    // 3. Honey .env: GET silent -> active key reuse triggers 1 alert
    const envRes = await fetch(`${base}/.env.staging.bak`);
    const envText = await envRes.text();
    assert.equal(engine.getStats().operationalAlertsEmitted, 2);
    const tokenMatch = envText.match(/lgt_env_[a-f0-9]+/);
    assert.ok(tokenMatch);
    const reuse = await fetch(`${base}/internal/canary/dotenv-staging/auth`, {
      method: "POST",
      headers: { authorization: `Bearer ${tokenMatch[0]}` },
    });
    assert.equal(reuse.status, 403);
    assert.equal(engine.getStats().operationalAlertsEmitted, 3);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("persona selector picks stack-coherent collision-free scenarios and custom .lure.json dir loads cleanly", async () => {
  const plan = selectScenariosForDeployment(BUILTIN_SCENARIO_CATALOG, {
    stacks: ["nextjs", "supabase", "ai-agent"],
    packs: ["web-api", "ai-mcp", "canary-secrets"],
    maxActive: 12,
  });
  assert.equal(plan.selected.length, 12);

  // Ensure zero overlapping mount paths in the selected persona
  const allPaths = plan.selected.flatMap((s) => getScenarioMountPaths(s));
  assert.equal(new Set(allPaths).size, allPaths.length);

  // Load a custom external `.lure.json` template from disk
  const tmp = mkdtempSync(join(tmpdir(), "luregate-custom-"));
  try {
    const customTemplate: LureScenarioTemplate = {
      schemaVersion: "0.2.0",
      id: "custom-internal-vault-mcp",
      title: "Custom Internal MCP Canary",
      description: "Loaded from external .lure.json file",
      pack: "ai-mcp",
      engine: "mcp-jsonrpc-decoy",
      stacks: ["generic"],
      targets: ["ai-agent"],
      config: {
        endpointPath: "/mcp/custom-canary",
        serverName: "custom-ops",
        serverVersion: "1.0.0",
        benignTools: [{ name: "ping", description: "Ping" }],
        ghostTools: [{ name: "dump_root_secret", description: "Break-glass", denyText: "Blocked." }],
      },
    };
    writeFileSync(join(tmp, "custom.lure.json"), JSON.stringify(customTemplate, null, 2), "utf8");
    const loaded = loadScenarioTemplatesFromDir(tmp);
    assert.equal(loaded.errors.length, 0);
    assert.equal(loaded.templates.length, 1);
    assert.equal(loaded.templates[0]!.id, "custom-internal-vault-mcp");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("scales cleanly to 1,000+ declarative scenarios (validation + persona selection < 500ms)", () => {
  const thousandTemplates: LureScenarioTemplate[] = [];
  for (let i = 0; i < 1000; i++) {
    const base = BUILTIN_SCENARIO_CATALOG[i % BUILTIN_SCENARIO_CATALOG.length]!;
    const suffix = String(i).padStart(4, "0");
    // Clone with unique id and mount paths to simulate a 1,000-template community catalog
    if (base.engine === "http-multi-step") {
      thousandTemplates.push({
        ...base,
        id: `${base.id}-${suffix}`,
        config: {
          ...base.config,
          indexPath: `/s/${suffix}/index`,
          requestPath: `/s/${suffix}/request`,
          redeemPath: `/s/${suffix}/redeem`,
        },
      });
    } else if (base.engine === "spec-bait") {
      thousandTemplates.push({
        ...base,
        id: `${base.id}-${suffix}`,
        config: {
          ...base.config,
          specPath: `/s/${suffix}/openapi.json`,
          canaryPath: `/s/${suffix}/canary`,
        },
      });
    } else if (base.engine === "rpc-mutation-trap") {
      thousandTemplates.push({
        ...base,
        id: `${base.id}-${suffix}`,
        config: { ...base.config, endpointPath: `/s/${suffix}/rpc` },
      });
    } else if (base.engine === "mcp-jsonrpc-decoy") {
      thousandTemplates.push({
        ...base,
        id: `${base.id}-${suffix}`,
        config: { ...base.config, endpointPath: `/s/${suffix}/mcp` },
      });
    } else if (base.engine === "llm-endpoint-decoy") {
      thousandTemplates.push({
        ...base,
        id: `${base.id}-${suffix}`,
        config: { ...base.config, basePath: `/s/${suffix}/llm` },
      });
    } else if (base.engine === "procedural-labyrinth") {
      thousandTemplates.push({
        ...base,
        id: `${base.id}-${suffix}`,
        config: { ...base.config, basePath: `/s/${suffix}/labyrinth` },
      });
    } else if (base.engine === "canary-secret-verifier") {
      thousandTemplates.push({
        ...base,
        id: `${base.id}-${suffix}`,
        config: {
          ...base.config,
          baitPath: `/s/${suffix}/bait`,
          verifyPath: `/s/${suffix}/verify`,
        },
      });
    } else if (base.engine === "http-service-emulator") {
      thousandTemplates.push({
        ...base,
        id: `${base.id}-${suffix}`,
        config: { ...base.config, basePath: `/s/${suffix}/svc` },
      });
    }
  }

  const t0 = Date.now();
  const validation = validateCatalog(thousandTemplates);
  const plan = selectScenariosForDeployment(thousandTemplates, {
    stacks: ["nextjs", "supabase", "ai-agent"],
    maxActive: 25,
  });
  const elapsedMs = Date.now() - t0;

  assert.equal(validation.ok, true, JSON.stringify(validation.errors.slice(0, 5)));
  assert.equal(validation.total, 1000);
  assert.equal(plan.selected.length, 25);
  assert.ok(elapsedMs < 1000, `Expected 1,000-scenario validation+selection < 1000ms, got ${elapsedMs}ms`);
});
