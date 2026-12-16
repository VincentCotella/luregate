import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import test from "node:test";
import {
  createDecoyServer,
  DecoyEngine,
  runScenarioSelfTest,
  selectScenariosForDeployment,
  validateCatalog,
} from "@luregate/decoy";
import {
  AI_MCP_PACK_SCENARIOS,
  CANARY_SECRETS_PACK_SCENARIOS,
  FULL_SCENARIO_CATALOG,
  getCatalogSummary,
  INFRA_LIGHT_PACK_SCENARIOS,
  WEB_API_PACK_SCENARIOS,
} from "./index.js";

test("@luregate/catalog ships 1,000 distinct Zero-FP validated scenarios across all 4 packs & 11 engines", () => {
  const summary = getCatalogSummary();
  assert.equal(WEB_API_PACK_SCENARIOS.length, 340);
  assert.equal(AI_MCP_PACK_SCENARIOS.length, 220);
  assert.equal(CANARY_SECRETS_PACK_SCENARIOS.length, 240);
  assert.equal(INFRA_LIGHT_PACK_SCENARIOS.length, 200);
  assert.equal(summary.total, 1000);
  assert.equal(Object.keys(summary.byEngine).length, 11);

  const validation = validateCatalog(FULL_SCENARIO_CATALOG);
  assert.equal(validation.ok, true, JSON.stringify(validation.errors.slice(0, 10), null, 2));
  assert.equal(validation.total, 1000);
});

test("persona selector filters the 1,000-scenario catalog cleanly with zero route collisions", () => {
  const plan = selectScenariosForDeployment(FULL_SCENARIO_CATALOG, {
    stacks: ["nextjs", "supabase", "ai-agent", "mcp"],
    packs: ["web-api", "ai-mcp", "canary-secrets"],
    maxActive: 20,
  });
  assert.equal(plan.selected.length, 20);
  assert.ok(plan.selected.some((s) => s.engine === "mcp-jsonrpc-decoy"));
});

test("live HTTP self-test passes on representative scenarios across all 9 HTTP engines from the 1,000-scenario catalog", async () => {
  const testSecret = "full-catalog-secret";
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

    // Pick 3 scenarios per HTTP engine = 27 live scenarios across all 9 HTTP engines
    const httpEngines = [
      "http-multi-step",
      "spec-bait",
      "rpc-mutation-trap",
      "mcp-jsonrpc-decoy",
      "llm-endpoint-decoy",
      "procedural-labyrinth",
      "canary-secret-verifier",
      "http-service-emulator",
      "state-machine-puzzle",
    ] as const;

    let tested = 0;
    for (const eng of httpEngines) {
      const sample = FULL_SCENARIO_CATALOG.filter((s) => s.engine === eng).slice(0, 3);
      assert.equal(sample.length, 3, `Expected >= 3 scenarios for engine ${eng}`);
      for (const sc of sample) {
        engine.setActiveScenarios([sc]);
        const res = await runScenarioSelfTest(sc, base, testSecret, () => ({
          op: engine.getStats().operationalAlertsEmitted,
          test: engine.getStats().testAlertsEmitted,
        }));
        assert.equal(res.ok, true, `Failed self-test for ${sc.id}: ${JSON.stringify(res)}`);
        tested++;
      }
    }

    assert.equal(tested, 27);
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);
    assert.equal(engine.getStats().testAlertsEmitted, 27);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});
