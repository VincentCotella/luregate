#!/usr/bin/env node
import { SCENARIO_PACKS } from "./catalog/schema.js";
import { DecoyEngine } from "./engine.js";
import {
  parseDeliveryConfigFromEnv,
  parseObservabilityConfigFromEnv,
} from "./observability/config.js";
import { createDecoyServer, mountConfiguredScenarios } from "./server.js";
import {
  DecoyScaleConfigError,
  parseDecoyReplicasFromEnv,
  validateDecoyScaleConfig,
} from "./store.js";
import type { ScenarioPackId } from "./types.js";

function parseCsv(val?: string): string[] | undefined {
  if (!val || !val.trim()) return undefined;
  return val
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

let replicas: number;
try {
  replicas = parseDecoyReplicasFromEnv(process.env.LUREGATE_DECOY_REPLICAS);
  validateDecoyScaleConfig({ replicas });
} catch (err) {
  if (err instanceof DecoyScaleConfigError) {
    console.error(`luregate-decoy: ${err.message}`);
    process.exit(1);
  }
  throw err;
}

const port = Number(process.env.PORT ?? "4040");
const host = process.env.HOST ?? "127.0.0.1";
const rawPacks = parseCsv(process.env.LUREGATE_DECOY_PACKS);
const activePacks = rawPacks?.filter((p): p is ScenarioPackId =>
  SCENARIO_PACKS.includes(p as ScenarioPackId),
);

const engine = new DecoyEngine({
  enabled: process.env.LUREGATE_DECOY_ENABLED !== "false",
  environment: process.env.LUREGATE_ENV ?? "staging",
  releaseVersion: process.env.LUREGATE_RELEASE_VERSION ?? "0.1.0",
  replicas,
  tokenTtlSeconds: Number(process.env.LUREGATE_TOKEN_TTL_SECONDS ?? "600"),
  dedupWindowSeconds: Number(process.env.LUREGATE_DEDUP_WINDOW_SECONDS ?? "600"),
  maxRequestsPerMinute: Number(process.env.LUREGATE_MAX_RPM ?? "60"),
  killSwitchFile: process.env.LUREGATE_KILL_SWITCH_FILE,
  testSecret: process.env.LUREGATE_TEST_SECRET,
  operationalWebhookUrl: process.env.LUREGATE_WEBHOOK_URL,
  testWebhookUrl: process.env.LUREGATE_TEST_WEBHOOK_URL,
  ...parseDeliveryConfigFromEnv(process.env),
  observability: parseObservabilityConfigFromEnv(process.env),
  enableLocalInbox: process.env.LUREGATE_LOCAL_INBOX === "true",
  activePacks,
  stacks: parseCsv(process.env.LUREGATE_DECOY_STACKS),
  activeScenarios: parseCsv(process.env.LUREGATE_DECOY_SCENARIOS),
  disabledScenarios: parseCsv(process.env.LUREGATE_DECOY_DISABLED),
  maxActiveScenarios: process.env.LUREGATE_DECOY_MAX_ACTIVE
    ? Number(process.env.LUREGATE_DECOY_MAX_ACTIVE)
    : undefined,
  customScenariosDir: process.env.LUREGATE_CUSTOM_SCENARIOS_DIR,
  canaryHashRegistryFile: process.env.LUREGATE_CANARY_REGISTRY_FILE,
});

const { mounted } = mountConfiguredScenarios(engine);
const server = createDecoyServer(engine, {
  replicas,
  onLog: (entry) => {
    console.log(JSON.stringify(entry));
  },
});
server.listen(port, host, () => {
  console.log(
    `LUREGATE decoy · http://${host}:${port} (env=${process.env.LUREGATE_ENV ?? "staging"}, enabled=${engine.isEnabled()}, replicas=${replicas}, scenarios=${mounted.length + 1})`,
  );
});
