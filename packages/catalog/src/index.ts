import type { LureScenarioTemplate, ScenarioPackId } from "@luregate/decoy";
import { AI_MCP_PACK_SCENARIOS } from "./packs/ai-mcp.js";
import { CANARY_SECRETS_PACK_SCENARIOS } from "./packs/canary-secrets.js";
import { INFRA_LIGHT_PACK_SCENARIOS } from "./packs/infra-light.js";
import { WEB_API_PACK_SCENARIOS } from "./packs/web-api.js";

export {
  WEB_API_PACK_SCENARIOS,
  AI_MCP_PACK_SCENARIOS,
  CANARY_SECRETS_PACK_SCENARIOS,
  INFRA_LIGHT_PACK_SCENARIOS,
};

export const FULL_SCENARIO_CATALOG: readonly LureScenarioTemplate[] = [
  ...WEB_API_PACK_SCENARIOS,
  ...AI_MCP_PACK_SCENARIOS,
  ...CANARY_SECRETS_PACK_SCENARIOS,
  ...INFRA_LIGHT_PACK_SCENARIOS,
] as const;

export function getPackScenarios(pack: ScenarioPackId): readonly LureScenarioTemplate[] {
  switch (pack) {
    case "web-api":
      return WEB_API_PACK_SCENARIOS;
    case "ai-mcp":
      return AI_MCP_PACK_SCENARIOS;
    case "canary-secrets":
      return CANARY_SECRETS_PACK_SCENARIOS;
    case "infra-light":
      return INFRA_LIGHT_PACK_SCENARIOS;
  }
}

export function getCatalogSummary(): {
  total: number;
  byPack: Record<ScenarioPackId, number>;
  byEngine: Record<string, number>;
} {
  const byEngine: Record<string, number> = {};
  for (const s of FULL_SCENARIO_CATALOG) {
    byEngine[s.engine] = (byEngine[s.engine] ?? 0) + 1;
  }
  return {
    total: FULL_SCENARIO_CATALOG.length,
    byPack: {
      "web-api": WEB_API_PACK_SCENARIOS.length,
      "ai-mcp": AI_MCP_PACK_SCENARIOS.length,
      "canary-secrets": CANARY_SECRETS_PACK_SCENARIOS.length,
      "infra-light": INFRA_LIGHT_PACK_SCENARIOS.length,
    },
    byEngine,
  };
}
