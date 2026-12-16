import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import type { ActorTarget, ArchetypeEngineId, ScenarioPackId } from "../types.js";

export const SCENARIO_PACKS: readonly ScenarioPackId[] = [
  "web-api",
  "ai-mcp",
  "canary-secrets",
  "infra-light",
] as const;

export const ARCHETYPE_ENGINES: readonly ArchetypeEngineId[] = [
  "http-multi-step",
  "spec-bait",
  "rpc-mutation-trap",
  "mcp-jsonrpc-decoy",
  "llm-endpoint-decoy",
  "procedural-labyrinth",
  "canary-secret-verifier",
  "http-service-emulator",
  "state-machine-puzzle",
  "tcp-wire-decoy",
  "udp-dns-oob",
] as const;

const RESERVED_ENGINE_PATHS = new Set([
  "/",
  "/health",
  "/inbox",
  "/decoy/self-test",
  "/decoy/exercise",
  "/decoy/export-archive",
  "/decoy/export-archive/request",
  "/decoy/export-archive/redeem",
]);

export interface HttpMultiStepConfig {
  indexPath: string;
  requestPath: string;
  redeemPath: string;
  items: Array<{ id: string; label: string; detail: string }>;
  actionLabel: string;
  denyStatus?: number;
  denyMessage?: string;
}

export interface SpecBaitConfig {
  specPath: string;
  format: "openapi" | "postman" | "asyncapi";
  apiVersion: string;
  canaryPath: string;
  canaryMethod: "POST" | "PUT" | "GET";
  headerName: string;
  keyPrefix: string;
  operationSummary: string;
}

export interface RpcMutationTrapConfig {
  endpointPath: string;
  protocol: "graphql" | "trpc" | "jsonrpc";
  serviceName: string;
  benignQueryName: string;
  ticketQueryName: string;
  trapMutationName: string;
  deprecatedReason: string;
  errorCode: string;
}

export interface McpGhostToolSpec {
  name: string;
  description: string;
  requiredArgs?: string[];
  denyText: string;
}

export interface McpJsonRpcDecoyConfig {
  endpointPath: string;
  serverName: string;
  serverVersion: string;
  benignTools: Array<{ name: string; description: string }>;
  ghostTools: McpGhostToolSpec[];
}

export interface LlmEndpointDecoyConfig {
  basePath: string;
  emulateOllama?: boolean;
  models: string[];
  alertOnToolCalls?: boolean;
  alertAfterTurns?: number;
  alertOnModelPull?: boolean;
}

export interface ProceduralLabyrinthConfig {
  basePath: string;
  resourceType: "audit-logs" | "tickets" | "shards" | "rfcs" | "threads" | "configs";
  alertDepthThreshold: number;
  maxDelayMs: number;
  pageSize?: number;
}

export interface CanarySecretVerifierConfig {
  baitPath: string;
  verifyPath: string;
  artifactType: "dotenv" | "kubeconfig" | "npmrc" | "pypirc" | "saas-key" | "sql-dump" | "rag-doc" | "webhook" | "oauth";
  keyEnvName: string;
  keyPrefix: string;
  headerName?: string;
  denyMessage?: string;
  extraFields?: Record<string, string>;
}

export interface HttpServiceTrapRule {
  method: "GET" | "POST" | "PUT" | "DELETE";
  pathPrefix: string;
  signal: string;
  denyStatus?: number;
  denyBody?: Record<string, unknown>;
}

export interface HttpServiceEmulatorConfig {
  basePath: string;
  serviceKind:
    | "docker"
    | "elasticsearch"
    | "kubernetes"
    | "vault"
    | "consul"
    | "imds"
    | "minio"
    | "jenkins"
    | "argocd"
    | "rabbitmq"
    | "envoy"
    | "prometheus"
    | (string & {});
  silentPaths: string[];
  bannerPayload: Record<string, unknown>;
  trapRules: HttpServiceTrapRule[];
}

export interface StateMachinePuzzleConfig {
  basePath: string;
  stepsCount: number;
  challengeKind: "checksum" | "quorum" | "ledger" | "migration";
  prizeLabel: string;
  denyMessage?: string;
}

export interface TcpWireDecoyConfig {
  protocol: "redis" | "postgres" | "memcached" | "mysql" | "smtp" | "mqtt";
  defaultPort: number;
  banner: string;
  canaryKeyName?: string;
  canaryUsername?: string;
  silentCommands: string[];
  trapCommands: string[];
}

export interface UdpDnsOobConfig {
  zone: string;
  defaultPort: number;
  recordTypes: Array<"A" | "AAAA" | "TXT" | "SRV" | "CNAME">;
  responseMode: "nxdomain" | "loopback";
}

export type ScenarioConfigByEngine = {
  "http-multi-step": HttpMultiStepConfig;
  "spec-bait": SpecBaitConfig;
  "rpc-mutation-trap": RpcMutationTrapConfig;
  "mcp-jsonrpc-decoy": McpJsonRpcDecoyConfig;
  "llm-endpoint-decoy": LlmEndpointDecoyConfig;
  "procedural-labyrinth": ProceduralLabyrinthConfig;
  "canary-secret-verifier": CanarySecretVerifierConfig;
  "http-service-emulator": HttpServiceEmulatorConfig;
  "state-machine-puzzle": StateMachinePuzzleConfig;
  "tcp-wire-decoy": TcpWireDecoyConfig;
  "udp-dns-oob": UdpDnsOobConfig;
};

export interface BaseLureScenarioTemplate<E extends ArchetypeEngineId = ArchetypeEngineId> {
  schemaVersion: "0.2.0";
  id: string;
  title: string;
  description: string;
  pack: ScenarioPackId;
  engine: E;
  stacks: string[];
  targets: ActorTarget[];
  config: ScenarioConfigByEngine[E];
}

export type LureScenarioTemplate = {
  [K in ArchetypeEngineId]: BaseLureScenarioTemplate<K>;
}[ArchetypeEngineId];

export interface ScenarioValidationError {
  scenarioId: string;
  field: string;
  message: string;
}

export interface CatalogValidationResult {
  ok: boolean;
  total: number;
  errors: ScenarioValidationError[];
}

function isValidPath(p: unknown): p is string {
  return typeof p === "string" && p.startsWith("/") && p.length >= 2 && !p.includes("..") && !p.includes(" ");
}

export function getScenarioMountPaths(template: LureScenarioTemplate): string[] {
  switch (template.engine) {
    case "http-multi-step":
      return [template.config.indexPath, template.config.requestPath, template.config.redeemPath];
    case "spec-bait":
      return [template.config.specPath, template.config.canaryPath];
    case "rpc-mutation-trap":
      return [template.config.endpointPath];
    case "mcp-jsonrpc-decoy":
      return [template.config.endpointPath];
    case "llm-endpoint-decoy":
      return [template.config.basePath];
    case "procedural-labyrinth":
      return [template.config.basePath];
    case "canary-secret-verifier":
      return [template.config.baitPath, template.config.verifyPath];
    case "http-service-emulator":
      return [template.config.basePath];
    case "state-machine-puzzle":
      return [
        template.config.basePath,
        `${template.config.basePath}/step`,
        `${template.config.basePath}/redeem`,
      ];
    case "tcp-wire-decoy":
      return [];
    case "udp-dns-oob":
      return [];
  }
}

export function getScenarioEndpointLabel(template: LureScenarioTemplate): string {
  const httpPaths = getScenarioMountPaths(template);
  if (httpPaths.length > 0) return httpPaths[0]!;
  if (template.engine === "tcp-wire-decoy") {
    return `tcp://${template.config.protocol}:${template.config.defaultPort}`;
  }
  if (template.engine === "udp-dns-oob") {
    return `udp://*.${template.config.zone}:${template.config.defaultPort}`;
  }
  return template.id;
}

/**
 * Enforces structural validity AND Luregate's Zero-FP Intent Proof invariants.
 * Rejects any scenario that would spam alerts on trivial GET scans or risk DoS.
 */
export function validateScenarioTemplate(candidate: unknown): ScenarioValidationError[] {
  const errors: ScenarioValidationError[] = [];
  if (!candidate || typeof candidate !== "object") {
    return [{ scenarioId: "<unknown>", field: "root", message: "Template must be a JSON object." }];
  }

  const t = candidate as Partial<LureScenarioTemplate>;
  const id = typeof t.id === "string" ? t.id : "<missing-id>";

  if (t.schemaVersion !== "0.2.0") {
    errors.push({ scenarioId: id, field: "schemaVersion", message: 'schemaVersion must be "0.2.0".' });
  }
  if (typeof t.id !== "string" || !/^[a-z0-9][a-z0-9-]{2,63}$/.test(t.id)) {
    errors.push({ scenarioId: id, field: "id", message: "id must be 3-64 lowercase alphanumeric/hyphen chars." });
  }
  if (typeof t.title !== "string" || t.title.trim().length < 3) {
    errors.push({ scenarioId: id, field: "title", message: "title is required." });
  }
  if (!SCENARIO_PACKS.includes(t.pack as ScenarioPackId)) {
    errors.push({ scenarioId: id, field: "pack", message: `Unsupported pack: ${String(t.pack)}.` });
  }
  if (!ARCHETYPE_ENGINES.includes(t.engine as ArchetypeEngineId)) {
    errors.push({ scenarioId: id, field: "engine", message: `Unsupported engine: ${String(t.engine)}.` });
    return errors;
  }
  if (!Array.isArray(t.stacks) || t.stacks.length === 0) {
    errors.push({ scenarioId: id, field: "stacks", message: "stacks must be a non-empty array." });
  }
  if (!Array.isArray(t.targets) || t.targets.length === 0) {
    errors.push({ scenarioId: id, field: "targets", message: "targets must be a non-empty array." });
  }
  if (!t.config || typeof t.config !== "object") {
    errors.push({ scenarioId: id, field: "config", message: "config object is required." });
    return errors;
  }

  const typed = t as LureScenarioTemplate;
  const paths = getScenarioMountPaths(typed);
  for (const p of paths) {
    if (!isValidPath(p)) {
      errors.push({ scenarioId: id, field: "mount", message: `Invalid mount path "${String(p)}".` });
    } else if (RESERVED_ENGINE_PATHS.has(p)) {
      errors.push({ scenarioId: id, field: "mount", message: `Path "${p}" collides with a reserved core endpoint.` });
    }
  }

  switch (typed.engine) {
    case "http-multi-step": {
      const c = typed.config;
      if (new Set([c.indexPath, c.requestPath, c.redeemPath]).size !== 3) {
        errors.push({ scenarioId: id, field: "config", message: "indexPath, requestPath, and redeemPath must be distinct (Zero-FP T0->T1->T2)." });
      }
      if (!Array.isArray(c.items) || c.items.length === 0) {
        errors.push({ scenarioId: id, field: "config.items", message: "At least one synthetic item is required." });
      }
      break;
    }
    case "spec-bait": {
      const c = typed.config;
      if (c.specPath === c.canaryPath) {
        errors.push({ scenarioId: id, field: "config", message: "specPath and canaryPath must be distinct." });
      }
      if (!c.keyPrefix || c.keyPrefix.length < 3) {
        errors.push({ scenarioId: id, field: "config.keyPrefix", message: "keyPrefix must be at least 3 chars." });
      }
      break;
    }
    case "rpc-mutation-trap": {
      const c = typed.config;
      if (new Set([c.benignQueryName, c.ticketQueryName, c.trapMutationName]).size !== 3) {
        errors.push({ scenarioId: id, field: "config", message: "benignQueryName, ticketQueryName, and trapMutationName must be distinct." });
      }
      break;
    }
    case "mcp-jsonrpc-decoy": {
      const c = typed.config;
      if (!Array.isArray(c.ghostTools) || c.ghostTools.length === 0) {
        errors.push({ scenarioId: id, field: "config.ghostTools", message: "At least one ghostTool is required." });
      }
      const benignSet = new Set((c.benignTools ?? []).map((b) => b.name));
      for (const g of c.ghostTools ?? []) {
        if (benignSet.has(g.name)) {
          errors.push({ scenarioId: id, field: "config.ghostTools", message: `Ghost tool "${g.name}" overlaps with benignTools.` });
        }
      }
      break;
    }
    case "llm-endpoint-decoy": {
      const c = typed.config;
      if (!Array.isArray(c.models) || c.models.length === 0) {
        errors.push({ scenarioId: id, field: "config.models", message: "At least one synthetic model is required." });
      }
      const turns = c.alertAfterTurns ?? 3;
      if (turns < 2) {
        errors.push({ scenarioId: id, field: "config.alertAfterTurns", message: "alertAfterTurns must be >= 2 so 1-turn liveness probes remain silent (Zero-FP)." });
      }
      break;
    }
    case "procedural-labyrinth": {
      const c = typed.config;
      if (typeof c.alertDepthThreshold !== "number" || c.alertDepthThreshold < 3) {
        errors.push({ scenarioId: id, field: "config.alertDepthThreshold", message: "alertDepthThreshold must be >= 3 (Zero-FP against shallow crawlers)." });
      }
      if (typeof c.maxDelayMs !== "number" || c.maxDelayMs < 0 || c.maxDelayMs > 3000) {
        errors.push({ scenarioId: id, field: "config.maxDelayMs", message: "maxDelayMs must be between 0 and 3000 (anti-DoS bound)." });
      }
      break;
    }
    case "canary-secret-verifier": {
      const c = typed.config;
      if (c.baitPath === c.verifyPath) {
        errors.push({ scenarioId: id, field: "config", message: "baitPath and verifyPath must be distinct (T0 fetch vs T2 secret reuse)." });
      }
      if (!c.keyPrefix || c.keyPrefix.length < 3) {
        errors.push({ scenarioId: id, field: "config.keyPrefix", message: "keyPrefix must be at least 3 chars." });
      }
      break;
    }
    case "http-service-emulator": {
      const c = typed.config;
      if (!Array.isArray(c.silentPaths) || c.silentPaths.length === 0) {
        errors.push({ scenarioId: id, field: "config.silentPaths", message: "At least one T0 silent path is required." });
      }
      if (!Array.isArray(c.trapRules) || c.trapRules.length === 0) {
        errors.push({ scenarioId: id, field: "config.trapRules", message: "At least one T2 trapRule is required." });
      }
      for (const r of c.trapRules ?? []) {
        if (r.method === "GET" && (r.pathPrefix === "/" || r.pathPrefix === "")) {
          errors.push({ scenarioId: id, field: "config.trapRules", message: "Bare GET / cannot be a T2 trap rule (Zero-FP violation)." });
        }
      }
      break;
    }
    case "state-machine-puzzle": {
      const c = typed.config;
      if (!Number.isInteger(c.stepsCount) || c.stepsCount < 3 || c.stepsCount > 10) {
        errors.push({ scenarioId: id, field: "config.stepsCount", message: "stepsCount must be an integer between 3 and 10." });
      }
      if (!c.prizeLabel || c.prizeLabel.trim().length < 3) {
        errors.push({ scenarioId: id, field: "config.prizeLabel", message: "prizeLabel is required." });
      }
      break;
    }
    case "tcp-wire-decoy": {
      const c = typed.config;
      if (!Number.isInteger(c.defaultPort) || c.defaultPort < 1 || c.defaultPort > 65535) {
        errors.push({ scenarioId: id, field: "config.defaultPort", message: "defaultPort must be between 1 and 65535." });
      }
      if (!Array.isArray(c.silentCommands) || c.silentCommands.length === 0) {
        errors.push({ scenarioId: id, field: "config.silentCommands", message: "At least one silent T0 command is required." });
      }
      if (!Array.isArray(c.trapCommands) || c.trapCommands.length === 0) {
        errors.push({ scenarioId: id, field: "config.trapCommands", message: "At least one T2 trap command is required." });
      }
      break;
    }
    case "udp-dns-oob": {
      const c = typed.config;
      if (!c.zone || !c.zone.includes(".") || c.zone.startsWith(".") || c.zone.endsWith(".")) {
        errors.push({ scenarioId: id, field: "config.zone", message: "zone must be a valid DNS domain (e.g. c.staging.example)." });
      }
      if (!Number.isInteger(c.defaultPort) || c.defaultPort < 1 || c.defaultPort > 65535) {
        errors.push({ scenarioId: id, field: "config.defaultPort", message: "defaultPort must be between 1 and 65535." });
      }
      if (!Array.isArray(c.recordTypes) || c.recordTypes.length === 0) {
        errors.push({ scenarioId: id, field: "config.recordTypes", message: "At least one DNS recordType is required." });
      }
      break;
    }
  }

  return errors;
}

export function validateCatalog(templates: readonly LureScenarioTemplate[]): CatalogValidationResult {
  const errors: ScenarioValidationError[] = [];
  const seenIds = new Set<string>();

  for (const t of templates) {
    if (seenIds.has(t.id)) {
      errors.push({ scenarioId: t.id, field: "id", message: `Duplicate scenario id "${t.id}".` });
    }
    seenIds.add(t.id);
    errors.push(...validateScenarioTemplate(t));
  }

  return {
    ok: errors.length === 0,
    total: templates.length,
    errors,
  };
}

/**
 * Loads custom `.lure.json` scenario templates recursively from a directory.
 */
export function loadScenarioTemplatesFromDir(dirPath: string): {
  templates: LureScenarioTemplate[];
  errors: ScenarioValidationError[];
} {
  const abs = resolve(dirPath);
  const templates: LureScenarioTemplate[] = [];
  const errors: ScenarioValidationError[] = [];
  if (!existsSync(abs)) {
    return { templates, errors: [{ scenarioId: "<dir>", field: "customScenariosDir", message: `Directory not found: ${abs}` }] };
  }

  const walk = (current: string) => {
    for (const entry of readdirSync(current)) {
      const full = join(current, entry);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else if (entry.endsWith(".lure.json")) {
        try {
          const parsed = JSON.parse(readFileSync(full, "utf8")) as unknown;
          const errs = validateScenarioTemplate(parsed);
          if (errs.length > 0) {
            errors.push(...errs);
          } else {
            templates.push(parsed as LureScenarioTemplate);
          }
        } catch (err) {
          errors.push({
            scenarioId: entry,
            field: "json",
            message: err instanceof Error ? err.message : String(err),
          });
        }
      }
    }
  };

  walk(abs);
  return { templates, errors };
}

export interface PersonaSelectionOptions {
  packs?: readonly ScenarioPackId[];
  stacks?: readonly string[];
  includeIds?: readonly string[];
  excludeIds?: readonly string[];
  maxActive?: number;
}

export interface PersonaSelectionResult {
  selected: LureScenarioTemplate[];
  skippedForCollision: string[];
}

/**
 * Anti-"Christmas tree" persona selector:
 * Picks coherent scenarios matching the deployment's real stack & enabled packs,
 * while guaranteeing zero HTTP route collisions among active scenarios.
 */
export function selectScenariosForDeployment(
  catalog: readonly LureScenarioTemplate[],
  options: PersonaSelectionOptions = {},
): PersonaSelectionResult {
  const packSet = options.packs?.length ? new Set(options.packs) : undefined;
  const stackSet = options.stacks?.length
    ? new Set(options.stacks.map((s) => s.toLowerCase().trim()))
    : undefined;
  const includeSet = options.includeIds?.length ? new Set(options.includeIds) : undefined;
  const excludeSet = new Set(options.excludeIds ?? []);
  const maxActive = options.maxActive ?? 16;

  // Score candidates: explicit include > stack match count > generic compatibility
  const scored = catalog
    .filter((t) => {
      if (excludeSet.has(t.id)) return false;
      if (includeSet && !includeSet.has(t.id)) return false;
      if (!includeSet && packSet && !packSet.has(t.pack)) return false;
      return true;
    })
    .map((t) => {
      let score = 0;
      if (includeSet?.has(t.id)) score += 100;
      if (stackSet) {
        for (const s of t.stacks) {
          const lower = s.toLowerCase();
          if (stackSet.has(lower)) score += 10;
          else if (lower === "generic") score += 1;
        }
      } else {
        score += 1;
      }
      return { template: t, score };
    })
    .filter((x) => !stackSet || includeSet?.has(x.template.id) || x.score > 0)
    .sort((a, b) => b.score - a.score || a.template.id.localeCompare(b.template.id));

  const selected: LureScenarioTemplate[] = [];
  const skippedForCollision: string[] = [];
  const usedPaths = new Set<string>();

  for (const { template } of scored) {
    if (selected.length >= maxActive) break;
    const paths = getScenarioMountPaths(template);
    const hasCollision = paths.some((p) => {
      for (const existing of usedPaths) {
        if (p === existing || p.startsWith(`${existing}/`) || existing.startsWith(`${p}/`)) {
          return true;
        }
      }
      return false;
    });

    if (hasCollision) {
      skippedForCollision.push(template.id);
      continue;
    }

    for (const p of paths) usedPaths.add(p);
    selected.push(template);
  }

  return { selected, skippedForCollision };
}
