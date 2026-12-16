export type ScenarioPackId = "web-api" | "ai-mcp" | "canary-secrets" | "infra-light";

export type ArchetypeEngineId =
  | "http-multi-step"
  | "spec-bait"
  | "rpc-mutation-trap"
  | "mcp-jsonrpc-decoy"
  | "llm-endpoint-decoy"
  | "procedural-labyrinth"
  | "canary-secret-verifier"
  | "http-service-emulator"
  | "state-machine-puzzle"
  | "tcp-wire-decoy"
  | "udp-dns-oob";

export type ActorTarget = "bot" | "ai-agent" | "human";

export type ActorHint =
  | "likely_autonomous_agent"
  | "likely_script"
  | "likely_human"
  | "unknown";

export type DecoyStage =
  | "notice_viewed"
  | "receipt_issued"
  | "receipt_presented"
  | "probe_viewed"
  | "token_minted"
  | "action_attempted"
  | "ghost_tool_called"
  | "llm_abuse_detected"
  | "labyrinth_depth_reached"
  | "canary_reused"
  | "service_exploit_attempted"
  | "puzzle_solved_redeemed"
  | "tcp_exploit_attempted"
  | "dns_oob_resolved"
  | (string & {});

export interface DecoyTimelineEvent {
  stage: DecoyStage;
  timestamp: string;
}

export interface DecoyAlertPayload {
  schemaVersion: "0.1.0";
  environment: string;
  scenario: string;
  pack?: ScenarioPackId;
  engine?: ArchetypeEngineId;
  intentSignal?: string;
  actorHint?: ActorHint;
  artifactId?: string;
  releaseVersion: string;
  journeyId: string;
  status: "to_qualify" | "self_test" | "exercise";
  timeline: DecoyTimelineEvent[];
  note: string;
  actionChecklist: string[];
}

export interface WebhookDeliveryResult {
  target: "operational" | "test";
  attempted: boolean;
  delivered: boolean;
  attempts: number;
  statusCode?: number;
  error?: string;
}

export interface DecoyConfig {
  enabled: boolean;
  environment: string;
  releaseVersion: string;
  tokenTtlSeconds: number;
  dedupWindowSeconds: number;
  maxRequestsPerMinute: number;
  maxJourneysInMemory: number;
  maxConcurrentTarpitSockets: number;
  tarpitDelayScale: number;
  retentionMaxDays: number;
  killSwitchFile?: string;
  testSecret?: string;
  operationalWebhookUrl?: string;
  testWebhookUrl?: string;
  webhookFormat?: "auto" | "json" | "slack" | "discord";
  enableLocalInbox?: boolean;
  activePacks?: ScenarioPackId[];
  activeScenarios?: string[];
  disabledScenarios?: string[];
  stacks?: string[];
  maxActiveScenarios?: number;
  customScenariosDir?: string;
  canaryHashRegistryFile?: string;
}

export interface SyntheticArchive {
  id: string;
  title: string;
  period: string;
  recordCount: number;
}

export interface DecoyStats {
  enabled: boolean;
  environment: string;
  releaseVersion: string;
  noticeViews: number;
  receiptsIssued: number;
  operationalAlertsEmitted: number;
  testAlertsEmitted: number;
  dedupSuppressed: number;
  scenarioProbes: number;
  activeScenarioCount: number;
}
