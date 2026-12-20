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

export type DeliveryChannel = "operational" | "test";

export interface WebhookDeliveryResult {
  target: DeliveryChannel;
  attempted: boolean;
  delivered: boolean;
  attempts: number;
  statusCode?: number;
  error?: string;
  backoffMs?: number;
  timestamp?: string;
}

export interface DeliveryChannelCounters {
  dispatches: number;
  attempts: number;
  retries: number;
  succeeded: number;
  failed: number;
  unconfigured: number;
}

export interface DeliveryFailureEvent {
  timestamp: string;
  target: DeliveryChannel;
  scenario: string;
  journeyId: string;
  status: DecoyAlertPayload["status"];
  attempts: number;
  statusCode?: number;
  error: string;
}

export interface DeliveryReliabilitySnapshot {
  channels: Record<DeliveryChannel, DeliveryChannelCounters>;
  recentFailures: readonly DeliveryFailureEvent[];
  recentFailuresLimit: number;
  droppedFailureEvents: number;
}

export interface ObservabilitySinkStatus {
  enabled: boolean;
  emitted: number;
  failed: number;
}

export interface ObservabilitySinkCounters {
  otel: ObservabilitySinkStatus;
  syslog: ObservabilitySinkStatus;
}

export interface DecoyMetricsConfig {
  enabled: boolean;
  path?: string;
}

export interface DecoyOtelConfig {
  enabled: boolean;
  endpoint?: string;
  headers?: Record<string, string>;
  serviceName?: string;
  timeoutMs?: number;
}

export interface DecoySyslogConfig {
  enabled: boolean;
  protocol?: "udp" | "tcp";
  host?: string;
  port?: number;
  appName?: string;
  hostname?: string;
  facility?: number;
  timeoutMs?: number;
}

export interface DecoyObservabilityConfig {
  metrics?: DecoyMetricsConfig;
  otel?: DecoyOtelConfig;
  syslog?: DecoySyslogConfig;
}

export interface DecoyConfig {
  enabled: boolean;
  environment: string;
  releaseVersion: string;
  replicas: number;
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
  deliveryMaxAttempts?: number;
  deliveryRetryBaseMs?: number;
  deliveryRetryMaxMs?: number;
  deliveryMaxFailureEvents?: number;
  observability?: DecoyObservabilityConfig;
  enableLocalInbox?: boolean;
  activePacks?: ScenarioPackId[];
  activeScenarios?: string[];
  disabledScenarios?: string[];
  stacks?: string[];
  maxActiveScenarios?: number;
  customScenariosDir?: string;
  canaryHashRegistryFile?: string;
}

/**
 * Secret-free view of `DecoyConfig` for logs, health output and evidence payloads.
 * Credential-bearing fields (test secret, webhook URLs, OTLP headers) are replaced by
 * presence flags; every other field is copied as-is.
 */
export interface DecoyConfigSummary
  extends Omit<
    DecoyConfig,
    "testSecret" | "operationalWebhookUrl" | "testWebhookUrl" | "observability"
  > {
  hasTestSecret: boolean;
  hasOperationalWebhook: boolean;
  hasTestWebhook: boolean;
  observability?: Omit<DecoyObservabilityConfig, "otel"> & {
    otel?: Omit<DecoyOtelConfig, "headers"> & { hasHeaders: boolean };
  };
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
  rateLimited: number;
  storageErrors: number;
  scenarioProbes: number;
  activeScenarioCount: number;
}

export interface DecoyReliabilitySnapshot {
  stats: DecoyStats;
  delivery: DeliveryReliabilitySnapshot;
  observability: ObservabilitySinkCounters;
}
