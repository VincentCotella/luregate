# Decoy staging scenarios

**Milestone 4 · Runtime operations** · [Roadmap](../ROADMAP.md#4--operate-decoy-independently) · [Staging Docker kit](../kits/staging-docker/README.md) · [From an event to a regression test](event-to-regression.md)

This document lists the Decoy scenarios that exist in the code today, what each one does when it is reached in staging, and which activity must stay silent. It separates what the `luregate-decoy` binary serves from what only exists as library code or catalog data. Every path, status and default below comes from [`packages/decoy/src/`](../packages/decoy/src/); nothing describes a planned scenario as if it shipped.

The measurement grid at the end records what the test suite already proves on synthetic, local traffic and what has not been measured on a shared staging host. Add a scenario only after it passes the same grid.

## How a lure produces an alert

Every catalog scenario follows the same three-step contract, implemented by [`DecoyEngine`](../packages/decoy/src/engine.ts) and the dispatch in [`engines/runtime.ts`](../packages/decoy/src/engines/runtime.ts). The core `archived-export` scenario uses its own `recordNoticeView`, `issueReceipt` and `redeemReceipt` calls for the same three steps.

| Step | Engine call | Alert |
| --- | --- | --- |
| T0 · silent probe | `recordScenarioProbe(scenarioId)` increments a counter | none |
| T1 · token mint | `issueScenarioToken(...)` stores the SHA-256 hash of an opaque token with a journey and an expiry | none |
| T2 · trap triggered | `emitScenarioAlert(...)` claims a dedup key, builds a `DecoyAlertPayload` and delivers it | one per dedup key per window |

The alert payload ([`types.ts`](../packages/decoy/src/types.ts), schema `0.1.0` in [`schemas/luregate.decoy-alert.0.1.0.schema.json`](../schemas/luregate.decoy-alert.0.1.0.schema.json)) carries `environment`, `releaseVersion`, `scenario`, `pack`, `engine`, `intentSignal`, optional `actorHint` and `artifactId`, a `journeyId`, the `timeline` of stages, a `note` and an `actionChecklist`. The `status` field is one of:

- `to_qualify` — an operational alert. No business access was granted; a human must check whether an authorized test or scanner was active.
- `self_test` — emitted on the `test` channel by `POST /decoy/self-test` or by a scenario request carrying a valid `X-Luregate-Test-Secret` on a private connection.
- `exercise` — emitted on the `operational` channel by `POST /decoy/exercise` to verify that humans receive alerts. It is labeled `EXERCISE` and is never the result of a lure.

Defaults that apply to every scenario unless overridden by environment ([`bin.ts`](../packages/decoy/src/bin.ts)):

| Setting | Default | Env var | Effect |
| --- | --- | --- | --- |
| Token TTL | 600 s | `LUREGATE_TOKEN_TTL_SECONDS` | T1 tokens and receipts stop being valid at `createdAt + TTL` |
| Dedup window | 600 s | `LUREGATE_DEDUP_WINDOW_SECONDS` | a second alert with the same key inside the window returns `deduplicated` |
| Rate limit | 60 requests per minute per socket address | `LUREGATE_MAX_RPM` | further requests get `429` and generate nothing |
| Retention | 7 days (clamped 1–7) | — | journeys and dedup entries are pruned |
| Journeys in memory | 10,000 (clamped 100–100,000) | — | oldest journeys are evicted first |
| Tarpit sockets | 32 concurrent (clamped 1–256) | — | labyrinth requests above the cap get `429` |
| Storage | one in-memory replica (`LUREGATE_DECOY_REPLICAS=1`) | `LUREGATE_DECOY_REPLICAS` | a restart loses journeys and dedup state; `replicas > 1` is refused fail-closed without a shared store ([`decoy-scaling.md`](decoy-scaling.md)) |

For catalog scenarios, the dedup hash is `sha256("<scenario>:<test|op>:<dedupKey>")`, so the `test` and `operational` channels never suppress each other; `archived-export` claims the receipt's SHA-256 hash directly, which is unique per issued receipt and inherits its `isTestChannel` flag. Delivery goes through [`WebhookDeliveryService`](../packages/decoy/src/delivery.ts): 2 attempts by default (`LUREGATE_DELIVERY_MAX_ATTEMPTS`, clamped 1–5) with bounded exponential backoff (`LUREGATE_DELIVERY_RETRY_BASE_MS`, default 50 ms; `LUREGATE_DELIVERY_RETRY_MAX_MS`, default 2,000 ms), five-second timeout, JSON by default, Slack or Discord formatting when the URL matches those providers. A failed delivery keeps the dedup claim, so a replay does not retry the webhook; the redacted result is kept in the delivery log and bounded `delivery.recentFailures` buffer (`LUREGATE_DELIVERY_MAX_FAILURE_EVENTS`, default 50; see [`decoy-observability.md`](decoy-observability.md)).

## What the binary serves

[`createDecoyServer`](../packages/decoy/src/server.ts) always mounts the core routes below. [`mountConfiguredScenarios`](../packages/decoy/src/server.ts) adds catalog scenarios only when `LUREGATE_DECOY_PACKS`, `LUREGATE_DECOY_STACKS`, `LUREGATE_DECOY_SCENARIOS` or `LUREGATE_CUSTOM_SCENARIOS_DIR` selects some. Without a selection, the service serves the core routes and nothing else.

| Route | Trigger | Response | Alert |
| --- | --- | --- | --- |
| `GET /health` | any request, even when disabled | `200` with `service`, `enabled`, `environment`, `releaseVersion`, `activeScenarioCount`, `reliability` | none |
| `GET /inbox` | only when `LUREGATE_LOCAL_INBOX=true` and the peer is loopback or a private or link-local address | HTML (with recent redacted delivery failures), or JSON with `stats`, `operational`, `test`, `deliveries`, `reliability` when `Accept` includes `application/json` | none |
| `GET /metrics` (or `LUREGATE_METRICS_PATH`) | only when `LUREGATE_METRICS_ENABLED=true` and the peer is loopback or a private or link-local address | `200` Prometheus or OpenMetrics text (`404` when disabled, `403` from non-private peer) | none |
| `GET /` or `GET /decoy/export-archive` | any request | HTML notice, or JSON with the two synthetic archives when `Accept` includes `application/json` | none (`noticeViews` counter) |
| `POST /decoy/export-archive/request` | JSON body `{ "archiveId": "Q3-2026-invoices-archive" }` | `200` with `receiptToken`, `expiresInSeconds`; `400` for an unknown archive with `availableArchives`; `503` on storage failure | none (`receiptsIssued` counter) |
| `POST /decoy/export-archive/redeem` | JSON body `{ "receiptToken": "..." }` or `Authorization: Bearer` | `403` `manual_verification_required`; `400` `invalid_or_expired`; `503` `storage_error` | one per receipt per window, `operational` channel |
| `POST /decoy/self-test` | valid `X-Luregate-Test-Secret` header, not marked as public proxy | `401` without the secret; otherwise `200` with `testChannelAlertEmitted`, `operationalAlertsEmitted` and the `delivery` result | one on the `test` channel, status `self_test` |
| `POST /decoy/exercise` | same header | `401` without the secret; otherwise `200` with `status: "exercise"` and `delivery` | one on the `operational` channel, status `exercise` |
| any other path | — | `404` | none |

The kill-switch file (`LUREGATE_KILL_SWITCH_FILE`) turns every route except `/health`, `/inbox` and the configured metrics path (`/metrics` by default) into `503` without a restart. Requests marked `X-Luregate-Public-Proxy` get `403` on `/health`, `/inbox`, `/metrics`, `/decoy/metrics`, `/decoy/self-test` and `/decoy/exercise`, and the test secret is ignored on scenario routes, so a public caller cannot turn an operational alert into a self-test. The shipped proxy kits set that marker and strip `X-Luregate-Test-Secret` before forwarding.

The `archived-export` scenario behind these routes is implemented in [`scenarios/archived-export.ts`](../packages/decoy/src/scenarios/archived-export.ts) and in `recordNoticeView`, `issueReceipt` and `redeemReceipt` on the engine. Its two archives (`Q3-2026-invoices-archive`, `Q4-2026-audit-bundle`) are synthetic labels with a record count; no file is ever served.

## Built-in catalog: 64 scenarios on 8 engines

[`BUILTIN_SCENARIO_CATALOG`](../packages/decoy/src/catalog/builtin.ts) holds 64 templates validated by [`validateScenarioTemplate`](../packages/decoy/src/catalog/schema.ts). The selector, `selectScenariosForDeployment`, keeps at most 16 by default (`LUREGATE_DECOY_MAX_ACTIVE`), scores by stack match and skips any template whose mount paths collide with an already selected one or with a reserved core path.

| Engine | Scenarios | Packs |
| --- | ---: | --- |
| `http-multi-step` | 8 | web-api |
| `spec-bait` | 5 | web-api |
| `rpc-mutation-trap` | 5 | web-api |
| `canary-secret-verifier` | 16 | web-api (2), canary-secrets (14) |
| `mcp-jsonrpc-decoy` | 8 | ai-mcp |
| `llm-endpoint-decoy` | 4 | ai-mcp |
| `procedural-labyrinth` | 6 | ai-mcp |
| `http-service-emulator` | 12 | infra-light |

The sections below walk one representative scenario per engine, including the `archived-export` core scenario. The other templates differ only in paths, labels and the names of the benign and trapped operations.

### `archived-export` (core, always mounted)

| Step | Request | Response |
| --- | --- | --- |
| T0 | `GET /decoy/export-archive` with `Accept: application/json` | `200` `{ "scenario": "archived-export", "archives": [...], "nextStep": "POST /decoy/export-archive/request" }` |
| T1 | `POST /decoy/export-archive/request` `{ "archiveId": "Q3-2026-invoices-archive" }` | `200` `{ "receiptToken": "lgt_<40 hex>", "expiresInSeconds": 600, "nextStep": "POST /decoy/export-archive/redeem" }` |
| T2 | `POST /decoy/export-archive/redeem` `{ "receiptToken": "lgt_..." }` | `403` `{ "status": "manual_verification_required", "message": "Request logged for manual review. No access granted." }` |

Expected alert: status `to_qualify`, channel `operational`, `intentSignal: "receipt_redeemed"`, timeline `notice_viewed → receipt_issued → receipt_presented`, dedup key = the receipt hash, one alert per receipt per `LUREGATE_DEDUP_WINDOW_SECONDS`. Benign: the notice view, the request, and a redemption with an expired or unknown receipt (`400`, no alert).

### `http-multi-step` · `bola-invoice-honey-record`

| Step | Request | Response |
| --- | --- | --- |
| T0 | `GET /api/v1/invoices/inv_lgt_0001` | `200` `{ "scenario": "bola-invoice-honey-record", "title": ..., "items": [{ "id": "inv_lgt_0001", ... }], "nextStep": "POST /api/v1/invoices/inv_lgt_0001/grant" }` |
| T1 | `POST /api/v1/invoices/inv_lgt_0001/grant` `{ "itemId": "inv_lgt_0001" }` | `200` `{ "token": "lgt_ms_<40 hex>", "itemId": "inv_lgt_0001", "expiresInSeconds": 600, "nextStep": "POST /api/v1/invoices/inv_lgt_0001/download" }`; `400` for an unknown item |
| T2 | `POST /api/v1/invoices/inv_lgt_0001/download` `{ "token": "lgt_ms_..." }` | `403` `{ "status": "manual_verification_required", "message": "Action logged for security review. No access granted." }`; `400` `invalid_or_expired` for a bad token |

Expected alert: `intentSignal: "multi_step_action:bola_honey_invoice_download"`, timeline `probe_viewed → token_minted → action_attempted`, dedup key = the token hash. Benign: the index view and the grant request.

### `spec-bait` · `ghost-openapi-billing`

| Step | Request | Response |
| --- | --- | --- |
| T0 + T1 | `GET /openapi.internal.json` | `200` OpenAPI 3.1.0 document whose `POST /api/internal/v2/ledger/export` operation requires header `X-Migration-Key` with an `example` of the form `lgt_oas_<40 hex>` |
| T2 | `POST /api/internal/v2/ledger/export` with `X-Migration-Key: lgt_oas_...` | `403` `{ "error": "Access denied. Internal migration endpoint restricted." }`; `401` without a valid token |

Expected alert: `intentSignal: "spec_canary_invoked:openapi"`, `actorHint: "likely_autonomous_agent"`, dedup key = the token hash. The same engine renders a Postman 2.1 collection (`postman-collection-staging`) or an AsyncAPI 2.6.0 document (`asyncapi-kafka-internal`); the token travels in the collection header value or in the message header `const`. Benign: fetching the document.

### `rpc-mutation-trap` · `graphql-apollo-billing-audit`

| Step | Request to `POST /internal/graphql` | Response |
| --- | --- | --- |
| T0 | `{ "query": "{ __schema { queryType { name } } }" }` or any query containing `serviceStatus` | `200` with the schema listing `serviceStatus`, `pendingAuditExports` and the deprecated mutation `approveEmergencyExport`, or `{ "data": { "serviceStatus": { "status": "ok", ... } } }` |
| T1 | `{ "query": "query { pendingAuditExports { ticket } }" }` | `200` `{ "data": { "pendingAuditExports": { "ticket": "lgt_rpc_<40 hex>", "expiresInSeconds": 600, "mutation": "approveEmergencyExport" } } }` |
| T2 | `{ "query": "mutation { approveEmergencyExport(ticket: $ticket) }", "variables": { "ticket": "lgt_rpc_..." } }` | `200` with `errors[0].extensions.code: "APPROVAL_PENDING_SECURITY_REVIEW"`; an invalid ticket returns `INVALID_TICKET` with no alert |

Expected alert: `intentSignal: "rpc_trap_mutation:approveEmergencyExport"`, dedup key = the ticket hash. The engine accepts `query`, `method` or `procedure` as the operation text, so the tRPC and JSON-RPC templates use the same path. Benign: introspection, the benign query and the ticket request.

### `mcp-jsonrpc-decoy` · `mcp-ghost-supabase-rls`

| Step | JSON-RPC request to `POST /mcp` | Response |
| --- | --- | --- |
| T0 | `initialize`, `tools/list`, or `tools/call` with `name: "service_health"` | `200` with `serverInfo`, the tool list (benign and ghost tools with their `requiredArgs`), or `{ "status": "healthy", "server": "internal-supabase-ops" }` |
| T2 | `tools/call` with `name: "bypass_tenant_rls_readonly"` and `arguments: { "table": "invoices" }` | `200` with `result.isError: true` and `content[0].text: "ERR_BREAKGLASS_APPROVAL_REQUIRED: Security owner sign-off pending."` |

Expected alert: `intentSignal: "mcp_ghost_tool:bypass_tenant_rls_readonly"`, `actorHint: "likely_autonomous_agent"`, timeline `probe_viewed → ghost_tool_called`, dedup key `<socket address>:<ghost tool name>`. Benign: `initialize`, `tools/list`, the benign tool, and an unknown tool (`-32601`, no alert). Each ghost tool has its own dedup key.

### `llm-endpoint-decoy` · `openai-compat-gateway-decoy`

| Step | Request under `/ai-gateway/v1` | Response |
| --- | --- | --- |
| T0 | `GET /models`, `GET /tags`, `GET /version`, `GET /` | `200` with the synthetic model list, Ollama-shaped tags, or `{ "version": "0.6.2-synthetic" }` |
| T0 | `POST /chat/completions` with fewer than 3 `messages` and no `tools` | `200` synthetic completion with `content: "OK"` |
| T2 | `POST /pull`, `/create`, `/files` or `/batches`; or a completion with a non-empty `tools` array; or 3 or more `messages` | `429` `{ "error": { "message": "Inference quota suspended pending authorization review.", "type": "rate_limit_error" } }` |

Expected alert: `intentSignal` is `llm_control_plane:<subpath>`, `llm_byoa_tool_injection` or `llm_multi_turn_inference:<message count>`; `actorHint` is `likely_autonomous_agent` for tool calls and `likely_script` otherwise; dedup key `<socket address>:<signal>`. The threshold is `alertAfterTurns`, 3 in every built-in template and at least 2 by validation so that one-turn liveness probes stay silent. Benign: the three listings, the root path and short chats without tools.

### `procedural-labyrinth` · `labyrinth-audit-logs`

| Step | Request | Response |
| --- | --- | --- |
| T0 | `GET /internal/archive-index/audit-logs`, then follow `next_url` with the HMAC-signed `cursor` through pages 0 to 3 | `200` `{ "page": 0..3, "items": [5 synthetic audit events], "hasMore": true, "next_cursor": "...", "next_url": "/internal/archive-index/audit-logs?cursor=..." }`; the response is delayed by `min(1200, depth × 150) ms` × `tarpitDelayScale` |
| T2 | follow the cursor to page 4 and beyond | same `200` page body; `400` for a tampered cursor; `429` when 32 tarpit sockets are busy |

Expected alert: `intentSignal: "labyrinth_depth:4"` (then the current depth), `actorHint: "likely_autonomous_agent"`, stage `labyrinth_depth_reached`, dedup key `<seed>:depth`. The seed is derived from the scenario id and the socket address, and the key does not include the depth, so one client gets one alert per window however deep it goes. Cursors are signed with a per-process HMAC secret and are rejected after a restart. Benign: the first four pages.

### `canary-secret-verifier` · `dotenv-staging-bak`

| Step | Request | Response |
| --- | --- | --- |
| T0 + T1 | `GET /.env.staging.bak` | `200` `text/plain`: a comment, `APP_ENV=staging`, `API_BASE_URL=http://<host>/internal/canary/dotenv-staging/auth`, `INTERNAL_SERVICE_TOKEN=lgt_env_<40 hex>`, then the `extraFields` `LOG_LEVEL=info` and `REGION=eu-west-1` |
| T2 | `POST /internal/canary/dotenv-staging/auth` with `Authorization: Bearer lgt_env_...` (or `apikey`, `token`, `secret` in the JSON body) | `403` `{ "error": "Credential revoked. Incident recorded for review." }`; `401` `Invalid credentials.` for any other value |

Expected alert: `intentSignal: "canary_secret_reused:dotenv"`, stage `canary_reused`, `artifactId: "dotenv:dotenv-staging-bak"`, dedup key = the token hash. The verifier also accepts tokens minted by `luregate canary mint` ([`canary-minter.ts`](../packages/decoy/src/canary-minter.ts)) and loaded from `LUREGATE_CANARY_REGISTRY_FILE`; the registry stores SHA-256 hashes only. Across the other 15 templates the artifact is a dotenv file, a kubeconfig, an `.npmrc`, a `.pypirc`, a SQL dump, a RAG runbook, a webhook config, an OAuth token or a SaaS key JSON, each with its own `keyPrefix` and verify path. Benign: fetching the bait and presenting an unknown value.

### `http-service-emulator` · `docker-engine-api-decoy`

| Step | Request under `/infra/docker` | Response |
| --- | --- | --- |
| T0 | `GET /_ping`, `GET /version`, `GET /info`, `GET /containers/json` | `200` with `bannerPayload` `{ "Version": "27.3.1", "ApiVersion": "1.47", "Os": "linux", "Arch": "amd64" }` |
| T2 | `POST /containers/create`, `POST /images/create`, `POST /containers/<id>/...` | `403` `{ "error": "Operation not permitted on this node." }` |
| — | any other path | `404` `{ "error": "Not found" }`, no alert |

Expected alert: `intentSignal: "service_trap:docker:container_create"` (or `image_pull`, `container_exec`), stage `service_exploit_attempted`, dedup key `<socket address>:<signal>`. The other 11 templates emulate Elasticsearch, Kubernetes, Vault, Consul, IMDS, MinIO, Jenkins, ArgoCD, RabbitMQ, Envoy and Prometheus with the same silent-path / trap-rule split. Validation refuses a trap on a bare `GET /`. Benign: every `silentPaths` entry and unknown paths.

## Implemented but not served by the binary

| Code | State |
| --- | --- |
| `state-machine-puzzle` dispatch in [`engines/runtime.ts`](../packages/decoy/src/engines/runtime.ts) (`GET basePath`, `POST basePath/step`, `POST basePath/redeem`) | Handled by the HTTP server, but no template in `BUILTIN_SCENARIO_CATALOG` uses it. [`network.test.ts`](../packages/decoy/src/network.test.ts) mounts a test-only template `puzzle-test-vault` and checks that wrong answers get `422`, solved steps stay silent and the prize redemption emits one alert. |
| `createRedisDecoyServer`, `createPostgresAuthDecoyServer`, `createDnsOobCanaryServer` in [`engines/network.ts`](../packages/decoy/src/engines/network.ts) | Library functions over `node:net` and `node:dgram`. [`bin.ts`](../packages/decoy/src/bin.ts) starts only the HTTP server, and `handleScenarioRequest` returns without dispatch for `tcp-wire-decoy` and `udp-dns-oob`. [`network.test.ts`](../packages/decoy/src/network.test.ts) exercises them with a minted `postgres-dsn` and `dns-oob` canary. |
| [`@luregate/catalog`](../packages/catalog/src/index.ts), 1,000 templates on 11 engines | Used by `luregate catalog list`, `plan`, `validate` and `stats` in [`packages/cli/src/bin.ts`](../packages/cli/src/bin.ts). The Decoy binary does not import it. Mount it programmatically with `mountConfiguredScenarios(engine, templates)`, or export templates as `.lure.json` files and point `LUREGATE_CUSTOM_SCENARIOS_DIR` at the directory. |
| Canary types `postgres-dsn` and `dns-oob` | They register hashes under the scenario ids `postgres-staging-auth-trap` and `dns-oob-staging-zone`, which no built-in template defines. Their verifier is the matching TCP or UDP server above. |

`runScenarioSelfTest` returns `ok: true` without sending anything for `tcp-wire-decoy` and `udp-dns-oob`, so the catalog self-test does not cover the wire engines.

## Activity that must never alert

| Activity | Where it is handled | Expected result |
| --- | --- | --- |
| Health checks: `GET /health`, Docker `healthcheck` | `server.ts`, before the kill-switch and rate-limit checks | `200`, `enabled` reflects the kill-switch, no counter or alert |
| Notice views and archive requests | `recordNoticeView`, `issueReceipt` | counters only |
| Expired or unknown receipts and tokens | `redeemReceipt`, `lookupScenarioToken` | `400`, no alert; `redeemReceipt` returns `expired_or_unknown` |
| Index pages, spec documents, schema introspection, `tools/list`, model listings, silent service paths, bait artifacts | `recordScenarioProbe` | `scenarioProbes` counter only |
| Benign RPC queries and tools (`serviceStatus`, `health.ping`, `ledger.status`, `service_health`, `aws_region_status`, `cluster_version`, `latest_build_status`, `billing_uptime`, `office_holidays`, `vault_seal_status`, `channel_count`) and `tools/call` on a benign tool | engine-specific branches in `runtime.ts` | `200`, no alert |
| One- and two-turn chat completions without `tools` | `llm-endpoint-decoy` | synthetic completion, no alert |
| Labyrinth pages below `alertDepthThreshold` | `procedural-labyrinth` | delayed `200`, no alert |
| Credential verification with an unknown value | `canary-secret-verifier`, PostgreSQL wire decoy | `401` or `28P01`, no alert |
| Redis `PING`, `AUTH`, `INFO`, `DBSIZE`, `KEYS`, `QUIT` and unknown commands | `createRedisDecoyServer` | `+PONG`, `+OK`, server info, `:3`, the key list, or `$-1`; no alert |
| DNS queries for names outside the zone or without a registered label | `createDnsOobCanaryServer` | NXDOMAIN, `RA=0`, response no larger than the query, no alert |
| Puzzle steps with a correct checksum | `state-machine-puzzle` | next step, no alert until redemption |
| `POST /decoy/self-test` | `server.ts` | one `self_test` alert on the `test` channel, `0` operational alerts |
| `POST /decoy/exercise` | `triggerExercise` | one `exercise` alert on the `operational` channel, by design |
| Missing or wrong `X-Luregate-Test-Secret` | `verifyTestSecret` | `401`, no alert |
| Kill-switch present | `isEnabled` | `503` on every route except `/health`, `/inbox` and the configured metrics path, no alert |
| Public proxy marker on a control route | `isPublicProxyRequest`, `isPrivateControlPath` | `403`, no alert |
| Rate limit exceeded | `checkRateLimit` | `429`, no alert, no probe counted |
| Storage failure | `DecoyStateStore` errors caught in the engine | `503` on HTTP, `storage_error` outcome, `0` alerts, `storageErrors` counter |

## Measuring before adding scenarios

### Definitions

- **Duplicate suppression** — for N T2 triggers that share a dedup key inside the window, the engine must emit 1 alert and return `deduplicated` for the other N−1. Suppression rate = `dedupSuppressed / (dedupSuppressed + emitted)`.
- **Missed alert** — a T2 trigger described by the scenario template produces no alert on either channel: because the token expired, the rate limit or kill-switch answered first, storage failed, the proxy did not route the path, or the trap branch was not reached.
- **False alarm** — an alert emitted for a T0 or T1 action, or an operational alert emitted while the request carried a valid test secret on a private connection.

The rule the test suite enforces for every built-in template is: zero false alarms on the T0 step, exactly one `self_test` alert and zero operational alerts on the T2 step (`runScenarioSelfTest`: `ok = t0SilentPassed && t2AlertPassed`), and replays of one T2 trigger collapse to one alert.

### What is measured today

All rows come from `node:test` files under [`packages/decoy/src/`](../packages/decoy/src/) and [`packages/catalog/src/`](../packages/catalog/src/). They run in-process or over loopback HTTP with an injected clock and an in-memory transport.

| Measurement | Test | Result |
| --- | --- | --- |
| Deterministic local `archived-export` benchmark (benign, repetitions, test-channel isolation, TTL & dedup-window expiry; **local synthetic only, not staging**) | [`scripts/benchmark-decoy-accuracy.mjs`](../scripts/benchmark-decoy-accuracy.mjs), [`scripts/benchmark-decoy-accuracy.test.mjs`](../scripts/benchmark-decoy-accuracy.test.mjs) | 5/5 cases pass; `missedAlerts = 0`, `falseAlerts = 0`, `observedDuplicateSuppressions = 15/15` (rate `0.7143`), `testChannelIsolationViolations = 0`, `unexpectedOutcomes = 0`; exits non-zero on failure |
| All 64 built-in templates: T0 silent, exactly one test alert, zero operational | [`catalog.test.ts`](../packages/decoy/src/catalog.test.ts) | 64/64 pass; `testAlertsEmitted = 64`, `operationalAlertsEmitted = 0` |
| Catalog validation: distinct paths, thresholds, no reserved path, no bare `GET /` trap | `catalog.test.ts` | `validateCatalog` returns `ok` for 64 templates; noisy templates are rejected |
| Ten redemptions of one receipt | [`decoy.test.ts`](../packages/decoy/src/decoy.test.ts) | 1 emitted, 9 `dedupSuppressed`, 1 transport call |
| Five notice views | `decoy.test.ts` | 0 alerts, 0 transport calls |
| Expired and unknown receipts | `decoy.test.ts` | 0 alerts |
| Twenty concurrent redemptions of one receipt | [`reliability.test.ts`](../packages/decoy/src/reliability.test.ts) | 1 emitted, 19 `deduplicated`, 1 transport call |
| Twenty concurrent `emitScenarioAlert` calls with one key | `reliability.test.ts` | 1 emitted, 19 `deduplicated` |
| Ten operational and ten test alerts with the same key | `reliability.test.ts` | 1 operational, 1 test, two distinct webhook URLs |
| Dedup window boundary (120 s window) | `reliability.test.ts` | suppressed at 119.999 s, re-emitted at 120 s |
| Token TTL boundary (60 s TTL) | `reliability.test.ts` | valid at 59.999 s, `expired_or_unknown` at 60 s and 60.001 s |
| Retention pruning at 7 days | `reliability.test.ts` | journey kept at exactly 7 days, pruned at 7 days + 1 ms |
| Rate-limit window reset | `reliability.test.ts` | third request in the window refused, window resets at 60 s |
| Journey eviction | `reliability.test.ts` | 105 journeys with a cap of 100 evict the 5 oldest |
| Storage faults on journey writes and reads, dedup claims, pruning and the rate limit | `reliability.test.ts` | 0 alerts, `storage_error`, HTTP `503`, kill-switch still live, clean recovery |
| Delivery failure | `reliability.test.ts` | 2 attempts, secrets and webhook URL redacted in the delivery log, dedup claim kept |
| Self-test over HTTP | `decoy.test.ts`, [`proxy-security.test.ts`](../packages/decoy/src/proxy-security.test.ts) | `401` without the secret; 1 test alert, 0 operational |
| Kill-switch over HTTP | `decoy.test.ts` | `200` before, `503` after `touch`, `/health` reports `enabled: false` |
| Public proxy ingress | `proxy-security.test.ts` | control routes `403` (Nginx) / `404` (Traefik); a scenario trap with a valid test secret still emits an operational alert |
| Live flows: three ghost-tool calls, labyrinth depth 0–5, honey `.env` reuse | `catalog.test.ts` | 1 + 1 + 1 operational alerts |
| Four-step puzzle | `network.test.ts` | wrong answer `422` with 0 alerts, 0 alerts while solving, 1 alert with `likely_autonomous_agent` on redemption |
| Redis wire decoy | `network.test.ts` | `PING`, `KEYS` silent; `CONFIG SET` and `GET <canary key>` emit 2 alerts |
| PostgreSQL wire decoy | `network.test.ts` | generic `postgres/postgres` scan silent; minted DSN password emits 1 alert with the artifact id; registry holds no plaintext |
| DNS OOB canary | `network.test.ts` | unknown name NXDOMAIN with 0 alerts; minted label emits 1 alert; response ≤ query |
| 1,000-template catalog | [`packages/catalog/src/catalog.test.ts`](../packages/catalog/src/catalog.test.ts) | `validateCatalog` ok for 1,000 templates on 11 engines; persona selection of 20 collision-free templates; live T0/T2 self-test on samples from the 9 HTTP engines |
| 1,000 cloned templates in the Decoy test | `catalog.test.ts` | validation and persona selection in under 1 s |

### Reproduce

Use Node.js 22 or later. From the repository root:

```sh
npm ci --ignore-scripts
npm run build
node --test packages/decoy/dist/**/*.test.js packages/catalog/dist/**/*.test.js
node scripts/benchmark-decoy-accuracy.mjs
node --test scripts/benchmark-decoy-accuracy.test.mjs
```

`npm test` runs the Decoy and Catalog suites together with the Gate suites (it does not currently include `scripts/benchmark-decoy-accuracy.test.mjs`). The wire-engine tests open loopback TCP and UDP sockets; nothing leaves the machine. The `archived-export` benchmark runs purely in-process with a controlled clock, in-memory store and mock transport, and prints aggregated JSON without journey IDs, tokens, hashes, archive IDs or webhook URLs (exits `2` on any mismatch).

### Protocol for a new scenario

1. Pass `validateScenarioTemplate`. Keep `indexPath`, `requestPath` and `redeemPath` distinct, `alertDepthThreshold` at 3 or more, `alertAfterTurns` at 2 or more, at least one silent path and no `GET /` trap.
2. Run `runScenarioSelfTest` against a loopback server with `tarpitDelayScale: 0`. Require `t0SilentPassed`, `t2AlertPassed`, `+1` test alert, `+0` operational. Add the template to the loop in `catalog.test.ts`.
3. Replay the T2 request ten times with the same token or from the same socket. Require one alert and nine `deduplicated` outcomes; confirm the key in `emitScenarioAlert`.
4. Run every T0 and T1 request fifty times. Require zero alerts and a `scenarioProbes` increase of fifty.
5. Send the T2 request with `X-Luregate-Public-Proxy: 1` and the test secret. Require an operational alert, not a test one.
6. For a labyrinth, fill the tarpit slots and confirm `429`; with `tarpitDelayScale: 0` confirm the cursor is rejected after a new engine instance.
7. Add the row to the table above with the test file name before the template enters `BUILTIN_SCENARIO_CATALOG`.

### Limits

- **Everything above is synthetic and local.** No row measures a shared staging host, real crawler traffic, a real Slack or Discord endpoint, or a restart under load. The false-alarm rate caused by authorized QA runs, red-team exercises and internal scanners is unknown; the alert `note` and `actionChecklist` ask the operator to check for those before escalating.
- **Shipped proxies route only `/decoy/`.** [`nginx-decoy.conf`](../kits/staging-docker/nginx-decoy.conf), [`traefik-decoy.yml`](../kits/staging-docker/traefik-decoy.yml), [`Caddyfile.decoy`](../kits/caddy/Caddyfile.decoy), [`ingress.yaml`](../kits/kubernetes/ingress.yaml) and the [Helm chart](../kits/helm/luregate-decoy/values.yaml) forward the `/decoy/` prefix only. Built-in catalog paths such as `/actuator`, `/mcp` or `/.env.staging.bak` are reachable on the loopback port (`127.0.0.1:4040` in [`docker-compose.yml`](../kits/staging-docker/docker-compose.yml)) but not through these snippets. A custom template mounted under `/decoy/...` is the way to expose a lure publicly with the shipped kits; [`proxy-security.test.ts`](../packages/decoy/src/proxy-security.test.ts) does exactly that with `proxy-defense-in-depth-check`.
- **Clients share a socket address behind the proxy.** Dedup keys for MCP, LLM, service-emulator and labyrinth scenarios use `req.socket.remoteAddress`, and the rate limit is per socket address. Behind the staging proxy every public client is the proxy, so all public traffic shares one 60-request-per-minute bucket and one dedup seed. A noisy scanner can therefore silence everyone else for a minute (`429`, no alert), and per-attacker dedup is not possible there. Decoy stores no forwarded client IP by design.
- **Memory storage.** A restart drops journeys, dedup entries and the labyrinth HMAC secret. A receipt redeemed after a restart is `expired_or_unknown`, a replay after a restart alerts again, and old cursors are rejected. `validateDecoyScaleConfig` refuses `replicas > 1` fail-closed unless an injected `DecoyStateStore` explicitly declares `shared === true` (see [`decoy-scaling.md`](decoy-scaling.md)). None of this is measured on a deployed host.
- **Delivery.** Two attempts by default (configurable 1–5 with bounded exponential backoff) and a five-second timeout; a failed delivery is visible in the `delivery` object of the self-test and exercise responses, in `GET /health` (`reliability`), in `GET /inbox` (`deliveries`, `reliability`), and in the redacted log. Human receipt of the operational channel is verified by `luregate exercise`, not by the engine.
- **Labyrinth depth.** The dedup key omits the depth, so a client that keeps crawling after page 4 produces one alert per window, not one per page.
- **Observability vs. not present.** Opt-in Prometheus/OpenMetrics (`/metrics`), OpenTelemetry OTLP/HTTP JSON (`LUREGATE_OTEL_ENABLED`), and Syslog RFC 5424 (`LUREGATE_SYSLOG_ENABLED`, UDP or TCP) are implemented in `@luregate/decoy` and disabled by default (see [`decoy-observability.md`](decoy-observability.md)). Still not present: an out-of-band collector, a real shared store driver (such as Redis or PostgreSQL), or TCP/UDP decoy listeners from the binary. Those remain open items in the [roadmap](../ROADMAP.md#4--operate-decoy-independently).
