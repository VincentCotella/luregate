# Luregate open-source roadmap

**[Current capabilities](README.md#what-gate-can-tell-you)** · [Architecture and contracts](docs/architecture.md) · [Coverage ideas](docs/coverage-map.md)

## Product focus

**Who gained or lost access to which data in this pull request?**

Start with small teams building Next.js and Supabase apps. A developer should be able to review one access rule, run it against a disposable local copy of the app and see exactly which users gained or lost access. A coding agent should be able to reproduce the failure and verify the fix without changing the rule.

**First demonstration.** Alice and Bob each have a private invoice. A change to the app's invoice list leaves PostgreSQL row-level security (RLS) intact. Both versions of the API return HTTP 200. Only the new version includes Alice's invoice in Bob's list.

| Check using synthetic data | Base | Pull request | Expected |
| --- | --- | --- | --- |
| Bob reads Alice's invoice directly through his database role | 0 rows | 0 rows | 0 rows |
| Bob lists invoices through the app | Bob's only | Alice's and Bob's | Bob's only |
| Alice lists invoices through the app | Alice's only | Alice's only | Alice's only |

Gate should flag the API regression, show that the database check still passed, and reject a fix that empties both lists. The report should identify the failing observation and give a local replay command. It should leave the cause open until verified.

**Today** the [invoice comparison](docs/access-comparison.md) runs each side on a fresh PostgreSQL cluster and loopback server. Try `luregate compare --demo invoices`. Git mode reads a predefined scenario selector from each local commit. It does not run arbitrary PR code. General project checks still inspect migration SQL and HTTP status codes.

## How we will compare with existing tools

| Open-source project | Existing capability to benchmark |
| --- | --- |
| [pgrls](https://github.com/pgrls/pgrls) | Analyze RLS policies and classify changes between migrations |
| [rlsautotest](https://github.com/unitautogen/rlsautotest) | Generate seed data and pgTAP tests for reads and writes across identities |
| [TenantCheck](https://github.com/AvivShpak/tenantcheck) | Run an explicit access matrix against HTTP APIs and check outcomes across tenants |

The [pinned tool revisions](docs/read-baselines.md) document the starting point for the comparison. Offline synthetic normalization helpers live in [`scripts/read-baseline-adapters.mjs`](scripts/read-baseline-adapters.mjs). No comparative trials against installed third-party tools have run yet.

Our hypothesis is that **one reviewed rule shared by database tests, API tests and PR review** saves developers time and catches discrepancies they would otherwise need to reconcile by hand. Test this against the tools above, including a combined workflow. Reuse existing runners when they meet the requirements. Publish ties and losses alongside wins.

## Delivery sequence

The following work is proposed. Start with one private resource and complete the read, review and recheck loop before adding writes or more stacks.

### A · Verify the same read through PostgreSQL and the app

- [x] Preview a rule from local schema and route information. Ask the developer to confirm the resource, owner, test identities, allowed rows and protected fields. Save it in version control only on request. Existing policies and current responses cannot define the expected result by themselves.
  - [Local discovery and review](docs/access-rule.md#review-a-local-rule) support simple public tables (up to 1024 migrations) and static Next.js GET routes including unambiguous `(group)` segments. A [closed-stdin CLI test](packages/cli/src/rule.test.ts) checks preview, explicit confirmation and refusal to overwrite. Dynamic routes, `pages/api`, custom routers (e.g. Hono) and live project execution remain open.
- [x] Extend the invoice example with a local app route. Use the same synthetic records and verified identities in both layers. Check Alice, Bob and a signed-out visitor. Assert exact record IDs and forbidden fields as well as HTTP status. Keep raw payloads and credentials out of reports.
- [x] Exercise the example above, a database-only regression, a missing owner row, an unexpected field and a correct revision. A missing seed, invalid session, unreadable response or skipped required layer must yield incomplete evidence. Never accept an empty result as proof of isolation without a successful owner read.
- [x] Provide one local command (`luregate verify --demo invoices --json`) with a non-interactive JSON mode. Preserve `check --offline` and distinguish static analysis, observed database results and observed API results.
  - The [CLI tests](packages/cli/src/verify.test.ts) passed all six scenarios with PostgreSQL 18.7 and the loopback API. This command requires a trusted checkout containing the demo files.

### B · Review changes and verify the fix

- [ ] Replay the same rules and fixtures on isolated copies of the base and proposed revisions. Compare each against the approved expectations as well as against each other. Flag existing violations even when the diff is empty. Report missing revisions, removed tests and incompatible evidence as incomplete.
  - [Invoice snapshot checks](packages/cli/src/invoice-snapshots.ts) cover the bundled scenarios only. Running independently isolated application revisions remains open.
  - [Local observation comparison](docs/local-observations.md) checks two imported sets against one reviewed rule, with `--markdown` summaries and `--head-rule` separation (evaluating against the base rule only and downgrading passing observations to `incomplete` when a rule changes). [`packages/cli/src/rule-git-compare.ts`](packages/cli/src/rule-git-compare.ts) reads approved rules and observation bundles directly from two local Git commits without checkout or PR code execution (not yet wired into `bin.ts`). The CLI and local UI label imported observations separately. Their origin and fixture identity remain unverified.
- [ ] Show who gained or lost access, to which resource and through which layer, in a GitHub Actions summary, CLI, JSON and local UI. Separate proposed rule changes for explicit review. Editing a rule in the same PR must never silently approve a new permission.
  - CLI, JSON, structured 7-column Markdown tables (with a dedicated *Proposed rule change — explicit review required* section), local **Access diff** (with rule-change banners, optional `ruleChange` metadata validation, unchanged-violation badges, and incomplete-delta warnings), and a [GitHub summary kit](kits/access-review/README.md) cover the invoice demo and imported rule comparisons. Live Actions ingestion and reviews on real projects remain unverified.
- [x] Give a fresh coding agent the redacted failure and a replay command. Confirm it can restore owner access and prevent cross-user reads with the original tests intact. Reject a blanket denial, a weakened assertion and a reduced test set. Keep the existing read-only MCP interface optional.
  - One [synthetic repair trial](docs/invoice-repair.md#one-local-repair-trial) restored owner access with unchanged fixtures. The [exercise tests](scripts/prepare-invoice-repair.test.mjs) cover blanket denial, edited assertions, deleted tests and changed rules.

### C · Verify tenant boundaries and writes

- [x] Model two organizations with members and administrators. Test same-organization sharing, cross-organization isolation, membership removal and role changes. Check that administrators retain their intended scope.
- [x] Add create, update and delete tests only on explicitly disposable local environments with synthetic records, isolated dependencies and outbound traffic blocked. Refuse external targets and reset state between cases.
- [x] Verify stored state after each action. Catch a rejected request that still changed data, an allowed update that did nothing and a member granting themselves administrator rights. Pair every forbidden action with an allowed control.

The [standalone tenant exercises](examples/demo-tenants/README.md) passed 16 read checks and nine write cases with PostgreSQL 18.7, plus 10 paired loopback HTTP write-boundary checks across `correct`, `reject-still-mutates`, `allow-noop-update` and `self-promote-admin` variants in [`examples/demo-tenants/write-http.mjs`](examples/demo-tenants/write-http.mjs) (refusing non-loopback targets). All four database write-policy variants passed in a Linux network namespace and in the [diskless VM](docs/invoice-vm-smoke.md), and all seven loopback HTTP write-boundary tests passed on the host and in the diskless VM (`--include-tenant-writes --include-tenant-http`) with no network adapter. Live projects and external deployments remain unverified.

### Validate on real repositories without external participants

**Milestone 1b** starts with A. Run the read comparison after B and extend it to writes after C. No recruitment or follow-up sessions are required.

- [ ] Pin five public applications that can run locally, starting with Next.js and Supabase. Include personal ownership and team membership. Use disposable VM copies, synthetic data and controlled regressions only. Record setup failures and exclusions. Never test public deployments.
  - [Five candidate revisions](docs/access-candidates.md) are pinned. Their local prerequisites and layout differences are documented. The [isolated VM smoke check](docs/invoice-vm-smoke.md) passed for synthetic invoices and tenant writes. Third-party app setup and live read trials remain unverified.
- [ ] Target a first verified access result in under five minutes on at least four of five apps. Start at the checkout with documented prerequisites installed. Include installation, rule review, fixture setup and execution. Report prerequisite setup separately. A secrets scan or static verdict alone does not count.
- [ ] Compare pinned tools on equivalent supported tasks, including a combined database and API workflow. Use the [offline trial aggregator](docs/access-trials.md) to track time spent defining expectations and fixtures, missed seeded regressions, false alarms on clean revisions, incomplete checks, commands, retries and time to a verified fix. Mark unsupported cases separately. Use the same independent expected outcomes for every run.
- [ ] Run scripted trials and fresh agent sessions with only the target checkout and README. Publish sanitized results with commits, versions, environment, prompts, model, sample counts, timings and failures. Keep the [human pilot](docs/field-pilot.md) optional. Self-run results measure feasibility, not adoption.
- [ ] **Before expanding scope**, detect every seeded access regression in the agreed comparison set, pass all clean controls and meet the setup target. Demonstrate a reproducible case missed by the combined baseline or a shorter median time to a verified fix at equivalent coverage. Otherwise simplify setup or integrate existing tools and repeat the comparison.

## Maintenance and deferred work

Keep secrets checks, existing scanner integrations, CI exports, hooks and release safeguards working. Prioritize fixes that preserve trustworthy results. Defer new scanner integrations, broader stack support, distribution work and the public adapter SDK until the comparison above demonstrates value.

**Decoy development is frozen.** Retain existing code, documentation and tests for compatibility and security fixes. Pause new scenarios, storage drivers, deployment kits, live infrastructure trials and Decoy release integration. Gate must work without Decoy or a hosted account.

## Delivery record and backlog

The numbered milestones below preserve earlier work and documentation links. Unchecked items are deferred unless explicitly scheduled in the [delivery sequence](#delivery-sequence). The [onboarding benchmark](docs/onboarding-benchmark.md) measures five fixtures and cannot establish the real-app setup target.

### Make the evidence clear

- [x] Label static SQL analysis, live database tests and HTTP status checks separately in terminal, Markdown, JSON and SARIF reports. Include a regression test that prevents a static result from claiming a live read.
- [x] Show which checks ran, which were skipped and which need configuration. Test the default Supabase setup with no declared tables so a secrets-only pass cannot imply verified access control.
- [x] Publish a [worked invoice example](docs/invoice-evidence.md) that runs generated database assertions locally and compares them with static findings. Cover unintended access, denial of legitimate reads and the corrected policy.
- [x] Offer an optional [local web UI](README.md#open-the-local-web-ui) for reviewing offline findings, copying fix prompts, inspecting coverage and rerunning Gate after a change.

## Agent compatibility across milestones

Coding agents (including vibe coding workflows) should be able to complete 100% of documented local development workflows through the CLI without a TTY, a hosted account or an MCP server. Track coverage by workflow and reference fixture. Count a workflow as supported only when its end-to-end test passes.

- [x] **Milestone 1** — Publish a short [agent guide](docs/agent-guide.md) and test discovery, initialization, configuration validation, offline checks, fixing a sample finding, rechecking and clean removal from a fresh checkout. Preserve user edits and require explicit opt-in for writes.
- [x] **Milestone 2** — Document [stable exit codes and versioned, redacted JSON](docs/agent-json.md) for each step. Include compact diagnostics with file locations and remediation guidance where applicable. Test that agents can distinguish a clean run, findings, skipped checks and execution failures without parsing prose.
- [ ] **Milestone 5** — Gate releases on the full workflow matrix with stdin closed. Publish coverage and track elapsed time and output size to keep agent feedback fast and concise. Add a test for each new local workflow.
  - The [agent matrix](docs/agent-matrix.md) checks 43 local JSON workflows with stdin closed (including `rule compare`, invalid `compare` argument guards, rule preview, review and opt-in saving, stale scanner data, SARIF/GitLab export parity and release attestation and verification). It rejects invalid baselines and failed samples before comparing budgets. The CI and OCI release workflows check p95 latency and output size, write GitHub job summaries and require the matrix before image publication. The original 36 workflows passed in [GitHub CI](https://github.com/VincentCotella/luregate/actions/runs/50784822070); all 43 passed locally (1 sample). Refreshing the [Ubuntu 26.04 baseline](docs/agent-matrix-baseline.json) for all 43 workflows and a release-runner baseline remain pending.

## Practical benchmarks

- [x] **Milestone 1** — Extend the [offline onboarding benchmark](docs/practical-benchmark.md) to measure repeat checks and staged-file hook latency across repository sizes. Report cold and warm runs separately and verify the expected verdict before counting a run as successful.
- [ ] **Milestone 2** — Compare the same fix-and-recheck tasks with Luregate and with the same scanners run directly using reproducible scripted runs and fresh coding-agent sessions (external human developer trials are optional). Measure completion rate, time to a verified fix, commands, retries and interventions, recording agent model, prompt and token use.
  - The [comparison harness](scripts/benchmark-comparison.mjs) separates time spent on attempts from time to a verified fix and checks the task mix before reporting differences. [`scripts/run-comparison-benchmark.mjs`](scripts/run-comparison-benchmark.mjs) exercises synthetic fix-and-recheck tasks locally against the real offline CLI and a labeled synthetic baseline (`externalScannersExecuted: false`). The [protocol](docs/comparison-benchmark.md) still needs cold-start agent trials and live runs against installed scanners.
- [x] **Milestone 2** — Use [labeled clean and seeded fixtures](docs/accuracy.md) to publish false positives, missed findings and duplicate reports per native check. Report incomplete runs separately.
- [ ] **Milestone 5** — Publish scripts, sanitized raw results, environment, versions, sample counts, median and p95 timings. Compare releases against a pinned baseline and flag regressions against published budgets.
  - [`scripts/benchmark-agent-matrix.mjs`](scripts/benchmark-agent-matrix.mjs) provides sanitized JSON results, environment/version metadata, median/p95 stats and baseline/budget comparison. The published CI summary contains aggregates. Raw release samples remain pending.

## 0 · Make results trustworthy

- [x] Distinguish skipped tools from successful executions. Cover timeouts, malformed reports and empty plans.
- [x] Generate all requested formats from one execution. Remove duplicate GitLab runs.
- [x] Pin CLI distribution and workflow dependencies. Reduce permissions and surface unavailable comparison commits in GitHub CI.
- [x] Generate installed workflows and distributed kits from the same templates.
- [x] Remove demo ownership assumptions from real project initialization.
- [x] Align Nginx and Traefik header handling. Test private control routes and log redaction.

## 1 · Make adoption measurable

- [x] Add local capability detection with per-root evidence, confidence and explicit overrides.
- [x] Publish fixtures for Next.js with Supabase, FastAPI with PostgreSQL, Go, infrastructure-only repositories and mixed workspaces.
- [x] Validate configuration locally. Explain effective profiles and preview migrations.
- [x] Test repeated initialization and clean removal against existing editor rules and workflows.
- [x] Add reversible staged-file hooks and shared guidance for AGENTS.md, CLAUDE.md and Cursor.
- [x] Publish [onboarding timings](docs/onboarding-benchmark.md) with fixture sizes, hardware and cache conditions.

## 2 · Stabilize contracts

- [x] Introduce the [internal registry](docs/architecture.md#implemented-state-native-check-registry) and migrate the three native checks.
- [x] Migrate the six existing integrations into the [external scanner registry](docs/architecture.md#implemented-state-external-scanner-registry). Verify configured order and failure handling with synthetic reports and injected runners.
- [x] Separate subprocess execution from [report parsing](docs/scanner-reports.md) and test all six tools with synthetic fixtures.
- [x] Test specific scanner versions against [14 sanitized captures from six pinned releases](docs/scanner-reports.md#provenance-and-verified-scanner-versions). The Betterleaks adapter selects CLI arguments and report format by probed version; `v2.0.3` is verified on isolated local files while git history, built-in rule detections and real partial scans remain unverified.
- [x] Split reporting from notification delivery. Support importing external reports.
  - Pure `ReporterAdapter` registry lives in [`packages/core/src/reporter.ts`](packages/core/src/reporter.ts); offline importing (`importExternalReport` / `importExternalReports` and `luregate import`) lives in [`packages/core/src/import-report.ts`](packages/core/src/import-report.ts) and [`packages/cli/src/import.ts`](packages/cli/src/import.ts) with zero network or notification delivery. `luregate import --json` emits pure `CheckReport` 0.1.0 JSON rather than Agent JSON Contract 1.0 headers, and empty imported `nuclei` files fail closed as `incomplete`.
- [x] Publish [versioned configuration, report and event schemas](docs/json-schemas.md) with compatibility tests for 0.1.0.
- [x] Run offline tests with outbound traffic denied. Verify that project settings cannot enable protected checks when the caller enforces `luregate check --offline` or Core `offline: true`.
  - The [Linux isolation check](docs/offline-isolation.md) verifies both the application guard and OS network isolation. Runs without the flag still require a trusted environment.

## 3 · Ship portable CI

- [ ] Publish signed core, full and Decoy OCI images with SBOMs and immutable references.
  - Multi-variant Dockerfiles and fail-closed tests live in [`kits/oci/`](kits/oci/), with release workflow [`.github/workflows/luregate-release-images.yml`](.github/workflows/luregate-release-images.yml) (external actions pinned to verified commit SHAs) and [`docs/oci-images.md`](docs/oci-images.md). Live image builds, SBOM generation (`syft`), Cosign keyless signing and registry pushes remain pending.
- [x] Ship reusable GitHub Actions, GitLab CI and Bitbucket examples.
  - Added [`kits/bitbucket-pipelines/`](kits/bitbucket-pipelines/) matching the pinned Node.js digest, `@luregate/cli` `0.1.0` verification, and single-execution SARIF/Markdown export contract. All four distributed CI kits are now generated and drift-checked by `scripts/generate-workflows.mjs` (`npm run check:workflows`). Bitbucket Cloud execution has only been validated statically/structurally.
- [ ] Validate SARIF upload, GitLab security ingestion and DefectDojo reimport with stable fingerprints.
  - SARIF 2.1.0 now emits deterministic `partialFingerprints` (`luregate/v1`) with normalized artifact URIs and secret redaction; [`packages/core/src/ci-ingestion.ts`](packages/core/src/ci-ingestion.ts) adds a fail-closed GitLab Security/SAST formatter and pure ingestion/reimport validators (see [`docs/ci-ingestion.md`](docs/ci-ingestion.md)), and `gitlabSastReporter` is now registered in [`packages/core/src/reporter.ts`](packages/core/src/reporter.ts) (`gitlab-sast`). `check --gitlab-sast-out` and the [GitLab kit](kits/gitlab-ci/README.md) export SAST alongside SARIF and Markdown in one run. [`scripts/verify-ci-exports.mjs`](scripts/verify-ci-exports.mjs) verifies single-execution multi-format parity, cross-run fingerprint stability, secret redaction and DefectDojo-style reimport deduplication offline. Live GitHub, GitLab and DefectDojo ingestion remains unverified.
- [x] Document scanner updates, database age, redistribution rights and disconnected operation.
  - Callers can enforce [scanner data freshness](docs/scanner-db-age.md) with Core’s `scannerDbAge` option or [`check --scanner-db-age`](docs/scanner-operations.md#require-fresh-scanner-data-at-check-time). Missing, invalid or stale metadata blocks the affected scanner before launch. Offline and staged checks skip external scanners and their metadata. CLI tests use a local Trivy stand-in.

## 4 · Operate Decoy independently

**Frozen.** Pending validation and implementation work is recorded here for reference.

- [ ] For representative staging scenarios, document expected alerts and benign activity. Measure duplicate suppression, missed alerts and false alarms before adding scenarios.
  - Expected alerts, benign activity, local-synthetic measurement protocol and known exposure/rate-limit gaps are documented in [`docs/decoy-staging-scenarios.md`](docs/decoy-staging-scenarios.md). The [local benchmark](scripts/benchmark-decoy-accuracy.mjs) passed five synthetic archived-export cases, with all 15 expected duplicates suppressed and no missed or false alerts. Real staging measurements remain pending.

- [x] Keep synthetic scenarios separate from state, expiry, delivery and the kill-switch.
- [x] Test expiry with an injected clock. Exercise concurrent state transitions and recovery after storage failure.
  - Extracted [`store.ts`](packages/decoy/src/store.ts), [`delivery.ts`](packages/decoy/src/delivery.ts) and [`scenarios/archived-export.ts`](packages/decoy/src/scenarios/archived-export.ts) from `DecoyEngine` with atomic `claimDedupIfAbsent` deduplication and deterministic tests in [`reliability.test.ts`](packages/decoy/src/reliability.test.ts). Default storage remains single-replica in memory until shared storage is validated.
- [ ] Default to one memory-backed replica. Validate shared storage before allowing scale-out.
  - [`validateDecoyScaleConfig()`](packages/decoy/src/store.ts) fails closed when `replicas > 1` without explicit `shared: true` storage, and [`packages/decoy/src/store-contract.test.ts`](packages/decoy/src/store-contract.test.ts) validates a reusable multi-instance contract suite (`getConfigSummary()` now redacts secrets/URLs/OTLP headers). The [startup guard](docs/decoy-scaling.md) checks the engine, HTTP server and CLI before listening. The CLI defaults to one replica and rejects scale-out. A real shared storage driver and multi-host validation remain pending.
- [ ] Add Caddy, systemd, Kubernetes and Helm kits with deployment and removal tests.
  - Added [`kits/caddy/`](kits/caddy/), [`kits/systemd/`](kits/systemd/), [`kits/kubernetes/`](kits/kubernetes/) and [`kits/helm/luregate-decoy/`](kits/helm/luregate-decoy/) with structural security-parity tests in [`kits/deploy-kits.test.mjs`](kits/deploy-kits.test.mjs) and `systemd-analyze verify` passing. [`scripts/validate-deploy-kits.mjs`](scripts/validate-deploy-kits.mjs) also validated rendered configs offline with real `caddy v2.11.7`, `helm v4.3.0` and `kubectl v1.37.2 / kustomize v5.8.1` binaries (10 passed, `kubectl.cluster_schema` explicitly skipped without a cluster). Live cluster/host deploy-and-remove runs remain pending.
- [x] Verify notification retries, test-channel isolation and failure visibility. Add opt-in metrics, OpenTelemetry and Syslog.
  - Added bounded injectable retry backoff, per-channel reliability counters and a redacted failure ring buffer in [`packages/decoy/src/delivery.ts`](packages/decoy/src/delivery.ts) and [`engine.ts`](packages/decoy/src/engine.ts), plus zero-dependency opt-in Prometheus/OpenMetrics (`/metrics`, private-only), OTLP/HTTP JSON and RFC 5424 Syslog exporters in [`packages/decoy/src/observability/`](packages/decoy/src/observability/) (see [`docs/decoy-observability.md`](docs/decoy-observability.md)). Validated with local unit/HTTP/UDP/TCP loopback tests; live external collectors remain untested.
- [x] Exercise proxy and Decoy outages while checking application availability.
  - [`kits/staging-docker/outage-resilience.test.mjs`](kits/staging-docker/outage-resilience.test.mjs) exercises kill-switch, Decoy crash, timeout, misrouted target and recovery behind a local reverse proxy while asserting continuous app availability (see [`docs/decoy-outages.md`](docs/decoy-outages.md)). `nginx-decoy.conf`, `traefik-decoy.yml` and `docker-compose.yml` are now hardened (`Cache-Control: no-store always`, `proxy_buffering off`, `proxy_next_upstream off`, explicit `403` denial including `/metrics` and `/decoy/metrics`, `inFlightReq: 20`, resource limits) and verified in `packages/decoy/src/proxy-security.test.ts`. Real proxy binaries, L3/L4 container network partitions and sustained load tests remain pending.

## 5 · Verify each release

- [ ] Bind Gate evidence to the release and policy digest through a trusted artifact.
  - [`packages/core/src/release-evidence.ts`](packages/core/src/release-evidence.ts), [`schemas/luregate.release-evidence.0.1.0.schema.json`](schemas/luregate.release-evidence.0.1.0.schema.json) (registered in `scripts/json-schemas.test.mjs`), CLI commands `luregate release attest` / `luregate release verify` ([`packages/cli/src/release.ts`](packages/cli/src/release.ts)) and [`docs/release-verification.md`](docs/release-verification.md) implement canonical policy/report digests, manifest `0.1.0`, fail-closed verification and optional local HMAC-SHA256 signing. Policy digests now include the secret scanner settings. Regenerate affected manifests after reviewing the updated digest. Trusted CI attestation and publication of release evidence remain pending.
- [ ] For deployments using Decoy, compare deployed release and required scenarios with the manifest.
  - Local fail-closed comparison (`deployedReleaseVersion`, `requiredScenarios`, verified operational channel) is implemented in `verifyReleaseEvidence()`; live CI/CD wiring remains pending.
- [x] Verify test notification receipt independently of event creation.
  - The [offline verifier](docs/test-receipt.md) correlates a self-test response with a generic JSON webhook captured by a separate receiver. Loopback tests cover raw payloads and timestamped envelopes. Only an envelope establishes a receiver timestamp. External destinations and operational delivery remain unverified.
- [ ] Publish timestamped coverage per domain. Test stale releases, missing scenarios and unavailable notification destinations.
  - Timestamped 6-domain coverage and unit tests for stale releases, missing scenarios, version mismatches and unavailable/unverified notification destinations live in [`packages/core/src/release-evidence.test.ts`](packages/core/src/release-evidence.test.ts). [`scripts/release-evidence-ci.mjs`](scripts/release-evidence-ci.mjs) renders timestamped 6-domain Markdown summaries and verifies manifests fail-closed offline (age, release parity, Decoy scenarios, notification reachability/receipts, optional digest pinning). Live CI publication remains pending.
- [x] Document human review from a qualified event to a regression test.
  - See [`docs/event-to-regression.md`](docs/event-to-regression.md) (six-step review flow, evidence taxonomy, verified test snippets, and PR/post-mortem checklists).

## 6 · Open the extension ecosystem

- [x] Publish an adapter guide, compatibility matrix, governance rules and security reporting process.
  - See [`docs/adapter-guide.md`](docs/adapter-guide.md), [`docs/governance.md`](docs/governance.md) and [`SECURITY.md`](SECURITY.md). Proposed security response timelines in `governance.md` are labeled as proposed until adopted in `SECURITY.md`.
- [x] Define official, verified, community and experimental support levels.
  - See [`docs/support-levels.md`](docs/support-levels.md).
- [ ] Pilot a versioned external adapter protocol before committing to a public SDK.
  - The experimental `0.1.0` pilot lives in [`schemas/luregate.adapter-protocol.0.1.0.schema.json`](schemas/luregate.adapter-protocol.0.1.0.schema.json), [`packages/core/src/adapter-protocol.ts`](packages/core/src/adapter-protocol.ts) (fail-closed validators, `offline: true` guard, `EXT-<ID>-` anti-spoofing, JSON-lines framing, `executeAdapterCompatibilitySuite`), [`packages/core/src/adapter-process-runner.ts`](packages/core/src/adapter-process-runner.ts) (`runAdapterProcess` with `shell: false`, explicit env allowlist, `offline: true`, SIGTERM→SIGKILL timeouts, stdout/stderr caps and redacted failure results) and [`docs/adapter-protocol.md`](docs/adapter-protocol.md). OS-level sandbox execution and external pilot feedback remain pending.
- [x] Offer an optional [local MCP server](docs/local-mcp.md) and [Edge routing kits](docs/edge-routing.md).
  - `luregate mcp --root <dir>` exposes four offline, read-only tools over stdio. The [SDK client test](scripts/smoke-mcp-client.mjs) passed with Node SDK 1.29.0. The CLI suite also passed in the isolated Linux network namespace. Editor integration remains unverified.
- [ ] Run separate compatibility tests before claiming native Edge support. The [Edge kits](kits/edge/) pass 81 Web Fetch and static portability tests under Node.js (zero `node:*`/`process.env`/`Buffer` usage, private `/metrics` denial, `no-store`, header stripping and kill-switch behavior). See the compatibility matrix in [`docs/edge-routing.md`](docs/edge-routing.md); hosted Cloudflare Workers, Vercel Edge Runtime and Deno Deploy runs remain unverified.

## Contribution expectations

Each integration should include a small fixture, expected success and failure results, required permissions, network behavior, supported versions and removal instructions. Keep default Core and Decoy runtime dependencies minimal. Isolate optional SDKs and storage drivers. Never require a hosted Luregate account for local checks or runtime operation.
