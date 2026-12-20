# Luregate open-source roadmap

**Proposed delivery order** · [Architecture and contracts](docs/architecture.md) · [Current capabilities](README.md) · [Security coverage map](docs/coverage-map.md)

## Next priority: prove Gate on real projects

Focus on independent developers and small teams shipping web apps, starting with Next.js and Supabase. A developer working alone or with a coding agent should be able to identify a problem, fix it and explain what the second run verified.

The [onboarding benchmark](docs/onboarding-benchmark.md) covers five small fixtures with an installed CLI. All 35 runs exercised the native secrets scan. That measures startup and execution on sample projects. We still need evidence about setup effort, accuracy and repeat use on real applications.

### Make the evidence clear

- [x] Label static SQL analysis, live database tests and HTTP status checks separately in terminal, Markdown, JSON and SARIF reports. Include a regression test that prevents a static result from claiming a live read.
- [x] Show which checks ran, which were skipped and which need configuration. Test the default Supabase setup with no declared tables so a secrets-only pass cannot imply verified access control.
- [x] Publish a [worked invoice example](docs/invoice-evidence.md) that runs generated database assertions locally and compares them with static findings. Cover unintended access, denial of legitimate reads and the corrected policy.
- [x] Offer an optional [local web UI](README.md#open-the-local-web-ui) for reviewing offline findings, copying fix prompts, inspecting coverage and rerunning Gate after a change.

### Validate on real repositories without external participants

Validate Gate end-to-end using public open-source repositories, cold-start coding agents and a clean VM with real tools—without depending on recruiting external developers. The [observer guide](docs/field-pilot.md), [session sheet](docs/field-pilot-session.md) and [local summary script](scripts/field-pilot-summary.mjs) remain available as an optional protocol if external human trials are ever conducted. Only synthetic tests have been run so far; real-repository evidence remains pending.

- [ ] Run Gate on at least five real public repositories (covering Next.js with Supabase, FastAPI with PostgreSQL, Go, infrastructure-only and mixed workspaces) in a clean VM. Record setup steps, cold and warm timings, errors and time to the first correctly interpreted result.
- [ ] Triage findings from those real repositories. Record confirmed issues, false positives, inconclusive results and skipped checks, and measure missed findings separately on labeled or upstream-advisory cases.
- [ ] Run cold-start coding-agent trials (fresh sessions given only the target repository and `README.md`, with no coaching) to complete discovery, setup, check, fix and recheck. Recheck both legitimate and forbidden access after each fix, recording commands, retries and elapsed time.
- [ ] Exercise real external tooling on a clean VM with internet access: pinned scanner binaries (including Betterleaks git history and built-in rules, Trivy DB updates), real proxy binaries (`nginx`, `traefik`, `caddy`), container network partitions, deployment kits and native Edge checks.
- [ ] Publish sanitized results with pinned repository commits, environment details, failures and limits. Use the results to prioritize the next fixes, clearly labeling evidence as self-run VM/agent validation rather than external user adoption.

### Delivery sequence

Complete the evidence and real-repository validation alongside milestones 0 and 1 before broadening integrations. Keep existing Decoy deployments supported. Defer catalog growth while validating the reliability of a small representative set. The milestone numbers below remain stable for existing links.

| Milestone | Exit test |
| --- | --- |
| 0 · Reliable results | Missing or invalid results never count as successful checks |
| 1 · First minute | Installed CLI completes a useful offline check in under 60 seconds on reference repositories |
| 1b · Real-repo validation | Publish sanitized results from real public repositories, cold-start agent runs and VM tooling checks |
| 2 · Adapter contracts | A new built-in check requires no orchestration changes |
| 3 · Portable CI | GitHub, GitLab and Bitbucket produce equivalent findings and verdicts on the same fixtures |
| 4 · Runtime operations | Single-host and shared-state deployments pass isolation, concurrency and recovery tests |
| 5 · Release verification | Every release shows Gate results and, when Decoy is enabled, verified runtime coverage |
| 6 · Community extensions | An independent adapter passes a published compatibility suite |

## Agent compatibility across milestones

Coding agents (including vibe coding workflows) should be able to complete 100% of documented local development workflows through the CLI without a TTY, a hosted account or an MCP server. Track coverage by workflow and reference fixture. Count a workflow as supported only when its end-to-end test passes.

- [x] **Milestone 1** — Publish a short [agent guide](docs/agent-guide.md) and test discovery, initialization, configuration validation, offline checks, fixing a sample finding, rechecking and clean removal from a fresh checkout. Preserve user edits and require explicit opt-in for writes.
- [x] **Milestone 2** — Document [stable exit codes and versioned, redacted JSON](docs/agent-json.md) for each step. Include compact diagnostics with file locations and remediation guidance where applicable. Test that agents can distinguish a clean run, findings, skipped checks and execution failures without parsing prose.
- [ ] **Milestone 5** — Gate releases on the full workflow matrix with stdin closed. Publish coverage and track elapsed time and output size to keep agent feedback fast and concise. Add a test for each new local workflow.
  - The [agent matrix](docs/agent-matrix.md) checks 27 local JSON workflows with stdin closed, including stale scanner data, SARIF/GitLab export parity and release attestation and verification. It rejects invalid baselines and failed samples before comparing budgets. The CI and OCI release workflows check p95 latency and output size, write GitHub job summaries and require the matrix before image publication. Live CI validation and a pinned runner baseline remain pending.

## Practical benchmarks

- [x] **Milestone 1** — Extend the [offline onboarding benchmark](docs/practical-benchmark.md) to measure repeat checks and staged-file hook latency across repository sizes. Report cold and warm runs separately and verify the expected verdict before counting a run as successful.
- [ ] **Milestone 2** — Compare the same fix-and-recheck tasks with Luregate and with the same scanners run directly using reproducible scripted runs and fresh coding-agent sessions (external human developer trials are optional). Measure completion rate, time to a verified fix, commands, retries and interventions, recording agent model, prompt and token use.
  - The [comparison harness](scripts/benchmark-comparison.mjs) separates time spent on attempts from time to a verified fix and checks the task mix before reporting differences. The [protocol](docs/comparison-benchmark.md) still needs cold-start agent trials and live runs against installed scanners.
- [x] **Milestone 2** — Use [labeled clean and seeded fixtures](docs/accuracy.md) to publish false positives, missed findings and duplicate reports per native check. Report incomplete runs separately.
- [ ] **Milestone 5** — Publish scripts, sanitized raw results, environment, versions, sample counts, median and p95 timings. Compare releases against a pinned baseline and flag regressions against published budgets.
  - [`scripts/benchmark-agent-matrix.mjs`](scripts/benchmark-agent-matrix.mjs) provides sanitized JSON results, environment/version metadata, median/p95 stats and baseline/budget comparison; published CI baselines remain pending.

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
  - SARIF 2.1.0 now emits deterministic `partialFingerprints` (`luregate/v1`) with normalized artifact URIs and secret redaction; [`packages/core/src/ci-ingestion.ts`](packages/core/src/ci-ingestion.ts) adds a fail-closed GitLab Security/SAST formatter and pure ingestion/reimport validators (see [`docs/ci-ingestion.md`](docs/ci-ingestion.md)), and `gitlabSastReporter` is now registered in [`packages/core/src/reporter.ts`](packages/core/src/reporter.ts) (`gitlab-sast`). `check --gitlab-sast-out` and the [GitLab kit](kits/gitlab-ci/README.md) export SAST alongside SARIF and Markdown in one run. Live GitHub, GitLab and DefectDojo ingestion remains unverified.
- [x] Document scanner updates, database age, redistribution rights and disconnected operation.
  - Callers can enforce [scanner data freshness](docs/scanner-db-age.md) with Core’s `scannerDbAge` option or [`check --scanner-db-age`](docs/scanner-operations.md#require-fresh-scanner-data-at-check-time). Missing, invalid or stale metadata blocks the affected scanner before launch. Offline and staged checks skip external scanners and their metadata. CLI tests use a local Trivy stand-in.

## 4 · Operate Decoy independently

Decoy is optional. Gate must remain usable without a running service or a hosted account.

- [ ] For representative staging scenarios, document expected alerts and benign activity. Measure duplicate suppression, missed alerts and false alarms before adding scenarios.
  - Expected alerts, benign activity, local-synthetic measurement protocol and known exposure/rate-limit gaps are documented in [`docs/decoy-staging-scenarios.md`](docs/decoy-staging-scenarios.md). The [local benchmark](scripts/benchmark-decoy-accuracy.mjs) passed five synthetic archived-export cases, with all 15 expected duplicates suppressed and no missed or false alerts. Real staging measurements remain pending.

- [x] Keep synthetic scenarios separate from state, expiry, delivery and the kill-switch.
- [x] Test expiry with an injected clock. Exercise concurrent state transitions and recovery after storage failure.
  - Extracted [`store.ts`](packages/decoy/src/store.ts), [`delivery.ts`](packages/decoy/src/delivery.ts) and [`scenarios/archived-export.ts`](packages/decoy/src/scenarios/archived-export.ts) from `DecoyEngine` with atomic `claimDedupIfAbsent` deduplication and deterministic tests in [`reliability.test.ts`](packages/decoy/src/reliability.test.ts). Default storage remains single-replica in memory until shared storage is validated.
- [ ] Default to one memory-backed replica. Validate shared storage before allowing scale-out.
  - [`validateDecoyScaleConfig()`](packages/decoy/src/store.ts) fails closed when `replicas > 1` without explicit `shared: true` storage, and [`packages/decoy/src/store-contract.test.ts`](packages/decoy/src/store-contract.test.ts) validates a reusable multi-instance contract suite (`getConfigSummary()` now redacts secrets/URLs/OTLP headers). The [startup guard](docs/decoy-scaling.md) checks the engine, HTTP server and CLI before listening. The CLI defaults to one replica and rejects scale-out. A real shared storage driver and multi-host validation remain pending.
- [ ] Add Caddy, systemd, Kubernetes and Helm kits with deployment and removal tests.
  - Added [`kits/caddy/`](kits/caddy/), [`kits/systemd/`](kits/systemd/), [`kits/kubernetes/`](kits/kubernetes/) and [`kits/helm/luregate-decoy/`](kits/helm/luregate-decoy/) with structural security-parity tests in [`kits/deploy-kits.test.mjs`](kits/deploy-kits.test.mjs) and `systemd-analyze verify` passing. Caddy, Kubernetes and Helm include private metrics rules and route regression tests. Live `caddy`, `kubectl`, and `helm` validation and cluster/host deploy-and-remove runs remain pending.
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
  - Timestamped 6-domain coverage and unit tests for stale releases, missing scenarios, version mismatches and unavailable/unverified notification destinations live in [`packages/core/src/release-evidence.test.ts`](packages/core/src/release-evidence.test.ts). CI publication remains pending.
- [x] Document human review from a qualified event to a regression test.
  - See [`docs/event-to-regression.md`](docs/event-to-regression.md) (six-step review flow, evidence taxonomy, verified test snippets, and PR/post-mortem checklists).

## 6 · Open the extension ecosystem

- [x] Publish an adapter guide, compatibility matrix, governance rules and security reporting process.
  - See [`docs/adapter-guide.md`](docs/adapter-guide.md), [`docs/governance.md`](docs/governance.md) and [`SECURITY.md`](SECURITY.md). Proposed security response timelines in `governance.md` are labeled as proposed until adopted in `SECURITY.md`.
- [x] Define official, verified, community and experimental support levels.
  - See [`docs/support-levels.md`](docs/support-levels.md).
- [ ] Pilot a versioned external adapter protocol before committing to a public SDK.
  - The experimental `0.1.0` pilot lives in [`schemas/luregate.adapter-protocol.0.1.0.schema.json`](schemas/luregate.adapter-protocol.0.1.0.schema.json), [`packages/core/src/adapter-protocol.ts`](packages/core/src/adapter-protocol.ts) (fail-closed validators, `offline: true` guard, `EXT-<ID>-` anti-spoofing, JSON-lines framing, `executeAdapterCompatibilitySuite`) and [`docs/adapter-protocol.md`](docs/adapter-protocol.md). Process runner, sandbox execution and external pilot feedback remain pending.
- [x] Offer an optional [local MCP server](docs/local-mcp.md) and [Edge routing kits](docs/edge-routing.md).
  - `luregate mcp --root <dir>` exposes four offline, read-only tools over stdio. The [SDK client test](scripts/smoke-mcp-client.mjs) passed with Node SDK 1.29.0. The CLI suite also passed in the isolated Linux network namespace. Editor integration remains unverified.
- [ ] Run separate compatibility tests before claiming native Edge support. The [Edge kits](kits/edge/) currently have Web Fetch tests under Node.js only.

## Contribution expectations

Each integration should include a small fixture, expected success and failure results, required permissions, network behavior, supported versions and removal instructions. Keep default Core and Decoy runtime dependencies minimal. Isolate optional SDKs and storage drivers. Never require a hosted Luregate account for local checks or runtime operation.
