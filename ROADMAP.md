# Luregate open-source roadmap

**Proposed delivery order** · [Architecture and contracts](docs/architecture.md) · [Current capabilities](README.md) · [Security coverage map](docs/coverage-map.md)

These milestones describe future work. Each exit test should become a reproducible repository test or release check. Estimates assume one experienced full-time maintainer and exclude external audits and ongoing integration maintenance.

| Milestone | Estimate | Exit test |
| --- | --- | --- |
| 0 · Reliable results | 1–2 weeks | Missing or invalid results never count as successful checks |
| 1 · First minute | 2–3 weeks | Installed CLI completes a useful offline check in under 60 seconds on reference repositories |
| 2 · Adapter contracts | 3–4 weeks | A new built-in check requires no orchestration changes |
| 3 · Portable CI | 2–3 weeks | GitHub, GitLab and Bitbucket produce equivalent findings and verdicts on the same fixtures |
| 4 · Runtime operations | 4–6 weeks | Single-host and shared-state deployments pass isolation, concurrency and recovery tests |
| 5 · Release verification | 3–4 weeks | A deployment can show both pre-release results and verified runtime coverage |
| 6 · Community extensions | After contract stabilization | An independent adapter passes a published compatibility suite |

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
- [ ] Add reversible staged-file hooks and shared guidance for AGENTS.md, CLAUDE.md and Cursor.
- [ ] Publish onboarding timings with fixture sizes, hardware and cache conditions.

## 2 · Stabilize contracts

- [ ] Introduce the built-in registry and migrate native checks and the six existing scanner integrations incrementally.
- [ ] Separate subprocess execution from parsing. Test scanner versions against saved, sanitized outputs.
- [ ] Split reporting from notification delivery. Support importing external reports.
- [ ] Publish versioned configuration, report and event schemas with compatibility tests for 0.1.0.
- [ ] Run offline tests with outbound traffic denied. Verify protected environments cannot be enabled by untrusted project settings.

## 3 · Ship portable CI

- [ ] Publish signed core, full and Decoy OCI images with SBOMs and immutable references.
- [ ] Ship reusable GitHub Actions, GitLab CI and Bitbucket examples.
- [ ] Validate SARIF upload, GitLab security ingestion and DefectDojo reimport with stable fingerprints.
- [ ] Document scanner updates, database age, redistribution rights and disconnected operation.

## 4 · Operate Decoy independently

- [ ] Keep synthetic scenarios separate from state, expiry, delivery and the kill-switch.
- [ ] Test expiry with an injected clock. Exercise concurrent state transitions and recovery after storage failure.
- [ ] Default to one memory-backed replica. Validate shared storage before allowing scale-out.
- [ ] Add Caddy, systemd, Kubernetes and Helm kits with deployment and removal tests.
- [ ] Verify notification retries, test-channel isolation and failure visibility. Add opt-in metrics, OpenTelemetry and Syslog.
- [ ] Exercise proxy and Decoy outages while checking application availability.

## 5 · Verify each release

- [ ] Bind Gate evidence to the release and policy digest through a trusted artifact.
- [ ] Compare deployed release and required scenarios with the manifest.
- [ ] Verify test notification receipt independently of event creation.
- [ ] Publish timestamped coverage per domain. Test stale releases, missing scenarios and unavailable notification destinations.
- [ ] Document human review from a qualified event to a regression test.

## 6 · Open the extension ecosystem

- [ ] Publish an adapter guide, compatibility matrix, governance rules and security reporting process.
- [ ] Define official, verified, community and experimental support levels.
- [ ] Pilot a versioned external adapter protocol before committing to a public SDK.
- [ ] Offer an optional local MCP server and Edge routing kits. Require separate runtime compatibility tests for native Edge support.

## Contribution expectations

Each integration should include a small fixture, expected success and failure results, required permissions, network behavior, supported versions and removal instructions. Keep default Core and Decoy runtime dependencies minimal. Isolate optional SDKs and storage drivers. Never require a hosted Luregate account for local checks or runtime operation.
