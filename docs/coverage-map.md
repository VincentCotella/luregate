# Security coverage map

**Design proposal** · [Architecture and contracts](architecture.md) · [Roadmap](../ROADMAP.md) · [Current capabilities](../README.md#4-modular-levels-enable-only-what-you-need)

This map lists what Luregate could cover across the layers of a modern stack. For each topic it decides between a native check and an integration with a mature open-source tool, so a team can plug Luregate in at the layer it needs without Luregate rebuilding existing scanners.

Everything below the "Starting point" section is proposed behavior. Treat license and default behavior notes as preliminary. Check the exact release, rules and data before enabling or distributing an integration. Entries marked *verify* were not confirmed at review time.

## Positioning

Luregate should own what generic scanners cannot see:

- **Authorization proven with real identities.** Anonymous, Alice, Bob, admin and tenant fixtures run against staging.
- **Data-layer isolation.** PostgreSQL and Supabase RLS, both in migrations and on the deployed API.
- **AI-assisted development mistakes.** Public environment variables, MCP configurations, agent instruction files, hallucinated dependencies and compiled bundles.
- **Gate and Decoy correlation.** Pre-release evidence and runtime lures correlate through release IDs. Keep test tokens and notification channels separate from operational events.

For everything else, Luregate imports results, normalizes them and gates on them. It should never become another CVE database or general-purpose SAST engine.

## Decision rule

Implement a check natively only when all four conditions hold.

1. It fits in a few hundred lines of TypeScript using only Node built-ins (`node:fs`, `node:dns`, `node:tls`, `node:crypto`, `fetch`).
2. It relies on context generic tools lack, such as declared identities, Supabase and Next.js conventions, agent artifacts or the Decoy.
3. It has a low false-positive rate and can produce an actionable `assistantPrompt`.
4. No mature, permissively licensed tool already does it well.

Otherwise, integrate an existing tool through a `CheckAdapter` or, preferably, through report import (see [Extension trust](architecture.md#extension-trust)).

## Starting point

At revision `b79b292`:

| Area | Current behavior | Gap observed |
| --- | --- | --- |
| [Native secrets](../packages/core/src/checks/secrets.ts) | 8 patterns, public framework variables, MCP files | `dist`, `build`, `.next` and `out` are skipped ([L5](../packages/core/src/checks/secrets.ts#L5)), so compiled bundles are never inspected. The [extension list](../packages/core/src/checks/secrets.ts#L21) misses `.html`, `.vue`, `.svelte`, `.tf`, `.sql`, `.sh`, `.ipynb`, JVM and .NET sources, and `Dockerfile`. There are no patterns for Google `AIza`, Slack, Hugging Face, Groq, OpenRouter, npm, PyPI or GCP service account JSON. The OpenAI pattern also matches Anthropic keys. |
| [RLS](../packages/core/src/checks/rls.ts) | Static migration analysis for `SELECT`, pgTAP generation | No write policies (`WITH CHECK`), `SECURITY DEFINER` functions, views without `security_invoker`, `storage.objects` policies or `user_metadata` references |
| [API authorization](../packages/core/src/checks/api-auth.ts) | Anonymous, Alice and Bob matrix | [`GET` and `HEAD` only](../packages/core/src/types.ts#L17). No function-level authorization, tenants or writes. |
| [Scanner adapters](../packages/core/src/checks/scanners.ts) | Gitleaks, Betterleaks, Trivy, Opengrep, Semgrep, Nuclei | Gitleaks and legacy Betterleaks use `--no-git`. Betterleaks 2.0.3 was verified on local files only. See [version coverage](scanner-reports.md#provenance-and-verified-scanner-versions). Opengrep and Semgrep omit `--config` by default. For Semgrep this falls back to registry rules fetched over the network with metrics enabled, which conflicts with zero telemetry. Opengrep has no default ruleset. |
| [Report](../packages/core/src/report.ts) | JSON, Markdown, SARIF 2.1.0 | [Coverage limits](../packages/core/src/report.ts#L4) only describe RLS and secrets. [`FindingCategory`](../packages/core/src/types.ts#L5) is narrow. There is no `low` severity, CWE, CVE, fingerprint or confidence. |
| [Decoy](../packages/decoy/src/engine.ts) | Archived export scenario behind `/decoy/`, hashed tokens, deduplication, kill-switch, opt-in Prometheus/OpenMetrics, OTLP/HTTP JSON and RFC 5424 Syslog exporters | The built-in catalog includes 64 scenarios across 8 engines in [`packages/decoy/src/catalog/`](../packages/decoy/src/catalog/schema.ts), but default proxy kits route only `/decoy/` (see [`decoy-staging-scenarios.md`](decoy-staging-scenarios.md) and [`decoy-observability.md`](decoy-observability.md)). There is no out-of-band collector or live external SIEM validation yet. |

Reliable reporting of scanner scope belongs to [milestone 0](../ROADMAP.md#0--make-results-trustworthy): a scanner run with an implicit remote ruleset or a partial scope should not count as a clean result.

## Cross-cutting foundations

These refine the contracts in [architecture.md](architecture.md#adapter-boundaries) rather than replacing them.

- **Report import first.** Gitleaks, Trivy, Opengrep, Checkov, KICS, zizmor, Kubescape, OSV-Scanner and hadolint can all emit SARIF. A generic SARIF importer covers them with no per-tool parser. Dedicated adapters remain for tools without usable SARIF, such as Nuclei JSONL and Prowler OCSF.
- **Network classes.** Refine `capabilities.network` from a boolean into `none`, `staging`, `internet` or `provider`. The `local` and `ci` profiles allow only `none` by default. Secret verification (`provider`) and perimeter checks (`internet`) are always explicit opt-ins.
- **Finding fields.** Add `layer`, `cwe`, `cve`, `kev`, `epss`, `fingerprint`, `confidence` and the source tool license. Stable fingerprints enable cross-tool deduplication and the baseline below.
- **Baseline with expiry.** `.luregate-baseline.json` records suppressions with a justification and an expiry date. CI flags changes to it the same way the current workflow flags `luregate.config.json`.
- **Third-party tool hardening.** Pin versions by checksum or image digest and disable telemetry and update checks (`SEMGREP_SEND_METRICS=off`, `nuclei -duc`, cached Trivy databases with `--skip-db-update`). Security tools are themselves supply-chain targets, as the 2025 `tj-actions/changed-files` compromise showed.

## 1 · Code and supply chain

| Topic | Native | Integrate (license) |
| --- | --- | --- |
| SAST | No engine. Ship an **Apache-2.0 Luregate rule pack** for Opengrep that targets AI-assisted code: `service_role` clients in `"use client"` files, Server Actions or route handlers without authentication, `jwt.decode` without verification, `fetch(req.query.url)`, webhook handlers without signature verification, `cors({ origin: "*", credentials: true })`, SQL string concatenation, `dangerouslySetInnerHTML` fed by model output. | **Opengrep** (LGPL-2.1, subprocess) with its own or `opengrep-rules` rulesets. CodeQL when GitHub Advanced Security is available. |
| Dependency vulnerabilities | **Prioritization layer** over imported results. Match against the CISA KEV catalog and FIRST EPSS scores, plus lightweight reachability: is the vulnerable package actually imported? Block on KEV, EPSS above a threshold, or critical and reachable. Warn on the rest. | **OSV-Scanner** (Apache-2.0), **Trivy** (Apache-2.0), **Grype** (Apache-2.0). Dependency-Track (Apache-2.0) for portfolio tracking. |
| Typosquatting and hallucinated packages | **Native and high value.** Parse lockfiles (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `Cargo.lock`). Offline checks: edit distance against an embedded popular-package list, homoglyphs, scope confusion. Opt-in registry lookups: a missing package is likely hallucinated; a very recent package with few downloads or an install script is suspicious. | **GuardDog** (Apache-2.0) for malicious-package heuristics. OSV `MAL-` advisories (OpenSSF malicious-packages data). |
| SBOM | Do not generate. Verify that an SBOM artifact exists and matches the lockfiles. | **Syft** (Apache-2.0) or Trivy CycloneDX output. **cosign** (Apache-2.0) for signing and attestations. |
| Dockerfiles | None. Trivy misconfiguration scanning already covers them. | Trivy. **hadolint is GPL-3.0**: subprocess only. Dockle (Apache-2.0) for built images. |
| CI pipelines | The five highest-signal offline rules: actions not pinned by SHA, `pull_request_target` checking out the head, `${{ github.event.* }}` interpolated in `run:`, missing or `write-all` permissions, `secrets: inherit`. Keep the existing control-integrity step. | **zizmor** (MIT), **actionlint** (MIT), **poutine** (Apache-2.0, also GitLab), **OpenSSF Scorecard** (Apache-2.0). Deduplicate native results when zizmor runs. |

## 2 · Secrets and non-human identities

| Topic | Native | Integrate (license) |
| --- | --- | --- |
| Working tree and public variables | Exists. Extend the patterns (Google, Groq, xAI, OpenRouter, Hugging Face, Mistral, GCP service accounts, Azure SAS, Slack, Resend, SendGrid, Twilio, Vercel, npm, PyPI) and the file types. | — |
| Compiled frontend bundles | **Opt-in `bundles` scan** of `.next/static`, `dist/assets` and `build/` after the build, to catch server keys and internal URLs inlined by bundlers. On staging, flag publicly served `*.js.map` files. | — |
| Diff mode | Scan only lines added in `git diff base...head` or in the index, for pre-commit and pull requests. | — |
| Git history | None. | **Gitleaks** (MIT) or **Betterleaks** (MIT) in Git mode rather than `--no-git`. **Kingfisher** (Apache-2.0) adds validation. **TruffleHog is AGPL-3.0**: optional subprocess only, never bundled. |
| MCP and agent configuration | **Native and high value.** Plaintext tokens (exists), unpinned `npx -y pkg@latest` servers, filesystem roots of `/` or `~`, remote servers over plain HTTP, typosquatted MCP package names. **Hidden Unicode** (tag characters, bidirectional controls, zero-width) in `AGENTS.md`, `CLAUDE.md`, `.cursor/rules`, `copilot-instructions.md` and source files. Also cover `.vscode/mcp.json`, `.gemini/settings.json` and `.codex/config.toml`. | **mcp-scan** (*verify*): it may send tool descriptions to a remote API by default, so keep it opt-in unless a local mode is confirmed. |
| Validity | Opt-in `--verify-secrets` for about ten providers, using read-only endpoints without side effects (GitHub `GET /user`, OpenAI and Anthropic `GET /v1/models`, AWS `sts:GetCallerIdentity`). A live key raises severity; a revoked key becomes informational. | Kingfisher or Betterleaks (*verify* validation coverage). |
| Revocation | Generate a provider-specific playbook in `assistantPrompt`: rotate, redeploy, purge history with `git filter-repo`, invalidate CDN caches for exposed bundles, review provider logs for the exposure window. Automate only through official APIs and with explicit confirmation. | — |

## 3 · Application, API and AI

This is where Luregate differs most from existing tools.

| Topic | Native | Integrate (license) |
| --- | --- | --- |
| Object and function authorization | Evolve `apiAuth` into an **authorization matrix**: any number of fixture identities (anonymous, users, admin, tenant members), all HTTP methods, expected status per identity, writes against seeded staging fixtures, admin-only routes and mass assignment of fields such as `role` or `owner_id`. | **Schemathesis** (MIT) for OpenAPI-driven fuzzing. **ZAP** (Apache-2.0) for general DAST. |
| PostgreSQL and Supabase RLS | **Static checks** for `WITH CHECK` on writes, `SECURITY DEFINER` without a fixed `search_path`, views without `security_invoker`, grants to `anon`, `storage.objects` policies, policies reading `user_metadata` and `FORCE ROW LEVEL SECURITY`. **Live probe** through PostgREST (`GET /rest/v1/<table>`) with the anonymous key and fixture JWTs, which checks the deployed policy rather than the migration alone. | pgTAP (already generated). Supabase Security Advisor lints as a reference for rule IDs (*verify* license before reusing content). |
| CORS and security headers | `fetch`-based checks for HSTS, CSP weaknesses, `frame-ancestors`, `X-Content-Type-Options` and `Referrer-Policy`. Reflected-origin test with credentials. | Nuclei (MIT, MIT templates). |
| Cookies and sessions | `Secure`, `HttpOnly` and `SameSite` on login cookies. JWT lifetime, rejection of `alg: none` and forged `kid`. Token rejected after logout. | — |
| Signed webhooks | Send unsigned, wrongly signed and replayed payloads with stale timestamps to declared webhook routes. Expect rejection. | — |
| SSRF | Inject callback URLs pointing to the **Decoy out-of-band collector** into declared parameters. A callback confirms the issue. Static detection comes from the Opengrep rule pack. | **interactsh** (MIT) when a public collector is acceptable. |
| GraphQL | Production introspection, field suggestions, unbounded batching and aliasing. | **graphql-cop** (MIT), **Clairvoyance** (Apache-2.0). |
| Exposed files | Probe `/.env`, `/.git/HEAD`, `/openapi.json`, `/actuator`, source maps and framework manifests. | Nuclei exposure templates. |
| LLM applications and agents | **Static:** user input concatenated into system prompts, high-impact tools (shell, file writes, outbound email) without human confirmation, model output rendered as HTML or Markdown images without a restrictive `img-src`. **Dynamic:** about twenty indirect prompt-injection payloads carrying a canary token, sent to a declared chat endpoint. Fail when the canary is echoed, an unauthorized tool runs or the out-of-band collector receives a callback. | **Promptfoo** (MIT), **garak** (Apache-2.0), **PyRIT** (MIT) for red-teaming. **LLM Guard** (MIT) and **NeMo Guardrails** (Apache-2.0) at runtime. **Llama Prompt Guard uses the Llama license**, which is not OSI-approved: never enable it by default. |

## 4 · Network, cloud and infrastructure

| Topic | Native | Integrate (license) |
| --- | --- | --- |
| TLS | `node:tls`: certificate expiry under 21 days, TLS 1.0 or 1.1 accepted, incomplete chain, hostname mismatch. | testssl.sh (GPL-2.0, subprocess). **sslyze is AGPL-3.0**. |
| DNS and email authentication | `node:dns`: SPF (`+all`, more than ten lookups), DMARC `p=none`, declared DKIM selectors, CAA, MX. | dnsx (MIT). |
| Dangling subdomains | Domains from configuration or Terraform whose CNAME targets a hosting platform (Vercel, Heroku, Azure App Service, S3, GitHub Pages) and returns NXDOMAIN or an unclaimed-resource signature. | **subfinder** (MIT) for enumeration, Nuclei takeover templates, Amass (Apache-2.0). |
| Public buckets | Extract S3, GCS, R2 and Supabase Storage bucket names from code, configuration and IaC. Test anonymous read and list. | Prowler for account-side verification. |
| Open ports | None. | **naabu** (MIT). **Nmap uses the NPSL** and **masscan is AGPL-3.0**: optional, user-installed only. |
| IAM and cloud posture | None beyond cloud key detection. | **Prowler** (Apache-2.0: AWS, Azure, GCP, Kubernetes, M365, GitHub). Avoid ScoutSuite (GPL-2.0), CloudSploit (GPL-3.0) and Steampipe (AGPL-3.0) as dependencies. |
| Terraform, Kubernetes, containers | None. Trivy misconfiguration scanning is already wired. | **Checkov** (Apache-2.0), **KICS** (Apache-2.0), **Kubescape** and **kube-bench** (Apache-2.0), **Conftest/OPA** (Apache-2.0) for custom policies. |
| Cloud metadata | IMDSv2 enforcement is left to IaC scanners. The SSRF probe may target `169.254.169.254` through a callback parameter only with explicit opt-in. | Prowler, Checkov, Trivy. |

## 5 · Runtime and detection

| Topic | Native | Integrate (license) |
| --- | --- | --- |
| Lures | The core differentiator. The scenario catalog in progress groups declarative scenarios into packs (`web-api`, `ai-mcp`, `canary-secrets`, `infra-light`) on top of shared archetype engines. Coverage priorities from this map: fake admin export routes, exposed `.env` files, fake GraphQL consoles, decoy MCP tools for agents. Every scenario keeps the existing guarantees: no business access and one deduplicated alert per journey. | OpenCanary (BSD-3) for network services such as SSH and SMB. T-Pot (GPL-3.0) is out of scope. |
| Honeytokens | Keys with a Luregate prefix (`lgt_…`). Never imitate real provider formats such as `sk_live_` or `AKIA`, which would trigger provider secret-scanning programs. Plant them in decoy `.env` files, issues or MCP configurations; their use against the Decoy raises an alert. Canary database rows whose contact fields point to the collector. | Thinkst Canarytokens, self-hosted, for real cloud-provider tokens (*verify* license). |
| Out-of-band collector | `/oob/<token>` on the Decoy service, shared by SSRF and prompt-injection probes. | interactsh (MIT). |
| Logs, WAF and anomalies | No SIEM. Export alerts as OCSF or ECS JSON, ship Sigma rules for lure hits and bursts of denied requests on matrix routes, and correlate WAF logs by journey ID. | **CrowdSec** (MIT engine), **Coraza** and **OWASP CRS** (Apache-2.0). Sigma rules use **DRL 1.1** (attribution required). Wazuh and Suricata (GPL-2.0) stay external. |
| eBPF and containers | Ship Falco and Tetragon rules for the Decoy container: spawned shell, writes outside `/tmp`, unexpected outbound connections. | **Falco**, **Tetragon**, **Tracee** (Apache-2.0). |
| Configuration drift | Store a signed snapshot of observable state: headers, TLS, exposed routes, authorization matrix results, live RLS probe results and DNS. A scheduled `luregate drift` alerts on regressions against the baseline. | `terraform plan` in CI, Argo CD or Flux for IaC drift. |

## License guide

| Class | Tools | Rule |
| --- | --- | --- |
| Permissive | Apache-2.0: Trivy, Grype, Syft, OSV-Scanner, Checkov, KICS, Prowler, Kubescape, Falco, Tetragon, ZAP, Kingfisher, Coraza, CRS, cosign. MIT: Gitleaks, Betterleaks, Nuclei and templates, ProjectDiscovery tools, Schemathesis, Promptfoo, PyRIT, LLM Guard, zizmor, actionlint. | First-class adapters. May ship in the all-in-one CI image. |
| Weak copyleft | Opengrep and Semgrep Community Edition engines (LGPL-2.1) | Subprocess is fine. |
| **Semgrep Registry rules** | Semgrep Rules License v1.0, not OSI-approved, restricts commercial and hosted use | Never bundle or redistribute. Never default to `--config auto`. Use the Luregate rule pack or `opengrep-rules`. |
| GPL | hadolint, testssl.sh, ScoutSuite, CloudSploit, Wazuh, Suricata | Optional external execution only. Not in images. |
| AGPL or NPSL | TruffleHog, sslyze, masscan, Steampipe (AGPL-3.0), Nmap (NPSL) | User-installed only. Never redistributed or embedded in a hosted Luregate service. |
| Data and model licenses | Sigma (DRL 1.1), EPSS (FIRST attribution), Llama Prompt Guard (Llama license) | Attribution in `NOTICE`. No non-OSI model enabled by default. |

## Adoption levels

The [README levels](../README.md#4-modular-levels-enable-only-what-you-need) group modules by function. Adoption levels describe the order in which a team turns them on. The names below illustrate [proposed profiles](architecture.md#progressive-configuration). They are not CLI options. Gate and Decoy can run independently. Levels combine freely: a platform team can run L2 and L4 without L3, and a Supabase startup L1, L3 and L5.

| Level and profile | Goal | Native | Integrations | Network | Prerequisites | Exit criterion |
| --- | --- | --- | --- | --- | --- | --- |
| **L1 · `local`** | Avoid obvious mistakes while coding | Working-tree and diff secrets, public variables, MCP configuration, hidden Unicode in agent files, offline typosquatting, managed agent guidance, static RLS for Supabase | None | None | `luregate init` | No failures locally and a pre-commit hook installed |
| **L2 · `ci`** | Block at pull request with prioritized results | KEV/EPSS and reachability prioritization, Opengrep rule pack, top CI rules, baseline with expiry, control integrity, bundle scan | Gitleaks or Betterleaks with history, OSV-Scanner or Trivy, Opengrep, zizmor, Checkov or Trivy IaC, Syft | Cached vulnerability databases | CI template, SARIF upload | Required status check, baseline reviewed within 30 days |
| **L3 · `staging`** | Prove isolation on a running release | Authorization matrix with writes, live RLS probe, headers, CORS and cookies, webhook replay, GraphQL, exposed files, SSRF via collector, prompt-injection canary | Nuclei (non-intrusive tags), Schemathesis, Promptfoo, ZAP baseline | Staging only | Fixture identities, seeded data, staging URL in the protected environment | Matrix passes for every declared private route |
| **L4 · `perimeter`** (scheduled) | See what an attacker sees | TLS, DNS and email authentication, dangling CNAMEs, public buckets, drift snapshot | subfinder and naabu, Prowler, Kubescape or kube-bench, Trivy image | Internet and read-only cloud APIs | Read-only cloud role, declared domains | No critical external findings, drift monitored |
| **L5 · `runtime`** | Detect what gets through | Lure packs, honeytokens, canary rows, out-of-band collector, OCSF alerts and Sigma rules, Falco rules for the Decoy, `exercise` and `self-test` | Falco or Tetragon, CrowdSec or Coraza with CRS, existing SIEM | Production and staging | Isolated Decoy service, on-call webhook | Monthly exercise received, alert qualification time defined |

## Roadmap alignment

| Proposal | Milestone |
| --- | --- |
| Explicit Opengrep and Semgrep rulesets with telemetry off, Git-history mode for secret scanners, accurate coverage limits | [0 · Reliable results](../ROADMAP.md#0--make-results-trustworthy) |
| Fast offline native checks for the `local` profile: extended secret patterns, MCP hardening, hidden Unicode, offline typosquatting | [1 · First minute](../ROADMAP.md#1--make-adoption-measurable), delivered as built-in `CheckAdapter`s once [2](../ROADMAP.md#2--stabilize-contracts) lands |
| SARIF import, network classes, finding fields, KEV/EPSS prioritization, Opengrep rule pack | [2 · Adapter contracts](../ROADMAP.md#2--stabilize-contracts) |
| Fingerprints, baseline, tool pinning, license documentation for the all-in-one image | [3 · Portable CI](../ROADMAP.md#3--ship-portable-ci) |
| Lure packs, honeytokens, out-of-band collector, OCSF and Sigma export, Falco rules | [4 · Runtime operations](../ROADMAP.md#4--operate-decoy-independently) |
| Staging validation (authorization matrix, live RLS, headers, webhooks, SSRF, prompt-injection canary) | Not yet scheduled. Proposed track between 2 and 5, feeding [release verification](../ROADMAP.md#5--verify-each-release) |
| Perimeter checks and drift snapshots | Not yet scheduled. Proposed track after 3 |

## Suggested order

1. Milestone 0 fixes listed in the starting point.
2. Live RLS probe and authorization matrix with writes, the core Luregate promise.
3. Typosquatting, hidden Unicode and MCP hardening, the AI-assisted development angle no single tool covers.
4. Compiled bundles and source maps.
5. KEV/EPSS prioritization over imported dependency results.
6. Out-of-band collector shared by SSRF and prompt-injection probes, then honeytokens alongside the lure catalog.
7. Dependency-free perimeter checks and drift snapshots.

Everything else goes through permissively licensed integrations.
