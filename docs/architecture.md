# Infrastructure and adapter architecture

**Design proposal** · [Implementation roadmap](../ROADMAP.md) · [Current CLI](../README.md#cli-commands) · [Security coverage map](coverage-map.md)

Gate should work on a laptop without a running application. Decoy should run behind an existing proxy without a checkout of the application. When a team uses both, it should be able to answer one question for a given release. Which checks ran before deployment, and which runtime protections were verified afterwards?

## Starting point

At revision `b79b292`, [Core](../packages/core/src/index.ts) orchestrates native checks and external scanners directly. [Initialization](../packages/core/src/init.ts) selects a generic or Supabase setup. The [CLI](../packages/cli/src/bin.ts) exposes checks, reports and Decoy verification. The [Decoy engine](../packages/decoy/src/engine.ts) owns in-memory state and emits events for synthetic interactions.

Everything below describes proposed behavior. The examples are design sketches, not configuration accepted by the current CLI.

## First minute in a repository

1. Run `luregate init`. Inspect bounded local manifests without executing project code, resolving dependencies, fetching schemas or reading secret values.
2. Show each recommendation with its workspace root, evidence, confidence and intended file changes. Offer native secret checks even when no framework is recognized.
3. Run `luregate init --apply` to persist selected modules. Preserve existing configuration and user-written editor instructions. A second identical run should produce an empty diff.
4. Run `luregate check` offline. Report coverage gaps and explain how to enable optional checks. Measure this flow from an installed CLI on published fixture repositories.

Detect capabilities independently. A Next.js frontend and a Go API can share one repository and CI provider while using different checks.

| Local evidence | Suggested integration |
| --- | --- |
| Node manifest, lockfile, Next.js dependency | Native secret checks, public variable rules, optional dependency scanning |
| Python manifest or requirements, FastAPI dependency | Python dependency tooling, optional staging authorization contract |
| Go module and checksum files | Go dependency tooling and optional staging checks |
| Dockerfile or Compose file | Container configuration checks |
| Kubernetes resource kinds, Helm chart | Workload checks, rendered manifest validation in trusted CI |
| Terraform files | Infrastructure configuration checks |
| Supabase configuration or PostgreSQL migrations | RLS review and optional pgTAP generation after confirming ownership rules |
| GitHub workflows, GitLab CI or Bitbucket pipeline | Matching CI template, preserving existing jobs |

Ignore generated trees, dependencies and paths outside the workspace. Report ambiguous detections without enabling them. Never infer private tables, owners, credentials or staging destinations from framework names. CI consumes the reviewed plan. A newly detected framework should produce a suggestion on the next explicit detection run.

## Progressive configuration

Start with a project name and schema version. Add modules when they become useful, then profiles when environments diverge. Keep the existing 0.1.0 reader during migration. Provide a dry-run migration, local JSON Schema and an explanation of the effective settings for each root.

**Illustrative future schema**

```json
{
  "schemaVersion": "1.0",
  "projectName": "billing",
  "modules": {
    "secrets": { "enabled": true },
    "gitleaks": { "required": true },
    "decoy-self-test": { "urlEnv": "LUREGATE_DECOY_URL" }
  },
  "profiles": {
    "local": { "modules": ["secrets"], "network": false },
    "ci": { "modules": ["secrets", "gitleaks"], "network": false },
    "staging": { "modules": ["decoy-self-test"], "network": true }
  }
}
```

Resolve defaults, project settings, workspace overrides and the selected profile in that order. A trusted runner sets the upper bound on permissions. A pull request cannot grant itself access to protected variables, new executables or network destinations. Keep staging credentials in the deployment environment. Require explicit fixture identities and expected access decisions for authorization tests.

## Adapter boundaries

Keep the first registry in Core. Move existing checks one at a time behind four small contracts. Keep detection and storage internal until independent implementations need a public API.

| Contract | Input and output | Owner of side effects |
| --- | --- | --- |
| CheckAdapter | Validated options and scoped context → execution result and findings | Runner grants file, subprocess or staging access |
| ScenarioAdapter | Synthetic data and allowed transitions → synthetic response and event | Decoy owns state, expiry, limits and delivery |
| ReporterAdapter | Immutable report → bytes | CLI writes artifacts |
| NotifierAdapter | Redacted event → delivery receipt | Delivery worker owns retries and timeouts |

```ts
interface AdapterManifest {
  id: string;
  version: string;
  apiVersion: 1;
  kind: "check" | "scenario" | "reporter" | "notifier";
  capabilities: {
    filesystem?: "none" | "read";
    network?: boolean;
    subprocess?: boolean;
    secrets?: string[];
  };
}

interface CheckAdapter {
  manifest: AdapterManifest;
  validate(options: unknown): ValidationResult;
  doctor(context: DoctorContext): Promise<DoctorResult>;
  run(context: CheckContext): Promise<CheckResult>;
}
```

Validate options before execution. Give static checks a bounded read-only workspace. Restrict HTTP checks to authorized staging fixtures. Classify adapters by actual capabilities, including subprocess network use. Keep dynamic checks out of the offline runner.

### Implemented state (native check and external scanner registries)

Core now routes both the three built-in native checks (`rls`, `secrets`, `api-auth`) and the six existing external scanner integrations (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`) through typed, immutable internal registries wired into `runChecks`, `runChecksAsync`, and `runExternalScanners` in [packages/core/src/index.ts](../packages/core/src/index.ts):

- **Native check registry** ([packages/core/src/checks/registry.ts](../packages/core/src/checks/registry.ts)): Holds checks declaring `subprocess: false`, execution mode (`sync` or `async`), explicit capabilities (`filesystem`, `network`, `env`), and validated `0.1.0` config selection. Each check receives a frozen context restricted to its declared capabilities (`rls` and `secrets` receive only `targetDir` with no `env` or `fetchFn`; `api-auth` runs only in `runChecksAsync` when configured and receives `env` and `fetchFn` without `targetDir`).
- **External scanner adapter registry** ([packages/core/src/checks/scanners.ts](../packages/core/src/checks/scanners.ts)): Replaces hardcoded per-tool dispatch with six registered `kind: "external-scanner"`, `mode: "sync"`, `subprocess: true` adapters. Each adapter declares its capabilities, default timeout, safe temp report filename, allowed exit codes, `minSeverity` handling, missing-report and empty-exit-`1` policies, optional preflight `prepare`, `buildArgs`, and `parseReport` hook delegating to [packages/core/src/checks/scanner-reports.ts](../packages/core/src/checks/scanner-reports.ts). Local scanners (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`) receive `targetDir` without `env`; `nuclei` receives a frozen `env` snapshot in `prepare` without `targetDir`, and `buildArgs` never receives `env`. The runner owns probing, temporary directory creation and cleanup, `spawnSync` (or injected `ScannerCommandRunner`), timeouts, signals, exit-code enforcement, and redaction.
- **Strict boundary and ordering**: Native checks cannot declare `subprocess: true`, external adapters cannot declare `subprocess: false` or enter the native registry, duplicate IDs are rejected within each registry, and `executeChecks` / `executeChecksAsync` reject ID collisions across both registries before loading configuration. Execution order stays deterministic: sync native checks (`rls`, `secrets`), then configured external scanners in their exact `config.scanners` order (unregistered IDs fail closed as `incomplete`), then async native checks (`api-auth`).

Current limits:
- Both registries are strictly internal to `@luregate/core`; there is no public `AdapterManifest`, `doctor()` hook, public SDK, or repository-loaded plugin mechanism.
- External scanner adapters remain synchronous (`spawnSync`) and are verified offline against synthetic fixtures and injected runners only; no live scanner binaries have been verified yet.
- Adding a new tool to `luregate.config.json` still requires updating the `0.1.0` config reader/schema; `check` execution still runs against `schemaVersion: "0.1.0"`, while progressive `"1.0"` profile execution and the `ScenarioAdapter`, `ReporterAdapter`, and `NotifierAdapter` contracts remain proposed design.

### Execution and policy

Record one execution per selected module with duration, version, status and coverage limits. Findings describe policy violations independently of execution errors.

| Observation | Module outcome |
| --- | --- |
| Valid results without violations | pass |
| Confirmed policy violation | fail |
| Required tool missing, timeout, invalid output or missing required fixture | incomplete |
| Optional tool unavailable | skipped, with reason |

Preserve exit codes 0, 1 and 2. A confirmed violation returns 1 even if another check is incomplete. Otherwise required coverage gaps return 2. An empty execution plan or all checks skipped cannot produce a clean pass. Record export failures independently and return 2 if a required artifact is missing and no violation already determines the exit code.

### Extension trust

Ship reviewed built-ins first. Support importing existing scanner reports before adding executable plugins. Later, allow operator-installed executables through a versioned JSON protocol with bounded input, output, runtime and environment. Validate responses against local schemas. Never install packages named by an untrusted repository.

A capability manifest describes requirements. Enforce restrictions at the process or container boundary. Keep community code out of the production Decoy process. Prefer audited declarative scenarios. Publish compatibility fixtures before promising an SDK.

## Integration surfaces

### Developer tools

Offer reversible Git hooks for native Git, pre-commit, Husky and Lefthook. Read staged content from the index, including partially staged files. Keep the fast profile offline and run full checks in CI. Generate managed blocks for AGENTS.md, CLAUDE.md and Cursor from one source.

An optional local MCP server can expose redacted findings, rule explanations, configuration validation, coverage and a fixed local check profile over stdio. Exclude shell execution, arbitrary network targets, credential retrieval and policy writes.

### CI and distribution

Run checks once and render JSON, Markdown, SARIF 2.1.0 and coverage metadata from the same immutable report. Use stable finding fingerprints across line shifts. Preserve artifacts even when the gate fails.

| Consumer | Delivery |
| --- | --- |
| GitHub Actions | Job summary, status and validated Code Scanning SARIF upload |
| GitLab CI | Reusable component, artifacts and a version-tested security report |
| Bitbucket Pipelines | OCI job, artifacts and optional annotations |
| Jenkins, Azure DevOps, CircleCI | Same CLI exit codes, optional JUnit export |
| DefectDojo | Test import and reimport against supported versions before claiming compatibility |

Publish a minimal core image, an all-in-one CI image with pinned scanners and a separate minimal Decoy image. Document scanner licenses, database freshness and offline update procedures. Publish AMD64 and ARM64 images, digests, signatures and SBOMs. Keep protected staging jobs separate from untrusted pull request jobs.

### Runtime deployment

Use a dedicated service behind the existing proxy. Application availability must remain independent of Decoy. Grant no business database access, application session access or customer data. Forward only approved headers. Keep health, test and administrative controls private. Apply bounded timeouts, redacted logs and explicit cache policy.

| Environment | Recommended shape |
| --- | --- |
| Docker Compose, Nginx, Traefik, Caddy | Separate process with shared proxy contract tests |
| Standalone VPS | Restricted systemd service with local state and kill-switch |
| Kubernetes | Dedicated Deployment, Service, Ingress, NetworkPolicy and secret references via Helm |
| Sidecar | Optional when deployment coupling is acceptable |
| Cloudflare Workers, Vercel Edge | Route to the isolated origin first. Validate native runtime compatibility separately |

Default to one replica with memory storage. Restarting loses journeys and deduplication state. Reject multiple replicas with unshared state. Introduce a store with expiry, atomic transitions, conditional insertion and atomic counters. Consider SQLite for one persistent host and Redis-compatible storage for shared state. Test concurrent updates, restart behavior and failure recovery before enabling scale-out.

### Events and observability

Keep runtime events separate from Gate reports. Use stable event IDs and record creation, attempted delivery and confirmed delivery separately. Isolate synthetic tests from operational notifications. Use bounded queues, retry budgets and inspectable failures. A notifier outage must leave Gate findings unchanged.

Start with JSON webhooks, Slack and Discord. Add Teams and PagerDuty through translators. Prefer OpenTelemetry collectors or Syslog for SIEM forwarding. Export aggregate counts for checks, incomplete runs, event delivery failures and deduplication. Avoid personal identifiers and journey IDs in metric labels.

Zero telemetry means no outbound usage reporting, update checks or implicit remote services. Operator-configured exports are explicit. Test offline profiles with network access denied, including external tools.

## Release verification across Gate and Decoy

Gate publishes a minimal manifest with project, immutable release ID, policy digest, required scenario IDs and check verdict. The trusted deployment job verifies artifact provenance and compares the manifest against the deployed service. Avoid embedding repository contents, secrets or production records.

For a billing release, Gate may verify declared invoice ownership rules. After deployment, a separate test confirms the expected Decoy release, scenario availability and receipt through the test notification channel. Missing evidence produces an incomplete verification. A successful synthetic journey cannot establish invoice authorization correctness.

Show both results with timestamps and coverage gaps. A qualified runtime event can lead to a human-reviewed regression test. Keep policy changes under source control and independent of incoming events.
