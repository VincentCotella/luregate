# Support Levels

**Milestone 6 · Extension ecosystem** · [Adapter guide and compatibility matrix](adapter-guide.md) · [Governance](governance.md) · [Roadmap](../ROADMAP.md#6--open-the-extension-ecosystem)

Luregate integrates more tools than it has verified. The four levels below tell a user how much trust an integration has earned, what its author committed to, and what happens when it breaks. A level applies to one integration at one version within a recorded scope; it never transfers to other versions or to uses outside that scope. The [compatibility matrix](adapter-guide.md#compatibility-matrix) is the source of truth for current assignments.

The levels and their policies are defined by this document. Time-bound commitments are targets for the maintainers, not guarantees, until a maintainer accepts them in a pull request.

## The four levels at a glance

| Level | One-line meaning | Maintained by | Tested how | Breaking changes |
| --- | --- | --- | --- | --- |
| **Official** | First-party code shipped inside this repository as a built-in | Luregate maintainers | In the offline `npm test` suite, with fixtures | Only through the deprecation policy |
| **Verified** | Third-party tool executed by the maintainers at a pinned version, with the real captured output replayed in tests | Upstream tool; adapter maintained here | Live capture offline, replayed deterministically; scope recorded | New upstream versions start unverified; adapter changes follow the policy |
| **Community** | Shipped here, but only synthetic or structural evidence exists | Contributors and maintainers, best effort | Synthetic fixtures, parity or syntax checks | May change in any release; announced in release notes |
| **Experimental** | New, partial or not yet implemented; likely to change | Anyone | Little or none | No commitment |

The levels are a ladder for *trust and commitment*, not for importance. A community-level Bitbucket kit can be the right choice for a team that tests it in its own workspace; an official static check still cannot prove what a deployed database allows.

## Level definitions

### Official

| | |
| --- | --- |
| **Entry criteria** | Lives in this repository and ships in `@luregate/core`, `@luregate/cli`, `@luregate/decoy` or `@luregate/catalog`; adds no third-party runtime dependency beyond what the workspace already pins; works without a hosted Luregate account; respects `luregate check --offline` (reports `incomplete` or `skipped`, never `pass`, when blocked); documented under `docs/` or in the README |
| **Tests and fixtures** | Unit tests beside the code, run by `npm test` with no network; labeled cases in [`scripts/accuracy/cases.mjs`](../scripts/accuracy/cases.mjs) when the component produces findings; JSON outputs validated by [`scripts/json-schemas.test.mjs`](../scripts/json-schemas.test.mjs) |
| **Maintenance commitment** | Maintainers fix regressions in the component and its documentation; CI runs on every push and pull request; a new Node.js major is added to the CI matrix before it is claimed |
| **Breaking changes** | Follow the [deprecation policy](governance.md#deprecation-policy): announced, documented, with a migration where one is possible. Exit codes, report schema versions and CLI flags are treated as contracts |
| **Demotion and removal** | Demoted when it would fail its own entry criteria (for example a runtime dependency that cannot be removed, or a results bug that cannot be fixed without a redesign). Removed only through a major version or a documented migration path; a removed check or scanner ID fails closed as unregistered |

### Verified

| | |
| --- | --- |
| **Entry criteria** | A registered adapter with a declared capability set; the exact upstream version was executed by a maintainer from an official distribution whose digest was checked; the captured report is sanitized and committed under [`packages/core/test-fixtures/scanners/captured/<tool>/`](../packages/core/test-fixtures/scanners/captured/); the verified version, command, exit codes, scope and limits are recorded in [`scanner-reports.md`](scanner-reports.md#provenance-and-verified-scanner-versions) |
| **Tests and fixtures** | Synthetic contract fixtures for every failure mode; captured-output replay in [`scanner-report-compatibility.test.ts`](../packages/core/src/scanner-report-compatibility.test.ts); runner tests with an injected `ScannerCommandRunner` in [`scanner-runner.test.ts`](../packages/core/src/scanner-runner.test.ts); the suite never installs the binary or touches the network |
| **Maintenance commitment** | Maintainers replay the captures on every parser or adapter change and re-verify before bumping a pinned version. Upstream releases are not tracked automatically, so the level stays attached to the listed version only. Where the default adapter arguments were not exercised, the row says **verified (parser)** and names the gap |
| **Breaking changes** | Inside Luregate, adapter behavior changes follow the deprecation policy. Upstream breaking changes (new report format, new exit codes) fail closed as `incomplete` until verified; the integration is then re-verified or demoted |
| **Demotion and removal** | Demoted to **community** when the pinned version can no longer be obtained or reproduced, when a known upstream release breaks the adapter without a planned fix, or when the captures no longer reflect the documented default arguments. Removed when no maintainer can re-verify it and no community member supplies a capture; the configuration entry then fails closed as unregistered |

### Community

| | |
| --- | --- |
| **Entry criteria** | Shipped in this repository (kit, template, legacy adapter path) with a README that states what it does, its permissions, its network behavior and its removal steps; passes the structural checks that exist for it; its verification limits are written down |
| **Tests and fixtures** | Synthetic fixtures only, or structural parity and syntax checks; no live execution by the maintainers. Tests under [`kits/`](../kits/) are standalone (`node --test kits/...`) and not part of `npm test` unless stated |
| **Maintenance commitment** | Best effort. Maintainers keep the kit consistent with the shared templates and its documented limits accurate; they do not commit to testing it on the target platform |
| **Breaking changes** | May change in any release; announced in the pull request and the release notes; no deprecation window is promised |
| **Demotion and removal** | Promoted to **verified** once a recorded, replayed verification exists. Demoted to **experimental** when it falls out of parity with the templates or its documented limits become misleading. *Target:* removed when unmaintained for two consecutive minor releases or when it contradicts a documented guarantee; the removal is announced in the release notes |

### Experimental

| | |
| --- | --- |
| **Entry criteria** | Either not implemented (a design in [`architecture.md`](architecture.md) or an unchecked roadmap item) or implemented behind an explicit limitation that forbids relying on it |
| **Tests and fixtures** | Whatever exists; none is promised |
| **Maintenance commitment** | None. Names, shapes and behavior may change or disappear |
| **Breaking changes** | Any release, with a changelog entry at most |
| **Demotion and removal** | Promoted to **community** when shipped with a README and structural checks; to **official** or **verified** only through the criteria above. Removed by deleting the proposal or the feature |

## Current classification

### Official integrations

| Integration | Notes |
| --- | --- |
| Native checks `secrets`, `rls`, `api-auth` | Static and HTTP checks; `api-auth` requires a configured target and is blocked offline. See the [native check contract](adapter-guide.md#contract-1--native-check-registry) |
| `generatePgTapSql` | Generates pgTAP tests; Gate does not execute live database tests |
| Reporters `json`, `markdown`, `sarif`, `terminal` and `renderReport` | Pure [`ReporterAdapter` contract](adapter-guide.md#contract-3--reporteradapter-public-pure) |
| `luregate import`, `importExternalReport(s)` | [Offline import](adapter-guide.md#contract-4--offline-report-import-public-pure) of the six supported tools |
| CLI exit codes and Agent JSON Contract `1.0` | For `init`, `hooks`, `config` and `check`; `import`, `doctor`, `config schema`, `self-test`, `exercise`, `catalog`, `canary` and `demo` are outside the contract |
| Configuration `0.1.0` and published schemas `0.1.0` | Configuration `1.0` is official for inspection only (see below) |
| `luregate init`, capability detection, `luregate config validate/explain/migrate/schema` | Local manifests only; no project code executed |
| Git hooks (native, pre-commit, Husky, Lefthook) and shared assistant guidance | Reversible; preserves user edits |
| Local web UI (`luregate ui`) | Built-in offline checks only |
| Decoy engine, scenario catalog, `luregate self-test`, `luregate exercise`, canary minter | One replica with in-memory state; `DecoyAlertPayload` `0.1.0` schema |
| Node.js `22` and `24` | Both in the CI matrix |

### Verified integrations

| Integration | Version | Verified scope | Outside the scope |
| --- | --- | --- | --- |
| `gitleaks` adapter and parser | `v8.30.1` | Default adapter arguments on an empty directory; findings with a local `--config` under `--no-git` | Git history, built-in ruleset detections, other versions |
| `betterleaks` adapter and v2 parser | `v2.0.3` | Version probe, v2 command selection, clean file, redacted finding on an isolated local file | Git history, built-in rules, real partial scans, other versions |

The four adapters below are **verified (parser)**: the pinned binary produced the captured output, but the adapter's default arguments were not run successfully end to end.

| Integration | Version | Verified scope | Outside the scope |
| --- | --- | --- | --- |
| `trivy` | `v0.77.0` | Parser on offline `misconfig` captures with custom Rego checks | Default `--scanners vuln,misconfig` (fails offline without a database); `Vulnerabilities[]`; `Results[].Secrets[]`; `EXCEPTION` |
| `opengrep` | `v2.2.0` | Parser on captures produced with an explicit `--config` | Default arguments (exit `2` offline); other versions |
| `semgrep` | `1.190.0` | Parser on captures produced with `--config`, `--metrics=off`, `--disable-version-check` | Default arguments (exit `2` offline); authenticated features; other versions |
| `nuclei` | `v3.11.1` | Parser on local `file`-protocol JSONL and a 0-byte report | **Default HTTP staging mode, never run here**; network result fields; default staging flags |

### Community integrations

| Integration | Evidence | Stated limit |
| --- | --- | --- |
| `betterleaks` legacy `0.x`/`1.x` path | Synthetic legacy fixtures | No real `0.x`/`1.x` binary was executed; `v1.10.1` untested |
| GitHub Actions kit ([`kits/github-actions/`](../kits/github-actions/)) | Generated from shared templates; byte parity with `luregate init --apply` | SARIF upload not validated; not used by this repository's CI |
| GitLab CI kit ([`kits/gitlab-ci/`](../kits/gitlab-ci/)) | Generated from shared templates | Security ingestion not validated |
| Bitbucket Pipelines kit ([`kits/bitbucket-pipelines/`](../kits/bitbucket-pipelines/)) | Static parity, `sh -n`, standalone tests | Never executed on Bitbucket Cloud; not template-generated |
| Deployment kits: Caddy, systemd, Kubernetes, Helm ([`kits/`](../kits/)) | Structural parity tests ([`kits/deploy-kits.test.mjs`](../kits/deploy-kits.test.mjs), standalone), `systemd-analyze verify` | No live validation; kit tests are not in `npm test` |
| Staging Docker kit ([`kits/staging-docker/`](../kits/staging-docker/)) | Nginx and Traefik configurations replayed through a config-driven proxy in [`proxy-security.test.ts`](../packages/decoy/src/proxy-security.test.ts) | Real Nginx, Traefik and the Compose stack not run by the maintainers |
| Vibe-coding kits ([`kits/vibe-coding/`](../kits/vibe-coding/)) | Parity with shared templates; install and uninstall tested through the CLI | The hook managers themselves (Husky, Lefthook, pre-commit) are not executed by the suite |

### Experimental items

| Item | State |
| --- | --- |
| Versioned external adapter protocol, `CheckAdapter`/`ScenarioAdapter`/`NotifierAdapter`, public SDK, project plugins | Design only; see [Planned](adapter-guide.md#planned--versioned-external-adapter-protocol-not-yet-implemented) |
| Optional local MCP server, Edge routing kits | Unchecked roadmap items |
| Configuration `1.0` as a check-runner format | `luregate check` returns `CFG-01` (`incomplete`) on `1.0`; inspection commands and `check --staged` support it |
| Generic SARIF import, DefectDojo reimport, GitLab security ingestion, GitHub SARIF upload | Not implemented or not validated |
| Signed OCI images with SBOMs and immutable references | Not implemented |
| Automated scanner database and template max-age enforcement | Not implemented |
| Bitbucket template generation from `packages/core/src/workflows.ts` | Not implemented |
| Live database (pgTAP) execution inside `luregate check` | Reported as `not run`; generation only |
| Multi-replica Decoy, shared storage, notification retries, metrics, OpenTelemetry, Syslog | Not implemented or not validated |

## Moving between levels

- **Promotion** happens through a pull request that adds the missing evidence: a captured, sanitized report and updated provenance tables for **verified**; in-suite tests and documentation for **official**. The level changes when the evidence is merged, not when it is promised.
- **Demotion** is a documentation change first: the matrix row is updated, the limit is stated, and the release notes mention it. A demotion does not remove functionality.
- **Removal** follows the [deprecation policy](governance.md#deprecation-policy) for **official** and **verified** entries; **community** and **experimental** entries may be removed with a release note.

To request a change, open an issue with the integration, the version, the evidence (capture, command, exit codes) and the proposed level. Security issues follow [SECURITY.md](../SECURITY.md) instead.
