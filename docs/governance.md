# Governance

**Milestone 6 · Extension ecosystem** · [Contributing](../CONTRIBUTING.md) · [Security](../SECURITY.md) · [Support levels](support-levels.md) · [Adapter guide](adapter-guide.md) · [Contribution expectations](../ROADMAP.md#contribution-expectations)

Luregate is an Apache-2.0 project (see [`LICENSE`](../LICENSE) and [`NOTICE`](../NOTICE)). This document records how changes are proposed and accepted, what belongs in the minimal core versus an optional extension, which dependencies are acceptable, how contracts are deprecated, and where security reports go. It complements the short [contributing guide](../CONTRIBUTING.md); it does not replace it.

## Who decides

Maintainers merge changes, keep the test suite green, triage issues and are accountable for the guarantees in this document. Decisions are made in public issues and pull requests, except security reports, which use the private channel described below. Anyone may propose a change; a proposal is accepted when a maintainer states agreement in the thread. There is no voting procedure; disagreement is resolved in the public discussion, and large changes are split into independently mergeable steps.

## Proposals

| Change | Process |
| --- | --- |
| Bug fix, documentation, test, or refactoring without behavior change | Pull request directly; describe the behavior before and after and the checks you ran ([PR template](../.github/pull_request_template.md)) |
| New or changed CLI flag, exit code, report or JSON format | **Open an issue first** so downstream integrations can be considered ([CONTRIBUTING.md](../CONTRIBUTING.md)); include the migration path |
| New adapter contract, SDK, schema version, configuration version, runtime dependency, network destination, or any change to the offline guarantees | **Lightweight RFC**: an issue titled `RFC: <topic>` covering motivation, proposed contract, alternatives, migration and verification plan. Implementation starts once a maintainer agrees on the contract in the issue |
| New integration (native check, scanner adapter, kit) | Issue first for scanners and kits (scope, license, network behavior, verification plan); then a pull request that satisfies the [contribution requirements](adapter-guide.md#contribution-requirements-for-an-integration) |
| Change to this document or to the [support levels](support-levels.md) | Pull request; level changes follow [Moving between levels](support-levels.md#moving-between-levels) |

## Core versus extension

The roadmap sets the boundary: keep default Core and Decoy runtime dependencies minimal, isolate optional SDKs and storage drivers, and never require a hosted Luregate account for local checks or runtime operation. Concretely, a component belongs in the minimal core (`@luregate/core`, `@luregate/cli`, `@luregate/decoy`, `@luregate/catalog`) only when **all** of the following hold; otherwise it is an optional extension.

| In the minimal core when… | Otherwise |
| --- | --- |
| It implements a documented contract: a native check, a registered external scanner adapter, a pure parser, a `ReporterAdapter`, the offline import, the Decoy engine or the CLI | A kit, template or operator-installed tool |
| It runs on Node.js built-ins only and adds no runtime dependency | It needs an SDK, a storage driver or a CLI library: ship it as a separate optional package or behind a subprocess |
| It meets the [native decision rule](coverage-map.md#decision-rule): a few hundred lines, context generic tools lack, a low false-positive rate, and no mature permissive tool already doing it | A general-purpose engine (SAST, CVE database, DAST): integrate through an adapter or report import |
| It works offline or fails closed offline (`incomplete` or `skipped`, never `pass`) | It needs the network for its primary result: it must be opt-in, capability-declared and blocked by `--offline` |
| It needs no account, token or service operated by Luregate | Anything that talks to a hosted Luregate service is not accepted in the current milestones |
| It is tested in `npm test` with synthetic fixtures and no network | Live-only validation: `community` level at most until evidence is recorded |

Extensions are accepted in this repository when they are small, documented and parity-tested (the [`kits/`](../kits/) directory), or they live outside it and integrate through the published [JSON Schemas](json-schemas.md), the CLI exit codes and the [Agent JSON Contract](agent-json.md).

## Dependency policy

| Rule | Applies to |
| --- | --- |
| Zero runtime dependencies in `@luregate/core` and `@luregate/decoy`; `@luregate/cli` and `@luregate/catalog` depend only on pinned `@luregate/*` workspace packages | Workspace `package.json` files; a new runtime dependency needs an RFC |
| Development tools are pinned at the repository root (`ajv`, `esbuild`, `typescript`, UI build assets) and never reach distributed packages | Root [`package.json`](../package.json) |
| Node.js 22 or 24; `npm ci --ignore-scripts` for reproducible installs | `engines`, [`ci.yml`](../.github/workflows/ci.yml), [CONTRIBUTING.md](../CONTRIBUTING.md) |
| External scanners are never bundled, downloaded or auto-updated by Luregate; operators provision them, pin digests and own license compliance | [Scanner operations](scanner-operations.md#licenses-and-redistribution-rights) |
| Permissive engines first; LGPL engines as subprocess only; GPL and AGPL tools user-installed only and never in images; non-OSI rulesets never bundled | [License guide](coverage-map.md#license-guide) |
| Never install a package named by an untrusted repository; kits never run `npx --yes` for the CLI; GitHub Actions pinned by commit SHA | [Extension trust](architecture.md#extension-trust), [`kits/`](../kits/) |
| No telemetry, update checks or implicit remote services; operator-configured exports are explicit | [Events and observability](architecture.md#events-and-observability) |

## Deprecation policy

Versioned contracts and their current values are listed in [json-schemas.md](json-schemas.md#version-fields-and-disambiguation). The rules:

1. **Within a version, changes are additive.** Configuration schemas are strict (`additionalProperties: false`) so unknown keys fail fast; report and alert schemas accept additive fields but keep every documented field, type and enum. Removing or retyping a field is a new version.
2. **Breaking changes require a new version and a migration path.** Precedent: configuration `1.0` was introduced alongside `luregate config migrate` (a dry-run preview) while `0.1.0` remains the check-runner format. A new `CheckReport` or `DecoyAlertPayload` version ships with a schema and compatibility tests before any producer emits it.
3. **CLI exit codes `0`, `1`, `2` and the Agent JSON Contract header are contracts.** They change only with a new `contractVersion` and an RFC.
4. **Announce, document, wait, remove.** A deprecation is announced in the release notes and in the affected document with its replacement, then kept for a deprecation window before removal. *Proposed target, not yet a commitment:* at least two minor releases or 90 days, whichever is longer, for CLI flags and configuration versions. Scanner adapters follow the [support-level removal conditions](support-levels.md#level-definitions) instead.
5. **Removed IDs fail closed.** An unregistered scanner or check ID produces `incomplete`, never a silent pass, so a stale configuration is visible after a removal.
6. **Third-party drift is not a Luregate deprecation.** When an upstream scanner changes its format, the adapter fails closed until re-verified; the [support level](support-levels.md) is updated first.

## Security reporting

Security issues are **not** handled through the public proposal process. [SECURITY.md](../SECURITY.md) defines the only accepted channel:

- Report through [GitHub private vulnerability reporting](https://github.com/VincentCotella/luregate/security/advisories/new). Keep sensitive details out of public issues, discussions and pull requests.
- Include the affected commit, component, the expected security boundary, the observed impact and a minimal reproduction using synthetic data. Remove credentials, customer records and private infrastructure details from logs.
- Test only in environments you own or have explicit permission to assess.
- Coordinate disclosure with the maintainers through the private advisory.

`SECURITY.md` does not publish response timelines. The following are **proposed targets for the maintainers to adopt, not current commitments**: acknowledge a report within 3 business days; share an initial assessment within 10 business days; aim for a fix or mitigation within 90 days for issues reachable in a default configuration, informing the reporter and agreeing on disclosure jointly when more time is needed. An advisory is published once a fix is available or by agreement with the reporter. Adding these targets to `SECURITY.md` follows the normal pull-request process once the maintainers agree on them.

## Changes to this document

This document was introduced by [Milestone 6](../ROADMAP.md#6--open-the-extension-ecosystem) and changes through pull requests. Additions that create new maintainer obligations (timelines, support windows) stay labeled *proposed* until a maintainer accepts them in the pull request.
