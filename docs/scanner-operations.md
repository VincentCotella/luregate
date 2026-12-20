# External Scanner Operations

**Milestone 3 · Portable CI & offline operations** · [Roadmap](../ROADMAP.md#3--ship-portable-ci) · [Scanner Report Contracts](scanner-reports.md) · [Offline Isolation](offline-isolation.md) · [Configuration](configuration.md)

Operational guidance for pinning, updating, licensing, and running the six external scanner integrations supported by Luregate (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`).

Luregate does **not** bundle or download these binaries or their databases automatically. Operators own binary provisioning, update cadence, database freshness, license compliance, and runtime isolation.

## Pinned versions and verification status

Only the single pinned version listed per scanner below has been verified offline inside this repository (under `bwrap --unshare-net --clearenv` against disposable synthetic files). Full SHA-256 checksums, capture commands, and exit codes are recorded in [`docs/scanner-reports.md`](scanner-reports.md#capture-provenance-parameters-and-exit-statuses).

| Scanner | Verified version | Default adapter args (`scanners.ts`) | Adapter capability flags | Offline verification status |
| --- | --- | --- | --- | --- |
| `gitleaks` | `v8.30.1` | `detect --source <targetDir> --no-git --report-format json --report-path <out>` | `fs: read`, `network: true`, `env: false` | Empty run used exact default args; finding capture added `--config` on benign markers. Git history and built-in ruleset detections not exercised. |
| `betterleaks` | `v2.0.3` | Version-aware: `2.x` uses `--output <out> <targetDir>`; `0.x`/`1.x` retains legacy `detect --source ...` | `fs: read`, `network: true`, `env: false` | Verified on two isolated local files (`EXT-BETTERLEAKS-OK` and redacted finding). Git history, built-in rules, and real partial scans remain unverified. |
| `trivy` | `v0.77.0` | `fs --scanners vuln,misconfig --format json --output <out> <targetDir>` | `fs: read`, `network: true`, `env: false` | Parser compatible on offline `--scanners misconfig` with custom Rego checks. Default `--scanners vuln,misconfig` fails offline without a pre-seeded vuln DB; `Vulnerabilities[]`, `Results[].Secrets[]`, and `EXCEPTION` were not captured offline. |
| `opengrep` | `v2.2.0` | `scan --json --output <out> <targetDir>` | `fs: read`, `network: true`, `env: false` | Parser compatible with explicit `--config`. Default args omit `--config` (exits `2` offline). Rejects `--metrics=off`. |
| `semgrep` | `1.190.0` | `scan --json --output <out> <targetDir>` | `fs: read`, `network: true`, `env: false` | Parser compatible with explicit `--config`. Default args omit `--config` (exits `2` offline with `SEMGREP_SEND_METRICS=off`). Accepts `--metrics=off --disable-version-check`. |
| `nuclei` | `v3.11.1` | `-u <targetUrl> -jsonl -o <out> -rl 10 -etags dos,fuzz,intrusive` | `fs: none`, `network: true`, `env: true` | Parser compatible on local `file`-protocol inert markers only. Live HTTP/network scans and default staging flags were not tested in this repository. |

> [!NOTE]
> The `network` flag in `packages/core/src/checks/scanners.ts` is **metadata**, not an OS sandbox. Only `luregate check --offline` / Core `offline: true` blocks subprocess execution at the application level, and OS-level isolation still requires a restricted runner (see [`docs/offline-isolation.md`](offline-isolation.md)).

Do **not** assume compatibility with unverified releases (for example Betterleaks `v1.10.1` or newer major releases).

## Scanner updates and pinning

1. **Pin immutable artifacts:** Install each scanner from a specific version and verify its SHA-256 digest against upstream checksums or package metadata (never use floating `:latest` tags or unpinned curl-pipe-shell scripts in CI).
2. **Upgrade one scanner at a time:** Bump one binary per change so regressions, exit-code changes, or new warning formats are immediately attributable.
3. **Check CLI flag and schema drift before rollout:** Real upstream releases regularly break assumptions:
   - Betterleaks `v2.0.3` rejects the legacy `--source` flag (exit `126`) and replaced the JSON array output with a `schema_version: "1"` envelope.
   - Opengrep `v2.2.0` rejects `--metrics=off` (`unknown option '--metrics'`), whereas Semgrep `1.190.0` accepts it.
   - Both Opengrep and Semgrep exit `0` on findings by default, and fail closed as `EXT-<TOOL>-ERR` on exit codes other than `0` or `1`.
4. **Re-verify offline against sanitized captures:** After bumping a version, capture new outputs offline in `bwrap --unshare-net --clearenv` using inert synthetic fixtures, update [`docs/scanner-reports.md`](scanner-reports.md#updating-fixtures), and run:
   ```sh
   npm run build
   npm run typecheck
   node --test packages/core/dist/scanner-reports.test.js packages/core/dist/scanner-report-compatibility.test.js packages/core/dist/scanner-runner.test.js
   npm test
   ```

## Database, ruleset, and template age

Separate **scanner binary version** from **detection content age**. A pinned binary running stale databases or rules silently reduces coverage.

| Scanner | External data / rules | Update considerations |
| --- | --- | --- |
| `gitleaks` | Built-in rules compiled into binary, or custom TOML via `--config` | Rules change with binary upgrades unless you version and pin your own TOML ruleset. |
| `betterleaks` | Built-in rules compiled into binary, or custom TOML via `--config` | Note: `v2.0.3` rejects `rules.secretGroup` / `rules.secret_group` in strict custom TOML configs. |
| `trivy` | Vulnerability DB (`trivy-db`), Java DB (`trivy-java-db`), and misconfig checks bundle (or local Rego checks) | Pre-populate `--cache-dir` in an online build step and record the DB `UpdatedAt` timestamp from metadata. Vulnerability DBs age quickly (often hours to days). |
| `opengrep` | Local YAML rulesets via `--config` (community, internal, or pinned git repo) | Pin ruleset repository commit SHA or archive checksum; default adapter args do not fetch rules offline. |
| `semgrep` | Local YAML rulesets via `--config` or Semgrep Registry (online) | Pin ruleset versions/digests. Unauthenticated offline runs emit `"requires login"` in `extra.fingerprint` / `extra.lines`. |
| `nuclei` | `nuclei-templates` directory (or custom local YAML templates via `-t`) | Pin a specific `nuclei-templates` release tag/commit SHA and disable auto-updates (`-duc`). |

### Recommended staleness tracking

Until automated enforcement exists in Luregate, track freshness in your own CI/build pipeline:

- Record the **binary version + SHA-256**, **DB/template tag or commit SHA**, and **fetch timestamp** alongside each CI image or cache artifact.
- Define an explicit max-age budget per data type (for example, vulnerability DBs refreshed daily/weekly and SAST rules/templates reviewed on a scheduled cadence) and fail the **image/cache build job** if a refresh stops succeeding.
- Never silently pass a scan when a DB download fails; use `required: true` so execution errors report `incomplete` (`exit 2`).

> [!IMPORTANT]
> **Not yet enforced by Luregate:** Luregate does **not** currently inspect Trivy DB `UpdatedAt`, Nuclei template commit age, or ruleset timestamps, and does **not** enforce automated max-age gates.

## Licenses and redistribution rights

The table below summarizes the general license family for the **core upstream repositories** as an operational starting point only. **This is not legal advice.** Before bundling any scanner binary, container layer, ruleset, or vulnerability database into a shared, commercial, or redistributed OCI image, inspect the exact `LICENSE` and `NOTICE` files at the pinned upstream release tag with your legal or compliance team.

| Scanner | Core engine repository & general license family | Rules / DB / companion redistribution notes |
| --- | --- | --- |
| `gitleaks` | `gitleaks/gitleaks` — MIT | Core CLI is MIT. Companion wrappers (such as `gitleaks-action`) have separate terms/licensing; verify if you use them. |
| `betterleaks` | `betterleaks/betterleaks` — MIT | Verify the `LICENSE` file in the pinned release tag and any third-party rules you add. |
| `trivy` | `aquasecurity/trivy` — Apache-2.0 | `trivy-db` / `trivy-java-db` are distributed under Apache-2.0; inspect bundled notices and upstream vulnerability feed attribution before redistributing mirrors or OCI database layers. |
| `opengrep` | `opengrep/opengrep` — LGPL-2.1 | Engine carries LGPL-2.1 obligations (including notice/source obligations when distributing modified or combined images). Auxiliary rule repositories may carry separate, stricter licenses. |
| `semgrep` | `semgrep/semgrep` — LGPL-2.1 | **Important ruleset distinction:** `semgrep/semgrep-rules` uses the **Semgrep Rules License v1.0** (not a standard open-source license): it permits internal business use, restricts redistribution / managed services / competing products, and some third-party rules carry their own licenses (e.g. AGPL-3.0). Do not bundle Semgrep Registry rules into redistributed images without legal review. |
| `nuclei` | `projectdiscovery/nuclei` — MIT | `projectdiscovery/nuclei-templates` is MIT, but verify individual template headers and upstream notices if you mix in third-party template packs. |

General precautions for shared or published OCI images:

- Keep each tool's copyright, `LICENSE`, and `NOTICE` files intact in the image.
- Keep **engine binaries** separate from **proprietary or restricted rulesets** (mount internal or license-restricted rules at runtime rather than baking them into public images).
- Prefer pointing users to official upstream checksums/downloads when redistribution terms are unclear (for example, `semgrep-rules`).

## Disconnected and air-gapped operation

### Option A: Application-level offline check (`luregate check --offline`)

Run `luregate check --offline` when you want Luregate to enforce zero subprocess probes, zero external scanner invocations, and zero outbound HTTP calls from `luregate`:

- Native static checks (`secrets`, `rls`) and `luregate check --staged` continue to run.
- `api-auth` emits `AUTH-00` (`incomplete`).
- External scanners are never probed or executed: required entries emit `EXT-<TOOL>-OFFLINE` (`incomplete`); optional entries emit `EXT-<TOOL>-OFFLINE` (`skipped`, never counted as passing).
- Combine with an OS network namespace or firewall for hard isolation — see [`docs/offline-isolation.md`](offline-isolation.md) for the exact Linux verification harness.

### Option B: Running pre-staged external scanners offline

When running external scanners inside an air-gapped runner **without** `--offline`, pre-stage binaries and data inside an online build step, mirror them into your isolated environment, and configure `extraArgs` (and environment variables) to suppress network access and telemetry:

| Scanner | Pre-staged offline data | Key offline / no-telemetry flags (for `extraArgs` or env) |
| --- | --- | --- |
| `gitleaks` | Binary (plus optional local `--config <rules.toml>`) | Default adapter already passes `--no-git`; avoid remote configs. |
| `betterleaks` | Binary (plus optional local `--config <rules.toml>`) | Verify `--version` matches `2.x` before enabling. Do not copy legacy `--source` flags. |
| `trivy` | Pre-seeded `--cache-dir <path>` containing `trivy-db` (and `trivy-java-db` if scanning Java) or local Rego checks | `--offline-scan`, `--skip-check-update`, `--cache-dir <path>`; add `--skip-db-update` only **after** seeding the cache (`v0.77.0` exits `1` if `--skip-db-update` is passed on an empty cache). |
| `opengrep` | Local rules YAML/dir | `--config <local-rules-path>` (do **not** pass `--metrics=off`, which `v2.2.0` rejects). |
| `semgrep` | Local rules YAML/dir | `--config <local-rules-path>`, `--metrics=off`, `--disable-version-check` (and `SEMGREP_SEND_METRICS=off`). |
| `nuclei` | Local templates dir | `-t <local-templates-path>`, `-duc` (disable update check), `-ni` (disable interactsh). Note that Nuclei is intended for an explicitly scoped staging URL; network targets must remain reachable inside the allowed staging zone only. |

Keep `required: true` on mandatory scanners so a missing binary, expired cache, or missing local ruleset surfaces as `incomplete` (`exit 2`) instead of a silent pass.

## Not yet implemented (Milestone 3 planned work)

The following items from [`ROADMAP.md`](../ROADMAP.md#3--ship-portable-ci) are **not** implemented yet:

- **Signed core, full, and Decoy OCI images with SBOMs** and immutable published image references.
- **Automated database/template max-age enforcement** inside Luregate.
- **External report import CLI / generic SARIF ingestion** and validated DefectDojo reimport workflows.
- **Automatic generation of Bitbucket Pipelines templates** from `packages/core/src/workflows.ts`.
