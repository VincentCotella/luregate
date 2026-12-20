# Bitbucket Pipelines Kit · Luregate

Drop-in Bitbucket Pipelines template ([bitbucket-pipelines.luregate.yml](./bitbucket-pipelines.luregate.yml)) pinned to the same immutable Node.js container digest (`node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070`) and `@luregate/cli` `0.1.0` as the GitLab CI kit.

> [!NOTE]
> **Verification status:** Bitbucket Pipelines execution has **not** been tested live in Bitbucket Cloud inside this repository. This kit is validated statically (structural parity against `kits/gitlab-ci/.gitlab-ci.luregate.yml`, POSIX `sh -n` syntax check, and isolated helper tests via `node --test`). Test it on a branch in your Bitbucket workspace before making it a required merge check.

## What It Does

1. Runs a single `luregate check` execution (`check . --markdown --sarif-out luregate.sarif --markdown-out luregate-report.md`) on pull requests and `main` pushes, printing the Markdown summary to the step log while exporting both **SARIF 2.1.0** (`luregate.sarif`) and **Markdown** (`luregate-report.md`) from the same run.
2. Preserves exact CLI exit codes (`0`, `1`, `2`) so rule failures (`exit 1`) and incomplete checks (`exit 2`) both fail the pipeline.
3. Declares both output files under step `artifacts:` so Bitbucket Cloud retains them even when the step fails.
4. Provides an optional custom pipeline (`luregate-staging-self-test`) bound to `deployment: staging` that runs `luregate self-test` against your staging decoy without placing `LUREGATE_TEST_SECRET` on the command line.

## Setup

1. Ensure a pinned `@luregate/cli` `0.1.0` distribution is available before the step runs (see [Pinned CLI Distribution](#pinned-cli-distribution)).
2. Copy [`bitbucket-pipelines.luregate.yml`](./bitbucket-pipelines.luregate.yml) to `bitbucket-pipelines.yml` at your repository root (or merge its `image`, `definitions.steps`, and `pipelines` entries into your existing `bitbucket-pipelines.yml`).
3. Enable Pipelines in your Bitbucket repository settings and run the gate on an existing pull request before enforcing merge checks on `main`.
4. To use the optional staging self-test, configure `LUREGATE_DECOY_URL` and secured `LUREGATE_TEST_SECRET` under **Repository settings → Deployments → staging**.

## Pinned CLI Distribution

`@luregate/cli` is not published on public npm yet, so this template intentionally disables unpinned `npx --yes @luregate/cli` downloads. Both steps pin `LUREGATE_CLI_VERSION="0.1.0"` inside the reusable `&luregate-cli-helper` script and resolve the CLI in this order:

1. Variable `LUREGATE_CLI_BIN` (for example, a pinned built binary or release artifact path).
2. A lockfile-installed local binary at `./node_modules/.bin/luregate` (installed in a prior trusted step from an internal registry or packed tarball).
3. A pre-installed `luregate` binary on `PATH` (for example, baked into a custom CI image).

The resolved CLI's `@luregate/cli` `package.json` must live in the resolved binary directory or its parent, or in `./node_modules/@luregate/cli/package.json` for a local install. Missing binaries, unverifiable package metadata, and versions other than `0.1.0` fail with exit code `2`.

## Exit Codes

| Exit code | Meaning | Pipeline outcome |
| --- | --- | --- |
| `0` | All configured checks passed (or staging self-test matched) | Step passes |
| `1` | Blocking security finding detected (or staging self-test failed/version mismatch) | Step fails; artifacts retained |
| `2` | Incomplete check, missing/unverifiable CLI, version mismatch, or missing staging variables | Step fails; artifacts retained |

Never append `|| true` to `run_luregate` — incomplete runs (`exit 2`) must remain visible failures rather than silently turning green.

## Artifacts and Retention

Both reports are declared on the gate step:

```yaml
artifacts:
  - luregate.sarif
  - luregate-report.md
```

Bitbucket Pipelines uploads declared step artifacts at the end of a step even when it exits non-zero (retaining them per Bitbucket Cloud policy, 14 days by default). Because both files come from one `luregate check` invocation, their findings and verdicts stay consistent without duplicate scanner runs.

## Staging Self-Test Configuration

The `custom.luregate-staging-self-test` pipeline uses `deployment: staging` and requires two deployment variables:

| Variable | Secured | Purpose |
| --- | --- | --- |
| `LUREGATE_DECOY_URL` | Recommended | Base URL of your isolated staging decoy service |
| `LUREGATE_TEST_SECRET` | **Yes (required)** | Shared secret authenticating `POST /decoy/self-test` |

The step checks that both variables are non-empty without printing either value, then runs:

```sh
run_luregate self-test --url "$LUREGATE_DECOY_URL" --expect-version "$BITBUCKET_COMMIT"
```

`luregate self-test` reads `LUREGATE_TEST_SECRET` directly from the process environment (never pass `--secret "$LUREGATE_TEST_SECRET"` on the command line). If your staging deployment reports a release tag or short SHA instead of the full Bitbucket commit hash, replace `"$BITBUCKET_COMMIT"` with your release variable.

## Security Notes: Untrusted PRs vs Protected Staging

- **Keep PR pipelines least-privileged:** Never add `LUREGATE_TEST_SECRET` or production credentials as repository-wide variables accessible to untrusted pull request pipelines. Scope them strictly to the protected `staging` deployment environment with Bitbucket deployment permissions.
- **No OS sandbox in this template:** `luregate check` without `--offline` follows `luregate.config.json`. If you only want offline native checks on untrusted PR code, pass `--offline` to `run_luregate check` and isolate network egress at the runner level (see [`docs/offline-isolation.md`](../../docs/offline-isolation.md)).
- **Secret scanners & git history:** Luregate's default `gitleaks` adapter runs with `--no-git`. If you enable custom history-scanning flags, add `clone: { depth: full }` on the gate step.
- **External scanners:** This template does not bundle external scanner binaries or vulnerability databases. See [`docs/scanner-operations.md`](../../docs/scanner-operations.md) for pinning, database age, licensing, and disconnected operation.

## Clean Removal

1. Remove the `Luregate Security Gate` merge check requirement from your Bitbucket branch restrictions (if enabled).
2. Delete `bitbucket-pipelines.yml` (or remove the `&luregate-gate`, `&luregate-staging-self-test`, and `luregate-staging-self-test` entries from your existing file).
3. Remove `LUREGATE_CLI_BIN`, `LUREGATE_DECOY_URL`, and `LUREGATE_TEST_SECRET` from your repository or `staging` deployment variables.
4. Optionally delete `luregate.config.json` if you are removing Luregate entirely.

## Shared Templates

`bitbucket-pipelines.luregate.yml` is generated from the shared templates in `packages/core/src/workflows.ts` (sharing pinned versions, the Node.js container digest, and CLI metadata verification with the GitHub Actions and GitLab CI kits). Regenerate with `npm run generate:workflows`, verify parity with `npm run check:workflows`, and run the parity test after editing:

```sh
npm run check:workflows
node --test kits/bitbucket-pipelines/bitbucket-kit.test.mjs
```
