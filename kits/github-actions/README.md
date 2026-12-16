# GitHub Actions Kit · Luregate

Two least-privilege workflows pinned to exact dependency references (verified 40-character action commit SHAs, `ubuntu-24.04` runner, Node.js `22.24.0`, and `@luregate/cli` `0.1.0`):

1. **[luregate-pr.yml](./luregate-pr.yml)** — Runs on every PR and `main` push:
   - Uses default-deny workflow permissions (`permissions: {}`) and grants only `contents: read` to the `security-gate` job (no `pull-requests: write`).
   - Checks out full history (`fetch-depth: 0`, `persist-credentials: false`) and flags PRs that edit `luregate.config.json`, `supabase/tests/**`, `AGENTS.md`, or `.github/workflows/luregate*.yml`.
   - Explicitly surfaces unavailable comparison commits (`BASE_SHA` / `HEAD_SHA`) in `GITHUB_STEP_SUMMARY`, workflow error annotations, and exits with code `2` instead of silently ignoring failed diffs.
   - Runs the pinned Luregate CLI (`check . --markdown`) and publishes the summary to `GITHUB_STEP_SUMMARY`, failing on both exit code `1` (rule failed) and `2` (incomplete check).
2. **[luregate-staging.yml](./luregate-staging.yml)** — Runs after a staging deploy:
   - Uses `permissions: {}` at workflow level and `contents: read` on `decoy-self-test`, passing `inputs.release_version` safely through an environment variable.
   - Calls `luregate self-test` against the isolated decoy service using `LUREGATE_TEST_SECRET`.
   - Verifies the deployed release version and test-collector delivery (zero noise on the operational channel).

## Pinned CLI Distribution

`@luregate/cli` is not published on public npm yet, so these workflows intentionally disable unpinned `npx --yes @luregate/cli` downloads. Both workflows pin `LUREGATE_CLI_VERSION: "0.1.0"` and resolve the CLI in this order:

1. Repository variable `vars.LUREGATE_CLI_BIN` (for example, a pinned built binary or release artifact path).
2. A lockfile-installed local binary at `./node_modules/.bin/luregate` (installed in a prior trusted step from an internal registry or packed tarball).
3. A pre-installed `luregate` binary on `PATH` (for example, baked into a self-hosted runner image).

The CLI must be provisioned before the job runs. Its `@luregate/cli` package.json must be in the resolved binary directory or its parent, or in the local package for a node_modules installation. Missing binaries, unverifiable versions and versions other than `0.1.0` fail with exit code `2`.

## Rollout Checklist

1. Provide a pinned `@luregate/cli` `0.1.0` distribution (via `vars.LUREGATE_CLI_BIN`, a lockfile-pinned install step, or a runner image).
2. Copy `luregate-pr.yml` into `.github/workflows/` (or run `luregate init --apply`).
3. Observe the first report on an existing PR.
4. Require `Luregate Security Gate` in your `main` branch protection rules.
5. Ensure no external auto-deploy bypasses branch protection.

## Shared Templates

Both workflow files are generated from the shared templates in `packages/core/src/workflows.ts`, and `luregate-pr.yml` matches the workflow installed by `luregate init --apply` byte for byte. After editing shared templates in this repository, regenerate the kits with `npm run generate:workflows` and verify parity with `npm run check:workflows`.
