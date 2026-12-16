# GitLab CI Kit · Luregate

Drop-in GitLab CI template ([.gitlab-ci.luregate.yml](./.gitlab-ci.luregate.yml)) pinned to an immutable Node.js container digest (`node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070`) and `@luregate/cli` `0.1.0` that:

1. Runs a single `luregate check` execution (`check . --markdown --sarif-out luregate.sarif --markdown-out luregate-report.md`), printing the Markdown summary to the job log while exporting both **SARIF 2.1.0** (`luregate.sarif`) and Markdown (`luregate-report.md`) artifacts from the same report.
2. Fails the pipeline directly on rule failure (`exit 1`) **and** incomplete checks (`exit 2`), while preserving both artifacts via `artifacts.when: always`.
3. Runs `luregate self-test` against your staging decoy when `LUREGATE_DECOY_URL` and `LUREGATE_TEST_SECRET` CI variables are configured.

## Pinned CLI Distribution

`@luregate/cli` is not published on public npm yet, so this template intentionally disables unpinned `npx --yes @luregate/cli` downloads. Both jobs pin `LUREGATE_CLI_VERSION: "0.1.0"` and resolve the CLI in this order:

1. CI variable `LUREGATE_CLI_BIN` (for example, a pinned built binary or release artifact path).
2. A lockfile-installed local binary at `./node_modules/.bin/luregate` (installed in a prior trusted step from an internal registry or packed tarball).
3. A pre-installed `luregate` binary on `PATH` (for example, baked into a custom CI image).

The CLI must be provisioned before the job runs. Its `@luregate/cli` package.json must be in the resolved binary directory or its parent, or in the local package for a node_modules installation. Missing binaries, unverifiable versions and versions other than `0.1.0` fail with exit code `2`.

## Shared Templates

`.gitlab-ci.luregate.yml` is generated from the shared templates in `packages/core/src/workflows.ts` (sharing pinned versions and CLI metadata verification with the GitHub Actions kits and `luregate init`). Regenerate with `npm run generate:workflows` and verify parity with `npm run check:workflows`.
