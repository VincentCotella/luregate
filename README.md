<p align="center">
  <img src="./assets/banner.png" alt="Luregate — Gate what ships. Lure what probes." width="100%" />
</p>

# Luregate

[![CI](https://github.com/VincentCotella/luregate/actions/workflows/ci.yml/badge.svg)](https://github.com/VincentCotella/luregate/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**Can Bob read Alice’s invoices?** Luregate helps you catch broken access controls and exposed secrets before you deploy.

Run checks locally or in CI. Review the evidence, fix the problem yourself or with a coding assistant, then run the same checks again. No Luregate account required.

## Try the invoice demo

Use Node.js 22 or 24, npm and Git. The demo builds the CLI and runs locally with sample data.

```sh
git clone https://github.com/VincentCotella/luregate.git
cd luregate
npm ci --ignore-scripts
npm run demo
```

**The first `DELIVERY BLOCKED` is intentional.** A sample migration allows any signed-in user to read invoices, and a server secret appears in a browser-facing variable.

Watch what happens when the developer blocks **everyone**. The check still fails because Alice needs her own invoices. The next revision restores access for the owner and removes the exposed secret.

The three revisions above use static SQL analysis. To see which invoices each user can actually read, [run the same three policies on local PostgreSQL with pgTAP](docs/invoice-evidence.md).

To reproduce a leak where Bob gets HTTP 200 in both versions, [run the combined PostgreSQL and API demo](docs/invoice-evidence.md#verify-database-and-api-reads-together). The `api-leak` scenario shows Bob only his own invoice in PostgreSQL and both invoices through the local API.

Run `node packages/cli/dist/bin.js compare --demo invoices` for a [side-by-side comparison](docs/access-comparison.md) on local PostgreSQL. Exit 1 is expected for this leak. Add `--json > compare.json` and open **Access diff** in the local UI to inspect the changes.

A separate HTTP example compares the status codes returned by two local routes.

| Request | Broken route | Fixed route |
| --- | --- | --- |
| Bob requests Alice’s invoice | 200 OK | 403 Forbidden |
| Alice requests her own invoice | — | 200 OK |
| A visitor requests Alice’s invoice | — | 403 Forbidden |

The demo prints only Bob’s result for the broken route. It finishes with an optional staging feature, [Decoy](#optional-staging-alerts).

## Open the local web UI

After installing dependencies, run `npm run ui:demo` for the broken invoice example or `npm run ui -- ../my-app` for a configured project. With the CLI installed, use `luregate ui ../my-app`.

Open the full private URL printed in your terminal. The server listens on `127.0.0.1` and the page runs Gate's built-in offline checks when opened. Search or filter findings by status or severity, and select a finding to open structured insights (impact, verification scope, remediation steps, verify command and a copyable fix prompt when available) with modal navigation. After editing your project, choose **Run checks** to refresh the report and view an in-memory comparison against the previous run; if coverage shrinks or becomes incomparable, the UI flags it instead of assuming a finding was fixed. **Export JSON** saves a local copy that can include project paths and evidence. Review it before sharing.

The UI does not run HTTP checks, external scanners or live database tests. **Coverage** shows what ran. Use `luregate check` for the full configured workflow. Press Ctrl+C in the terminal to stop the server.

## Check your own project

From the Luregate checkout, point the CLI at a separate local repository. Replace the example path with yours.

```sh
app=../my-app
node packages/cli/dist/bin.js init "$app"
```

Review the proposed configuration, coding assistant instructions and GitHub workflow. The preview writes nothing. For private Supabase tables, see the [table setup example](#cli-commands) before applying. If the plan fits your project, apply it and run Gate, the pre-deployment checker.

```sh
node packages/cli/dist/bin.js init "$app" --apply
node packages/cli/dist/bin.js check "$app"
```

For local checks only, run `node packages/cli/dist/bin.js check "$app" --offline`. Project settings cannot override this flag. Gate skips optional scanners and marks blocked required scanners and HTTP checks as incomplete. See [offline checks and isolation](docs/offline-isolation.md) for the limits of this mode.

**Read the Check coverage section.** With the default Supabase setup, the secret scan can pass while static SQL analysis still needs configuration. Declare private tables and their owner columns to inspect RLS policies. Configure test routes and identities to compare HTTP status codes. Gate reports live database tests separately as `not run`.

| Exit code | What to do |
| --- | --- |
| `0` Passed | Review the scope. Optional tools may have been skipped. |
| `1` Failed | Review each finding and its evidence. Fix the cause and rerun `check`. |
| `2` Incomplete | Resolve the configuration or execution problem and rerun before relying on the result. |

Using a coding assistant? Give it the suggested fix and ask it to preserve existing tests and access rules. Review the diff and rerun the check. The [agent guide](docs/agent-guide.md) covers JSON output, staged files and removal.

<a id="4-modular-levels-enable-only-what-you-need"></a>

## What Gate can tell you

- **Secrets** — The built-in offline scan looks for known secret patterns in supported files, including public environment variables and MCP configuration. It can miss unfamiliar formats or files outside its scope.
- **Database access** — For a declared Supabase/PostgreSQL table, Gate inspects migration SQL for row-level security (RLS) rules on reads. A passing static check does not establish what a deployed database allows.
- **API access** — For configured `GET` or `HEAD` routes, `luregate check` compares HTTP status codes for the owner, another test user and an anonymous visitor. Only the bundled invoice demo (`verify` and `compare`) checks response bodies. These commands cover reads.

The [offline benchmark](docs/accuracy.md) records the results for 24 labeled cases and the four verdicts that changed. External scanners and HTTP checks may use the network. See the [configuration guide](docs/configuration.md) and [coverage proposal](docs/coverage-map.md) for configuration details and planned work.

## Test organization boundaries

The [tenant examples](examples/demo-tenants/README.md) test membership changes, administrator scope and cross-organization reads on disposable PostgreSQL. Write checks require an explicit `--disposable` flag and an isolated Linux network namespace. No external database is accepted.

## CLI commands

[Preview and review a read rule](docs/access-rule.md#review-a-local-rule) from a Supabase migration and a Next.js GET route. The CLI writes an approved rule only with explicit confirmation. Live execution currently covers the invoice demo. [Compare imported observations](docs/local-observations.md) from two revisions against one approved rule, then inspect the report in **Access diff**. Imported files are unauthenticated.


For Supabase, specify the private table and its owner column during initial setup. This example previews the plan for an `invoices` table owned through `user_id`. Add `--apply` after reviewing it.

```sh
node packages/cli/dist/bin.js init "$app" --stack supabase --table invoices --owner user_id
```

Use configuration version `0.1.0` for `check`. Version `1.0` supports inspection only.

```sh
node packages/cli/dist/bin.js doctor "$app"
node packages/cli/dist/bin.js check "$app" --markdown \
  --markdown-out report.md --sarif-out luregate.sarif --json-out report.json
```

For GitLab, add `--gitlab-sast-out gl-sast-report.json` to the same check. The [GitLab kit](kits/gitlab-ci/README.md) collects the SAST report alongside Markdown and SARIF.

For pre-staged scanner data, use [`--scanner-db-age`](docs/scanner-operations.md#require-fresh-scanner-data-at-check-time) to check metadata freshness before the scanner starts.

Gate can also run Gitleaks, Betterleaks, Trivy, Opengrep, Semgrep and Nuclei, import pre-generated scanner reports (`luregate import`), and build or verify release evidence manifests (`luregate release attest` / `luregate release verify`). See the [GitHub Actions](kits/github-actions/README.md), [GitLab CI](kits/gitlab-ci/README.md), [Bitbucket Pipelines](kits/bitbucket-pipelines/README.md), [OCI images](kits/oci/README.md) and [Git hooks](docs/hooks.md) guides.

For editors that support MCP over stdio, [`luregate mcp --root ../my-app`](docs/local-mcp.md) exposes workspace detection, offline checks, and configuration validation and explanation. The server requires an explicit project directory and offers read-only tools.

## Optional staging alerts

Decoy runs separately from Gate. It uses synthetic credentials and decoy endpoints to flag unexpected activity in staging. In the demo, ten repeated events produce one alert. An alert warrants investigation because an authorized test can also trigger it.

The [Decoy CLI](docs/decoy-scaling.md) uses one in-memory replica. It refuses to start if `LUREGATE_DECOY_REPLICAS` requests more. See the [staging deployment guide](kits/staging-docker/README.md) for setup, isolation and self-tests, plus additional deployment kits for [Caddy](kits/caddy/README.md), [systemd](kits/systemd/README.md), [Kubernetes](kits/kubernetes/README.md), [Helm](kits/helm/luregate-decoy/README.md) and [Edge routing](docs/edge-routing.md). Live binary, cluster and native Edge runtime validations remain pending in the [roadmap](ROADMAP.md).

[Architecture](docs/architecture.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License](LICENSE)

Documentation: [Offline isolation](docs/offline-isolation.md) · [Scanner reports](docs/scanner-reports.md) · [JSON schemas](docs/json-schemas.md) · [CI ingestion](docs/ci-ingestion.md) · [Release verification](docs/release-verification.md) · [OCI images](docs/oci-images.md) · [Scanner DB age](docs/scanner-db-age.md) · [Agent matrix](docs/agent-matrix.md) · [Comparison benchmark](docs/comparison-benchmark.md) · [Test receipt](docs/test-receipt.md) · [Decoy observability](docs/decoy-observability.md) · [Decoy outages](docs/decoy-outages.md) · [Decoy staging scenarios](docs/decoy-staging-scenarios.md) · [Event to regression](docs/event-to-regression.md) · [Adapter guide](docs/adapter-guide.md) · [Adapter protocol pilot](docs/adapter-protocol.md) · [Support levels](docs/support-levels.md) · [Governance](docs/governance.md) · [Local MCP](docs/local-mcp.md) · [Edge routing](docs/edge-routing.md) · [Field pilot (optional)](docs/field-pilot.md)
