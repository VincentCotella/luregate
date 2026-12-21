# Access Review Kit · Luregate

Reusable GitHub Actions example ([access-review.yml](./access-review.yml)) for comparing the synthetic `demo-invoices` access-review selection on a pull request without secrets and without ever checking out or executing PR code.

Use the [local comparison guide](../../docs/access-comparison.md) to reproduce the review before installing this workflow. The workflow itself must be reviewed and protected. A pull request can propose edits to a workflow triggered by that event.

## Security Model

- **Trigger:** `pull_request` only. Never use `pull_request_target` (or `workflow_run`) to run this check.
- **Permissions:** Workflow-level `permissions: {}` and job-level `permissions: { contents: read }`.
- **Secrets:** None. No `secrets.*` or `github.token` references are used.
- **Pinned actions:** Only the exact 40-character commit SHAs already pinned in [.github/workflows/ci.yml](../../.github/workflows/ci.yml):
  - `actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803` (`v6.1.0`) with `persist-credentials: false` and `fetch-depth: 0`
  - `actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38` (`v6.5.0`) with `node-version: "22.24.0"` and `package-manager-cache: false`
- **Trusted base checkout only:** Checks out strictly `github.event.pull_request.base.sha`, asserts `HEAD` matches `BASE_SHA`, and runs `npm ci --ignore-scripts && npm run build` exclusively on that trusted base commit.
- **Head commit object only (no checkout):** If `HEAD_SHA` is missing from the local object database, runs `git fetch --no-tags --no-recurse-submodules origin "refs/pull/${PR_NUMBER}/head"` without checking out, merging, or executing any file from the PR head.
- **Safe shell handling:** No `${{ ... }}` expressions appear inside any `run:` block. GitHub metadata (`base.sha`, `head.sha`, `number`) is passed through `env:`, validated (`^[0-9a-f]{40}$` / `^[0-9]+$`), and double-quoted on every use.
- **Local PostgreSQL only:** Resolves a single local bin directory containing executable `initdb`, `pg_ctl`, and `psql` binaries and exports `PG_BIN_DIR` via `$GITHUB_ENV` (no external database URL or service credentials).

## Scope & Authoritative Rule

This example is intentionally narrow:

- The [revision manifest](../../examples/demo-invoices/revision.json) selects the behavior to replay. Arbitrary application code changes are outside the comparison.
- **Predefined variants only:** `examples/demo-invoices/revision.json` selects one of the six predefined synthetic scenarios wired into [read-postgres.mjs](../../examples/demo-invoices/read-postgres.mjs) and [read-api.mjs](../../examples/demo-invoices/read-api.mjs):
  - `correct`
  - `api-leak`
  - `database-leak`
  - `missing-owner`
  - `unexpected-field`
  - `deny-all`
  Arbitrary custom code, SQL, or external targets are never accepted.
- **Base rule is authoritative:** Both base and head selections are evaluated against the approved synthetic access rule from the **trusted base commit** ([examples/demo-invoices/access-rule.json](../../examples/demo-invoices/access-rule.json) at `BASE_SHA`). A PR cannot relax or rewrite the rule used to grade itself.
- The CLI returns `incomplete` (exit 2) for missing or changed database and API readers, their tests, the evidence runner and its tests, seed or migrations used by the demo. Other files, including changes under `packages/`, are outside this integrity check. A proposed rule edit is reported separately. It blocks a pass but preserves findings against the base rule.
- **Static checks remain separate:** The demo comparison exercises disposable local PostgreSQL and loopback HTTP read observations. Static SQL and secret scanning remain separate (`luregate check --offline`).

## Exit Codes & Summary Output

The workflow runs:

```sh
node packages/cli/dist/bin.js compare --demo invoices --base "$BASE_SHA" --head "$HEAD_SHA" --markdown >> "$GITHUB_STEP_SUMMARY"
```

The command writes a structured Markdown summary to `GITHUB_STEP_SUMMARY`:

- A verdict header (`PASS` / `FAIL` / `INCOMPLETE`), resource (`invoices`), commit/scenario pair, and layer summary (Database and API base → head).
- A table listing every identity and layer (`Identity`, `Layer`, `Base`, `Head`, `HTTP`, `Gained / Lost rows`, `Fields / Violations`), escaping table-breaking characters.
- When `ruleChanged` is `true`, a separate `Proposed rule change — explicit review required` warning section stating that only the base rule was used and passing observations cannot silently approve a changed rule.
- A fenced `Replay` command without raw errors, payloads, tokens, or local paths.

The command's exit code is preserved verbatim and controls the job status:

| Exit code | Meaning | Job status |
| ---: | --- | --- |
| `0` | Pass (no access-review findings) | Success |
| `1` | Findings (access-review regression detected) | Failure |
| `2` | Incomplete (missing commit object, missing `PG_BIN_DIR` binaries, modified bench files, invalid selector, or setup failure) | Failure |

The workflow never sets `continue-on-error: true`, so both `1` (findings) and `2` (incomplete) fail the check.

## Limitations

### Fork Pull Requests

- On `pull_request`, GitHub runs the workflow without repository secrets and with read-only permissions. The workflow never checks out fork code.
- Repository settings such as "Require approval for first-time contributors" may hold execution until a maintainer approves the run.
- Force-pushes, closed PRs, or deleted forks can make `HEAD_SHA` unreachable when `refs/pull/${PR_NUMBER}/head` is fetched; in that case the workflow fails closed with exit `2` (`incomplete`).

### Private Repositories

- Because `actions/checkout` uses `persist-credentials: false`, the fallback `git fetch origin "refs/pull/${PR_NUMBER}/head"` carries no credentials. On private repositories, if `HEAD_SHA` is not already present locally after the base checkout, the fetch will fail and the workflow will exit `2` (`incomplete`).
- Operators on private repositories who need fallback fetching must provide a separate read-only fetch mechanism (still without checking out PR code and still without switching to `pull_request_target`).

### Shallow Clones

- `fetch-depth: 0` is required so the base commit history is complete. Removing `fetch-depth: 0` or running against a shallow checkout can cause missing `BASE_SHA` / `HEAD_SHA` commit objects or incomplete history, resulting in exit `2` (`incomplete`).
- The fallback fetch intentionally omits `--depth=1` so it does not introduce a `.git/shallow` graft boundary into a full checkout. On forks with very large divergent histories, fetching the full PR head ancestry can take longer.

### Local PostgreSQL (`PG_BIN_DIR`)

- The workflow checks `PG_BIN_DIR`, then `PATH`, then `/usr/lib/postgresql/<version>/bin` (highest version first) for a single directory containing executable `initdb`, `pg_ctl`, and `psql` binaries.
- `initdb` requires a non-root user (the GitHub-hosted `ubuntu-24.04` runner uses a non-root account).
- If local PostgreSQL server binaries are not preinstalled on the runner, the workflow fails closed with exit `2` rather than installing packages dynamically at runtime.

## Adoption & Local Verification

1. Once `compare --demo invoices` exists on your trusted base branch, copy [access-review.yml](./access-review.yml) to `.github/workflows/access-review.yml`.
2. Ensure the runner image provides local PostgreSQL server binaries (`initdb`, `pg_ctl`, `psql`), or set `PG_BIN_DIR`.
3. Never switch the trigger to `pull_request_target`.
4. Run the structural and offline shell tests locally:

```sh
node --test kits/access-review/access-review-kit.test.mjs
```

The same tests run in `npm test`.
