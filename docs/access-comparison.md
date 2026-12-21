# Compare invoice reads

Run in a trusted Luregate checkout with Node.js 22+, Git and local PostgreSQL server tools. Set `PG_BIN_DIR` to a directory containing `initdb`, `pg_ctl` and `psql` if needed. Run as an unprivileged user.

```bash
npm ci --ignore-scripts
npm run build
cli=packages/cli/dist/bin.js
node "$cli" compare --demo invoices
```

The default pair is `correct` → `api-leak`. **Exit 1 is expected.** Bob's database read remains isolated, while the API returns Alice's invoice in addition to his own. HTTP remains 200. This identifies the observation that changed and leaves the cause open. Each side uses a fresh database and loopback server with the same trusted seed, sessions for the same actors and the same [approved rule](../examples/demo-invoices/access-rule.json).

```bash
# An unchanged violation still fails
node "$cli" compare --demo invoices --base-scenario api-leak --head-scenario api-leak
# Removing all access still fails
node "$cli" compare --demo invoices --base-scenario api-leak --head-scenario deny-all
# Removing only the unintended access passes
node "$cli" compare --demo invoices --base-scenario api-leak --head-scenario correct
```

The six scenario names are `correct`, `api-leak`, `database-leak`, `missing-owner`, `unexpected-field` and `deny-all`. See [how observations are made](invoice-evidence.md#verify-database-and-api-reads-together). Supply both selectors or neither, do not mix Git commits with scenario names, do not repeat flags, and choose at most one of `--json` or `--markdown`. Invalid or duplicate arguments exit 2 (`outcome: "error"`) without replaying either side. Exit 0 requires a compliant head and complete evidence on both sides. Exit 1 reports a violation in the head. Exit 2 covers invalid arguments, incomplete evidence or a rule proposal that still requires review.

## Compare local commits

Run from the trusted base checkout. Each commit needs a tracked [revision.json](../examples/demo-invoices/revision.json), for example `{"scenario":"api-leak"}`. The selectors are the only application inputs taken from the two commits. Git mode checks that both contain the trusted adapters, tests, seed and relevant migrations. It reads local objects without checking out either tree. No proposed JavaScript or SQL is executed. A general app change outside the demo is invisible to this comparison.

```bash
node "$cli" compare --demo invoices --base HEAD --head HEAD --markdown
```

Replace the second `HEAD` with the local commit to review. A missing commit, removed test, modified adapter or changed seed yields incomplete evidence. The trusted rule must match the base. An edited head rule sets `ruleChanged`, turns a passing observation into exit 2 (`incomplete`), and keeps any violation under the base rule at exit 1 (`fail`). Review the proposed rule separately. The original expectations still determine findings.

`--markdown` emits a structured summary suited for pull-request review and GitHub Actions job summaries (used by the [GitHub Actions example](../kits/access-review/README.md)):

- Verdict header (`PASS` / `FAIL` / `INCOMPLETE`), resource (`invoices`), commit/scenario pair, and Database vs API base → head status summary.
- Markdown table covering each identity and layer (`Identity`, `Layer`, `Base`, `Head`, `HTTP`, `Gained / Lost rows`, `Fields / Violations`), including unexpected or missing rows, forbidden or unexpected fields, unchanged violations, and redacted incomplete reasons. Special Markdown table characters are escaped.
- When `ruleChanged` is `true`, a dedicated `#### Proposed rule change — explicit review required` section explaining that only the base rule was used and passing observations cannot silently approve a changed rule.
- A fenced `Replay` command without raw errors, payloads, tokens, or local paths.

## Inspect the results

```bash
node "$cli" compare --demo invoices --json > compare.json
npm run ui:demo
```

Open the private local URL and choose **Access diff** to load the JSON file in memory. Treat imported files as unauthenticated input. Reproduce the result in a trusted checkout before relying on it.

The JSON envelope uses `contractVersion: "1.0"` and includes the scenario names, resolved SHA values in Git mode, status, exit code, outcome and replay command. Under `comparison`, `base` and `head` show each side against the rule. The `changes` entries compare observed row IDs, fields and HTTP statuses per actor and layer. A gained row can restore legitimate access. A lost row can remove a leak. Inspect both verdicts. If a pair cannot be compared, its empty deltas do not establish isolation. If execution fails before evaluation, `comparison` is null and `error` carries a redacted code (such as `MISSING_PREREQUISITES`, `CLUSTER_ERROR`, `CLEANUP_ERROR`, `QUERY_FAILED`, `DEMO_NOT_AVAILABLE`, `RULE_LOAD_FAILED`, `INVALID_REVISION`, `INVALID_MANIFEST`, `HARNESS_MISMATCH`, `HARNESS_REDUCED`, `OBSERVATION_FAILED` or `INVALID_ARGUMENTS`) with an actionable message. No raw errors, payloads, bearer tokens or local paths are included.
