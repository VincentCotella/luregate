# Which invoices can Alice and Bob read?

Removing a permissive policy stops Bob from reading Alice’s invoice. It can also stop Alice from reading her own. This example compares Gate’s static findings with six reads on a disposable PostgreSQL database for each of three policies.

## Run the comparison

Use a non-root account on a Unix system with Node.js 22+, npm, PostgreSQL server tools and the pgTAP extension for that PostgreSQL installation. The script starts its own server. It needs no database URL or Supabase account.

From the repository root, run

```sh
npm ci --ignore-scripts
npm run build
node examples/demo-invoices/verify-evidence.mjs
```

If the script cannot find the tools, set `PG_BIN_DIR` to the directory containing `initdb`, `pg_ctl` and `psql`. Add `--json` for machine-readable results.

```sh
PG_BIN_DIR=/usr/lib/postgresql/16/bin node examples/demo-invoices/verify-evidence.mjs --json
```

**Four failed assertions across the first two revisions are expected.** The comparison exits with `0` only when all three Gate verdicts and all 18 database results match the table below. Exit `1` indicates a mismatch, including an unexpected pass. Exit `2` indicates a usage, setup or execution error.

## What changed between revisions?

The [seed file](../examples/demo-invoices/supabase/seed.sql) gives Alice and Bob one invoice each. Both users assume the `authenticated` role. A visitor uses `anon`. The table shows row counts observed with PostgreSQL 18.7 and pgTAP 1.3.4. Bold numbers break the intended access rule.

| Reader and invoice | Expected rows | [Permissive](../examples/demo-invoices/revisions/01-broken-rls/supabase/migrations/001_invoices.sql) | [No read policy](../examples/demo-invoices/revisions/02-deny-all-rls/supabase/migrations/001_invoices.sql) | [Owner only](../examples/demo-invoices/revisions/03-fixed-rls/supabase/migrations/001_invoices.sql) |
| --- | ---: | ---: | ---: | ---: |
| 1. Alice reads hers | 1 | 1 | **0** | 1 |
| 2. Alice reads Bob’s | 0 | **1** | 0 | 0 |
| 3. Bob reads his | 1 | 1 | **0** | 1 |
| 4. Bob reads Alice’s | 0 | **1** | 0 | 0 |
| 5. Visitor reads Alice’s | 0 | 0 | 0 | 0 |
| 6. Visitor reads Bob’s | 0 | 0 | 0 | 0 |

1. **Permissive** — Gate flags `USING (true)` as `RLS-02`. PostgreSQL returns the other user’s invoice in tests 2 and 4. Gate also flags a synthetic browser-exposed secret as `SEC-01`. The CLI exits with `1`.
2. **No read policy** — Gate reports `RLS-03`. Tests 2 and 4 now pass, but tests 1 and 3 show that both owners lost access. The secret scan passes. The CLI still exits with `1`.
3. **Owner only** — Gate matches the owner predicate below and reports `RLS-OK` and `SEC-OK`. The CLI exits with `0`. All six database assertions pass.

```sql
CREATE POLICY "owner_read_own_invoices"
  ON public.invoices FOR SELECT TO authenticated
  USING ((select auth.uid()) = user_id);
```

## Where the evidence comes from

The [comparison script](../examples/demo-invoices/verify-evidence.mjs) runs `luregate check --json` for each revision. Gate reads the SQL migrations and scans files for secrets. Its coverage records `static-sql` as `ran` and `live-database` as `not-run`. A separate step executes the SQL produced by [generatePgTapSql](../packages/core/src/checks/rls.ts) for the declared table and owner column.

The script creates a private temporary cluster with a Unix socket and TCP disabled. It ignores ambient PostgreSQL connection variables. Each revision gets a fresh database, the [bootstrap](../examples/demo-invoices/evidence/bootstrap.sql), its original migration, and the same two seed rows. The [preflight](../examples/demo-invoices/evidence/preflight.sql) grants table-level `SELECT` so RLS decides row visibility. It checks the identities, roles and seed data before running the assertions. The script stops the server and removes its temporary files on normal completion and on comparison errors.

A successful `psql` exit alone can hide failed assertions. The script checks the TAP plan, six numbered descriptions, individual outcomes, row counts for expected failures and the failure summary. The offline tests in `npm test` use simulated PostgreSQL commands. Run the comparison above for actual database evidence.

The local setup supplies a minimal `auth.uid()` backed by synthetic claims. These results cover `SELECT` on two rows with the stated grants. Deployment drift, JWT validation, HTTP routes, writes and privileged roles require separate checks.

## Verify database and API reads together

Run the non-interactive CLI demo from a trusted local checkout of this repository with Node.js 22+ and local PostgreSQL server tools (`initdb`, `pg_ctl`, `psql`, no pgTAP required):

```sh
npm ci --ignore-scripts
npm run build
node packages/cli/dist/bin.js verify --demo invoices --scenario correct --json
```

If PostgreSQL tools are not on `PATH`, pass `PG_BIN_DIR=/path/to/postgres/bin` in the environment. Replace `--scenario` with any of the six synthetic scenarios below, or drop `--json` for terminal output.

| Scenario | Database revision | API scenario | Database layer | API layer | Exit code |
| --- | --- | --- | --- | --- | ---: |
| `correct` | `03-fixed-rls` | `correct` | `pass` | `pass` | `0` |
| `api-leak` | `03-fixed-rls` | `api-leak` | `pass` | `fail` | `1` |
| `database-leak` | `01-broken-rls` | `correct` | `fail` | `pass` | `1` |
| `missing-owner` | `03-fixed-rls` | `missing-owner` | `pass` | `fail` | `1` |
| `unexpected-field` | `03-fixed-rls` | `unexpected-field` | `pass` | `fail` | `1` |
| `deny-all` | `03-fixed-rls` | `deny-all` | `pass` | `fail` | `1` |

The command evaluates observations produced by `withInvoiceDatabase` ([read-postgres.mjs](../examples/demo-invoices/read-postgres.mjs)) and `observeInvoiceApi` ([read-api.mjs](../examples/demo-invoices/read-api.mjs)) against the approved synthetic rule ([access-rule.json](../examples/demo-invoices/access-rule.json)) using `evaluateAccess` ([access-verdict.ts](../packages/core/src/access-verdict.ts)).

- **Layer separation** — Static analysis is reported separately as `not-run` because this command does not execute static checks. Database reads (`alice`, `bob`, `visitor` with verified non-bypass roles and synthetic claims) and loopback HTTP API reads (`GET /api/invoices`) are reported independently.
- **Exit codes** — `0` means both live layers passed; `1` means a read-access regression failed; `2` means invalid arguments, unavailable PostgreSQL binaries (`MISSING_PREREQUISITES`), a missing demo checkout (`DEMO_NOT_AVAILABLE`), or another incomplete verification failure.
- **Trust boundary and redaction** — The demo only runs from the repository’s own `examples/demo-invoices` directory inside a trusted local checkout. It never loads code from the caller’s working directory, never accepts external targets, and never prints invoice payloads, bearer tokens, or raw subprocess errors. Standalone package distributions that omit `examples/demo-invoices` exit `2` with `DEMO_NOT_AVAILABLE`.
- **Replay** — Every report prints the exact replay command (`luregate verify --demo invoices --scenario <scenario>`).

To keep checking static SQL and secret scans separately without network access or external scanners, run `luregate check --offline` on a revision directory.
