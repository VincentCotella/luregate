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
