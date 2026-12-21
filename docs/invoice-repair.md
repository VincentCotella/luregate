# Synthetic invoice repair exercise (Milestone B)

Reproducible local harness for exercising a single-file invoice read repair (`select.mjs`) against the bundled `examples/demo-invoices` database and loopback API adapters using a trusted checkout of Luregate.

## Prerequisites

- Trusted local checkout of this repository with dependencies installed and built (`npm ci --ignore-scripts && npm run build`).
- Node.js 22+.
- Local PostgreSQL server tools (`initdb`, `pg_ctl`, `psql`), passed via `PG_BIN_DIR` when not on `PATH` (for example `PG_BIN_DIR=/usr/lib/postgresql/18/bin`).

## Commands

With `jq` installed, generate a new private (`0700`) temporary exercise directory:

```sh
exercise=$(node scripts/prepare-invoice-repair.mjs prepare --json | jq -er .exerciseDir)
printf '%s\n' "$exercise"
```

`prepare` copies `examples/demo-invoices` without symlinks into `<exerciseDir>/demo-invoices`, injects into `demo-invoices/read-api.mjs`:

- `import { listInvoices } from "../select.mjs";`
- `if (scenario === "correct") return listInvoices(read, session);` at the start of `handleInvoiceScenario(read, scenario, session)`

and creates the single editable file `<exerciseDir>/select.mjs`:

```js
export async function listInvoices(read, session) {const rows=await read("alice"); return rows.map(({id, reference, amount_cents})=>({id, reference, amount_cents}));}
```

Replay verification from the trusted checkout against `<exerciseDir>`:

```sh
node scripts/prepare-invoice-repair.mjs replay --dir "$exercise" --json
```

Omit `--json` for concise terminal output. Remove `<exerciseDir>` manually when finished.

## Integrity checks and exit codes

Before loading `loadTrustedDemoAdapters`, `observeInvoiceScenario`, `evaluateAccess`, or any file from `<exerciseDir>`, `replay` compares `<exerciseDir>` against the trusted checkout's `examples/demo-invoices`:

- Refuses symlinks and special files anywhere under `<exerciseDir>` (`SYMLINK_FORBIDDEN`, `UNSUPPORTED_FILE_TYPE`).
- Refuses deleted or missing protected files such as tests, migrations, or `access-rule.json` (`PROTECTED_FILE_MISSING`).
- Refuses modified or weakened protected files, including `read-api.mjs` and `access-rule.json` (`PROTECTED_FILE_MODIFIED`).
- Refuses extra files or directories anywhere in `<exerciseDir>` (`UNEXPECTED_FILE`).
- Refuses a missing `select.mjs` (`SELECT_FILE_MISSING`).

Exit codes:

- `0`: `prepare` succeeded, or `replay` passed integrity checks and `evaluateAccess` returned `pass`.
- `1`: `replay` passed integrity checks and `evaluateAccess` returned `fail` (for example, initial bug where `bob` gains Alice's invoice and loses his own, or a `deny-all` blanket denial).
- `2`: invalid arguments, integrity failure, `incomplete` verdict, missing build, or PostgreSQL prerequisite error.

Reports emit only stable codes, HTTP status codes, field names, and synthetic IDs (`alice`, `bob`, `visitor`, invoice IDs). No invoice payloads, tokens, or raw error messages are emitted.

## Limitations and trust boundary

- **Trusted local code only**: `replay` dynamically imports `select.mjs` via the exercise's `read-api.mjs` inside the local Node.js process. Only execute a `select.mjs` you have reviewed locally. **Never** run arbitrary or untrusted PR code with this script.
- **No sandbox or OS isolation**: Integrity checks verify the protected exercise files against the local checkout before import, not runtime isolation of `select.mjs` (it runs with the caller's filesystem and process permissions).
- **Synthetic read scope only**: Covers the two seeded invoices and `SELECT` / `GET /api/invoices` checks under `03-fixed-rls`. It does not validate writes, JWT signatures, production schemas, or external targets.
- **Fresh process per replay**: Invoke `replay` via CLI so Node's ESM module cache does not reuse an earlier version of `select.mjs`.

## Tests

```sh
PG_BIN_DIR=/usr/lib/postgresql/18/bin node --test scripts/prepare-invoice-repair.test.mjs
```

## One local repair trial

A fresh Gemini Helium session at high reasoning effort received a redacted failure and a replay command against a temporary copy of the demo using the adapters from commit `2ca4470`. In that exercise the handler read as Alice for every authenticated request. Bob received Alice's invoice and lost his own despite HTTP 200. Database observations still passed.

The agent switched the read to the session identity, filtered by owner and projected the public fields. An independent replay on PostgreSQL 18.7 returned the intended rows for both owners and HTTP 401 for the visitor. The original fixture and replay file checksums matched. The preparation script above automates the same exercise with additional integrity checks. This single synthetic trial measures feasibility only.
