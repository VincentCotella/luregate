# Access Rule Contract (`0.1.0`)

An `AccessRule` captures **explicit, human-confirmed read access expectations** shared by PostgreSQL row-level security (RLS) checks and HTTP API checks. Version `0.1.0` covers read-only checks (`operation: "read"`, `api.method: "GET"`).

The `@luregate/core` package exports the [contract, validator and preview builder](../packages/core/src/access-rule.ts) and the [verdict evaluator](../packages/core/src/access-verdict.ts). The [invoice demo](invoice-evidence.md#verify-database-and-api-reads-together) uses `evaluateAccess` to compare observed database and API reads with the bundled rule.

## Review a local rule

Build the CLI from a trusted checkout with `npm ci --ignore-scripts && npm run build`. Run this example from the repository root with `jq` installed. The shell saves the draft only when you redirect the output.

```bash
cli=packages/cli/dist/bin.js
node "$cli" rule preview --root fixtures/nextjs-supabase --table documents --route /api/documents
node "$cli" rule preview --root fixtures/nextjs-supabase --table documents --route /api/documents --json \
  | jq -e '.rule' > documents.draft.json
```

Discovery reads direct SQL files under `supabase/migrations` (up to 1,024 `.sql` files, 2,048 directory entries, 512 KiB per file, and 16 MiB total) and looks for a static App Router GET export under `app` or `src/app`, including unambiguous `(group)` route-group directories (nested or interleaved, up to 8 levels deep). For split layouts, use `--schema-root apps/database --app-root apps/web`. Both directories and the resulting source paths are relative to `--root`. Absolute paths, symlinks and `..` are rejected for these two options. It never scans the repository automatically or runs project code. Use a simple public table name and a literal route. Ambiguous definitions (including duplicate routes across ungrouped paths, multiple route groups, or `app/` and `src/app/`), schema-altering migrations on the target, symlinks (including inside route groups), and re-exports are rejected. Dynamic segments (`[id]`), parallel slots (`@slot`), intercepting routes (`(.)`, `(..)`, `(...)`), `pages/api`, and custom routers (e.g. Hono) are not resolved and require manual fixture/rule definition. Check proposed columns and the collection key yourself. Static discovery cannot verify the handler or infer the returned fields.

Edit the draft using the [six sections](#confirmation-sections) below. Keep its draft status, pending confirmations and null approval. For this fixture, review `owner_id` as a protected field and `id` and `title` as allowed fields. Fill in synthetic identities, records and per-identity expectations independently of current responses. The [JSON Schema](../schemas/luregate.access-rule.0.1.0.schema.json) can guide editing. The runtime validator also checks relationships between sections.

```bash
node "$cli" rule review --file documents.draft.json
# Only after the reviewer has checked all six sections
node "$cli" rule review --file documents.draft.json --confirm --reviewer "reviewer-name" --save rules/documents.json
```

Both commands accept `--json` with closed stdin. Exit 2 means invalid arguments, incomplete input or failure. Review prints the proposed access without writing. Confirmation creates a new file under the current directory and refuses to replace an existing file. Inspect and commit it yourself. A reviewer name records a declaration and does not authenticate a person. Keep the directory under trusted control during review and saving.

Use the saved rule to [compare two local sets of synthetic observations](local-observations.md).

## Core principles

- **Draft and approved states are strictly separated.** A preview built from local schema and route metadata is always a `draft` with `approval: null`, empty `identities`, `records`, and `expectations`, and all six confirmation sections listed under `pendingConfirmations`.
- **Policies and current responses never define expected access.** `source.derivedFromPolicyOrResponse` must always be `false`. Permissive policies (such as `USING (true)`) and observed HTTP status codes are surfaced as non-binding signals only and never grant approval.
- **Explicit human confirmation is mandatory.** An `approved` rule requires `approval.confirmationSource: "explicit-human"`, a non-empty `confirmedBy`, an RFC 3339 `confirmedAt` timestamp with explicit timezone, an empty `pendingConfirmations` array, and all six sections listed in `approval.confirmedSections`.
- **No implicit writes.** Write operations (`write`, `create`, `insert`, `update`, `delete`, `mutate`, `all`) and non-`GET` HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) are rejected.
- **No embedded secrets.** Unknown keys are rejected everywhere; sensitive field names (such as `token`, `secret`, `password`, or `apiKey`) are rejected with `ACCESS-RULE-SECRET-FORBIDDEN`.
- **No empty-only proof.** An approved rule must include at least one authenticated owner identity whose own record is expected in both the database and API layers with HTTP `200`.

## Confirmation sections

Every approved rule must explicitly confirm all six sections:

1. `resource` — database schema, table, primary ID column, and API read route (`method`, `path`, `collectionKey`).
2. `owner` — column linking each record to its owning identity (`ownerColumn`).
3. `identities` — synthetic authenticated and anonymous actors with database roles and UUIDs for authenticated users.
4. `expectedRows` — synthetic records and exact expected record UUIDs per identity in both database and API layers.
5. `statuses` — expected HTTP status code per identity (`200`, `401`, `403`, or `404`).
6. `protectedFields` — fields explicitly forbidden in API responses (for example, `user_id`).

## Validation guarantees

`validateAccessRule(input)` validates both draft and approved rules. `validateApprovedAccessRule(input)` additionally fails with `ACCESS-RULE-NOT-APPROVED` when given a draft.

Key fail-closed checks include:

- Exact `schemaVersion: "0.1.0"` and strict object keys across every nested structure.
- Relative API paths starting with `/` (no host, query string, fragment, or `..` traversal) and relative source file paths.
- Valid SQL identifiers for `schema`, `table`, `idColumn`, `ownerColumn`, and `dbRole`. `ownerColumn` must differ from `idColumn`.
- No overlap between `api.allowedFields` and `api.protectedFields`, and no duplicate field names.
- Unique identity IDs, unique UUIDs across authenticated identities, and no `userId` on anonymous identities.
- Unique synthetic record UUIDs, each owned by an existing `authenticated` identity.
- Unique expectation per identity, covering every declared identity on approved rules, referencing only declared record UUIDs without duplicates.
- Cross-layer consistency: deny statuses (`401`, `403`, `404`) must have empty `api.expectedRowIds` and `database.expectedRowIds`; status `200` must expect the exact same set of row IDs in both layers.

## Pure preview builder

`previewAccessRule(input)` accepts declarative local metadata (`LocalTableSchemaMetadata` and `LocalRouteMetadata`). It never reads the filesystem, runs subprocesses, executes application code, or performs network requests.

```ts
const preview = previewAccessRule({
  schema: {
    schema: "public",
    table: "invoices",
    columns: ["id", "user_id", "reference", "amount_cents"],
    policies: [
      {
        name: "allow_authenticated_read_invoices",
        command: "SELECT",
        roles: ["authenticated"],
        usingExpr: "true",
      },
    ],
    sourceFile: "examples/demo-invoices/revisions/01-broken-rls/supabase/migrations/001_invoices.sql",
  },
  route: {
    method: "GET",
    path: "/api/invoices",
    collectionKey: "invoices",
    responseFields: ["id", "reference", "amount_cents"],
    observedStatuses: [200],
  },
});
```

Even when `policies` contains `USING (true)` or `observedStatuses` contains `[200]`:

- `preview.rule.status` is `"draft"`.
- `preview.rule.approval` is `null`.
- `preview.rule.expectations` is `[]`.
- `preview.policySignals` marks the permissive policy with `permissiveRisk: "always-true"`, `binding: false`, and `autoApproved: false`.
- `preview.guarantees` reports `{ pure: true, codeExecuted: false, filesWritten: false, autoApproved: false, derivedFromPolicyOrResponse: false }`.

## Reference fixture (demo only)

[`examples/demo-invoices/access-rule.json`](../examples/demo-invoices/access-rule.json) is the approved reference rule **for the synthetic invoice demonstration only**. Its `approval.confirmedBy` (`"synthetic-demo-reviewer"`) and `approval.confirmedAt` (`"2026-12-20T00:00:00Z"`) are **synthetic placeholder values** used solely to satisfy the contract format in the demo fixture; they do not represent a real approval or sign-off by any maintainer. It matches the actors and UUIDs in [`examples/demo-invoices/supabase/seed.sql`](../examples/demo-invoices/supabase/seed.sql):

| Identity | Kind | DB role | Synthetic `userId` | DB rows | API status | API rows |
| --- | --- | --- | --- | --- | ---: | --- |
| `alice` | `authenticated` | `authenticated` | `11111111-1111-1111-1111-111111111111` | `[aaaaaaaa-...]` | `200` | `[aaaaaaaa-...]` |
| `bob` | `authenticated` | `authenticated` | `22222222-2222-2222-2222-222222222222` | `[bbbbbbbb-...]` | `200` | `[bbbbbbbb-...]` |
| `visitor` | `anonymous` | `anon` | — | `[]` | `401` | `[]` |

API contract:

- Route: `GET /api/invoices`
- Payload collection: `invoices`
- Allowed fields: `["id", "reference", "amount_cents"]`
- Protected (forbidden) fields: `["user_id"]`

Do not reuse the demo identities or synthetic UUIDs as defaults for real applications.

## Current limits

- Read-only (`GET` / `SELECT`) contract only; writes and tenant/organization roles are deferred.
- Live execution is limited to the bundled invoice demo. Saving a project rule does not run the app or change `check --offline`.
- The pure builder accepts caller-supplied metadata. The CLI adds bounded static discovery for the subset described above (up to 1,024 SQL migrations / 16 MiB total and static Next.js App Router routes with unambiguous `(group)` segments). Dynamic routes, `pages/api`, and custom routers such as Hono require manual fixture/rule definition.
