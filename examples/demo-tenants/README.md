# Tenant boundaries on disposable PostgreSQL

These two standalone exercises use synthetic records from the trusted Luregate checkout. Each creates and removes its own PostgreSQL cluster on a private Unix socket. Neither accepts an application, a connection string or an existing database. Install Node.js 22+ and local PostgreSQL server tools. Run as an unprivileged user. Set `PG_BIN_DIR` to the directory containing `initdb`, `pg_ctl` and `psql` if necessary.

## Read access

```sh
node examples/demo-tenants/read.mjs --json
```

Four separate fixture databases represent membership states. Each actor reads through a non-privileged database role with a verified synthetic identity. Each check compares exact document IDs against fixed expectations.

| State | Alice in A | Bob in A | Carol in B | Visitor |
| --- | --- | --- | --- | --- |
| Initial | Shared and admin | Shared | Shared and admin | None |
| Bob removed | Shared and admin | None | Shared and admin | None |
| Bob promoted | Shared and admin | Shared and admin | Shared and admin | None |
| Alice demoted | Shared | Shared and admin | Shared and admin | None |

Every actor must remain isolated from the other organization. The snapshots test the resulting access in each state. They do not measure session revocation latency. Tests include policies that expose too many or too few documents.

## Write access

```sh
node examples/demo-tenants/write.mjs --disposable --json
```

Writes require Linux, util-linux `unshare`, unprivileged user namespaces and a separate network namespace with only loopback. Missing prerequisites produce incomplete evidence. The launcher passes only executable search paths, locale and a temporary directory to the isolated process. It never falls back to running writes on the host network.

The write exercise uses separate synthetic membership and record tables. For every case it resets both tables, checks the initial state, attempts a fixed operation as the selected actor, then reads both tables through an independent connection. The expected decision and full stored state must both match.

- Members can create, update and delete their own records in their organization. Cross-organization controls must leave the other organization's data intact.
- A member cannot self-promote. An administrator may promote a member in the same organization only.
- Negative tests simulate a denied update that still changes storage, an acknowledged update with no effect and unauthorized self-promotion.

Exit 0 means all controls passed, 1 means a discrepancy and 2 means incomplete evidence or invalid arguments. These direct PostgreSQL checks do not run HTTP requests or validate a production installation.

## Loopback HTTP writes

```sh
node examples/demo-tenants/write-http.mjs --json
node examples/demo-tenants/write-http.mjs --variant reject-still-mutates --json
```

`write-http.mjs` starts an ephemeral HTTP server bound strictly to `127.0.0.1` (port `0`) over a disposable local PostgreSQL cluster with the same synthetic two-organization model (`projects` and `memberships` tables). It refuses any non-loopback target host or URL (`NON_LOOPBACK_TARGET`), uses ephemeral synthetic `x-luregate-session` tokens (no real JWTs or ambient env secrets), resets PostgreSQL state before every case, and checks both HTTP status and independent post-write database state across `POST /api/projects`, `PATCH /api/projects/:id`, `DELETE /api/projects/:id`, and `PATCH /api/memberships/:id`.

| Variant | Purpose |
| --- | --- |
| `correct` | Control policy: all 10 paired allowed, cross-org denied, org-scoped admin promotion, and unauthenticated cases pass. |
| `reject-still-mutates` | Cross-org `PATCH`/`DELETE` returns HTTP `403` yet mutates stored PostgreSQL rows (`rejected-request-mutated-state`). |
| `allow-noop-update` | Allowed `PATCH` returns HTTP `200` yet leaves stored PostgreSQL state unchanged (`allowed-update-no-op`). |
| `self-promote-admin` | Mass-assignment `role: "admin"` from a regular member succeeds and escalates the stored membership role (`member-self-promotion`). |

Limits: synthetic loopback server and disposable local PostgreSQL only. It does not test live applications, external deployments, real OAuth/JWT flows, or network-exposed staging environments.

## Run all controls

```sh
node --test examples/demo-tenants/read.test.mjs
PG_BIN_DIR=/path/to/pg/bin node --test examples/demo-tenants/write-http.test.mjs
LUREGATE_TEST_DISPOSABLE=1 node --test examples/demo-tenants/write.test.mjs examples/demo-tenants/write-cases.test.mjs
unshare --user --map-current-user --net -- node --test examples/demo-tenants/write-cases.test.mjs
```

The host run checks refusal and the explicit launcher. The `write-http.test.mjs` suite always runs its unit checks (loopback guard, variant guard, redaction, server teardown) and skips its PostgreSQL integration tests when local PostgreSQL binaries are absent. The last command runs the four database variants inside a fresh network namespace. The refusal test skips inside the namespace and the direct database variants skip outside it. A normal `npm test` does not opt into the isolated launcher.
