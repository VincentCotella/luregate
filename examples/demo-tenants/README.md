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

Exit 0 means all controls passed, 1 means a discrepancy and 2 means incomplete evidence or invalid arguments. These are PostgreSQL checks only. They do not run HTTP writes or validate a production installation.

## Run all controls

```sh
node --test examples/demo-tenants/read.test.mjs
LUREGATE_TEST_DISPOSABLE=1 node --test examples/demo-tenants/write.test.mjs examples/demo-tenants/write-cases.test.mjs
unshare --user --map-current-user --net -- node --test examples/demo-tenants/write-cases.test.mjs
```

The host run checks refusal and the explicit launcher. The last command runs the four database variants inside a fresh network namespace. The refusal test skips inside the namespace and the direct database variants skip outside it. A normal `npm test` does not opt into the isolated launcher.
