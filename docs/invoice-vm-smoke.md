# Disposable QEMU VM Smoke Check (`demo-invoices`)

Optional Linux `x86_64` validation script for replaying the synthetic `luregate compare --demo invoices` workflow inside a disposable local QEMU virtual machine with no external network, no disks, and no shared folders.

**Scope.** This script validates the execution environment and replays only the bundled synthetic invoice demo (`correct → api-leak` and `api-leak → correct`) from a **trusted local checkout**. It is not a general sandbox for untrusted repositories, third-party code, or real applications.

## Command

Prepare dependencies and build the checkout on the host before invoking the script:

```bash
npm ci --ignore-scripts --offline
npm run build
PG_BIN_DIR=/path/to/postgres/bin scripts/invoice-vm-smoke.sh
PG_BIN_DIR=/path/to/postgres/bin scripts/invoice-vm-smoke.sh --include-tenant-writes
PG_BIN_DIR=/path/to/postgres/bin scripts/invoice-vm-smoke.sh --include-tenant-http
PG_BIN_DIR=/path/to/postgres/bin scripts/invoice-vm-smoke.sh --include-tenant-writes --include-tenant-http
```

Without optional flags, only the synthetic `demo-invoices` scenarios run and the JSON output stays unchanged. `--include-tenant-writes` and `--include-tenant-http` may be passed independently or together.

With `--include-tenant-writes`, the script also copies only `examples/demo-tenants/write-cases.mjs` and `examples/demo-tenants/write-cases.test.mjs` into the guest initramfs and runs `node --test --test-reporter=tap` against `write-cases.test.mjs` as the same unprivileged guest process. With `--include-tenant-http`, it also copies only `examples/demo-tenants/write-http.mjs` and `examples/demo-tenants/write-http.test.mjs` (reusing the already-copied `examples/demo-invoices/verify-evidence.mjs`) and runs `node --test --test-reporter=tap` against `write-http.test.mjs` with `PG_BIN_DIR` set to the guest PostgreSQL binaries. Other files in `examples/demo-tenants` (`read.*`, `write.*`, `README.md`) are not copied.

`PG_BIN_DIR` may be omitted when `initdb`, `pg_ctl`, `psql`, and `postgres` are already available together on `PATH` or under `/usr/lib/postgresql/*/bin`.

No `sudo`, root privilege, machine modification, network download, or global package installation is performed.

## Prerequisites

- **Linux `x86_64` host** with a readable local kernel image under `/usr/lib/modules/*/vmlinuz` (or explicitly set via `VM_KERNEL`).
- **Host tools on `PATH`**: `qemu-system-x86_64`, `cpio`, `gzip`, `node` (22+), `bash`, `ldd`, `timeout`, `ip`, `mount`, `setpriv`, and standard coreutils (`cat`, `chmod`, `chown`, `cp`, `env`, `id`, `mkdir`, `rm`, `sleep`, `tr`, `readlink`, `find`).
- **Local PostgreSQL server binaries** (`initdb`, `pg_ctl`, `psql`, `postgres`) with matching `share/postgresql` (`postgres.bki`, `extension/plpgsql*`) and `lib/postgresql` (`plpgsql.so`, optional `dict_snowball.so`).
- **Built checkout** with `packages/{core,catalog,decoy,cli}/dist` and `examples/demo-invoices`.
- **KVM (optional)**: uses `-machine q35,accel=kvm -cpu host` when `/dev/kvm` is readable and writable, otherwise falls back to `-machine q35,accel=tcg -cpu max`.

## Environment variables

| Variable | Default | Constraint | Purpose |
| --- | --- | --- | --- |
| `PG_BIN_DIR` | auto-discovered | must hold `initdb`, `pg_ctl`, `psql`, `postgres` | Local PostgreSQL binary directory |
| `VM_KERNEL` | running or newest `/usr/lib/modules/*/vmlinuz` | readable local file | Kernel image passed to QEMU `-kernel` |
| `VM_MEMORY_MB` | `1500` | integer `1..1500` | Guest memory in MiB (capped at 1.5 GB) |
| `VM_CPUS` | `2` | integer `1..2` | Guest vCPU count (capped at 2) |
| `VM_TIMEOUT_SEC` | `120` | integer `1..300` | `timeout --foreground` limit for QEMU |

## Isolation design

- **QEMU flags**: `-nodefaults -nic none -no-reboot -nographic -serial stdio`, no `-drive`, no block device, no virtfs/9p shared folder, bounded memory (`<= 1500M`), bounded vCPU (`<= 2`), and strict `timeout`.
- **Allowlisted temporary initramfs (`cpio newc` + `gzip -1`)**:
  - Built in a `0700` temporary directory cleaned up via `EXIT cleanup and signal handlers`.
  - Normalized ownership (`--owner=0:0`) so host usernames and UIDs are not embedded.
  - Copies only: required host binaries and their `ldd`-resolved shared libraries (including dynamic linker path mapping), minimal PostgreSQL binaries/data/`plpgsql` module, optional `/usr/share/zoneinfo/UTC`, synthetic `/etc/{passwd,group,nsswitch.conf,hosts}`, and the compiled checkout files required by `compare --demo invoices` (`package.json`, `packages/*/package.json`, `packages/*/dist/**/*.js` excluding `*.test.js`, workspace symlinks under `node_modules/@luregate`, and `examples/demo-invoices/{access-rule.json,read-api.mjs,read-postgres.mjs,verify-evidence.mjs,supabase/seed.sql,revisions/*/supabase/migrations/*.sql}`). When `--include-tenant-writes` is passed, it additionally copies only `examples/demo-tenants/{write-cases.mjs,write-cases.test.mjs}`. When `--include-tenant-http` is passed, it additionally copies only `examples/demo-tenants/{write-http.mjs,write-http.test.mjs}` (which imports the already-copied `examples/demo-invoices/verify-evidence.mjs`).
  - Never copies host home directories, `.git`, `.env`, user configuration, secrets, third-party `node_modules`, or ambient environment variables.
- **Unprivileged guest execution**:
  - Guest `/init` mounts `devtmpfs`, `proc`, `sysfs`, and `tmpfs` (`/tmp`, `/dev/shm`, `/run`), creates an empty `/home/runner` owned by `1000:1000`, and enables only loopback (`lo`).
  - The smoke runner executes with `env -i` (strict allowlist: `HOME`, `LANG=C`, `LC_ALL=C`, `NO_COLOR=1`, `PATH=/usr/bin`, `PG_BIN_DIR`, `TMPDIR=/tmp`) via `setpriv --reuid=1000 --regid=1000 --clear-groups --no-new-privs`.
  - Inside the guest, PostgreSQL clusters run non-root over Unix sockets and the invoice API binds strictly to guest `127.0.0.1:0`.
  - On completion, `/init` powers off the VM via `/proc/sysrq-trigger` (`o`).

## What is verified

1. Guest runtime checks: non-root UID/GID (`1000`), empty `/home/runner`, exact environment allowlist, only `lo` interface active, empty IPv4 routing table (`/proc/net/route`), and outbound TCP probe to `192.0.2.1:80` failing with `ENETUNREACH` or `EHOSTUNREACH`.
2. Expected regression: `compare --demo invoices --base-scenario correct --head-scenario api-leak --json` exits `1` (`fail`), reports `database: pass`, `api: fail`, `newFailures: 1`, Bob HTTP `200` with `1` gained row (`alice`'s synthetic invoice ID), and passes redaction checks.
3. Expected fix: `compare --demo invoices --base-scenario api-leak --head-scenario correct --json` exits `0` (`pass`), reports `database: pass`, `api: pass`, `newFailures: 0`, `resolvedFailures: 1`, Bob `1` lost row, and passes redaction checks.
4. Optional tenant write variants (`--include-tenant-writes` only): runs `examples/demo-tenants/write-cases.test.mjs` inside the same non-root, loopback-only guest against disposable local PostgreSQL clusters over Unix sockets. Smoke succeeds only when TAP reports zero failures/cancellations/todos, clean redaction, and all four synthetic variants passing without being skipped (`baseline`, `deny-still-mutates`, `allow-no-effect`, `self-promotion`). The non-isolated refusal test is expected to skip inside the VM.
5. Optional tenant loopback HTTP write suite (`--include-tenant-http` only): runs `examples/demo-tenants/write-http.test.mjs` inside the same non-root, loopback-only guest with `PG_BIN_DIR` set to the guest PostgreSQL binaries. Smoke succeeds only when TAP reports exact expected test count (`expectedTests: 7`: 3 unit tests + 4 real-PG HTTP write variants), `passed: 7`, `failed: 0`, `cancelled: 0`, `skipped: 0`, `todo: 0`, all 7 exact test names passing (`loopback-target-guard`, `refuse-non-loopback-and-invalid-variant`, `loopback-server-cleanup`, `correct`, `reject-still-mutates`, `allow-noop-update`, `self-promote-admin`), and clean redaction. Any failure or skip sets `ok: false` and exits `1`.

The script prints an aggregated JSON summary to stdout containing only VM parameters (`accel`, `memoryMb`, `vcpus`, `timeoutSec`, `nic: "none"`, `disks: 0`, `sharedFolders: 0`, `timedOut`, `qemuExitCode`) and boolean/counter scenario verdicts — plus `tenantWrites` when `--include-tenant-writes` is enabled and `tenantHttpWrites` (`ok`, `exitCode`, `expectedTests`, `total`, `passed`, `failed`, `cancelled`, `skipped`, `todo`, `tests`, `redactionClean`, `errorCode`) when `--include-tenant-http` is enabled — with no hostname, kernel version, host username, host paths, raw serial logs, TAP output, tokens, or fixture payloads.

## Exit codes

- `0`: VM ran, guest boundary checks passed, both synthetic scenarios matched expectations, and redaction was clean.
- `1`: VM timed out, guest result marker was missing/invalid, or a guest check/scenario failed.
- `2`: Invalid CLI usage or missing host prerequisite (platform, resource limit, kernel, tools, PostgreSQL files, or built checkout).

## Observed validation run

Executed locally on Linux `x86_64` with KVM acceleration (`1500 MiB` RAM, `2` vCPUs, `120 s` timeout, local `/usr/lib/modules/*/vmlinuz`, local PostgreSQL 18.7 binaries supplied through `PG_BIN_DIR`):

- Default run (no option): ~30 s wall-clock, exit `0`, `qemuExitCode: 0`, `timedOut: false`, `tenantWrites` omitted.
- With `--include-tenant-writes`: ~26 s wall-clock, exit `0`, `qemuExitCode: 0`, `timedOut: false`, `tenantWrites`: `total: 7`, `passed: 6`, `failed: 0`, `cancelled: 0`, `skipped: 1` (the non-isolated refusal test), `todo: 0`, `expectedVariants: 4`, `variantsPassed: 4`, `variantsSkipped: 0`, all four variants (`baseline`, `deny-still-mutates`, `allow-no-effect`, `self-promotion`) `"pass"`, `redactionClean: true`.
- With `--include-tenant-writes --include-tenant-http` (`VM_TIMEOUT_SEC=180`): ~26 s wall-clock, exit `0`, `qemuExitCode: 0`, `timedOut: false`, `nic: "none"`, `disks: 0`, `sharedFolders: 0`, `tenantWrites.ok: true` (same counters as above), `tenantHttpWrites`: `ok: true`, `exitCode: 0`, `expectedTests: 7`, `total: 7`, `passed: 7`, `failed: 0`, `cancelled: 0`, `skipped: 0`, `todo: 0`, all 7 named tests `"pass"`, `redactionClean: true`, `errorCode: null`.
- Guest boundary (both runs): `nonRoot: true`, `emptyHome: true`, `strictEnv: true`, `loopbackOnly: true`, `noIpv4Routes: true`, `externalTcpBlocked: true` (`ENETUNREACH`).
- `correct -> api-leak`: exit `1`, `status: "fail"`, `databaseLayer: "pass"`, `apiLayer: "fail"`, `newFailures: 1`, `bobApiHttpStatus: 200`, `bobGainedRowCount: 1`, `redactionClean: true`.
- `api-leak -> correct`: exit `0`, `status: "pass"`, `databaseLayer: "pass"`, `apiLayer: "pass"`, `newFailures: 0`, `resolvedFailures: 1`, `bobLostRowCount: 1`, `redactionClean: true`.

## Limits

- Linux `x86_64` only; not portable to macOS, Windows, or ARM64 hosts.
- Requires a readable local `/usr/lib/modules/*/vmlinuz` kernel built with `DEVTMPFS`, `TMPFS`, `SYSVIPC`, `RD_GZIP`, `SERIAL_8250_CONSOLE`, and `MAGIC_SYSRQ` (and matching host glibc/libraries for the binaries copied into the initramfs).
- Only the **KVM** path was exercised during this validation; the **TCG** fallback (`-machine q35,accel=tcg -cpu max`) was not executed end-to-end and will be significantly slower.
- Only **Arch-style** PostgreSQL layout (`<prefix>/bin`, `<prefix>/share/postgresql`, `<prefix>/lib/postgresql`) was exercised; the Debian/Ubuntu versioned layout branch is implemented by path detection but not executed here.
- Uses `LANG=C` / `LC_ALL=C` inside the guest because locale archives are intentionally excluded from the minimal initramfs (PostgreSQL clusters already initialize with `--locale=C --encoding=UTF8`).
- Covers only the synthetic `compare --demo invoices` scenario pairs (`correct -> api-leak` and `api-leak -> correct`), the four synthetic PostgreSQL policy variants in `examples/demo-tenants/write-cases.test.mjs` when `--include-tenant-writes` is passed, and the 7 synthetic loopback HTTP write-boundary tests in `examples/demo-tenants/write-http.test.mjs` when `--include-tenant-http` is passed. It tests synthetic loopback only; live applications, real deployments, Git commit replay (`--base`/`--head`), pgTAP (`verify-evidence.mjs`), `examples/demo-tenants/read.*` or `write.mjs`, real repositories, untrusted code, and external targets remain unverified.
- Host-side and guest-side validation require the exact four TAP variant test names from `write-cases.test.mjs` and the exact seven TAP test names from `write-http.test.mjs`; renaming those tests requires updating `EXPECTED_TENANT_VARIANTS` or `EXPECTED_TENANT_HTTP_TESTS` in `scripts/invoice-vm-smoke.sh`.
- The script omits host identifiers from its report, but depends on the host kernel/QEMU/PostgreSQL installation to construct the ephemeral initramfs.
