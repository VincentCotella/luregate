# Offline CLI Isolation Check (Linux)

**Milestone 2 · Verification harness** · [Agent Guide](agent-guide.md) · [Configuration](configuration.md) · [Agent JSON Contract](agent-json.md)

Run the existing offline CLI workflows and nine configuration checks inside a Linux network namespace. The [launcher](../scripts/test-offline-isolated.mjs) restricts the environment and monitors a local listener. The [isolated process](../scripts/offline-cli-isolated-inner.mjs) checks the network boundary before running the CLI tests.

**Scope.** The namespace controls in this document apply to this test command. In the product itself, `luregate check --offline` and Core `runChecks({ offline: true })` / `runChecksAsync({ offline: true })` enforce an application-level offline boundary that project configuration cannot lift. Running `luregate check` without `--offline` (or running other commands) still requires a trusted runner to restrict network access and protected variables, and `--offline` is not an OS sandbox. Only run the build and tests from a trusted checkout. Installation and compilation happen before isolation.

## Command

```bash
# Prepare dependencies and build before isolation
npm ci --ignore-scripts
npm run test:offline-isolated
```

`npm run test:offline-isolated` runs `npm run build` first (outside isolation), then launches `node scripts/test-offline-isolated.mjs`. To re-run only the isolated runner after an existing build:

```bash
node scripts/test-offline-isolated.mjs
```

## Prerequisites

- **Linux kernel** with `/proc/self/ns/net` and unprivileged user + network namespaces allowed (`unshare --user --map-root-user --net`).
- **`unshare`** (`util-linux`), **`git`**, and **`sh`** available on `PATH`.
- **Node.js >= 22** (matching `package.json`).
- **Build and dependencies prepared before isolation** (`npm ci --ignore-scripts` and `npm run build`). The runner fails immediately if `packages/cli/dist/bin.js` or any target compiled test file is missing; it never installs packages or downloads anything inside the namespace.

No `sudo`, root privilege, real scanner binary, external target, or real secret is used.

## Fail-Closed Behavior

If isolation is unavailable, the runner exits `1` with an explicit error and prints `No fallback was attempted.`:

- Non-Linux platform (`process.platform !== "linux"`).
- Missing `unshare`, `git`, or `sh` on `PATH` (no fallback directory search).
- Missing `/proc/self/ns/net` or missing build artifacts.
- `unshare --user --map-root-user --net` rejected by kernel policy, seccomp, or AppArmor.
- Inner runner ([`scripts/offline-cli-isolated-inner.mjs`](../scripts/offline-cli-isolated-inner.mjs)) invoked directly outside an isolated network namespace.
- Any unexpected environment variable, interface, route, probe connection/send, or outer loopback sentinel hit.

There is no silent skip, no proxy-only fallback, and no simulated pass.

## How Isolation and Proof Work

1. **Pre-isolation setup**: The outer launcher verifies required build artifacts and executables, records the outer `/proc/self/ns/net` inode, creates a temporary sandbox (`bin/`, `home/`, `tmp/`, `state/`), and verifies that `unshare --user --map-root-user --net` succeeds.
2. **Strict environment allowlist**: Both `unshare` and the isolated Node runner receive a freshly constructed environment containing only:
   - `GIT_CONFIG_GLOBAL=/dev/null`
   - `GIT_CONFIG_NOSYSTEM=1`
   - `HOME=<sandbox>/home`
   - `LANG=C.UTF-8`
   - `LC_ALL=C.UTF-8`
   - `NO_COLOR=1`
   - `PATH=<sandbox>/bin` (symlinks to `node`, `git`, and `sh` only — no external scanners or network tools)
   - `TMPDIR=<sandbox>/tmp`

   Ambient caller variables are never inherited. Direct `node` child processes assert exact key equality with these eight variables; the `sh -> node` grandchild check additionally permits shell-populated `PWD`, `SHLVL` and `_` (only when it equals the Node executable path).
3. **Deterministic OS blocking proof (zero external traffic)**:
   - The outer launcher binds an ephemeral HTTP server on `127.0.0.1:0` in the **outer** network namespace and counts all TCP connections and HTTP requests.
   - Inside `unshare --user --map-root-user --net` (with `lo` left down), the inner runner verifies:
     - `/proc/self/ns/net` differs from the outer namespace inode.
     - `os.networkInterfaces()` is empty (`0` interfaces up, including `lo`).
     - `/proc/net/route` has `0` IPv4 routes and `/proc/net/ipv6_route` has `0` non-reject IPv6 routes (only kernel `RTF_REJECT` entries on `lo`, if any).
     - Real sockets and unmodified native `fetch()` fail at the OS level:
       - IPv4 TCP `192.0.2.1:80` (RFC 5737 TEST-NET-1) -> `ENETUNREACH`
       - IPv4 UDP `192.0.2.1:53` -> `ENETUNREACH`
       - IPv6 TCP `2001:db8::1:80` (RFC 3849) -> `EADDRNOTAVAIL` or `ENETUNREACH`
       - Outer-namespace loopback TCP `127.0.0.1:<port>` -> `ENETUNREACH`
       - Outer-namespace loopback `fetch("http://127.0.0.1:<port>/...")` -> `ENETUNREACH`
   - A direct Node child and a Node grandchild launched through `sh` check namespace inheritance, active interfaces, IPv4 routes, IPv4 TCP and UDP failures, and loopback access with TCP and `fetch()`. The parent checks IPv6.
   - After the run completes, the outer launcher verifies `tcpConnections === 0` and `httpRequests === 0` on the outer loopback server.

No `fetch` mock, fake proxy, or `PATH` stub is used to simulate network blocking.

## Coverage

### Untrusted fixture and dummy sentinel checks (9 cases)

Fresh temporary copies of repository fixtures are created under `TMPDIR` (shared `fixtures/` are never modified), and synthetic runtime-generated sentinels are used (never real secrets):

1. `0.1.0` `apiAuth` referencing stripped protected env var names (`*Env`) -> `luregate check --json` exits `2` (`incomplete`, `AUTH-00`, `needsConfiguration: true`), zero sentinel leak, zero outer requests.
2. `0.1.0` `apiAuth` with literal `baseUrl` targeting the outer loopback sentinel server and synthetic inline tokens -> `luregate check --json` exits `2` (`incomplete`, `AUTH-00`, `fetch failed`, never `AUTH-OK`), zero token/env sentinel leak, zero outer requests.
3. `0.1.0` `scanners` with `nuclei` referencing a stripped protected URL env var -> `luregate check --json` exits `2` (`incomplete`, `EXT-NUCLEI-MISSING`), zero sentinel leak, zero outer requests.
4. `1.0` config attempting root-level `network: true` and `permissions` elevation -> `luregate config validate --json` exits `1` (`finding`, `CFG_PERMISSION_ELEVATION`).
5. `1.0` config listing network modules (`api-auth`, `nuclei`, `decoy-self-test`) inside a `network: false` profile -> `luregate config validate --json` exits `1` (`finding`, `CFG_NETWORK_MODULE_IN_OFFLINE_PROFILE`).
6. `1.0` config declaring `profiles.staging` with `network: true` and protected `*Env` references -> `config validate --json` exits `0` (`valid: true`), `config explain --profile staging --json` reports `network.requested: true` and `network.runnerBoundRequired: true` with zero sentinel leaks, and `luregate check --json` exits `2` (`incomplete`, `CFG-01`).
7. `luregate self-test` and `luregate exercise` without flags when the caller held dummy `LUREGATE_DECOY_URL` / `LUREGATE_TEST_SECRET` -> both exit `2` (missing required URL/secret); direct `self-test --url http://127.0.0.1:<port>` exits `1` (network unreachable), zero secret leak, zero outer requests.
8. `luregate check --staged --json` on a repo with an untrusted `0.1.0` `apiAuth` config pointing at the outer sentinel server -> exits `0` (`ok`, `staged.offline: true`, `staged.projectCodeExecuted: false`), zero sentinel leak, zero outer requests.
9. Repeat cases 2 and 3 with `check --offline --json`. The CLI reports an offline decision for both the HTTP check and Nuclei before the operating system can reject a connection or a binary lookup. An explicit `--scanner-db-age` policy with a missing metadata file still yields the offline decision. Both runs return exit code `2` and omit the sentinel values.

### Offline CLI test suites run inside the isolated namespace

- `packages/cli/dist/agent-workflow.test.js` (5 fixtures x 10 steps = 50/50 workflow matrix, plus removal/RLS/uninitialized checks)
- `packages/cli/dist/agent-json.test.js` (5-state exit/JSON matrix, error envelopes, redaction, `--json-out` parity, large piped JSON)
- `packages/cli/dist/access-discovery.test.js`, `access-review.test.js`, `rule.test.js` and `rule-compare.test.js` (local discovery, review, explicit save, overwrite refusal and imported observations)
- `packages/cli/dist/mcp.test.js` (local stdio transport, root restrictions, offline checks and shutdown)
- `packages/cli/dist/fixtures.test.js` (`init --json` detection checks across the 5 fixtures)

## Test Runner Guarantee vs. Product State

### Enforced by this test runner

- OS-level outbound network denial for the runner and all descendants via `unshare --user --map-root-user --net` (`lo` down, zero routes).
- Strict caller environment stripping to the eight allowlisted variables.
- Minimal `PATH` containing only `node`, `git`, and `sh`.
- Closed stdin / non-TTY execution.

### Enforced by the current product

- `luregate check --offline` and Core `runChecks({ offline: true })` / `runChecksAsync({ offline: true })` enforce a caller-controlled offline boundary that project configuration (`luregate.config.json`, literal URLs, `*Env` references, scanner flags, or profile fields) cannot disable or override:
  - Blocked `api-auth` checks emit `AUTH-00` (`incomplete`, without `needsConfiguration`), blocked required external scanners emit `EXT-<TOOL>-OFFLINE` (`incomplete`), blocked optional external scanners emit `EXT-<TOOL>-OFFLINE` (`skipped`, never counted as passed), unregistered scanners emit `EXT-<TOOL>-ERR` (`incomplete`), and blocked custom native checks requiring `network` or `env` emit `CFG-OFFLINE` (`incomplete`).
  - No binary probe (`--version`), external scanner subprocess, `fetch()` call, or read/forwarding of ambient `process.env` or injected `env` occurs for blocked checks.
  - Diagnostics are redacted and omit configured URLs, tokens, `*Env` names, and scanner `extraArgs`.
  - Local static native checks (`rls`, `secrets`) and `--staged` continue to execute; all-skipped runs still emit `CFG-02` (`incomplete`), and confirmed local failures still win (`fail`, exit `1`).
  - Covered by non-regression tests in [`packages/core/src/offline.test.ts`](../packages/core/src/offline.test.ts) and [`packages/cli/src/offline.test.ts`](../packages/cli/src/offline.test.ts).
- `schemaVersion: "1.0"` validation rejects root-level `network`/`permissions`/`capabilities`/`secrets` (`CFG_PERMISSION_ELEVATION`), rejects network modules in `network: false` profiles (`CFG_NETWORK_MODULE_IN_OFFLINE_PROFILE`), and rejects inline secrets (`CFG_INLINE_SECRET_FORBIDDEN`).
- `luregate config validate|explain|migrate` run offline, read-only, and without executing scanners or reading referenced env var values.
- `luregate check` refuses to execute `schemaVersion: "1.0"` configurations directly (`CFG-01`, exit `2`).
- `luregate check --staged` (`hooks run`) executes only local staged secret inspection (`offline: true`, `projectCodeExecuted: false`).
- Missing optional scanners report `skipped`, and missing required scanners or missing `apiAuth` prerequisites report `incomplete` (never `pass`).

### Remaining product gaps and boundaries

- `luregate check --offline` and Core `offline: true` are **application-level** guards, not an OS sandbox. They do not restrict filesystem reads performed by local static checks, do not isolate `git` invoked by `--staged` (which inherits process environment unless stripped by the caller), and do not protect invocations that omit `--offline` / `offline: true`.
- Without `--offline` / `offline: true`, `luregate check` retains its existing behavior: `apiAuthNativeCheck` and the `nuclei` adapter receive a copy of `process.env` (unless `env` is overridden), so an untrusted `0.1.0` config can point `*Env` fields at arbitrary environment variable names or specify literal `baseUrl` / `targetUrl` values when invoked outside an isolated runner.
- Without `--offline` / `offline: true`, `defaultScannerCommandRunner` spawns configured external scanner binaries via `spawnSync` without filtering `env` or imposing an OS sandbox (`capabilities.network` is metadata, not a sandbox).
- `schemaVersion: "1.0"` validation allows profiles with `network: true` and arbitrary valid `*Env` identifiers; enforcing whether a protected environment or variable may actually be accessed remains the trusted runner's responsibility.
- `luregate self-test` and `luregate exercise` read `process.env.LUREGATE_DECOY_URL` and `process.env.LUREGATE_TEST_SECRET` directly and issue `fetch()` calls when set.

## Continuous integration

The default `npm test` command stays portable. This check is separate because the hosted CI runner has not been verified to support unprivileged user and network namespaces. On a Linux runner with those prerequisites, add this step after dependency installation.

```yaml
- run: npm run test:offline-isolated
```

## Limits

- Linux only (`unshare --user --map-root-user --net`). Not supported on macOS, Windows, or Linux kernels/containers that disable unprivileged user namespaces.
- Network namespace isolation does not sandbox filesystem reads, CPU, or memory.
- `packages/cli/dist/check.test.js` is not included in the isolated runner because one test binds a local HTTP mock server on `127.0.0.1:0`, which intentionally cannot be reached with `lo` down.
- `agent-workflow.test.js` and `agent-json.test.js` keep their own internal `PATH` and proxy setup on top of the runner's allowlist and OS namespace.
- Other CLI suites (`config.test.js`, `init.test.js`, `hooks.test.js`) and real external scanners (`gitleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`, `betterleaks`) are outside the scope of this runner.
