# Decoy Scaling Guard

By default, `@luregate/decoy` runs as **one replica** backed by the in-memory `MemoryDecoyStateStore` (`shared = false`). Multi-replica execution is refused fail-closed unless a `DecoyStateStore` explicitly declares `shared === true`.

## Startup enforcement

`validateDecoyScaleConfig()` (in [`packages/decoy/src/store.ts`](../packages/decoy/src/store.ts)) runs before runtime side effects and before listening on a socket:

- **`DecoyEngine` constructor** ([`packages/decoy/src/engine.ts`](../packages/decoy/src/engine.ts)): validates `config.replicas` (default `1`) against `deps.store` (default unshared `MemoryDecoyStateStore`) before allocating the store or reading `canaryHashRegistryFile`. The effective `replicas` value is exposed via `engine.getConfigSummary().replicas`.
- **`createDecoyServer(engine, options)`** ([`packages/decoy/src/server.ts`](../packages/decoy/src/server.ts)): calls `engine.validateScaleConfig()` and, when `options.replicas` is provided (not `undefined`), validates `options.replicas` against the engine's store before mounting scenarios or creating the HTTP server.
- **`luregate-decoy` CLI** ([`packages/decoy/src/bin.ts`](../packages/decoy/src/bin.ts)): strictly parses `LUREGATE_DECOY_REPLICAS` with `parseDecoyReplicasFromEnv()`, validates against the default unshared store before instantiating the engine or server, prints a message to `stderr`, and exits with code `1` without binding a port.

## Configuration

| Surface | Default | Accepted values |
| --- | --- | --- |
| `DecoyConfig.replicas` | `1` | Safe integer `>= 1`. Values `> 1` require `deps.store?.shared === true`. |
| `DecoyServerOptions.replicas` | engine `replicas` (`1`) | Safe integer `>= 1`. Values `> 1` require the engine's store to declare `shared === true`. |
| `LUREGATE_DECOY_REPLICAS` (CLI env) | `1` when unset (`undefined`) | Strict positive base-10 integer matching `/^[1-9]\d*$/` (surrounding whitespace trimmed) and within `Number.isSafeInteger`. |

Rejected values include `""`, whitespace-only strings, `"0"`, leading zeros (`"01"`), negatives, floats, scientific notation (`"1e2"`), signs (`"+1"`), hex (`"0x2"`), trailing text (`"2abc"`), `null`, `NaN`, and `Infinity`.

## Shared store compatibility

Embedders supplying an injected `DecoyStateStore` with `readonly shared = true` can construct `new DecoyEngine({ replicas: N }, { store })` and `createDecoyServer(engine, { replicas: N })` for `N > 1`. Any store whose `shared` property is missing or `false` is treated as single-replica only.

Before declaring a real backend `shared = true`, it must pass the reusable contract suite exported from [`packages/decoy/src/store-contract.test.ts`](../packages/decoy/src/store-contract.test.ts) (`runDecoyStoreContractSuite`).

## Current limits

- No real shared storage driver (such as Redis or PostgreSQL) ships in this repository yet.
- The `luregate-decoy` CLI always uses the default in-memory `MemoryDecoyStateStore`, so any `LUREGATE_DECOY_REPLICAS > 1` is rejected at CLI startup until a shared driver is implemented and wired.
- `DecoyStateStore` is currently synchronous; a real networked backend will require async store support or a compatible adapter design.
- Deployment kits (Caddy, systemd, Kubernetes, Helm) are unchanged by this startup guard.
