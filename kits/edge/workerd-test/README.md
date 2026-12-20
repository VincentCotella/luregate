# Local `workerd` Compatibility Suite (`kits/edge/workerd-test`)

Isolated optional test package that executes the verbatim [`cloudflare-worker.mjs`](../cloudflare-worker.mjs)
and [`luregate-edge.mjs`](../luregate-edge.mjs) modules under the real local Cloudflare **`workerd`**
runtime (no bundler, no Cloudflare account, no external egress).

This package is intentionally **outside** the root npm workspaces in `package.json`: it has zero impact
on Luregate's root `package.json`, `package-lock.json`, `npm test`, or runtime dependencies.

## Pinned Runtime & Test Environment

| Component | Version |
| --- | --- |
| `workerd` (npm `devDependencies`) | `1.20261217.1` (exact pin in [`package.json`](./package.json) & [`package-lock.json`](./package-lock.json)) |
| Runtime binary | `workerd 2026-12-17` (V8 `16.0.141.12`) |
| Worker `compatibilityDate` | `2025-06-01` (matches [`kits/edge/README.md`](../README.md#cloudflare-workers)) |
| Node.js / npm (test runner) | Node.js `v26.13.1` / npm `11.20.0` (engines `>=22.0.0`) |
| Platform verified | Linux `x86_64` |

## Reproduce

```bash
cd kits/edge/workerd-test
npm ci --no-audit --no-fund
npm test
```

What the suite runs (`workerd.test.mjs`):
- Loads `cloudflare-worker.mjs` and `luregate-edge.mjs` verbatim through a temporary Cap'n Proto config.
- Starts local `node:http` fake Decoy and application origins on `127.0.0.1` ephemeral ports only.
- Attaches a `globalOutbound` loopback guard (with a `deny-egress` fallback) to every Worker instance so
  no outbound connection can leave loopback during tests.
- Uses raw HTTP/1.1 requests so duplicate slashes, dot segments, percent-encoding and chunked bodies reach
  `workerd` unmodified.

## Cleanup

Remove the isolated dependency directory and any downloaded binary:

```bash
rm -rf kits/edge/workerd-test/node_modules
```

Temporary Cap'n Proto config files created under the OS temp directory (`luregate-edge-workerd-*`) are
deleted automatically in the suite's `after()` hook.

## Limits

This suite validates **local `workerd` only**. It does **not** validate hosted Cloudflare Workers
(`wrangler dev` / `wrangler deploy`, routes, TLS, Cloudflare Tunnel, service bindings, CPU/wall-time
limits), the native **Vercel Edge Runtime**, or **Deno Deploy**. See
[`docs/edge-routing.md`](../../../docs/edge-routing.md) for the full compatibility matrix.
