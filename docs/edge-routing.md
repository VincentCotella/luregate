# Edge Routing Kits (Cloudflare Workers & Vercel Edge)

**Milestone 6 · Open the extension ecosystem** · [Edge kit README](../kits/edge/README.md) · [Staging Docker Kit](../kits/staging-docker/README.md) · [Decoy Outages](decoy-outages.md) · [Roadmap](../ROADMAP.md)

Luregate Decoy ships reverse-proxy snippets for Nginx, Traefik, Caddy, Kubernetes Ingress and Helm. The **Edge routing kits** add the same public ingress boundary for teams whose staging or preview environments live on Edge runtimes (Cloudflare Workers, Vercel Edge Runtime). They are optional: the CLI and the other kits remain the canonical ways to expose `/decoy/`.

The kits are written against the **Web Fetch API only** — `Request`, `Response`, `Headers`, `URL`, `AbortController`, `setTimeout` and `fetch` — with no Node.js module, no ambient environment access, no Node.js global and no dependency. Each runtime-specific concern (bindings, environment variables, framework continuation) is handled by a thin entry file, so the routing core is one auditable module.

| File | Role |
| --- | --- |
| [`kits/edge/luregate-edge.mjs`](../kits/edge/luregate-edge.mjs) | Routing core: `handleLuregateEdgeRequest(request, config)` |
| [`kits/edge/cloudflare-worker.mjs`](../kits/edge/cloudflare-worker.mjs) | Cloudflare Workers module: maps `env.LUREGATE_*` bindings to the config |
| [`kits/edge/vercel-edge-middleware.mjs`](../kits/edge/vercel-edge-middleware.mjs) | Vercel Edge middleware factory: `createLuregateEdgeMiddleware(options)` |
| [`kits/edge/edge-kits.test.mjs`](../kits/edge/edge-kits.test.mjs) | Static guarantees and functional parity on a simulated runtime |
| [`kits/edge/workerd-test/`](../kits/edge/workerd-test/README.md) | Optional isolated compatibility suite running `cloudflare-worker.mjs` under local `workerd` |

## Verification Command

```bash
node --test kits/edge/edge-kits.test.mjs
```

To run the optional local `workerd` compatibility suite (isolated dependencies, no root package impact,
no external egress):

```bash
cd kits/edge/workerd-test
npm ci --no-audit --no-fund
npm test
```

Cleanup:

```bash
rm -rf kits/edge/workerd-test/node_modules
```

## Request Flow

```
incoming request
  │
  ├─ normalized path matches a private route
  │    → 403 {"error":"Forbidden"} · Cache-Control: no-store · no upstream call
  │
  ├─ normalized path starts with /decoy/
  │    → copy headers, strip the 8 sensitive headers + transport framing headers,
  │      set X-Luregate-Public-Proxy: 1, forward to LUREGATE_DECOY_ORIGIN
  │      with AbortController timeout (default 5000 ms) and redirect: "manual"
  │        ├─ response → strip Set-Cookie, force Cache-Control: no-store, pass body/status through
  │        ├─ timeout → 504 {"error":"Gateway timeout"}
  │        └─ any other failure / missing or invalid origin → 502 {"error":"Bad gateway"}
  │
  └─ any other path
       → passthrough(request) hook when provided (Vercel / Next.js: NextResponse.next())
       → otherwise fetch(request), or fetch to LUREGATE_APP_ORIGIN when configured
```

Path normalization for the routing decision lowercases the pathname, decodes percent-encoding,
collapses duplicate slashes and resolves dot segments. `/DECOY//Self-Test/`, `/decoy/%73elf-test` and
`/decoy/x/../health` are therefore matched like `/decoy/self-test` and `/health`, and never reach an
upstream. Forwarded requests keep the client's path and query as sent; the lowercased form is used for
matching only, so case-sensitive redeem tokens in `/decoy/redeem/<token>` are preserved.

## Security Parity Matrix

| Guarantee | Nginx / Traefik / Caddy kits | Edge kits |
| --- | --- | --- |
| `/decoy/self-test`, `/decoy/exercise`, `/decoy/metrics` denied with `403` | `location ~*` / `PathRegexp` / `path_regexp` | `PRIVATE_ROUTE_PATTERNS` on the normalized path |
| `/metrics` denied; `/health`, `/inbox` never routed to Decoy | `403` for `/metrics`; never proxied | `403` for all three |
| 8 sensitive request headers stripped | `proxy_set_header ""` / `customRequestHeaders` | `Headers.delete` for the exact names in [`redaction.ts`](../packages/decoy/src/redaction.ts) |
| `X-Luregate-Public-Proxy: 1` | set, overwritten | `Headers.set`, overwritten |
| Bounded upstream timeout | `5s` connect/send/read; `forwardingTimeouts` | `AbortController` abort, default `5000 ms`, clamped to `30000 ms` |
| Upstream retries disabled | `proxy_next_upstream off` | single `fetch`, no retry |
| `Set-Cookie` removed, `Cache-Control: no-store` on every status | `proxy_hide_header` / `add_header ... always` | response headers rewritten before returning |
| Intentional Decoy `403`/`503` bodies preserved | `proxy_intercept_errors off` | status and body passed through untouched |
| Minimal `502`/`504`, no banner or stack trace | JSON `error_page` handlers | fixed JSON bodies; the caught error is discarded |
| No raw-IP / query / cookie logging | `access_log off`, redacted formats | nothing is logged |
| Concurrency cap on `/decoy/` | Traefik `inFlightReq: 20` | **none** (platform isolation + bounded timeout) |
| Total body-read deadline | Traefik `readTimeout` (static config) | **none** (header wait only) |

Transport and framing headers (`Host`, `Connection`, `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`,
`Upgrade`, `Proxy-Connection`, `Content-Length`) are never copied to an upstream request: the runtime
re-frames the body stream. The request body is streamed, never buffered in memory.

## Configuration

| Setting | Cloudflare | Vercel | Default | Failure mode |
| --- | --- | --- | --- | --- |
| Decoy origin (`http(s)://host[:port]`, no path/query/fragment/credentials) | `LUREGATE_DECOY_ORIGIN` | `decoyOrigin` | unset | `/decoy/*` fails closed with `502`; nothing is forwarded |
| Application origin for pass-through | `LUREGATE_APP_ORIGIN` | `appOrigin` | unset → incoming URL reused | malformed → configuration error (never a silent fallback to the incoming URL) |
| Decoy timeout (ms) | `LUREGATE_DECOY_TIMEOUT_MS` | `timeoutMs` | `5000` | non-numeric or negative → default; values above `30000` are clamped |
| Native pass-through hook | n/a | `passthrough(request)` | unset → runtime `fetch` | errors propagate to the framework |

## Cloudflare Workers

Module-syntax Worker; Wrangler bundles the relative import of `luregate-edge.mjs`. Deployment, route
binding, verification and removal commands are in the [README](../kits/edge/README.md#cloudflare-workers).

- Bind the Worker to the **whole hostname** (`staging.example.com/*`): private-route `403`s need the
  Worker to see `/health`, `/inbox` and `/metrics`, and non-Decoy routes continue to the origin behind
  the Worker with `fetch(request)`.
- The Decoy origin must be reachable from the Workers runtime (public hostname restricted to your
  egress, Cloudflare Tunnel or private network). A Decoy bound to `127.0.0.1:4040` on one of your
  machines, as in the Docker kit, is not reachable from Workers.
- On `*.workers.dev` there is no origin behind `fetch(request)`; use it to verify the `403` blocks and
  `/decoy/*` forwarding, or set `LUREGATE_APP_ORIGIN`.
- Service bindings (Worker → Decoy Worker without a public URL) are a natural fit for the Decoy origin
  but are **not** implemented by this kit; the kit only speaks `fetch` to an origin.

## Vercel Edge Runtime

The kit exports `createLuregateEdgeMiddleware(options)` and never reads ambient configuration, so
your `middleware.js` wrapper passes the settings explicitly. For Next.js, use the `passthrough` hook
with `NextResponse.next()` so non-Decoy requests are continued natively instead of fetching your own
deployment URL from inside middleware (which would re-enter the middleware). Edge environment
variables are inlined at build time: redeploy after changing `LUREGATE_DECOY_ORIGIN`. Full wrapper,
`matcher` guidance, verification and removal steps are in the [README](../kits/edge/README.md#vercel-edge-runtime-nextjs-middleware).

## Runtime Compatibility Status

Milestone 6 requires **separate runtime compatibility tests for native Edge support**. This page
separates what has been verified from what has not.

### Compatibility Matrix

| Runtime / Suite | Status | What Is Verified | What Remains Pending |
| --- | --- | --- | --- |
| **Node.js Web Fetch** (`kits/edge/edge-kits.test.mjs`) | **Verified** | Static portability across all 3 `.mjs` kit sources: zero `node:*` imports, zero bare Node built-in imports (`fs`, `http`, `https`, `path`, `crypto`, `child_process`, etc.), zero `process.env` / `process.*` / `globalThis.process` / `global.*` reads, zero `Buffer` references, zero `require(`, zero `__dirname`/`__filename`, zero `console.*` logging, zero `eval`/`new Function`, relative imports only, frozen exports. Functional parity across `cloudflare-worker.mjs`, `vercel-edge-middleware.mjs`, and `luregate-edge.mjs`: private/metrics `403` + `no-store` (case, slashes, percent-encoding, dot segments, malformed encoding, HTTP methods), `Cache-Control: no-store` & `Set-Cookie` removal across `200`/`204`/`301`/`302`/`307`/`308`/`403`/`404`/`429`/`500`/`503`, `502`/`504` timeout/abort/error handling with no leaked internal URLs/headers/tokens, spoofed forwarding headers & all 9 hop-by-hop headers, oversized/traversal/slash-confusion paths, disabled/unset `decoyOrigin` fail-closed routing, streaming bodies, and `passthrough` hook behavior. | Does not exercise native Edge runtime sandboxes, TLS/origin egress, framework adapters, or platform limits. |
| **Local Cloudflare `workerd`** (`kits/edge/workerd-test/workerd.test.mjs`) | **Optional suite passed on `2026-12-20`** (isolated; not in root `npm test`) | Verbatim `cloudflare-worker.mjs` + `luregate-edge.mjs` under local `workerd` `1.20261217.1` against mock loopback origins with no external egress (11/11 passing; see details below). | Not re-run during Node.js Web Fetch checks; does not cover hosted Wrangler deployment, real hostnames, TLS, or Cloudflare Tunnels. |
| **Cloudflare Workers hosted** (`wrangler dev`, `wrangler deploy`) | **Unverified — not yet been executed** | None. | Real hostname route binding, origin reachability behind `fetch(request)`, Tunnel / private network access to Decoy, platform CPU/wall-time limits, service bindings (not implemented). |
| **Vercel Edge Runtime** (Next.js `middleware.js`) | **Unverified — not yet been executed** | None. | Build-time `process.env` inlining in user wrapper, `NextResponse.next()` via `passthrough`, `matcher` coverage for case/duplicate-slash variants, header guards, timeout and body streaming on Vercel Edge. |
| **Deno Deploy** | **Unverified — not yet been executed** | None. | No entry point is shipped; a thin wrapper plus the full compatibility matrix would be required before any claim. |

### Tested — Node.js simulated Web-Fetch runtime

[`edge-kits.test.mjs`](../kits/edge/edge-kits.test.mjs) runs on Node.js (`undici` `Request`/`Response`,
`fetch` injected per invocation). It covers `cloudflare-worker.mjs`, `vercel-edge-middleware.mjs`, and
the shared routing core `luregate-edge.mjs` directly:

- static portability checks on every non-test `.mjs` kit source (discovered dynamically): valid ES module,
  no `node:*` or bare Node built-in import (`fs`, `http`, `path`, `crypto`, `child_process`, etc.), no
  `process.env`/`process.*`/`globalThis.process`/`global.*` reads, no `Buffer`, no `require(`, no
  `__dirname`/`__filename`, no `console.*` logging, no `eval`/`new Function`, relative imports only,
  and frozen exported constants with shared re-export identity;
- `403` + `Cache-Control: no-store` + zero upstream calls for every private and metrics route (casing,
  trailing slash, duplicate slashes, percent-encoding, dot segments, subpaths, malformed encoding,
  GET/POST/HEAD/OPTIONS);
- exact stripping of the 8 sensitive headers (including lowercase duplicates), preservation of other
  headers, `X-Luregate-Public-Proxy: 1` overwriting spoofed client values, all 9 hop-by-hop/transport
  headers dropped on Decoy and `appOrigin` requests, spoofed forwarding/URL headers unable to redirect
  externally or bypass private route blocking, and oversized/deep-traversal/slash-confusion paths handled
  safely without crashing;
- `/decoy/*` forwarded only to the Decoy origin with method, case-sensitive percent-encoded paths,
  query, streaming `ReadableStream` bodies (`duplex: "half"`), and `redirect: "manual"`; every other
  path passed through with cookies and `Authorization` intact;
- `504` on timeout (live `AbortSignal` observed aborting) and `502` on network/type errors or
  disabled/missing/malformed Decoy origin (`undefined`, `null`, `""`, `"   "`, invalid URLs), with
  `Cache-Control: no-store` and exact `{"error":"..."}` bodies leaking no internal host, header, token,
  error class or stack trace;
- `Set-Cookie` (multi-value) removed and `Cache-Control: no-store` enforced on `200`, `204`, `301`,
  `302`, `307`, `308`, `403`, `404`, `429`, `500`, and `503` (Decoy kill-switch) responses with bodies
  and `Retry-After`/`Location` preserved; unrelated upstream headers preserved;
- business application availability and header integrity during a Decoy outage or disabled Decoy
  config (no separate boolean kill-switch exists in the kit; disabling is done by unsetting
  `decoyOrigin` / `LUREGATE_DECOY_ORIGIN`), with and without `appOrigin`; `passthrough` hook delegation
  and options snapshotting for the Vercel factory.

### Tested — local Cloudflare `workerd` runtime

[`kits/edge/workerd-test/workerd.test.mjs`](../kits/edge/workerd-test/workerd.test.mjs) runs the verbatim
[`cloudflare-worker.mjs`](../kits/edge/cloudflare-worker.mjs) and [`luregate-edge.mjs`](../kits/edge/luregate-edge.mjs)
modules directly under the real local **`workerd`** binary using a temporary Cap'n Proto configuration
(no bundler, no Cloudflare account, no external egress). Dependencies are pinned and isolated in
[`kits/edge/workerd-test/package.json`](../kits/edge/workerd-test/package.json) and its lockfile, outside
the root workspace.

| Detail | Value |
| --- | --- |
| Run date | `2026-12-20` |
| `workerd` npm package | `1.20261217.1` (exact pin) |
| Runtime reported by `workerd --version` | `workerd 2026-12-17` (V8 `16.0.141.12`) |
| Worker `compatibilityDate` | `2025-06-01` |
| Test runner / platform | Node.js `v26.13.1`, npm `11.20.0`, Linux `x86_64` |
| Reproduce | `cd kits/edge/workerd-test && npm ci --no-audit --no-fund && npm test` |
| Cleanup | `rm -rf kits/edge/workerd-test/node_modules` |

What the local `workerd` run verified (11 tests, 11 passing):

- **Private routes and metrics:** all 31 normalized/encoded/slash/dot-segment variants (GET/POST) plus
  `HEAD /health` return `403`, `Content-Type: application/json`, `Cache-Control: no-store`,
  `{"error":"Forbidden"}` with zero calls to either mock upstream (sent as raw HTTP/1.1 targets so
  `undici` does not pre-normalize them).
- **Public Decoy forwarding:** `/decoy/*` requests forward method, case-sensitive paths
  (`/decoy/redeem/AbC123`, `/DECOY/Beacon`), percent-encoded path/query (`/decoy/redeem/AbC%2F123?token=XyZ%3D1`),
  and bodies including `Transfer-Encoding: chunked` streaming bodies (`duplex: "half"`).
- **Header boundary:** all 8 sensitive request headers (including lowercase duplicates) and transport
  framing headers are stripped; `X-Luregate-Public-Proxy: 1` overwrites client values; `Host` is rewritten
  to the upstream host; unrelated upstream headers such as `X-Decoy-Debug` pass through.
- **Response hardening:** multi-value `Set-Cookie` headers are removed and `Cache-Control: no-store` is
  forced on `200`, `403`, `503` and `302` Decoy responses, with `redirect: "manual"` preventing redirects
  from being followed.
- **Non-Decoy application pass-through:** both `LUREGATE_APP_ORIGIN` rewriting and omitted-origin
  `fetch(request)` continuation preserve method, path, query, body, `Cookie`, `Authorization`, `302`
  redirects, `Set-Cookie` and `Cache-Control: private` without setting `X-Luregate-Public-Proxy`.
- **Upstream outages and misconfiguration:** hanging Decoy yields minimal `504` within the `150 ms`
  timeout and aborts the loopback upstream socket; TCP reset and unreachable loopback port yield minimal
  `502`; missing or malformed `LUREGATE_DECOY_ORIGIN` fails closed with `502` and zero upstream calls;
  malformed `LUREGATE_APP_ORIGIN` fails loudly (`5xx`) without forwarding; business app routes stay `200`
  during Decoy outages; no internal host, synthetic secret, error class or stack trace leaks.
- **No external egress:** every Worker service runs behind a `globalOutbound` loopback guard with a
  `deny-egress` fallback; an intentional `https://external.example.invalid` probe is blocked inside the
  guard (returning minimal `502` without leaking the origin) and no request reaches `deny-egress`.

**Result:** no compatibility issue was reproduced in `cloudflare-worker.mjs` or `luregate-edge.mjs`, so
no runtime code changes were made and parity with `vercel-edge-middleware.mjs` is unchanged.

> Note: `npm install` in `kits/edge/workerd-test/` prints npm's `install-scripts` notice for
> `workerd@1.20261217.1` (`postinstall: node install.js`); the platform binary package
> `@cloudflare/workerd-linux-64` runs directly without requiring script approval on Linux `x86_64`.

### Not yet been executed — hosted & other native runtimes

| Runtime | Status | What remains to confirm |
| --- | --- | --- |
| **Cloudflare Workers hosted** — Wrangler (`wrangler dev`, `wrangler deploy`) | **not yet been executed** | Route binding on a real hostname, TLS/origin reachability behind `fetch(request)`, Cloudflare Tunnel / private network access to Decoy, platform CPU/wall-time limits, service bindings (not implemented) |
| **Vercel Edge Runtime** (Next.js `middleware.js` on a real deployment) | **not yet been executed** | `process.env` inlining in the user wrapper; `NextResponse.next()` through the `passthrough` hook; `matcher` coverage of case and duplicate-slash variants; header guard behavior; timeout and body streaming |
| **Deno Deploy** | **not yet been executed** | No entry point is shipped; the core uses only Web APIs, so a thin wrapper plus the same test matrix would be required before any claim |

Until those hosted/native runs exist, do not claim hosted Cloudflare Workers validation, native Vercel
Edge Runtime validation, or Deno Deploy support. Future runs should reuse the same request table and
failure injection (hanging upstream, throwing upstream, multi-cookie upstream) and record runtime
version and date here.

## Operational Behavior

- **Logging:** none. The kits never write paths, query strings, headers or client details anywhere,
  matching the `access_log off` posture of the Nginx kit. Edge platform logs are your responsibility:
  keep request URLs and headers out of them.
- **Caching:** Decoy responses are always `Cache-Control: no-store` and are not served from any cache.
  Application responses are returned as received.
- **Redirects:** Decoy and application `3xx` responses are passed through (`redirect: "manual"`), never
  followed by the Edge function.
- **Decoy outage:** `/decoy/*` answers `502` (or `504` on timeout) in bounded time; every other route is
  unaffected because it never depends on the Decoy origin. Stop the Decoy with the kill-switch or by
  shutting it down as described in [Decoy Outages](decoy-outages.md).

## Removal

Edge kits are pure routing layers: removing them never touches the Decoy, its data or your application.

1. **Cloudflare:** remove the hostname route(s) from the Worker, run `wrangler delete`, delete the copied files and the `LUREGATE_*` variables.
2. **Vercel:** delete `middleware.js` (and the copied kit files), remove the environment variables, redeploy.

## Out of Scope

- A Cloudflare service binding or Durable Object–based Decoy origin, and an mTLS or Cloudflare Access–protected Decoy origin.
- A Deno Deploy entry point and the hosted Cloudflare Workers / Vercel Edge Runtime compatibility runs listed above.
- Explicit concurrency capping (`inFlightReq` equivalent), rate limiting and total body-read deadlines.
- Wiring `kits/edge/edge-kits.test.mjs` into the root `npm test` script, the coverage map and the adapter support-level table (the optional `kits/edge/workerd-test/` suite also stays separate from root `npm test`).
