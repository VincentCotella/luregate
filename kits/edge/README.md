# Edge Routing Kits · Cloudflare Workers & Vercel Edge

Public reverse-proxy kits for `@luregate/decoy` on Edge runtimes, built on the **Web Fetch API only**
(no Node.js modules, no ambient environment access, no third-party dependency). They reproduce the
isolation boundary of [`nginx-decoy.conf`](../staging-docker/nginx-decoy.conf),
[`traefik-decoy.yml`](../staging-docker/traefik-decoy.yml) and [`Caddyfile.decoy`](../caddy/Caddyfile.decoy):

- **Private routes denied with `403` + `Cache-Control: no-store`**: `/decoy/self-test`, `/decoy/exercise`,
  `/decoy/metrics`, `/health`, `/inbox` and `/metrics`, for any casing, trailing or duplicate slashes
  and percent-encoded variants. They never reach the Decoy or your application.
- **Only `/decoy/*` is forwarded to the Decoy origin**, with the 8 sensitive request headers stripped
  (`Cookie`, `Authorization`, `Proxy-Authorization`, `X-Luregate-Test-Secret`, `X-Api-Key`, `X-Auth-Token`,
  `X-CSRF-Token`, `X-XSRF-Token`), `X-Luregate-Public-Proxy: 1` forced, a bounded upstream timeout
  (`AbortController`, default `5000 ms`), `Set-Cookie` removed and `Cache-Control: no-store` enforced
  on every Decoy response, including intentional `403` (redeem hold) and `503` (kill-switch).
- **Decoy outages fail closed and quietly**: minimal `502` / `504` JSON bodies, no stack trace, no
  internal URL, no secret. Every other route keeps flowing to the business application untouched.
- **Nothing is logged**: no paths, query strings, headers, cookies or client details are written anywhere.

| File | Role |
| --- | --- |
| [`luregate-edge.mjs`](./luregate-edge.mjs) | Shared routing core (pure `Request` → `Response`) |
| [`cloudflare-worker.mjs`](./cloudflare-worker.mjs) | Cloudflare Workers module entry (`env` bindings → config) |
| [`vercel-edge-middleware.mjs`](./vercel-edge-middleware.mjs) | Vercel Edge Runtime middleware factory (explicit options) |
| [`edge-kits.test.mjs`](./edge-kits.test.mjs) | Static + functional parity tests on a simulated Web-Fetch runtime |
| [`workerd-test/`](./workerd-test/README.md) | Isolated optional compatibility suite running `cloudflare-worker.mjs` under local `workerd` |

> **Test status (read this).** The default suite (`edge-kits.test.mjs`) runs on **Node.js** (undici
> `Request`/`Response` with an injected `fetch`). A separate optional suite in
> [`workerd-test/`](./workerd-test/README.md) executes `cloudflare-worker.mjs` verbatim under local
> **`workerd`** (`1.20261217.1`) against mock loopback origins with no external egress. Hosted
> Cloudflare Workers (`wrangler dev` / `wrangler deploy`), the **Vercel Edge Runtime**, and **Deno Deploy**
> have **not yet been executed**. See [docs/edge-routing.md](../../docs/edge-routing.md) for versions,
> exact commands, cleanup steps, and remaining risks.

## Configuration

| Setting | Cloudflare binding | Vercel factory option | Default |
| --- | --- | --- | --- |
| Decoy origin (bare `http(s)://host[:port]`, no path) | `LUREGATE_DECOY_ORIGIN` | `decoyOrigin` | none → `/decoy/*` fails closed with `502` |
| Application origin for fetch-based pass-through (optional) | `LUREGATE_APP_ORIGIN` | `appOrigin` | omitted → incoming URL reused |
| Decoy upstream timeout in ms (clamped to `30000`) | `LUREGATE_DECOY_TIMEOUT_MS` | `timeoutMs` | `5000` |
| Native pass-through hook (framework continuation) | n/a | `passthrough(request)` | omitted → runtime `fetch` |

Origins carrying a path, query, fragment or credentials are rejected: the Decoy origin fails closed
with `502`; an invalid application origin throws a configuration error instead of silently misrouting traffic.

## Cloudflare Workers

### 1. Deploy

Copy `cloudflare-worker.mjs` and `luregate-edge.mjs` into a Worker project (keep them side by side:
Wrangler bundles the relative import) and point `wrangler.toml` at the entry:

```toml
name = "luregate-edge"
main = "cloudflare-worker.mjs"
compatibility_date = "2025-06-01"

[vars]
LUREGATE_DECOY_ORIGIN = "https://decoy.internal.example"
# LUREGATE_APP_ORIGIN = "https://app.internal.example"
# LUREGATE_DECOY_TIMEOUT_MS = "5000"
```

```bash
wrangler deploy
```

Then bind the Worker to your **whole public hostname** (Workers & Pages → the Worker → Settings →
Domains & Routes → add `staging.example.com/*`, or `routes = [{ pattern = "staging.example.com/*" }]`
in `wrangler.toml`). The full-hostname route is required so `/health`, `/inbox` and `/metrics` are
denied at the edge too; non-Decoy paths continue to your origin with `fetch(request)`.

Notes:
- The Decoy origin must be reachable from the Workers runtime (public hostname restricted to your
  egress, Cloudflare Tunnel, or a private network). `127.0.0.1`/`10.x` addresses from your own
  machines are not reachable from Workers.
- On the `*.workers.dev` preview URL, pass-through via `fetch(request)` has no origin behind it:
  use it to check the `403` blocks and `/decoy/*` forwarding, and set `LUREGATE_APP_ORIGIN` if you also
  need to exercise pass-through there.
- Keep the Decoy's own control and metrics access on its private interface only, exactly as with the
  Nginx and Traefik kits.

### 2. Verify

```bash
# Private routes: 403, no-store, never proxied
curl -sS -i https://staging.example.com/decoy/self-test
curl -sS -i https://staging.example.com/METRICS/

# Decoy route: Decoy JSON, Cache-Control: no-store, no Set-Cookie, cookies not forwarded
curl -sS -i -H 'Cookie: app-session=1' https://staging.example.com/decoy/beacon

# Application route: untouched (cookies intact, application Cache-Control preserved)
curl -sS -i -H 'Cookie: app-session=1' https://staging.example.com/api/orders

# Stop the Decoy: /decoy/* returns 502 {"error":"Bad gateway"}, the application still answers 200
```

### 3. Remove

Remove the route(s) from the Worker (Settings → Domains & Routes), then:

```bash
wrangler delete
```

Delete the copied files and the `LUREGATE_*` variables. The Decoy itself is not touched.

## Vercel Edge Runtime (Next.js middleware)

The kit never reads ambient configuration, so your `middleware.js` wrapper passes the settings
explicitly and continues non-Decoy requests natively with `NextResponse.next()`:

```js
// middleware.js (project root or src/) — your wrapper, not part of the kit.
import { NextResponse } from "next/server";
import { createLuregateEdgeMiddleware } from "./kits/edge/vercel-edge-middleware.mjs";

const luregate = createLuregateEdgeMiddleware({
  decoyOrigin: process.env.LUREGATE_DECOY_ORIGIN,
  timeoutMs: 5000,
  passthrough: () => NextResponse.next(),
});

export default luregate;

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
```

1. Set `LUREGATE_DECOY_ORIGIN` in Project → Settings → Environment Variables (Edge variables are
   inlined at build time: redeploy after changing them).
2. Keep `vercel-edge-middleware.mjs` and `luregate-edge.mjs` next to each other (import path above
   assumes the repository checkout; copy both files into your project otherwise).
3. Use a wide `matcher`: the `403` parity for `/health`, `/inbox`, `/metrics` and case/duplicate-slash
   variants relies on the middleware seeing those requests.
4. Use the `passthrough` hook (`NextResponse.next()`) rather than fetching your own deployment URL from
   inside middleware, which would re-enter the middleware.

Verify with the same `curl` commands as above against your deployment URL. Remove by deleting
`middleware.js` (and the copied kit files), removing the environment variables and redeploying.

## Run the tests

```bash
node --test kits/edge/edge-kits.test.mjs
```

The default suite checks statically that every kit source is a dependency-free ES module free of Node.js
APIs, then exercises both entry points on a simulated runtime: `403` for every private route variant,
exact stripping of the 8 headers, `X-Luregate-Public-Proxy: 1`, `504` on timeout, `502` on network
failure and on missing/malformed Decoy origin, `Set-Cookie`/`Cache-Control` hardening, application
availability during a Decoy outage, and absence of internal URL/secret/stack-trace leaks.

To run the separate isolated local `workerd` compatibility suite (without affecting the root package):

```bash
cd kits/edge/workerd-test
npm ci --no-audit --no-fund
npm test
# Cleanup:
rm -rf node_modules
```

## Known parity gaps

- **No explicit concurrency cap.** Traefik's `inFlightReq` (`20`) has no equivalent here; Edge
  platforms isolate each invocation and the bounded upstream timeout is the primary protection.
- **Timeout covers the wait for response headers, not the body stream** (same caveat as Traefik's
  `forwardingTimeouts`). Clients keep their own read timeouts.
- **`/health`, `/inbox` and `/metrics` are blocked on the whole hostname.** If your application exposes
  its own routes there, narrow `PRIVATE_ROUTE_PATTERNS` in `luregate-edge.mjs` the way the Nginx kit
  documents for `/metrics`, and keep Decoy control/metrics access private.
