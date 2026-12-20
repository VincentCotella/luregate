# Proxy and Decoy Outage Resilience

**Milestone 4 · Operate Decoy independently** · [Staging Docker Kit](../kits/staging-docker/README.md) · [Outage Test Suite](../kits/staging-docker/outage-resilience.test.mjs) · [Roadmap](../ROADMAP.md)

Luregate Decoy is an optional, isolated sidecar service. A disabled, slow, crashed, or misconfigured Decoy — or a failure on the Decoy proxy path — must degrade only `/decoy/*` traffic while the business application remains available, responsive, and free of secret or stack-trace leaks.

## Verification Command

```bash
npm run build && node --test kits/staging-docker/outage-resilience.test.mjs
```

The test harness uses only Node.js built-ins and the compiled `@luregate/decoy` server (`packages/decoy/dist/index.js`). It runs three local HTTP servers on ephemeral loopback ports (`127.0.0.1:0`):

1. **Business application** serving `/`, `/api/health`, and `/api/orders` (verifying that application cookies and `Authorization` headers remain intact).
2. **Real `@luregate/decoy` service** (`createDecoyServer` + `DecoyEngine`) wired to a temporary `DISABLE` kill-switch file.
3. **Minimal reverse proxy** reproducing the routing, header-stripping, private-route blocking, and bounded-timeout behavior specified in [`kits/staging-docker/nginx-decoy.conf`](../kits/staging-docker/nginx-decoy.conf) and [`kits/staging-docker/traefik-decoy.yml`](../kits/staging-docker/traefik-decoy.yml), using separate HTTP connection pools for app and Decoy upstreams.

## Failure Matrix Exercised

| Scenario | Fault Injected | Observed `/decoy/*` Behavior | Observed App Behavior (`/`, `/api/health`, `/api/orders`) | Security & Isolation Checks |
| --- | --- | --- | --- | --- |
| Baseline & route isolation | None (healthy stack) | `200` on `/decoy/export-archive`; `Authorization` stripped before Decoy (`400` on Bearer-only redeem) | `200` on all routes; `Cookie` and `Authorization` preserved on `/api/orders` | `/decoy/self-test`, `/decoy/SELF-TEST/`, `/decoy/exercise`, `/__decoy/*` return `403`; `/health` and `/inbox` never route to Decoy |
| Hot kill-switch (`DISABLE` file) | Create `DISABLE` file without restarting Decoy or proxy | Immediate `503` (`status: "disabled"`) on GET/POST `/decoy/*`; loopback `/health` stays `200` (`enabled: false`) | `200` on all routes at normal latency, including concurrently with `/decoy/*` | `Cache-Control: no-store`; zero secret or stack leakage |
| Decoy crash / hard shutdown | Close Decoy server and active sockets (`ECONNREFUSED`) | Clean `502` on GET/POST `/decoy/*` | `200` on all routes during and after shutdown | `Cache-Control: no-store`, no `Set-Cookie`, zero stack trace, secret, or internal port disclosure |
| Decoy timeout / excessive latency | Upstream Decoy stalls `2500ms` behind a `250ms` proxy timeout | Clean `504 Gateway Timeout` well below upstream stall duration | Concurrent app requests finish with `200` in `< 200ms` (unblocked by stalled Decoy requests) | Upstream socket destroyed on timeout; sanitized `504` body with `Cache-Control: no-store` |
| Misconfigured target & TCP reset | Unreachable target port, then immediate `socket.destroy()` | Clean `502 Bad Gateway` for both faults | `200` on both shared proxy and independent direct app ingress | Zero stack trace (`Error:`, `at `, `ECONNREFUSED`, `ECONNRESET`), zero secret or port leakage |
| Shared proxy outage | Shut down the shared Decoy-bearing proxy completely | Shared proxy unreachable | Independent/direct app ingress and direct app upstream continue returning `200` | Confirms the business application has zero runtime dependency on Decoy or the Decoy proxy |
| Recovery | Crash + `DISABLE` -> restart Decoy -> remove `DISABLE` | `502` (stopped) -> `503` (restarted with `DISABLE` still present) -> `200` notice + full `request` (`200`) / `redeem` (`403`) alert flow | 12/12 application probes across all four phases return `200` (100% continuity) | Operational alert pipeline resumes (`operationalAlertsEmitted === 1`) immediately after removing `DISABLE` |
| Static config verification | Parse [`nginx-decoy.conf`](../kits/staging-docker/nginx-decoy.conf), [`traefik-decoy.yml`](../kits/staging-docker/traefik-decoy.yml), and [`docker-compose.yml`](../kits/staging-docker/docker-compose.yml) | Verifies route scoping, 8 stripped headers, `X-Luregate-Public-Proxy: 1`, `5s` timeouts, `DISABLE` mount, loopback bind, read-only container | Verifies neither proxy snippet captures `/` or `/api/*`, nor routes `/health` or `/inbox` publicly | Read-only static audit; no proxy configs modified |

## Application and Decoy Isolation Guarantees

1. **Zero shared runtime state or data plane:** Decoy has no access to business databases, application sessions, or production secrets. Stopping or removing Decoy never breaks application startup, request handling, or `luregate check`.
2. **Strict prefix and header boundary:** Public proxy snippets forward only `/decoy/*` to Decoy, strip all eight canonical sensitive request headers (`Cookie`, `Authorization`, `Proxy-Authorization`, `X-Luregate-Test-Secret`, `X-Api-Key`, `X-Auth-Token`, `X-CSRF-Token`, `X-XSRF-Token`), and inject `X-Luregate-Public-Proxy: 1` so `@luregate/decoy` also enforces defense-in-depth denial of private control routes. Business application routes keep their own cookies and authorization headers untouched.
3. **Bounded upstream latency:** Both Nginx (`proxy_connect_timeout`, `proxy_send_timeout`, `proxy_read_timeout`) and Traefik (`dialTimeout`, `responseHeaderTimeout`) enforce `5s` upstream timeouts in the shipped staging configs so a hanging Decoy cannot pin proxy requests indefinitely.
4. **Instant operator kill-switch without restart loops:** Writing the mounted `DISABLE` file causes `@luregate/decoy` to return `503` on public routes immediately without restarting the process, while loopback `/health` continues returning HTTP `200` with `enabled: false` so container orchestrators do not thrash a deliberately disabled service.
5. **No sensitive disclosure on failure:** Error responses on Decoy outages contain no stack traces, internal socket errors, upstream ports, or request/webhook secrets.

## Static Audit of Staging Proxy and Compose Configurations

The shipped staging files were audited read-only without modifying them in this lot. All baseline security and timeout controls are present, and the following resilience gaps and nuances should be considered before promoting staging configs to higher-traffic environments:

### `kits/staging-docker/nginx-decoy.conf`

**Verified present:**
- Scoped strictly to `location /decoy/` and `location ~* ^/decoy/(self-test|exercise)(/|$)` (`return 403;`); does not touch `/` or `/api/*` and never routes `/health` or `/inbox`.
- Enforces `proxy_connect_timeout 5s;`, `proxy_send_timeout 5s;`, `proxy_read_timeout 5s;`, `proxy_cache off;`, `access_log off;`, `proxy_hide_header Set-Cookie;`, `X-Luregate-Public-Proxy "1"`, and strips all eight sensitive headers.

**Observed gaps (left unmodified in this lot):**
- **No `add_header Cache-Control "no-store" always;`:** Relies on Decoy's own `Cache-Control: no-store` response header. When Decoy is unreachable and Nginx generates `502`/`504` (or `403` on the deny block), `Cache-Control: no-store` is not added by `nginx-decoy.conf` (compare with `kits/kubernetes/ingress.yaml`, which sets `add_header Cache-Control "no-store" always;`).
- **No `proxy_buffering off;`:** Nginx defaults to response buffering, whereas `kits/kubernetes/ingress.yaml` disables buffering.
- **No `proxy_next_upstream off;`:** Harmless with a single literal `127.0.0.1:4040` backend, but if operators migrate `proxy_pass` to a multi-server `upstream` block, automatic retries could multiply outage latency.
- **No `proxy_intercept_errors` / custom minimal error body:** On `502`/`504`, Nginx returns its default HTML error page (which discloses the Nginx version unless `server_tokens off;` is configured in the parent `http`/`server` block).
- **No connection or request concurrency cap (`limit_conn` / `limit_req` / `max_conns`):** Bounded `5s` timeouts cap per-request duration, but shared Nginx worker connections are not capped specifically for `/decoy/`.
- **Private route prefix note (`/__decoy/*`):** `@luregate/decoy` does not expose `/__decoy/*` endpoints; its private control and inspection routes are `/decoy/self-test`, `/decoy/exercise`, `/health`, and `/inbox`. If a deployment introduces custom `/__decoy/*` internal paths, add an explicit `403` location block.

### `kits/staging-docker/traefik-decoy.yml`

**Verified present:**
- Router rule `PathPrefix('/decoy/') && !PathRegexp('(?i)^/decoy/(self-test|exercise)(/|$)')` excludes private control routes and never routes `/health` or `/inbox`.
- Middleware strips all eight sensitive request headers, sets `X-Luregate-Public-Proxy: "1"`, strips `Set-Cookie`, and enforces `Cache-Control: "no-store"`.
- Transport `luregate-decoy-transport` configures `dialTimeout: 5s`, `responseHeaderTimeout: 5s`, `idleConnTimeout: 30s` and is wired to `luregate-decoy-svc`.

**Observed gaps (left unmodified in this lot):**
- **No total response-body read timeout:** `forwardingTimeouts` caps TCP dial and response headers (`5s`), but does not bound a degraded upstream that sends headers promptly and then stalls mid-body.
- **Excluded control routes fall through instead of returning explicit `403`:** Because `!PathRegexp(...)` prevents `luregate-decoy` from matching `/decoy/self-test` and `/decoy/exercise`, those requests fall through to lower-priority routers (typically the business application catch-all or Traefik's `404`), rather than returning an explicit `403` like `nginx-decoy.conf`. Operators should verify their app catch-all behavior or add a higher-priority deny router if strict `403` parity is required.
- **No `inFlightReq`, `circuitBreaker`, or `loadBalancer.healthCheck`:** Optional Traefik middlewares to bound simultaneous `/decoy/` concurrency or fast-fail during extended Decoy outages are not included in the minimal snippet.
- **Docker network coupling on `http://luregate-decoy:4040`:** Unlike `nginx-decoy.conf` (`127.0.0.1:4040`), `traefik-decoy.yml` expects Traefik to share a Docker network where `luregate-decoy` resolves via DNS; otherwise `/decoy/*` fails with `502` (application routes remain unaffected).

### `kits/staging-docker/docker-compose.yml`

**Verified present:**
- Read-only kill-switch mount (`./killswitch:/run/luregate:ro`, `LUREGATE_KILL_SWITCH_FILE: "/run/luregate/DISABLE"`), loopback publish (`127.0.0.1:4040:4040`), `read_only: true`, `no-new-privileges:true`, `cap_drop: [ALL]`, `restart: unless-stopped`, and a bounded `5s` healthcheck.

**Observed nuances (left unmodified in this lot):**
- **No container CPU/memory limits:** Unlike `kits/systemd/luregate-decoy.service` (`MemoryMax=`) and `kits/kubernetes/deployment.yaml`, `docker-compose.yml` does not set `mem_limit` or `cpus`. Adding limits is recommended when co-locating Decoy on the same host as staging services.
- **Kill-switch vs. container healthcheck:** `/health` intentionally returns HTTP `200` (`{ "enabled": false }`) while `DISABLE` exists so Docker does not restart-loop an operator-disabled container. Operational dashboards should inspect the `enabled` boolean rather than relying solely on Docker container health state.

## What Remains Unverified

The automated suite validates in-process HTTP failure isolation and static staging configurations, not full infrastructure runtime behavior. The following remain unverified by this suite:

- **Real reverse-proxy binaries in live containers/hosts:** Running actual `nginx`, `traefik`, `caddy`, or `ingress-nginx` processes against `@luregate/decoy` under live upstream outages, HTTP/2 multiplexing, TLS termination, and reload behavior.
- **L3/L4 network partitions in Docker Compose or Kubernetes:** Packet drops (`iptables`/`nftables`), bridge disconnection, DNS resolution blackholes, Kubernetes `NetworkPolicy` enforcement, pod eviction, and OOMKill recovery.
- **Sustained load and worker-pool saturation:** High-concurrency probing or slow-loris / tarpit pressure against shared proxy worker pools to validate memory, file-descriptor, and tail-latency budgets for the business application.
- **Multi-replica / shared-state failover:** Default Decoy storage remains single-replica in memory; distributed storage failover is out of scope until shared storage is validated.
