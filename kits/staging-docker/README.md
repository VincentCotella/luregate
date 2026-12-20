# Staging Docker Kit · Luregate Decoy Service

Standalone decoy service (`@luregate/decoy`) isolated from your production app:
- **Zero access** to your business database, app cookies, or production secrets.
- **Read-only root filesystem** (`read_only: true`), `cap_drop: [ALL]`, non-root `node` user.
- **No raw IPs, cookies, or plaintext tokens** persisted in application logs.

## 1. Start in Staging

```bash
mkdir -p killswitch
LUREGATE_TEST_SECRET="$(openssl rand -hex 24)" \
LUREGATE_WEBHOOK_URL="https://hooks.example.local/luregate" \
LUREGATE_RELEASE_VERSION="1.0.0" \
docker compose up -d --build
```

## 2. Verify Test Channel (CI)

```bash
luregate self-test --url http://127.0.0.1:4040 --secret "$LUREGATE_TEST_SECRET" --expect-version "1.0.0"
```
> Emits **zero** alerts to the operational channel.

## 3. Verify Operational Channel (EXERCISE)

Run at initial setup and after any webhook change:
```bash
luregate exercise --url http://127.0.0.1:4040 --secret "$LUREGATE_TEST_SECRET"
```
Have the on-call owner confirm receipt of the `EXERCISE` alert. Until confirmed, treat the operational channel as **unverified**.

## 4. Instant Kill-Switch (Without Redeploying Your App)

Option A — **Hot kill-switch (1 second):**
```bash
touch ./killswitch/DISABLE
```
The service immediately returns `503` without restarting the container. Re-enable with `rm ./killswitch/DISABLE`.

Option B — **Stop container completely:**
```bash
docker compose down
```

## 5. Reverse Proxy Mounting (Nginx & Traefik)

Both [`nginx-decoy.conf`](./nginx-decoy.conf) and [`traefik-decoy.yml`](./traefik-decoy.yml) enforce the same isolation boundary when exposing `/decoy/` behind your staging proxy:

- **Sensitive request headers stripped before forwarding:** `Cookie`, `Authorization`, `Proxy-Authorization`, `X-Luregate-Test-Secret`, `X-Api-Key`, `X-Auth-Token`, `X-CSRF-Token`, and `X-XSRF-Token`.
- **Public ingress marker:** both proxies overwrite `X-Luregate-Public-Proxy: 1`, which also instructs `@luregate/decoy` itself to refuse private control routes even if a proxy rule is misconfigured.
- **Private control and metrics routes kept off public ingress:** `/decoy/self-test`, `/decoy/exercise`, `/decoy/metrics`, and `/metrics` are explicitly denied with `403` at the proxy; `/health` and `/inbox` are never routed to Decoy from these snippets. Keep control and metrics access on loopback (`127.0.0.1:4040`) or an isolated internal network. If your business application exposes its own `/metrics` endpoint on the same server/entrypoint, narrow the `/metrics` deny rule to `/decoy/metrics` or scope it with a `Host()` matcher.
- **Bounded timeouts, concurrency & response hardening:**
  - 5-second upstream connect/send/read timeouts (Nginx) and 5-second dial/response-header timeouts (Traefik `serversTransports`).
  - `Cache-Control: no-store` enforced on all responses (including `4xx`/`5xx`), and `Set-Cookie` stripped from responses.
  - **Nginx:** disables `proxy_buffering`, `proxy_cache`, and `proxy_next_upstream`, hides upstream `Cache-Control` to prevent duplicate headers with `add_header Cache-Control "no-store" always;`, keeps `proxy_intercept_errors off;` so Decoy's intentional `403`/`503` JSON bodies stay intact, and serves minimal JSON bodies for Nginx-generated `502`/`504` errors (`server_tokens off;` is recommended in your parent `http`/`server` block).
  - **Traefik v3:** uses a priority-`1000` deny router (`luregate-decoy-deny`) with `ipAllowList` + `noop@internal` to return explicit `403` (with `Cache-Control: no-store`) and caps global concurrent `/decoy/` requests with `inFlightReq` (`amount: 20`). Version notes: `ipAllowList` replaces Traefik v2's `ipWhiteList`; `rejectStatusCode` requires v3.1+ (omitted because `403` is the default); `forwardingTimeouts` does not cap total response-body read time (set `respondingTimeouts.readTimeout` in static `traefik.yml` if needed).
- **Redacted logging:**
  - **Nginx:** `nginx-decoy.conf` sets `access_log off;` on decoy locations by default so raw client IPs, query strings, cookies, referers, and auth headers are never written to unredacted access logs. If you need proxy access logs, define a minimal `log_format` in `http { ... }` without request paths, query strings, client IPs or headers:
    ```nginx
    log_format luregate_redacted '$time_iso8601 $request_method $status $request_time';
    ```
  - **Traefik v3:** configure access-log field redaction in your static `traefik.yml` (dynamic file-provider configs like `traefik-decoy.yml` do not support `accessLog`):
    ```yaml
    accessLog:
      fields:
        defaultMode: drop
        names:
          StartUTC: keep
          RequestMethod: keep
          DownstreamStatus: keep
          Duration: keep
          RouterName: keep
        headers:
          defaultMode: drop
    ```

## 6. Resource Limits & Opt-in Observability

`docker-compose.yml` bounds container usage to `mem_limit: 256m` and `cpus: 0.5` so a stalled or probed Decoy cannot starve co-located staging services.

All observability exports are **disabled by default** (see [`docs/decoy-observability.md`](../../docs/decoy-observability.md)). Uncomment only what you need in `docker-compose.yml` (or pass via your staging environment):

| Integration | Environment variables | Default |
| --- | --- | --- |
| Prometheus / OpenMetrics *(private only; never expose publicly)* | `LUREGATE_METRICS_ENABLED`, `LUREGATE_METRICS_PATH` | disabled (`false`), `/metrics` |
| OpenTelemetry OTLP/HTTP JSON | `LUREGATE_OTEL_ENABLED`, `LUREGATE_OTEL_ENDPOINT`, `LUREGATE_OTEL_HEADERS_JSON`, `LUREGATE_OTEL_SERVICE_NAME`, `LUREGATE_OTEL_TIMEOUT_MS` | disabled (`false`), `luregate-decoy`, `3000` |
| Syslog RFC 5424 (`udp` or `tcp`) | `LUREGATE_SYSLOG_ENABLED`, `LUREGATE_SYSLOG_PROTOCOL`, `LUREGATE_SYSLOG_HOST`, `LUREGATE_SYSLOG_PORT`, `LUREGATE_SYSLOG_APP_NAME`, `LUREGATE_SYSLOG_HOSTNAME`, `LUREGATE_SYSLOG_FACILITY`, `LUREGATE_SYSLOG_TIMEOUT_MS` | disabled (`false`), `udp`, `514`, `luregate-decoy`, `16`, `2000` |

> **Kill-switch vs. healthcheck:** `/health` intentionally returns HTTP `200` with `"enabled": false` while `./killswitch/DISABLE` exists so Docker does not restart-loop an operator-disabled container. Monitor the `enabled` field (or `luregate_decoy_enabled` when private metrics are enabled).
