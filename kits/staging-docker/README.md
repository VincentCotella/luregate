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
- **Private control routes kept off public ingress:** `/decoy/self-test` and `/decoy/exercise` are explicitly blocked at the proxy; `/health` and `/inbox` are never routed to Decoy from these snippets. Keep control access on loopback (`127.0.0.1:4040`) or an isolated internal network.
- **Bounded timeouts & response hardening:** 5-second upstream connect/read timeouts, `Cache-Control: no-store`, and `Set-Cookie` stripped from responses.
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
