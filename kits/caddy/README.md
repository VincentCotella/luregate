# Caddy v2 Kit · Luregate Decoy Reverse Proxy

Mount `@luregate/decoy` behind an existing Caddy v2 (`>= 2.7`) server with the same isolation boundary as [`kits/staging-docker/nginx-decoy.conf`](../staging-docker/nginx-decoy.conf) and [`kits/staging-docker/traefik-decoy.yml`](../staging-docker/traefik-decoy.yml).

## Security guarantees

- **Private control routes blocked:** `/decoy/self-test` and `/decoy/exercise` (exact, trailing slash, subpaths, case-insensitive) return `403`.
- **Internal routes never exposed:** `/health` and `/inbox` are never proxied by this snippet. Keep control access on loopback (`127.0.0.1:4040`).
- **Sensitive request headers stripped:** `Cookie`, `Authorization`, `Proxy-Authorization`, `X-Luregate-Test-Secret`, `X-Api-Key`, `X-Auth-Token`, `X-CSRF-Token`, and `X-XSRF-Token`.
- **Public ingress marker:** overwrites `X-Luregate-Public-Proxy: 1` so `@luregate/decoy` also refuses private control routes as defense in depth.
- **Response hardening & bounded timeouts:** strips `Set-Cookie`, enforces `Cache-Control: no-store`, and bounds `dial_timeout`, `read_timeout`, `write_timeout`, and `response_header_timeout` to `5s`.
- **No unredacted access logs:** uses `log_skip` on decoy routes so raw IPs, query strings, cookies, referers, and auth headers are not written to disk.

## 1. Install

1. Copy [`Caddyfile.decoy`](./Caddyfile.decoy) to `/etc/caddy/Caddyfile.decoy`:

```bash
sudo install -m 0644 kits/caddy/Caddyfile.decoy /etc/caddy/Caddyfile.decoy
```

2. Import the snippet inside your staging site block in `/etc/caddy/Caddyfile`:

```caddyfile
import /etc/caddy/Caddyfile.decoy

staging.example.invalid {
    import luregate_decoy
    # ... existing app handlers ...
}
```

3. Validate and reload Caddy:

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

## 2. Verify

Run against your public staging hostname (replace `staging.example.invalid` with your host):

```bash
# Public decoy route should NOT return 403 from the proxy and should carry Cache-Control: no-store
curl -sS -D - -o /dev/null https://staging.example.invalid/decoy/

# Private control routes must be denied (403), including case variants and subpaths
curl -sS -o /dev/null -w "%{http_code}\n" https://staging.example.invalid/decoy/self-test
curl -sS -o /dev/null -w "%{http_code}\n" https://staging.example.invalid/decoy/SELF-TEST/
curl -sS -o /dev/null -w "%{http_code}\n" https://staging.example.invalid/decoy/exercise
curl -sS -o /dev/null -w "%{http_code}\n" https://staging.example.invalid/decoy/exercise/run

# /health and /inbox must not be served by Decoy on public ingress
curl -sS -o /dev/null -w "%{http_code}\n" https://staging.example.invalid/health
curl -sS -o /dev/null -w "%{http_code}\n" https://staging.example.invalid/inbox
```

Also verify the private control plane locally on loopback:

```bash
luregate self-test --url http://127.0.0.1:4040 --secret "$LUREGATE_TEST_SECRET" --expect-version "0.1.0"
```

## 3. Instant kill-switch

Trigger the hot kill-switch on the Decoy host without modifying Caddy:

```bash
# Docker kit:
touch ./killswitch/DISABLE

# systemd kit:
sudo touch /run/luregate-decoy/DISABLE
```

Re-enable by removing the `DISABLE` file.

## 4. Clean removal

1. Remove `import /etc/caddy/Caddyfile.decoy` and `import luregate_decoy` from `/etc/caddy/Caddyfile`.
2. Delete the snippet file:

```bash
sudo rm -f /etc/caddy/Caddyfile.decoy
```

3. Validate and reload Caddy:

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

4. Confirm `/decoy/` is no longer routed to Decoy.
