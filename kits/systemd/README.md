# systemd Kit · Luregate Decoy Standalone VPS Service

Hardened `systemd` unit for running a **single memory-backed** `@luregate/decoy` instance bound to loopback (`127.0.0.1:4040`) behind a hardened reverse proxy (Nginx, Traefik, or Caddy).

## Hardening highlights

- Runs unprivileged via `DynamicUser=yes` with empty `CapabilityBoundingSet=` and `NoNewPrivileges=yes`.
- Strict filesystem and kernel isolation: `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictSUIDSGID=yes`, `RestrictRealtime=yes`, `LockPersonality=yes`.
- Secrets loaded from `/etc/luregate-decoy/luregate-decoy.env` (mode `0600`, `root:root`) — zero inline secrets in the unit file.
- Bound memory (`MemoryMax=256M`) and loopback-only default (`127.0.0.1:4040`).
- `MemoryDenyWriteExecute=no` is intentional because Node.js V8 JIT requires writable executable memory pages.

## 1. Deploy

1. Build and install the `@luregate/decoy` bundle into `/opt/luregate-decoy` (Node.js `>= 22` at `/usr/bin/node`):

```bash
npm ci && npm run build
sudo install -d -m 0755 /opt/luregate-decoy
sudo cp -r packages/decoy/package.json packages/decoy/dist /opt/luregate-decoy/
```

2. Create the environment file with strict permissions (`0600`):

```bash
sudo install -d -m 0700 /etc/luregate-decoy
sudo install -m 0600 kits/systemd/luregate-decoy.env.example /etc/luregate-decoy/luregate-decoy.env
# Edit /etc/luregate-decoy/luregate-decoy.env and set LUREGATE_TEST_SECRET (e.g. openssl rand -hex 24)
# and optional LUREGATE_WEBHOOK_URL / LUREGATE_TEST_WEBHOOK_URL.
```

3. Install, verify, and enable the unit:

```bash
sudo install -m 0644 kits/systemd/luregate-decoy.service /etc/systemd/system/luregate-decoy.service
sudo systemd-analyze verify /etc/systemd/system/luregate-decoy.service
sudo systemctl daemon-reload
sudo systemctl enable --now luregate-decoy.service
```

## 2. Verify

```bash
# Confirm service status and loopback-only listener
sudo systemctl status luregate-decoy.service --no-pager
curl -sf http://127.0.0.1:4040/health

# Run the private self-test over loopback (zero operational alerts)
luregate self-test --url http://127.0.0.1:4040 --secret "$LUREGATE_TEST_SECRET" --expect-version "0.1.0"

# Inspect redacted JSON logs in journald
sudo journalctl -u luregate-decoy.service -n 20 --no-pager
```

Before exposing `/decoy/` publicly, mount it behind one of the hardened reverse proxy configs (`kits/staging-docker/nginx-decoy.conf`, `kits/staging-docker/traefik-decoy.yml`, or `kits/caddy/Caddyfile.decoy`).

## 3. Instant kill-switch

Hot-disable without restarting the unit:

```bash
sudo touch /run/luregate-decoy/DISABLE
```

The service returns `503` immediately. Re-enable with:

```bash
sudo rm -f /run/luregate-decoy/DISABLE
```

## 4. Clean removal

```bash
sudo systemctl disable --now luregate-decoy.service
sudo rm -f /etc/systemd/system/luregate-decoy.service
sudo systemctl daemon-reload
sudo rm -rf /etc/luregate-decoy /run/luregate-decoy /opt/luregate-decoy
```

Confirm no process remains listening on `127.0.0.1:4040` and remove your reverse proxy snippet if installed.
