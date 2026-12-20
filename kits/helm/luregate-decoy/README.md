# Helm Chart Kit · Luregate Decoy

Hardened Helm v2 chart (`luregate-decoy`) deploying a **single memory-backed** `@luregate/decoy` replica (`ClusterIP`, read-only root filesystem, `restricted` Pod Security Standard, `NetworkPolicy` enabled, `Ingress` disabled by default, zero inline secrets).

## Guardrails

- **Single-replica enforcement:** the chart intentionally fails template rendering if `replicaCount` is greater than `1`, negative, boolean, or non-integer (`0` is allowed for scale-down), because shared storage across multiple replicas is not validated yet.
- **Zero inline secrets:** pass `existingSecret` pointing to a pre-created Kubernetes Secret with optional `LUREGATE_TEST_SECRET`, `LUREGATE_WEBHOOK_URL`, and `LUREGATE_TEST_WEBHOOK_URL` keys.
- **Image digest pinning:** set `image.repository` and `image.digest` (`sha256:<64-lowercase-hex>`) in production values; malformed digests fail template rendering.
- **Controller-specific Ingress:** `ingress.enabled` defaults to `false`. Default annotations target `ingress-nginx` and must be adapted if using another controller. Private/internal paths (`/`, `/health`, `/inbox`, `/metrics`, `/decoy/metrics`, `/decoy/self-test`, `/decoy/exercise`) are rejected at template time.

## 1. Install / Upgrade

```bash
kubectl create namespace luregate-decoy

# Create the Secret out of band (zero secrets in Helm values)
kubectl -n luregate-decoy create secret generic luregate-decoy-secrets \
  --from-literal=LUREGATE_TEST_SECRET="$(openssl rand -hex 24)" \
  --from-literal=LUREGATE_WEBHOOK_URL="https://hooks.example.invalid/luregate" \
  --from-literal=LUREGATE_TEST_WEBHOOK_URL=""

# Render locally first to inspect the manifests
helm template luregate-decoy ./kits/helm/luregate-decoy \
  --namespace luregate-decoy \
  --set image.repository=ghcr.io/OWNER/luregate-decoy \
  --set image.digest=sha256:<verified-digest> \
  --set existingSecret=luregate-decoy-secrets

# Install or upgrade
helm upgrade --install luregate-decoy ./kits/helm/luregate-decoy \
  --namespace luregate-decoy \
  --set image.repository=ghcr.io/OWNER/luregate-decoy \
  --set image.digest=sha256:<verified-digest> \
  --set existingSecret=luregate-decoy-secrets
```

If enabling Ingress (`--set ingress.enabled=true`), label your ingress controller namespace:

```bash
kubectl label namespace ingress-nginx luregate.dev/ingress-allowed=true
```

## 2. Validate locally (no cluster access)

Run the structural and real-tool rendering checks offline (no kubeconfig, no cluster access, no `apply`/`delete`):

```bash
helm version
helm lint ./kits/helm/luregate-decoy --strict
helm lint ./kits/helm/luregate-decoy --strict --set ingress.enabled=true
helm template luregate-decoy ./kits/helm/luregate-decoy --namespace luregate-decoy
helm template luregate-decoy ./kits/helm/luregate-decoy \
  --namespace luregate-decoy \
  --set image.repository=ghcr.io/OWNER/luregate-decoy \
  --set image.digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  --set existingSecret=luregate-decoy-secrets \
  --set ingress.enabled=true

node --test kits/deploy-kits.test.mjs kits/render-deploy-kits.test.mjs
# Fail instead of skipping if helm or kubectl is missing on PATH:
LUREGATE_REQUIRE_K8S_TOOLS=1 node --test kits/render-deploy-kits.test.mjs
```

The chart intentionally omits `metadata.namespace` from rendered manifests so `--namespace` controls placement during `helm upgrade --install` (standard Helm convention; `helm template` does not inject `metadata.namespace`). When `helm` or `kubectl` is absent from `PATH`, `kits/render-deploy-kits.test.mjs` marks those tests as skipped (never as passed).

## 3. Verify in-cluster

```bash
helm status luregate-decoy -n luregate-decoy
kubectl -n luregate-decoy port-forward svc/luregate-decoy 4040:4040
curl -sf http://127.0.0.1:4040/health
luregate self-test --url http://127.0.0.1:4040 --secret "$LUREGATE_TEST_SECRET" --expect-version "0.1.0"
```

When Ingress is enabled, also verify `/decoy/self-test`, `/decoy/exercise`, `/decoy/metrics`, and `/metrics` (exact, trailing slash, subpaths, case variants) return `403` with `Cache-Control: no-store`, `/health` and `/inbox` are not routed publicly, and `/decoy/` returns `Cache-Control: no-store`.

## Limitations

- **Shared-host `/metrics` conflict:** `nginx.ingress.kubernetes.io/server-snippet` applies to the entire `server` block for the Ingress host. If another Ingress on the same host exposes a business `/metrics` endpoint, remove or narrow the `^/metrics(/|$)` block (`spec.rules` never routes `/metrics` to Decoy).
- **Snippet annotations required and override hazard:** `ingress-nginx` disables `server-snippet` and `configuration-snippet` by default unless `allow-snippet-annotations` is enabled. If snippets are disabled or ignored (or another controller is used), the `403` deny rules and header stripping will not take effect. In addition, setting `nginx.ingress.kubernetes.io/server-snippet` in `ingress.annotations` duplicates/overrides the default annotation key rather than merging it—preserve all private deny rules if customizing it.
- **Path normalization edge cases:** Nginx `location ~*` relies on default `merge_slashes on` to collapse duplicate slashes (such as `/decoy//metrics`). `@luregate/decoy` also refuses private routes when `X-Luregate-Public-Proxy: 1` is set as defense in depth.
- **Private metrics scraping:** keep `/metrics` off public Ingress. The default `NetworkPolicy` only allows TCP `4040` from namespaces matching `networkPolicy.ingressNamespaceLabels`; scrape over `port-forward` or an explicit internal scraper policy.
- **Client-side render validation only:** `helm lint` and `helm template` do not validate against a live Kubernetes API server, admission webhooks (such as Pod Security Admission), CNI `NetworkPolicy` enforcement, or runtime `ingress-nginx` config parsing. When `helm` is absent from `PATH`, `kits/deploy-kits.test.mjs` and `kits/render-deploy-kits.test.mjs` skip CLI rendering checks rather than reporting a pass.

## 4. Instant kill-switch

```bash
kubectl -n luregate-decoy exec deploy/luregate-decoy -- touch /run/luregate/DISABLE
```

Re-enable by removing `/run/luregate/DISABLE`.

## 5. Clean uninstall

```bash
helm uninstall luregate-decoy -n luregate-decoy
kubectl -n luregate-decoy delete secret luregate-decoy-secrets --ignore-not-found
kubectl delete namespace luregate-decoy --ignore-not-found
```
