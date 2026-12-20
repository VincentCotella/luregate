# Helm Chart Kit · Luregate Decoy

Hardened Helm v2 chart (`luregate-decoy`) deploying a **single memory-backed** `@luregate/decoy` replica (`ClusterIP`, read-only root filesystem, `restricted` Pod Security Standard, `NetworkPolicy` enabled, `Ingress` disabled by default, zero inline secrets).

## Guardrails

- **Single-replica enforcement:** the chart intentionally fails template rendering if `replicaCount > 1`, because shared storage across multiple replicas is not validated yet.
- **Zero inline secrets:** pass `existingSecret` pointing to a pre-created Kubernetes Secret with optional `LUREGATE_TEST_SECRET`, `LUREGATE_WEBHOOK_URL`, and `LUREGATE_TEST_WEBHOOK_URL` keys.
- **Image digest pinning:** set `image.repository` and `image.digest` (`sha256:...`) in production values.
- **Controller-specific Ingress:** `ingress.enabled` defaults to `false`. Default annotations target `ingress-nginx` and must be adapted if using another controller.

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

## 2. Verify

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
- **Static verification only without `helm`:** `kits/deploy-kits.test.mjs` skips `helm template` when `helm` is absent; run `helm template` and validate against your target controller before installing.

## 3. Instant kill-switch

```bash
kubectl -n luregate-decoy exec deploy/luregate-decoy -- touch /run/luregate/DISABLE
```

Re-enable by removing `/run/luregate/DISABLE`.

## 4. Clean uninstall

```bash
helm uninstall luregate-decoy -n luregate-decoy
kubectl -n luregate-decoy delete secret luregate-decoy-secrets --ignore-not-found
kubectl delete namespace luregate-decoy --ignore-not-found
```
