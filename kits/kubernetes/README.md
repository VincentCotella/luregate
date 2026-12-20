# Kubernetes Kit · Luregate Decoy (Kustomize)

Hardened Kubernetes manifests for running a **single memory-backed** `@luregate/decoy` replica (`replicas: 1`, `ClusterIP` only) with strict Pod Security Standards (`restricted`), read-only root filesystem, dropped capabilities, `NetworkPolicy`, and optional `ingress-nginx` exposure.

## Before you deploy

- **Pin the image by digest:** update `image:` in [`deployment.yaml`](./deployment.yaml) to your verified image digest (`@sha256:<digest>`).
- **Keep `replicas: 1`:** shared storage across multiple replicas is not validated yet.
- **No inline secrets:** [`secret.example.yaml`](./secret.example.yaml) contains empty placeholders only and is excluded from [`kustomization.yaml`](./kustomization.yaml).
- **Controller-specific Ingress:** [`ingress.yaml`](./ingress.yaml) is commented out in `kustomization.yaml` by default and uses `ingress-nginx` snippet annotations. Review and adapt them if using another controller (and update `host:`).

## 1. Deploy

```bash
# 1) Apply namespace, deployment, service, and network policy
kubectl apply -k kits/kubernetes

# 2) Create secrets out of band (zero secrets in git)
kubectl -n luregate-decoy create secret generic luregate-decoy-secrets \
  --from-literal=LUREGATE_TEST_SECRET="$(openssl rand -hex 24)" \
  --from-literal=LUREGATE_WEBHOOK_URL="https://hooks.example.invalid/luregate" \
  --from-literal=LUREGATE_TEST_WEBHOOK_URL=""

# 3) Label the ingress controller namespace if enabling public Ingress
kubectl label namespace ingress-nginx luregate.dev/ingress-allowed=true

# 4) Restart to pick up the newly created Secret
kubectl -n luregate-decoy rollout restart deployment/luregate-decoy
kubectl -n luregate-decoy rollout status deployment/luregate-decoy

# 5) Optional: after editing host and confirming controller annotations, apply ingress.yaml
kubectl apply -f kits/kubernetes/ingress.yaml
```

## 2. Validate locally (no cluster access)

Render and validate the Kustomize bundle offline without any kubeconfig, cluster access, or `apply`/`delete`:

```bash
kubectl version --client
kubectl kustomize kits/kubernetes
node --test kits/deploy-kits.test.mjs kits/render-deploy-kits.test.mjs
# Fail instead of skipping if kubectl or helm is missing on PATH:
LUREGATE_REQUIRE_K8S_TOOLS=1 node --test kits/render-deploy-kits.test.mjs
```

When `kubectl` or `helm` is absent from `PATH`, `kits/render-deploy-kits.test.mjs` marks those tests as skipped (never as passed).

## 3. Verify in-cluster

Private control plane (port-forward stays off public ingress):

```bash
kubectl -n luregate-decoy port-forward svc/luregate-decoy 4040:4040
curl -sf http://127.0.0.1:4040/health
luregate self-test --url http://127.0.0.1:4040 --secret "$LUREGATE_TEST_SECRET" --expect-version "0.1.0"
```

Public Ingress checks (once `ingress.yaml` is enabled):

```bash
# Public decoy route should NOT return 403 and must set Cache-Control: no-store
curl -sS -D - -o /dev/null https://decoy.example.invalid/decoy/

# Private control and metrics routes must return 403 (exact, trailing slash, subpaths, case variants)
curl -sS -o /dev/null -w "%{http_code}\n" https://decoy.example.invalid/decoy/self-test
curl -sS -o /dev/null -w "%{http_code}\n" https://decoy.example.invalid/decoy/SELF-TEST/
curl -sS -o /dev/null -w "%{http_code}\n" https://decoy.example.invalid/decoy/exercise
curl -sS -o /dev/null -w "%{http_code}\n" https://decoy.example.invalid/decoy/metrics
curl -sS -o /dev/null -w "%{http_code}\n" https://decoy.example.invalid/decoy/METRICS/
curl -sS -o /dev/null -w "%{http_code}\n" https://decoy.example.invalid/metrics
curl -sS -o /dev/null -w "%{http_code}\n" https://decoy.example.invalid/METRICS/

# Internal routes must never be routed publicly to Decoy
curl -sS -o /dev/null -w "%{http_code}\n" https://decoy.example.invalid/health
curl -sS -o /dev/null -w "%{http_code}\n" https://decoy.example.invalid/inbox
```

## Limitations

- **Shared-host `/metrics` conflict:** `nginx.ingress.kubernetes.io/server-snippet` applies to the entire `server` block for `host`. If another Ingress on the same host exposes a business `/metrics` endpoint, remove or narrow the `^/metrics(/|$)` location block in [`ingress.yaml`](./ingress.yaml) (`spec.rules` never routes `/metrics` to Decoy).
- **Snippet annotations required:** `ingress-nginx` disables `server-snippet` and `configuration-snippet` by default unless `allow-snippet-annotations` is enabled. If snippets are disabled or ignored (or another controller is used), the `403` deny rules and header stripping will not take effect.
- **Path normalization edge cases:** Nginx `location ~*` relies on default `merge_slashes on` to collapse duplicate slashes (such as `/decoy//metrics`). `@luregate/decoy` also refuses private routes when `X-Luregate-Public-Proxy: 1` is set as defense in depth.
- **Private metrics scraping:** keep `/metrics` off public Ingress. The default [`networkpolicy.yaml`](./networkpolicy.yaml) only allows TCP `4040` from namespaces labeled `luregate.dev/ingress-allowed: "true"`; scrape over `port-forward` or an explicit internal scraper policy.
- **Client-side render validation only:** `kubectl kustomize` does not validate against a live Kubernetes API server, admission webhooks (such as Pod Security Admission), CNI `NetworkPolicy` enforcement, or runtime `ingress-nginx` config parsing. When `kubectl` is absent from `PATH`, `kits/deploy-kits.test.mjs` and `kits/render-deploy-kits.test.mjs` skip CLI rendering checks rather than reporting a pass.

## 4. Instant kill-switch

Hot-disable via the writable `/run/luregate` `emptyDir` volume:

```bash
kubectl -n luregate-decoy exec deploy/luregate-decoy -- touch /run/luregate/DISABLE
```

Re-enable by removing the file:

```bash
kubectl -n luregate-decoy exec deploy/luregate-decoy -- rm -f /run/luregate/DISABLE
```

## 5. Clean removal

```bash
kubectl delete -f kits/kubernetes/ingress.yaml --ignore-not-found
kubectl -n luregate-decoy delete secret luregate-decoy-secrets --ignore-not-found
kubectl delete -k kits/kubernetes
kubectl delete namespace luregate-decoy --ignore-not-found
```

Also remove the namespace label on your ingress namespace if no longer needed:

```bash
kubectl label namespace ingress-nginx luregate.dev/ingress-allowed-
```
