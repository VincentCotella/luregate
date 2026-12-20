# OCI Images, SBOMs, and Signed Releases

**Milestone 3 · Ship portable CI** · [Roadmap](../ROADMAP.md#3--ship-portable-ci) · [OCI Kit README](../kits/oci/README.md) · [Scanner Operations](scanner-operations.md) · [Release Verification](release-verification.md)

Luregate defines three minimal, non-root, read-only-compatible OCI image variants under [`kits/oci/`](../kits/oci/) plus a least-privilege GitHub Actions release workflow in [`.github/workflows/luregate-release-images.yml`](../.github/workflows/luregate-release-images.yml).

## Image Variant Strategy

| Variant | Dockerfile | Purpose | Bundled external scanners | Typical consumers |
| --- | --- | --- | --- | --- |
| `core` | [`kits/oci/Dockerfile.core`](../kits/oci/Dockerfile.core) | `@luregate/cli` + `@luregate/core` (plus internal zero-dependency workspace packages `@luregate/decoy` and `@luregate/catalog` required by `packages/cli/package.json`) | None | CI security gates running native static checks (`--offline`), `luregate import`, `luregate config`, `luregate self-test` |
| `full` | [`kits/oci/Dockerfile.full`](../kits/oci/Dockerfile.full) | `core` plus pinned, SHA-256-verified OSS scanner binaries (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `nuclei`, optional `semgrep`) | Pinned binaries only (no DBs, no `semgrep-rules`, no `nuclei-templates`) | CI runners or air-gapped environments that want pre-staged scanners verified at build time |
| `decoy` | [`kits/oci/Dockerfile.decoy`](../kits/oci/Dockerfile.decoy) | Standalone `@luregate/decoy` HTTP service (port `4040`, `/health` probe) | None | Isolated staging decoy deployments with zero business database access |

### Shared hardening baseline

- **Pinned base digest:** Every `FROM` instruction in all three Dockerfiles uses `node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070`, matching `PINNED_GITLAB_NODE_IMAGE` in [`packages/core/src/workflows.ts`](../packages/core/src/workflows.ts).
- **Non-root numeric identity:** Every runtime stage sets `USER 1000:1000` (matching the built-in `node` user in `bookworm-slim`), which satisfies Kubernetes `runAsNonRoot: true` admission checks without username lookup.
- **Read-only rootfs compatibility:** Runtime stages set `HOME=/tmp` (and `TRIVY_CACHE_DIR=/tmp/trivy-cache` in `full`). Operators can run with `--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true`.
- **Zero inline secrets and zero `:latest` tags:** No tokens, passwords, webhook URLs, or mutable image tags exist in any Dockerfile.
- **No unverified `curl | sh` or `wget | sh`:** `Dockerfile.core` and `Dockerfile.decoy` perform no network binary downloads at all. `Dockerfile.full` isolates downloads in a throwaway `scanners` stage, enforces HTTPS (`--proto '=https' --tlsv1.2`), and validates a 64-character lowercase SHA-256 digest via `sha256sum --check --strict` before installing any binary.
- **Licensing hygiene:** Luregate's `LICENSE` and `NOTICE` are copied into `/app/` in every image. `Dockerfile.full` also copies upstream `LICENSE*`/`NOTICE*`/`COPYING*` files into `/usr/share/doc/luregate-scanners/<tool>/` and records versions and digests in `MANIFEST.txt`. `semgrep-rules` is explicitly excluded (see [`docs/scanner-operations.md`](scanner-operations.md#licenses-and-redistribution-rights)).

## Fail-Closed Scanner Provisioning (`Dockerfile.full`)

Because exact upstream binary SHA-256 checksums cannot be independently fetched or verified inside this offline repository, **no fabricated checksums are checked in**. Instead, `Dockerfile.full` defaults scanner version `ARG`s to the offline-verified compatibility baseline from [`docs/scanner-operations.md`](scanner-operations.md) and leaves every `*_URL` and `*_SHA256` `ARG` empty:

| Tool | Baseline version `ARG` | Required `ARG`s | Notes |
| --- | --- | --- | --- |
| `gitleaks` | `GITLEAKS_VERSION=v8.30.1` | `GITLEAKS_URL`, `GITLEAKS_SHA256` | Fails build if empty, mutable, non-HTTPS, or invalid SHA-256 |
| `betterleaks` | `BETTERLEAKS_VERSION=v2.0.3` | `BETTERLEAKS_URL`, `BETTERLEAKS_SHA256` | Same fail-closed checks |
| `trivy` | `TRIVY_VERSION=v0.77.0` | `TRIVY_URL`, `TRIVY_SHA256` | Vulnerability DB (`trivy-db`) is **not** baked in; mount a freshness-tracked cache read-only |
| `opengrep` | `OPENGREP_VERSION=v2.2.0` | `OPENGREP_URL`, `OPENGREP_SHA256` | Rulesets are mounted read-only at runtime |
| `nuclei` | `NUCLEI_VERSION=v3.11.1` | `NUCLEI_URL`, `NUCLEI_SHA256` | `nuclei-templates` are mounted read-only at runtime |
| `semgrep` | `SEMGREP_VERSION=1.190.0` | `INCLUDE_SEMGREP=true` + `SEMGREP_URL`, `SEMGREP_SHA256` | Opt-in because upstream ships primarily as a Python package; `semgrep-rules` is excluded |

In regulated environments, also pin an internal Debian apt snapshot mirror for the throwaway `scanners` stage (`ca-certificates`, `curl`, `tar`, `unzip`), since `apt-get` in `bookworm-slim` otherwise pulls rolling Debian point-release packages.

## SBOM Generation and Cosign Keyless Signing

[`.github/workflows/luregate-release-images.yml`](../.github/workflows/luregate-release-images.yml) implements the following supply-chain pipeline:

1. **Least-privilege defaults:** Top-level `permissions: {}`. The `validate` job holds only `contents: read` and runs `node --test kits/oci/oci-kit.test.mjs` plus semver tag validation.
2. **Opt-in publish:** The `publish-sign` job (`permissions: contents: read, packages: write, id-token: write`) only executes on `v*` tag pushes or `workflow_dispatch` with `push: true`.
3. **Immutable version push (no `:latest`):** Builds with BuildKit `provenance: mode=max` and `sbom: true`, pushing only the versioned tag `ghcr.io/<owner>/luregate-<variant>:<version>`.
4. **Digest resolution:** Reads the pushed `sha256:...` digest, validates `^sha256:[0-9a-f]{64}$`, and constructs `IMMUTABLE_REF="${IMAGE}@${DIGEST}"`. Every subsequent SBOM, signing, attestation, verification, and summary step operates exclusively on `IMMUTABLE_REF`.
5. **Dual-format SBOMs:** Generates both **SPDX JSON** (`*.spdx.json`) and **CycloneDX JSON** (`*.cyclonedx.json`) from `IMMUTABLE_REF` via `anchore/sbom-action`.
6. **Keyless Sigstore signing & attestation:** Signs `IMMUTABLE_REF` with `cosign sign --yes`, attaches both SBOM predicates with `cosign attest --yes --type spdxjson` and `--type cyclonedx`, and immediately re-verifies both signature and attestations against OIDC issuer `https://token.actions.githubusercontent.com` and a `--certificate-identity-regexp` scoped to this repository's release workflow.
7. **Immutable reference manifest:** Writes `luregate-<variant>-<version>.image-ref.json` (plus a step summary entry) containing the `@sha256:...` digest reference so downstream consumers never rely on a mutable tag.

## Action SHA Pinning Requirement

No fake commit SHAs are committed to this repository:

- **Verified offline (already pinned):**
  - `actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803` (`v6.1.0`, from `packages/core/src/workflows.ts`)
  - `actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38` (`v6.5.0`, from `packages/core/src/workflows.ts`)
- **Unverified offline (explicit fail-closed placeholders):**
  - `docker/setup-buildx-action@REPLACE_WITH_VERIFIED_40_HEX_SHA_BUILDX`
  - `docker/login-action@REPLACE_WITH_VERIFIED_40_HEX_SHA_DOCKER_LOGIN`
  - `docker/build-push-action@REPLACE_WITH_VERIFIED_40_HEX_SHA_BUILD_PUSH`
  - `anchore/sbom-action@REPLACE_WITH_VERIFIED_40_HEX_SHA_SBOM_ACTION`
  - `sigstore/cosign-installer@REPLACE_WITH_VERIFIED_40_HEX_SHA_COSIGN_INSTALLER`
  - `actions/upload-artifact@REPLACE_WITH_VERIFIED_40_HEX_SHA_UPLOAD_ARTIFACT`

Before executing `publish-sign` live, resolve each tag's exact 40-hex commit SHA from upstream GitHub releases (for example via `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` or `git ls-remote`), replace every placeholder, and update `kits/oci/oci-kit.test.mjs` if desired to disallow placeholders after pinning. The `publish-sign` job explicitly fails closed if any `REPLACE_WITH_VERIFIED_40_HEX_SHA_` token remains.

## Consuming Images by Immutable Digest

Always reference published images using `@sha256:<64-hex>`:

```yaml
# GitHub Actions / GitLab CI / Kubernetes / Docker Compose
image: ghcr.io/OWNER/luregate-core@sha256:<verified-digest>
image: ghcr.io/OWNER/luregate-decoy@sha256:<verified-digest>
image: ghcr.io/OWNER/luregate-full@sha256:<verified-digest>
```

Never deploy or run CI gates against floating tags (`:latest`, `:main`, `:edge`) or unverified version tags without digest pinning.

## What Is Verified Locally vs. Pending Live Execution

### Verified locally (offline)

- Structural and security checks in [`kits/oci/oci-kit.test.mjs`](../kits/oci/oci-kit.test.mjs):
  - All `FROM` instructions pin `PINNED_GITLAB_NODE_IMAGE` (`@sha256:...`) from `packages/core/src/workflows.ts`.
  - Non-root numeric `USER 1000:1000`, `HOME=/tmp`, OCI license labels, zero inline secrets, zero `:latest` tags, zero `curl | sh` / `wget | sh`.
  - Fail-closed behavior of the `Dockerfile.full` `validate_and_install` shell guard (tested directly under POSIX `sh` with empty version, `latest`, non-HTTPS URL, empty SHA-256, and malformed SHA-256).
  - Release workflow permission minimization (`permissions: {}`, `validate` with `contents: read`, `publish-sign` with `contents: read`, `packages: write`, `id-token: write`), verified `CHECKOUT_SHA` / `SETUP_NODE_SHA`, zero mutable action tags, zero fake SHAs, SPDX + CycloneDX SBOM generation, keyless Cosign signing + verification, and `@sha256:...` immutable reference output with no `:latest` push.

### Pending live execution (not tested in this environment)

- Real `docker build` / `podman build` of `Dockerfile.core`, `Dockerfile.decoy`, and `Dockerfile.full` (no Docker daemon running and no cached `node:22.24.0-bookworm-slim` base image in this environment; pulling external images was avoided).
- End-to-end runtime smoke test inside read-only containers (`--read-only --tmpfs /tmp`).
- Resolving real 40-hex SHAs for the six external GitHub Actions in `.github/workflows/luregate-release-images.yml` and running a live release push to GHCR.
- Real `syft` / `anchore/sbom-action` SBOM generation, `cosign` keyless OIDC signing/verification against Fulcio/Rekor, and `trivy` vulnerability scanning of the built images.
- Multi-architecture builds (`linux/arm64` in addition to `linux/amd64`) and Debian apt snapshot pinning for `Dockerfile.full`.
- Wiring published `@sha256:...` references into `kits/kubernetes/`, `kits/helm/`, `kits/staging-docker/`, and `packages/core/src/release-evidence.ts`.
