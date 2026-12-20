# Luregate OCI Image Kit (`kits/oci/`)

Multi-variant OCI Dockerfiles and release-workflow contract for Luregate (`core`, `full`, and `decoy`), designed for pinned base digests, non-root execution, read-only root filesystems, SBOM generation, and keyless Cosign signing.

> **Verification status:** Structural/security tests (`node --test kits/oci/oci-kit.test.mjs`) run offline inside this repository. Real container builds (`docker build` / `podman build`), GHCR pushes, `syft`/`anchore/sbom-action` SBOM generation, `cosign` keyless signing, and `trivy` image scans have **not** been executed locally (no cached Node.js base image and no active Docker daemon in this environment). See [`docs/oci-images.md`](../../docs/oci-images.md) for the full boundary.

## Variants

| File | Image | Contents | Runtime notes |
| --- | --- | --- | --- |
| [`Dockerfile.core`](./Dockerfile.core) | `luregate-core` | `@luregate/cli` + `@luregate/core` (and internal zero-dependency workspace packages `@luregate/decoy`, `@luregate/catalog`) | Zero external npm runtime deps, zero bundled scanners, `USER 1000:1000`, `HOME=/tmp`, `WORKDIR /workspace` |
| [`Dockerfile.full`](./Dockerfile.full) | `luregate-full` | `luregate-core` + fail-closed SHA-256-verified OSS scanner binaries (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `nuclei`, optional `semgrep`) | No `:latest`, no `curl \| sh`, no baked vuln DBs or `semgrep-rules`; fails build if required `*_URL` / `*_SHA256` ARGs are missing |
| [`Dockerfile.decoy`](./Dockerfile.decoy) | `luregate-decoy` | Standalone `@luregate/decoy` HTTP server | Zero runtime deps, zero business DB access, `read_only`-compatible, `USER 1000:1000`, port `4040`, `/health` check |

All `FROM` instructions pin the exact same Node.js digest defined as `PINNED_GITLAB_NODE_IMAGE` in [`packages/core/src/workflows.ts`](../../packages/core/src/workflows.ts):

```text
node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
```

## Local Build

Run from the repository root:

```sh
# Core CLI image (offline checks, zero bundled scanners)
docker build -f kits/oci/Dockerfile.core -t luregate-core:0.1.0-local .

# Decoy standalone service image
docker build -f kits/oci/Dockerfile.decoy -t luregate-decoy:0.1.0-local .

# Full image (FAIL-CLOSED: requires verified HTTPS URLs + 64-hex SHA-256 digests)
docker build -f kits/oci/Dockerfile.full \
  --build-arg GITLEAKS_URL="https://..." \
  --build-arg GITLEAKS_SHA256="<64-hex-sha256>" \
  --build-arg BETTERLEAKS_URL="https://..." \
  --build-arg BETTERLEAKS_SHA256="<64-hex-sha256>" \
  --build-arg TRIVY_URL="https://..." \
  --build-arg TRIVY_SHA256="<64-hex-sha256>" \
  --build-arg OPENGREP_URL="https://..." \
  --build-arg OPENGREP_SHA256="<64-hex-sha256>" \
  --build-arg NUCLEI_URL="https://..." \
  --build-arg NUCLEI_SHA256="<64-hex-sha256>" \
  -t luregate-full:0.1.0-local .
```

Semgrep is opt-in (`--build-arg INCLUDE_SEMGREP=true --build-arg SEMGREP_URL=... --build-arg SEMGREP_SHA256=...`) because upstream distributes it primarily as a Python package and `semgrep-rules` cannot be bundled without legal review (Semgrep Rules License v1.0).

## Run With Read-Only Root Filesystem

```sh
# Offline gate check using core image
docker run --rm --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -v "$PWD:/workspace:ro" \
  ghcr.io/OWNER/luregate-core@sha256:<verified-digest> \
  check /workspace --offline

# Decoy service with read-only rootfs and hot kill-switch mount
docker run --rm -d --name luregate-decoy \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -p 127.0.0.1:4040:4040 \
  -v "$PWD/killswitch:/run/luregate:ro" \
  -e LUREGATE_KILL_SWITCH_FILE=/run/luregate/DISABLE \
  ghcr.io/OWNER/luregate-decoy@sha256:<verified-digest>
```

Always consume published images by **immutable `@sha256:...` digest**, never by a mutable tag such as `:latest`.

## Verify SBOMs and Signatures (Published Releases)

```sh
IMAGE_REF="ghcr.io/OWNER/luregate-core@sha256:<verified-digest>"

# Verify keyless Cosign image signature
cosign verify \
  --certificate-identity-regexp '^https://github\.com/OWNER/luregate/\.github/workflows/luregate-release-images\.yml@.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "$IMAGE_REF"

# Verify SPDX and CycloneDX SBOM attestations
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp '^https://github\.com/OWNER/luregate/\.github/workflows/luregate-release-images\.yml@.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "$IMAGE_REF"

cosign verify-attestation --type cyclonedx \
  --certificate-identity-regexp '^https://github\.com/OWNER/luregate/\.github/workflows/luregate-release-images\.yml@.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "$IMAGE_REF"
```

## Release Workflow Action Pinning

[`.github/workflows/luregate-release-images.yml`](../../.github/workflows/luregate-release-images.yml) pins `actions/checkout` and `actions/setup-node` to the verified 40-hex commit SHAs from `packages/core/src/workflows.ts`. External actions whose exact commit SHAs could not be verified offline (`docker/setup-buildx-action`, `docker/login-action`, `docker/build-push-action`, `anchore/sbom-action`, `sigstore/cosign-installer`, `actions/upload-artifact`) intentionally use `REPLACE_WITH_VERIFIED_40_HEX_SHA_*` placeholders rather than fabricated SHAs. The `publish-sign` job fails closed if any placeholder remains.

## Tests

```sh
node --test kits/oci/oci-kit.test.mjs
```

## Removal

- Remove local images: `docker image rm luregate-core:0.1.0-local luregate-decoy:0.1.0-local` (or `luregate-full:0.1.0-local`).
- Stop a running Decoy container: `docker rm -f luregate-decoy`.
- To remove the kit from the repository: delete `kits/oci/`, `.github/workflows/luregate-release-images.yml`, and `docs/oci-images.md`.
