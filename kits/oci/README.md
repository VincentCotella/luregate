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

Every action in [`.github/workflows/luregate-release-images.yml`](../../.github/workflows/luregate-release-images.yml) is pinned to a verified 40-hex commit SHA (checked read-only on `2026-12-20` via `git ls-remote`, GitHub API commit verification, and `action.yml` inspection). No placeholders or mutable tags remain.

| Action | Tag | Full commit SHA | Links |
| --- | --- | --- | --- |
| `actions/checkout` | `v6.1.0` | `d23441a48e516b6c34aea4fa41551a30e30af803` | [Release](https://github.com/actions/checkout/releases/tag/v6.1.0) · [Commit](https://github.com/actions/checkout/commit/d23441a48e516b6c34aea4fa41551a30e30af803) |
| `actions/setup-node` | `v6.5.0` | `249970729cb0ef3589644e2896645e5dc5ba9c38` | [Release](https://github.com/actions/setup-node/releases/tag/v6.5.0) · [Commit](https://github.com/actions/setup-node/commit/249970729cb0ef3589644e2896645e5dc5ba9c38) |
| `docker/setup-buildx-action` | `v4.4.1` | `f87e5991a6d7451dcb8d9637bfbc97413f497069` | [Release](https://github.com/docker/setup-buildx-action/releases/tag/v4.4.1) · [Commit](https://github.com/docker/setup-buildx-action/commit/f87e5991a6d7451dcb8d9637bfbc97413f497069) |
| `docker/login-action` | `v4.8.0` | `8aa5831fb8d48d8f76594c7ddde61ae58019f550` | [Release](https://github.com/docker/login-action/releases/tag/v4.8.0) · [Commit](https://github.com/docker/login-action/commit/8aa5831fb8d48d8f76594c7ddde61ae58019f550) |
| `docker/build-push-action` | `v7.4.0` | `c3c9e263c25d99ce0380d002d59b67737d91b0dc` | [Release](https://github.com/docker/build-push-action/releases/tag/v7.4.0) · [Commit](https://github.com/docker/build-push-action/commit/c3c9e263c25d99ce0380d002d59b67737d91b0dc) |
| `anchore/sbom-action` | `v0.24.4` | `dfcb83b97731532d72be422cbc51ee64adb6fd56` | [Release](https://github.com/anchore/sbom-action/releases/tag/v0.24.4) · [Commit](https://github.com/anchore/sbom-action/commit/dfcb83b97731532d72be422cbc51ee64adb6fd56) (dereferenced from annotated tag `cbc38865ddc58538a945a03d89c790e960422bf2`) |
| `sigstore/cosign-installer` | `v4.1.4` | `881c63bd87e38389154debd8331404ce7ca8a3ab` | [Release](https://github.com/sigstore/cosign-installer/releases/tag/v4.1.4) · [Commit](https://github.com/sigstore/cosign-installer/commit/881c63bd87e38389154debd8331404ce7ca8a3ab) |
| `actions/upload-artifact` | `v7.0.2` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | [Release](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) · [Commit](https://github.com/actions/upload-artifact/commit/cf430e030ddbb5b0abf93d22962f4752f3646cd9) |

The `publish-sign` job includes a fail-closed Node.js check ensuring every non-comment `uses:` reference is a full 40-hex commit SHA (without matching itself). See [`docs/oci-images.md`](../../docs/oci-images.md#action-sha-pinning-requirement) for full provenance and compatibility notes (including Cosign `v3.1.5` bundle format and `anchore/sbom-action` `upload-release-assets`).

## Tests

```sh
node --test kits/oci/oci-kit.test.mjs
```

## Removal

- Remove local images: `docker image rm luregate-core:0.1.0-local luregate-decoy:0.1.0-local` (or `luregate-full:0.1.0-local`).
- Stop a running Decoy container: `docker rm -f luregate-decoy`.
- To remove the kit from the repository: delete `kits/oci/`, `.github/workflows/luregate-release-images.yml`, and `docs/oci-images.md`.
