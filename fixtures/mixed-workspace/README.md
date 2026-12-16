# Fixture: Mixed Workspace

Minimal synthetic multi-root repository fixture with distinct application and infrastructure roots sharing one CI provider.

- **Root `.`**: GitHub Actions (`.github/workflows/ci.yml`) and Docker Compose (`docker-compose.yml`)
- **Root `apps/web`**: Next.js frontend (`package.json`, `package-lock.json`, `next.config.mjs`)
- **Root `services/api`**: Go HTTP service (`go.mod`, `go.sum`, `Dockerfile`)
- **Root `infra`**: Terraform and Kubernetes manifests (`versions.tf`, `main.tf`, `k8s/deployment.yaml`)
- **Offline safety**: Contains no real secrets, no root language manifest, and no pre-configured Luregate files.
