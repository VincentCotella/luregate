# Fixture: Infrastructure Only

Minimal synthetic infrastructure-only repository fixture for offline capability detection and onboarding checks.

- **Stack**: Terraform + Kubernetes manifests + Helm chart + Docker Compose
- **CI**: Bitbucket Pipelines (`bitbucket-pipelines.yml`)
- **Offline safety**: Contains no application runtime manifests (Node, Python, Go), no real cloud credentials, and no live remote backends.
