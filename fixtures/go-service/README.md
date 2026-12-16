# Fixture: Go Service

Minimal synthetic Go HTTP service fixture for offline capability detection and onboarding checks.

- **Stack**: Go (`go.mod`, `go.sum`) + Docker (`Dockerfile`)
- **CI**: GitHub Actions (`.github/workflows/ci.yml`)
- **Offline safety**: Contains no real secrets, no database migrations, and no live external endpoints.
