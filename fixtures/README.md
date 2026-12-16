# Representative Repository Fixtures

This directory contains five small, versioned, synthetic repositories used to test offline capability detection and the "first minute in a repository" onboarding flow described in [docs/architecture.md](../docs/architecture.md#first-minute-in-a-repository).

These projects are inspected statically from local files only. They are never installed, built, or executed during fixture verification, and they make no network calls.

## Included fixtures

| Fixture | Roots | Expected capabilities | Important absences |
| --- | --- | --- | --- |
| [`nextjs-supabase/`](nextjs-supabase/) | `.` | `node`, `nextjs`, `supabase`, `postgres-migrations`, `github-actions` | No Python, Go, containers, IaC, non-GitHub CI, or pre-existing Luregate config |
| [`fastapi-postgres/`](fastapi-postgres/) | `.` | `python`, `fastapi`, `postgres-migrations`, `docker`, `docker-compose`, `gitlab-ci` | No Supabase (plain PostgreSQL migrations only), Node, Go, IaC, or pre-existing Luregate config |
| [`go-service/`](go-service/) | `.` | `go`, `docker`, `github-actions` | No Node, Python, Compose, IaC, SQL migrations, Supabase, or pre-existing Luregate config |
| [`infra-only/`](infra-only/) | `.` | `terraform`, `kubernetes`, `helm`, `docker-compose`, `bitbucket-pipelines` | No application runtime (Node, Python, Go), no `Dockerfile`, no SQL/Supabase, no GitHub/GitLab CI |
| [`mixed-workspace/`](mixed-workspace/) | `.`, `apps/web`, `services/api`, `infra` | `.`: `github-actions`, `docker-compose`; `apps/web`: `node`, `nextjs`; `services/api`: `go`, `docker`; `infra`: `terraform`, `kubernetes` | No language manifests at `.`, no Python, no Supabase, no Helm, no pre-existing Luregate config |

## Expectations manifest

Expected detection metadata lives outside the fixture projects in [`expectations.json`](expectations.json):

- `pathBase: "fixture-root"`: every path in `evidencePaths` and `importantAbsences.paths` is relative to its fixture directory (for example, `apps/web/package.json` inside `mixed-workspace`).
- `roots`: relative workspace roots (`"."`, `"apps/web"`, `"services/api"`, `"infra"`), their expected capabilities, exact local evidence paths, suggested integrations, and capabilities expected to be absent from that root.
- `importantAbsences`: capabilities, file paths, and onboarding assumptions that must not appear in the fixture (such as pre-existing `luregate.config.json`, inferred `privateTables` / `ownerColumn` rules, or committed `.env` files).

## Safety and hygiene rules

All fixtures follow strict offline safety boundaries:

- **No secrets or real credentials**: environment examples use `.env.example` with obvious placeholders and RFC 2606 reserved domains (`example.invalid`, `example.com`) or loopback addresses (`127.0.0.1`).
- **No generated or dependency trees**: no `node_modules/`, `dist/`, `.next/`, `.venv/`, `__pycache__/`, or `.terraform/` directories are committed.
- **No pre-baked Luregate setup**: none of the fixtures contain `luregate.config.json`, `AGENTS.md`, or `.github/workflows/luregate.yml`, so onboarding and detection can be tested from a clean starting state.

## Running offline fixture verification

Run the standalone Node test suite without installing or executing any fixture project:

```bash
node --test fixtures/fixtures.test.mjs
```

The test suite validates:

1. Structural integrity of `fixtures/expectations.json` and 1:1 coverage with the five fixture directories.
2. Presence and non-trivial local marker content of every declared `evidencePath` (JSON manifests, lockfiles, TOML/SQL migrations, `go.mod`/`go.sum`, Docker/Compose, Terraform, Kubernetes, Helm, and CI pipelines).
3. Root isolation in `mixed-workspace` and enforcement of every declared `importantAbsences` entry.
4. Offline hygiene checks ensuring zero hardcoded secrets, zero dangerous browser-public variable declarations, zero committed `.env` files, and compact fixture sizes.

## CLI integration

The default `npm test` suite also checks `init --json` against these projects. The CLI reports Terraform, Kubernetes and Helm directories as independently configurable roots within each project. Dockerfile and Compose evidence share the `docker` capability. PostgreSQL migration evidence can belong to `postgresql` or `supabase`. The standalone inventory additionally checks the FastAPI entry point and Helm values file, which detection does not need to read.
