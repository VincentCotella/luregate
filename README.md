<p align="center">
  <img src="./assets/banner.svg" alt="Luregate — Gate what ships. Lure what probes." width="100%" />
</p>

# Luregate

[![CI](https://github.com/VincentCotella/luregate/actions/workflows/ci.yml/badge.svg)](https://github.com/VincentCotella/luregate/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

Luregate checks for exposed secrets and broken access controls before deployment. An optional staging service uses decoy endpoints and synthetic credentials to alert you when someone probes them.

[Architecture](docs/architecture.md) · [Coverage and limits](docs/coverage-map.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## Run the local demo

Use Node.js 22 or 24, npm and Git. The demo runs locally with sample data.

```sh
git clone https://github.com/VincentCotella/luregate.git
cd luregate
npm ci --ignore-scripts
npm run demo
```

The first **DELIVERY BLOCKED** result is intentional. The sample invoice app exposes a secret and lets Bob read Alice’s invoices. The demo checks the fixes, then replays ten decoy events and shows how they produce one alert.

## Choose your checks

| Level | Module | Works With |
|---|---|---|
| **1 · Code, Secrets & OSS Scanners** | Built-in offline secrets (`.env`, `NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*`/`NUXT_PUBLIC_*`, DB URIs, PEM keys, `mcp.json`) + adapters for **`gitleaks`**, **`betterleaks`**, **`trivy`**, **`opengrep`**, **`semgrep`**, **`nuclei`** | Any stack (TS/JS, Python, Go, Rust, Docker, IaC) |
| **2 · Access Control & Isolation** | **Universal HTTP `apiAuth` BOLA/IDOR matrix** (Anon vs Alice vs Bob) + optional **Supabase/PostgreSQL RLS** & pgTAP generator | Express, Fastify, Next.js, FastAPI, Rails, Go, Supabase |
| **3 · CI/CD & AppSec Interop** | **SARIF 2.1.0 (`--sarif`)**, Markdown PR summaries, JSON reports, SHA-pinned **GitHub Actions**, **GitLab CI**, multi-assistant guardrails (`AGENTS.md`, `.cursor/rules`) | GitHub, GitLab, DefectDojo, SIEMs |
| **4 · Runtime Decoy Layer** | Declarative zero-dep runtime (`@luregate/decoy`) + **1,000 decoy scenarios** (`@luregate/catalog`) across **4 packs** (`web-api`, `ai-mcp`, `canary-secrets`, `infra-light`) & **11 zero-dep engines** (multi-step HTTP, Ghost OpenAPI/GraphQL, MCP Ghost Tools, Ollama/LLM proxy, Nepenthes/Mantis tarpits, Tracebit-style puzzles, Canary `.env`/K8s/SaaS/RAG minter, Docker/ES/K8s/IMDS, TCP Redis/Postgres wire, UDP DNS OOB), SHA-256 hash registry, 10-min dedup, hot file kill-switch | Docker, Kubernetes, VPS, any staging proxy |

## CLI Commands

Use [configuration commands](docs/configuration.md) to validate local files, explain profiles and preview migrations without writing changes. Keep version `0.1.0` for `luregate check`. Version `1.0` is available for inspection only.

```bash
# Stack-agnostic repo init (omit --apply to preview changes)
node packages/cli/dist/bin.js init ./my-api --stack generic --cursor --apply

# Supabase repo init (secrets + migrationsDir; no private tables assumed by default)
node packages/cli/dist/bin.js init ./my-app --stack supabase --apply

# Supabase repo init with an explicit private table + owner column pair (adds RLS config + pgTAP assertions)
node packages/cli/dist/bin.js init ./my-app --stack supabase --table <table_name> --owner <owner_column> --apply

# Check local tools, config, and available OSS scanners
node packages/cli/dist/bin.js doctor ./my-app

# Run checks (exit 0=pass, 1=fail, 2=incomplete)
node packages/cli/dist/bin.js check ./my-app
# Print Markdown and save all three reports from the same run
node packages/cli/dist/bin.js check ./my-app --markdown \
  --markdown-out report.md --sarif-out luregate.sarif --json-out report.json

# Verify a deployed staging decoy service
node packages/cli/dist/bin.js self-test --url http://127.0.0.1:4040 --secret "$LUREGATE_TEST_SECRET"
node packages/cli/dist/bin.js exercise  --url http://127.0.0.1:4040 --secret "$LUREGATE_TEST_SECRET"

# Explore, validate, and plan stack-coherent decoy personas from the 1,000-scenario catalog
node packages/cli/dist/bin.js catalog stats
node packages/cli/dist/bin.js catalog validate
node packages/cli/dist/bin.js catalog plan --stack nextjs,supabase,ai-agent,mcp --max 12

# Mint a self-hosted canary artifact (stores ONLY its SHA-256 hash in .luregate/canary-hashes.json)
node packages/cli/dist/bin.js canary mint --type dotenv --url https://decoy.staging.example --out ./decoy-artifacts
```

## Kits Included

- [kits/vibe-coding/](./kits/vibe-coding/AGENTS.snippet.md) — AI assistant guardrails + [uninstall guide](./kits/vibe-coding/UNINSTALL.md)
- [kits/github-actions/](./kits/github-actions/README.md) — SHA-pinned PR & staging workflows
- [kits/gitlab-ci/](./kits/gitlab-ci/README.md) — GitLab CI template with SARIF artifacts & staging self-test
- [kits/staging-docker/](./kits/staging-docker/README.md) — Read-only hardened container, kill-switch, [Nginx](./kits/staging-docker/nginx-decoy.conf) & [Traefik](./kits/staging-docker/traefik-decoy.yml) reverse-proxy configs
- [assets/](./assets/logo.svg) & [BRAND.md](./BRAND.md) — Monochrome + Signals brand system
