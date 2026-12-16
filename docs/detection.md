# Local Capability Detection

**First-minute onboarding** · [Architecture](architecture.md#first-minute-in-a-repository) · [Current CLI](../README.md#cli-commands)

Luregate inspects a repository locally and offline during `luregate init` to identify capabilities per workspace root, attach concrete evidence and confidence levels, surface ambiguities, and suggest relevant integrations without activating anything implicitly.

## Safety and Determinism Guarantees

Every `WorkspaceDetectionReport` carries an explicit `guarantees` block reflecting invariants enforced by `@luregate/core`:

- **Offline and bounded**: No network requests, package resolution, or subprocesses. Traversal and reads are capped by `limits` (`maxDepth`, `maxDirectories`, `maxFiles`, `maxReadBytesPerFile`, `maxTotalReadBytes`). When any limit is reached, `stats.truncated` is `true` and `stats.truncationReasons` records the exact limit(s) hit.
- **No project code executed**: Files such as `next.config.*` and `setup.py` are checked by existence only and are never imported, evaluated, or executed.
- **No secrets read**: Sensitive files (`.env*`, `*.pem`, `*.key`, `*.tfvars`, `*.tfstate*`, `mcp.json`, `.npmrc`, `.netrc`, `*secret*`, `*credential*`, `*token*`, etc.) are skipped before opening. For structural manifests that can coexist with credentials (such as `alembic.ini` or `docker-compose.yml`), only structural headers or image names are inspected—never passwords or environment values.
- **Workspace confinement**: Canonical paths are verified via `realpath`. Symlinks pointing outside the workspace are never followed (`stats.skippedOutsideWorkspace`), internal symlinks are skipped so exclusions apply to original paths, and override roots escaping the workspace are rejected.
- **Dependencies and generated trees ignored**: `node_modules`, `.git`, `.next`, `.nuxt`, `dist`, `build`, `out`, `coverage`, `target`, `vendor`, `.venv`, `venv`, `__pycache__`, `.terraform`, `.turbo`, and similar generated directories are skipped (`stats.skippedIgnoredDirs`).
- **No implicit activation or assumed ownership**: Suggestions are strictly advisory (`autoEnabled: false`). Ambiguous detections are reported without emitting active suggestions. Luregate never infers private tables, owner columns, credentials, or staging URLs from detected frameworks.
- **Deterministic output**: All roots, capabilities, evidence items, ambiguities, suggestions, and overrides are sorted with locale-independent code-point ordering. Every path inside `WorkspaceDetectionReport` is a workspace-relative POSIX path, producing identical JSON across repeated runs and different checkout locations.

## Supported Capabilities

Capabilities are detected independently per workspace root (for example `.`, `apps/web`, `services/api`, `infra/terraform`).

| Capability | Category | Primary local evidence | Suggested integration |
| --- | --- | --- | --- |
| `node` | `runtime` | `package.json`, Node lockfiles | Built-in secret checks, optional Trivy/Gitleaks dependency scanning |
| `nextjs` | `framework` | `next` in `package.json`, `next.config.*` | `NEXT_PUBLIC_*` secret rules, optional dependency scanning |
| `python` | `runtime` | `pyproject.toml`, `requirements*.txt`, `Pipfile`, `setup.cfg`, `setup.py` (existence only) | Built-in secret checks, optional Python dependency scanning |
| `fastapi` | `framework` | `fastapi` in Python manifests | Python dependency tooling, optional staging `apiAuth` contract (confirmation required) |
| `go` | `runtime` | `go.mod`, `go.sum`, `go.work` | Go dependency scanning, optional staging checks (confirmation required) |
| `supabase` | `database` | `supabase/config.toml`, `supabase/migrations/*.sql`, Supabase client packages | RLS review and optional pgTAP after confirming ownership rules |
| `postgresql` | `database` | PostgreSQL drivers (`psycopg`, `asyncpg`, `pg`, `pgx`, `lib/pq`), PostgreSQL SQL syntax in migrations, Alembic with PG driver, Prisma `postgresql` datasource, Compose `postgres` image | Migration and access-control review (confirmation required) |
| `docker` | `infrastructure` | `Dockerfile*`, `docker-compose*.yml`, `compose*.yml` with `services:` | Container configuration checks |
| `kubernetes` | `infrastructure` | `kustomization.yaml`, YAML manifests with `apiVersion` + recognized Kubernetes `kind` | Workload configuration checks |
| `helm` | `infrastructure` | `Chart.yaml` (`apiVersion` + `name`), `templates/` (isolated from standalone Kubernetes scanning) | Chart review and rendered manifest validation in trusted CI (confirmation required) |
| `terraform` | `infrastructure` | `*.tf` (HCL block headers), `*.tf.json`, `.terraform.lock.hcl` | IaC configuration checks |
| `github-actions` | `ci` | `.github/workflows/*.yml\|yaml` | Pinned GitHub Actions workflow alongside existing workflows |
| `gitlab-ci` | `ci` | `.gitlab-ci.yml` | Pinned GitLab CI template (confirmation required) |
| `bitbucket-pipelines` | `ci` | `bitbucket-pipelines.yml` | Bitbucket Pipelines step (confirmation required) |

When no framework or infrastructure manifest is recognized, `workspaceKind` is `"unrecognized"`, root `"."` is still reported, and `native-secrets` is offered as the baseline offline suggestion.

## Confidence and Ambiguities

Each detected capability carries:

- **`confidence`**: `"high"` (at least one strong structural signal or explicit enable override), `"medium"` (corroborated/moderate signal such as a DB driver without migrations or `setup.py`), or `"low"` (weak/incomplete signal).
- **`status`**:
  - `"detected"`: confirmed by local evidence.
  - `"ambiguous"`: partial, malformed, or conflicting evidence. Reported in `ambiguities[]` and excluded from active suggestions until explicitly confirmed via override.
  - `"enabled-override"`: explicitly enabled or confirmed by a per-root override.
  - `"disabled-override"`: explicitly suppressed by a per-root override.

Examples of surfaced ambiguities include:

- `ambiguous-sql-dialect`: SQL migrations or Alembic files without PostgreSQL-specific syntax, driver, or service evidence.
- `supabase-client-without-local-project`: Supabase client package declared without local `supabase/config.toml` or migrations.
- `incomplete-supabase-directory`: `supabase/` directory without `config.toml` or SQL migrations.
- `multiple-ci-providers`: more than one active CI provider detected on the same root.
- `ambiguous-compose-file`, `ambiguous-kubernetes-manifest`, `incomplete-manifest`, `malformed-manifest`, and `truncated-manifest`.

## Explicit Per-Root Overrides

Overrides let teams confirm ambiguous detections, suppress unwanted capabilities, or exclude archived subtrees on a per-root basis.

### CLI Usage

```bash
# Dry-run detection + init plan as deterministic JSON
luregate init ./my-repo --json

# Confirm PostgreSQL on services/api, disable GitLab CI on root, ignore legacy/
luregate init ./my-repo \
  --override services/api:enable:postgresql \
  --override .:disable:gitlab-ci \
  --override legacy:ignore \
  --json

# Load overrides from a JSON file (optionally combined with --override flags)
luregate init ./my-repo --overrides-file ./detection-overrides.json --json

# Apply init plan while preserving existing config and CI workflows
luregate init ./my-repo --apply --json
```

Supported `--override` forms:

- `<root>:enable:<cap1[,cap2,...]>`
- `<root>:disable:<cap1[,cap2,...]>`
- `<root>:ignore`

Supported `--overrides-file` JSON shape (either a top-level array or `{ "overrides": [...] }`):

```json
{
  "overrides": [
    {
      "root": "services/api",
      "enable": ["postgresql"],
      "reason": "Confirmed PostgreSQL dialect"
    },
    {
      "root": ".",
      "disable": ["gitlab-ci"]
    },
    {
      "root": "legacy",
      "ignore": true,
      "reason": "Archived service"
    }
  ]
}
```

Invalid overrides (unknown capability IDs, conflicting `enable`/`disable` on the same capability, `ignore: true` combined with `enable`, non-existent root directories, or paths/symlinks escaping the workspace) fail cleanly with exit code `2` before any files are written.

## JSON Output Contract

`luregate init [dir] --json` emits an `InitJsonOutput` object:

```json
{
  "schemaVersion": "0.1.0",
  "mode": "dry-run",
  "targetDir": "/path/to/repo",
  "detection": {
    "schemaVersion": "0.1.0",
    "workspaceKind": "multi-root",
    "roots": [
      {
        "root": "apps/web",
        "ignored": false,
        "capabilities": [
          {
            "id": "nextjs",
            "category": "framework",
            "status": "detected",
            "confidence": "high",
            "overridden": false,
            "evidence": [
              {
                "path": "apps/web/package.json",
                "kind": "manifest",
                "detail": "Declares \"next\" dependency in package.json",
                "strength": "strong"
              }
            ]
          }
        ],
        "ambiguities": [],
        "suggestions": [
          {
            "id": "nextjs-public-vars-and-deps",
            "root": "apps/web",
            "capabilities": ["nextjs", "node"],
            "confidence": "high",
            "title": "Next.js public variable rules & optional dependency scanning",
            "summary": "...",
            "autoEnabled": false,
            "requiresConfirmation": false,
            "evidencePaths": ["apps/web/package.json"],
            "recommendedModules": ["secrets", "trivy", "gitleaks"],
            "intendedFiles": ["luregate.config.json", "AGENTS.md"]
          }
        ]
      }
    ],
    "ambiguities": [],
    "suggestions": [],
    "overrides": [],
    "limits": {
      "maxDepth": 6,
      "maxDirectories": 500,
      "maxFiles": 2000,
      "maxReadBytesPerFile": 65536,
      "maxTotalReadBytes": 2097152
    },
    "stats": {
      "directoriesVisited": 4,
      "filesVisited": 6,
      "filesRead": 5,
      "bytesRead": 412,
      "skippedIgnoredDirs": 0,
      "skippedSensitiveFiles": 0,
      "skippedOutsideWorkspace": 0,
      "truncated": false,
      "truncationReasons": []
    },
    "guarantees": {
      "offline": true,
      "projectCodeExecuted": false,
      "secretsRead": false,
      "implicitActivation": false,
      "assumedOwnership": false
    }
  },
  "plan": {
    "pendingChanges": 3,
    "changes": [
      {
        "relativePath": "luregate.config.json",
        "action": "create",
        "reason": "Creates stack-agnostic config (secrets + optional gitleaks/trivy adapters)"
      }
    ]
  }
}
```

### Programmatic API (`@luregate/core`)

- `detectWorkspace(options: DetectWorkspaceOptions): WorkspaceDetectionReport`
- `parseRootOverrideSpec(spec: string): RootDetectionOverride`
- `formatDetectionReport(report: WorkspaceDetectionReport): string`
- `planInit(options: InitOptions): InitPlan` (returns `detection` alongside `changes`)
- `formatInitJson(plan: InitPlan, applied: boolean): InitJsonOutput`
