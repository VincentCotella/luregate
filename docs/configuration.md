# Configuration Validation, Schema, Explanation, and Migration Preview

**Progressive configuration** · [Architecture](architecture.md#progressive-configuration) · [Local JSON Schema](../schemas/luregate.config.schema.json) · [Current CLI](../README.md#cli-commands)

Luregate validates `luregate.config.json` locally and offline, ships a Draft 2020-12 JSON Schema, explains effective settings per workspace root and profile, and previews deterministic migrations from `0.1.0` to progressive `1.0` without writing files.

## Safety and Offline Guarantees

Every `luregate config` command (`validate`, `schema`, `explain`, `migrate`) enforces these invariants and reports them in JSON output under `guarantees`:

- **Strictly offline**: Zero outbound HTTP requests, zero schema downloads, and zero remote lookups.
- **No scanner or subprocess execution**: External binaries (`gitleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`) are never probed or spawned.
- **Read-only (no file mutations)**: `luregate config migrate` is a dry-run preview only and never writes or modifies files on disk.
- **Zero permission elevation**: Configuration validation and explanation never grant network access, executables, or environment variables. Roots cannot declare `network` or `permissions`, offline profiles reject network modules, and profiles requesting `network: true` explicitly note that the trusted runner sets the upper bound.
- **Redacted diagnostics**: Invalid JSON snippets, embedded URL credentials, inline tokens (`apiAuth.aliceToken`, `apiAuth.bobToken`), and secret-like patterns are redacted before any error, warning, explanation, or migration output is emitted.
- **Bounded local reads**: Config files are read as regular files with a 512 KiB ceiling.

## Supported Schema Versions

### `0.1.0` (Current Check Runner Format)

The `0.1.0` format remains fully supported by `loadConfig`, `runChecks`, `runChecksAsync`, `luregate check`, and `luregate doctor`.

Top-level fields:

- `$schema` (optional local JSON Schema path)
- `schemaVersion`: `"0.1.0"`
- `projectName`: non-empty string
- `migrationsDir`, `privateTables`: optional Supabase/PostgreSQL RLS rules (`migrationsDir` is required when `privateTables` is non-empty)
- `secrets`, `scanPaths`, `ignorePaths`: optional native offline secret scanning settings (`secrets.enabled` defaults to `true`)
- `apiAuth`: optional HTTP API BOLA/IDOR authorization matrix (inline `aliceToken`/`bobToken` trigger a deprecation warning and are redacted; prefer `aliceTokenEnv`/`bobTokenEnv`)
- `scanners`: optional array of external scanner entries (unique `tool` per entry; `minSeverity` only on `trivy`/`opengrep`/`semgrep`/`nuclei`; `targetUrl`/`targetUrlEnv` only on `nuclei`)
- `decoy`: optional `@luregate/decoy` scenario pack configuration

### `1.0` (Progressive Configuration Format)

Start with `schemaVersion` and `projectName`, add `modules` as needed, override per workspace root under `roots`, and define environment-specific `profiles`:

```json
{
  "$schema": "./schemas/luregate.config.schema.json",
  "schemaVersion": "1.0",
  "projectName": "billing",
  "modules": {
    "secrets": { "enabled": true, "ignorePaths": ["fixtures"] },
    "gitleaks": { "enabled": true, "required": false },
    "trivy": { "enabled": true, "required": true, "minSeverity": "high" },
    "decoy-self-test": { "urlEnv": "LUREGATE_DECOY_URL", "secretEnv": "LUREGATE_TEST_SECRET" }
  },
  "roots": {
    "apps/web": {
      "modules": {
        "secrets": { "scanPaths": ["src"] },
        "trivy": { "minSeverity": "critical" }
      }
    },
    "services/api": {
      "modules": {
        "rls": {
          "enabled": true,
          "migrationsDir": "supabase/migrations",
          "privateTables": [{ "table": "invoices", "ownerColumn": "user_id" }]
        }
      }
    }
  },
  "profiles": {
    "local": { "modules": ["secrets"], "network": false },
    "ci": {
      "modules": ["secrets", "rls", "gitleaks", "trivy"],
      "network": false,
      "overrides": {
        "gitleaks": { "required": true }
      }
    },
    "staging": { "modules": ["decoy-self-test"], "network": true }
  }
}
```

Inline credentials (`aliceToken`, `bobToken`, raw `secret` fields, or URLs with `username:password@`) are rejected in `1.0`. Reference environment variable names (`*Env`) instead.

## Supported Modules and Settings

Only modules and options implemented in Luregate are accepted by the schema and validator:

| Module | Execution surface | Capabilities | Supported settings |
| --- | --- | --- | --- |
| `secrets` | `gate-check` | `fs:read` | `enabled`, `scanPaths`, `ignorePaths` |
| `rls` | `gate-check` | `fs:read` | `enabled`, `migrationsDir`, `privateTables` (`table`, `schema`, `ownerColumn`, `label`, `allowAnonRead`) |
| `api-auth` | `gate-check` | `network` | `enabled`, `baseUrl`, `baseUrlEnv`, `aliceTokenEnv`, `bobTokenEnv`, `authHeader`, `authScheme`, `timeoutMs`, `routes` |
| `gitleaks` | `gate-check` | `fs:read`, `subprocess` | `enabled`, `required`, `extraArgs`, `timeoutMs` |
| `betterleaks` | `gate-check` | `fs:read`, `subprocess` | `enabled`, `required`, `extraArgs`, `timeoutMs` |
| `trivy` | `gate-check` | `fs:read`, `subprocess` | `enabled`, `required`, `minSeverity`, `extraArgs`, `timeoutMs` |
| `opengrep` | `gate-check` | `fs:read`, `subprocess` | `enabled`, `required`, `minSeverity`, `extraArgs`, `timeoutMs` |
| `semgrep` | `gate-check` | `fs:read`, `subprocess` | `enabled`, `required`, `minSeverity`, `extraArgs`, `timeoutMs` |
| `nuclei` | `gate-check` | `network`, `subprocess` | `enabled`, `required`, `minSeverity`, `targetUrl`, `targetUrlEnv`, `extraArgs`, `timeoutMs` |
| `decoy` | `runtime-decoy` | `fs:read` | `enabled`, `environment`, `killSwitchFile`, `packs`, `stacks`, `scenarios`, `disabledScenarios`, `maxActiveScenarios`, `customScenariosDir` |
| `decoy-self-test` | `cli-self-test` | `network` | `enabled`, `urlEnv`, `secretEnv`, `expectVersion` |

The table describes configuration settings. External tools can still access the network. Check the [tested scanner versions](scanner-reports.md#provenance-and-verified-scanner-versions) before enabling a tool. For `betterleaks`, the adapter selects CLI arguments and the expected report format from the `--version` probe (legacy JSON array for `0.x`/`1.x`, `--output <out> [extraArgs...] <targetDir>` and `schema_version: "1"` envelope for `2.x`), without retry or fallback, and marks unsupported versions, invalid/inconsistent reports, partial scan states, and errors as incomplete. Compatibility with `v2.0.3` was verified offline against historical captures via runner doubles (not re-executed live).

## Resolution Order and Trust Boundary

`luregate config explain` resolves every setting in strict four-layer precedence order:

1. **`defaults`**: Built-in offline defaults (`secrets.enabled = true`, `network = false`, default scanner timeouts and severity thresholds).
2. **`project`**: Top-level `modules` (or `0.1.0` top-level settings).
3. **`root:<path>`**: Workspace override under `roots["<path>"].modules`. Root `"."` is always available. Unknown or escaping roots (`../`, absolute paths) are rejected.
4. **`profile:<name>`**: Selected profile under `profiles["<name>"]` (module selection, `network` declaration, and optional `overrides`). Unknown profiles are rejected.

Trust boundary rules:

- Roots cannot declare `network` or `permissions`.
- A profile with `network: false` (the default) cannot include network modules (`api-auth`, `nuclei`, `decoy-self-test`).
- A profile cannot silently enable `rls` or `api-auth` on a root that has no declared `privateTables`/`migrationsDir` or `routes` — missing required configuration is reported as unconfigured rather than fabricated.
- A profile requesting `network: true`, subprocess scanners, or environment variables only declares requirements; the trusted CI/deployment runner enforces the upper bound.

## CLI Commands

```bash
# Validate luregate.config.json locally (0.1.0 or 1.0)
luregate config validate [dir] [--config <path>] [--json]

# Emit the local Draft 2020-12 JSON Schema (matches schemas/luregate.config.schema.json)
luregate config schema [--version all|0.1.0|1.0]

# Explain effective settings per root and optional profile
luregate config explain [dir] [--config <path>] [--root <path>] [--profile <name>] [--json]

# Preview a deterministic dry-run migration from 0.1.0 to 1.0 (never writes files)
luregate config migrate [dir] [--config <path>] [--json]
```

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Valid config, schema emitted, explanation succeeded, or dry-run migration preview generated |
| `1` | Invalid configuration, unknown `--root`, or unknown `--profile` |
| `2` | CLI usage error (unknown flag/subcommand, missing option value) or missing/unreadable config file |

## Dry-Run Migration Preview (`0.1.0` -> `1.0`)

`luregate config migrate` reads the source file without mutating anything on disk and produces a deterministic `1.0` preview:

- Moves `secrets`/`scanPaths`/`ignorePaths` into `modules.secrets`, `migrationsDir`/`privateTables` into `modules.rls`, `apiAuth` into `modules.api-auth`, `scanners[]` entries into `modules.<tool>`, and `decoy` into `modules.decoy`.
- Strips any legacy inline `apiAuth.aliceToken` or `apiAuth.bobToken`, maps them to `aliceTokenEnv` / `bobTokenEnv`, and records a redacted removal entry without echoing secret values.
- Synthesizes `local`, `ci`, and (only when network modules were already configured) `staging` profiles strictly from the source configuration without inventing permissions.
- Re-validates the generated `1.0` preview against the local validator before returning it.

## Programmatic API (`@luregate/core`)

- `loadConfig(targetDir, explicitConfigPath?)`: Preserved `0.1.0` reader used by `runChecks` and `runChecksAsync`.
- `getConfigJsonSchema(target?)` / `formatConfigJsonSchema(target?)`: Returns the local Draft 2020-12 JSON Schema.
- `validateConfigFile(targetDir, explicitConfigPath?)` / `validateConfigObject(parsed, configPath?)`: Local validation with redacted diagnostics.
- `explainConfigFile(options)` / `explainConfigObject(parsed, options?)`: Effective per-root and per-profile explanation with layer provenance.
- `previewConfigMigrationFile(targetDir, explicitConfigPath?)` / `previewConfigMigrationObject(parsed, configPath?)`: Deterministic dry-run migration preview.

## Current Limits

- `luregate check` (`runChecks` / `runChecksAsync`) currently executes `0.1.0` configurations directly. Keep `schemaVersion: "0.1.0"` on disk for `luregate check` while using `luregate config validate`, `explain`, and `migrate` to prepare and inspect `1.0` progressive configurations.
- `luregate config migrate` is intentionally dry-run only and provides no `--write` or `--apply` flag.
