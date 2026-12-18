# Agent Guide: Local CLI Workflows

**Milestone 1 · Agent compatibility** · [Detection](detection.md) · [Configuration](configuration.md) · [Hooks & Guidance](hooks.md) · [Uninstall](../kits/vibe-coding/UNINSTALL.md)

This guide covers the ten steps tested on five reference projects. The workflow runs without a TTY, hosted account or MCP server.

## Non-Interactive Contract

- **Closed stdin / no TTY**: Every local command exits cleanly with stdin closed (`< /dev/null`) and `NO_COLOR=1`. None prompts interactively.
- **Offline setup** — The tests isolate `PATH` so external scanners are unavailable and use configurations without HTTP probes. For offline use, disable network checks and exclude external scanners from the environment. Installed tools may perform network requests or write to their own caches.
- **Writes** — Preview `init`, `hooks install` and `hooks uninstall` before passing `--apply`. The configuration commands only inspect files. Report export options such as `--json-out` write files directly.
- **Preserve user edits**: Existing `luregate.config.json`, `.github/workflows/luregate.yml`, `.cursor/rules/luregate.mdc`, and `supabase/tests/rls_*.sql` are never overwritten. `AGENTS.md`, `CLAUDE.md`, and supported Git hooks receive one delimited block (`<!-- luregate:start -->`…`<!-- luregate:end -->` or `# luregate:hook:start`…`# luregate:hook:end`) without altering surrounding text.
- **No assumed ownership**: Luregate never infers private tables or owner columns; pass `--table <name> --owner <column>` only after explicit confirmation.

## End-to-End Local Workflow

Run commands from the repository root with `NO_COLOR=1` and closed stdin (`< /dev/null`).

### 1. Discover and preview (zero writes)

```bash
luregate init --json
luregate hooks status --json
luregate hooks install --native --claude --cursor --json
```

- Inspect `mode` (`"dry-run"`), `detection.roots`, `detection.ambiguities`, and `plan.changes`.
- Resolve ambiguities explicitly with `--override <root>:enable|disable:<caps>|<root>:ignore` or `--overrides-file <file>`.

### 2. Initialize explicitly

```bash
# Baseline setup: luregate.config.json, AGENTS.md, .github/workflows/luregate.yml
luregate init --apply --json

# Optional opt-ins (choose only what the repository needs)
luregate hooks install --native --claude --cursor --apply --json
# Or declare a confirmed Supabase private table:
# luregate init --table documents --owner owner_id --apply --json
```

- Re-running `luregate init --apply --json` is idempotent (`plan.pendingChanges === 0`).

### 3. Validate and inspect configuration

```bash
luregate config validate --json
luregate config explain --json
luregate config migrate --json
luregate doctor
```

- `config validate --json`: confirms `valid: true` (`0.1.0` or `1.0`) offline without running scanners.
- `config explain --json`: shows effective modules, capabilities, and layer precedence.
- `config migrate --json`: deterministic `0.1.0` → `1.0` dry-run preview (`mutated: false`).
- `doctor`: checks Node.js, Git, config, and optional local tools (terminal text output).

### 4. Run offline checks, fix findings, and recheck

```bash
# Full offline working-tree check
luregate check --json

# Fast offline check of staged Git index content
luregate check --staged --json
# Equivalent alias:
luregate hooks run --json
```

- **Exit `0`** (`overallStatus: "pass"`): at least one check ran and passed. Missing optional scanners appear as `status: "skipped"` and never count as passed.
- **Exit `1`** (`overallStatus: "fail"`): read entries in `findings[]` with `status === "fail"`. Use `ruleId`, `file`, `line`, redacted `evidence`, and `assistantPrompt` to fix the root cause. Never weaken `luregate.config.json`, delete tests, or remove workflows to silence a finding.
- **Exit `2`** (`overallStatus: "incomplete"`): missing/invalid config, empty check plan, or export failure. Fix the configuration before treating a run as clean.
- Re-run `luregate check --json` (and `luregate check --staged --json` after `git add`) until exit `0`.

Before reporting a fix, inspect `coverage[]` in JSON or `runs[0].properties.coverage` in SARIF. Each entry has a `kind` and a `status`, plus `tool` for external scanners. A method can have several entries if some routes completed and others failed to respond. Older reports without coverage leave the scope unknown.

| Coverage status | Interpretation |
| --- | --- |
| `ran` | At least one check produced a pass or fail. Read the corresponding findings for the verdict. |
| `skipped` | An optional check was skipped. |
| `needs-configuration` | A prerequisite is missing. For example, the default Supabase configuration declares no private tables. |
| `incomplete` | The check produced no conclusive result. |
| `not-run` | The method was outside this run or disabled. |

Match `findings[].evidenceKind` to the coverage entry. A `static-sql` result describes migration text. An `http-status` result describes response codes. The built-in `secret-scan` and each `external-scanner` have their own results. A full `check` with a valid configuration reports `live-database` as `not-run`, even when `init` generated pgTAP files. Refer to the [invoice walkthrough](invoice-evidence.md) for a separate database run.

### 5. Clean removal (preserving user edits)

> **Order matters:** run `luregate hooks uninstall` *before* deleting `luregate.config.json` so Luregate can match any table-specific guidance block cleanly.

```bash
# Preview removals without touching disk
luregate hooks uninstall --all --json

# Remove Luregate-managed hooks and guidance blocks
luregate hooks uninstall --all --apply --json
luregate hooks status --json
```

- Unmodified Luregate-created hooks and guidance files are deleted (`action: "delete"`).
- Pre-existing files and files with user edits outside markers keep all user content (`action: "remove-block"`).
- Files edited inside Luregate markers or using unsupported formats are left untouched (`action: "preserved"`).
- Finally, remove remaining unmodified files created by `luregate init` (`luregate.config.json`, `.github/workflows/luregate.yml`, generated `supabase/tests/rls_*.sql`) only after confirming provenance and absence of user edits with `git status` / `git diff` (see [`kits/vibe-coding/UNINSTALL.md`](../kits/vibe-coding/UNINSTALL.md)).

## Exit Code Reference

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `luregate init` | Dry-run or applied plan succeeded | — | Usage error, invalid override, or incomplete ownership |
| `luregate config validate\|explain\|migrate` | Valid config / explanation / dry-run preview | Invalid config, unknown `--root` or `--profile` | Usage error or missing/unreadable config file |
| `luregate check`, `luregate hooks run` | All executed checks passed (`pass`) | One or more findings failed (`fail`) | Incomplete check (`incomplete`), missing config, or export error |
| `luregate hooks status\|install\|uninstall` | Status or dry-run/applied plan succeeded | — | Usage error, missing target flag, or unsafe hook path |
| `luregate doctor` | Required prerequisites and config present | — | Missing required prerequisite or config |

## Verified Workflow Coverage

Coverage is enforced end-to-end by [`packages/cli/src/agent-workflow.test.ts`](../packages/cli/src/agent-workflow.test.ts) on fresh temporary Git checkouts of all five reference fixtures with stdin closed and external scanners excluded from `PATH`:

```bash
npm test
# Or run the agent E2E suite directly after build:
node --test packages/cli/dist/agent-workflow.test.js
```

| Reference fixture | Discovery dry-run | Hooks dry-run | Explicit init & opt-ins | Config validate / explain / migrate / doctor | Baseline offline check | Synthetic finding (`exit 1`, redacted) | Fix & recheck (`exit 0`) | User edits added | Removal dry-run | Clean removal preserving edits | Coverage |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `nextjs-supabase` | Pass | Pass | Pass | Pass | Pass | Pass (`SEC-01`) | Pass | Pass | Pass | Pass | 10/10 |
| `fastapi-postgres` | Pass | Pass | Pass | Pass | Pass | Pass (`SEC-02`) | Pass | Pass | Pass | Pass | 10/10 |
| `go-service` | Pass | Pass | Pass | Pass | Pass | Pass (`SEC-02`) | Pass | Pass | Pass | Pass | 10/10 |
| `infra-only` | Pass | Pass | Pass | Pass | Pass | Pass (`SEC-02`) | Pass | Pass | Pass | Pass | 10/10 |
| `mixed-workspace` | Pass | Pass | Pass | Pass | Pass | Pass (`SEC-01`) | Pass | Pass | Pass | Pass | 10/10 |

Additional E2E checks in the same suite verify byte-for-byte restoration of pre-existing rules/hooks, preservation of user edits inside Luregate markers, the Supabase explicit `--table`/`--owner` RLS finding (`RLS-02`) fix-and-recheck flow, and fail-closed `exit 2` behavior on uninitialized checkouts.

## Current Limits (Milestone 1)

- `luregate doctor` outputs terminal text only (no `--json` mode yet).
- `luregate hooks uninstall --all` reverts managed hooks and assistant guidance (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/luregate.mdc`); removing `luregate.config.json`, `.github/workflows/luregate.yml`, and `supabase/tests/rls_*.sql` remains an explicit git-verified step per `UNINSTALL.md` so customized files are never deleted automatically.
- `luregate check` executes `0.1.0` configurations directly; progressive `1.0` configurations are validated, explained, and previewed via `luregate config`.
- Uniform versioned/redacted JSON error envelopes across every command belong to Milestone 2, and release gating with elapsed-time and output-size budgets belongs to Milestone 5.
