# Agent Guide: Local CLI Workflows

**Milestones 1–2 · Agent compatibility** · [Agent JSON Contract](agent-json.md) · [Detection](detection.md) · [Configuration](configuration.md) · [Hooks & Guidance](hooks.md) · [Uninstall](../kits/vibe-coding/UNINSTALL.md)

This guide covers the ten local steps tested on five reference projects. Every workflow runs without a TTY, hosted account, or MCP server, and exposes stable exit codes plus versioned, redacted JSON (`contractVersion: "1.0"`) so agents can branch without reading terminal prose.

Editors can optionally launch the [local MCP server](local-mcp.md) with `luregate mcp --root <dir>`. It exchanges JSON-RPC messages over stdio and exposes four offline, read-only tools. The workflows below use the CLI directly.

## Non-Interactive Contract

- **Closed stdin / no TTY**: Every local command exits cleanly with stdin closed (`< /dev/null`) and `NO_COLOR=1`. None prompts interactively.
- **Versioned, redacted JSON (`contractVersion: "1.0"`)**: Every `--json` output of `init`, `hooks`, `config validate|explain|migrate`, and `check` (including `--staged`, `hooks run`, `--json-out`, and CLI error responses) preserves its root object and adds `contractVersion`, `command`, `outcome`, `exitCode`, and compact redacted `diagnostics[]`. See [Agent JSON Contract](agent-json.md) for the full specification.
- **No truncated JSON**: Piped `stdout` and `stderr` buffers are flushed before exit so large JSON reports are never truncated.
- **Offline setup** — Pass `--offline` to `luregate check` (or `offline: true` to Core `runChecks` / `runChecksAsync`) to block `api-auth`, network/env-capable native checks, external scanner binary probes, external scanner subprocesses, and reads/forwarding of protected environment variables regardless of project config. This is an application-level guard, not an OS sandbox; without `--offline`, isolate `PATH` and network access externally because installed tools may perform network requests or write to their own caches.
- **Writes** — Preview `init`, `hooks install` and `hooks uninstall` before passing `--apply`. The configuration commands only inspect files. Report export options such as `--json-out` write files directly (and stay byte-for-byte consistent with `--json` stdout).
- **Preserve user edits**: Existing `luregate.config.json`, `.github/workflows/luregate.yml`, `.cursor/rules/luregate.mdc`, and `supabase/tests/rls_*.sql` are never overwritten. `AGENTS.md`, `CLAUDE.md`, and supported Git hooks receive one delimited block (`<!-- luregate:start -->`…`<!-- luregate:end -->` or `# luregate:hook:start`…`# luregate:hook:end`) without altering surrounding text.
- **No assumed ownership**: Initialization never assumes a private table or owner column; pass `--table <name> --owner <column>` only after explicit confirmation.

## Review a read change with closed stdin

Use [rule preview](access-rule.md#review-a-local-rule) to propose a table, owner column and GET route. Show the six questions to a reviewer. Never supply `--confirm` or name a reviewer without their explicit approval. A proposed rule in the same change cannot authorize new access.

From a trusted Luregate checkout, run `luregate compare --demo invoices --json` to see the intentional leak. Read `comparison.head.identities` for current violations and `comparison.changes` for observed gains and losses. An unchanged violation still blocks the change. Exit 2 requires checking the evidence and `ruleChanged` before drawing conclusions. Follow the [comparison guide](access-comparison.md) for Git replay, and the [repair exercise](invoice-repair.md) to practice fixing the handler while preserving the original checks.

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
# Full offline working-tree check (caller-enforced boundary)
luregate check --offline --json

# Fast offline check of staged Git index content
luregate check --staged --json
# Equivalent alias:
luregate hooks run --json
```

- **Exit `0` + `outcome: "ok"`** (`overallStatus: "pass"`, `summary.skipped === 0`): at least one check ran and passed with no skipped optional checks and `diagnostics: []`.
- **Exit `0` + `outcome: "ok-with-skips"`** (`overallStatus: "pass"`, `summary.skipped > 0`): executed checks passed, and optional checks were skipped (listed in `diagnostics[]` with `kind: "skipped"`, `findings[]`, and `coverage[]`). Skipped checks never count as passed.
- **Exit `1` + `outcome: "finding"`** (`overallStatus: "fail"`): read entries in `diagnostics[]` (`kind === "finding"`) or `findings[]` (`status === "fail"`). Use `code`/`ruleId`, `file`, `line`, redacted `evidence`, and `remediation`/`assistantPrompt` to fix the root cause. Never weaken `luregate.config.json`, delete tests, or remove workflows to silence a finding.
- **Exit `2` + `outcome: "incomplete"`** (`overallStatus: "incomplete"`): missing/invalid config (`CFG-01`), empty or all-skipped plan (`CFG-02`), non-Git staged run (`HOOK-01`), or required scanner failure. Fix prerequisites before treating a run as clean.
- **Exit `2` + `outcome: "error"`**: CLI usage error (`CLI_USAGE_ERROR`), export write failure on a passing check (`CLI_EXPORT_ERROR`), or runtime failure (`CLI_EXECUTION_ERROR`).
- Re-run `luregate check --offline --json` after each fix and `luregate check --staged --json` after staging. If offline mode blocks a required check, verify it separately on a trusted runner. When using `--json-out <file>` alongside `--json`, the file matches `stdout` byte for byte.

Before reporting a fix, inspect `coverage[]` in JSON or `runs[0].properties.coverage` in SARIF. Each entry has a `kind` and a `status`, plus `tool` for external scanners. A method can have several entries if some routes completed and others failed to respond. Older reports without coverage leave the scope unknown.

| Coverage status | Interpretation |
| --- | --- |
| `ran` | At least one check produced a pass or fail. Read the corresponding findings for the verdict. |
| `skipped` | An optional check was skipped. |
| `needs-configuration` | A prerequisite is missing. For example, the default Supabase configuration declares no private tables. |
| `incomplete` | The check produced no conclusive result. |
| `not-run` | The method was outside this run or disabled. |

Match `findings[].evidenceKind` to the coverage entry. A `static-sql` result describes migration text. An `http-status` result describes response codes. The built-in `secret-scan` and each `external-scanner` have their own results. A full `check` with a valid configuration reports `live-database` as `not-run`, even when `init` generated pgTAP files. The [invoice walkthrough](invoice-evidence.md) shows how to verify reads separately.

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

## Exit Code and State Matrix

Every stabilized `--json` response includes `contractVersion: "1.0"`, `command`, `outcome`, `exitCode`, and compact redacted `diagnostics[]` (preserving domain `schemaVersion` fields such as config `"0.1.0"` / `"1.0"`). Agents distinguish all five states directly from `(exitCode, outcome)` without parsing prose:

| State | Exit code | `outcome` | Where to inspect |
| --- | :---: | --- | --- |
| Clean success | `0` | `"ok"` | Command payload (`plan`, `config`, `findings`, `coverage`) |
| Success with skipped checks | `0` | `"ok-with-skips"` | `diagnostics[]` (`kind: "skipped"`), `findings[]`, `coverage[]` |
| Finding / invalid config | `1` | `"finding"` | `diagnostics[]` (`kind: "finding"` with `code`, `file`, `line`/`path`, `remediation`) |
| Incomplete check | `2` | `"incomplete"` | `diagnostics[]` (`kind: "incomplete"` with `code`, `file`, `remediation`) |
| Execution / usage error | `2` | `"error"` | `error` and `diagnostics[]` (`kind: "error"` with `code`, `file`, `remediation`) |

| Command | `0` | `1` | `2` |
| --- | --- | --- | --- |
| `luregate init` | Dry-run or applied plan succeeded (`ok`) | — | Usage error, invalid override, overrides file error, unsafe path, or incomplete ownership (`error`) |
| `luregate config validate\|explain\|migrate` | Valid config / explanation / dry-run preview (`ok`) | Invalid config, unknown `--root` or `--profile` (`finding`) | Usage error or missing/unreadable config file (`error`) |
| `luregate check`, `luregate hooks run` | Executed checks passed (`ok` or `ok-with-skips`) | One or more findings failed (`finding`) | Incomplete check (`incomplete`), or usage / export / runtime error (`error`) |
| `luregate hooks status\|install\|uninstall` | Status or dry-run/applied plan succeeded (`ok`) | — | Usage error, missing target flag, or unsafe hook path (`error`) |
| `luregate doctor` | Required prerequisites and config present (text only) | — | Missing required prerequisite or config (text only) |

See [Agent JSON Contract](agent-json.md) for the full diagnostic schema, error envelope format, redaction rules, and `--json-out` consistency rules.

## Verified Workflow Coverage

Coverage is enforced end-to-end by [`packages/cli/src/agent-workflow.test.ts`](../packages/cli/src/agent-workflow.test.ts) and [`packages/cli/src/agent-json.test.ts`](../packages/cli/src/agent-json.test.ts) on fresh temporary Git checkouts of all five reference fixtures with stdin closed, no TTY, isolated `PATH`, and unreachable proxy variables:

```bash
npm test
# Or run the agent E2E and JSON contract suites directly after build:
node --test packages/cli/dist/agent-workflow.test.js packages/cli/dist/agent-json.test.js
```

| Reference fixture | Discovery dry-run | Hooks dry-run | Explicit init & opt-ins | Config validate / explain / migrate / doctor | Baseline offline check | Synthetic finding (`exit 1`, redacted) | Fix & recheck (`exit 0`) | User edits added | Removal dry-run | Clean removal preserving edits | Coverage |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `nextjs-supabase` | Pass | Pass | Pass | Pass | Pass (`ok`) | Pass (`SEC-01`) | Pass | Pass | Pass | Pass | 10/10 |
| `fastapi-postgres` | Pass | Pass | Pass | Pass | Pass (`ok-with-skips`) | Pass (`SEC-02`) | Pass | Pass | Pass | Pass | 10/10 |
| `go-service` | Pass | Pass | Pass | Pass | Pass (`ok-with-skips`) | Pass (`SEC-02`) | Pass | Pass | Pass | Pass | 10/10 |
| `infra-only` | Pass | Pass | Pass | Pass | Pass (`ok-with-skips`) | Pass (`SEC-02`) | Pass | Pass | Pass | Pass | 10/10 |
| `mixed-workspace` | Pass | Pass | Pass | Pass | Pass (`ok-with-skips`) | Pass (`SEC-01`) | Pass | Pass | Pass | Pass | 10/10 |

Additional E2E checks verify five-state discrimination (`ok`, `ok-with-skips`, `finding`, `incomplete`, `error`), JSON error envelopes on all four command families, synthetic sentinel redaction across success and error paths, `--json-out` / `stdout` parity including export failures, non-truncation of large (> 150 KiB) piped JSON payloads, byte-for-byte restoration of pre-existing rules/hooks, preservation of user edits inside Luregate markers, and the Supabase explicit `--table`/`--owner` RLS (`RLS-02`) fix-and-recheck flow.

## Current Limits (Milestone 2)

- `luregate doctor` outputs terminal text only (no `--json` mode).
- `luregate config schema` outputs raw Draft 2020-12 JSON Schema and does not accept `--json`.
- `luregate hooks uninstall --all` reverts managed hooks and assistant guidance (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/luregate.mdc`); removing `luregate.config.json`, `.github/workflows/luregate.yml`, and `supabase/tests/rls_*.sql` remains an explicit git-verified step per `UNINSTALL.md` so customized files are never deleted automatically.
- `luregate check` executes `schemaVersion: "0.1.0"` configurations directly and returns `incomplete` (`CFG-01`, exit `2`) on `"1.0"` configurations; `luregate check --staged` and `luregate config` support both `"0.1.0"` and `"1.0"`.
- `luregate check --offline` (and Core `offline: true`) is an application-level boundary inside `check` and Core only — it is not an OS sandbox, does not apply when omitted, and does not restrict `git` in `--staged` or network commands (`self-test`, `exercise`). See [Offline CLI Isolation Check](offline-isolation.md).
- Network/decoy commands (`self-test`, `exercise`, `catalog`, `canary`, `demo`) are outside the Milestone 2 local agent JSON contract.
- Release gating with elapsed-time and output-size budgets belongs to Milestone 5.
