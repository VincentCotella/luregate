# Agent JSON Contract (CLI)

**Milestone 2 · Agent compatibility** · [Agent Guide](agent-guide.md) · [Detection](detection.md) · [Configuration](configuration.md) · [Hooks & Guidance](hooks.md)

This document defines the versioned, redacted JSON contract emitted by Luregate's local CLI workflow commands when `--json` (or `--json-out`) is passed:

- `luregate init --json`
- `luregate hooks status|install|uninstall|run --json`
- `luregate config validate|explain|migrate --json`
- `luregate check [--staged] --json` and `--json-out <file>`

All commands run non-interactively with stdin closed (`< /dev/null`), no TTY, and `NO_COLOR=1`. Default terminal output without `--json` is unchanged.

The [read-rule commands](access-rule.md#review-a-local-rule), [invoice verification](invoice-evidence.md#verify-database-and-api-reads-together) and [comparison](access-comparison.md) also expose `contractVersion`, `command`, `outcome` and `exitCode`. Use their command-specific reports for details. These commands do not all include `diagnostics`. The [imported observations contract](local-observations.md#interpret-the-result) distinguishes incomplete evidence from invalid input.

## Shared Contract Header

Every stabilized JSON response (success, finding, skipped, incomplete, or CLI error) preserves its existing root object and adds five minimal top-level fields:

| Field | Type | Description |
| --- | --- | --- |
| `contractVersion` | `"1.0"` | Version of the CLI agent JSON contract. |
| `command` | string | Normalized command identifier: `"init"`, `"hooks"`, `"hooks status"`, `"hooks install"`, `"hooks uninstall"`, `"hooks run"`, `"config"`, `"config validate"`, `"config explain"`, `"config migrate"`, or `"check"`. |
| `outcome` | `"ok" \| "ok-with-skips" \| "finding" \| "incomplete" \| "error"` | Machine-readable five-state verdict. |
| `exitCode` | `0 \| 1 \| 2` | Mirrors the process exit code exactly. |
| `diagnostics` | `AgentDiagnostic[]` | Compact, redacted, actionable diagnostics (empty array `[]` on clean runs with no warnings or skips). |

### Preservation of `schemaVersion`

`contractVersion` is intentionally separate from domain `schemaVersion` fields so existing consumers and configuration semantics never break:

- `luregate config validate --json` and `luregate config explain --json`: top-level `schemaVersion` remains the configuration file's schema version (`"0.1.0"`, `"1.0"`, or omitted when the file is missing or unparsed).
- `luregate config migrate --json`: preserves `fromVersion` and `toVersion` (`mutated: false`); no top-level `schemaVersion` is added.
- `luregate init --json`: preserves `schemaVersion: "0.1.0"` (detection and init plan schema).
- `luregate check --json`, `luregate check --staged --json`, `luregate hooks run --json`, and `--json-out`: preserve `schemaVersion: "0.1.0"` and `toolVersion: "0.1.0"` (check report schema).

## Exit Code and State Matrix

Agents can distinguish all five execution states from `(exitCode, outcome)` without parsing terminal prose or error strings:

| State | Exit code | `outcome` | Meaning & Machine Action |
| --- | :---: | --- | --- |
| Clean success | `0` | `"ok"` | Command succeeded cleanly. For `check`, at least one check ran with `0` failures, `0` incomplete checks, `0` skipped checks, and `0` export errors. Still inspect `coverage[]` for `needs-configuration` or `not-run` methods. |
| Success with skipped checks | `0` | `"ok-with-skips"` | Executed checks passed (`overallStatus: "pass"`), and one or more optional checks were skipped (`summary.skipped > 0`). Read `diagnostics[]` (`kind === "skipped"`), `findings[]`, and `coverage[]`; skipped checks never count as passed. |
| Finding / validation failure | `1` | `"finding"` | Policy violation detected (`check` / `hooks run`, `overallStatus: "fail"`) or configuration rejected (`config validate\|explain\|migrate`). Read `diagnostics[]` (`kind === "finding"`) for `code`, `file`, `line`/`path`, and `remediation`. |
| Incomplete check | `2` | `"incomplete"` | Check could not reach a conclusive verdict (`overallStatus: "incomplete"`, e.g. `CFG-01`, `CFG-02`, `HOOK-01`, `HOOK-02`, missing required scanner, timeout). Fix prerequisites and re-run; never treat as clean. |
| Execution / usage error | `2` | `"error"` | Invalid CLI invocation, missing/unreadable input file, invalid override, unsafe path, report export write failure on a passing check, or unexpected runtime failure. Read `diagnostics[]` (`kind === "error"`) or `error`. |

### Command-by-Command Matrix

| Command | `0` (`ok`) | `0` (`ok-with-skips`) | `1` (`finding`) | `2` (`incomplete`) | `2` (`error`) |
| --- | --- | --- | --- | --- | --- |
| `init --json` | Dry-run or applied plan succeeded | — | — | — | Usage error, incomplete ownership, invalid override, overrides file error, unsafe path, or I/O error |
| `hooks status --json` | Status inspected | — | — | — | Usage or runtime error |
| `hooks install\|uninstall --json` | Dry-run or applied plan succeeded | — | — | — | Usage error, missing target flag, unsafe hook path, or I/O error |
| `config validate\|explain\|migrate --json` | Valid config / explanation / dry-run preview | — | Invalid JSON/schema/semantics, unknown `--root` or `--profile` | — | Usage error (e.g. `migrate --apply`), missing config (`CFG_FILE_NOT_FOUND`), unreadable config (`CFG_FILE_READ_ERROR`) |
| `check --json`, `check --staged --json`, `hooks run --json` | `overallStatus: "pass"`, `summary.skipped === 0`, no export errors | `overallStatus: "pass"`, `summary.skipped > 0`, no export errors | `overallStatus: "fail"` (even if an export write also failed; `CLI_EXPORT_ERROR` still appears in `diagnostics[]`) | `overallStatus: "incomplete"` (`CFG-01`, `CFG-02`, `HOOK-01`, `HOOK-02`, required scanner failure) | CLI usage error, export write failure on a passing check (`overallStatus: "pass"`), or runtime exception |

## Compact Diagnostics (`diagnostics[]`)

Each entry in `diagnostics[]` has a uniform, redacted shape:

```json
{
  "code": "SEC-01",
  "kind": "finding",
  "severity": "critical",
  "message": "Variable \"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY\" will be bundled into client-side code.",
  "file": ".env.local",
  "line": 1,
  "tool": "luregate-secrets",
  "remediation": "Remove the browser-public prefix from \"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY\" and move its usage exclusively to server-side code..."
}
```

| Field | Required | Values / Notes |
| --- | :---: | --- |
| `code` | yes | Stable machine-readable code (`SEC-*`, `RLS-*`, `AUTH-*`, `EXT-*`, `CFG-*`, `HOOK-*`, `CFG_*`, `HOOK_*`, `GUIDANCE_*`, `CLI_*`, or detection ambiguity codes). |
| `kind` | yes | `"finding"`, `"skipped"`, `"incomplete"`, `"error"`, or `"warning"`. |
| `severity` | yes | `"critical"`, `"high"`, `"medium"`, `"warning"`, `"info"`, or `"error"`. |
| `message` | yes | Concise redacted summary. |
| `file` | when applicable | Workspace-relative POSIX file path (or safe path reference). |
| `line` | when applicable | 1-based source line number. |
| `path` | when applicable | JSON config path (e.g. `"apiAuth.aliceToken"`, `"$"`) or workspace root path (e.g. `"db-generic"`). |
| `tool` | when applicable | Scanner, hook integration, or guidance target name. |
| `remediation` | when applicable | Concrete next step for the agent or developer. |

Passing checks (`SEC-OK`, `RLS-OK`) remain in `findings[]` and are omitted from `diagnostics[]` to keep diagnostics compact.

### CLI Error Codes

| Code | Meaning |
| --- | --- |
| `CLI_USAGE_ERROR` | Unknown subcommand/flag, missing option value, conflicting output paths, missing hook target flag, or disallowed flag (such as `config migrate --apply`). |
| `CLI_INCOMPLETE_OWNERSHIP` | `--table` provided without `--owner` (or vice versa), empty value, or used with `--stack generic`. |
| `CLI_INVALID_OVERRIDE` | Invalid `--override` syntax, unknown capability, escaping root path, or conflicting enable/disable override. |
| `CLI_OVERRIDES_FILE_ERROR` | `--overrides-file` missing, non-regular file, oversized (> 256 KiB), invalid JSON, or wrong top-level shape. |
| `CLI_UNSAFE_PATH` | Target or Git hooks path (e.g. external `core.hooksPath`) escapes the repository boundary. |
| `CLI_EXPORT_ERROR` | Failed to render or write `--json-out`, `--markdown-out`, `--sarif-out` or `--gitlab-sast-out`. |
| `CLI_EXECUTION_ERROR` | Unexpected local execution or filesystem error. |

## CLI Error Envelope

When a CLI usage or execution error occurs with `--json`, `stdout` receives a single JSON object and `stderr` is empty:

```json
{
  "contractVersion": "1.0",
  "command": "init",
  "outcome": "error",
  "exitCode": 2,
  "ok": false,
  "error": {
    "code": "CLI_INCOMPLETE_OWNERSHIP",
    "message": "Incomplete ownership declaration: provide both \"table\" and \"ownerColumn\" together, or omit both (Luregate does not assume default tables or owner columns).",
    "remediation": "Provide both `--table <name>` and `--owner <column>` together for Supabase projects, or omit both."
  },
  "diagnostics": [
    {
      "code": "CLI_INCOMPLETE_OWNERSHIP",
      "kind": "error",
      "severity": "error",
      "message": "Incomplete ownership declaration: provide both \"table\" and \"ownerColumn\" together, or omit both (Luregate does not assume default tables or owner columns).",
      "remediation": "Provide both `--table <name>` and `--owner <column>` together for Supabase projects, or omit both."
    }
  ]
}
```

For `config validate|explain|migrate --json`, file-level errors (`CFG_FILE_NOT_FOUND` and `CFG_FILE_READ_ERROR`) keep their existing root result object (`valid`/`ok: false`, `configPath`, `fileMissing`, `errors`, `warnings`, `guarantees`) with `outcome: "error"`, `exitCode: 2`, and `diagnostics[]`.

## `--json-out` and Stdout Consistency

When `luregate check` (or `check --staged` / `hooks run`) writes `--json-out <file>`:

- The file written to `--json-out` uses the exact same stabilized JSON schema as `--json` stdout.
- When both `--json` and `--json-out <file>` are passed, the file content matches `stdout` byte for byte (with a trailing newline), including any `CLI_EXPORT_ERROR` diagnostics if another export (`--sarif-out`, `--markdown-out`, `--gitlab-sast-out`) fails.
- Argument parsing errors exit `2` before running checks and before creating any export files.

## Confidentiality, Non-Truncation, and Determinism

- **Redaction**: Detected secrets, inline credentials (`apiAuth.aliceToken`, `apiAuth.bobToken`, including inside `config validate --json` `config`), URL credentials, malformed JSON snippets (in config files and `--overrides-file`), and sensitive CLI flag values are redacted before emitting `stdout`, `stderr`, or `--json-out`.
- **No truncated JSON**: The CLI sets `process.exitCode` and flushes `stdout` and `stderr` buffers before exiting instead of calling `process.exit()` abruptly, preventing mid-object truncation on large piped JSON outputs.
- **No implicit writes**: `init`, `hooks install`, and `hooks uninstall` default to dry-run (`mode: "dry-run"`). `config` commands never write files. Failed invocations never partially write files.
- **Determinism**: `luregate init --json` and `luregate config migrate --json` produce byte-identical output across repeated runs on the same repository state.

## Current Limits

- `luregate doctor` outputs terminal text only (no `--json` mode).
- `luregate config schema` outputs raw Draft 2020-12 JSON Schema and does not accept `--json` (passing `--json` exits `2` on `stderr`).
- `luregate check` executes `schemaVersion: "0.1.0"` configurations directly and returns `incomplete` (`CFG-01`, exit `2`) on `"1.0"` configurations; `luregate check --staged` and `luregate config` support both `"0.1.0"` and `"1.0"`.
- Network/decoy commands (`self-test`, `exercise`, `catalog`, `canary`, `demo`) are outside this local Milestone 2 contract.
- Release gating with elapsed-time and output-size budgets belongs to Milestone 5.
