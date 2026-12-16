# Optional Git Hooks and Shared Assistant Guidance

**Developer tools** · [Architecture](architecture.md#developer-tools) · [Uninstall guide](../kits/vibe-coding/UNINSTALL.md) · [Configuration](configuration.md)

Luregate offers optional, reversible pre-commit hooks that inspect **staged content directly from the Git index** offline, and shared coding-assistant guidance blocks for `AGENTS.md`, `CLAUDE.md`, and Cursor (`.cursor/rules/luregate.mdc`) generated from one source.

Nothing is installed implicitly: default `luregate init` keeps its existing behavior (leaving `CLAUDE.md` and Git hooks untouched) until you explicitly opt in.

## Safety and Offline Guarantees

- **Staged index only**: `luregate check --staged` (and `luregate hooks run`) reads staged blobs directly from the Git index using `git diff --cached --raw -z --no-abbrev --find-renames` and `git cat-file`. Unstaged working-tree changes are never scanned, and staged secrets are still caught even if you edited or deleted the working-tree file afterwards.
- **Strictly offline, zero project code executed**: Staged checks execute only Luregate's built-in offline secret and browser-exposure rules (`SEC-01`, `SEC-02`, `SEC-03`). No project code, package scripts, network requests, external scanners, or dynamic checks are executed.
- **Path-safe and bounded**: NUL-delimited Git output handles spaces, quotes, leading dashes, renames, copies, and deletions without shell interpolation. Deleted files, symlinks, submodules, binary blobs (containing NUL bytes), and blobs larger than 512 KiB are skipped cleanly.
- **Redacted diagnostics**: Detected secrets and configuration errors are redacted before being printed in terminal, JSON, Markdown, or SARIF output.
- **Reversible and non-destructive**: All install and uninstall commands default to dry-run (`--apply` is required to write or delete files). Existing hooks, rules, and user edits outside Luregate markers are preserved. Native hook installation refuses to write outside the repository or its Git common directory (for example, when a global `core.hooksPath` points elsewhere).

## Fast Local Staged Checks

Run the fast offline staged check manually or from any pre-commit hook:

```bash
luregate check --staged
# Equivalent alias:
luregate hooks run
```

All report formats and export flags are supported:

```bash
luregate check --staged --json
luregate check --staged --markdown --sarif-out ./luregate-staged.sarif
```

Behavior:

- Works with or without `luregate.config.json`. When `luregate.config.json` (`0.1.0` or `1.0`) is present, `projectName`, `secrets.enabled`, `scanPaths`, and `ignorePaths` are respected.
- Exit codes follow the standard Luregate contract:
  - `0`: Staged content passed (including commits with only deletions, non-text files, or no staged changes).
  - `1`: Staged policy violation detected (blocks the commit).
  - `2`: Incomplete check (not a Git repository, Git index read error, invalid configuration, `secrets.enabled: false`, or report export failure).
- Keep the fast staged hook offline and run full checks (`luregate check`, RLS/pgTAP, external scanners, and staging checks) in CI.

## Installing, Inspecting, and Selectively Removing Hooks

All `luregate hooks` mutations are explicit and dry-run by default:

```bash
# Inspect current hook and guidance state (read-only)
luregate hooks status
luregate hooks status --json

# Preview installation (dry-run)
luregate hooks install --native
luregate hooks install --pre-commit --agents --claude --cursor

# Apply installation
luregate hooks install --native --apply
luregate hooks install --husky --claude --apply

# Selectively remove only chosen targets (dry-run, then --apply)
luregate hooks uninstall --husky --claude
luregate hooks uninstall --husky --claude --apply

# Remove all Luregate-managed hooks and guidance blocks (preserving user edits)
luregate hooks uninstall --all --apply
```

You can also opt in during `luregate init` without changing default `init` behavior:

```bash
luregate init --cursor --claude --hook native --apply
```

## Supported Git Hook Integrations

Every integration invokes `luregate check --staged` and wraps Luregate-managed lines with `# luregate:hook:start` and `# luregate:hook:end`. Ready-to-copy kits are shipped in [`kits/vibe-coding/`](../kits/vibe-coding/) and verified against core templates in tests.

### 1. Native Git (`--native`)

- **Target**: `<hooks-dir>/pre-commit` (resolved via `git rev-parse --git-path hooks`, typically `.git/hooks/pre-commit`).
- **Fresh repo**: Creates an executable POSIX shell hook (`chmod +x`) that runs `luregate check --staged` and fails closed with exit code `2` if `luregate` is missing from `PATH`.
- **Existing POSIX shell hook**: Inserts the managed block right after the shebang line so Luregate runs even if the existing hook uses `exec` or ends with `exit 0`. Uninstalling removes only the managed block and restores the original hook.
- **Existing non-shell or binary hook** (for example Python or Node): Preserved untouched with status `preserved`. Call `luregate check --staged` manually from your hook or use one of the declarative hook managers below.

### 2. pre-commit (`--pre-commit`)

- **Target**: `.pre-commit-config.yaml` (kit: [`kits/vibe-coding/pre-commit-config.yaml`](../kits/vibe-coding/pre-commit-config.yaml)).
- Uses `repo: local`, `language: system`, and `pass_filenames: false` so `pre-commit` stays offline and lets Luregate inspect staged index blobs directly:

```yaml
repos:
  # luregate:hook:start
  - repo: local
    hooks:
      - id: luregate-staged
        name: Luregate staged offline check
        entry: luregate check --staged
        language: system
        pass_filenames: false
        always_run: false
        stages: [pre-commit]
  # luregate:hook:end
```

- Existing block-style `repos:` lists receive the managed block with matching indentation; flow-style `repos: [...]` configs are preserved untouched for manual integration.
- Activate with your local `pre-commit` installation (`pre-commit install`). Luregate does not install or execute `pre-commit` for you.

### 3. Husky (`--husky`)

- **Target**: `.husky/pre-commit` (kit: [`kits/vibe-coding/husky-pre-commit.sh`](../kits/vibe-coding/husky-pre-commit.sh)).
- Fresh `.husky/pre-commit` files are created executable with the managed block.
- Existing `.husky/pre-commit` scripts keep their setup and commands (including Husky v8 `husky.sh` sourcing); Luregate appends the managed block with exit-code preservation (`luregate_prev_status=$?`) so earlier hook failures are never masked.
- Luregate never modifies `package.json` or runs `npx husky`.

### 4. Lefthook (`--lefthook`)

- **Target**: `lefthook.yml` (or existing `.lefthook.yml`; kit: [`kits/vibe-coding/lefthook.yml`](../kits/vibe-coding/lefthook.yml)).

```yaml
pre-commit:
  commands:
    # luregate:hook:start
    luregate-staged:
      run: luregate check --staged
    # luregate:hook:end
```

- Existing `lefthook.yml` files with `pre-commit.commands`, `pre-commit` without `commands`, or other hooks (`pre-push`, `commit-msg`) receive only the managed block; flow-style YAML blocks are preserved untouched.
- Activate with your local `lefthook` installation (`lefthook install`). Luregate does not install or execute `lefthook` for you.

## Shared Guidance for `AGENTS.md`, `CLAUDE.md`, and Cursor

All three assistant guidance files are rendered from the same single source (`buildGuidanceBlock` in `@luregate/core`) wrapped in `<!-- luregate:start -->` and `<!-- luregate:end -->`:

| Target flag | File path | Kit template | Behavior on existing file |
| --- | --- | --- | --- |
| `--agents` | `AGENTS.md` | [`kits/vibe-coding/AGENTS.snippet.md`](../kits/vibe-coding/AGENTS.snippet.md) | Appends managed block once; preserves all existing lines and edits |
| `--claude` | `CLAUDE.md` | [`kits/vibe-coding/CLAUDE.snippet.md`](../kits/vibe-coding/CLAUDE.snippet.md) | Appends managed block once; preserves all existing lines and edits |
| `--cursor` | `.cursor/rules/luregate.mdc` | [`kits/vibe-coding/luregate.mdc`](../kits/vibe-coding/luregate.mdc) | Never overwrites an existing `luregate.mdc`; preserves custom Cursor rules |

Use `--all-guidance` with `luregate hooks install` or `luregate hooks uninstall` to target all three at once, or pass individual flags for selective installation and removal.

## Known Limits

- **Scope of staged checks**: `luregate check --staged` runs native offline secret and browser-exposure checks only. It does not execute Supabase/PostgreSQL RLS checks, pgTAP tests, external scanners (`gitleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`), or dynamic `apiAuth` checks; keep those in CI.
- **File boundaries**: Blobs over 512 KiB, binary files (NUL bytes), symlinks, submodules, and unmerged conflict entries are skipped rather than scanned.
- **External hook managers**: Luregate writes and removes reversible config blocks for `pre-commit`, Husky, and Lefthook, but does not install or invoke those third-party tools.
- **Complex existing configs**: Non-shell native hooks, flow-style YAML (`repos: [...]`, `commands: {}`), malformed/duplicated markers, and files edited inside a Luregate managed block are intentionally preserved untouched rather than overwritten or deleted.
- **Whitespace without trailing newline**: Appending a managed block to an existing file that lacks a final newline inserts a line break separator; removing the block restores newline-terminated files byte for byte and leaves previously unterminated files with a standard trailing newline.
