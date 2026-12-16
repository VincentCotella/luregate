# Uninstalling Luregate

Review the original installation diff before removing files. Keep any later edits, even in files Luregate created. If you cannot establish who created a file, keep it until you can review its history. By default, the only existing file that `luregate init` appends to is `AGENTS.md`; it leaves `CLAUDE.md` and Git hooks untouched unless you opt in explicitly (`--claude`, `--hook`, or `luregate hooks install`).

## Selective removal of hooks and shared assistant guidance

Use `luregate hooks uninstall` (dry-run by default; pass `--apply` to execute) to revert only the targets you select while preserving pre-existing hooks, rules, and custom edits:

```bash
# Preview removal of specific hooks or guidance targets
luregate hooks uninstall --native --claude

# Apply selective removal
luregate hooks uninstall --native --claude --apply

# Preview removal of all Luregate-managed hooks and guidance blocks
luregate hooks uninstall --all
```

- Files created solely by Luregate and left unmodified are deleted.
- Files that pre-existed or contain your own content outside Luregate markers (`<!-- luregate:start -->` … `<!-- luregate:end -->` or `# luregate:hook:start` … `# luregate:hook:end`) have only the Luregate managed block removed.
- Files without Luregate markers, custom non-shell hooks, or files with custom edits inside a Luregate block are preserved untouched.

## Manual removal steps

1. Delete `luregate.config.json` if `luregate init` created it. If the file already existed before the install, Luregate never modified it: keep it, or remove only the settings you no longer want.
2. In `AGENTS.md` (and `CLAUDE.md` if you opted in with `--claude` or `luregate hooks install --claude`), Luregate appends exactly one block at the end of the file and never rewrites the lines above it: the block from `<!-- luregate:start -->` through `<!-- luregate:end -->`, preceded by a blank line (plus a line break if your last line had none; an empty file receives only the block) and followed by a closing line break. Delete that appended text to recover your previous file byte for byte (`git diff AGENTS.md` shows exactly what was appended). Delete the file only if you know that Luregate created it and it still contains only the generated block. Keep a previously empty file.
3. Delete `.cursor/rules/luregate.mdc` if `luregate init --cursor` or `luregate hooks install --cursor` created it and you have not customized it. Existing Cursor rules, including a `luregate.mdc` you wrote or customized yourself, are never modified; keep them.
4. For optional Git hooks you installed:
   - **Native Git** (`.git/hooks/pre-commit`, or `<core.hooksPath>/pre-commit`): remove only the `# luregate:hook:start` … `# luregate:hook:end` block, or delete the hook file if Luregate created it and it contains nothing else.
   - **pre-commit** (`.pre-commit-config.yaml`): remove only the `# luregate:hook:start` … `# luregate:hook:end` block, or delete `.pre-commit-config.yaml` if Luregate created it with no other repositories.
   - **Husky** (`.husky/pre-commit`): remove only the `# luregate:hook:start` … `# luregate:hook:end` block, or delete `.husky/pre-commit` if Luregate created it with no other commands.
   - **Lefthook** (`lefthook.yml` or `.lefthook.yml`): remove only the `# luregate:hook:start` … `# luregate:hook:end` block, or delete the file if Luregate created it with no other commands.
5. Delete `.github/workflows/luregate.yml` if `luregate init` created it, and remove `Luregate Security Gate` (formerly `RLS & Secrets Gate`) from GitHub branch protection rules if enabled. Luregate never overwrites a workflow: a `luregate.yml` that predates the install or that you customized is yours to keep or edit, and other workflows are untouched.
6. Review each file matching `supabase/tests/rls_*.sql` individually. Existing test files are never overwritten, so only delete the ones `luregate init` generated (`git status` or your history tells them apart) and keep the ones you wrote or edited.
7. If you deployed the isolated staging decoy container, stop it with `docker compose down` or trigger the kill-switch (`touch ./killswitch/DISABLE`).
