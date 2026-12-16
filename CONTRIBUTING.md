# Contributing to Luregate

For a bug, include the smallest synthetic project that reproduces it. For changes to CLI flags, exit codes or report formats, open an issue first so downstream integrations can be considered. Follow [SECURITY.md](SECURITY.md) for sensitive reports.

## Local checks

Use Node.js 22 or 24 and npm from the repository root.

```sh
npm ci --ignore-scripts
npm test
npm run check:workflows
```

The test command builds the TypeScript workspaces and runs the fixture and package suites. Add regression tests beside the affected code. Use [fixtures](fixtures/) for behavior that spans an entire repository. Keep examples offline and use synthetic credentials.

If a generated workflow changes, run `npm run generate:workflows` and review the resulting diff before committing.

## Pull requests

Keep each change focused. Describe the observable behavior before and after, list the checks you ran, and update any affected examples. Flag changes to defaults, permissions or network access explicitly.
