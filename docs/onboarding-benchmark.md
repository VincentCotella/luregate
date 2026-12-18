# Onboarding benchmark: the first minute with an installed CLI

**Milestone 1 exit test** · [Roadmap](../ROADMAP.md#1--make-adoption-measurable) · [First minute in a repository](architecture.md#first-minute-in-a-repository) · [Fixtures](../fixtures/README.md) · Raw samples: [`onboarding-benchmark-results.json`](onboarding-benchmark-results.json)

`scripts/benchmark-onboarding.mjs` measures the [roadmap](../ROADMAP.md) exit test for milestone 1: *an installed CLI completes a useful offline check in under 60 seconds on reference repositories*. It installs the CLI from local packages into a temporary prefix outside the checkout, without publication or network, then times `luregate init`, `luregate init --apply` and `luregate check` on fresh copies of the five fixture repositories, verifying at every step that the verdict is real and that a check actually executed.

The companion [practical benchmark](practical-benchmark.md) reuses this script's preparation to measure repeated `luregate check` runs and staged-file hook latency across repository sizes. The first-minute results below are kept as recorded.

## Result of the recorded run

**All 35 runs passed.** The three commands took **0.48–0.93 seconds** per project, below the 60-second budget.

Measured on 2026-12-16 from package sources at `a184152ec7e66debe6eb8ffdf1621343b5e2a1ab` (`main`, CLI and packages at `0.1.0`), 7 repeats per fixture. All times are milliseconds of wall-clock for the whole process.

| Fixture | Files | Bytes | `init` stack | Files scanned by `check` | First pass: `init` / `--apply` / `check` / total | Subsequent total: median (min–max, n=6) | All samples: median (min–max, n=7) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `nextjs-supabase` | 9 | 3,077 | `supabase` | 11 | 254 / 270 / 203 / **726** | 541 (511–632) | 562 (511–726) |
| `fastapi-postgres` | 10 | 2,517 | `generic` | 10 | 154 / 241 / 265 / **660** | 552 (508–831) | 573 (508–831) |
| `go-service` | 7 | 2,068 | `generic` | 7 | 157 / 231 / 252 / **640** | 548 (504–930) | 561 (504–930) |
| `infra-only` | 12 | 3,453 | `generic` | 12 | 200 / 80 / 242 / **523** | 609 (479–705) | 602 (479–705) |
| `mixed-workspace` | 15 | 4,807 | `generic` | 13 | 237 / 230 / 244 / **712** | 620 (505–804) | 628 (505–804) |

All 35 checks returned exit code 0 and verified a native secrets scan. The four generic projects reported Gitleaks and Trivy as skipped. The Supabase project configured no external scanners.

**First and subsequent passes.** Each sweep uses a fresh project copy and new Node processes. The first sweep follows installation. Later sweeps reuse the installed CLI and may benefit from the OS page cache.

## What the benchmark does

### Preparation (reported separately, never part of the first-minute timings)

1. **Build**: `npm run build` (`tsc -b`) in the checkout. This only refreshes git-ignored `dist/` output and TypeScript build info; it does not touch `node_modules`, manifests or fixtures. `--skip-build` reuses the existing `dist/`.
2. **Pack**: one `npm pack --offline --ignore-scripts` of `./packages/decoy`, `./packages/core`, `./packages/catalog` and `./packages/cli` into `<work>/packs`. The literal `./` prefix matters: npm would otherwise read `packages/<name>` as a hosted Git shorthand and try a remote lookup, which `--offline` does not prevent.
3. **Install**: `npm install --offline --no-audit --no-fund --ignore-scripts --no-package-lock --no-save --cache <work>/npm-cache <tarballs>` inside `<work>/install`, a fresh directory holding only a private `package.json`. The npm cache is created empty for this run, so any registry need would abort the install instead of being served from a warm cache. The four tarballs satisfy each other's exact `0.1.0` dependencies from the command line; nothing is published or fetched. The result is a real `node_modules` tree outside the checkout with `node_modules/.bin/luregate` pointing at `@luregate/cli/dist/bin.js`.

The build took 487 ms, packaging took 1,513 ms and installation took 985 ms. These steps are excluded from the per-project totals.

### Measured flow (per fixture, per repetition)

1. Copy the fixture to `<work>/runs/repeat-<n>/<fixture-id>/` (untimed preparation, tmpfs) and snapshot every file with SHA-256.
2. Run the three commands a new user types, from inside the copy, with no positional directory argument: `luregate init`, `luregate init --apply`, `luregate check`. The project name derives from the directory name, so it equals the fixture id.
3. Time each command as wall-clock around the whole child process (Node start-up, module loading, detection or scanning, output rendering). There is no in-process instrumentation.
4. Give each command the remaining per-project budget as a hard timeout (`SIGKILL`). The budget defaults to 60,000 ms per project and is shared by the three commands, so a project cannot exceed the bound without failing.

The measured commands run with a controlled environment: `PATH` contains only `<install>/node_modules/.bin` and the directory of the Node binary that runs the benchmark (needed by the `#!/usr/bin/env node` shebang); `HOME` is an empty temporary directory; `NO_COLOR=1` keeps the output free of ANSI escapes; `LANG=C.UTF-8`. Nothing else is inherited, so `gitleaks`, `trivy` and the other external scanners can never be found, and no user setting can change what is measured. The result file records which optional scanners were visible on the host `PATH` anyway (none during the recorded run).

### What counts as a pass

The benchmark exits 0 only when every sample satisfies all of the following; any violation is recorded with the fixture, repetition, step and reason, and the exit code becomes 1.

| Step | Verified |
| --- | --- |
| `luregate init` | Exit code 0, header reports `DRY-RUN`, at least one planned change, and the project copy is byte-identical afterwards (dry-run must not write anything). |
| `luregate init --apply` | Exit code 0, header reports `APPLIED`, the announced `Wrote N file(s)` equals the number of files that appeared, the added files are exactly `.github/workflows/luregate.yml`, `AGENTS.md` and `luregate.config.json`, and no pre-existing file was changed or removed. |
| `luregate check` | Exit code 0, verdict `EXECUTED CHECKS PASSED` (`ALL CHECKS PASSED` in the recorded run), at least one check with a `pass` or `fail` result, at least one `SEC-*` finding (the built-in secrets control actually ran), `SEC-OK` with `Scanned N file(s)` and N > 0 (the control really scanned the project), and every skipped finding is an `EXT-<TOOL>-MISSING` optional scanner rather than anything else. |
| project total | Sum of the three steps ≤ the per-project bound, and no command hit its timeout. |

The fixtures own no Luregate file, so the "exactly three files" rule is the onboarding contract for a clean repository. A project that already has an `AGENTS.md`, a config or a workflow would be reported as a failure of this benchmark, not of the CLI.

## Environment of the recorded run

No host names, user names, addresses or serials are recorded; the result file carries the same fields.

| Item | Value |
| --- | --- |
| CPU | 13th Gen Intel Core i7-13700H (14 cores, 20 logical CPUs), `powersave` governor |
| Memory | 16,448,073,728 bytes (about 16 GB) |
| Operating system | Linux x64, kernel `7.3.6-17-omarchy` (Arch-based distribution) |
| Work directory | `tmpfs` (RAM-backed `/tmp`), default `os.tmpdir()`; use `--work-dir` to measure on a disk-backed file system |
| Node.js / npm / git | v26.13.1 / 11.20.0 / 2.56.1 (the CLI requires Node >= 22; the README demonstrates 22 and 24) |
| Installed CLI | `@luregate/cli`, `@luregate/core`, `@luregate/decoy`, `@luregate/catalog` 0.1.0, 250 files and 2,289,371 bytes installed (including npm's hidden lockfile) |
| Packed tarballs | 416,682 bytes compressed across four packages |
| Host load | Uncontrolled desktop workload |
| External scanners on host `PATH` | None (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei` all absent) |

## Limits of these numbers

- **Fixture size.** Each project has 7–15 files and 2–5 KB of content. These results do not predict performance on larger projects.
- **No external scanner ran.** The controlled `PATH` excludes them on purpose so the measurement is deterministic and strictly offline; the "useful check" measured here is the built-in offline secrets control. A machine with `gitleaks` or `trivy` installed would also execute them inside `check`, which this benchmark does not cover.
- **Variability.** Use repeated samples to account for scheduling and background load.
- **Warm caches.** The OS page cache is not dropped between the installation and the first pass (that needs root), and the work directory is RAM-backed, so "first pass" is not a cold-disk measurement. npm's cache is empty and the install is offline, which is the only cache the benchmark can and does control.
- **Whole-process wall-clock.** Each sample includes process spawn, Node start-up, module loading and output rendering, which is what a user experiences but hides where the time goes.
- **One machine, one run, n=7.** The numbers are one sample of a reproducible method; the script and its tests are the durable artifact. Nothing here measures `luregate doctor`, the `config` commands, CI runners, Windows, or disk-backed installations.
- **Not every fixture file is scanned.** The secrets control only opens text extensions it knows (`.go`, `.ts`, `.json`, `.yml`, `.md`, `.toml`, `.env*`…), so `Dockerfile`, `.tf`, `.sql`, `go.mod` and `go.sum` are not counted in "files scanned".

## Reproducing after integration

From a clean checkout, with Node 22 or later and npm:

```bash
npm ci --ignore-scripts
node scripts/benchmark-onboarding.mjs --repeats 7 --out docs/onboarding-benchmark-results.json
node --test scripts/benchmark-onboarding.test.mjs
```

`npm ci` installs the two development dependencies (`typescript`, `@types/node`) needed to build; it is the only step that may touch the network, and it happens before the benchmark starts. The benchmark itself builds, packs, installs and measures offline, updates build outputs and the optional `--out` file, removes its temporary directory, and never modifies the fixtures, `package.json`, `package-lock.json` or `node_modules` (the test suite asserts this).

| Option | Default | Meaning |
| --- | --- | --- |
| `--repeats <n>` | `5` (`7` in the documented command) | Sweeps over the fixture list; sweep 1 is the first pass, later sweeps are subsequent passes. |
| `--timeout-ms <ms>` | `60000` | Per-project budget shared by the three commands and enforced as a hard kill timeout. |
| `--fixtures-dir <dir>` | `fixtures/` | Directory with an `expectations.json` listing the projects to measure (used by the failure tests with a leaking project). |
| `--only <id,id>` | all | Restrict the run to some fixture ids. |
| `--out <file>` | none | Write the full result, including every raw sample, as JSON. |
| `--work-dir <dir>` | `os.tmpdir()` | Parent for the temporary workspace; must be outside the checkout. |
| `--keep` | off | Keep the temporary workspace (tarballs, install, copies) for inspection and print its path. |
| `--skip-build` | off | Reuse the existing `dist/` instead of running `npm run build`. |

Exit codes: `0` every sample passed every verification under the bound, `1` at least one sample failed a verification or the bound, `2` usage error or aborted preparation. The benchmark test file is not part of `npm test` (the root manifest is unchanged on purpose); run it with the `node --test` command above.

## Tests

`scripts/benchmark-onboarding.test.mjs` covers both directions:

- **Success**: the parsers read real terminal output (passing and failing reports, dry-run and applied init), `summarizeSamples` computes median/min/max/mean, tree snapshots detect added/removed/modified files, the mount lookup resolves the right file system, and a full `runBenchmark` with two repeats installs the CLI offline outside the checkout, measures the five fixtures with the expected `supabase`/`generic` stacks and skipped scanners, leaves the fixtures, manifests and lockfile byte-identical, and removes its workspace.
- **Failure**: a project with a browser-exposed secret makes the installed CLI report `DELIVERY BLOCKED`, and the benchmark records `check:verdict-mismatch` and `check:exit-code` instead of a pass; a 1 ms budget kills the first command and records `timeout` with the remaining steps skipped; a work directory inside the checkout and unknown fixture ids are refused before anything runs; the command-line entry point exits 2 on usage errors and 1 on benchmark failures.
