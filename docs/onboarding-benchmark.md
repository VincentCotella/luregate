# Onboarding benchmark: the first minute with an installed CLI

**Milestone 1 exit test** · [Roadmap](../ROADMAP.md#1--make-adoption-measurable) · [First minute in a repository](architecture.md#first-minute-in-a-repository) · [Fixtures](../fixtures/README.md) · Raw samples: [`onboarding-benchmark-results.json`](onboarding-benchmark-results.json)

`scripts/benchmark-onboarding.mjs` measures the [roadmap](../ROADMAP.md) exit test for milestone 1: *an installed CLI completes a useful offline check in under 60 seconds on reference repositories*. It installs the CLI from local packages into a temporary prefix outside the checkout, without publication or network, then times `luregate init`, `luregate init --apply` and `luregate check` on fresh copies of the five fixture repositories, verifying at every step that the verdict is real and that a check actually executed.

## Result of the recorded run

**Pass.** Every project completed the three steps in **0.43–0.87 s** wall-clock across all 35 samples, under 1.5 % of the 60 s bound. The median project needs about **0.5–0.6 s** for the whole first minute.

Measured on 2026-12-16 from package sources at `679b8ec6fa365b9cb2aa30913aaeb499f04baf12` (`main`, CLI and packages at `0.1.0`), 7 repeats per fixture. All times are milliseconds of wall-clock for the whole process.

| Fixture | Files | Bytes | `init` stack | Files scanned by `check` | First pass: `init` / `--apply` / `check` / total | Subsequent total: median (min–max, n=6) | All samples: median (min–max, n=7) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `nextjs-supabase` | 9 | 3,077 | `supabase` | 11 | 179 / 209 / 225 / **614** | 523 (431–735) | 529 (431–735) |
| `fastapi-postgres` | 10 | 2,517 | `generic` | 10 | 119 / 191 / 160 / **470** | 557 (477–869) | 512 (470–869) |
| `go-service` | 7 | 2,068 | `generic` | 7 | 171 / 164 / 156 / **491** | 670 (484–843) | 519 (484–843) |
| `infra-only` | 12 | 3,453 | `generic` | 12 | 162 / 183 / 177 / **522** | 601 (487–799) | 570 (487–799) |
| `mixed-workspace` | 15 | 4,807 | `generic` | 13 | 161 / 182 / 180 / **524** | 534 (508–821) | 528 (508–821) |

Per command, the median over all seven samples stays between 167 ms and 192 ms whatever the fixture; individual command samples range from 119 ms to 309 ms. The `check` verdict was `ALL CHECKS PASSED` with exit code 0 for every sample: one executed control (`SEC-OK`, built-in offline secrets scan) and, for the four `generic` projects, two optional scanners reported as `EXT-GITLEAKS-MISSING` and `EXT-TRIVY-MISSING` (skipped, not counted as passed). The `supabase` stack configures no scanner, so nothing was skipped there.

**First pass versus subsequent passes.** The first pass is the first execution of the freshly installed CLI on each fixture (sweep 1 after `npm install`); later sweeps reuse nothing from the project side because every sample runs on a new copy. Luregate keeps no cache between commands (each command is a new Node process, with no compile cache or on-disk cache), so the only thing a first pass can pay extra for is operating-system page cache warm-up. On this machine that difference is not visible: the first pass was slower than the later median only for `nextjs-supabase`, about equal for `mixed-workspace`, and faster for `fastapi-postgres`, `go-service` and `infra-only`, because background activity moved later samples by up to about +310 ms above their median. Treat the per-fixture medians as the signal and the min–max spread as the noise floor of this host.

## What the benchmark does

### Preparation (reported separately, never part of the first-minute timings)

1. **Build**: `npm run build` (`tsc -b`) in the checkout. This only refreshes git-ignored `dist/` output and TypeScript build info; it does not touch `node_modules`, manifests or fixtures. `--skip-build` reuses the existing `dist/`.
2. **Pack**: one `npm pack --offline --ignore-scripts` of `./packages/decoy`, `./packages/core`, `./packages/catalog` and `./packages/cli` into `<work>/packs`. The literal `./` prefix matters: npm would otherwise read `packages/<name>` as a hosted Git shorthand and try a remote lookup, which `--offline` does not prevent.
3. **Install**: `npm install --offline --no-audit --no-fund --ignore-scripts --no-package-lock --no-save --cache <work>/npm-cache <tarballs>` inside `<work>/install`, a fresh directory holding only a private `package.json`. The npm cache is created empty for this run, so any registry need would abort the install instead of being served from a warm cache. The four tarballs satisfy each other's exact `0.1.0` dependencies from the command line; nothing is published or fetched. The result is a real `node_modules` tree outside the checkout with `node_modules/.bin/luregate` pointing at `@luregate/cli/dist/bin.js`.

The recorded run spent 665 ms building, 1,868 ms packing and 834 ms installing. These numbers depend on npm startup and are reported for transparency only.

### Measured flow (per fixture, per repetition)

1. Copy the fixture to `<work>/runs/repeat-<n>/<fixture-id>/` (untimed preparation, 0.4–2 ms on tmpfs) and snapshot every file with SHA-256.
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
| `luregate check` | Exit code 0, verdict `ALL CHECKS PASSED`, at least one check with a `pass` or `fail` result, at least one `SEC-*` finding (the built-in secrets control actually ran), `SEC-OK` with `Scanned N file(s)` and N > 0 (the control really scanned the project), and every skipped finding is an `EXT-<TOOL>-MISSING` optional scanner rather than anything else. |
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
| Installed CLI | `@luregate/cli`, `@luregate/core`, `@luregate/decoy`, `@luregate/catalog` 0.1.0, 226 files and 2,023,474 bytes installed (including npm's hidden lockfile) |
| Packed tarballs | 371,882 bytes compressed, 2,021,962 bytes and 225 files unpacked (`core` 177,242 B / 102 files, `decoy` 99,254 B / 65, `catalog` 56,792 B / 25, `cli` 38,594 B / 33) |
| Host load | Desktop session and unrelated processes active; 1-minute load average 2.6–3.1 on 20 logical CPUs during the run, about 91 % idle |
| External scanners on host `PATH` | None (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei` all absent) |

## Limits of these numbers

- **The fixtures are tiny.** Seven to fifteen files, 2–5 KB each. The measured time is dominated by Node process start-up and loading the CLI's own modules (119–309 ms per command in this run, medians of 167–192 ms), not by detection or scanning. Detection cost scales with the number of workspace roots; the secrets scan reads every inspectable text file up to 512 KiB, so larger repositories will spend more time in `check` while `init` stays close to the numbers above.
- **No external scanner ran.** The controlled `PATH` excludes them on purpose so the measurement is deterministic and strictly offline; the "useful check" measured here is the built-in offline secrets control. A machine with `gitleaks` or `trivy` installed would also execute them inside `check`, which this benchmark does not cover.
- **Noise floor.** Background desktop activity produced min–max spreads of up to about 2× within a fixture. The first-pass effect is below that noise on this host, and a quiet machine may show a different pattern. Compare medians, not single samples; raise `--repeats` for tighter statistics.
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

`npm ci` installs the two development dependencies (`typescript`, `@types/node`) needed to build; it is the only step that may touch the network, and it happens before the benchmark starts. The benchmark itself builds, packs, installs and measures offline, writes nothing inside the checkout except the optional `--out` file, removes its temporary directory, and never modifies the fixtures, `package.json`, `package-lock.json` or `node_modules` (the test suite asserts this).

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
