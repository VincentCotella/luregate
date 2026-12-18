# Practical benchmark: repeat checks and staged-file hook latency

**Practical benchmarks, Milestone 1** · [Roadmap](../ROADMAP.md#practical-benchmarks) · [Onboarding benchmark](onboarding-benchmark.md) · [Hooks](hooks.md) · Raw samples: [`practical-benchmark-results.json`](practical-benchmark-results.json)

`scripts/benchmark-practical.mjs` measures the two items the [roadmap](../ROADMAP.md#practical-benchmarks) adds to the offline onboarding benchmark: **repeat checks** (the same `luregate check` run seven times in a row on one project copy) and **staged-file hook latency across repository sizes** (the native pre-commit hook on temporary Git repositories with 1,000, 10,000 or 50,000 tracked files and 1, 10 or 100 staged files, in a clean case and with a synthetic finding). It imports the onboarding benchmark's preparation and verification helpers, so the CLI is built, packed and installed offline into a temporary prefix outside the checkout exactly as for the [first-minute results](onboarding-benchmark.md), and that single installed CLI serves every measurement. Nothing touches the network, the real checkout's Git hooks, the fixtures or the manifests.

## Result of the recorded run

**All 42 repeat checks and all 126 hook cycles passed their verification.** Every clean run returned `ALL CHECKS PASSED` with exit code 0, every synthetic finding returned `DELIVERY BLOCKED` with exit code 1 and was blocked again at commit time, and no run was counted without its expected verdict.

Measured on 2026-12-16 from package sources at `85632a48adb0a73e242fe5ce5358810f1b7cfb00` (`main`, CLI and packages at `0.1.0`), 7 repeats, on the same machine as the onboarding benchmark (see [environment](#environment-of-the-recorded-run)). All times are milliseconds of wall-clock for the whole process. "First pass" is the first measured run of a command in its project or scenario; "subsequent" are the six later runs on the same prepared state.

### Repeat checks: `luregate check` on the same project copy

| Project | Basis | Expected | Files scanned | First pass | Subsequent: median (min–max, n=6) | All: median (min–max, n=7) |
| --- | --- | --- | --- | --- | --- | --- |
| `nextjs-supabase` | fixture | pass | 12 | 304.3 | 164.6 (158.7–216.5) | 165.6 (158.7–304.3) |
| `fastapi-postgres` | fixture | pass | 12 | 170.4 | 188.4 (161.5–249.8) | 186.3 (161.5–249.8) |
| `go-service` | fixture | pass | 7 | 256.1 | 164.5 (144.4–198.0) | 165.6 (144.4–256.1) |
| `infra-only` | fixture | pass | 15 | 159.1 | 180.0 (148.7–312.5) | 180.0 (148.7–312.5) |
| `mixed-workspace` | fixture | pass | 15 | 149.8 | 153.3 (149.7–173.5) | 152.7 (149.7–173.5) |
| `synthetic-finding` | `nextjs-supabase` plus one synthetic secret | fail | – | 135.9 | 142.9 (140.0–173.9) | 142.7 (135.9–173.9) |

The five fixtures kept the verdict, the scanned-file count and the skipped optional scanners of the first-minute results on every run. The synthetic project reported `SEC-02` in `benchmark-synthetic-finding.ts:1` on all seven runs; its report carries no "files scanned" count because the secrets control only prints one when it finds nothing.

### Hook latency: native pre-commit hook on temporary Git repositories

Each timing cell is *first pass / subsequent median*; the last column is the median of all seven runs. `check --staged` runs the hook's command directly on the staged index, `git commit` runs the installed hook for real, and `--no-verify` is Git's own cost for the same commit without the hook.

| Tracked files | Index | Staged | Case | `luregate check --staged` | `git commit` + hook | `git commit --no-verify` |
| --- | --- | --- | --- | --- | --- | --- |
| 1,000 | 81 KB | 1 | clean | 218.1 / 193.8 | 229.7 / 219.4 | 14.9 |
| 1,000 | 81 KB | 1 | finding | 194.4 / 159.8 | 184.6 / 168.1 | 13.0 |
| 1,000 | 81 KB | 10 | clean | 222.2 / 221.1 | 246.2 / 242.3 | 14.2 |
| 1,000 | 81 KB | 10 | finding | 439.0 / 273.7 | 415.7 / 295.6 | 8.8 |
| 1,000 | 81 KB | 100 | clean | 917.6 / 977.5 | 966.0 / 972.1 | 7.8 |
| 1,000 | 81 KB | 100 | finding | 1139.6 / 953.0 | 987.1 / 1041.8 | 7.7 |
| 10,000 | 784 KB | 1 | clean | 251.5 / 243.9 | 261.7 / 266.8 | 14.7 |
| 10,000 | 784 KB | 1 | finding | 216.5 / 330.5 | 257.2 / 355.9 | 19.5 |
| 10,000 | 784 KB | 10 | clean | 343.8 / 305.0 | 385.1 / 328.6 | 13.9 |
| 10,000 | 784 KB | 10 | finding | 300.2 / 306.0 | 356.3 / 323.8 | 14.1 |
| 10,000 | 784 KB | 100 | clean | 1210.1 / 1174.0 | 1242.5 / 1186.0 | 13.0 |
| 10,000 | 784 KB | 100 | finding | 1281.6 / 1031.9 | 1217.9 / 967.9 | 11.6 |
| 50,000 | 3,909 KB | 1 | clean | 173.6 / 171.4 | 243.3 / 215.1 | 24.3 |
| 50,000 | 3,909 KB | 1 | finding | 200.4 / 172.8 | 271.0 / 215.4 | 28.6 |
| 50,000 | 3,909 KB | 10 | clean | 280.5 / 254.8 | 345.5 / 305.7 | 27.6 |
| 50,000 | 3,909 KB | 10 | finding | 305.6 / 276.1 | 499.5 / 330.3 | 28.5 |
| 50,000 | 3,909 KB | 100 | clean | 919.0 / 916.7 | 1154.5 / 1023.4 | 21.2 |
| 50,000 | 3,909 KB | 100 | finding | 924.4 / 916.5 | 1088.3 / 945.3 | 26.0 |

**What the numbers say.**

- **Start-up is the floor.** With one staged file, the hook's command takes 161–326 ms per scenario median whatever the repository size: Node start-up, module loading, `git rev-parse`, `git diff --cached` and two `git cat-file` calls.
- **Each staged file adds about 8 ms.** A least-squares line over the 126 samples gives `luregate check --staged` ≈ 209 ms + 8.1 ms × staged files, and `git commit` with the hook ≈ 238 ms + 8.2 ms × staged files. The staged check reads every staged blob with two `git cat-file` processes (size, then content), so a 100-file commit costs about 0.9–1.2 seconds.
- **Repository size barely matters for the hook.** From 1,000 to 50,000 tracked files (index 81 KB to 3.9 MB) the one-file staged check moves within noise (205.5 ms at 1,000 files against 173.6 ms at 50,000 in the clean case). Only Git's own commit grows, from about 14 ms at 1,000 files to 24–29 ms at 50,000.
- **A finding costs the same as a pass.** The hook scans all staged blobs before reporting, and the synthetic secret sits in the last staged file; the finding scenarios take the same time as their clean twins and were blocked (exit code 1, `HEAD` unchanged, the staged files left in place) on all 63 runs.
- **First pass is not systematically slower.** Across the 18 hook scenarios the first pass ranges from 114 ms faster to 250 ms slower than the subsequent median, which is run-to-run noise on a loaded desktop. In the repeat checks, the first project of the section (`nextjs-supabase`) and `go-service` start 90–140 ms above their later median; the others are within noise. These are not cold-disk numbers; see the cache state below.

## What the benchmark does

### Preparation (shared with the onboarding benchmark, excluded from all timings)

The script imports `buildRepo`, `packPackages`, `installCli` and `controlledEnvironment` from [`benchmark-onboarding.mjs`](../scripts/benchmark-onboarding.mjs): `npm run build` in the checkout, `npm pack --offline --ignore-scripts` of the four local packages, then `npm install --offline` from a fresh empty npm cache into `<work>/install`. For the recorded run the build took 332 ms, packaging 1,415 ms and installation 1,211 ms. `--skip-build` reuses the existing `dist/`.

### Repeat checks (per project)

1. Copy the fixture to `<work>/repeat-checks/<fixture-id>/` (untimed) and run `luregate init --apply` (untimed, reported as `initApplyMs`), verified like the onboarding benchmark: exit code 0, `APPLIED`, exactly `.github/workflows/luregate.yml`, `AGENTS.md` and `luregate.config.json` created, no existing file changed.
2. For the synthetic project (`synthetic-finding`), copy the first selected fixture instead, run the same `init --apply`, then add `benchmark-synthetic-finding.ts` containing a fake value shaped like a Supabase secret key (`sb_secret_luregate_benchmark_synthetic_0001`). The built-in control reports it as `SEC-02`.
3. Run `luregate check` seven times in a row in the same copy, each as a new process, and verify every run (table below) before counting it. `files` and `bytes` describe the copy after `init` and the synthetic file.

### Hook latency (per scenario: repository size × staged files × case)

Setup, all untimed and reported per scenario:

1. `git init -b main` in `<work>/hook-repos/<scenario>/`, write N TypeScript files spread over 100 directories (`src/f<i mod 100>/m<i>.ts`, one `export const` line each), `git add -A`, one commit. Repository size means tracked files in the index; the history is one commit because the staged check never walks history.
2. `luregate hooks install --native --apply`, verified: exit code 0, `APPLIED`, exactly one change, `luregate hooks status --json` reports the native hook as `managed`, and `.git/hooks/pre-commit` exists, is executable and contains both Luregate markers and `luregate check --staged`. The hook is only ever installed in these temporary repositories.
3. Modify the first M tracked files and `git add -u`. In the clean case every staged file gets a benign line; in the finding case the last staged file gets the synthetic secret. `git diff --cached --name-only` must list exactly M files.

Then, seven times per scenario:

1. Confirm the index still holds exactly M staged files.
2. Run `luregate check --staged` directly and verify it (`stagedCheckMs`).
3. Run `git -c gc.auto=0 commit -m <message>` so Git executes the installed hook, and verify the hook's own verdict line in the output, the exit code (0 clean, 1 finding) and `HEAD` (moved for a clean commit, unchanged when blocked) (`commitWithHookMs`). After a clean commit, `git reset --soft <base>` puts `HEAD` back with the same files staged.
4. Run `git -c gc.auto=0 commit --no-verify -m <message>` for Git's cost alone, then reset the same way (`commitWithoutHookMs`). `commitOverheadMs` is the per-sample difference `commitWithHookMs − commitWithoutHookMs`.

`gc.auto=0` keeps Git from starting a background `gc --auto` in the middle of a measurement. The reset cycle is the only index or `HEAD` change between passes and is never timed.

### Controlled environment

Repeat checks use the onboarding benchmark's environment: `PATH` holds only `<install>/node_modules/.bin` and the Node binary directory, `HOME` is an empty temporary directory, `NO_COLOR=1`, `LANG=C.UTF-8`. The hook scenarios add the directory of the `git` binary found on the host `PATH` (`/usr/bin` on the recorded machine, so every tool in it is visible, although `check --staged` never runs external scanners), plus `GIT_CONFIG_NOSYSTEM=1` and an author and committer identity at `example.invalid`, so Git reads no user or system configuration and no signature or `core.hooksPath` setting can interfere. The result file records both variable lists.

### Cache state

The benchmark controls one cache and describes the others rather than pretending to purge them; the result file carries the same text under `config.caches`.

| Cache | State during the recorded run |
| --- | --- |
| npm cache | Fresh empty directory with `--offline`; any registry need aborts the install. |
| OS page cache | **Not dropped** between preparation and measurements (that needs root), and the work directory is RAM-backed `tmpfs`. A first pass follows the writes of its own setup (`init --apply`, file creation, `git add`), so it is warmer, not colder, than a cold disk would be. |
| Node compile cache | Not enabled by the CLI, and `NODE_COMPILE_CACHE` is not passed, so every run compiles the CLI in-process again. |
| Git index | Written by `git add` before the first pass of each scenario and left in place; only the untimed commit and reset cycle touches it between passes. |
| Installed CLI | Packed and installed once per run; every project and scenario reuses it, so only the first project of the repeat section runs against a just-written `node_modules`. |

## What counts as a pass

The benchmark exits 0 only when every sample satisfies all of the following; any violation is recorded with the section, project or scenario, repeat, step and reason, and the exit code becomes 1. A run that fails its verification is still stored as a sample with its measured time, but it fails the benchmark instead of counting as a successful measurement.

| Section / step | Verified |
| --- | --- |
| repeat checks, `luregate init --apply` | Exit code 0, `APPLIED`, announced and observed file counts agree, exactly the three onboarding files added, no existing file changed or removed. |
| repeat checks, `luregate check` (fixture) | Exit code 0, verdict `EXECUTED CHECKS PASSED` (`ALL CHECKS PASSED` in the recorded run), at least one executed check, `SEC-OK` with more than zero files scanned, no failing finding, only `EXT-<TOOL>-MISSING` findings skipped. |
| repeat checks, `luregate check` (synthetic) | Exit code 1, verdict `DELIVERY BLOCKED`, exactly one finding located at `SEC-02@benchmark-synthetic-finding.ts:1`, one failed and zero passed checks. |
| hook latency, setup | `hooks install --apply` exit code 0, `APPLIED`, one change, native hook `managed`, executable hook file with both markers and the staged command; `git diff --cached` lists exactly the staged file count. |
| hook latency, `luregate check --staged` | Clean: exit code 0, verdict `pass`, `SEC-OK`, "Scanned N staged file(s)" and "Git index entries inspected: N" both equal to the staged count, no failing finding. Finding: exit code 1, verdict `fail`, exactly one finding at `SEC-02@src/f<…>/m<M-1>.ts:1`, one failed and zero passed checks. |
| hook latency, `git commit` + hook | The output carries a LUREGATE verdict line equal to the expected verdict (a missing line means the hook did not run), exit code 0 (clean) or 1 (finding), `HEAD` moved after a clean commit and unchanged after a blocked one. |
| hook latency, `git commit --no-verify` | Exit code 0 and `HEAD` moved. |
| hook latency, reset | `HEAD` back at the base commit and the same number of staged files before the next pass. |
| every command | Not killed by the `--timeout-ms` bound (60,000 ms by default). |

## Environment of the recorded run

No host names, user names, addresses or serials are recorded; the result file carries the same fields.

| Item | Value |
| --- | --- |
| CPU | 13th Gen Intel Core i7-13700H (14 cores, 20 logical CPUs) |
| Memory | 16,448,073,728 bytes (about 16 GB) |
| Operating system | Linux x64, kernel `7.3.6-17-omarchy` (Arch-based distribution) |
| Work directory | `tmpfs` (RAM-backed `/tmp`); the 50,000-file repositories need about 400 MB there, use `--work-dir` for a disk-backed file system |
| Node.js / npm / git | v26.13.1 / 11.20.0 / 2.56.1 |
| Installed CLI | `@luregate/cli`, `@luregate/core`, `@luregate/decoy`, `@luregate/catalog` 0.1.0, 250 files and 2,289,371 bytes; 416,677 bytes of local tarballs |
| Host load | Uncontrolled desktop workload |
| External scanners on host `PATH` | None |

## Limits of these numbers

- **Synthetic repositories.** The temporary repositories hold one-line TypeScript files in 100 directories and a single commit. Real projects have deeper trees, binary files, renames and deletions, and the staged check skips some of them; only the number of staged blobs drove the cost here.
- **One staged-check implementation.** The 8 ms per staged file comes from two `git cat-file` processes per blob; a batched read would change the slope. The benchmark pins the method, not the implementation.
- **Native hook only.** The `pre-commit`, Husky and Lefthook wrappers add their own start-up and are not measured.
- **Whole-process wall-clock.** Each sample includes process spawn, Node start-up, module loading and output rendering, which is what a user experiences but hides where the time goes.
- **Warm caches.** The OS page cache is never dropped, so these are best-case I/O numbers; a cold disk would mainly slow the first pass after a reboot.
- **Noise.** One desktop machine, one run, n=7, with background load: first passes land both above and below later medians, and the 10,000-file scenarios are not consistently slower or faster than the 1,000-file ones. Read the medians across sizes, not single cells.
- **Not covered.** The repeat checks do not re-run `init`, the hook scenarios carry no Luregate configuration (`luregate.config.json` is absent, so the staged check uses its defaults), and nothing measures Windows, `core.fsmonitor`, partial staging (`git add -p`) or large blobs.

## Reproducing

From a clean checkout, with Node 22 or later, npm and Git 2.28 or later:

```bash
npm ci --ignore-scripts
node scripts/benchmark-practical.mjs --repeats 7 --out docs/practical-benchmark-results.json
node --test scripts/benchmark-practical.test.mjs scripts/benchmark-onboarding.test.mjs
```

`npm ci` is the only step that may touch the network and happens before the benchmark starts. The benchmark builds, packs, installs and measures offline, removes its temporary directory, installs hooks only inside that directory, and never modifies the fixtures, `package.json`, `package-lock.json` or `node_modules` (the test suite asserts the first three). A full run with the default sizes takes four to five minutes and about 400 MB of temporary space; smaller machines can pass `--tracked 1000 --staged 1,10`.

| Option | Default | Meaning |
| --- | --- | --- |
| `--repeats <n>` | `5` (`7` in the documented command) | Runs per project and per scenario; run 1 is the first pass, later runs are subsequent passes. |
| `--timeout-ms <ms>` | `60000` | Hard kill bound per command; a killed command fails its sample instead of being timed. |
| `--fixtures-dir <dir>` | `fixtures/` | Directory with an `expectations.json` listing the projects to re-check (used by the failure tests). |
| `--only <id,id>` | all | Restrict the repeat checks to some fixture ids; the synthetic project copies the first selected one. |
| `--tracked <n,n>` | `1000,10000,50000` | Tracked files of the temporary repositories (positive integers, no repeats). |
| `--staged <n,n>` | `1,10,100` | Staged files per scenario; every value must not exceed the smallest `--tracked` value. |
| `--out <file>` | none | Write the full result, including every raw sample, as JSON. |
| `--work-dir <dir>` | `os.tmpdir()` | Parent for the temporary workspace; must be outside the checkout. |
| `--keep` | off | Keep the temporary workspace (tarballs, install, copies, repositories) for inspection and print its path. |
| `--skip-build` | off | Reuse the existing `dist/` instead of running `npm run build`. |

Exit codes: `0` every sample passed every verification, `1` at least one sample failed a verification or was killed, `2` usage error, missing Git binary or aborted preparation. Neither benchmark test file is part of `npm test` (the root manifest is unchanged on purpose); run them with the `node --test` command above.

## Tests

`scripts/benchmark-practical.test.mjs` covers both directions:

- **Parsers and helpers**: `parseCountList` and `parseArgs` defaults and rejections, `formatCount`, `findOnPath`, `summarizeMetric`, the staged-report parser on clean and seeded terminal output (scanned count, index entries, finding location), `parseFindingLocations` on colored output, paths with spaces and lines without a location, and `parseHooksInstallOutput`.
- **Success**: a full `runBenchmark` with two repeats installs the CLI offline outside the checkout, re-checks `go-service` and its synthetic twin (pass and fail verdicts, `SEC-02` at the expected location), measures four hook scenarios where every clean commit passes through the installed hook and every synthetic finding is blocked with `HEAD` unchanged, reports first-pass and subsequent summaries, leaves the fixtures, manifests and lockfile byte-identical, leaks no absolute path, removes its workspace and renders a `PASS` report.
- **Failure**: a leaking fixture makes the repeat checks record `check:verdict-mismatch`, `check:exit-code` and, for its synthetic twin, `check:finding-mismatch` instead of a pass; a 1 ms bound kills `init --apply` and `hooks install`, records `timeout` for both and skips the unprepared scenarios; a work directory inside the checkout, staged counts above the tracked count and unknown fixture ids are refused before anything runs; the command-line entry point exits 2 on usage errors and 1 on benchmark failures.
