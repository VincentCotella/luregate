# Field Pilot Protocol (Milestone 1b)

**Milestone 1b · Test adoption before expanding scope** · [Roadmap](../ROADMAP.md#test-adoption-before-expanding-scope) · [README](../README.md) · [Blank session sheet](field-pilot-session.md) · [Invoice pgTAP walkthrough](invoice-evidence.md) · [Agent guide](agent-guide.md) · [Uninstall guide](../kits/vibe-coding/UNINSTALL.md)

This protocol defines how to observe the first five (or more) first-time developers running Gate on their own repositories. It is a preparation document only: no sessions have been conducted, no participant data is recorded here, and no pilot results are claimed.

## 1. Goal and Evidence Boundaries

Validate whether an independent developer or small team (starting with Next.js + Supabase, plus generic repositories) can install Gate from the README, interpret the first result accurately, verify fixes safely, and keep using it before Luregate expands integrations.

Keep three evidence streams strictly separate:

| Evidence stream | Source | What it measures | What it must not claim |
| --- | --- | --- | --- |
| **Field observations** | Consented sessions on developers' own repositories (`N >= 5`) | Uncoached time from opening `README.md` to first correctly interpreted result, friction/drop-offs, maintainer finding qualification, with/without Gate fix comparison, Day+7 retention | Never used to report a false-negative rate (real repositories lack complete ground truth for unknown defects) |
| **False negatives (missed findings)** | Separate labeled clean and seeded examples/fixtures | Missed findings per check under known ground truth | Never inferred from `0` findings on a participant's repository |
| **Aggregated publication (with consent)** | Redacted cohort summary after Day+7 follow-up closes | Anonymized counts, timings, reasons, and decision—always including failed attempts, abandons, and non-responses | Never includes unconsented details, raw session sheets, repository identifiers, or sensitive data |

## 2. Consent, Confidentiality, and Repository Hygiene

Before starting any session, obtain explicit written permission from the repository maintainer and record consent choices in a private copy of [field-pilot-session.md](field-pilot-session.md):

1. **Study participation**: Permission to observe and time Gate on the participant's repository.
2. **Aggregated publication**: Separate opt-in to include anonymized metrics (and any separately approved paraphrased quote) in the public Milestone 1b report.
3. **Day+7 follow-up**: Separate opt-in for one follow-up check-in at Day+7 (and at most one reminder at Day+10).

**Strict confidentiality rules:**
- **Never commit raw session sheets or sensitive data to Git.** Keep individual session files outside this repository. Never record repository names, URLs, file paths revealing private identifiers, source snippets, SQL schemas, tokens, or raw secret values.
- **Keep default runs offline.** Built-in `init`, `config validate`, and `check` (secrets + static SQL) do not require a hosted account or outbound network calls.
- **Isolate optional network checks.** If the participant opts into `apiAuth` HTTP checks or external scanners, inform them that network calls may occur, and run HTTP checks only against a local or staging URL with **synthetic test accounts** (`LUREGATE_STAGING_URL`, `LUREGATE_ALICE_TOKEN`, `LUREGATE_BOB_TOKEN`)—never production or real user credentials.

## 3. Current README and CLI Scope (`0.1.0`)

Observers must verify participant interpretation against what the CLI actually implements today:

| Check surface | Actual behavior in CLI `0.1.0` | Coverage label in reports |
| --- | --- | --- |
| **Secrets (default)** | Built-in offline scan runs by default on supported files. On a default Supabase setup without declared tables, `check` can exit `0` from secrets alone—**this does not verify access control**. | `Secret scan` (`secret-scan`: `ran` or `not-run`) |
| **Static SQL (RLS)** | Inspects migration SQL text for `SELECT` RLS rules on explicitly declared `privateTables` (`--table` + `--owner`). Does not cover `INSERT`/`UPDATE`/`DELETE`, Storage buckets, or `service_role` routes, and never queries a database. | `Static SQL analysis (RLS)` (`static-sql`: `ran`, `needs-configuration`, or `not-run`) |
| **HTTP status checks** | Optional `apiAuth` checks on configured `GET`/`HEAD` routes comparing status codes for owner, another user, and anonymous requests. Does not inspect response bodies or writes. | `HTTP status checks` (`http-status`: `ran`, `incomplete`, or `not-run`) |
| **Live database tests (pgTAP)** | `init --stack supabase --table <table> --owner <col> --apply` generates `supabase/tests/rls_<table>.sql`, **but `check` never executes pgTAP**. Live DB reads must be verified separately (see [invoice-evidence.md](invoice-evidence.md)). | `Live database tests (pgTAP)` (`live-database`: always `not-run` in `check`) |
| **External scanners** | Optional (`gitleaks`, `betterleaks`, `trivy`, `opengrep`, `semgrep`, `nuclei`). Missing optional tools appear as `skipped` and never count as passed. | `External scanner` (`external-scanner`: `ran`, `skipped`, `incomplete`) |

**Current CLI entry path (from [README.md](../README.md)):**
- Prerequisites: Node.js 22 or 24 (`>=22`), npm, Git.
- Checkout and build: `git clone https://github.com/VincentCotella/luregate.git`, `npm ci --ignore-scripts`, then `npm run demo` (which builds first) or `npm run build`.
- Target repository commands:
  - Preview: `node packages/cli/dist/bin.js init "$app"` (or `--stack supabase --table <table> --owner <column>`)
  - Apply: `node packages/cli/dist/bin.js init "$app" --apply`
  - Check: `node packages/cli/dist/bin.js check "$app"` (supports `--json`, `--markdown`, `--sarif`, `--staged`, and `*-out` flags; `check` runs `0.1.0` configs only, while `1.0` is for `config validate|explain|migrate` inspection)
  - Diagnostics: `node packages/cli/dist/bin.js doctor "$app"` and `node packages/cli/dist/bin.js config validate "$app"`
- Exit codes for `check`: `0` (`EXECUTED CHECKS PASSED`), `1` (`DELIVERY BLOCKED`), `2` (`INCOMPLETE CHECK`).

## 4. Observer Runbook

Use one fresh copy of [field-pilot-session.md](field-pilot-session.md) per participant, stored outside Git.

### Pre-session (untimed, 2–3 min)
1. Confirm written consent and safe branch/backup state (`git status` clean) so any changes can be reverted cleanly.
2. Do **not** explain Luregate, pre-build the CLI, or preview flags. Record only anonymized stack metadata (e.g., Next.js + Supabase, generic Node/Go/Python, whether a coding agent is used).

### Part A — Uncoached First Run (Timed from README)
1. Start the timer at **`T0`** when the participant opens [README.md](../README.md).
2. Let the participant work silently without coaching. Log every command, exit code, error, retry, and stall with elapsed timestamps.
3. **No-coaching rule**: Do not hint, explain flags, or intervene before `05:00` unless the participant explicitly asks for help or decides to stop.
   - If the observer gives any hint or command before `T1`, set `Assistance = hint` or `hands-on`. That run **cannot** count toward the uncoached `<= 5 min` target.
   - If the participant stops before a valid check completes, mark the session `abandoned` and jump to Section 5.
4. Once `check` finishes and the participant finishes reading the output, immediately run Part B before stopping **`T1`**.

### Part B — Verifiable Interpretation Grid

Ask the participant four short questions while looking at their first `check` output, and verify each answer directly against the terminal/JSON report (`overallStatus` and `Check coverage`):

| # | Observer question | Verified against actual report | Pass condition |
| --- | --- | --- | --- |
| 1 | What is the overall verdict? | Exit code (`0` / `1` / `2`) and status banner | Exact match |
| 2 | Which checks actually ran? | `Check coverage` entries marked `ran` | Names every executed check accurately |
| 3 | What was *not* verified by this run? | Entries marked `needs-configuration`, `skipped`, or `not-run` | Explicitly recognizes limits (e.g., secrets-only `0` != verified RLS; static SQL != live DB; `live-database` / pgTAP is `not-run`; HTTP checks = status codes only) |
| 4 | What is the next action? | Findings + coverage status | Matches required next step (fix & rerun, configure tables/routes, fix `exit 2`, or run separate DB/app check) |

- **Scoring**: Mark `First interpretation = correct` only if all applicable rows pass with **zero coverage overclaims**. Stop **`T1`** once the participant reaches the first correctly interpreted result (including retries/re-reading). If they never reach it (assisted or abandoned), mark `T1 = not-reached`.
- **Target (Roadmap)**: At least **4 of 5** participants reach `T1` in **`<= 5:00`** with `Assistance = none`.

### Part C — Maintainer Qualification of Findings

If the participant runs only secrets on the first pass and has a Supabase table or local/staging route they wish to test, they may optionally configure `--table`/`--owner` or `apiAuth` in an untimed second pass (logged separately from `T1`).

For every finding surfaced by Gate, ask the maintainer to classify:
- **Disposition**: `confirmed-unknown` (real, previously unknown), `confirmed-known` (real, already known), `false-alarm`, `intentional-accepted`, or `unresolved`.
- **Deployment gate**: `would-block`, `would-not-block`, or `unsure`.

Record only rule ID (e.g., `SEC-01`, `RLS-02`, `AUTH-02`), evidence kind, and qualification—never raw secrets or proprietary code.

### Part D — Fair Comparison: With vs. Without Gate (Including Agents)

When there is a real or representative fixable issue (or a matched pair of comparable issues), compare time to a **verified fix** with Gate vs. without Gate (the developer's normal workflow or direct tools), recording `solo` and `agent-assisted` workflows separately.

**Fairness rules:**
1. **Comparable scope**: Match issue class and complexity (or alternate order across paired issues: Gate-first vs. baseline-first). If no fair baseline exists in the session, mark the comparison `N/A (no matched baseline)` rather than inventing one.
2. **Same definition of done**: Stop the fix clock only after **both** checks below pass—an unverified edit never counts.
3. **Agent transparency**: For agent-assisted runs, record tool/model name, whether Gate guidance (`AGENTS.md`, `assistantPrompt`, `--json`) was used, retries, and human interventions.

**Mandatory dual verification after every access-control fix:**
- **Forbidden access denied**: Another authenticated user (Bob) and an anonymous visitor cannot access the protected resource (or an exposed secret is removed/rotated).
- **Legitimate access preserved**: The legitimate owner (Alice) can still access their own resource and existing tests/flows still pass (catches deny-all regressions such as `RLS-03` or `AUTH-03`).
- Record the verification method used (`static-sql` recheck via `check`, separate live PostgreSQL/pgTAP test, `http-status` probe on local/staging synthetic accounts, or app integration/manual test). Note explicitly whenever live DB execution was not run.

### Part E — Cleanup and Day+7 Follow-Up

1. **Immediate removal (optional)**: If the participant wants Luregate removed at the end of the session, run `node packages/cli/dist/bin.js hooks uninstall "$app" --all` (dry-run first, then `--apply`) and follow [UNINSTALL.md](../kits/vibe-coding/UNINSTALL.md). Record whether cleanup left the repository clean.
2. **Day+7 check-in**: Contact consented participants 7 calendar days after the session (send at most one reminder at Day+10; close as `no-response` at **Day+14**).
3. Record all Roadmap follow-up statuses (a user may both run Gate again and keep it in CI): `ran-again`, `kept-in-ci`, `removed`, `kept-unused`, or `no-response`, plus the primary reason.

## 5. Handling Abandons and Missing Responses

Never exclude an unsuccessful session, partial run, or unresponsive participant from the cohort denominator (`N >= 5`).

- **Abandon / early stop**: Set `Session outcome = abandoned`, record the exact stage reached (e.g., `build`, `init`, `check`, `interpretation`, `fix`), elapsed time at stop, primary reason, whether assistance was offered, and cleanup status. Mark unreached sections `N/A (abandoned at <stage>)`.
- **Skipped optional step**: If a repository has no findings, no Supabase migrations, no staging routes, or no matched comparison task, mark that section `N/A (<reason>)`—never leave blank cells unexplained.
- **Missing Day+7 response**: Log the Day+7 and Day+10 contact dates and close the record on Day+14 with `Day+7 status = no-response`. Count it explicitly in the final report.

## 6. Decision Criteria and Pilot Exit

Once at least five consented sessions (including any abandons) complete the Day+14 follow-up window, review the cohort results and publish an anonymized Milestone 1b summary with a documented decision:

| Criterion | Expand integrations (Milestone 2+) | Iterate and repeat pilot | Pause or refocus |
| --- | --- | --- | --- |
| **Uncoached 5-min onboarding** | `>= 4/5` reach `T1` in `<= 5:00` with `Assistance = none` | `2/5` or `3/5` reach target, with fixable README/CLI friction | `<= 1/5` reach target or repeated setup blockers |
| **Report interpretation** | `0` unresolved coverage overclaims on final check | Misinterpretations occur but trace to specific wording/UX fixes | Users persistently equate secrets-only or static SQL with live DB proof |
| **Finding signal & fix verification** | Confirmed issues are actionable (`would-block` / valid fixes); Gate matches or improves verified fix time without breaking legitimate access | High false-alarm or unresolved rate requiring rule/config fixes | Fixes frequently regress legitimate access or Gate adds net friction without value |
| **Day+7 follow-up** | Meaningful reuse (`ran-again` or `kept-in-ci`) with clear positive reasons | Mixed retention; removals point to specific fixable gaps | Broad removal or abandonment due to low perceived value |

**Required decision record (Milestone 1b exit):**
1. **Cohort totals**: `N` started, completed, assisted, abandoned, and Day+7 breakdown (`ran-again`, `kept-in-ci`, `removed`, `kept-unused`, `no-response`).
2. **Prioritized fix list**: Ranked issues observed across README, CLI, coverage reporting, and uninstall.
3. **Explicit decision**: `Expand integrations` vs. `Repeat pilot` (or `Pause/refocus`) with the concrete evidence supporting that choice.
4. **Separate false-negative note**: Link or defer missed-finding measurements explicitly to labeled fixtures—never mix them into field counts.
