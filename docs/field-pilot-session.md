# Field Pilot Session Sheet (Blank Template)

**Protocol:** [Field Pilot Protocol](field-pilot.md) · **Milestone 1b** · **Status:** Blank template (do not commit filled sheets to Git)

> **Privacy warning:** Save filled copies **outside** this repository. Never record repository names, URLs, private file paths, code snippets, SQL schemas, tokens, or raw secret values. Use anonymized IDs (`P01`, `P02`, …).

---

## 1. Session Metadata and Consent

- **Participant ID:** `P__`
- **Session date (YYYY-MM-DD):** `____-__-__`
- **Observer:** `__________`
- **Luregate commit / CLI version tested:** `__________` (config schema `0.1.0`)
- **Participant profile (anonymized):**
  - Role / team size: `[ ] Solo  [ ] Small team (2–10)  [ ] Other: ____`
  - Primary stack: `[ ] Next.js + Supabase  [ ] Other web/API  [ ] Infra/mixed  [ ] Other: ____`
  - Has Supabase migrations? `[ ] Yes  [ ] No`
  - Uses coding assistant in this session? `[ ] No (solo)  [ ] Yes (tool/model: __________ )`
  - OS / Node.js version: `__________`
  - Optional scanners already on `PATH` (if known from `doctor`): `__________`
- **Explicit written consent:**
  - Observe and time on participant's repository: `[ ] Yes  [ ] No (do not proceed)`
  - Include anonymized metrics in public Milestone 1b report: `[ ] Yes  [ ] No`
  - Allow Day+7 follow-up contact (max 1 reminder at Day+10): `[ ] Yes  [ ] No`
- **Session outcome:** `[ ] Completed  [ ] Completed (assisted)  [ ] Abandoned`
  - If `Abandoned`: stop stage `________`, elapsed time `mm:ss`, primary reason `________________`, mark unreached sections below `N/A (abandoned at <stage>)`.

---

## 2. Part A — Uncoached First Run (Timed from Opening README)

- **`T0` (opened `README.md`):** `HH:MM:SS`
- **First `check` completed:** `HH:MM:SS` (elapsed: `mm:ss` / `N/A`)
- **`T1` (first correctly interpreted result via Part B):** `HH:MM:SS` (elapsed: `mm:ss` / `not-reached`)
- **Assistance before `T1`:** `[ ] none  [ ] hint  [ ] hands-on`
  - If `hint` or `hands-on`, timestamp `mm:ss` and what triggered it: `________________`
- **Counts toward uncoached `<= 5:00` target?** `[ ] Yes (T1 <= 05:00 and Assistance = none)  [ ] No`
- **First `check` report facts (copied from output, redacted):**
  - Exit code / verdict: `[ ] 0 pass  [ ] 1 fail  [ ] 2 incomplete  [ ] N/A (not reached)`
  - `Secret scan`: `[ ] ran  [ ] not-run`
  - `Static SQL analysis (RLS)`: `[ ] ran  [ ] needs-configuration  [ ] not-run`
  - `HTTP status checks`: `[ ] ran  [ ] incomplete  [ ] not-run`
  - `Live database tests (pgTAP)`: `[ ] not-run` (expected in `check`)
  - External scanners reported (`ran` / `skipped` / `incomplete`): `__________`

### Command, Error, and Friction Log

| Elapsed (`mm:ss`) | Stage (`setup`/`init`/`check`/`config`/`fix`/`uninstall`) | Command or action (redacted) | Exit code | Error / retry / misconception | Observer note |
| --- | --- | --- | --- | --- | --- |
| `00:00` | `setup` | Opened `README.md` | — | — | Timer started (`T0`) |
| `__:__` | | | | | |
| `__:__` | | | | | |

---

## 3. Part B — Verifiable Interpretation Grid

Mark `N/A (abandoned at <stage>)` if no `check` output was reached.

| # | Check item | Participant's answer (brief) | Matches actual report? | Overclaim or gap? |
| --- | --- | --- | --- | --- |
| 1 | Overall verdict (`0` / `1` / `2`) | | `[ ] Yes  [ ] No` | |
| 2 | Checks that actually ran | | `[ ] Yes  [ ] No` | |
| 3 | Checks `needs-configuration`, `skipped`, or `not-run` (secrets-only != RLS; static SQL != live DB; pgTAP `not-run`; HTTP = status codes only) | | `[ ] Yes  [ ] No` | |
| 4 | Concrete next action | | `[ ] Yes  [ ] No` | |

- **First-pass interpretation verdict:** `[ ] Correct (all applicable = Yes, zero overclaims)  [ ] Misinterpreted  [ ] N/A`
- **If misinterpreted, what caused it?** (e.g., assumed secrets-only `exit 0` verified RLS, assumed `check` ran pgTAP, misread `skipped` or `exit 2`): `________________`

---

## 4. Part C — Maintainer Qualification of Findings

- **Scope note:** `[ ] Findings present  [ ] 0 findings reported (field observation only—not a false-negative measure)  [ ] N/A (reason: ____ )`
- **Optional second pass configured after `T1`?** `[ ] None  [ ] Static SQL (--table/--owner)  [ ] HTTP (apiAuth, synthetic staging accounts)  [ ] External scanner`

| Finding # | Rule ID (e.g., `SEC-01`, `RLS-02`, `AUTH-02`) | Evidence kind (`secret-scan` / `static-sql` / `http-status` / `external-scanner`) | Maintainer disposition (`confirmed-unknown` / `confirmed-known` / `false-alarm` / `intentional-accepted` / `unresolved`) | Would block deploy? (`would-block` / `would-not-block` / `unsure`) | Brief redacted note |
| --- | --- | --- | --- | --- | --- |
| 1 | | | | | |
| 2 | | | | | |

**Maintainer totals:** `confirmed-unknown: __` · `confirmed-known: __` · `false-alarm: __` · `intentional-accepted: __` · `unresolved: __`

---

## 5. Part D — Fair Fix Comparison (With vs. Without Gate, Including Agent)

- **Comparison applicable?** `[ ] Yes  [ ] N/A (reason: no findings / abandoned / no matched baseline)`
- **Workflow mode:** `[ ] Solo developer  [ ] Agent-assisted (agent/model: __________ )  [ ] Both`
- **Fairness design:** `[ ] Matched paired issues (order: Gate-first / Baseline-first)  [ ] Single Gate fix only (no baseline timing)`

| Trial | Condition (`with-gate` / `without-gate`) | Mode (`solo` / `agent`) | Issue class (redacted) | Gate guidance used? (`AGENTS.md` / `assistantPrompt` / `--json` / `none`) | Commands / retries / human interventions | Time to verified fix (`mm:ss` or `unverified`) | Forbidden access blocked? | Legitimate access preserved? | Verification method used |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | | | | | | | `[ ] Yes [ ] No [ ] N/A` | `[ ] Yes [ ] No [ ] N/A` | |
| 2 | | | | | | | `[ ] Yes [ ] No [ ] N/A` | `[ ] Yes [ ] No [ ] N/A` | |

- **Verification method legend:** `static-sql (luregate check)` · `live-db (pgTAP/psql)` · `http-status (synthetic local/staging)` · `app-test / manual` · `secret-removed/rotated`.
- **Live DB caveat (if RLS fix):** Was a live database test executed? `[ ] Yes  [ ] No (static SQL only—live-database remained not-run)  [ ] N/A`
- **Deny-all or regression observed during fix?** `[ ] No  [ ] Yes (describe briefly): ________________`

---

## 6. Cleanup and Day+7 Follow-Up

### End-of-session state
- **Left installed after session?** `[ ] Local only  [ ] Local + CI workflow  [ ] Removed immediately  [ ] Nothing written (stopped before --apply)`
- **If removed (`hooks uninstall --all` / `UNINSTALL.md`), was removal clean (`git diff` / `git status`)?** `[ ] Yes  [ ] No (issue: ____ )  [ ] N/A`

### Day+7 Follow-Up (Closed at Day+14 if No Response)
- **Follow-up consent granted?** `[ ] Yes  [ ] No (mark N/A — declined follow-up)`
- **Contact dates:** Day+7 sent: `____-__-__` · Day+10 reminder (if needed): `____-__-__` · Response received: `____-__-__` (or closed `no-response` on Day+14: `____-__-__`)
- **Roadmap indicators (check all that apply, or `no-response`):**
  - `[ ] ran-again` (ran Gate locally again)
  - `[ ] kept-in-ci` (kept Gate workflow active in CI)
  - `[ ] kept-unused` (still installed, not run again)
  - `[ ] removed` (uninstalled Gate; clean removal? `[ ] Yes  [ ] No`)
  - `[ ] no-response` (no reply by Day+14)
  - `[ ] N/A` (participant declined Day+7 contact)
- **Stated reason (paraphrased, anonymized):** `________________`

---

## 7. Observer Summary (Anonymized)

- **Top 1–3 friction points observed:**
  1. `________________`
  2. `________________`
  3. `________________`
- **Ready for anonymized cohort aggregation?** `[ ] Yes (consent verified, zero sensitive data; applies to completed, assisted, abandoned, and no-response sessions)  [ ] Internal only (no publication consent)`
