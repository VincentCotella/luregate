# Gate field pilot · Private session sheet

Copy this [observer form](field-pilot.md) outside Git. Use a participant code only. Keep contact records separate. Exclude project identifiers, raw commands, reports, code, prompts and credentials. Use N/A with a reason for steps that were never reached.

## Permission and context

| Item | Record |
| --- | --- |
| Participant code, date, Gate revision | |
| First use, participation and maintainer permission confirmed? Stop unless all three are yes. | |
| Anonymized publication permitted? | |
| Follow-up permitted? Agreed closing date? | |
| Permitted writes, network use and cleanup plan | |
| Stack, OS, Node version, available scanners | |
| Solo or agent-assisted, tool and model | |

## First run

| Event | Time or observation |
| --- | --- |
| README opened | |
| First project report, elapsed time and verdict | |
| Controls that ran and their evidence types | |
| Skipped, incomplete, unconfigured or unexecuted controls | |
| Observer help before correct interpretation, time and type | |
| First fully correct interpretation, elapsed time or never reached | |
| Within five minutes without observer help? | |
| Completed or abandoned, stage, elapsed time and reason | |

| Elapsed | Action or attempt | Exit code | Error, retry, stall or assistance |
| --- | --- | --- | --- |
| | | | |

| Interpretation question | First answer | Correct? | Correction and time |
| --- | --- | --- | --- |
| Verdict | | | |
| What ran? | | | |
| What remains unverified? | | | |
| Next action | | | |

## Maintainer review

Copy one row per failing finding. Record any second pass separately. Mark no findings, incomplete or N/A if applicable.

| Pass | Rule and evidence type | New confirmed, known confirmed, false alarm, accepted risk or unresolved | Would block deployment? Yes, no or unsure |
| --- | --- | --- | --- |
| | | | |

## Fix comparison

Record task class, matched starting conditions, order, common tests and time limit. If comparison is unavailable, state why. Repeat for each workflow mode.

| Trial detail | With Gate | Without Gate |
| --- | --- | --- |
| Solo or agent, model, guidance | | |
| Commands count, retries, interventions | | |
| Owner read succeeds? | | |
| Other user and visitor denied? | | |
| Verification method and remaining limits | | |
| Elapsed time, verified or unfinished, reason | | |

## Cleanup and follow-up

- Final state and cleanup issues, including steps after abandonment
- Follow-up date or contact declined
- Reply date or no response by agreed closing date
- Ran again, active in CI, kept unused or removed, and reasons (keep free-text notes private; for optional aggregator export, use only closed codes — continued: `found-real-issue`, `clear-output`, `low-friction`, `fits-workflow`, `confidence-check`, `other`; discontinued: `too-noisy`, `limited-coverage`, `setup-friction`, `unclear-output`, `not-needed`, `other`; leave empty if unrecorded or not replied)
- Main friction points and suggested fixes
- Publication consent reconfirmed and identifying details removed, or internal only
