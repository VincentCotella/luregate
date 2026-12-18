# Gate field pilot

Can a first-time user explain what Gate checked on their own project within five minutes of opening the README? The [milestone 1b target](../ROADMAP.md#test-adoption-before-expanding-scope) is **at least four of the first five participants without observer help**. Start with independent developers and small teams using Next.js and Supabase. This is an observer guide. No results have been collected here.

## Before opening the README

1. Confirm first-time use and permission from the participant and repository maintainer. Record separate choices for participation, anonymized publication and follow-up. Stop if participation or repository permission is missing.
2. Keep a private copy of the [blank session sheet](field-pilot-session.md) outside Git. Use a participant code. Keep contact details separate. Omit repository names, URLs, paths, raw commands, reports, source, prompts, tokens and identifying details.
3. Agree on a safe working copy and permitted changes. Establish network permissions before running checks. Generic initialization can enable optional scanners that may use the network. Restrict HTTP checks to authorized local or staging routes with synthetic accounts. Stop if a step exceeds permission.
4. Record the stack, tools and whether the participant uses a coding agent. Leave setup to the participant. Do not preinstall Gate, explain the reports or show this guide.

## Time the first interpretation

Start the clock when the participant opens the [README](../README.md). Include download, installation, build, setup, errors, retries and reading time. Ask them to check their own repository. A demo, preview or configuration validation alone does not count.

Log elapsed times and redacted actions. Let the participant work independently. If they ask for assistance, record the time and type before helping. Mark assisted attempts even if they later finish quickly. Keep the clock running past five minutes if they want to continue.

After a project check, ask these neutral questions. Score each answer using the actual output.

| Question | What counts as correct |
| --- | --- |
| What was the result? | Matches the Gate verdict. Distinguishes a failed check from an incomplete run or an export error. |
| What ran? | Identifies the executed controls in Check coverage. |
| What remains unverified? | Recognizes skipped, incomplete, unconfigured and unexecuted checks and the limits of each method. |
| What would you do next? | Proposes an action supported by the result, such as correcting configuration, fixing and rechecking a finding, or verifying actual reads. |

Record the first answer and any later correction separately. Stop at the first correct interpretation of all four points with no overclaim. A correctly explained finding can count. A command error without a project report cannot. If the participant stops first, record the stage, elapsed time and reason. Keep the attempt in the denominator. Mark unreached steps N/A and still offer cleanup.

## Observer reference for Gate 0.1.0

- A default Supabase setup can pass on the secret scan alone. A skipped tool never counts as a pass. A missing required check can make the run incomplete.
- Static SQL analysis covers read policies in migrations for declared tables. Generating pgTAP files does not execute them. See the [invoice walkthrough](invoice-evidence.md) for a separate database run.
- HTTP checks compare status codes for the owner, another user and a visitor. They do not inspect response bodies or test writes.
- On a fresh setup, preview and apply with the same `--table` and `--owner` values. If a configuration already exists, `init` preserves it. For an optional second pass, have the maintainer review `migrationsDir` and add a confirmed table and `ownerColumn` to `privateTables` in the existing configuration. Validate and rerun `check`. See the [configuration guide](configuration.md) and [agent guide](agent-guide.md).

## Review findings and verified fixes

Ask the maintainer to classify each failing finding and say whether it would block deployment. Keep unresolved results separate. Record setup problems separately from false alarms. An absence of findings on a real repository cannot establish how many issues Gate missed. Measure those on [labeled examples](accuracy.md).

Where possible, use a pair of comparable tasks with independent starting states. Keep task complexity, available tools, verification tests and time limit comparable. Alternate which condition goes first across sessions. Give the baseline no Gate output or generated guidance. Separate solo and agent-assisted trials. Record the model, Gate guidance used, retries and human interventions. If the participant already saw the answer or there is no matched task, record the observation without a timing comparison.

Start each trial when the task and working copy are available. Stop only when the same acceptance tests pass in both conditions. For access fixes, demonstrate that the owner can still read their data and that another user and a visitor cannot. Use actual reads or application tests that check returned data. Static SQL and HTTP status codes alone cannot verify data isolation. For a secret exposure, confirm removal, any required rotation and application behavior. Record unfinished or unverified attempts with elapsed time and reason.

## Cleanup, follow-up and decision

Offer the [removal procedure](../kits/vibe-coding/UNINSTALL.md). Preview changes and preserve existing files and participant edits. Record what remained.

With follow-up permission, ask after seven days whether the participant ran Gate again, kept it active in CI, left it unused or removed it, and why. Record overlapping answers. Agree on a closing date before the pilot. Distinguish no reply by that date from declined contact.

Report the first five starts together, including failures and abandonments. Show any additional sessions separately. For public reporting, include only participants who consented to publication, state the publishable denominator and avoid identifying small subgroups. If fewer than five sessions can be reported, disclose the gap and leave the public target unverified.

Summarize first-run times and assistance, interpretation errors, maintainer decisions, verified and unfinished trials, and follow-up counts. Rank fixes by observed impact. Document whether to expand integrations or repeat the pilot, with reasons and missing evidence. Meeting the timing target alone cannot justify expansion.
