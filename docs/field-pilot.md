# Gate field pilot

Can a first-time user explain what Gate checked on their own project within five minutes of opening the README? This is an **optional** observer guide for external human trials; the primary [milestone 1b validation](../ROADMAP.md#validate-on-real-repositories-without-external-participants) runs on real public repositories, cold-start coding agents and a clean VM without external participants. If external sessions are run, aim for at least four of the first five participants without observer help, starting with independent developers and small teams using Next.js and Supabase. No results have been collected here.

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

## Offline summary aggregator

`scripts/field-pilot-summary.mjs` aggregates structured observations locally without network access or disk writes. Keep any input JSON outside Git. The input accepts only closed enums, booleans and non-negative integer seconds; free-text fields and identifiers are rejected, and validation errors never echo rejected values.

```bash
node scripts/field-pilot-summary.mjs --input /path/outside-git/pilot-sessions.json
```

Pass `--internal` only for a private local summary that includes sessions with `consent.publication: false`. That mode marks the output `scope: "internal"` and `publishable: false`.

Minimal input shape (`schemaVersion: "1.0.0"`):

```json
{
  "schemaVersion": "1.0.0",
  "sessions": [
    {
      "cohort": "first-five",
      "consent": {
        "firstTimeUser": true,
        "participation": true,
        "maintainerPermission": true,
        "publication": true,
        "followUp": true
      },
      "workflowMode": "solo",
      "outcome": "completed",
      "abandonmentStage": null,
      "elapsedSeconds": 240,
      "observerHelp": false,
      "firstInterpretation": {
        "verdictCorrect": true,
        "whatRanCorrect": true,
        "unverifiedCorrect": true,
        "nextActionCorrect": true
      },
      "correctInterpretationReached": true,
      "followUp": {
        "status": "replied",
        "outcomes": ["ran-again", "active-in-ci"],
        "reasons": {
          "continued": ["found-real-issue", "fits-workflow"],
          "discontinued": []
        }
      },
      "maintainerReview": {
        "status": "reviewed",
        "findings": [
          {
            "pass": "first",
            "classification": "new-confirmed",
            "wouldBlock": "yes"
          }
        ]
      }
    }
  ]
}
```

Key validation rules:

- `cohort`: `"first-five"` (at most five entries) or `"additional"`.
- `consent`: `firstTimeUser`, `participation` and `maintainerPermission` must all be `true` in every mode. `publication` must be `true` in the default public mode.
- `workflowMode`: `"solo"` or `"agent-assisted"` (no tool or model names).
- `outcome` and `abandonmentStage`: `"completed"` requires `abandonmentStage: null` and a non-null `firstInterpretation`; `"abandoned"` requires `abandonmentStage` in `"setup"`, `"execution"`, `"interpretation"` or `"other"`, and `correctInterpretationReached: false`. `firstInterpretation` may be `null` when abandoned before interpretation.
- `elapsedSeconds`: non-negative integer seconds to the first fully correct interpretation or abandonment.
- `followUp`: `consent.followUp: false` requires `status: "declined"` (use this if follow-up contact was declined at any point); `consent.followUp: true` allows `"replied"`, `"no-response"` or `"pending"`. `outcomes` allows unique overlapping values from `"ran-again"`, `"active-in-ci"`, `"left-unused"` and `"removed"` only when `status` is `"replied"`, and must be `[]` otherwise. `reasons` (optional): omit it on legacy inputs or provide `{ continued, discontinued }` with both arrays required. Allowed unique values are:
  - `continued`: `"found-real-issue"`, `"clear-output"`, `"low-friction"`, `"fits-workflow"`, `"confidence-check"` or `"other"` (allowed only when `status` is `"replied"` and `outcomes` includes `"ran-again"` or `"active-in-ci"`).
  - `discontinued`: `"too-noisy"`, `"limited-coverage"`, `"setup-friction"`, `"unclear-output"`, `"not-needed"` or `"other"` (allowed only when `status` is `"replied"` and `outcomes` includes `"left-unused"` or `"removed"`).
  - When `status` is not `"replied"` (including `"declined"` when `consent.followUp` is `false`), both arrays must be `[]` if `reasons` is provided. No free text, identifiers, rule names or tool/model names are accepted.
- `maintainerReview` (optional): omit it on legacy inputs or provide `{ status, findings }`. `status` is `"not-reviewed"`, `"no-findings"`, `"incomplete"` or `"reviewed"`. `"not-reviewed"` and `"no-findings"` require `findings: []`; `"reviewed"` requires at least one finding; `"incomplete"` allows zero or more partial findings. Each finding accepts only `{ pass, classification, wouldBlock }` with `pass` in `"first"` or `"second"`, `classification` in `"new-confirmed"`, `"known-confirmed"`, `"false-alarm"`, `"accepted-risk"` or `"unresolved"`, and `wouldBlock` in `"yes"`, `"no"` or `"unsure"`. Duplicate finding tuples are preserved so every failing finding is counted. No rule names, evidence text, reasons or identifiers are accepted.

The JSON output reports the `first-five` and `additional` cohorts separately, including dropouts and abandonment stages, elapsed-time min/median/max, observer help, per-question first-interpretation errors, 7-day follow-up statuses (distinguishing `noResponse` from `declined` and `pending`), overlapping follow-up outcomes, optional structured follow-up reason counts, optional maintainer review summaries and the 4/5 target (`met`, `not-met` or `unverified` whenever fewer than five first-five sessions are included). Follow-up reason summaries keep session denominators (`replied`, `withReasons`, `withoutReasons` including omitted `reasons` and empty arrays, `withContinuedReasons`, `withDiscontinuedReasons`, `repliedWithContinuedOutcome` and `repliedWithDiscontinuedOutcome`) separate from flat aggregate `continued` and `discontinued` counts; they do not cross-tabulate reasons against individual outcomes, workflow modes or maintainer reviews, and public mode warns whenever a non-zero `first-five` reason bucket has fewer than 3 sessions. Maintainer review counts keep the session denominator (`notReviewed`, including omitted `maintainerReview`, separate from `noFindings`, `incomplete` and `reviewed`, plus `withFindings`) distinct from the finding denominator (`total`, split into `fromReviewedSessions` and `fromIncompleteSessions`, `byPass`, `classifications` and `wouldBlock`). Rule identifiers, evidence types, matched fix-comparison trials, free-text reasons and final small-subgroup review remain on the private session sheet.

Verify the aggregator offline against synthetic test cases only:

```bash
node --test scripts/field-pilot-summary.test.mjs
```

No real field pilot observations have been collected or summarized here.
