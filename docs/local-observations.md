# Compare two sets of local read observations

Use `luregate rule compare` to check two JSON files against **one independently approved rule**. It reads local files only. It cannot authenticate the observations, confirm that a revision ran or verify that the fixture labels correspond to identical data. Keep the approved rule and the process that collects observations under trusted control.

## Try a complete round trip

From a trusted Luregate checkout, run `npm ci --ignore-scripts && npm run build` and install the [local PostgreSQL prerequisites](invoice-evidence.md). The following commands create a fresh directory beneath the checkout. The shell saves the output files. The capture script starts a disposable database and loopback API for each scenario.

```sh
out=$(mktemp -d ./observations-XXXXXXXX)
node scripts/invoice-observations.mjs --scenario correct > "$out/base.json"
node scripts/invoice-observations.mjs --scenario api-leak > "$out/head.json"

cli=packages/cli/dist/bin.js
rule=examples/demo-invoices/access-rule.json
node "$cli" rule compare --rule "$rule" --base "$out/base.json" --head "$out/head.json" --json > "$out/report.json"
```

A successful capture exits 0 even when it records a violation. **The comparison above exits 1.** Bob's API response gained Alice's invoice while both HTTP statuses stayed at 200. Database access stayed the same. Open `report.json` in [Access diff](../README.md#open-the-local-web-ui) or omit `--json` and the final redirection for a text summary.

Reverse the two files to see the correction. Expect one lost row for Bob at the API layer and exit 0.

```sh
node "$cli" rule compare --rule "$rule" --base "$out/head.json" --head "$out/base.json"
```

## Emit Markdown or check for rule changes

Pass `--markdown` (mutually exclusive with `--json`) to render a PR-ready Markdown summary table with the verdict header, an explicit `imported-observations` unverified-source warning, revision labels, HTTP/row deltas, and field violations. Dynamic values are redacted and table-escaped.

```sh
node "$cli" rule compare --rule "$rule" --base "$out/base.json" --head "$out/head.json" --markdown
```

Pass an optional `--head-rule <head-rule.json>` to compare the base rule against a candidate head rule using canonical SHA-256 digests. It uses the same path, symlink, size, and approval checks as `--rule`, rejecting drafts and invalid files with exit 2.

```sh
node "$cli" rule compare --rule "$rule" --head-rule "$out/head-rule.json" --base "$out/base.json" --head "$out/head.json" --markdown
```

Both `base` and `head` observations are always evaluated strictly against `--rule`, never `--head-rule`. When `--head-rule` is supplied, JSON output adds `ruleChanged` and a redacted `ruleChange` summary (`baseDigest`, `headDigest`, `headApproved`, `changedSections`); omitting `--head-rule` preserves the original JSON shape. If the rules differ:

- A passing comparison under the base rule is downgraded to `incomplete` (exit 2) so passing observations cannot approve a changed rule.
- A failing comparison under the base rule remains `fail` (exit 1).
- Markdown output adds a `#### Proposed rule change — explicit review required` section.

## Bring a reviewed rule and synthetic data

1. [Preview and approve a local read rule](access-rule.md#review-a-local-rule). Keep a trusted copy of that rule for both revisions. Review proposed expectation changes separately.
2. Collect one database and one API observation per identity in each revision using the same synthetic records. Specify expected rows independently of what the application returns. Store each revision in its own [observations document](../schemas/luregate.access-observations.0.1.0.schema.json).
3. Pass relative paths under the current directory. Each input must be a regular UTF-8 `.json` file of at most 256 KiB. Links and parent traversal are rejected. Keep the directory stable while reading.

Each document contains exactly five keys. Set `schemaVersion` to `0.1.0`, `ruleId` to the approved rule ID and `fixtureId` to the same label on both sides. Use a short `revision` label. The `observations` array contains entries like this pair for Bob.

```json
[
  {
    "identityId": "bob", "layer": "database", "status": "observed",
    "rowIds": ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"]
  },
  {
    "identityId": "bob", "layer": "api", "status": "observed",
    "httpStatus": 200, "fields": ["id", "reference", "amount_cents"],
    "rowIds": ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"]
  }
]
```

Report every returned row ID and the union of returned field names, including unexpected names. Use empty arrays for an observed empty list. If the read could not be completed, supply only `identityId`, `layer`, `status: "incomplete"` and a short reason code such as `SESSION_UNAVAILABLE`. Never include response bodies, field values, credentials or exception messages. Reports preserve synthetic labels, field names and row UUIDs. Check these before sharing.

## Interpret the result

JSON output includes `contractVersion: "1.0"`, `command: "rule compare"`, `source: "imported-observations"`, `status`, `outcome`, `exitCode` and `comparison`. Inspect `comparison.changes` for row gains and losses by identity and layer.

| Exit | Outcome | Meaning |
| --- | --- | --- |
| 0 | `ok` | Both inputs are complete and the reported head matches the approved expectations. |
| 1 | `finding` | The head violates the rule. An unchanged violation still fails. |
| 2 | `incomplete` | Evidence is missing or incompatible. Partial changes cannot establish a pass. |
| 2 | `error` | The command could not compare the inputs. Inspect `error.code`. The comparison is null. |

For a fresh run of the bundled scenarios without exchanging files, use [the invoice comparison](access-comparison.md).
