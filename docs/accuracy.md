# How often does Gate flag the right rule?

This small, synthetic benchmark checks the three native Gate controls. Each [case](../scripts/accuracy/cases.mjs) specifies what Gate should flag and why. The [recorded results](accuracy-results.json) list the expected and observed rule IDs for each case. The sample is deliberately small and includes edge cases. Its counts cannot estimate the error rate on real projects.

## Results on 24 cases

The run used Node.js 22.24.0 and Luregate Core 0.1.0 at `776109c`. Gate reported 12 of the 14 expected findings. Two clean cases raised false alarms. All three missing prerequisites produced the expected incomplete results. One HTTP case expects two findings.

| Native check | Clean cases | Seeded cases | Expected findings | False positives | Missed | Duplicates | Incomplete | Unexpected runs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Secret scan | 3 | 4 | 4 | 1 | 1 | 0 | 1 | 0 |
| Static SQL | 3 | 5 | 5 | 1 | 1 | 0 | 1 | 0 |
| HTTP status codes | 2 | 4 | 5 | 0 | 0 | 0 | 1 | 0 |

### Cases that need review

- **Missed owner isolation failure** — `rls-fail-or-bypass-owner` reports `RLS-OK`. The policy also accepts every non-null owner ID, and the column is required. In a separate local PostgreSQL check, each signed-in user could read both rows.
- **Missed client reference** — `secrets-fail-vite-client-env-ref` reports `SEC-OK`. The label expects `SEC-01` for a Vite client reference to a server-only key. The test checks the reference, without building a bundle or supplying a real key.
- **False SQL alarm** — `rls-clean-pgdump-subselect-alias` raises `RLS-02` for an owner check using `SELECT auth.uid() AS uid`. PostgreSQL restricted each signed-in user to their own row.
- **False secret alarm** — `secrets-clean-dummy-marker-db-uri` raises `SEC-02` for a localhost connection template. The label treats `DUMMY_LOCAL_ONLY` as a placeholder in this example. An actual local password could still be sensitive.

We checked the eight complete SQL cases separately on PostgreSQL 18.7 using the two synthetic identities from the [invoice walkthrough](invoice-evidence.md). Each case had one row per owner, explicit table-level read grants and six reads under the authenticated and anonymous roles. All 48 row counts matched the labels. The offline benchmark itself requires no database.

## Reproduce the results

From the repository root with Node.js 22 or later and dependencies installed, run the following commands. The comparison uses the local Core package. It does not install or invoke external scanners.

```sh
npm run build
node scripts/benchmark-accuracy.mjs
node --test scripts/accuracy/cases.test.mjs scripts/benchmark-accuracy.test.mjs
```

The [runner](../scripts/benchmark-accuracy.mjs) creates a fresh temporary directory per case, writes only the fixture inputs and calls `runChecksAsync`. It supplies an empty environment or synthetic test identities. HTTP cases use an in-memory response for each of the owner, the other user and an anonymous visitor. Static SQL cases inspect migration text. For actual PostgreSQL reads, see the [invoice walkthrough](invoice-evidence.md).

## How to read the counts

Each case targets one native check. A clean case expects no failing rules. A seeded case expects one or more distinct rule IDs. Each expected rule appears at most once in a case.

- **False positive** — A failing rule has no remaining matching label. A second location for the same rule is a separate prediction.
- **Missed finding** — An expected rule is absent. A different rule for the same input produces both a miss and a false positive, even when Gate blocks delivery.
- **Duplicate** — A repeated failing rule at the same file and line within the same case. For checks without file locations, each case has just one table or route. Only the first occurrence enters scoring.
- **Incomplete** — A deliberately missing prerequisite produces the expected incomplete rule. These controls are counted separately from clean and seeded cases.

The benchmark exits with `0` when it can measure all cases, including any observed errors in detection. An unexpected incomplete result, skipped check, missing coverage or incorrect response to a missing prerequisite invalidates that case and produces exit `2`. The `unexpected` column records those cases separately. A script error stops the run.

The regression test compares a fresh run with the recorded JSON. Review changes in individual findings before replacing the snapshot. Keep the labels independent of the current detector output.
