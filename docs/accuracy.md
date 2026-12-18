# How often does Gate flag the right rule?

This small, synthetic benchmark checks the three native Gate controls. Each [case](../scripts/accuracy/cases.mjs) specifies what Gate should flag and why. The [recorded results](accuracy-results.json) list the expected and observed rule IDs for each case. The sample is deliberately small and includes edge cases. Its counts cannot estimate the error rate on real projects.

## Results on 24 cases

Gate detected all 14 expected findings across 13 seeded cases. All eight clean cases passed. The three missing prerequisites produced the expected incomplete results. One HTTP case expects two findings.

| Native check | Clean cases | Seeded cases | Expected findings | False positives | Missed | Duplicates | Incomplete | Unexpected runs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Secret scan | 3 | 4 | 4 | 0 | 0 | 0 | 1 | 0 |
| Static SQL | 3 | 5 | 5 | 0 | 0 | 0 | 1 | 0 |
| HTTP status codes | 2 | 4 | 5 | 0 | 0 | 0 | 1 | 0 |

### Four corrections since the first run

The [original results](https://github.com/VincentCotella/luregate/blob/5342e59f123acbde3c265e3427a6e8754b7bef17/docs/accuracy-results.json) contained two false positives and two missed findings. We repeated the run with Node.js 22.24.0 on the same inputs and labels. The other 20 cases produced identical results.

| Case | Original | Current | Reason |
| --- | --- | --- | --- |
| `rls-fail-or-bypass-owner` | `RLS-OK` | `RLS-02` | An alternative condition accepts every non-null owner ID. The column is required, so each signed-in user could read both rows. |
| `rls-clean-pgdump-subselect-alias` | `RLS-02` | `RLS-OK` | The alias in `SELECT auth.uid() AS uid` preserves the equality check. Each signed-in user could read only their own row. |
| `secrets-fail-vite-client-env-ref` | `SEC-OK` | `SEC-01` | Browser code references a privileged key through `import.meta.env`. The test checks the reference without building a bundle or supplying a real key. |
| `secrets-clean-dummy-marker-db-uri` | `SEC-02` | `SEC-OK` | The sample uses the exact password marker `DUMMY_LOCAL_ONLY` in a localhost connection template in `.env.example`. Real local credentials still need protection. |

The Vite check scans one line at a time for direct references and simple destructuring. It can miss aliases, multiline expressions and custom client prefixes. The `DUMMY_LOCAL_ONLY` exception applies only to database URLs in `.env.example` with a loopback host (`localhost`, `127.0.0.1` or `[::1]`). Gate still flags the same URL in a deployment file.

Gate recognizes direct owner comparisons and simple scalar subqueries in either order. For an `OR`, every alternative must enforce the owner comparison. For an `AND`, one required comparison is sufficient. The check can flag valid policies expressed through casts, helper functions or other SQL it does not recognize.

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
