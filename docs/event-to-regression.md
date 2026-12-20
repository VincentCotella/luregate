# From a qualified event to a regression test

**Milestone 5 · Release verification** · [Roadmap](../ROADMAP.md#5--verify-each-release) · [Decoy staging scenarios](decoy-staging-scenarios.md) · [Invoice evidence example](invoice-evidence.md) · [Agent guide](agent-guide.md)

A lure fires, a scanner reports a finding, or someone sees a status code that should not exist. This guide is the human review that turns one such event into a test the next release cannot pass by accident. It covers both halves of Luregate: the Decoy, which emits runtime events, and Gate, which produces pre-release findings. The rule throughout is that the regression test must be built from the same kind of evidence as the event, and must never claim more than that evidence can prove.

## Evidence vocabulary

Luregate labels every result by the method that produced it. Use these words in the ticket, the test name and the PR; do not substitute one for another.

| Kind | What produced it | Code | Proves | Does not prove |
| --- | --- | --- | --- | --- |
| `static-sql` | Static SQL analysis of migration text | [`runRlsChecks`](../packages/core/src/checks/rls.ts) → `RLS-00`…`RLS-04`, `RLS-OK` | The shape of the `CREATE POLICY` text in the repository | What a deployed database returns for a real identity |
| `live-database` | pgTAP assertions executed on a disposable PostgreSQL | [`generatePgTapSql`](../packages/core/src/checks/rls.ts), run by [`examples/demo-invoices/verify-evidence.mjs`](../examples/demo-invoices/verify-evidence.mjs) | Row counts for fixture identities under the stated grants | HTTP routes, JWT validation, writes, privileged roles, deployment drift |
| `http-status` | Status codes for owner, other user and anonymous requests on `GET`/`HEAD` routes | [`runApiAuthChecks`](../packages/core/src/checks/api-auth.ts) → `AUTH-00`…`AUTH-03`, `AUTH-OK` | Which status code each fixture identity received | Anything about response bodies or actual access to content |
| `secret-scan` | Offline pattern scan of files in scope | [`secrets.ts`](../packages/core/src/checks/secrets.ts) → `SEC-00`…`SEC-03`, `SEC-OK` | A key pattern is present in a file | That the key is valid or was used |
| `external-scanner` | Imported Gitleaks, Betterleaks, Trivy, Opengrep, Semgrep or Nuclei reports | adapters under [`checks/scanners.ts`](../packages/core/src/checks/scanners.ts), [`import-report.ts`](../packages/core/src/import-report.ts) | What the pinned tool version reported on the scanned scope | Coverage the tool did not have |
| Decoy runtime | A `DecoyAlertPayload` `0.1.0` emitted by `@luregate/decoy` | [`emitScenarioAlert`](../packages/decoy/src/engine.ts), [`schemas/luregate.decoy-alert.0.1.0.schema.json`](../schemas/luregate.decoy-alert.0.1.0.schema.json) | A synthetic journey reached its trap step on a given `releaseVersion` | Any business access (none is granted), the identity of the actor, or a weakness in the application by itself |

[`evidence-wording.test.ts`](../packages/core/src/evidence-wording.test.ts) and [`report-coverage.test.ts`](../packages/core/src/report-coverage.test.ts) enforce the wording half of this rule: a `static-sql` finding must say "static SQL" and "no live database query was executed"; an `http-status` finding must say "HTTP status" and "response bodies were not inspected"; neither may name Alice or Bob as able to read rows. Keep those assertions when you add a case.

## The review in six steps

```text
event (webhook, /inbox, Gate report, scanner hit)
  │ 1. receive and qualify
  ▼
decision: exercise/self-test → close · authorized activity → false alarm · unexpected → investigate
  │ 2. verify redaction, keep minimal evidence
  ▼
evidence record (payload JSON, redacted log lines, stats, config summary without secrets)
  │ 3. reproduce locally on a synthetic fixture
  ▼
failing assertion on the pre-fix input (red)
  │ 4. add the Gate or Decoy regression test
  ▼
test committed · labels independent of the detector
  │ 5. recheck before and after the fix
  ▼
red on the old input · green on the fixed input · self-test and exercise confirmed on the release
  │ 6. close and track false positives
  ▼
PR merged · measurement table updated · false-alarm tally updated
```

### 1. Receive and qualify the event

A Decoy alert reaches a human through the operational webhook (JSON, Slack or Discord), through `GET /inbox` on a private connection when `LUREGATE_LOCAL_INBOX=true`, or through the redacted delivery log. Record these fields from the payload: `status`, `environment`, `releaseVersion`, `scenario`, `pack`, `engine`, `intentSignal`, `actorHint`, `artifactId`, `journeyId`, `timeline`.

1. **Status first.** `exercise` and `self_test` are verification signals; close them without investigation. Only `to_qualify` enters the review.
2. **Run the action checklist.** The payload asks whether an authorized QA run, red-team exercise or internal scanner was active at the `timeline` timestamps. Check the QA calendar, the scanner schedule and the proxy's redacted access log for that minute.
3. **Classify.**
   - *Authorized activity hit the lure.* The Decoy behaved correctly. Record a false alarm against the scenario (step 6). If the same authorized workflow keeps hitting it, the template's T0/T1/T2 split is too shallow for that environment; fix the template rather than muting the channel.
   - *Unexpected activity hit the lure and the Decoy behaved as specified.* There is nothing to regress in the Decoy. Decide whether the journey exposes something Gate should have caught before the release: the actor found the bait through a public file or route that Gate can inspect, or reached a private route that the `apiAuth` matrix should cover. If so, continue with a Gate regression test. Otherwise the event is an incident record, not a test.
   - *The Decoy misbehaved.* A trap that stayed silent, a benign step that alerted, a replay that alerted twice inside the window, an operational alert during a self-test, a secret visible in a log. Continue with a Decoy regression test.
4. **Write the expected behavior down before touching code.** One sentence per outcome: "ten redemptions of one receipt within the window produce one operational alert and nine `deduplicated` results", or "Bob's token receives `403` on `GET /invoice`". This sentence becomes the assertion.

### 2. Verify redaction and keep minimal evidence

The Decoy never persists plaintext tokens: `issueScenarioToken` and `issueReceipt` store `hashOpaque(token)`, the canary registry stores hashes only, and `redactSensitiveText` strips bearer values, `lgt_`-prefixed tokens, query strings and IPv4 addresses from errors and request logs. Check that the copy you keep is equally clean.

Keep:

- the `DecoyAlertPayload` JSON as delivered (validate it against the schema with Ajv in strict mode, offline, as shown in [`json-schemas.md`](json-schemas.md));
- the redacted request log lines from `buildRedactedRequestLogEntry`: `timestamp`, `method`, `path`, `statusCode`, `durationMs`;
- `engine.getStats()`: `noticeViews`, `receiptsIssued`, `operationalAlertsEmitted`, `testAlertsEmitted`, `dedupSuppressed`, `scenarioProbes`, `activeScenarioCount`, `enabled`, `environment`, `releaseVersion`;
- the delivery result: `target`, `attempted`, `delivered`, `attempts`, `statusCode` and the redacted `error`;
- from the configuration, only `environment`, `releaseVersion`, `tokenTtlSeconds`, `dedupWindowSeconds`, `maxRequestsPerMinute`, `tarpitDelayScale`, and the selected packs, stacks and scenario ids.

Leave out:

- `getConfigSummary()` now redacts secrets and returns boolean flags (`hasTestSecret`, `hasOperationalWebhook`, `hasTestWebhook`, `otel.hasHeaders`); still avoid dumping raw `DecoyConfig` objects or environment variables;
- raw receipts, tokens, canary values or cursor strings, even from your own test run;
- proxy access logs with client IPs, query strings, cookies or authorization headers;
- response bodies from the application under test. An `http-status` conclusion does not need them.

Store the record with the event identifier (`journeyId`, or the Gate `ruleId` with `file` and `line`) and the release version. The regression test refers to that identifier in its name or comment so the next reviewer can find the origin.

### 3. Reproduce locally on a synthetic fixture

Pick the surface that matches the evidence kind. Every surface below runs offline in `node:test`; none needs staging credentials.

**Decoy runtime.** Start `createDecoyServer` on `127.0.0.1:0` with an injected `now` clock and an in-memory `DeliveryTransport` that records the URLs it was asked to post to. Select the scenario from the event with `activeScenarios`, or mount a custom template from a temporary directory with `loadScenarioTemplatesFromDir`. Replay the `timeline` stages in order with `fetch`. [`decoy.test.ts`](../packages/decoy/src/decoy.test.ts), [`reliability.test.ts`](../packages/decoy/src/reliability.test.ts) and [`proxy-security.test.ts`](../packages/decoy/src/proxy-security.test.ts) show the pattern; `runScenarioSelfTest` does the T0/T2 sequence for any template. For a wire-engine event, start `createRedisDecoyServer`, `createPostgresAuthDecoyServer` or `createDnsOobCanaryServer` on port `0` and mint the canary with `mintCanaryArtifact` into a temporary registry, as [`network.test.ts`](../packages/decoy/src/network.test.ts) does.

**`static-sql`.** Write the migration text from the release into `mkdtempSync(dir)/migrations/001.sql` and call `runRlsChecks(dir, "migrations", [{ table, ownerColumn }])`. Assert the `ruleId` and a regex over `evidence`, not the whole string, so unrelated wording changes do not break the test. [`rls-owner.test.ts`](../packages/core/src/rls-owner.test.ts) does this for dozens of predicate shapes; [`core.test.ts`](../packages/core/src/core.test.ts) runs the three demo revisions under [`examples/demo-invoices/revisions/`](../examples/demo-invoices/revisions/).

**`live-database`.** Only when static text cannot decide: aliases, casts, helper functions or an `OR` of predicates. Add the policy as a revision in `examples/demo-invoices/revisions/`, or extend the comparison in [`verify-evidence.mjs`](../examples/demo-invoices/verify-evidence.mjs) with a new read, and run it with PostgreSQL tools available (`PG_BIN_DIR` if needed). The committed offline test ([`verify-evidence.test.mjs`](../examples/demo-invoices/verify-evidence.test.mjs)) checks the script's plan and exit codes with simulated `psql`; the real row counts are evidence from the run you execute and record, not from CI.

**`http-status`.** Call `runApiAuthChecks(config, { fetchFn })` with a simulated `fetch` that returns the status codes observed in the event for the anonymous, other-user and owner requests. [`evidence-wording.test.ts`](../packages/core/src/evidence-wording.test.ts) covers `302` instead of `401/403/404`, `200` for the other user, `500` for the owner, timeouts, `ECONNREFUSED` and invalid statuses; [`report-coverage.test.ts`](../packages/core/src/report-coverage.test.ts) checks the coverage entry. The committed test uses the simulated fetch; a live `luregate check` against staging is a manual confirmation, recorded in the PR, not a CI step.

**`secret-scan`.** Add files with synthetic markers to a temporary directory, as [`secrets-client.test.ts`](../packages/core/src/secrets-client.test.ts) and [`scripts/accuracy/cases.mjs`](../scripts/accuracy/cases.mjs) do (`syntheticKey(provider, marker)`). Never commit the real key or a substring of it.

**`external-scanner`.** Keep the tool's raw report for the affected file, sanitize it, and feed it to the adapter reader or `importExternalReport` as in [`scanner-reports.test.ts`](../packages/core/src/scanner-reports.test.ts) and [`import-report.test.ts`](../packages/core/src/import-report.test.ts). Record the tool version; the adapter's verified versions are listed in [`scanner-reports.md`](scanner-reports.md#provenance-and-verified-scanner-versions).

### 4. Add the regression test

| Event evidence | Test type | File to extend or add | Assert |
| --- | --- | --- | --- |
| Decoy runtime | `node:test` over the engine or a loopback server | `packages/decoy/src/*.test.ts` | the T0 step changes no alert counter; the T2 step adds exactly one alert on the expected channel; replays return `deduplicated`; the dedup key, `intentSignal`, `status` and timeline match; no secret appears in `getDeliveryLog()` or `getOperationalInbox()` text |
| `static-sql` | static rule unit test | [`rls-owner.test.ts`](../packages/core/src/rls-owner.test.ts), [`evidence-wording.test.ts`](../packages/core/src/evidence-wording.test.ts), [`core.test.ts`](../packages/core/src/core.test.ts) | `ruleId`, `evidence` regex, `assistantPrompt`, and the wording boundaries |
| `live-database` | pgTAP comparison | [`examples/demo-invoices/`](../examples/demo-invoices/) | row counts per identity for the new revision; `verify-evidence.mjs` exit code; the TAP plan and the numbered assertions |
| `http-status` | `runApiAuthChecks` with injected `fetch` | [`evidence-wording.test.ts`](../packages/core/src/evidence-wording.test.ts), [`report-coverage.test.ts`](../packages/core/src/report-coverage.test.ts), [`packages/cli/src/check.test.ts`](../packages/cli/src/check.test.ts) | `AUTH-01`/`AUTH-02`/`AUTH-03`/`AUTH-OK`, the `evidence` string, the coverage entry, the exit code |
| `secret-scan` | fixture case and unit test | [`scripts/accuracy/cases.mjs`](../scripts/accuracy/cases.mjs), [`secrets-client.test.ts`](../packages/core/src/secrets-client.test.ts) | the expected `SEC-*` rule id and the redaction of the value |
| `external-scanner` | synthetic report fixture | [`scanner-reports.test.ts`](../packages/core/src/scanner-reports.test.ts), [`import-report.test.ts`](../packages/core/src/import-report.test.ts) | parsed finding count, severity, file and line, incomplete vs failed classification |

Two shapes of Decoy regression test cover most events. The first replays a trap and checks deduplication and channel routing; the second drives a benign sequence and asserts that no counter other than `scenarioProbes` moves.

```ts
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { createDecoyServer, DecoyEngine } from "./index.js";

test("journey #7F2 shape: ten downloads with one honey-invoice token emit one operational alert", async () => {
  const sent: string[] = [];
  const engine = new DecoyEngine(
    {
      enabled: true,
      environment: "staging",
      releaseVersion: "1.4.2",
      testSecret: "ci-secret",
      operationalWebhookUrl: "https://op.internal/hook",
      testWebhookUrl: "https://test.internal/hook",
      maxRequestsPerMinute: 1000,
      activeScenarios: ["bola-invoice-honey-record"],
    },
    {
      transport: {
        async send(url) {
          sent.push(url);
          return { ok: true, statusCode: 200 };
        },
      },
    },
  );
  const server = createDecoyServer(engine);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const json = { "content-type": "application/json" };

    const grant = await fetch(`${base}/api/v1/invoices/inv_lgt_0001/grant`, {
      method: "POST", headers: json, body: JSON.stringify({ itemId: "inv_lgt_0001" }),
    });
    const { token } = (await grant.json()) as { token: string };
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    for (let i = 0; i < 10; i++) {
      const res = await fetch(`${base}/api/v1/invoices/inv_lgt_0001/download`, {
        method: "POST", headers: json, body: JSON.stringify({ token }),
      });
      assert.equal(res.status, 403);
    }

    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
    assert.equal(engine.getStats().dedupSuppressed, 9);
    assert.equal(engine.getStats().testAlertsEmitted, 0);
    assert.deepEqual(sent, ["https://op.internal/hook"]);
    const alert = engine.getOperationalInbox()[0]!;
    assert.equal(alert.intentSignal, "multi_step_action:bola_honey_invoice_download");
    assert.deepEqual(alert.timeline.map((e) => e.stage), ["probe_viewed", "token_minted", "action_attempted"]);
    assert.equal(JSON.stringify(alert).includes(token), false);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});
```

The Gate equivalent for an `http-status` event is shorter. The event said Bob's token returned `200` on a route that was not declared in `apiAuth.routes`; the test pins the route and the expected statuses.

```ts
const findings = await runApiAuthChecks(
  {
    baseUrl: "https://staging.example.test",
    aliceToken: "alice-token",
    bobToken: "bob-token",
    routes: [{ name: "invoice", path: "/invoice", owner: "alice" }],
  },
  {
    fetchFn: async (input, init) => {
      const auth = ((init?.headers ?? {}) as Record<string, string>).authorization ?? "";
      const status = !auth ? 401 : auth === "Bearer alice-token" ? 200 : 403;
      return new Response("{}", { status });
    },
  },
);
assert.equal(findings[0]!.ruleId, "AUTH-OK");
assert.match(findings[0]!.evidence, /Alice=200, Bob=403, anon=401/);
```

Before the fix the simulated status for Bob is `200` and the assertion is `AUTH-02`; after the fix it is `403` and `AUTH-OK`. The committed test asserts the fixed behavior; the PR description quotes the failing run on the pre-fix input.

Rules for every test in this table:

- **Red first.** Run the new assertion against the pre-fix fixture, revision or config and keep that output in the PR. A test that passes on both sides is not a regression test. The invoice example expects four failed assertions across its first two revisions for the same reason.
- **Labels stay independent.** In [`scripts/accuracy/cases.mjs`](../scripts/accuracy/cases.mjs), `expected` lists rule ids chosen from the label, never copied from the current output. The benchmark compares a fresh run with [`accuracy-results.json`](accuracy-results.json) and asks you to review each changed finding before replacing the snapshot.
- **Same evidence kind.** A `static-sql` test cannot close a `live-database` event; add the pgTAP comparison. An `http-status` test cannot assert that a body was or was not returned.
- **Offline, deterministic, synthetic.** No network, no staging credentials, no real keys, an injected clock for anything time-based, temp directories removed in `finally` or `t.after`.
- **Assert the wording too** for Gate findings, so a future edit cannot turn a static result into a live claim.

### 5. Recheck before and after the fix

Record two runs with the same inputs.

| Surface | Before | After |
| --- | --- | --- |
| Gate regression test | new assertion fails on the pre-fix input | `node --test <file>` passes |
| Decoy regression test | new assertion fails on the pre-fix engine or template | passes |
| Full suite | — | `npm test` passes (or the targeted `node --test` command from the [scenario guide](decoy-staging-scenarios.md#reproduce)) |
| Gate on the release | `luregate check --offline --json` exits `1` with the finding | exits `0` with `outcome` `ok` or `ok-with-skips`; `coverage[]` lists the right `kind` as `ran` |
| Decoy on the release | — | `GET /health` shows the expected `releaseVersion` and `activeScenarioCount`; `luregate self-test --url … --secret … --expect-version <v>` exits `0` and adds one `self_test` alert, no operational alert; `luregate exercise` is confirmed by the on-call human |
| Custom scenario | — | `luregate catalog validate <dir>` exits `0` |

For Decoy configuration changes, re-run the measurement protocol from the [scenario guide](decoy-staging-scenarios.md#protocol-for-a-new-scenario) and add the row to its table. For a `.lure.json` change, `validateScenarioTemplate` must still pass; the Zero-FP thresholds are minimums, not suggestions.

Release identity today is the `releaseVersion` string reported by `/health`, `self-test` and every alert. The signed manifest and policy digest in the [roadmap](../ROADMAP.md#5--verify-each-release) are not implemented; until they are, the PR records the commit SHA and the `releaseVersion` side by side.

### 6. Close and track false positives

Close the review when all of these hold:

- the regression test is merged and green;
- the fix is deployed and the recheck table above is filled in;
- the self-test and the exercise were confirmed on the new release by a human;
- the event identifier appears in the PR, the test name or the case id;
- if the event was a Decoy false alarm, the tally below has one more line.

Track false alarms per scenario, not per channel. A `to_qualify` alert is a false alarm when the review ends with "authorized activity". Keep a line per alert in a place the team can query: date, `scenario`, `journeyId`, `releaseVersion`, who qualified it, and the authorized source (QA run, red team, scanner, monitoring). Review the tally when you add scenarios.

- A scenario with repeated false alarms is a template problem. Raise `alertDepthThreshold`, move the alert to a later step, require a second action, or add a silent path, then re-run the measurement protocol. `validateScenarioTemplate` will refuse the lazy fixes (thresholds below 3 or 2, a trap on bare `GET /`).
- `disabledScenarios` (`LUREGATE_DECOY_DISABLED`) is the right knob for a template that does not fit an environment. Record the reason next to the id.
- Never silence a scenario by routing its operational alerts to the test channel, by widening the dedup window to infinity, or by deleting the regression test. The agent guide's rule applies here too: fix the cause, do not weaken the check.

## Checklists

### Pull request

```markdown
## Regression test for <event id>

- [ ] Event: `<journeyId | ruleId@file:line>` · release `<releaseVersion>` · evidence kind `<static-sql | live-database | http-status | secret-scan | external-scanner | decoy-runtime>`
- [ ] Qualification: `to_qualify` reviewed against QA / red-team / scanner activity on `<date>`
- [ ] Expected behavior written as one sentence before coding
- [ ] Evidence kept: payload JSON (schema-validated) or redacted log lines; no tokens, raw IPs, cookies, bodies or `getConfigSummary()`
- [ ] Fixture is synthetic, offline and deterministic; temp dirs cleaned up
- [ ] New assertion fails on the pre-fix input (output pasted below)
- [ ] Labels independent of detector output (`expected` in cases.mjs / assertion written from the event, not from the output)
- [ ] Same evidence kind as the event (no static test closing a live or HTTP event)
- [ ] Wording assertions kept for Gate findings
- [ ] After: targeted test green; `npm test` green
- [ ] Release recheck: `luregate check` exit code and `coverage[]` / `luregate self-test --expect-version` / `luregate exercise` confirmed by <name>
- [ ] Measurement table in docs/decoy-staging-scenarios.md updated (Decoy only)
- [ ] False-alarm tally updated (Decoy only)
- [ ] No weakening: no deleted test, no `disabledScenarios` without a written reason, no channel rerouting
```

### Post-mortem or event review

```markdown
## Review of <event id>

- **Status and channel:** <to_qualify | self_test | exercise> · <operational | test>
- **What the actor did (timeline):** <stage list with timestamps>
- **What the decoy did:** <alerts emitted, dedup suppressed, probes, delivery result>
- **What the application allowed:** <nothing | describe, with the evidence kind that proves it>
- **Classification:** authorized activity (false alarm) | unexpected, decoy correct | decoy defect | application weakness Gate should catch
- **Root cause:** <template too shallow | missing route in apiAuth | policy text | proxy path | rate limit | storage | delivery>
- **Fix:** <commit> · **Regression test:** <file:test name>
- **Before/after:** <two lines>
- **Follow-ups:** <scenario change, config change, roadmap item, out-of-scope idea>
```

## Limits

- This guide documents the human review; nothing in the repository enforces it. The roadmap items for a trusted release artifact, manifest comparison, independent test-notification verification and timestamped coverage are open.
- The Decoy has no export to a ticketing system or SIEM. The evidence record is assembled by hand from the webhook payload, `/inbox` and the redacted logs.
- Behind the shipped proxies every public client shares the proxy's socket address, so the review cannot attribute an alert to an IP from Decoy data alone. Correlate with the proxy's redacted log by timestamp and status code, not by address.
- `verify-evidence.mjs` needs local PostgreSQL tools and pgTAP. CI runs its offline plan test only; live row counts are evidence from a run you execute and attach.
- External-scanner reproductions depend on the tool version; an adapter verified on one version may parse a different version differently. Record the version with the fixture.
