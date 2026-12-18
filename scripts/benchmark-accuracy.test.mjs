import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { benchmark, measureCase, scoreCase, summarize } from "./benchmark-accuracy.mjs";

const fixture = { id: "sample", check: "secrets", expected: ["SEC-01"] };
const failure = { category: "secrets", ruleId: "SEC-01", file: "app.js", line: 1, status: "fail" };
const success = { category: "secrets", ruleId: "SEC-OK", status: "pass" };
const partial = { category: "secrets", ruleId: "SEC-00", status: "incomplete" };
const report = (overallStatus, ...findings) => ({
  overallStatus, findings, coverage: [{ kind: "secret-scan", status: "ran" }],
});

test("wrong rules, repeated findings and distinct locations count separately", () => {
  const clean = scoreCase({ ...fixture, expected: [] }, report("fail", failure, failure));
  const missed = scoreCase(fixture, report("pass", success));
  const wrong = scoreCase(fixture, report("fail", { ...failure, ruleId: "SEC-02" }));
  const extra = scoreCase(fixture, report("fail", failure, { ...failure, line: 4 }, failure));
  assert.deepEqual(wrong.missed, ["SEC-01"]);
  assert.deepEqual(wrong.falsePositives, ["SEC-02"]);
  assert.deepEqual(extra.falsePositives, ["SEC-01"]);
  assert.deepEqual(extra.duplicates, ["SEC-01"]);
  assert.deepEqual(summarize([clean, missed, wrong, extra]).secrets, {
    clean: 1, seeded: 3, expectedFindings: 3, falsePositives: 3,
    missed: 2, duplicates: 2, incomplete: 0, unexpected: 0,
  });
});

test("incomplete controls, partial runs, skipped and empty results never enter the accuracy counts", () => {
  const control = { ...fixture, incomplete: true, expected: [] };
  const expected = scoreCase(control, report("incomplete", partial));
  const unexpected = [
    scoreCase(control, report("pass", success)),
    scoreCase(control, report("incomplete", { ...partial, ruleId: "CFG-01" })),
    scoreCase(fixture, report("fail", failure, partial)),
    scoreCase(fixture, report("incomplete", partial)),
    scoreCase(fixture, report("pass", { ...success, status: "skipped" })),
    scoreCase(fixture, report("pass")),
    scoreCase(fixture, { ...report("pass", success), coverage: [] }),
  ];
  assert.ok(unexpected.every((r) => r.outcome === "unexpected"));
  assert.deepEqual(summarize([expected, ...unexpected]).secrets, {
    clean: 0, seeded: 0, expectedFindings: 0, falsePositives: 0,
    missed: 0, duplicates: 0, incomplete: 1, unexpected: 7,
  });
});

test("real repeated scan paths count one duplicate and do not export file contents or absolute paths", async () => {
  const value = "synthetic-only-value";
  const result = await measureCase({
    ...fixture, config: { secrets: { scanPaths: ["src", "src/client.js"] } },
    files: { "src/client.js": "const data = process.env.NEXT_PUBLIC_SERVER_SECRET; // " + value },
  });
  assert.deepEqual(result.observed, ["SEC-01", "SEC-01"]);
  assert.deepEqual(result.duplicates, ["SEC-01"]);
  assert.doesNotMatch(JSON.stringify(result), /synthetic-only-value|client\.js|luregate-accuracy-/);
});

test("the benchmark refuses external scanners, out-of-directory paths and ambiguous inputs", async () => {
  await assert.rejects(benchmark([]), /nonempty/);
  await assert.rejects(benchmark([fixture, fixture]), /unique/);
  await assert.rejects(measureCase({ ...fixture, config: { scanners: [{ tool: "trivy" }] } }), /external/);
  await assert.rejects(measureCase({ ...fixture, config: {}, files: { "../escape": "" } }), /escapes/);
  await assert.rejects(measureCase({ ...fixture, config: { secrets: { scanPaths: ["../"] } } }), /escapes/);
});

test("one HTTP route can yield several distinct findings without double-counting the case", async () => {
  const sample = {
    id: "two-status-errors", check: "api-auth", expected: ["AUTH-01", "AUTH-03"],
    config: {
      secrets: { enabled: false },
      apiAuth: { routes: [{ name: "sample", path: "/sample", owner: "alice" }] },
    },
    http: { anonymous: 200, owner: 403, other: 404 },
  };
  const { totals } = await benchmark([sample]);
  assert.deepEqual(totals["api-auth"], {
    clean: 0, seeded: 1, expectedFindings: 2, falsePositives: 0,
    missed: 0, duplicates: 0, incomplete: 0, unexpected: 0,
  });
});

test("the published evidence matches a fresh offline run of all labeled cases", async () => {
  const { cases } = await import("./accuracy/cases.mjs");
  const actual = await benchmark(cases);
  const recorded = JSON.parse(readFileSync(new URL("../docs/accuracy-results.json", import.meta.url), "utf8"));
  assert.deepEqual(actual, recorded);
  for (const check of ["rls", "secrets", "api-auth"]) {
    const row = actual.totals[check];
    assert.ok(row.clean && row.seeded && row.incomplete);
    assert.equal(row.unexpected, 0);
  }
});
