import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import test from "node:test";

const cli = join(import.meta.dirname, "write.mjs");

function run(args, env = process.env) {
  const result = spawnSync(process.execPath, [cli, ...args, "--json"], {
    env, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", timeout: 60000,
  });
  assert.equal(result.stderr, "");
  assert.doesNotMatch(result.stdout, /external\.invalid|secret-canary/);
  const report = JSON.parse(result.stdout);
  assert.equal(result.status, report.status === "pass" ? 0 : 2);
  return report;
}

test("write demo requires explicit disposable mode and rejects targets before launch", () => {
  for (const args of [[], ["--disposable", "--disposable"], ["--disposable", "--url", "postgres://external.invalid"]]) {
    const report = run(args);
    assert.equal(report.reason, "expected-disposable-only");
    assert.deepEqual(report.cases, []);
  }
});

test("missing namespace tool cannot fall back to a host database", () => {
  const report = run(["--disposable"], { PATH: "", DATABASE_URL: "postgres://external.invalid" });
  assert.equal(report.status, "incomplete");
  assert.deepEqual(report.cases, []);
});

test("explicit isolated integration ignores database targets and checks every control",
  { skip: process.env.LUREGATE_TEST_DISPOSABLE !== "1" }, () => {
    const result = run(["--disposable"], {
      ...process.env, PGHOST: "external.invalid", PGPASSWORD: "secret-canary",
      DATABASE_URL: "postgres://external.invalid",
    });
    assert.equal(result.status, "pass", result.reason);
    assert.equal(result.cases.length, 9);
    for (const action of ["create", "update", "delete", "promote"]) {
      const pairs = result.cases.filter(c => c.action === action);
      assert.deepEqual(new Set(pairs.map(c => c.observedAllowed)), new Set([true, false]));
      assert.ok(pairs.every(c => c.stateMatches && c.status === "pass"));
    }
  });
