import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import type { WorkspaceDetectionReport } from "@luregate/core";

const fixtures = resolve(import.meta.dirname, "../../../fixtures");
const manifest = JSON.parse(readFileSync(resolve(fixtures, "expectations.json"), "utf8")) as {
  fixtures: Array<{
    path: string;
    roots: Array<{ root: string; capabilities: Array<{ id: string; evidencePaths: string[] }> }>;
  }>;
};

for (const fixture of manifest.fixtures) {
  test(`init --json matches offline fixture ${fixture.path}`, () => {
    const stdout = execFileSync(process.execPath, [
      resolve(import.meta.dirname, "bin.js"), "init", resolve(fixtures, fixture.path), "--json",
    ], { encoding: "utf8" });
    const report: WorkspaceDetectionReport = JSON.parse(stdout).detection;
    assert.equal(report.stats.truncated, false);
    assert.deepEqual(report.ambiguities, []);
    const expected = new Map<string, Set<string>>();
    for (const root of fixture.roots) {
      for (const cap of root.capabilities) {
        // Infrastructure units are independently configurable within a fixture root.
        const unit = ["terraform", "kubernetes", "helm"].includes(cap.id)
          ? cap.evidencePaths[0]!.split("/").slice(0, -1).join("/") : root.root;
        // The fixture inventory also checks source/values files that detection need not open.
        expected.set(unit + ":" + cap.id, new Set(cap.evidencePaths.filter(
          path => !["app/main.py", "charts/edge-gateway/values.yaml"].includes(path),
        )));
      }
    }
    const actual = new Map<string, Set<string>>();
    for (const root of report.roots) {
      assert.ok(root.capabilities.length > 0);
      for (const cap of root.capabilities) {
        assert.equal(cap.status, "detected");
        assert.ok(["medium", "high"].includes(cap.confidence));
        assert.ok(cap.evidence.length > 0);
        for (const evidence of cap.evidence) {
          const ids: string[] = [];
          if (cap.id === "docker") {
            ids.push(evidence.kind === "compose" ? "docker-compose" : "docker");
          } else if (cap.id !== "postgresql") {
            ids.push(cap.id);
          } else {
            assert.ok(cap.evidence.some(e => e.kind === "migration"));
          }
          if (evidence.kind === "migration") ids.push("postgres-migrations");
          for (const id of ids) {
            const key = root.root + ":" + id;
            if (!actual.has(key)) actual.set(key, new Set());
            actual.get(key)!.add(evidence.path);
          }
        }
      }
    }
    assert.deepEqual([...actual.keys()].sort(), [...expected.keys()].sort());
    for (const [key, paths] of expected) {
      for (const path of paths) assert.ok(actual.get(key)?.has(path), key + " missing " + path);
    }
  });
}
