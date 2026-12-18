#!/usr/bin/env node
// Offline measurement of the three native Gate checks on labeled synthetic inputs.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { runChecksAsync } from "@luregate/core";

const kinds = { secrets: "secret-scan", rls: "static-sql", "api-auth": "http-status" };
const inputErrors = { secrets: "SEC-00", rls: "RLS-00", "api-auth": "AUTH-00" };
const passes = { secrets: "SEC-OK", rls: "RLS-OK", "api-auth": "AUTH-OK" };

// Each label represents one issue per rule in a single case. An extra copy at
// the same location is a duplicate. Another location is a separate prediction.
export function scoreCase(fixture, report) {
  const { id, check, expected, incomplete = false } = fixture;
  const findings = report.findings;
  const result = {
    id, check, label: incomplete ? "incomplete" : expected.length ? "seeded" : "clean",
    expected, observed: findings.map((f) => f.ruleId), verdict: report.overallStatus,
  };
  if (incomplete) {
    const matched = report.overallStatus === "incomplete" && findings.length === 1 && findings[0].category === check &&
      findings[0].ruleId === inputErrors[check] && findings[0].status === "incomplete";
    return { ...result, outcome: matched ? "incomplete" : "unexpected" };
  }

  const ran = report.coverage?.some((c) => c.kind === kinds[check] && c.status === "ran");
  const failed = findings.filter((f) => f.status === "fail");
  const validStatus = failed.length
    ? report.overallStatus === "fail" && failed.length === findings.length
    : report.overallStatus === "pass" && findings.length === 1 &&
      findings[0].status === "pass" && findings[0].ruleId === passes[check];
  if (!ran || !validStatus || findings.some((f) => f.category !== check)) {
    return { ...result, outcome: "unexpected" };
  }

  const missing = new Set(expected);
  const seen = new Set();
  const falsePositives = [];
  const duplicates = [];
  for (const { ruleId, file, line } of failed) {
    const key = JSON.stringify([ruleId, file, line]);
    if (seen.has(key)) duplicates.push(ruleId);
    else if (!missing.delete(ruleId)) falsePositives.push(ruleId);
    seen.add(key);
  }
  return { ...result, outcome: "scored", falsePositives, missed: [...missing], duplicates };
}

function localPath(root, path) {
  const target = resolve(root, path);
  const rel = relative(root, target);
  if (rel === ".." || rel.startsWith(".." + sep)) throw new Error("Fixture path escapes the temporary directory");
  return target;
}

export async function measureCase(fixture) {
  const { id, check, files, config, http } = fixture;
  if (config.scanners?.length) throw new Error("The native benchmark does not run external tools");
  const targetDir = mkdtempSync(join(tmpdir(), "luregate-accuracy-"));
  try {
    for (const path of [config.migrationsDir, ...(config.secrets?.scanPaths ?? config.scanPaths ?? [])]) {
      if (path !== undefined) localPath(targetDir, path);
    }
    for (const [path, content] of Object.entries(files ?? {})) {
      const file = localPath(targetDir, path);
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, content, { flag: "wx" });
    }
    writeFileSync(join(targetDir, "luregate.config.json"), JSON.stringify({
      ...config, projectName: id, schemaVersion: "0.1.0",
    }), { flag: "wx" });

    const calls = [];
    const report = await runChecksAsync({
      targetDir,
      env: http ? {
        LUREGATE_STAGING_URL: "https://fixture.invalid",
        LUREGATE_ALICE_TOKEN: "fixture-alice",
        LUREGATE_BOB_TOKEN: "fixture-bob",
      } : {},
      fetchFn: async (_url, init) => {
        const auth = new Headers(init.headers).get("authorization");
        const identity = auth === "Bearer fixture-alice" ? "owner" :
          auth === "Bearer fixture-bob" ? "other" : auth === null ? "anonymous" : "unknown";
        calls.push(identity);
        if (!Number.isInteger(http?.[identity])) throw new Error("Missing synthetic HTTP status");
        return new Response(null, { status: http[identity] });
      },
    });
    if (calls.sort().join(",") !== (http ? "anonymous,other,owner" : "")) {
      throw new Error(`Unexpected HTTP probes for ${id} (${check})`);
    }
    return scoreCase(fixture, report);
  } finally {
    rmSync(targetDir, { recursive: true, force: true });
  }
}

export function summarize(results) {
  const totals = {};
  for (const result of results) {
    const row = totals[result.check] ??= {
      clean: 0, seeded: 0, expectedFindings: 0, falsePositives: 0,
      missed: 0, duplicates: 0, incomplete: 0, unexpected: 0,
    };
    if (result.outcome !== "scored") {
      row[result.outcome]++;
      continue;
    }
    row[result.label]++;
    row.expectedFindings += result.expected.length;
    row.falsePositives += result.falsePositives.length;
    row.missed += result.missed.length;
    row.duplicates += result.duplicates.length;
  }
  return totals;
}

export async function benchmark(cases) {
  if (!cases.length || new Set(cases.map((c) => c.id)).size !== cases.length) {
    throw new Error("Expected a nonempty corpus with unique case IDs");
  }
  const results = [];
  for (const fixture of cases) results.push(await measureCase(fixture));
  return { schemaVersion: 1, totals: summarize(results), results };
}

if (process.argv[1] && resolve(process.argv[1]) === import.meta.filename) {
  const { cases } = await import("./accuracy/cases.mjs");
  const report = await benchmark(cases);
  console.log(JSON.stringify(report, null, 2));
  if (report.results.some((r) => r.outcome === "unexpected")) process.exitCode = 2;
}
