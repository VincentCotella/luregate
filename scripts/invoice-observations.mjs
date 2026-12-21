#!/usr/bin/env node
// Exports a single importable AccessObservation envelope from the trusted bundled invoices demo.
// Never accepts external targets or paths, never derives expectations, and never emits business
// values, raw payloads, or raw error messages.
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  classifySafeError,
  loadTrustedDemoAdapters,
  observeInvoiceScenario,
  VERIFY_DEMO_SCENARIOS,
} from "../packages/cli/dist/verify.js";
import { evaluateAccess } from "../packages/core/dist/index.js";

export const SCHEMA_VERSION = "0.1.0";
export const RULE_ID = "demo-invoices-read";
export const FIXTURE_ID = "invoices-v1";

const SCENARIO_SET = new Set(VERIFY_DEMO_SCENARIOS);
const USAGE = `Usage: node scripts/invoice-observations.mjs --scenario <${VERIFY_DEMO_SCENARIOS.join("|")}>`;
const FALLBACK_ERROR = Object.freeze({
  code: "OBSERVATIONS_EXPORT_FAILED",
  message: "Invoice observation export could not complete.",
});

export function parseArgs(argv) {
  let scenario;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (typeof arg !== "string") return { ok: false };
    if (arg === "--scenario") {
      if (scenario !== undefined || i + 1 >= argv.length) return { ok: false };
      scenario = argv[++i];
      continue;
    }
    if (arg.startsWith("--scenario=")) {
      if (scenario !== undefined) return { ok: false };
      scenario = arg.slice("--scenario=".length);
      continue;
    }
    return { ok: false };
  }
  if (typeof scenario !== "string" || !SCENARIO_SET.has(scenario)) {
    return { ok: false };
  }
  return { ok: true, scenario };
}

export async function runInvoiceObservations(argv = process.argv.slice(2), deps = {}) {
  const stdout = deps.stdout ?? process.stdout;
  const stderr = deps.stderr ?? process.stderr;
  const loadAdapters = deps.loadAdapters ?? (() => loadTrustedDemoAdapters());
  const observeScenario = deps.observeScenario ?? observeInvoiceScenario;

  const parsed = parseArgs(argv);
  if (!parsed.ok) {
    stderr.write(`invoice-observations: INVALID_ARGUMENTS: ${USAGE}\n`);
    return 2;
  }

  try {
    const adapters = await loadAdapters();
    const observations = await observeScenario(adapters, parsed.scenario);
    const verdict = evaluateAccess(adapters.rule, observations);
    if (
      verdict.ruleStatus !== "approved" ||
      verdict.ruleId !== RULE_ID ||
      !verdict.summary.complete ||
      verdict.status === "incomplete"
    ) {
      stderr.write(
        "invoice-observations: OBSERVATIONS_INCOMPLETE: Captured observations are incomplete or do not match the approved rule.\n",
      );
      return 2;
    }

    const envelope = {
      schemaVersion: SCHEMA_VERSION,
      ruleId: RULE_ID,
      fixtureId: FIXTURE_ID,
      revision: parsed.scenario,
      observations,
    };
    stdout.write(`${JSON.stringify(envelope, null, 2)}\n`);
    return 0;
  } catch (error) {
    const safe = classifySafeError(error, FALLBACK_ERROR);
    stderr.write(`invoice-observations: ${safe.code}: ${safe.message}\n`);
    return 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await runInvoiceObservations();
}
