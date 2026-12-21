#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_CONFIG_FILENAME,
  formatTerminalReport,
  isScannerBinaryAvailable,
  loadConfig,
  runApiAuthChecks,
  runChecksAsync,
  styleAnsi,
  type ExternalScannerTool,
} from "@luregate/core";
import { flushOutputStreams, redactCliText } from "./agent-json.js";
import { runCheckCommand } from "./check.js";
import { runConfigCommand } from "./config.js";
import { runHooksCommand } from "./hooks.js";
import { runImportCommand } from "./import.js";
import { runInitCommand } from "./init.js";
import { runMcpCommand } from "./mcp.js";
import { runReleaseCommand } from "./release.js";
import { runVerifyCommand } from "./verify.js";
import { FULL_SCENARIO_CATALOG, getCatalogSummary } from "@luregate/catalog";
import {
  CANARY_MINT_TYPES,
  createDecoyServer,
  DecoyEngine,
  getScenarioEndpointLabel,
  getScenarioMountPaths,
  loadScenarioTemplatesFromDir,
  mintCanaryArtifact,
  SCENARIO_PACKS,
  selectScenariosForDeployment,
  SYNTHETIC_ARCHIVES,
  validateCatalog,
  type CanaryMintType,
  type ScenarioPackId,
} from "@luregate/decoy";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");

function printHelp(): void {
  console.log(`${styleAnsi("LUREGATE", "brand")} · Gate what ships. Lure what probes.

Usage:
  luregate init [dir] [--stack generic|supabase] [--table <name> --owner <column>] [--override <root>:enable|disable:<caps>|<root>:ignore] [--overrides-file <file>] [--cursor] [--claude] [--hook <native|pre-commit|husky|lefthook>] [--no-workflow] [--json] [--apply]
  luregate hooks install [dir] [--native] [--pre-commit] [--husky] [--lefthook] [--agents] [--claude] [--cursor] [--all-guidance] [--apply] [--json]
  luregate hooks uninstall [dir] [--native] [--pre-commit] [--husky] [--lefthook] [--agents] [--claude] [--cursor] [--all-guidance] [--all-hooks] [--all] [--apply] [--json]
  luregate hooks status [dir] [--json]
  luregate hooks run [dir] [--json | --markdown | --sarif] [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>] [--gitlab-sast-out <file>] [--config <path>]
  luregate config validate [dir] [--config <path>] [--json]
  luregate config schema [--version all|0.1.0|1.0]
  luregate config explain [dir] [--config <path>] [--root <path>] [--profile <name>] [--json]
  luregate config migrate [dir] [--config <path>] [--json]
  luregate check [dir] [--offline] [--staged] [--scanner-db-age <tool>:<max-ms|default>:<metadata-path>...] [--json | --markdown | --sarif] [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>] [--gitlab-sast-out <file>] [--config <path>]
  luregate import (--tool <tool> --input <file> | --from <tool>:<file>...) [--min-severity critical|high|medium] [--project <name>] [--json | --markdown | --sarif] [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>]
  luregate release attest --report <path> --release <version> [--config <path>] [--commit <sha>] [--decoy-file <path>] [--sign-key-env <ENV>] [--out <path>] [--json]
  luregate release verify --manifest <path> [--expect-release <version>] [--expect-policy-digest <sha256:...>] [--expect-report-digest <sha256:...>] [--max-age-ms <n>] [--require-decoy] [--expect-decoy-scenario <id>]... [--sign-key-env <ENV>] [--json]
  luregate doctor [dir]
  luregate ui [dir]  (local web interface, built-in offline checks only)
  luregate mcp --root <dir>  (optional local read-only offline MCP server over stdio)
  luregate self-test --url <url> [--expect-version <v>] [--secret <secret>]
  luregate exercise --url <url> [--secret <secret>]
  luregate catalog list [--pack <pack>] [--stack <stack>] [--limit <n>] [--json]
  luregate catalog stats [--json]
  luregate catalog validate [custom-dir]
  luregate catalog plan [--stack <s1,s2>] [--packs <p1,p2>] [--max <n>] [--json]
  luregate canary mint --type <type> [--url <decoy-url>] [--out <dir>] [--registry <file>] [--label <name>]
  luregate rule preview [--root <dir>] [--schema-root <relative>] [--app-root <relative>] --table <name> --route </api/path> [--json]
  luregate rule compare --rule <approved.json> --base <base.json> --head <head.json> [--json]
  luregate rule review --file <draft.json> [--confirm --reviewer <name> --save <new.json>] [--json]
  luregate compare --demo invoices [--base <commit> --head <commit> | --base-scenario <name> --head-scenario <name>] [--json | --markdown]
  luregate verify --demo invoices [--scenario correct|api-leak|database-leak|missing-owner|unexpected-field|deny-all] [--json]
  luregate demo
  luregate help

Use check --offline for local checks only. It blocks HTTP checks and external scanners.
Required checks blocked by offline mode count as incomplete.
Use --scanner-db-age once per configured scanner, e.g. trivy:86400000:db/metadata.json.
Paths are relative to the project. Offline and staged checks skip external scanners and metadata.

Exit codes for check:
  0  All checks passed
  1  Rule failed (delivery blocked)
  2  Incomplete check (missing config, migrations, required scanner, staging env, or report export error)`);
}

function checkCommandAvailable(cmd: string, args: string[]): { ok: boolean; detail: string } {
  const res = spawnSync(cmd, args, { encoding: "utf8" });
  if (res.error || res.status !== 0) {
    return { ok: false, detail: "not found" };
  }
  const firstLine = (res.stdout || res.stderr || "").trim().split(/\r?\n/)[0] ?? "available";
  return { ok: true, detail: firstLine };
}

function cmdDoctor(targetDir: string): number {
  const absDir = resolve(targetDir);
  console.log(`${styleAnsi("LUREGATE", "brand")} doctor · ${absDir}\n`);

  const checks: Array<{ name: string; ok: boolean; detail: string; required: boolean }> = [
    { name: "Node.js", ok: true, detail: process.version, required: true },
    { name: "Git", ...checkCommandAvailable("git", ["--version"]), required: true },
    { name: "Docker (for staging decoy / local DB)", ...checkCommandAvailable("docker", ["--version"]), required: false },
    { name: "psql (for live pgTAP)", ...checkCommandAvailable("psql", ["--version"]), required: false },
  ];

  const configResult = loadConfig(absDir);
  checks.push({
    name: `Config (${DEFAULT_CONFIG_FILENAME})`,
    ok: Boolean(configResult.config),
    detail: configResult.config
      ? `${configResult.config.projectName} (RLS: ${configResult.config.privateTables?.length ?? 0}, API routes: ${configResult.config.apiAuth?.routes.length ?? 0}, OSS scanners: ${configResult.config.scanners?.length ?? 0})`
      : configResult.error ?? "not found",
    required: true,
  });

  if (configResult.config?.migrationsDir && configResult.config.privateTables?.length) {
    const migPath = resolve(absDir, configResult.config.migrationsDir);
    checks.push({
      name: `SQL migrations (${configResult.config.migrationsDir})`,
      ok: existsSync(migPath),
      detail: existsSync(migPath) ? migPath : "directory not found",
      required: true,
    });
  }

  // Optional OSS scanner adapters detected on PATH
  const ossTools: ExternalScannerTool[] = ["gitleaks", "betterleaks", "trivy", "opengrep", "semgrep", "nuclei"];
  const detected = ossTools.filter((t) => isScannerBinaryAvailable(t));
  checks.push({
    name: "Detected OSS scanner adapters",
    ok: detected.length > 0,
    detail: detected.length > 0 ? detected.join(", ") : "none on PATH (built-in offline checks still run)",
    required: false,
  });

  let hasMissingRequired = false;
  for (const c of checks) {
    const badge = c.ok
      ? styleAnsi("✓ [OK]", "ok")
      : c.required
        ? styleAnsi("✕ [MISSING]", "fail")
        : styleAnsi("! [OPTIONAL]", "lure");
    if (!c.ok && c.required) hasMissingRequired = true;
    console.log(`${badge} ${c.name}: ${c.detail}`);
  }

  return hasMissingRequired ? 2 : 0;
}

function cmdInit(args: string[]): number {
  return runInitCommand(args);
}

async function cmdCheck(args: string[]): Promise<number> {
  return runCheckCommand(args);
}

async function cmdSelfTest(args: string[]): Promise<number> {
  let baseUrl = process.env.LUREGATE_DECOY_URL ?? "";
  let secret = process.env.LUREGATE_TEST_SECRET ?? "";
  let expectVersion: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--url") baseUrl = args[++i] ?? "";
    else if (arg === "--secret") secret = args[++i] ?? "";
    else if (arg === "--expect-version") expectVersion = args[++i];
  }

  if (!baseUrl || !secret) {
    console.error("Usage: luregate self-test --url <url> --secret <LUREGATE_TEST_SECRET> [--expect-version <v>]");
    return 2;
  }

  const normalized = baseUrl.replace(/\/+$/, "");
  try {
    const res = await fetch(`${normalized}/decoy/self-test`, {
      method: "POST",
      headers: { "x-luregate-test-secret": secret },
    });
    const data = (await res.json()) as {
      ok?: boolean;
      releaseVersion?: string;
      environment?: string;
      journeyId?: string;
      operationalAlertsEmitted?: number;
      error?: string;
    };

    if (!res.ok || !data.ok) {
      console.error(`${styleAnsi("✕ [FAIL]", "fail")} Self-test failed (HTTP ${res.status}): ${data.error ?? "invalid response"}`);
      return 1;
    }

    if (expectVersion && data.releaseVersion !== expectVersion) {
      console.error(
        `${styleAnsi("✕ [FAIL]", "fail")} Deployed version "${data.releaseVersion}" != expected "${expectVersion}"`,
      );
      return 1;
    }

    console.log(
      `${styleAnsi("✓ [OK]", "ok")} Decoy self-test passed · env=${data.environment} · v${data.releaseVersion} · journey #${data.journeyId} · operational channel untouched (${data.operationalAlertsEmitted ?? 0} op alerts)`,
    );
    return 0;
  } catch (err) {
    console.error(`${styleAnsi("✕ [FAIL]", "fail")} Unable to reach ${normalized}: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

async function cmdExercise(args: string[]): Promise<number> {
  let baseUrl = process.env.LUREGATE_DECOY_URL ?? "";
  let secret = process.env.LUREGATE_TEST_SECRET ?? "";

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--url") baseUrl = args[++i] ?? "";
    else if (arg === "--secret") secret = args[++i] ?? "";
  }

  if (!baseUrl || !secret) {
    console.error("Usage: luregate exercise --url <url> --secret <LUREGATE_TEST_SECRET>");
    return 2;
  }

  const normalized = baseUrl.replace(/\/+$/, "");
  try {
    const res = await fetch(`${normalized}/decoy/exercise`, {
      method: "POST",
      headers: { "x-luregate-test-secret": secret },
    });
    const data = (await res.json()) as {
      ok?: boolean;
      journeyId?: string;
      delivery?: { attempted: boolean; delivered: boolean; error?: string };
      error?: string;
    };

    if (!res.ok || !data.ok) {
      console.error(`${styleAnsi("✕ [FAIL]", "fail")} Exercise rejected (HTTP ${res.status}): ${data.error ?? "error"}`);
      return 1;
    }

    const deliveryNote = data.delivery?.attempted
      ? data.delivery.delivered
        ? "webhook delivered — confirm human receipt on your operational channel."
        : `webhook failed (${data.delivery.error ?? "error"}) — operational channel unverified.`
      : "no webhook configured (local inbox only) — operational channel unverified.";

    console.log(
      `${styleAnsi("◈ [EXERCISE]", "lure")} EXERCISE alert sent (#${data.journeyId}) · ${deliveryNote}`,
    );
    return 0;
  } catch (err) {
    console.error(`${styleAnsi("✕ [FAIL]", "fail")} Unable to reach ${normalized}: ${err instanceof Error ? err.message : String(err)}`);
    return 1;
  }
}

async function cmdDemo(): Promise<number> {
  const demoRoot = resolve(REPO_ROOT, "examples/demo-invoices/revisions");
  const scenarios = [
    {
      label: "1/5 · Broken revision (permissive RLS + service_role leaked via NEXT_PUBLIC_)",
      dir: resolve(demoRoot, "01-broken-rls"),
      expected: "fail" as const,
    },
    {
      label: "2/5 · Deny-all revision (RLS enabled with no SELECT policy)",
      dir: resolve(demoRoot, "02-deny-all-rls"),
      expected: "fail" as const,
    },
    {
      label: "3/5 · Fixed revision (auth.uid() = user_id + publishable anon key only)",
      dir: resolve(demoRoot, "03-fixed-rls"),
      expected: "pass" as const,
    },
  ];

  console.log(`${styleAnsi("LUREGATE", "brand")} · Local demo (static SQL + secrets + HTTP status checks + live Decoy)\n`);

  let allMatchedExpectation = true;
  for (const s of scenarios) {
    console.log(`--- ${s.label} ---`);
    const report = await runChecksAsync({ targetDir: s.dir });
    console.log(formatTerminalReport(report));
    console.log("");
    if (report.overallStatus !== s.expected) {
      allMatchedExpectation = false;
      console.error(`[DEMO ERROR] Expected "${s.expected}", got "${report.overallStatus}"`);
    }
  }

  // Stage 4/5: Universal HTTP API BOLA/IDOR check (works with any backend, no Supabase needed)
  console.log("--- 4/5 · HTTP status checks on a local API (response bodies are not inspected) ---");
  const apiServer = createServer((req, res) => {
    const auth = req.headers.authorization ?? "";
    if (req.url === "/api/invoices/alice-broken") {
      // Simulates BOLA bug: checks logged-in user, forgets owner check!
      if (!auth.startsWith("Bearer ")) {
        res.writeHead(401).end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ id: "alice-broken" }));
      return;
    }
    if (req.url === "/api/invoices/alice-fixed") {
      if (auth === "Bearer token-alice") {
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ id: "alice-fixed" }));
      } else {
        res.writeHead(403).end();
      }
      return;
    }
    res.writeHead(404).end();
  });

  await new Promise<void>((r) => apiServer.listen(0, "127.0.0.1", () => r()));
  try {
    const apiAddr = apiServer.address() as AddressInfo;
    const apiFindings = await runApiAuthChecks({
      baseUrl: `http://127.0.0.1:${apiAddr.port}`,
      aliceToken: "token-alice",
      bobToken: "token-bob",
      routes: [
        { name: "GET /api/invoices/alice-broken", path: "/api/invoices/alice-broken", owner: "alice" },
        { name: "GET /api/invoices/alice-fixed", path: "/api/invoices/alice-fixed", owner: "alice" },
      ],
    });
    for (const f of apiFindings) {
      const badge = f.status === "pass" ? styleAnsi("✓ [OK]", "ok") : styleAnsi("✕ [FAIL]", "fail");
      console.log(`${badge} ${f.ruleId} · ${f.title}`);
      console.log(`    ${f.summary}`);
    }
    console.log("");
    if (
      !apiFindings.some((f) => f.ruleId === "AUTH-02" && f.status === "fail") ||
      !apiFindings.some((f) => f.ruleId === "AUTH-OK" && f.status === "pass")
    ) {
      allMatchedExpectation = false;
    }
  } finally {
    await new Promise<void>((r) => apiServer.close(() => r()));
  }

  // Stage 5/5: Live interactive decoy
  console.log("--- 5/5 · Live interactive decoy (Archived Export · 10x replay -> 1 alert) ---");
  const testSecret = "demo-local-secret";
  const engine = new DecoyEngine({
    enabled: true,
    environment: "staging-demo",
    releaseVersion: "0.1.0-demo",
    testSecret,
    enableLocalInbox: true,
  });
  const server = createDecoyServer(engine);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const addr = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${addr.port}`;

    await fetch(`${base}/decoy/export-archive`, { headers: { accept: "application/json" } });
    const selfTestRes = await fetch(`${base}/decoy/self-test`, {
      method: "POST",
      headers: { "x-luregate-test-secret": testSecret },
    });
    const selfTestJson = (await selfTestRes.json()) as { ok: boolean; operationalAlertsEmitted: number };

    const reqRes = await fetch(`${base}/decoy/export-archive/request`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ archiveId: SYNTHETIC_ARCHIVES[0]!.id }),
    });
    const { receiptToken } = (await reqRes.json()) as { receiptToken: string };

    for (let i = 0; i < 10; i++) {
      await fetch(`${base}/decoy/export-archive/redeem`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ receiptToken }),
      });
    }

    const stats = engine.getStats();
    const alert = engine.getOperationalInbox()[0];

    if (
      !selfTestJson.ok ||
      selfTestJson.operationalAlertsEmitted !== 0 ||
      stats.operationalAlertsEmitted !== 1 ||
      stats.dedupSuppressed !== 9 ||
      !alert
    ) {
      allMatchedExpectation = false;
      console.error("[DEMO ERROR] Unexpected decoy behavior:", stats);
    } else {
      console.log(
        `${styleAnsi("◈ [LURE]", "lure")} ${alert.environment} · Archived Export · To qualify (v${alert.releaseVersion} · Journey #${alert.journeyId})`,
      );
      console.log(`    Timeline: ${alert.timeline.map((e) => e.stage).join(" -> ")}`);
      console.log(
        `    Deduplication: 10 receipt replays -> ${stats.operationalAlertsEmitted} alert emitted (${stats.dedupSuppressed} duplicates suppressed).`,
      );
      console.log(
        `    Isolation: simple notice view (0 alerts) · CI self-test (${stats.testAlertsEmitted} test, 0 op).`,
      );
      console.log(`    ${styleAnsi("✓", "ok")} ${alert.note}\n`);
    }
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }

  if (allMatchedExpectation) {
    console.log(
      `${styleAnsi("✓ [OK]", "ok")} All 5 stages matched expectations for static SQL, secrets, HTTP status codes and live Decoy.`,
    );
    return 0;
  }
  return 1;
}

function cmdCanary(args: string[]): number {
  const sub = args[0] ?? "mint";
  if (sub !== "mint") {
    console.error(`Unknown canary subcommand: "${sub}". Usage: luregate canary mint --type <type>`);
    return 2;
  }

  let type: CanaryMintType | undefined;
  let decoyBaseUrl = "http://127.0.0.1:4040";
  let outDir = "./decoy-artifacts";
  let registryFile = "./.luregate/canary-hashes.json";
  let label: string | undefined;
  let dnsZone: string | undefined;

  for (let i = 1; i < args.length; i++) {
    const a = args[i];
    if (!a) continue;
    if (a === "--type") {
      const v = args[++i];
      if (v && CANARY_MINT_TYPES.includes(v as CanaryMintType)) type = v as CanaryMintType;
    } else if (a === "--url") {
      decoyBaseUrl = args[++i] ?? decoyBaseUrl;
    } else if (a === "--out") {
      outDir = args[++i] ?? outDir;
    } else if (a === "--registry") {
      registryFile = args[++i] ?? registryFile;
    } else if (a === "--label") {
      label = args[++i];
    } else if (a === "--zone") {
      dnsZone = args[++i];
    }
  }

  if (!type) {
    console.error(`Missing or invalid --type. Supported: ${CANARY_MINT_TYPES.join(", ")}`);
    return 2;
  }

  const minted = mintCanaryArtifact({
    type,
    decoyBaseUrl,
    outDir,
    registryFile,
    label,
    dnsZone,
  });

  console.log(`${styleAnsi("✓ [OK]", "ok")} Minted canary artifact (${minted.artifactType})`);
  console.log(`  Artifact ID : ${minted.artifactId}`);
  console.log(`  File written: ${minted.artifactPath}`);
  console.log(`  Hash registry: ${minted.registryFile} (SHA-256 only, zero plaintext stored)`);
  console.log(`  Token hash  : ${minted.tokenHash.slice(0, 16)}...`);
  return 0;
}

function cmdCatalog(args: string[]): number {
  const sub = args[0] ?? "list";
  const rest = args.slice(1);
  let packFilter: ScenarioPackId | undefined;
  let stacks: string[] | undefined;
  let packs: ScenarioPackId[] | undefined;
  let maxActive = 16;
  let limit = 40;
  let asJson = false;
  let customDir: string | undefined;

  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (!a) continue;
    if (a === "--json") asJson = true;
    else if (a === "--pack") {
      const v = rest[++i];
      if (v && SCENARIO_PACKS.includes(v as ScenarioPackId)) packFilter = v as ScenarioPackId;
    } else if (a === "--packs") {
      const v = rest[++i];
      if (v) {
        packs = v
          .split(",")
          .map((s) => s.trim())
          .filter((p): p is ScenarioPackId => SCENARIO_PACKS.includes(p as ScenarioPackId));
      }
    } else if (a === "--stack" || a === "--stacks") {
      const v = rest[++i];
      if (v) stacks = v.split(",").map((s) => s.trim()).filter(Boolean);
    } else if (a === "--max") {
      const n = Number(rest[++i]);
      if (Number.isInteger(n) && n >= 1) maxActive = n;
    } else if (a === "--limit") {
      const n = Number(rest[++i]);
      if (Number.isInteger(n) && n >= 1) limit = n;
    } else if (!a.startsWith("-")) {
      customDir = a;
    }
  }

  if (sub === "stats") {
    const summary = getCatalogSummary();
    if (asJson) {
      console.log(JSON.stringify(summary, null, 2));
      return 0;
    }
    console.log(`${styleAnsi("LUREGATE", "brand")} catalog stats · ${summary.total} scenarios\n`);
    console.log("  By pack:");
    for (const [k, v] of Object.entries(summary.byPack)) {
      console.log(`    ${k.padEnd(16)} ${v}`);
    }
    console.log("\n  By zero-dep engine:");
    for (const [k, v] of Object.entries(summary.byEngine)) {
      console.log(`    ${k.padEnd(24)} ${v}`);
    }
    return 0;
  }

  if (sub === "validate") {
    const extra = customDir ? loadScenarioTemplatesFromDir(customDir) : { templates: [], errors: [] };
    const result = validateCatalog([...FULL_SCENARIO_CATALOG, ...extra.templates]);
    const allErrors = [...extra.errors, ...result.errors];
    if (asJson) {
      console.log(JSON.stringify({ ok: allErrors.length === 0, total: result.total, errors: allErrors }, null, 2));
    } else if (allErrors.length === 0) {
      console.log(
        `${styleAnsi("✓ [OK]", "ok")} Catalog valid · ${result.total} declarative scenarios verified against Zero-FP schema.`,
      );
    } else {
      console.log(`${styleAnsi("✕ [FAIL]", "fail")} Catalog validation failed (${allErrors.length} error(s)):`);
      for (const e of allErrors) {
        console.log(`  - ${e.scenarioId} [${e.field}]: ${e.message}`);
      }
    }
    return allErrors.length === 0 ? 0 : 1;
  }

  if (sub === "plan") {
    const selection = selectScenariosForDeployment(FULL_SCENARIO_CATALOG, {
      packs,
      stacks,
      maxActive,
    });
    if (asJson) {
      console.log(
        JSON.stringify(
          {
            selectedCount: selection.selected.length,
            skippedForCollision: selection.skippedForCollision,
            scenarios: selection.selected.map((s) => ({
              id: s.id,
              pack: s.pack,
              engine: s.engine,
              paths: getScenarioMountPaths(s),
              endpoint: getScenarioEndpointLabel(s),
            })),
          },
          null,
          2,
        ),
      );
      return 0;
    }
    console.log(
      `${styleAnsi("LUREGATE", "brand")} catalog plan · ${selection.selected.length} collision-free scenarios from ${FULL_SCENARIO_CATALOG.length} (stacks: ${stacks?.join(",") ?? "all"}, packs: ${packs?.join(",") ?? "all"})\n`,
    );
    for (const s of selection.selected) {
      console.log(`  ${styleAnsi("◈", "lure")} [${s.pack}] ${s.id} (${s.engine}) -> ${getScenarioEndpointLabel(s)}`);
    }
    if (selection.skippedForCollision.length > 0) {
      console.log(`\n  Skipped for route collision: ${selection.skippedForCollision.length}`);
    }
    return 0;
  }

  // Default: list
  const filtered = FULL_SCENARIO_CATALOG.filter((s) => {
    if (packFilter && s.pack !== packFilter) return false;
    if (stacks?.length && !stacks.some((st) => s.stacks.includes(st.toLowerCase()))) return false;
    return true;
  });

  if (asJson) {
    console.log(JSON.stringify({ total: filtered.length, scenarios: filtered }, null, 2));
    return 0;
  }

  const shown = filtered.slice(0, limit);
  console.log(
    `${styleAnsi("LUREGATE", "brand")} catalog · showing ${shown.length}/${filtered.length} scenarios (use --limit or --json for all)\n`,
  );
  for (const s of shown) {
    console.log(`  [${s.pack.padEnd(14)}] ${s.id.padEnd(36)} ${s.engine.padEnd(23)} ${getScenarioEndpointLabel(s)}`);
  }
  return 0;
}

async function dispatch(command: string | undefined, rest: string[]): Promise<number> {
  if (!command || command === "help" || command === "--help" || command === "-h") {
    printHelp();
    return 0;
  }

  if (command === "doctor") {
    return cmdDoctor(rest[0] ?? ".");
  }

  if (command === "ui") {
    const { runUiCommand } = await import("./ui.js");
    return runUiCommand(rest);
  }

  if (command === "mcp") {
    return runMcpCommand(rest);
  }

  if (command === "init") {
    return cmdInit(rest);
  }

  if (command === "hooks") {
    return runHooksCommand(rest);
  }

  if (command === "config") {
    return runConfigCommand(rest);
  }

  if (command === "check") {
    return cmdCheck(rest);
  }

  if (command === "import") {
    return runImportCommand(rest);
  }

  if (command === "release") {
    return runReleaseCommand(rest);
  }

  if (command === "self-test") {
    return cmdSelfTest(rest);
  }

  if (command === "exercise") {
    return cmdExercise(rest);
  }

  if (command === "catalog") {
    return cmdCatalog(rest);
  }

  if (command === "canary") {
    return cmdCanary(rest);
  }

  if (command === "rule") {
    const { runRuleCommand } = await import("./rule.js");
    return runRuleCommand(rest);
  }

  if (command === "compare") {
    const { runCompareCommand } = await import("./compare.js");
    return runCompareCommand(rest);
  }

  if (command === "verify") {
    return runVerifyCommand(rest);
  }

  if (command === "demo") {
    return cmdDemo();
  }

  console.error(`Unknown command: "${redactCliText(command)}". Run "luregate help" for usage.`);
  return 2;
}

async function main(): Promise<void> {
  const [, , command, ...rest] = process.argv;
  let exitCode = 0;

  try {
    exitCode = await dispatch(command, rest);
  } catch (error) {
    const safeMessage = redactCliText(error instanceof Error ? error.message : String(error));
    console.error(`luregate: ${safeMessage}`);
    exitCode = 2;
  }

  process.exitCode = exitCode;
  await flushOutputStreams();
}

void main();
