import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { FINGERPRINT_ALGORITHM } from "../packages/core/dist/ci-ingestion.js";

const REPO_ROOT = resolve(fileURLToPath(new URL(".", import.meta.url)), "..");
const CLI_BIN = resolve(REPO_ROOT, "packages/cli/dist/bin.js");
const VERIFIER_SCRIPT = resolve(REPO_ROOT, "scripts/verify-ci-exports.mjs");

// Assembled at runtime so literal secret tokens never appear in source.
const SYNTHETIC_SECRET_STRIPE = ["sk", "live", "CiExportParityFakeSecret123456"].join("_");
const SYNTHETIC_SECRET_SUPABASE = ["sb", "secret", "CiExportParityFake987654321"].join("_");
const SYNTHETIC_SECRET_GH = ["ghp", "CiExportParityFakeToken0123456789abcdef"].join("_");

function makeTempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeFixtureProject(dir, options = {}) {
  const {
    brokenInvoicesRls = true,
    brokenOrdersRls = false,
    seedStripeSecret = false,
    seedSupabaseSecret = false,
    projectName = "ci-export-parity-fixture",
  } = options;

  mkdirSync(join(dir, "supabase/migrations"), { recursive: true });
  mkdirSync(join(dir, "src"), { recursive: true });

  const privateTables = [
    { table: "invoices", schema: "public", ownerColumn: "user_id", label: "invoices" },
  ];
  if (brokenOrdersRls) {
    privateTables.push({
      table: "orders",
      schema: "public",
      ownerColumn: "user_id",
      label: "orders",
    });
  }

  writeFileSync(
    join(dir, "luregate.config.json"),
    JSON.stringify(
      {
        schemaVersion: "0.1.0",
        projectName,
        migrationsDir: "supabase/migrations",
        privateTables,
      },
      null,
      2,
    ),
    "utf8",
  );

  const invoiceSql = brokenInvoicesRls
    ? `create table public.invoices (
  id uuid primary key,
  user_id uuid not null
);
alter table public.invoices enable row level security;
create policy "allow_all_select" on public.invoices for select using (true);
`
    : `create table public.invoices (
  id uuid primary key,
  user_id uuid not null
);
alter table public.invoices enable row level security;
create policy "owner_select" on public.invoices for select using (auth.uid() = user_id);
`;

  writeFileSync(join(dir, "supabase/migrations/001_invoices.sql"), invoiceSql, "utf8");

  if (brokenOrdersRls) {
    writeFileSync(
      join(dir, "supabase/migrations/002_orders.sql"),
      `create table public.orders (
  id uuid primary key,
  user_id uuid not null
);
alter table public.orders enable row level security;
create policy "orders_open_read" on public.orders for select using (true);
`,
      "utf8",
    );
  }

  const configLines = ["export const appConfig = { mode: 'synthetic' };"];
  if (seedStripeSecret) {
    configLines.push(`export const STRIPE_KEY = "${SYNTHETIC_SECRET_STRIPE}";`);
  }
  writeFileSync(join(dir, "src/config.ts"), `${configLines.join("\n")}\n`, "utf8");

  if (seedSupabaseSecret) {
    writeFileSync(
      join(dir, "src/server.ts"),
      `export const SERVER_KEY = "${SYNTHETIC_SECRET_SUPABASE}";\n`,
      "utf8",
    );
  }
}

function runCliExport(projectDir, outDir) {
  mkdirSync(outDir, { recursive: true });
  const paths = {
    sarif: join(outDir, "luregate.sarif"),
    gitlab: join(outDir, "gl-sast-report.json"),
    markdown: join(outDir, "report.md"),
    reportJson: join(outDir, "report.json"),
  };

  const res = spawnSync(
    process.execPath,
    [
      CLI_BIN,
      "check",
      "--offline",
      projectDir,
      "--json",
      "--sarif-out",
      paths.sarif,
      "--gitlab-sast-out",
      paths.gitlab,
      "--markdown-out",
      paths.markdown,
      "--json-out",
      paths.reportJson,
    ],
    { encoding: "utf8" },
  );

  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
    paths,
  };
}

function runVerifier(args) {
  const res = spawnSync(process.execPath, [VERIFIER_SCRIPT, ...args], {
    encoding: "utf8",
  });
  let json = null;
  if (args.includes("--json") && res.stdout.trim()) {
    json = JSON.parse(res.stdout);
  }
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
    json,
  };
}

test("single-execution offline CLI export produces valid, secret-free SARIF, GitLab SAST, Markdown, and JSON with fingerprint parity", () => {
  const root = makeTempDir("luregate-ci-export-single-");
  try {
    const projectDir = join(root, "app");
    const outDir = join(root, "out");
    writeFixtureProject(projectDir, {
      brokenInvoicesRls: true,
      seedStripeSecret: true,
    });

    const cliRun = runCliExport(projectDir, outDir);
    assert.equal(cliRun.status, 1, `Expected exit 1 for failing fixture, got ${cliRun.status}: ${cliRun.stderr}`);

    // Confirm stdout --json and --json-out both match valid report content and contain no raw secret.
    assert.ok(!cliRun.stdout.includes(SYNTHETIC_SECRET_STRIPE));
    assert.ok(!cliRun.stderr.includes(SYNTHETIC_SECRET_STRIPE));

    for (const [label, filePath] of Object.entries(cliRun.paths)) {
      const content = readFileSync(filePath, "utf8");
      assert.ok(content.trim().length > 0, `${label} output must be non-empty`);
      assert.ok(
        !content.includes(SYNTHETIC_SECRET_STRIPE),
        `${label} output must not contain the raw synthetic secret`,
      );
      assert.ok(
        !content.includes(projectDir) || label === "reportJson",
        `${label} output must not leak the host checkout directory`,
      );
    }

    const sarif = JSON.parse(readFileSync(cliRun.paths.sarif, "utf8"));
    const gitlab = JSON.parse(readFileSync(cliRun.paths.gitlab, "utf8"));
    const sarifFps = sarif.runs[0].results.map((r) => r.partialFingerprints[FINGERPRINT_ALGORITHM]);
    const gitlabFps = gitlab.vulnerabilities.map((v) => v.cve);
    const gitlabIdentFps = gitlab.vulnerabilities.map(
      (v) => v.identifiers.find((i) => i.type === "luregate_fingerprint")?.value,
    );

    assert.ok(sarifFps.length >= 2, "Expected at least RLS + secret findings");
    for (const fp of sarifFps) {
      assert.match(fp, /^[0-9a-f]{64}$/);
    }
    assert.deepEqual([...sarifFps].sort(), [...gitlabFps].sort());
    assert.deepEqual([...gitlabFps].sort(), [...gitlabIdentFps].sort());

    const verify = runVerifier([
      "--sarif",
      cliRun.paths.sarif,
      "--gitlab",
      cliRun.paths.gitlab,
      "--markdown",
      cliRun.paths.markdown,
      "--report-json",
      cliRun.paths.reportJson,
      "--json",
    ]);

    assert.equal(verify.status, 0, JSON.stringify(verify.json, null, 2));
    assert.equal(verify.json.ok, true);
    assert.equal(verify.json.fingerprintAlgorithm, FINGERPRINT_ALGORITHM);
    assert.equal(verify.json.parity.current.matched, true);
    assert.equal(verify.json.parity.current.sarifFailCount, sarifFps.length);
    assert.equal(verify.json.parity.current.gitlabVulnerabilityCount, gitlabFps.length);
    assert.deepEqual(verify.json.errors, []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("repeated offline CLI runs from separate checkout directories produce identical stable fingerprints", () => {
  const root = makeTempDir("luregate-ci-export-stable-");
  try {
    const checkoutA = join(root, "checkout-alpha");
    const checkoutB = join(root, "checkout-beta");
    writeFixtureProject(checkoutA, {
      brokenInvoicesRls: true,
      seedStripeSecret: true,
    });
    writeFixtureProject(checkoutB, {
      brokenInvoicesRls: true,
      seedStripeSecret: true,
    });

    const runA = runCliExport(checkoutA, join(root, "out-a"));
    const runB = runCliExport(checkoutB, join(root, "out-b"));
    assert.equal(runA.status, 1);
    assert.equal(runB.status, 1);

    const verify = runVerifier([
      "--previous-sarif",
      runA.paths.sarif,
      "--previous-gitlab",
      runA.paths.gitlab,
      "--sarif",
      runB.paths.sarif,
      "--gitlab",
      runB.paths.gitlab,
      "--markdown",
      runB.paths.markdown,
      "--report-json",
      runB.paths.reportJson,
      "--expect-stable",
      "--json",
    ]);

    assert.equal(verify.status, 0, JSON.stringify(verify.json, null, 2));
    assert.equal(verify.json.ok, true);
    assert.equal(verify.json.reimport.sarif.stable, true);
    assert.equal(verify.json.reimport.gitlab.stable, true);
    assert.equal(verify.json.reimport.sarif.deduplicated.length, verify.json.parity.current.sarifFailCount);
    assert.deepEqual(verify.json.reimport.sarif.opened, []);
    assert.deepEqual(verify.json.reimport.sarif.closed, []);
    assert.deepEqual(verify.json.reimport.gitlab.deduplicated, verify.json.reimport.sarif.deduplicated);
    assert.deepEqual(verify.json.reimport.gitlab.opened, []);
    assert.deepEqual(verify.json.reimport.gitlab.closed, []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("DefectDojo-style reimport accurately tracks deduplicated, opened, and closed findings across revisions", () => {
  const root = makeTempDir("luregate-ci-export-reimport-");
  try {
    const baselineDir = join(root, "baseline");
    const evolvedDir = join(root, "evolved");
    const fixedDir = join(root, "fixed");

    writeFixtureProject(baselineDir, {
      brokenInvoicesRls: true,
      brokenOrdersRls: false,
      seedStripeSecret: true,
    });
    writeFixtureProject(evolvedDir, {
      brokenInvoicesRls: true,
      brokenOrdersRls: true,
      seedStripeSecret: false,
    });
    writeFixtureProject(fixedDir, {
      brokenInvoicesRls: false,
      brokenOrdersRls: false,
      seedStripeSecret: false,
    });

    const baselineRun = runCliExport(baselineDir, join(root, "out-baseline"));
    const evolvedRun = runCliExport(evolvedDir, join(root, "out-evolved"));
    const fixedRun = runCliExport(fixedDir, join(root, "out-fixed"));

    assert.equal(baselineRun.status, 1);
    assert.equal(evolvedRun.status, 1);
    assert.equal(fixedRun.status, 0, `Expected clean fixed copy to pass, got ${fixedRun.status}: ${fixedRun.stderr}`);

    // Evolved: invoices RLS stays deduplicated, Stripe secret is closed, orders RLS is opened.
    const evolvedVerify = runVerifier([
      "--previous-sarif",
      baselineRun.paths.sarif,
      "--previous-gitlab",
      baselineRun.paths.gitlab,
      "--sarif",
      evolvedRun.paths.sarif,
      "--gitlab",
      evolvedRun.paths.gitlab,
      "--json",
    ]);

    assert.equal(evolvedVerify.status, 0, JSON.stringify(evolvedVerify.json, null, 2));
    assert.equal(evolvedVerify.json.ok, true);
    assert.equal(evolvedVerify.json.reimport.sarif.stable, false);
    assert.equal(evolvedVerify.json.reimport.sarif.deduplicated.length, 1);
    assert.equal(evolvedVerify.json.reimport.sarif.closed.length, 1);
    assert.equal(evolvedVerify.json.reimport.sarif.opened.length, 1);
    assert.deepEqual(evolvedVerify.json.reimport.gitlab, evolvedVerify.json.reimport.sarif);

    // Same evolved comparison with --expect-stable must fail closed (exit 1).
    const driftFail = runVerifier([
      "--previous-sarif",
      baselineRun.paths.sarif,
      "--previous-gitlab",
      baselineRun.paths.gitlab,
      "--sarif",
      evolvedRun.paths.sarif,
      "--gitlab",
      evolvedRun.paths.gitlab,
      "--expect-stable",
      "--json",
    ]);
    assert.equal(driftFail.status, 1);
    assert.ok(driftFail.json.errors.some((e) => e.code === "FINGERPRINT_DRIFT"));

    // Fixed: all baseline findings are closed, zero opened, zero deduplicated.
    const fixedVerify = runVerifier([
      "--previous-sarif",
      baselineRun.paths.sarif,
      "--previous-gitlab",
      baselineRun.paths.gitlab,
      "--sarif",
      fixedRun.paths.sarif,
      "--gitlab",
      fixedRun.paths.gitlab,
      "--markdown",
      fixedRun.paths.markdown,
      "--report-json",
      fixedRun.paths.reportJson,
      "--json",
    ]);

    assert.equal(fixedVerify.status, 0, JSON.stringify(fixedVerify.json, null, 2));
    assert.equal(fixedVerify.json.reimport.sarif.deduplicated.length, 0);
    assert.equal(fixedVerify.json.reimport.sarif.opened.length, 0);
    assert.equal(
      fixedVerify.json.reimport.sarif.closed.length,
      evolvedVerify.json.reimport.sarif.baselineCount,
    );
    assert.deepEqual(fixedVerify.json.reimport.gitlab, fixedVerify.json.reimport.sarif);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("fails closed on tampered fingerprints, raw secret leaks, symlinks, and invalid JSON without echoing secrets", () => {
  const root = makeTempDir("luregate-ci-export-neg-");
  try {
    const projectDir = join(root, "app");
    writeFixtureProject(projectDir, {
      brokenInvoicesRls: true,
      seedStripeSecret: true,
    });
    const baseRun = runCliExport(projectDir, join(root, "out-base"));
    assert.equal(baseRun.status, 1);

    // 1. Tampered SARIF fingerprint (cross-format parity failure -> exit 1).
    const tamperedSarifPath = join(root, "tampered.sarif");
    const tamperedSarif = JSON.parse(readFileSync(baseRun.paths.sarif, "utf8"));
    tamperedSarif.runs[0].results[0].partialFingerprints[FINGERPRINT_ALGORITHM] = "a".repeat(64);
    writeFileSync(tamperedSarifPath, JSON.stringify(tamperedSarif, null, 2), "utf8");

    const tamperRes = runVerifier([
      "--sarif",
      tamperedSarifPath,
      "--gitlab",
      baseRun.paths.gitlab,
      "--json",
    ]);
    assert.equal(tamperRes.status, 1);
    assert.ok(tamperRes.json.errors.some((e) => e.code === "CROSS_FORMAT_FINGERPRINT_MISMATCH"));

    // 2. Simultaneously tampered SARIF + GitLab fingerprints caught via --report-json (exit 1).
    const bothSarifPath = join(root, "both.sarif");
    const bothGitlabPath = join(root, "both-gitlab.json");
    const bothSarif = JSON.parse(readFileSync(baseRun.paths.sarif, "utf8"));
    const bothGitlab = JSON.parse(readFileSync(baseRun.paths.gitlab, "utf8"));
    const fakeFp = "b".repeat(64);
    const originalFp = bothSarif.runs[0].results[0].partialFingerprints[FINGERPRINT_ALGORITHM];
    bothSarif.runs[0].results[0].partialFingerprints[FINGERPRINT_ALGORITHM] = fakeFp;
    for (const v of bothGitlab.vulnerabilities) {
      if (v.cve === originalFp) {
        v.id = fakeFp;
        v.cve = fakeFp;
        const fpIdent = v.identifiers.find((i) => i.type === "luregate_fingerprint");
        if (fpIdent) fpIdent.value = fakeFp;
      }
    }
    writeFileSync(bothSarifPath, JSON.stringify(bothSarif, null, 2), "utf8");
    writeFileSync(bothGitlabPath, JSON.stringify(bothGitlab, null, 2), "utf8");

    const bothRes = runVerifier([
      "--sarif",
      bothSarifPath,
      "--gitlab",
      bothGitlabPath,
      "--report-json",
      baseRun.paths.reportJson,
      "--json",
    ]);
    assert.equal(bothRes.status, 1);
    assert.ok(bothRes.json.errors.some((e) => e.code === "REPORT_SARIF_FINGERPRINT_MISMATCH"));
    assert.ok(bothRes.json.errors.some((e) => e.code === "REPORT_GITLAB_FINGERPRINT_MISMATCH"));

    // 3. Raw secret leak in SARIF, GitLab, Markdown, or JSON -> exit 1 without echoing secret.
    const leakTargets = [
      ["sarif", join(root, "leak.sarif"), baseRun.paths.sarif, (txt) => {
        const doc = JSON.parse(txt);
        doc.runs[0].results[0].message.text += ` leaked=${SYNTHETIC_SECRET_GH}`;
        return JSON.stringify(doc, null, 2);
      }],
      ["gitlab", join(root, "leak-gitlab.json"), baseRun.paths.gitlab, (txt) => {
        const doc = JSON.parse(txt);
        doc.vulnerabilities[0].description += ` leaked=${SYNTHETIC_SECRET_GH}`;
        return JSON.stringify(doc, null, 2);
      }],
      ["markdown", join(root, "leak.md"), baseRun.paths.markdown, (txt) => `${txt}\n${SYNTHETIC_SECRET_GH}\n`],
      ["report-json", join(root, "leak-report.json"), baseRun.paths.reportJson, (txt) => {
        const doc = JSON.parse(txt);
        doc.findings[0].evidence += ` ${SYNTHETIC_SECRET_GH}`;
        return JSON.stringify(doc, null, 2);
      }],
    ];

    for (const [kind, destPath, srcPath, mutate] of leakTargets) {
      writeFileSync(destPath, mutate(readFileSync(srcPath, "utf8")), "utf8");
      const leakArgs = [
        "--sarif",
        kind === "sarif" ? destPath : baseRun.paths.sarif,
        "--gitlab",
        kind === "gitlab" ? destPath : baseRun.paths.gitlab,
        "--markdown",
        kind === "markdown" ? destPath : baseRun.paths.markdown,
        "--report-json",
        kind === "report-json" ? destPath : baseRun.paths.reportJson,
        "--json",
      ];
      const leakRes = runVerifier(leakArgs);
      assert.equal(leakRes.status, 1, `Expected exit 1 for secret leak in ${kind}`);
      assert.ok(leakRes.json.errors.some((e) => e.code === "RAW_SECRET_DETECTED" && e.target === kind));
      assert.ok(!leakRes.stdout.includes(SYNTHETIC_SECRET_GH), `stdout must not echo secret for ${kind}`);
      assert.ok(!leakRes.stderr.includes(SYNTHETIC_SECRET_GH), `stderr must not echo secret for ${kind}`);
    }

    // 4. Symlink input rejected (exit 2).
    const symlinkSarif = join(root, "link.sarif");
    symlinkSync(baseRun.paths.sarif, symlinkSarif);
    const symlinkRes = runVerifier([
      "--sarif",
      symlinkSarif,
      "--gitlab",
      baseRun.paths.gitlab,
      "--json",
    ]);
    assert.equal(symlinkRes.status, 2);
    assert.equal(symlinkRes.json.error.code, "SYMLINK_REJECTED");

    // 5. Invalid JSON with embedded secret snippet rejected (exit 2) without echoing secret.
    const badJsonPath = join(root, "bad-gitlab.json");
    writeFileSync(badJsonPath, `{ broken ${SYNTHETIC_SECRET_GH} `, "utf8");
    const badJsonRes = runVerifier([
      "--sarif",
      baseRun.paths.sarif,
      "--gitlab",
      badJsonPath,
      "--json",
    ]);
    assert.equal(badJsonRes.status, 2);
    assert.equal(badJsonRes.json.error.code, "INVALID_JSON");
    assert.ok(!badJsonRes.stdout.includes(SYNTHETIC_SECRET_GH));
    assert.ok(!badJsonRes.stderr.includes(SYNTHETIC_SECRET_GH));

    // 6. Missing required CLI flag -> exit 2.
    const usageRes = runVerifier(["--sarif", baseRun.paths.sarif, "--json"]);
    assert.equal(usageRes.status, 2);
    assert.equal(usageRes.json.error.code, "CLI_USAGE_ERROR");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
