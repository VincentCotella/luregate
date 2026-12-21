import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, describe, test } from "node:test";
import { buildReport } from "../packages/core/dist/report.js";
import {
  buildReleaseEvidenceManifest,
  computePolicyDigest,
  RELEASE_COVERAGE_DOMAINS,
  RELEASE_EVIDENCE_SCHEMA_ID,
} from "../packages/core/dist/release-evidence.js";

const SCRIPT_PATH = resolve(import.meta.dirname, "release-evidence-ci.mjs");
const BASE_TIME = "2026-12-20T12:00:00.000Z";
const FRESH_NOW = "2026-12-20T12:15:00.000Z";
const STALE_NOW = "2026-12-22T12:00:00.000Z";

// Construct synthetic secret strings dynamically so secret scanners ignore test fixtures.
const FAKE_SLACK_WEBHOOK = [
  "https://hooks.slack.com/services/",
  "T00000000/B00000000/SyntheticReleaseCiSecretToken",
].join("");
const FAKE_API_KEY = ["sk_live_", "releaseEvidenceCiSyntheticSecret123456789"].join("");
const FAKE_HMAC_KEY = ["local-ci-hmac-test-key-", "synthetic-987654321"].join("");

const tempDirs = [];

function makeTempDir() {
  const dir = mkdtempSync(join(tmpdir(), "luregate-release-ci-test-"));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function runCli(args) {
  return spawnSync(process.execPath, [SCRIPT_PATH, ...args], {
    encoding: "utf8",
    timeout: 10_000,
    env: { ...process.env, NO_COLOR: "1" },
  });
}

function makePolicy() {
  return {
    schemaVersion: "0.1.0",
    projectName: "billing-app",
    migrationsDir: "supabase/migrations",
    privateTables: [{ table: "invoices", schema: "public", ownerColumn: "user_id" }],
    secrets: { enabled: true, ignorePaths: ["fixtures"] },
    apiAuth: {
      baseUrlEnv: "LUREGATE_STAGING_URL",
      aliceTokenEnv: "LUREGATE_ALICE_TOKEN",
      bobTokenEnv: "LUREGATE_BOB_TOKEN",
      routes: [{ name: "alice-invoice", path: "/api/invoices/1", owner: "alice" }],
    },
    scanners: [{ tool: "trivy", required: true, minSeverity: "high" }],
  };
}

function makePassingReport(generatedAt = BASE_TIME) {
  const report = buildReport({
    targetDir: "/workspace/billing-app",
    projectName: "billing-app",
    config: makePolicy(),
    findings: [
      {
        ruleId: "SEC-OK",
        category: "secrets",
        status: "pass",
        severity: "info",
        title: "No exposed server secrets found",
        summary: "Scanned cleanly.",
        evidence: "12 files scanned.",
      },
      {
        ruleId: "RLS-OK",
        category: "rls",
        status: "pass",
        severity: "info",
        title: "Static RLS policy present",
        summary: "Static migration text verified.",
        evidence: "supabase/migrations/001.sql",
      },
      {
        ruleId: "API-AUTH-OK",
        category: "api-auth",
        status: "pass",
        severity: "info",
        title: "HTTP authorization check passed",
        summary: "Owner 200, non-owner 403.",
        evidence: "GET /api/invoices/1",
      },
      {
        ruleId: "EXT-TRIVY-OK",
        category: "scanner",
        sourceTool: "trivy",
        status: "pass",
        severity: "info",
        title: "trivy reported 0 findings",
        summary: "Clean dependency scan.",
        evidence: "trivy exit 0",
      },
    ],
  });
  return { ...report, generatedAt };
}

function makeValidDecoy(overrides = {}) {
  return {
    enabled: true,
    environment: "staging",
    deployedReleaseVersion: "1.4.2",
    deployedScenarios: ["archived-export", "mcp-ghost-tool"],
    requiredScenarios: ["archived-export", "mcp-ghost-tool"],
    notificationChannelVerified: true,
    notificationDestinationReachable: true,
    notificationChannelType: "operational",
    selfTestExecuted: true,
    notificationDestinationLabel: "ops-slack-primary",
    verifiedAt: BASE_TIME,
    ...overrides,
  };
}

function makeManifest(overrides = {}) {
  const { decoy, signingKey, domainCoverageOverrides, ...rest } = overrides;
  return buildReleaseEvidenceManifest({
    schemaUri: RELEASE_EVIDENCE_SCHEMA_ID,
    releaseVersion: "1.4.2",
    commitSha: "f38ef9d",
    generatedAt: BASE_TIME,
    config: makePolicy(),
    report: makePassingReport(BASE_TIME),
    decoy: decoy === null ? undefined : decoy ?? makeValidDecoy(),
    domainCoverageOverrides,
    signingKey,
    ...rest,
  });
}

function writeJson(dir, name, data) {
  const filePath = join(dir, name);
  writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, "utf8");
  return filePath;
}

describe("scripts/release-evidence-ci.mjs", () => {
  test("summary renders header, all 6 domains with timestamps, Decoy parity, and signature scope", () => {
    const dir = makeTempDir();
    const manifest = makeManifest({ signingKey: FAKE_HMAC_KEY });
    const manifestPath = writeJson(dir, "manifest.json", manifest);
    const outMd = join(dir, "summary.md");
    const stepSummary = join(dir, "step-summary.md");
    writeFileSync(stepSummary, "# Prior step\n\n", "utf8");

    const res = runCli([
      "summary",
      "--manifest",
      manifestPath,
      "--out-md",
      outMd,
      "--step-summary",
      stepSummary,
    ]);
    assert.equal(res.status, 0, res.stderr);

    const md = readFileSync(outMd, "utf8");
    assert.match(md, /`1\.4\.2`/);
    assert.match(md, /`f38ef9d`/);
    assert.match(md, /\*\*pass\*\*/);
    assert.ok(md.includes(manifest.policyDigest));
    assert.ok(md.includes(manifest.reportDigest));
    assert.match(md, /`hmac-sha256` \(`local-shared-key`/);
    assert.match(md, /unverified/);
    assert.match(md, /\| Domain \| Status \| Checked at \| Detail \/ Tools \|/);

    for (const domain of RELEASE_COVERAGE_DOMAINS) {
      assert.ok(md.includes(`| ${domain} |`), `Missing domain row for ${domain}`);
    }
    assert.match(md, /\| secret-scan \| verified \| 2026-12-20T12:00:00\.000Z \|/);
    assert.match(md, /\| live-database \| not-run \| not run \|/);
    assert.match(md, /\| decoy-runtime \| verified \| 2026-12-20T12:00:00\.000Z \|/);
    assert.match(md, /### Decoy Parity Summary/);
    assert.match(md, /`ops-slack-primary`/);
    assert.match(md, /`operational`/);
    assert.match(md, /archived-export/);
    assert.match(md, /mcp-ghost-tool/);

    const appended = readFileSync(stepSummary, "utf8");
    assert.ok(appended.startsWith("# Prior step\n\n"));
    assert.ok(appended.includes(md));
  });

  test("summary shows unsigned scope when manifest has no signature and omits commitSha if absent", () => {
    const dir = makeTempDir();
    const manifest = makeManifest({ commitSha: undefined, decoy: null });
    const manifestPath = writeJson(dir, "unsigned.json", manifest);

    const res = runCli(["summary", "--manifest", manifestPath]);
    assert.equal(res.status, 0, res.stderr);
    assert.match(res.stdout, /Signature scope: `unsigned`/);
    assert.ok(!res.stdout.includes("Commit SHA:"));
    assert.ok(!res.stdout.includes("### Decoy Parity Summary"));
  });

  test("summary escapes pipe, backtick, and newline characters in Markdown table cells", () => {
    const dir = makeTempDir();
    const manifest = makeManifest({
      projectName: "billing|app `prod`\nline2",
      domainCoverageOverrides: {
        "external-scanner": {
          status: "verified",
          checkedAt: BASE_TIME,
          tools: ["trivy|v1", "semgrep`beta"],
          detail: "Found 0|0 issues\nwith `clean` scan <script>",
        },
      },
    });
    const manifestPath = writeJson(dir, "special.json", manifest);

    const res = runCli(["summary", "--manifest", manifestPath]);
    assert.equal(res.status, 0, res.stderr);

    const extRow = res.stdout
      .split("\n")
      .find((line) => line.startsWith("| external-scanner |"));
    assert.ok(extRow, "external-scanner row must exist on a single line");
    assert.equal(extRow.split(/(?<!\\)\|/).length, 6, "Row must have exactly 4 table columns");
    assert.ok(extRow.includes("0\\|0"));
    assert.ok(extRow.includes("\\`clean\\`"));
    assert.ok(extRow.includes("trivy\\|v1"));
    assert.ok(extRow.includes("semgrep\\`beta"));
    assert.ok(extRow.includes("&lt;script&gt;"));
    assert.ok(!extRow.includes("<script>"));
    assert.ok(!res.stdout.includes("`prod`\nline2"));
  });

  test("verify passes (exit 0) on a fresh valid manifest with matching release and scenarios", () => {
    const dir = makeTempDir();
    const manifest = makeManifest();
    const manifestPath = writeJson(dir, "manifest.json", manifest);
    const summaryOut = join(dir, "verify-summary.md");

    const res = runCli([
      "verify",
      "--manifest",
      manifestPath,
      "--expected-release",
      "1.4.2",
      "--required-scenario",
      "archived-export",
      "--required-scenario",
      "mcp-ghost-tool",
      "--require-decoy",
      "--max-age-seconds",
      "3600",
      "--now",
      FRESH_NOW,
      "--summary-out",
      summaryOut,
      "--json",
    ]);
    assert.equal(res.status, 0, res.stderr);

    const payload = JSON.parse(res.stdout);
    assert.equal(payload.verdict, "verified");
    assert.equal(payload.verified, true);
    assert.equal(payload.releaseVersion, "1.4.2");
    assert.equal(payload.ageMs, 15 * 60 * 1000);
    assert.equal(payload.policyDigestPinned, false);
    assert.equal(payload.checks.decoyValid, true);
    assert.equal(payload.checks.noSecretLeak, true);

    const md = readFileSync(summaryOut, "utf8");
    assert.match(md, /Verification verdict: \*\*verified\*\*/);
    assert.match(md, /unpinned \(manifest self-reported\)/);
  });

  test("verify supports pinned --expected-policy-digest and fails closed on mismatch", () => {
    const dir = makeTempDir();
    const manifest = makeManifest();
    const manifestPath = writeJson(dir, "manifest.json", manifest);
    const expectedDigest = computePolicyDigest(makePolicy());

    const okRes = runCli([
      "verify",
      "--manifest",
      manifestPath,
      "--expected-release",
      "1.4.2",
      "--expected-policy-digest",
      expectedDigest,
      "--max-age-seconds",
      "3600",
      "--now",
      FRESH_NOW,
      "--json",
    ]);
    assert.equal(okRes.status, 0, okRes.stderr);
    assert.equal(JSON.parse(okRes.stdout).policyDigestPinned, true);

    const wrongDigest = `sha256:${"0".repeat(64)}`;
    const failRes = runCli([
      "verify",
      "--manifest",
      manifestPath,
      "--expected-release",
      "1.4.2",
      "--expected-policy-digest",
      wrongDigest,
      "--max-age-seconds",
      "3600",
      "--now",
      FRESH_NOW,
      "--json",
    ]);
    assert.equal(failRes.status, 1);
    const failPayload = JSON.parse(failRes.stdout);
    assert.equal(failPayload.verdict, "failed");
    assert.ok(failPayload.diagnostics.some((d) => d.code === "POLICY_DIGEST_MISMATCH"));
  });

  test("verify fails (exit 1) on stale manifest", () => {
    const dir = makeTempDir();
    const manifestPath = writeJson(dir, "stale.json", makeManifest());

    const res = runCli([
      "verify",
      "--manifest",
      manifestPath,
      "--expected-release",
      "1.4.2",
      "--max-age-seconds",
      "3600",
      "--now",
      STALE_NOW,
      "--json",
    ]);
    assert.equal(res.status, 1);
    const payload = JSON.parse(res.stdout);
    assert.equal(payload.verified, false);
    assert.ok(payload.diagnostics.some((d) => d.code === "RELEASE_STALE"));
  });

  test("verify fails (exit 1) on release version mismatch", () => {
    const dir = makeTempDir();
    const manifestPath = writeJson(dir, "manifest.json", makeManifest());

    const res = runCli([
      "verify",
      "--manifest",
      manifestPath,
      "--expected-release",
      "2.0.0",
      "--max-age-seconds",
      "3600",
      "--now",
      FRESH_NOW,
      "--json",
    ]);
    assert.equal(res.status, 1);
    const payload = JSON.parse(res.stdout);
    assert.equal(payload.verdict, "failed");
    assert.ok(payload.diagnostics.some((d) => d.code === "RELEASE_VERSION_MISMATCH"));
  });

  test("verify fails (exit 1) on missing required Decoy scenario", () => {
    const dir = makeTempDir();
    const manifestPath = writeJson(
      dir,
      "missing-scenario.json",
      makeManifest({
        decoy: makeValidDecoy({
          deployedScenarios: ["archived-export"],
          requiredScenarios: ["archived-export"],
        }),
      }),
    );

    const res = runCli([
      "verify",
      "--manifest",
      manifestPath,
      "--expected-release",
      "1.4.2",
      "--required-scenario",
      "archived-export",
      "--required-scenario",
      "mcp-ghost-tool",
      "--max-age-seconds",
      "3600",
      "--now",
      FRESH_NOW,
      "--json",
    ]);
    assert.equal(res.status, 1);
    const payload = JSON.parse(res.stdout);
    assert.equal(payload.verified, false);
    assert.ok(payload.diagnostics.some((d) => d.code === "DECOY_SCENARIO_MISSING"));
  });

  test("verify fails (exit 1) on unreachable and unverified notification destination", () => {
    const dir = makeTempDir();
    const unreachablePath = writeJson(
      dir,
      "unreachable.json",
      makeManifest({
        decoy: makeValidDecoy({
          notificationDestinationReachable: false,
          notificationChannelVerified: false,
          notificationChannelType: "none",
        }),
      }),
    );

    const unreachableRes = runCli([
      "verify",
      "--manifest",
      unreachablePath,
      "--expected-release",
      "1.4.2",
      "--require-decoy",
      "--max-age-seconds",
      "3600",
      "--now",
      FRESH_NOW,
      "--json",
    ]);
    assert.equal(unreachableRes.status, 1);
    const unreachablePayload = JSON.parse(unreachableRes.stdout);
    assert.ok(unreachablePayload.diagnostics.some((d) => d.code === "DECOY_NOTIFICATION_UNREACHABLE"));
    assert.ok(unreachablePayload.diagnostics.some((d) => d.code === "DECOY_NOTIFICATION_UNVERIFIED"));

    const selfTestOnlyPath = writeJson(
      dir,
      "self-test-only.json",
      makeManifest({
        decoy: makeValidDecoy({
          notificationDestinationReachable: true,
          notificationChannelVerified: false,
          notificationChannelType: "self_test",
        }),
      }),
    );

    const selfTestRes = runCli([
      "verify",
      "--manifest",
      selfTestOnlyPath,
      "--expected-release",
      "1.4.2",
      "--require-decoy",
      "--max-age-seconds",
      "3600",
      "--now",
      FRESH_NOW,
      "--json",
    ]);
    assert.equal(selfTestRes.status, 1);
    const selfTestPayload = JSON.parse(selfTestRes.stdout);
    assert.ok(selfTestPayload.diagnostics.some((d) => d.code === "DECOY_SELF_TEST_ONLY"));
  });

  test("verify and summary fail closed (exit 1) on secret/webhook leak without echoing it", () => {
    const dir = makeTempDir();
    const leaked = makeManifest();
    leaked.coverage[0].detail = `Leaked webhook ${FAKE_SLACK_WEBHOOK} and key ${FAKE_API_KEY}`;
    const leakedPath = writeJson(dir, "leaked.json", leaked);
    const summaryOut = join(dir, "leaked-summary.md");

    const verifyRes = runCli([
      "verify",
      "--manifest",
      leakedPath,
      "--expected-release",
      "1.4.2",
      "--max-age-seconds",
      "3600",
      "--now",
      FRESH_NOW,
      "--summary-out",
      summaryOut,
      "--json",
    ]);
    assert.equal(verifyRes.status, 1);
    assert.ok(!verifyRes.stdout.includes(FAKE_SLACK_WEBHOOK));
    assert.ok(!verifyRes.stderr.includes(FAKE_SLACK_WEBHOOK));
    assert.ok(!verifyRes.stdout.includes(FAKE_API_KEY));
    assert.ok(!verifyRes.stderr.includes(FAKE_API_KEY));
    const payload = JSON.parse(verifyRes.stdout);
    assert.equal(payload.checks.noSecretLeak, false);
    assert.equal(payload.releaseVersion, null);
    assert.ok(payload.diagnostics.some((d) => d.code === "MANIFEST_SECRET_LEAK"));

    const leakedMd = readFileSync(summaryOut, "utf8");
    assert.ok(!leakedMd.includes(FAKE_SLACK_WEBHOOK));
    assert.ok(!leakedMd.includes(FAKE_API_KEY));
    assert.match(leakedMd, /MANIFEST_SECRET_LEAK/);

    const summaryRes = runCli(["summary", "--manifest", leakedPath]);
    assert.equal(summaryRes.status, 1);
    assert.equal(summaryRes.stdout, "");
    assert.ok(!summaryRes.stderr.includes(FAKE_SLACK_WEBHOOK));
    assert.ok(!summaryRes.stderr.includes(FAKE_API_KEY));
    assert.match(summaryRes.stderr, /MANIFEST_SECRET_LEAK/);
  });

  test("usage errors, invalid JSON, and symlinks exit 2 without leaking raw content", () => {
    const dir = makeTempDir();

    const usageRes = runCli(["unknown-cmd"]);
    assert.equal(usageRes.status, 2);

    const missingReleaseRes = runCli(["verify", "--manifest", join(dir, "x.json")]);
    assert.equal(missingReleaseRes.status, 2);

    const badAgeRes = runCli([
      "verify",
      "--manifest",
      join(dir, "x.json"),
      "--expected-release",
      "1.4.2",
      "--max-age-seconds",
      "-5",
    ]);
    assert.equal(badAgeRes.status, 2);

    const badNowRes = runCli([
      "verify",
      "--manifest",
      join(dir, "x.json"),
      "--expected-release",
      "1.4.2",
      "--now",
      "not-a-timestamp",
    ]);
    assert.equal(badNowRes.status, 2);

    const invalidJsonPath = join(dir, "invalid.json");
    writeFileSync(invalidJsonPath, `{"secret":"${FAKE_API_KEY}", broken`, "utf8");
    const jsonRes = runCli(["summary", "--manifest", invalidJsonPath]);
    assert.equal(jsonRes.status, 2);
    assert.ok(!jsonRes.stderr.includes(FAKE_API_KEY));
    assert.match(jsonRes.stderr, /Invalid JSON/i);

    const realManifestPath = writeJson(dir, "real.json", makeManifest());
    const symlinkPath = join(dir, "link.json");
    symlinkSync(realManifestPath, symlinkPath);
    const symlinkReadRes = runCli(["summary", "--manifest", symlinkPath]);
    assert.equal(symlinkReadRes.status, 2);
    assert.match(symlinkReadRes.stderr, /symlink/i);

    const targetMd = join(dir, "target.md");
    writeFileSync(targetMd, "do-not-overwrite\n", "utf8");
    const symlinkOut = join(dir, "out-link.md");
    symlinkSync(targetMd, symlinkOut);
    const symlinkWriteRes = runCli([
      "summary",
      "--manifest",
      realManifestPath,
      "--out-md",
      symlinkOut,
    ]);
    assert.equal(symlinkWriteRes.status, 2);
    assert.match(symlinkWriteRes.stderr, /symlink/i);
    assert.equal(readFileSync(targetMd, "utf8"), "do-not-overwrite\n");
  });
});
