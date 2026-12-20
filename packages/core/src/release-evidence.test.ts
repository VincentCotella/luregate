import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, test } from "node:test";
import Ajv2020Import from "ajv/dist/2020.js";
import { buildReport } from "./report.js";
import {
  buildReleaseEvidenceManifest,
  canonicalizeJson,
  computeManifestPayloadDigest,
  computePolicyDigest,
  computeReportDigest,
  createReleaseEvidenceSignature,
  parseStrictIsoTimestamp,
  redactPolicyForDigest,
  RELEASE_COVERAGE_DOMAINS,
  RELEASE_EVIDENCE_SCHEMA_ID,
  RELEASE_EVIDENCE_SCHEMA_VERSION,
  signReleaseEvidenceManifest,
  verifyReleaseEvidence,
  verifyReleaseEvidenceSignature,
  type ReleaseDecoyEvidence,
  type ReleaseEvidenceManifest,
} from "./release-evidence.js";
import type { CheckReport, LuregateConfig, ProgressiveLuregateConfig } from "./types.js";

const Ajv2020 = Ajv2020Import as unknown as new (options?: Record<string, unknown>) => {
  validateSchema(schema: unknown): boolean;
  compile(schema: unknown): ((data: unknown) => boolean) & { errors?: unknown[] | null };
};

const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const SCHEMA_PATH = resolve(REPO_ROOT, "schemas/luregate.release-evidence.0.1.0.schema.json");

const SYNTHETIC_STRIPE_SECRET = ["sk_live_", "releaseEvidenceTestFakeKey1234567890"].join("");
const SYNTHETIC_SUPABASE_SECRET = ["sb_secret_", "releaseEvidenceFakeToken987654321"].join("");
const SYNTHETIC_SLACK_WEBHOOK = [
  "https://hooks.slack.com/services/",
  "T00000000/B00000000/SyntheticReleaseEvidenceToken",
].join("");
const SYNTHETIC_DISCORD_WEBHOOK = [
  "https://discord.com/api/webhooks/",
  "123456789012345678/SyntheticDiscordReleaseEvidenceToken",
].join("");
const SYNTHETIC_HMAC_KEY = ["local-test-hmac-key-", "do-not-use-in-prod-987654321"].join("");

const BASE_TIME = "2026-12-20T12:00:00.000Z";
const BASE_TIME_MS = Date.parse(BASE_TIME);
const ONE_HOUR_MS = 60 * 60 * 1000;

function makePassingReport(generatedAt = BASE_TIME): CheckReport {
  const report = buildReport({
    targetDir: "/workspace/billing-app",
    projectName: "billing-app",
    config: {
      schemaVersion: "0.1.0",
      projectName: "billing-app",
      migrationsDir: "supabase/migrations",
      privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
      secrets: { enabled: true },
      apiAuth: {
        routes: [{ name: "alice-invoice", path: "/api/invoices/1", owner: "alice" }],
      },
      scanners: [{ tool: "trivy", required: true, minSeverity: "high" }],
    },
    findings: [
      {
        ruleId: "SEC-OK",
        category: "secrets",
        status: "pass",
        severity: "info",
        title: "No exposed server secrets found",
        summary: "Scanned 12 files cleanly.",
        evidence: "12 files scanned.",
      },
      {
        ruleId: "RLS-OK",
        category: "rls",
        status: "pass",
        severity: "info",
        title: "Static RLS policy present for invoices",
        summary: "Static migration text contains RLS policy referencing user_id.",
        evidence: "supabase/migrations/001.sql",
      },
      {
        ruleId: "API-AUTH-OK",
        category: "api-auth",
        status: "pass",
        severity: "info",
        title: "HTTP authorization check passed",
        summary: "Owner received 200 and non-owner received 403.",
        evidence: "GET /api/invoices/1 -> alice=200 bob=403",
      },
      {
        ruleId: "EXT-TRIVY-OK",
        category: "scanner",
        sourceTool: "trivy",
        status: "pass",
        severity: "info",
        title: "trivy reported 0 findings at or above high",
        summary: "Clean dependency scan.",
        evidence: "trivy exit 0",
      },
    ],
  });
  return { ...report, generatedAt };
}

function makeBasePolicy(): LuregateConfig {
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
    decoy: {
      enabled: true,
      environment: "staging",
      scenarios: ["archived-export", "mcp-ghost-tool"],
    },
  };
}

function makeValidDecoy(overrides: Partial<ReleaseDecoyEvidence> = {}): ReleaseDecoyEvidence {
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

describe("Canonical digests and policy redaction", () => {
  test("computePolicyDigest is deterministic across different key orders and redacts secrets before hashing", () => {
    const policyA: LuregateConfig = {
      schemaVersion: "0.1.0",
      projectName: "billing-app",
      migrationsDir: "supabase/migrations",
      privateTables: [{ table: "invoices", ownerColumn: "user_id", schema: "public" }],
      apiAuth: {
        baseUrl: "https://staging.example.invalid",
        aliceToken: SYNTHETIC_STRIPE_SECRET,
        bobToken: SYNTHETIC_SUPABASE_SECRET,
        routes: [{ name: "inv", owner: "alice", path: "/api/invoices/1" }],
      },
    };

    const policyB: LuregateConfig = {
      apiAuth: {
        routes: [{ path: "/api/invoices/1", owner: "alice", name: "inv" }],
        bobToken: "completely-different-secret-value-rotated",
        aliceToken: "another-rotated-secret-value",
        baseUrl: "https://staging.example.invalid",
      },
      privateTables: [{ schema: "public", ownerColumn: "user_id", table: "invoices" }],
      migrationsDir: "supabase/migrations",
      projectName: "billing-app",
      schemaVersion: "0.1.0",
    };

    const digestA = computePolicyDigest(policyA);
    const digestB = computePolicyDigest(policyB);
    assert.match(digestA, /^sha256:[0-9a-f]{64}$/);
    assert.equal(digestA, digestB);

    // Verify redacted snapshot never contains raw secrets
    const redactedText = JSON.stringify(redactPolicyForDigest(policyA));
    assert.equal(redactedText.includes(SYNTHETIC_STRIPE_SECRET), false);
    assert.equal(redactedText.includes(SYNTHETIC_SUPABASE_SECRET), false);
    assert.match(redactedText, /\[REDACTED\]/);

    // Any real policy change alters the digest
    const policyChanged: LuregateConfig = {
      ...policyA,
      privateTables: [{ table: "invoices", ownerColumn: "tenant_id", schema: "public" }],
    };
    assert.notEqual(computePolicyDigest(policyChanged), digestA);
  });

  test("secret scan settings affect release verification while sensitive values stay redacted", () => {
    const settings = { enabled: true, scanPaths: ["src"], ignorePaths: ["fixtures"] };
    const policy = { schemaVersion: "0.1.0", projectName: "web", secrets: settings };
    const expected = computePolicyDigest(policy);
    for (const change of [{ enabled: false }, { scanPaths: ["lib"] }, { ignorePaths: ["src"] }]) {
      assert.notEqual(computePolicyDigest({ ...policy, secrets: { ...settings, ...change } }), expected);
    }
    const withExtra = { ...policy, secrets: { ...settings, token: "private-value" } };
    assert.deepEqual(redactPolicyForDigest(withExtra), policy);
    assert.equal(computePolicyDigest(withExtra), expected);
    const progressive = (enabled: boolean) => ({
      schemaVersion: "1.0", projectName: "web", roots: { web: { modules: { secrets: { enabled } } } },
    });
    assert.notEqual(computePolicyDigest(progressive(true)), computePolicyDigest(progressive(false)));
    assert.deepEqual(redactPolicyForDigest({ secrets: "private-value" }), { secrets: "[REDACTED]" });
  });

  test("computePolicyDigest supports progressive 1.0 configs and strips webhook URLs and URL credentials", () => {
    const progressiveA: ProgressiveLuregateConfig & Record<string, unknown> = {
      schemaVersion: "1.0",
      projectName: "mono",
      modules: {
        secrets: { enabled: true },
        nuclei: {
          enabled: true,
          targetUrl: "https://alice:topsecretpass@staging.example.invalid/app?token=abc12345",
        },
      },
      webhookUrl: SYNTHETIC_SLACK_WEBHOOK,
    };
    const progressiveB: ProgressiveLuregateConfig & Record<string, unknown> = {
      webhookUrl: SYNTHETIC_DISCORD_WEBHOOK,
      modules: {
        nuclei: {
          targetUrl: "https://bob:othersecretpass@staging.example.invalid/app?token=zzz99999",
          enabled: true,
        },
        secrets: { enabled: true },
      },
      projectName: "mono",
      schemaVersion: "1.0",
    };

    const redactedA = JSON.stringify(redactPolicyForDigest(progressiveA));
    assert.equal(redactedA.includes("topsecretpass"), false);
    assert.equal(redactedA.includes("abc12345"), false);
    assert.equal(redactedA.includes(SYNTHETIC_SLACK_WEBHOOK), false);
    assert.equal(computePolicyDigest(progressiveA), computePolicyDigest(progressiveB));
  });

  test("computeReportDigest is deterministic across key order and undefined properties, and detects tampering", () => {
    const reportA = makePassingReport();
    const reportReordered: CheckReport = {
      coverageLimits: [...reportA.coverageLimits],
      coverage: reportA.coverage?.map((c) => ({ detail: c.detail, tool: c.tool, status: c.status, kind: c.kind })),
      findings: reportA.findings.map((f) => ({
        evidence: f.evidence,
        summary: f.summary,
        title: f.title,
        severity: f.severity,
        status: f.status,
        category: f.category,
        ruleId: f.ruleId,
        evidenceKind: f.evidenceKind,
        sourceTool: f.sourceTool,
        file: undefined,
        line: undefined,
      })),
      summary: {
        skipped: reportA.summary.skipped,
        incomplete: reportA.summary.incomplete,
        failed: reportA.summary.failed,
        passed: reportA.summary.passed,
        totalChecks: reportA.summary.totalChecks,
      },
      overallStatus: reportA.overallStatus,
      projectName: reportA.projectName,
      targetDir: reportA.targetDir,
      generatedAt: reportA.generatedAt,
      toolVersion: reportA.toolVersion,
      schemaVersion: reportA.schemaVersion,
    };

    const digestA = computeReportDigest(reportA);
    const digestReordered = computeReportDigest(reportReordered);
    const digestJsonRoundTrip = computeReportDigest(JSON.parse(JSON.stringify(reportA)) as CheckReport);

    assert.match(digestA, /^sha256:[0-9a-f]{64}$/);
    assert.equal(digestA, digestReordered);
    assert.equal(digestA, digestJsonRoundTrip);

    // Tampering any finding or summary alters the digest
    const tampered = structuredClone(reportA);
    tampered.findings[0]!.evidence = "0 files scanned.";
    assert.notEqual(computeReportDigest(tampered), digestA);
  });

  test("parseStrictIsoTimestamp rejects rolled-over invalid calendar dates", () => {
    assert.ok(parseStrictIsoTimestamp("2026-12-20T12:00:00.000Z") !== null);
    assert.ok(parseStrictIsoTimestamp("2026-12-20T13:00:00+01:00") !== null);
    assert.equal(parseStrictIsoTimestamp("2026-02-30T00:00:00Z"), null);
    assert.equal(parseStrictIsoTimestamp("2026-13-01T00:00:00Z"), null);
    assert.equal(parseStrictIsoTimestamp("not-a-timestamp"), null);
  });
});

describe("Release evidence manifest building and fail-closed verification", () => {
  test("verifies a complete Gate + Decoy release manifest with timestamped domain coverage", () => {
    const policy = makeBasePolicy();
    const report = makePassingReport(BASE_TIME);
    const manifest = buildReleaseEvidenceManifest({
      schemaUri: RELEASE_EVIDENCE_SCHEMA_ID,
      releaseVersion: "1.4.2",
      commitSha: "f38ef9d1234567890abcdef",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy(),
    });

    assert.equal(manifest.schemaVersion, RELEASE_EVIDENCE_SCHEMA_VERSION);
    assert.equal(manifest.overallStatus, "pass");
    assert.deepEqual(
      manifest.coverage.map((c) => c.domain),
      [...RELEASE_COVERAGE_DOMAINS],
    );

    const byDomain = new Map(manifest.coverage.map((c) => [c.domain, c]));
    assert.equal(byDomain.get("secret-scan")?.status, "verified");
    assert.equal(byDomain.get("secret-scan")?.checkedAt, BASE_TIME);
    assert.equal(byDomain.get("static-sql")?.status, "verified");
    assert.equal(byDomain.get("live-database")?.status, "not-run");
    assert.equal(byDomain.get("live-database")?.checkedAt, null);
    assert.equal(byDomain.get("http-status")?.status, "verified");
    assert.equal(byDomain.get("external-scanner")?.status, "verified");
    assert.deepEqual(byDomain.get("external-scanner")?.tools, ["trivy"]);
    assert.equal(byDomain.get("decoy-runtime")?.status, "verified");
    assert.equal(byDomain.get("decoy-runtime")?.checkedAt, BASE_TIME);

    const res = verifyReleaseEvidence(manifest, {
      expectedReleaseVersion: "1.4.2",
      expectedCommitSha: "F38EF9D1234567890ABCDEF",
      expectedPolicyConfig: policy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS + 30 * 60 * 1000,
      requireDecoy: true,
      requiredDecoyScenarios: ["archived-export", "mcp-ghost-tool"],
      requiredCoverageDomains: ["secret-scan", "static-sql", "http-status", "external-scanner", "decoy-runtime"],
    });

    assert.equal(res.verdict, "verified");
    assert.equal(res.verified, true);
    assert.equal(res.ageMs, 30 * 60 * 1000);
    assert.equal(res.diagnostics.length, 0);
    assert.deepEqual(res.checks, {
      schemaValid: true,
      overallStatusPassed: true,
      releaseMatches: true,
      commitMatches: true,
      policyDigestMatches: true,
      reportDigestMatches: true,
      freshnessValid: true,
      signatureValid: null,
      decoyValid: true,
      coverageValid: true,
      noSecretLeak: true,
    });
  });

  test("detects policy tampering, report tampering, and release version mismatch", () => {
    const policy = makeBasePolicy();
    const report = makePassingReport(BASE_TIME);
    const manifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
    });

    // Policy altered
    const alteredPolicy = structuredClone(policy);
    alteredPolicy.scanners = [{ tool: "trivy", required: false, minSeverity: "critical" }];
    const policyMismatch = verifyReleaseEvidence(manifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: alteredPolicy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
    });
    assert.equal(policyMismatch.verified, false);
    assert.equal(policyMismatch.verdict, "failed");
    assert.equal(policyMismatch.checks.policyDigestMatches, false);
    assert.ok(policyMismatch.diagnostics.some((d) => d.code === "POLICY_DIGEST_MISMATCH"));

    // Report altered
    const alteredReport = structuredClone(report);
    alteredReport.findings[0]!.summary = "Tampered summary.";
    const reportMismatch = verifyReleaseEvidence(manifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: alteredReport,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
    });
    assert.equal(reportMismatch.verified, false);
    assert.equal(reportMismatch.verdict, "failed");
    assert.equal(reportMismatch.checks.reportDigestMatches, false);
    assert.ok(reportMismatch.diagnostics.some((d) => d.code === "REPORT_DIGEST_MISMATCH"));

    // Release version mismatch
    const releaseMismatch = verifyReleaseEvidence(manifest, {
      expectedReleaseVersion: "1.4.3",
      expectedPolicyConfig: policy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
    });
    assert.equal(releaseMismatch.verified, false);
    assert.equal(releaseMismatch.verdict, "failed");
    assert.equal(releaseMismatch.checks.releaseMatches, false);
    assert.ok(releaseMismatch.diagnostics.some((d) => d.code === "RELEASE_VERSION_MISMATCH"));
  });

  test("enforces exact freshness boundary with injected clock `now` for release, report, and decoy timestamps", () => {
    const policy = makeBasePolicy();
    const report = makePassingReport(BASE_TIME);
    const manifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy({ verifiedAt: BASE_TIME }),
    });

    // Exact boundary: age === maxAgeMs is still valid
    const atBoundary = verifyReleaseEvidence(manifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS + ONE_HOUR_MS,
      requireDecoy: true,
    });
    assert.equal(atBoundary.verified, true);
    assert.equal(atBoundary.verdict, "verified");
    assert.equal(atBoundary.ageMs, ONE_HOUR_MS);

    // 1ms past boundary: age === maxAgeMs + 1 is STALE
    const pastBoundary = verifyReleaseEvidence(manifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS + ONE_HOUR_MS + 1,
      requireDecoy: true,
    });
    assert.equal(pastBoundary.verified, false);
    assert.equal(pastBoundary.verdict, "failed");
    assert.equal(pastBoundary.checks.freshnessValid, false);
    assert.ok(pastBoundary.diagnostics.some((d) => d.code === "RELEASE_STALE"));
    assert.ok(pastBoundary.diagnostics.some((d) => d.code === "REPORT_STALE"));
    assert.ok(pastBoundary.diagnostics.some((d) => d.code === "DECOY_VERIFICATION_STALE"));

    // Future timestamp fails closed when maxFutureSkewMs is 0 (default)
    const inFuture = verifyReleaseEvidence(manifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS - 1,
      requireDecoy: true,
    });
    assert.equal(inFuture.verified, false);
    assert.equal(inFuture.verdict, "failed");
    assert.ok(inFuture.diagnostics.some((d) => d.code === "RELEASE_TIMESTAMP_IN_FUTURE"));

    // Fresh manifest wrapping a stale underlying Gate report still fails closed
    const staleReport = makePassingReport("2026-12-20T09:00:00.000Z");
    const manifestWithStaleReport = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report: staleReport,
    });
    const staleReportCheck = verifyReleaseEvidence(manifestWithStaleReport, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: staleReport,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
    });
    assert.equal(staleReportCheck.verified, false);
    assert.equal(staleReportCheck.verdict, "failed");
    assert.ok(staleReportCheck.diagnostics.some((d) => d.code === "REPORT_STALE"));
  });

  test("fails closed on Decoy release mismatch, missing required scenario, unreachable destination, unverified channel, and self-test-only channel", () => {
    const policy = makeBasePolicy();
    const report = makePassingReport(BASE_TIME);

    // 1. Decoy required but absent
    const gateOnly = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
    });
    const missingDecoy = verifyReleaseEvidence(gateOnly, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
    });
    assert.equal(missingDecoy.verified, false);
    assert.equal(missingDecoy.verdict, "failed");
    assert.equal(missingDecoy.checks.decoyValid, false);
    assert.ok(missingDecoy.diagnostics.some((d) => d.code === "DECOY_REQUIRED_BUT_MISSING"));

    // 2. Decoy release version mismatch
    const wrongDecoyRelease = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy({ deployedReleaseVersion: "1.4.1" }),
    });
    const mismatchRes = verifyReleaseEvidence(wrongDecoyRelease, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
    });
    assert.equal(mismatchRes.verified, false);
    assert.equal(mismatchRes.verdict, "failed");
    assert.ok(mismatchRes.diagnostics.some((d) => d.code === "DECOY_RELEASE_MISMATCH"));

    // 3. Missing required Decoy scenario
    const missingScenarioManifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy({
        deployedScenarios: ["archived-export"],
        requiredScenarios: ["archived-export", "mcp-ghost-tool"],
      }),
    });
    const missingScenarioRes = verifyReleaseEvidence(missingScenarioManifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
      requiredDecoyScenarios: ["archived-export", "mcp-ghost-tool", "canary-key-probe"],
    });
    assert.equal(missingScenarioRes.verified, false);
    assert.equal(missingScenarioRes.verdict, "failed");
    const scenarioDiag = missingScenarioRes.diagnostics.find((d) => d.code === "DECOY_SCENARIO_MISSING");
    assert.ok(scenarioDiag);
    assert.match(scenarioDiag.message, /canary-key-probe/);
    assert.match(scenarioDiag.message, /mcp-ghost-tool/);

    // 4. Notification destination unreachable
    const unreachableManifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy({
        notificationDestinationReachable: false,
        notificationChannelVerified: false,
      }),
    });
    const unreachableRes = verifyReleaseEvidence(unreachableManifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
    });
    assert.equal(unreachableRes.verified, false);
    assert.equal(unreachableRes.verdict, "failed");
    assert.ok(unreachableRes.diagnostics.some((d) => d.code === "DECOY_NOTIFICATION_UNREACHABLE"));

    // 5. Notification channel NOT independently verified (event created / destination reachable, receipt unconfirmed)
    const unverifiedChannelManifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy({
        notificationDestinationReachable: true,
        notificationChannelVerified: false,
        selfTestExecuted: true,
      }),
    });
    const unverifiedChannelRes = verifyReleaseEvidence(unverifiedChannelManifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
    });
    assert.equal(unverifiedChannelRes.verified, false);
    assert.equal(unverifiedChannelRes.verdict, "incomplete");
    assert.ok(unverifiedChannelRes.diagnostics.some((d) => d.code === "DECOY_NOTIFICATION_UNVERIFIED"));

    // 6. Strict distinction: self_test channel alone never satisfies operational channel verification
    const selfTestOnlyManifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy({
        notificationDestinationReachable: true,
        notificationChannelVerified: true,
        notificationChannelType: "self_test",
        selfTestExecuted: true,
      }),
    });
    const selfTestOnlyRes = verifyReleaseEvidence(selfTestOnlyManifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
    });
    assert.equal(selfTestOnlyRes.verified, false);
    assert.equal(selfTestOnlyRes.verdict, "incomplete");
    assert.ok(selfTestOnlyRes.diagnostics.some((d) => d.code === "DECOY_SELF_TEST_ONLY"));
  });

  test("never returns verified when overallStatus is incomplete or fail, or when a required coverage domain is not verified", () => {
    const policy = makeBasePolicy();

    // Incomplete Gate report (empty findings)
    const incompleteReport: CheckReport = {
      ...buildReport({
        targetDir: "/workspace/billing-app",
        projectName: "billing-app",
        findings: [],
      }),
      generatedAt: BASE_TIME,
    };
    assert.equal(incompleteReport.overallStatus, "incomplete");

    const incompleteManifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report: incompleteReport,
    });
    const incompleteRes = verifyReleaseEvidence(incompleteManifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: incompleteReport,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
    });
    assert.equal(incompleteRes.verified, false);
    assert.equal(incompleteRes.verdict, "incomplete");
    assert.equal(incompleteRes.checks.overallStatusPassed, false);
    assert.ok(incompleteRes.diagnostics.some((d) => d.code === "GATE_STATUS_INCOMPLETE"));

    // Passing Gate report, but caller requires live-database which was not-run
    const passingReport = makePassingReport(BASE_TIME);
    const manifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report: passingReport,
    });
    const missingLiveDb = verifyReleaseEvidence(manifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: passingReport,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requiredCoverageDomains: ["secret-scan", "live-database"],
    });
    assert.equal(missingLiveDb.verified, false);
    assert.equal(missingLiveDb.verdict, "incomplete");
    assert.equal(missingLiveDb.checks.coverageValid, false);
    assert.ok(missingLiveDb.diagnostics.some((d) => d.code === "COVERAGE_DOMAIN_NOT_VERIFIED"));

    // Explicit live-database override with timestamp satisfies requiredCoverageDomains
    const withLiveDb = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report: passingReport,
      domainCoverageOverrides: {
        "live-database": {
          status: "verified",
          checkedAt: BASE_TIME,
          tools: ["pgtap"],
          detail: "Executed 6 pgTAP owner-isolation assertions against local Postgres.",
        },
      },
    });
    const liveDbVerified = verifyReleaseEvidence(withLiveDb, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: passingReport,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requiredCoverageDomains: ["secret-scan", "static-sql", "live-database"],
    });
    assert.equal(liveDbVerified.verified, true);
    assert.equal(liveDbVerified.verdict, "verified");

    // Failed Gate report NEVER returns verified
    const failingReport: CheckReport = {
      ...buildReport({
        targetDir: "/workspace/billing-app",
        projectName: "billing-app",
        findings: [
          {
            ruleId: "SEC-01",
            category: "secrets",
            status: "fail",
            severity: "critical",
            title: "Exposed server secret",
            summary: "Detected server secret in client bundle.",
            evidence: "src/client.ts:4",
          },
        ],
      }),
      generatedAt: BASE_TIME,
    };
    const failingManifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report: failingReport,
    });
    const failingRes = verifyReleaseEvidence(failingManifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: failingReport,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
    });
    assert.equal(failingRes.verified, false);
    assert.equal(failingRes.verdict, "failed");
    assert.ok(failingRes.diagnostics.some((d) => d.code === "GATE_STATUS_FAILED"));

    // Missing policy expectation fails closed
    const noPolicyExpectation = verifyReleaseEvidence(manifest, {
      expectedReleaseVersion: "1.4.2",
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
    });
    assert.equal(noPolicyExpectation.verified, false);
    assert.equal(noPolicyExpectation.verdict, "failed");
    assert.ok(noPolicyExpectation.diagnostics.some((d) => d.code === "POLICY_DIGEST_EXPECTATION_MISSING"));

    // Coverage claiming verified with null checkedAt or stale timestamp fails closed
    const staleLiveDb = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report: passingReport,
      domainCoverageOverrides: {
        "live-database": {
          status: "verified",
          checkedAt: "2026-12-20T08:00:00.000Z",
          tools: ["pgtap"],
        },
      },
    });
    const staleDomainRes = verifyReleaseEvidence(staleLiveDb, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requiredCoverageDomains: ["live-database"],
    });
    assert.equal(staleDomainRes.verified, false);
    assert.equal(staleDomainRes.verdict, "failed");
    assert.ok(staleDomainRes.diagnostics.some((d) => d.code === "COVERAGE_DOMAIN_STALE"));
  });

  test("fails closed on Decoy disabled when required, zero deployed scenarios, and enabled-manifest defects even without requireDecoy", () => {
    const policy = makeBasePolicy();
    const report = makePassingReport(BASE_TIME);

    // Decoy present with enabled: false while requireDecoy: true
    const disabledDecoyManifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy({ enabled: false }),
    });
    const disabledRes = verifyReleaseEvidence(disabledDecoyManifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
    });
    assert.equal(disabledRes.verified, false);
    assert.equal(disabledRes.verdict, "failed");
    assert.ok(disabledRes.diagnostics.some((d) => d.code === "DECOY_REQUIRED_BUT_DISABLED"));

    // Decoy enabled on manifest with zero scenarios fails closed even if requireDecoy is omitted
    const emptyScenariosManifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy({ deployedScenarios: [], requiredScenarios: [] }),
    });
    const emptyScenariosRes = verifyReleaseEvidence(emptyScenariosManifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
    });
    assert.equal(emptyScenariosRes.verified, false);
    assert.equal(emptyScenariosRes.checks.decoyValid, false);
    assert.ok(emptyScenariosRes.diagnostics.some((d) => d.code === "DECOY_NO_SCENARIOS_DEPLOYED"));
  });
});

describe("Optional local HMAC-SHA256 signature verification (timingSafeEqual)", () => {
  test("verifies valid embedded and detached signatures and rejects tampered payloads, altered signatures, wrong keys, and wrong keyIds", () => {
    const policy = makeBasePolicy();
    const report = makePassingReport(BASE_TIME);
    const unsigned = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy(),
    });

    // Embedded signature
    const signed = signReleaseEvidenceManifest(unsigned, SYNTHETIC_HMAC_KEY, {
      keyId: "ci-local-k1",
      signedAt: BASE_TIME,
    });
    assert.equal(signed.signature?.algorithm, "hmac-sha256");
    assert.equal(signed.signature?.scope, "local-shared-key");
    assert.equal(signed.signature?.payloadDigest, computeManifestPayloadDigest(unsigned));
    assert.equal(unsigned.signature, undefined, "signReleaseEvidenceManifest must not mutate input");

    const embeddedOk = verifyReleaseEvidence(signed, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
      hmac: { key: SYNTHETIC_HMAC_KEY, keyId: "ci-local-k1" },
    });
    assert.equal(embeddedOk.verified, true);
    assert.equal(embeddedOk.checks.signatureValid, true);

    // Detached signature
    const detachedSig = createReleaseEvidenceSignature(unsigned, SYNTHETIC_HMAC_KEY, {
      keyId: "ci-detached-k1",
      signedAt: BASE_TIME,
    });
    const detachedOk = verifyReleaseEvidence(unsigned, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
      hmac: { key: SYNTHETIC_HMAC_KEY, keyId: "ci-detached-k1", detachedSignature: detachedSig },
    });
    assert.equal(detachedOk.verified, true);
    assert.equal(detachedOk.checks.signatureValid, true);

    // Tampered manifest after signing
    const tamperedManifest: ReleaseEvidenceManifest = structuredClone(signed);
    tamperedManifest.summary.passed = 999;
    const tamperedRes = verifyReleaseEvidence(tamperedManifest, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
      hmac: { key: SYNTHETIC_HMAC_KEY, keyId: "ci-local-k1" },
    });
    assert.equal(tamperedRes.verified, false);
    assert.equal(tamperedRes.verdict, "failed");
    assert.equal(tamperedRes.checks.signatureValid, false);
    assert.ok(tamperedRes.diagnostics.some((d) => d.code === "SIGNATURE_INVALID"));

    // Altered signature hex (flipped nibble) and short malformed hex (must not throw RangeError)
    const flippedSig: ReleaseEvidenceManifest = structuredClone(signed);
    const firstChar = flippedSig.signature!.value[0] === "a" ? "b" : "a";
    flippedSig.signature!.value = `${firstChar}${flippedSig.signature!.value.slice(1)}`;
    assert.equal(verifyReleaseEvidenceSignature(flippedSig, SYNTHETIC_HMAC_KEY).valid, false);

    const shortSig: ReleaseEvidenceManifest = structuredClone(signed);
    shortSig.signature!.value = "deadbeef";
    assert.equal(verifyReleaseEvidenceSignature(shortSig, SYNTHETIC_HMAC_KEY).valid, false);

    // Wrong key
    const wrongKeyRes = verifyReleaseEvidence(signed, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      expectedReport: report,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
      hmac: { key: "wrong-shared-key-value", keyId: "ci-local-k1" },
    });
    assert.equal(wrongKeyRes.verified, false);
    assert.equal(wrongKeyRes.checks.signatureValid, false);
    // Ensure neither key leaks into diagnostics
    const diagJson = JSON.stringify(wrongKeyRes.diagnostics);
    assert.equal(diagJson.includes(SYNTHETIC_HMAC_KEY), false);
    assert.equal(diagJson.includes("wrong-shared-key-value"), false);

    // Wrong keyId
    const wrongKeyId = verifyReleaseEvidenceSignature(signed, SYNTHETIC_HMAC_KEY, {
      expectedKeyId: "different-key-id",
    });
    assert.equal(wrongKeyId.valid, false);

    // Missing signature when required
    const missingSigRes = verifyReleaseEvidence(unsigned, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
      hmac: { key: SYNTHETIC_HMAC_KEY },
    });
    assert.equal(missingSigRes.verified, false);
    assert.ok(missingSigRes.diagnostics.some((d) => d.code === "SIGNATURE_MISSING"));

    // Conflicting embedded and detached signatures fail closed
    const conflictingDetached = createReleaseEvidenceSignature(unsigned, SYNTHETIC_HMAC_KEY, {
      keyId: "other-key-id",
      signedAt: BASE_TIME,
    });
    const conflictRes = verifyReleaseEvidence(signed, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: policy,
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
      hmac: { key: SYNTHETIC_HMAC_KEY, detachedSignature: conflictingDetached },
    });
    assert.equal(conflictRes.verified, false);
    assert.equal(conflictRes.checks.signatureValid, false);
    assert.ok(conflictRes.diagnostics.some((d) => d.code === "SIGNATURE_CONFLICT"));
  });
});

describe("Zero secret or webhook URL leakage", () => {
  test("never leaks synthetic secrets or webhook URLs in manifests or verification diagnostics", () => {
    const leakyPolicy = {
      ...makeBasePolicy(),
      apiAuth: {
        baseUrl: `https://admin:${SYNTHETIC_SUPABASE_SECRET}@staging.example.invalid/api?token=${SYNTHETIC_STRIPE_SECRET}`,
        aliceToken: SYNTHETIC_STRIPE_SECRET,
        bobToken: SYNTHETIC_SUPABASE_SECRET,
        routes: [{ name: "inv", path: "/api/invoices/1", owner: "alice" as const }],
      },
      operationalWebhookUrl: SYNTHETIC_SLACK_WEBHOOK,
      testWebhookUrl: SYNTHETIC_DISCORD_WEBHOOK,
    };

    const report = makePassingReport(BASE_TIME);
    const manifest = buildReleaseEvidenceManifest({
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: leakyPolicy,
      report,
      decoy: makeValidDecoy({ environment: `staging (${SYNTHETIC_SLACK_WEBHOOK})` }),
      domainCoverageOverrides: {
        "live-database": {
          status: "verified",
          checkedAt: BASE_TIME,
          detail: `Verified with ${SYNTHETIC_STRIPE_SECRET} and ${SYNTHETIC_DISCORD_WEBHOOK}`,
        },
      },
      signingKey: SYNTHETIC_HMAC_KEY,
    });

    const manifestJson = JSON.stringify(manifest);
    for (const secret of [
      SYNTHETIC_STRIPE_SECRET,
      SYNTHETIC_SUPABASE_SECRET,
      SYNTHETIC_SLACK_WEBHOOK,
      SYNTHETIC_DISCORD_WEBHOOK,
      SYNTHETIC_HMAC_KEY,
    ]) {
      assert.equal(manifestJson.includes(secret), false, `Manifest must not contain secret: ${secret}`);
    }

    // Rejects webhook URLs passed as decoy.notificationDestinationLabel
    assert.throws(
      () =>
        buildReleaseEvidenceManifest({
          releaseVersion: "1.4.2",
          generatedAt: BASE_TIME,
          config: makeBasePolicy(),
          report,
          decoy: makeValidDecoy({ notificationDestinationLabel: SYNTHETIC_SLACK_WEBHOOK }),
        }),
      /symbolic label, never an HTTP\(S\) or webhook URL/,
    );

    // Crafted untrusted manifest containing a raw secret or webhook URL fails closed without echoing it
    const crafted = structuredClone(
      buildReleaseEvidenceManifest({
        releaseVersion: "1.4.2",
        generatedAt: BASE_TIME,
        config: makeBasePolicy(),
        report,
        decoy: makeValidDecoy(),
      }),
    );
    crafted.projectName = `app-${SYNTHETIC_STRIPE_SECRET}`;
    crafted.decoy!.notificationDestinationLabel = SYNTHETIC_DISCORD_WEBHOOK;

    const verifyCrafted = verifyReleaseEvidence(crafted, {
      expectedReleaseVersion: "1.4.2",
      expectedPolicyConfig: makeBasePolicy(),
      maxAgeMs: ONE_HOUR_MS,
      now: BASE_TIME_MS,
      requireDecoy: true,
    });
    assert.equal(verifyCrafted.verified, false);
    assert.equal(verifyCrafted.verdict, "failed");
    assert.equal(verifyCrafted.checks.noSecretLeak, false);
    assert.ok(verifyCrafted.diagnostics.some((d) => d.code === "MANIFEST_SECRET_LEAK"));

    const verifyJson = JSON.stringify(verifyCrafted);
    assert.equal(verifyJson.includes(SYNTHETIC_STRIPE_SECRET), false);
    assert.equal(verifyJson.includes(SYNTHETIC_DISCORD_WEBHOOK), false);
  });
});

describe("Draft 2020-12 JSON Schema validation (luregate.release-evidence.0.1.0.schema.json)", () => {
  test("schema compiles under Ajv strict mode and validates valid and invalid release evidence manifests", () => {
    const schema = JSON.parse(readFileSync(SCHEMA_PATH, "utf8")) as Record<string, unknown>;
    assert.equal(schema.$schema, "https://json-schema.org/draft/2020-12/schema");
    assert.equal(schema.$id, RELEASE_EVIDENCE_SCHEMA_ID);

    const ajv = new Ajv2020({ strict: true, allErrors: true });
    assert.equal(ajv.validateSchema(schema), true);
    const validate = ajv.compile(schema);

    const policy = makeBasePolicy();
    const report = makePassingReport(BASE_TIME);

    const gateOnly = buildReleaseEvidenceManifest({
      schemaUri: RELEASE_EVIDENCE_SCHEMA_ID,
      releaseVersion: "1.4.2",
      generatedAt: BASE_TIME,
      config: policy,
      report,
    });
    assert.equal(validate(gateOnly), true, JSON.stringify(validate.errors, null, 2));

    const signedWithDecoy = buildReleaseEvidenceManifest({
      schemaUri: RELEASE_EVIDENCE_SCHEMA_ID,
      releaseVersion: "1.4.2",
      commitSha: "f38ef9d",
      generatedAt: BASE_TIME,
      config: policy,
      report,
      decoy: makeValidDecoy(),
      signingKey: SYNTHETIC_HMAC_KEY,
      signingKeyId: "local-ci-1",
    });
    assert.equal(validate(signedWithDecoy), true, JSON.stringify(validate.errors, null, 2));

    // Additive forward compatibility within 0.1.0
    const additive = {
      ...signedWithDecoy,
      attestationRef: "urn:example:sigstore-bundle:future",
    };
    assert.equal(validate(additive), true, JSON.stringify(validate.errors, null, 2));

    // Invalid payloads rejected
    const invalidCases: [string, unknown][] = [
      ["wrong schemaVersion", { ...gateOnly, schemaVersion: "0.2.0" }],
      ["malformed policyDigest", { ...gateOnly, policyDigest: "md5:1234" }],
      ["malformed reportDigest", { ...gateOnly, reportDigest: "sha256:ZZZZ" }],
      ["malformed commitSha", { ...gateOnly, commitSha: "not-a-sha" }],
      [
        "verified coverage with null checkedAt",
        {
          ...gateOnly,
          coverage: [{ domain: "secret-scan", status: "verified", checkedAt: null }],
        },
      ],
      [
        "invalid signature scope claiming sigstore",
        {
          ...signedWithDecoy,
          signature: { ...signedWithDecoy.signature!, scope: "sigstore" },
        },
      ],
      [
        "missing decoy notificationDestinationReachable",
        {
          ...signedWithDecoy,
          decoy: {
            enabled: true,
            deployedReleaseVersion: "1.4.2",
            deployedScenarios: ["archived-export"],
            requiredScenarios: ["archived-export"],
            notificationChannelVerified: true,
            verifiedAt: BASE_TIME,
          },
        },
      ],
    ];

    for (const [label, candidate] of invalidCases) {
      assert.equal(validate(candidate), false, `Expected schema to reject: ${label}`);
    }

    // Confirm canonicalizeJson stays consistent with JSON-serialized manifests
    assert.equal(
      canonicalizeJson(gateOnly),
      canonicalizeJson(JSON.parse(JSON.stringify(gateOnly))),
    );
  });
});
