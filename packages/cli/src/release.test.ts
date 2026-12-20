import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildReport,
  computePolicyDigest,
  computeReportDigest,
  type CheckReport,
  type ReleaseDecoyEvidence,
  type ReleaseEvidenceManifest,
} from "@luregate/core";
import {
  AGENT_JSON_CONTRACT_VERSION,
  type AgentJsonCommand,
  type AgentJsonContractFields,
  type AgentJsonOutcome,
} from "./agent-json.js";

const CLI_PATH = fileURLToPath(new URL("./bin.js", import.meta.url));

const SYNTHETIC_STRIPE_SECRET = ["sk_live_", "releaseCliTestSyntheticKey99887766"].join("");
const SYNTHETIC_DISCORD_WEBHOOK = [
  "https://discord.com/api/webhooks/",
  "000000000000000000/",
  "syntheticReleaseCliWebhookTokenZZZ",
].join("");
const SYNTHETIC_HMAC_KEY = ["hmac-local-test-key-", "release-cli-synthetic-001"].join("");
const SYNTHETIC_WRONG_HMAC_KEY = ["hmac-wrong-test-key-", "release-cli-synthetic-999"].join("");

interface CommandResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

function createOfflineEnv(extra: Record<string, string> = {}): Record<string, string> {
  return {
    PATH: `${dirname(process.execPath)}:/usr/bin:/bin`,
    NO_COLOR: "1",
    LANG: "C.UTF-8",
    HTTP_PROXY: "http://127.0.0.1:1",
    HTTPS_PROXY: "http://127.0.0.1:1",
    ALL_PROXY: "http://127.0.0.1:1",
    NO_PROXY: "",
    ...extra,
  };
}

function runCli(
  args: string[],
  cwd: string,
  extraEnv: Record<string, string> = {},
): CommandResult {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    env: createOfflineEnv(extraEnv),
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 20_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null, `CLI terminated by signal ${res.signal}: luregate ${args.join(" ")}`);
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
  };
}

function assertContract(
  res: CommandResult,
  expected: {
    command: AgentJsonCommand;
    outcome: AgentJsonOutcome;
    exitCode: 0 | 1 | 2;
  },
): AgentJsonContractFields & Record<string, unknown> {
  assert.equal(
    res.status,
    expected.exitCode,
    `Unexpected exit code.\nstdout:\n${res.stdout}\nstderr:\n${res.stderr}`,
  );
  assert.equal(res.stderr, "", `Expected empty stderr in --json mode, got:\n${res.stderr}`);
  const parsed = JSON.parse(res.stdout) as AgentJsonContractFields & Record<string, unknown>;
  assert.equal(parsed.contractVersion, AGENT_JSON_CONTRACT_VERSION);
  assert.equal(parsed.command, expected.command);
  assert.equal(parsed.outcome, expected.outcome);
  assert.equal(parsed.exitCode, expected.exitCode);
  assert.ok(Array.isArray(parsed.diagnostics));
  return parsed;
}

function makeConfig(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schemaVersion: "0.1.0",
    projectName: "release-cli-demo",
    secrets: { enabled: true },
    ...overrides,
  };
}

function makePassingReport(generatedAt = new Date().toISOString()): CheckReport {
  const report = buildReport({
    targetDir: "/workspace/release-cli-demo",
    projectName: "release-cli-demo",
    findings: [
      {
        ruleId: "SEC-OK",
        category: "secrets",
        status: "pass",
        severity: "info",
        title: "No exposed server secrets found",
        summary: "Scanned 6 files cleanly.",
        evidence: "6 files scanned.",
        evidenceKind: "secret-scan",
      },
    ],
  });
  return { ...report, generatedAt };
}

function makeIncompleteReport(generatedAt = new Date().toISOString()): CheckReport {
  const report = buildReport({
    targetDir: "/workspace/release-cli-demo",
    projectName: "release-cli-demo",
    findings: [
      {
        ruleId: "CFG-01",
        category: "config",
        status: "incomplete",
        severity: "high",
        title: "Configuration missing",
        summary: "Required check did not complete.",
        evidence: "Missing config.",
        evidenceKind: "configuration",
      },
    ],
  });
  return { ...report, generatedAt };
}

function makeValidDecoy(overrides: Partial<ReleaseDecoyEvidence> = {}): ReleaseDecoyEvidence {
  return {
    enabled: true,
    environment: "staging",
    deployedReleaseVersion: "1.4.2",
    deployedScenarios: ["archived-export", "mcp-ghost-tool"],
    requiredScenarios: ["archived-export"],
    notificationChannelVerified: true,
    notificationDestinationReachable: true,
    notificationChannelType: "operational",
    selfTestExecuted: true,
    notificationDestinationLabel: "ops-slack-primary",
    verifiedAt: new Date().toISOString(),
    ...overrides,
  };
}

function writeJson(dir: string, filename: string, value: unknown): string {
  const abs = join(dir, filename);
  writeFileSync(abs, JSON.stringify(value, null, 2), "utf8");
  return abs;
}

describe("luregate release attest/verify CLI (closed stdin, offline)", () => {
  test("help output documents release subcommands and stays backward compatible", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-release-help-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const topHelp = runCli(["--help"], dir);
    assert.equal(topHelp.status, 0);
    assert.match(topHelp.stdout, /luregate release attest/);
    assert.match(topHelp.stdout, /luregate release verify/);
    assert.match(topHelp.stdout, /luregate check/);

    const relHelp = runCli(["release", "--help"], dir);
    assert.equal(relHelp.status, 0);
    assert.match(relHelp.stdout, /--sign-key-env/);
    assert.match(relHelp.stdout, /--expect-policy-digest/);
    assert.match(relHelp.stdout, /Sigstore\/Cosign/);
  });

  test("nominal attest + verify succeeds (exit 0), writes --out only on explicit opt-in, and honors Agent JSON 1.0", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-release-nominal-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const config = makeConfig();
    const report = makePassingReport();
    const configPath = writeJson(dir, "config.json", config);
    const reportPath = writeJson(dir, "report.json", report);
    const decoyPath = writeJson(dir, "decoy.json", makeValidDecoy());
    const outPath = join(dir, "artifacts", "manifest.json");

    // Without --out, nothing is written to disk
    const previewRes = runCli(
      [
        "release",
        "attest",
        "--report",
        reportPath,
        "--release",
        "1.4.2",
        "--config",
        configPath,
        "--json",
      ],
      dir,
    );
    const previewJson = assertContract(previewRes, {
      command: "release attest",
      outcome: "ok",
      exitCode: 0,
    });
    assert.equal(existsSync(outPath), false);
    assert.equal(previewJson.schemaVersion, "0.1.0");
    assert.equal(previewJson.releaseVersion, "1.4.2");
    assert.equal(previewJson.policyDigest, computePolicyDigest(config));
    assert.equal(previewJson.reportDigest, computeReportDigest(report));
    assert.equal(previewJson.signature, undefined);

    // With explicit --out, --commit, and --decoy-file (plus an ambient key that must NOT be used)
    const attestRes = runCli(
      [
        "release",
        "attest",
        "--report",
        reportPath,
        "--release",
        "1.4.2",
        "--config",
        configPath,
        "--commit",
        "abcdef1234",
        "--decoy-file",
        decoyPath,
        "--out",
        outPath,
        "--json",
      ],
      dir,
      { LUREGATE_HMAC_KEY: SYNTHETIC_HMAC_KEY },
    );
    const attestJson = assertContract(attestRes, {
      command: "release attest",
      outcome: "ok",
      exitCode: 0,
    });
    assert.equal(attestJson.signature, undefined);
    assert.ok(existsSync(outPath));

    const manifestOnDisk = JSON.parse(readFileSync(outPath, "utf8")) as ReleaseEvidenceManifest;
    assert.equal(manifestOnDisk.schemaVersion, "0.1.0");
    assert.equal(manifestOnDisk.commitSha, "abcdef1234");
    assert.equal(manifestOnDisk.signature, undefined);

    // Nominal verify with explicit policy, report, release, decoy & repeatable scenarios
    const verifyRes = runCli(
      [
        "release",
        "verify",
        "--manifest",
        outPath,
        "--expect-release",
        "1.4.2",
        "--expect-policy-digest",
        computePolicyDigest(config),
        "--expect-report-digest",
        computeReportDigest(report),
        "--max-age-ms",
        "60000",
        "--require-decoy",
        "--expect-decoy-scenario",
        "archived-export",
        "--expect-decoy-scenario",
        "mcp-ghost-tool",
        "--json",
      ],
      dir,
    );
    const verifyJson = assertContract(verifyRes, {
      command: "release verify",
      outcome: "ok",
      exitCode: 0,
    });
    assert.equal(verifyJson.verdict, "verified");
    assert.equal(verifyJson.verified, true);

    // Fail-closed: omitting --expect-policy-digest fails (exit 1)
    const missingPolicyExpect = runCli(
      ["release", "verify", "--manifest", outPath, "--expect-release", "1.4.2", "--json"],
      dir,
    );
    const missingPolicyJson = assertContract(missingPolicyExpect, {
      command: "release verify",
      outcome: "finding",
      exitCode: 1,
    });
    assert.equal(missingPolicyJson.verdict, "failed");
    assert.ok(
      (missingPolicyJson.diagnostics as Array<{ code: string }>).some(
        (d) => d.code === "POLICY_DIGEST_EXPECTATION_MISSING",
      ),
    );
  });

  test("rejects tampered manifest (exit 1)", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-release-tampered-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const config = makeConfig();
    const report = makePassingReport();
    const configPath = writeJson(dir, "config.json", config);
    const reportPath = writeJson(dir, "report.json", report);
    const outPath = join(dir, "manifest.json");

    assert.equal(
      runCli(
        [
          "release",
          "attest",
          "--report",
          reportPath,
          "--release",
          "1.4.2",
          "--config",
          configPath,
          "--out",
          outPath,
        ],
        dir,
      ).status,
      0,
    );

    const tampered = JSON.parse(readFileSync(outPath, "utf8")) as ReleaseEvidenceManifest;
    tampered.reportDigest = `sha256:${"0".repeat(64)}`;
    const tamperedPath = writeJson(dir, "tampered.json", tampered);

    const verifyRes = runCli(
      [
        "release",
        "verify",
        "--manifest",
        tamperedPath,
        "--expect-release",
        "1.4.2",
        "--expect-policy-digest",
        computePolicyDigest(config),
        "--expect-report-digest",
        computeReportDigest(report),
        "--json",
      ],
      dir,
    );
    const verifyJson = assertContract(verifyRes, {
      command: "release verify",
      outcome: "finding",
      exitCode: 1,
    });
    assert.equal(verifyJson.verdict, "failed");
    assert.ok(
      (verifyJson.diagnostics as Array<{ code: string }>).some(
        (d) => d.code === "REPORT_DIGEST_MISMATCH",
      ),
    );
  });

  test("handles incomplete CheckReport fail-closed (exit 1 for both attest and verify)", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-release-incomplete-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const config = makeConfig();
    const report = makeIncompleteReport();
    const configPath = writeJson(dir, "config.json", config);
    const reportPath = writeJson(dir, "report.json", report);
    const outPath = join(dir, "incomplete-manifest.json");

    const attestRes = runCli(
      [
        "release",
        "attest",
        "--report",
        reportPath,
        "--release",
        "1.4.2",
        "--config",
        configPath,
        "--out",
        outPath,
        "--json",
      ],
      dir,
    );
    const attestJson = assertContract(attestRes, {
      command: "release attest",
      outcome: "incomplete",
      exitCode: 1,
    });
    assert.equal(attestJson.overallStatus, "incomplete");
    assert.ok(existsSync(outPath));

    const verifyRes = runCli(
      [
        "release",
        "verify",
        "--manifest",
        outPath,
        "--expect-release",
        "1.4.2",
        "--expect-policy-digest",
        computePolicyDigest(config),
        "--json",
      ],
      dir,
    );
    const verifyJson = assertContract(verifyRes, {
      command: "release verify",
      outcome: "incomplete",
      exitCode: 1,
    });
    assert.equal(verifyJson.verdict, "incomplete");
    assert.equal(verifyJson.verified, false);
    assert.ok(
      (verifyJson.diagnostics as Array<{ code: string }>).some(
        (d) => d.code === "GATE_STATUS_INCOMPLETE",
      ),
    );
  });

  test("fails closed when a required Decoy scenario is missing (exit 1)", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-release-decoy-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const config = makeConfig();
    const report = makePassingReport();
    const configPath = writeJson(dir, "config.json", config);
    const reportPath = writeJson(dir, "report.json", report);
    const decoyPath = writeJson(
      dir,
      "decoy.json",
      makeValidDecoy({
        deployedScenarios: ["archived-export"],
        requiredScenarios: ["archived-export"],
      }),
    );
    const outPath = join(dir, "manifest.json");

    assert.equal(
      runCli(
        [
          "release",
          "attest",
          "--report",
          reportPath,
          "--release",
          "1.4.2",
          "--config",
          configPath,
          "--decoy-file",
          decoyPath,
          "--out",
          outPath,
        ],
        dir,
      ).status,
      0,
    );

    const verifyRes = runCli(
      [
        "release",
        "verify",
        "--manifest",
        outPath,
        "--expect-release",
        "1.4.2",
        "--expect-policy-digest",
        computePolicyDigest(config),
        "--expect-decoy-scenario",
        "archived-export",
        "--expect-decoy-scenario",
        "mcp-ghost-tool",
        "--json",
      ],
      dir,
    );
    const verifyJson = assertContract(verifyRes, {
      command: "release verify",
      outcome: "finding",
      exitCode: 1,
    });
    assert.equal(verifyJson.verdict, "failed");
    assert.ok(
      (verifyJson.diagnostics as Array<{ code: string }>).some(
        (d) => d.code === "DECOY_SCENARIO_MISSING",
      ),
    );
  });

  test("rejects stale release manifest exceeding --max-age-ms (exit 1)", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-release-stale-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const config = makeConfig();
    const oldTimestamp = "2020-01-01T00:00:00.000Z";
    const report = makePassingReport(oldTimestamp);
    const configPath = writeJson(dir, "config.json", config);
    const reportPath = writeJson(dir, "report.json", report);
    const outPath = join(dir, "manifest.json");

    assert.equal(
      runCli(
        [
          "release",
          "attest",
          "--report",
          reportPath,
          "--release",
          "1.4.2",
          "--config",
          configPath,
          "--out",
          outPath,
        ],
        dir,
      ).status,
      0,
    );

    // Backdate manifest generatedAt as well so both manifest & report are stale
    const stale = JSON.parse(readFileSync(outPath, "utf8")) as ReleaseEvidenceManifest;
    stale.generatedAt = oldTimestamp;
    const stalePath = writeJson(dir, "stale.json", stale);

    const verifyRes = runCli(
      [
        "release",
        "verify",
        "--manifest",
        stalePath,
        "--expect-release",
        "1.4.2",
        "--expect-policy-digest",
        computePolicyDigest(config),
        "--max-age-ms",
        "60000",
        "--json",
      ],
      dir,
    );
    const verifyJson = assertContract(verifyRes, {
      command: "release verify",
      outcome: "finding",
      exitCode: 1,
    });
    assert.equal(verifyJson.verdict, "failed");
    const codes = (verifyJson.diagnostics as Array<{ code: string }>).map((d) => d.code);
    assert.ok(codes.includes("RELEASE_STALE"));
    assert.ok(codes.includes("REPORT_STALE"));
  });

  test("verifies local HMAC-SHA256 signature with valid key (exit 0) and rejects wrong key or tampered payload (exit 1)", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-release-hmac-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const config = makeConfig();
    const report = makePassingReport();
    const configPath = writeJson(dir, "config.json", config);
    const reportPath = writeJson(dir, "report.json", report);
    const outPath = join(dir, "signed-manifest.json");

    const attestRes = runCli(
      [
        "release",
        "attest",
        "--report",
        reportPath,
        "--release",
        "1.4.2",
        "--config",
        configPath,
        "--sign-key-env",
        "LUREGATE_TEST_SIGN_KEY",
        "--out",
        outPath,
        "--json",
      ],
      dir,
      { LUREGATE_TEST_SIGN_KEY: SYNTHETIC_HMAC_KEY },
    );
    const attestJson = assertContract(attestRes, {
      command: "release attest",
      outcome: "ok",
      exitCode: 0,
    });
    assert.equal(
      (attestJson.signature as { algorithm: string; scope: string }).algorithm,
      "hmac-sha256",
    );
    assert.equal(
      (attestJson.signature as { algorithm: string; scope: string }).scope,
      "local-shared-key",
    );
    assert.equal(attestRes.stdout.includes(SYNTHETIC_HMAC_KEY), false);

    // Valid key -> exit 0
    const okVerify = runCli(
      [
        "release",
        "verify",
        "--manifest",
        outPath,
        "--expect-release",
        "1.4.2",
        "--expect-policy-digest",
        computePolicyDigest(config),
        "--sign-key-env",
        "LUREGATE_TEST_SIGN_KEY",
        "--json",
      ],
      dir,
      { LUREGATE_TEST_SIGN_KEY: SYNTHETIC_HMAC_KEY },
    );
    const okJson = assertContract(okVerify, {
      command: "release verify",
      outcome: "ok",
      exitCode: 0,
    });
    assert.equal(okJson.verdict, "verified");
    assert.equal((okJson.checks as { signatureValid: boolean }).signatureValid, true);

    // Wrong key -> exit 1 without leaking either key
    const wrongVerify = runCli(
      [
        "release",
        "verify",
        "--manifest",
        outPath,
        "--expect-release",
        "1.4.2",
        "--expect-policy-digest",
        computePolicyDigest(config),
        "--sign-key-env",
        "LUREGATE_TEST_SIGN_KEY",
        "--json",
      ],
      dir,
      { LUREGATE_TEST_SIGN_KEY: SYNTHETIC_WRONG_HMAC_KEY },
    );
    const wrongJson = assertContract(wrongVerify, {
      command: "release verify",
      outcome: "finding",
      exitCode: 1,
    });
    assert.equal(wrongJson.verdict, "failed");
    assert.ok(
      (wrongJson.diagnostics as Array<{ code: string }>).some(
        (d) => d.code === "SIGNATURE_INVALID",
      ),
    );
    assert.equal(wrongVerify.stdout.includes(SYNTHETIC_HMAC_KEY), false);
    assert.equal(wrongVerify.stdout.includes(SYNTHETIC_WRONG_HMAC_KEY), false);

    // Tampered signed manifest with valid key -> exit 1
    const tampered = JSON.parse(readFileSync(outPath, "utf8")) as ReleaseEvidenceManifest;
    tampered.projectName = "tampered-project";
    const tamperedPath = writeJson(dir, "tampered-signed.json", tampered);

    const tamperedVerify = runCli(
      [
        "release",
        "verify",
        "--manifest",
        tamperedPath,
        "--expect-release",
        "1.4.2",
        "--expect-policy-digest",
        computePolicyDigest(config),
        "--sign-key-env",
        "LUREGATE_TEST_SIGN_KEY",
        "--json",
      ],
      dir,
      { LUREGATE_TEST_SIGN_KEY: SYNTHETIC_HMAC_KEY },
    );
    assertContract(tamperedVerify, {
      command: "release verify",
      outcome: "finding",
      exitCode: 1,
    });
  });

  test("returns exit 2 for invalid CLI arguments, missing files, unset env key, and export errors", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-release-errors-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const configPath = writeJson(dir, "config.json", makeConfig());
    const reportPath = writeJson(dir, "report.json", makePassingReport());
    const badJsonPath = join(dir, "bad.json");
    writeFileSync(badJsonPath, `{ "secret": "${SYNTHETIC_STRIPE_SECRET}", `, "utf8");
    const dirPath = join(dir, "not-a-file");
    mkdirSync(dirPath, { recursive: true });

    const cases: Array<{ args: string[]; command: AgentJsonCommand }> = [
      { args: ["release", "bogus", "--json"], command: "release" },
      { args: ["release", "attest", "--json"], command: "release attest" },
      { args: ["release", "attest", "--report", reportPath, "--json"], command: "release attest" },
      {
        args: ["release", "attest", "--report", join(dir, "missing.json"), "--release", "1.0.0", "--config", configPath, "--json"],
        command: "release attest",
      },
      {
        args: ["release", "attest", "--report", reportPath, "--release", "1.0.0", "--config", join(dir, "missing-cfg.json"), "--json"],
        command: "release attest",
      },
      {
        args: ["release", "attest", "--report", badJsonPath, "--release", "1.0.0", "--config", configPath, "--json"],
        command: "release attest",
      },
      {
        args: ["release", "attest", "--report", reportPath, "--release", "1.0.0", "--config", configPath, "--commit", "not-a-sha", "--json"],
        command: "release attest",
      },
      {
        args: ["release", "attest", "--report", reportPath, "--release", "1.0.0", "--config", configPath, "--sign-key-env", "123BAD", "--json"],
        command: "release attest",
      },
      {
        args: ["release", "attest", "--report", reportPath, "--release", "1.0.0", "--config", configPath, "--sign-key-env", "MISSING_ENV_KEY", "--json"],
        command: "release attest",
      },
      {
        args: ["release", "attest", "--report", reportPath, "--release", "1.0.0", "--config", configPath, "--out", dirPath, "--json"],
        command: "release attest",
      },
      { args: ["release", "verify", "--json"], command: "release verify" },
      { args: ["release", "verify", "--manifest", join(dir, "missing.json"), "--json"], command: "release verify" },
      { args: ["release", "verify", "--manifest", dirPath, "--json"], command: "release verify" },
      { args: ["release", "verify", "--manifest", badJsonPath, "--json"], command: "release verify" },
      {
        args: ["release", "verify", "--manifest", reportPath, "--expect-policy-digest", "md5:bad", "--json"],
        command: "release verify",
      },
      {
        args: ["release", "verify", "--manifest", reportPath, "--expect-report-digest", "sha256:ZZZZ", "--json"],
        command: "release verify",
      },
      {
        args: ["release", "verify", "--manifest", reportPath, "--max-age-ms", "-10", "--json"],
        command: "release verify",
      },
      {
        args: ["release", "verify", "--manifest", reportPath, "--sign-key-env", "UNSET_VERIFY_KEY", "--json"],
        command: "release verify",
      },
    ];

    for (const c of cases) {
      const res = runCli(c.args, dir);
      assertContract(res, { command: c.command, outcome: "error", exitCode: 2 });
      assert.equal(res.stdout.includes(SYNTHETIC_STRIPE_SECRET), false);
    }
  });

  test("never leaks synthetic secrets or webhook URLs across stdout, stderr, JSON, or output manifest", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-release-redact-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const configWithSecrets = makeConfig({
      apiAuth: {
        aliceToken: SYNTHETIC_STRIPE_SECRET,
        routes: [{ name: "r1", path: "/api/r1", owner: "alice" }],
      },
      webhookUrl: SYNTHETIC_DISCORD_WEBHOOK,
    });
    const report = makePassingReport();
    const configPath = writeJson(dir, "config.json", configWithSecrets);
    const reportPath = writeJson(dir, "report.json", report);
    const outPath = join(dir, "manifest.json");

    // 1. Secret & webhook in config must never appear in manifest or stdout
    const attestRes = runCli(
      [
        "release",
        "attest",
        "--report",
        reportPath,
        "--release",
        "1.4.2",
        "--config",
        configPath,
        "--sign-key-env",
        "LUREGATE_TEST_SIGN_KEY",
        "--out",
        outPath,
        "--json",
      ],
      dir,
      { LUREGATE_TEST_SIGN_KEY: SYNTHETIC_HMAC_KEY },
    );
    assertContract(attestRes, {
      command: "release attest",
      outcome: "ok",
      exitCode: 0,
    });
    const diskText = readFileSync(outPath, "utf8");
    for (const text of [attestRes.stdout, attestRes.stderr, diskText]) {
      assert.equal(text.includes(SYNTHETIC_STRIPE_SECRET), false);
      assert.equal(text.includes(SYNTHETIC_DISCORD_WEBHOOK), false);
      assert.equal(text.includes(SYNTHETIC_HMAC_KEY), false);
    }

    // 2. Webhook URL in decoy notificationDestinationLabel is rejected (exit 2) without leaking
    const badDecoyPath = writeJson(
      dir,
      "bad-decoy.json",
      makeValidDecoy({ notificationDestinationLabel: SYNTHETIC_DISCORD_WEBHOOK }),
    );
    const badDecoyRes = runCli(
      [
        "release",
        "attest",
        "--report",
        reportPath,
        "--release",
        "1.4.2",
        "--config",
        configPath,
        "--decoy-file",
        badDecoyPath,
        "--json",
      ],
      dir,
    );
    assertContract(badDecoyRes, {
      command: "release attest",
      outcome: "error",
      exitCode: 2,
    });
    assert.equal(badDecoyRes.stdout.includes(SYNTHETIC_DISCORD_WEBHOOK), false);
    assert.equal(badDecoyRes.stderr.includes(SYNTHETIC_DISCORD_WEBHOOK), false);

    // 3. Tampered manifest containing raw secret & webhook fails verify with MANIFEST_SECRET_LEAK without echoing
    const leakedManifest = JSON.parse(diskText) as ReleaseEvidenceManifest;
    leakedManifest.projectName = `leaked-${SYNTHETIC_STRIPE_SECRET}-${SYNTHETIC_DISCORD_WEBHOOK}`;
    const leakedPath = writeJson(dir, "leaked.json", leakedManifest);

    const leakVerify = runCli(
      [
        "release",
        "verify",
        "--manifest",
        leakedPath,
        "--expect-release",
        "1.4.2",
        "--expect-policy-digest",
        computePolicyDigest(configWithSecrets),
        "--json",
      ],
      dir,
    );
    const leakJson = assertContract(leakVerify, {
      command: "release verify",
      outcome: "finding",
      exitCode: 1,
    });
    assert.ok(
      (leakJson.diagnostics as Array<{ code: string }>).some(
        (d) => d.code === "MANIFEST_SECRET_LEAK",
      ),
    );
    assert.equal(leakVerify.stdout.includes(SYNTHETIC_STRIPE_SECRET), false);
    assert.equal(leakVerify.stdout.includes(SYNTHETIC_DISCORD_WEBHOOK), false);
  });
});
