import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, test } from "node:test";
import Ajv2020 from "ajv/dist/2020.js";
import {
  buildReport,
  compareAccess,
  computePolicyDigest,
  evaluateAccess,
  formatConfigJsonSchema,
  loadConfig,
  planInit,
  previewAccessRule,
  previewConfigMigrationObject,
  RELEASE_EVIDENCE_SCHEMA_ID,
  runChecks,
  runChecksAsync,
  runStagedChecks,
  validateAccessRule,
  validateApprovedAccessRule,
  validateConfigObject,
} from "../packages/core/dist/index.js";
import {
  DecoyEngine,
  formatWebhookBody,
  SYNTHETIC_ARCHIVES,
} from "../packages/decoy/dist/index.js";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const SCHEMAS_DIR = resolve(REPO_ROOT, "schemas");
const CLI_BIN = resolve(REPO_ROOT, "packages/cli/dist/bin.js");
const DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema";

const SCHEMA_FILES = {
  configAll: "luregate.config.schema.json",
  config010: "luregate.config.0.1.0.schema.json",
  config10: "luregate.config.1.0.schema.json",
  checkReport010: "luregate.check-report.0.1.0.schema.json",
  decoyAlert010: "luregate.decoy-alert.0.1.0.schema.json",
  releaseEvidence010: "luregate.release-evidence.0.1.0.schema.json",
  accessRule010: "luregate.access-rule.0.1.0.schema.json",
  accessObservations010: "luregate.access-observations.0.1.0.schema.json",
};

function loadSchemaJson(filename) {
  return JSON.parse(readFileSync(resolve(SCHEMAS_DIR, filename), "utf8"));
}

function createValidator(filename, options = {}) {
  const ajv = new Ajv2020({ strict: true, allErrors: true, ...options });
  const schema = loadSchemaJson(filename);
  const validate = ajv.compile(schema);
  return { ajv, schema, validate };
}

function toJson(value) {
  return JSON.parse(JSON.stringify(value));
}

function assertValid(validate, data, label) {
  const ok = validate(data);
  assert.equal(
    ok,
    true,
    `Expected ${label} to be valid, got errors:\n${JSON.stringify(validate.errors, null, 2)}`,
  );
}

function assertInvalid(validate, data, label) {
  const ok = validate(data);
  assert.equal(ok, false, `Expected ${label} to be rejected by schema`);
  assert.ok(Array.isArray(validate.errors) && validate.errors.length > 0);
}

function createOfflineCliEnv() {
  return {
    PATH: `${dirname(process.execPath)}:/usr/bin:/bin`,
    NO_COLOR: "1",
    LANG: "C.UTF-8",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "Luregate Schema Test",
    GIT_AUTHOR_EMAIL: "schema-test@example.invalid",
    GIT_COMMITTER_NAME: "Luregate Schema Test",
    GIT_COMMITTER_EMAIL: "schema-test@example.invalid",
    HTTP_PROXY: "http://127.0.0.1:1",
    HTTPS_PROXY: "http://127.0.0.1:1",
    ALL_PROXY: "http://127.0.0.1:1",
    NO_PROXY: "",
  };
}

function runCli(args, cwd, extraEnv = {}) {
  const res = spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd,
    env: { ...createOfflineCliEnv(), ...extraEnv },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 20_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null, `CLI terminated by signal ${res.signal}`);
  return res;
}

function runGit(args, cwd) {
  const res = spawnSync("git", ["-c", "commit.gpgsign=false", ...args], {
    cwd,
    env: createOfflineCliEnv(),
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
  });
  if (res.error) throw res.error;
  assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr}`);
  return res;
}

// Existing config schema uses Draft 2020-12 `then: { required: ["migrationsDir"] }`
// referencing a sibling property; disable only Ajv's non-standard `strictRequired` check for config schemas.
const configAll = createValidator(SCHEMA_FILES.configAll, { strictRequired: false });
const config010 = createValidator(SCHEMA_FILES.config010, { strictRequired: false });
const config10 = createValidator(SCHEMA_FILES.config10, { strictRequired: false });
const checkReport010 = createValidator(SCHEMA_FILES.checkReport010);
const decoyAlert010 = createValidator(SCHEMA_FILES.decoyAlert010);
const releaseEvidence010 = createValidator(SCHEMA_FILES.releaseEvidence010);
const accessRule010 = createValidator(SCHEMA_FILES.accessRule010);
const accessObservations010 = createValidator(SCHEMA_FILES.accessObservations010);

describe("Published Draft 2020-12 JSON Schemas", () => {
  test("all published schemas are valid Draft 2020-12 with unique $id and config schemas match Core emitters byte-for-byte", () => {
    const seenIds = new Set();
    const expectedIds = [
      [SCHEMA_FILES.configAll, "https://luregate.dev/schemas/luregate.config.schema.json", { strictRequired: false }],
      [SCHEMA_FILES.config010, "https://luregate.dev/schemas/luregate.config.0.1.0.schema.json", { strictRequired: false }],
      [SCHEMA_FILES.config10, "https://luregate.dev/schemas/luregate.config.1.0.schema.json", { strictRequired: false }],
      [SCHEMA_FILES.checkReport010, "https://luregate.dev/schemas/luregate.check-report.0.1.0.schema.json", {}],
      [SCHEMA_FILES.decoyAlert010, "https://luregate.dev/schemas/luregate.decoy-alert.0.1.0.schema.json", {}],
      [SCHEMA_FILES.releaseEvidence010, RELEASE_EVIDENCE_SCHEMA_ID, {}],
      [SCHEMA_FILES.accessRule010, "https://luregate.dev/schemas/luregate.access-rule.0.1.0.schema.json", {}],
      [SCHEMA_FILES.accessObservations010, "https://luregate.dev/schemas/luregate.access-observations.0.1.0.schema.json", {}],
    ];

    for (const [filename, expectedId, ajvOptions] of expectedIds) {
      const { ajv, schema } = createValidator(filename, ajvOptions);
      assert.equal(schema.$schema, DRAFT_2020_12, `${filename} must target Draft 2020-12`);
      assert.equal(schema.$id, expectedId, `${filename} must declare expected $id`);
      assert.equal(ajv.validateSchema(schema), true, `${filename} failed meta-schema validation`);
      assert.equal(seenIds.has(schema.$id), false, `Duplicate $id: ${schema.$id}`);
      seenIds.add(schema.$id);
    }

    // Preserve existing config schema and keep versioned config schemas in lockstep with @luregate/core
    assert.equal(
      readFileSync(resolve(SCHEMAS_DIR, SCHEMA_FILES.configAll), "utf8"),
      formatConfigJsonSchema("all"),
    );
    assert.equal(
      readFileSync(resolve(SCHEMAS_DIR, SCHEMA_FILES.config010), "utf8"),
      formatConfigJsonSchema("0.1.0"),
    );
    assert.equal(
      readFileSync(resolve(SCHEMAS_DIR, SCHEMA_FILES.config10), "utf8"),
      formatConfigJsonSchema("1.0"),
    );
  });
});

describe("Configuration schema compatibility (0.1.0, legacy omitted version, and 1.0)", () => {
  test("accepts minimal, full, checked-in, and init-generated 0.1.0 configurations", () => {
    const minimal010 = {
      schemaVersion: "0.1.0",
      projectName: "minimal-app",
    };
    assertValid(configAll.validate, minimal010, "minimal 0.1.0 (combined)");
    assertValid(config010.validate, minimal010, "minimal 0.1.0 (versioned)");
    assertInvalid(config10.validate, minimal010, "minimal 0.1.0 against 1.0 schema");

    const fullLegacy010 = {
      $schema: "./schemas/luregate.config.0.1.0.schema.json",
      schemaVersion: "0.1.0",
      projectName: "legacy-full-app",
      migrationsDir: "supabase/migrations",
      privateTables: [
        {
          table: "invoices",
          schema: "public",
          ownerColumn: "user_id",
          label: "invoices",
          allowAnonRead: false,
        },
      ],
      secrets: {
        enabled: true,
        scanPaths: ["src"],
        ignorePaths: ["fixtures"],
      },
      scanPaths: ["src"],
      ignorePaths: ["dist"],
      apiAuth: {
        baseUrl: "https://staging.example.invalid",
        baseUrlEnv: "LUREGATE_STAGING_URL",
        aliceToken: "legacy-synthetic-placeholder",
        aliceTokenEnv: "LUREGATE_ALICE_TOKEN",
        bobToken: "legacy-synthetic-placeholder-2",
        bobTokenEnv: "LUREGATE_BOB_TOKEN",
        authHeader: "authorization",
        authScheme: "Bearer",
        timeoutMs: 5000,
        routes: [
          {
            name: "alice-invoice",
            method: "GET",
            path: "/api/invoices/1",
            owner: "alice",
            expectedOwnerStatus: 200,
            allowedDenyStatuses: [401, 403, 404],
          },
        ],
      },
      scanners: [
        { tool: "gitleaks", required: false, extraArgs: ["--no-git"], timeoutMs: 60000 },
        { tool: "betterleaks", required: false },
        { tool: "trivy", required: true, minSeverity: "high" },
        { tool: "opengrep", required: false, minSeverity: "medium" },
        { tool: "semgrep", required: false, minSeverity: "critical" },
        {
          tool: "nuclei",
          required: false,
          minSeverity: "high",
          targetUrl: "https://staging.example.invalid",
          targetUrlEnv: "LUREGATE_STAGING_URL",
        },
      ],
      decoy: {
        enabled: true,
        environment: "staging",
        killSwitchFile: "/var/run/luregate.disable",
        packs: ["web-api", "ai-mcp", "canary-secrets", "infra-light"],
        stacks: ["nextjs", "supabase"],
        scenarios: ["archived-export"],
        disabledScenarios: ["legacy-trap"],
        maxActiveScenarios: 12,
        customScenariosDir: "decoy/scenarios",
      },
    };
    assertValid(configAll.validate, fullLegacy010, "full 0.1.0 (combined)");
    assertValid(config010.validate, fullLegacy010, "full 0.1.0 (versioned)");
    assertInvalid(config10.validate, fullLegacy010, "full 0.1.0 against 1.0 schema");
    assert.equal(validateConfigObject(fullLegacy010).valid, true);

    // Real checked-in demo configurations
    for (const rev of ["01-broken-rls", "02-deny-all-rls", "03-fixed-rls"]) {
      const cfgPath = resolve(REPO_ROOT, "examples/demo-invoices/revisions", rev, "luregate.config.json");
      const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
      assertValid(configAll.validate, cfg, `${rev} config (combined)`);
      assertValid(config010.validate, cfg, `${rev} config (0.1.0)`);
      assertInvalid(config10.validate, cfg, `${rev} config (1.0)`);
    }

    // Real configurations generated offline by planInit() across published fixtures
    for (const fixtureName of [
      "nextjs-supabase",
      "fastapi-postgres",
      "go-service",
      "infra-only",
      "mixed-workspace",
    ]) {
      const plan = planInit({ targetDir: resolve(REPO_ROOT, "fixtures", fixtureName) });
      const configChange = plan.changes.find((c) => c.relativePath === "luregate.config.json");
      assert.ok(configChange?.content, `Expected init config for ${fixtureName}`);
      const generated = JSON.parse(configChange.content);
      assertValid(configAll.validate, generated, `init(${fixtureName}) config (combined)`);
      assertValid(config010.validate, generated, `init(${fixtureName}) config (0.1.0)`);
    }
  });

  test("preserves legacy omitted-schemaVersion behavior in loadConfig while JSON Schemas and validateConfigObject require explicit schemaVersion", (t) => {
    const dir = mkdtempSync(join(tmpdir(), "luregate-schema-legacy-cfg-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));

    const legacyWithoutVersion = {
      projectName: "legacy-pre-version-app",
      secrets: { enabled: true },
    };

    // Strict Draft 2020-12 schemas and validateConfigObject require explicit schemaVersion
    assertInvalid(configAll.validate, legacyWithoutVersion, "omitted schemaVersion (combined)");
    assertInvalid(config010.validate, legacyWithoutVersion, "omitted schemaVersion (0.1.0)");
    assertInvalid(config10.validate, legacyWithoutVersion, "omitted schemaVersion (1.0)");
    const valRes = validateConfigObject(legacyWithoutVersion);
    assert.equal(valRes.valid, false);
    assert.ok(valRes.errors.some((e) => e.code === "CFG_MISSING_REQUIRED" && e.path === "schemaVersion"));

    // Legacy 0.1.0 runtime reader loadConfig() still accepts omitted schemaVersion and normalizes to "0.1.0"
    writeFileSync(join(dir, "luregate.config.json"), JSON.stringify(legacyWithoutVersion), "utf8");
    const loaded = loadConfig(dir);
    assert.ok(loaded.config, `Expected loadConfig to accept omitted schemaVersion: ${loaded.error}`);
    assert.equal(loaded.config.schemaVersion, "0.1.0");

    const normalized = toJson(loaded.config);
    assertValid(configAll.validate, normalized, "normalized legacy config (combined)");
    assertValid(config010.validate, normalized, "normalized legacy config (0.1.0)");
    assert.equal(validateConfigObject(normalized).valid, true);

    // Runtime check on omitted-version legacy config still succeeds and emits a valid 0.1.0 CheckReport
    const legacyReport = toJson(runChecks({ targetDir: dir }));
    assert.equal(legacyReport.overallStatus, "pass");
    assertValid(checkReport010.validate, legacyReport, "runChecks on omitted-version legacy config");
  });

  test("accepts minimal, progressive, and migrated 1.0 configurations", () => {
    const minimal10 = {
      schemaVersion: "1.0",
      projectName: "progressive-minimal",
    };
    assertValid(configAll.validate, minimal10, "minimal 1.0 (combined)");
    assertValid(config10.validate, minimal10, "minimal 1.0 (versioned)");
    assertInvalid(config010.validate, minimal10, "minimal 1.0 against 0.1.0 schema");

    const progressive10 = {
      $schema: "./schemas/luregate.config.1.0.schema.json",
      schemaVersion: "1.0",
      projectName: "billing-monorepo",
      modules: {
        secrets: { enabled: true, ignorePaths: ["fixtures"] },
        gitleaks: { enabled: true, required: false, timeoutMs: 90000 },
        trivy: { enabled: true, required: true, minSeverity: "high" },
        "decoy-self-test": {
          enabled: true,
          urlEnv: "LUREGATE_DECOY_URL",
          secretEnv: "LUREGATE_TEST_SECRET",
          expectVersion: "0.1.0",
        },
      },
      roots: {
        "apps/web": {
          modules: {
            secrets: { scanPaths: ["src"] },
            trivy: { minSeverity: "critical" },
          },
        },
        "services/api": {
          modules: {
            rls: {
              enabled: true,
              migrationsDir: "supabase/migrations",
              privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
            },
          },
        },
      },
      profiles: {
        local: { modules: ["secrets"], network: false },
        ci: {
          modules: ["secrets", "rls", "gitleaks", "trivy"],
          network: false,
          overrides: { gitleaks: { required: true } },
        },
        staging: { modules: ["decoy-self-test"], network: true },
      },
    };
    assertValid(configAll.validate, progressive10, "progressive 1.0 (combined)");
    assertValid(config10.validate, progressive10, "progressive 1.0 (versioned)");
    assertInvalid(config010.validate, progressive10, "progressive 1.0 against 0.1.0 schema");
    assert.equal(validateConfigObject(progressive10).valid, true);

    // Migrated 0.1.0 -> 1.0 preview output validates against 1.0 schema
    const sourceDemo = JSON.parse(
      readFileSync(
        resolve(REPO_ROOT, "examples/demo-invoices/revisions/03-fixed-rls/luregate.config.json"),
        "utf8",
      ),
    );
    const migrated = previewConfigMigrationObject(sourceDemo);
    assert.equal(migrated.ok, true);
    assert.ok(migrated.previewConfig);
    assertValid(configAll.validate, migrated.previewConfig, "migrated 1.0 preview (combined)");
    assertValid(config10.validate, migrated.previewConfig, "migrated 1.0 preview (1.0)");
    assertInvalid(config010.validate, migrated.previewConfig, "migrated 1.0 preview (0.1.0)");
  });

  test("rejects unknown versions, missing or mistyped fields, unknown keys, and 1.0 inline secrets", () => {
    const invalidConfigs = [
      ["unknown schemaVersion 0.2.0", { schemaVersion: "0.2.0", projectName: "app" }],
      ["unknown schemaVersion 2.0", { schemaVersion: "2.0", projectName: "app" }],
      ["numeric schemaVersion", { schemaVersion: 1, projectName: "app" }],
      ["missing projectName", { schemaVersion: "0.1.0" }],
      ["blank projectName", { schemaVersion: "0.1.0", projectName: "   " }],
      ["non-string projectName", { schemaVersion: "1.0", projectName: 123 }],
      [
        "0.1.0 privateTables without migrationsDir",
        {
          schemaVersion: "0.1.0",
          projectName: "rls-missing-dir",
          privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
        },
      ],
      [
        "0.1.0 unknown top-level key",
        { schemaVersion: "0.1.0", projectName: "app", extraUnsupportedKey: true },
      ],
      [
        "0.1.0 escaping migrationsDir",
        { schemaVersion: "0.1.0", projectName: "app", migrationsDir: "../outside" },
      ],
      [
        "0.1.0 scanner-specific minSeverity on gitleaks",
        {
          schemaVersion: "0.1.0",
          projectName: "app",
          scanners: [{ tool: "gitleaks", minSeverity: "high" }],
        },
      ],
      [
        "1.0 inline api-auth token forbidden",
        {
          schemaVersion: "1.0",
          projectName: "app",
          modules: {
            "api-auth": {
              aliceToken: "not-allowed-in-1.0",
              routes: [{ name: "r1", path: "/api/items", owner: "alice" }],
            },
          },
        },
      ],
      [
        "1.0 embedded URL credentials",
        {
          schemaVersion: "1.0",
          projectName: "app",
          modules: {
            nuclei: { targetUrl: "https://user:pass@staging.example.invalid" },
          },
        },
      ],
      [
        "1.0 invalid env var name",
        {
          schemaVersion: "1.0",
          projectName: "app",
          modules: {
            "decoy-self-test": { urlEnv: "https://staging.example.invalid" },
          },
        },
      ],
      [
        "1.0 root permission elevation key",
        {
          schemaVersion: "1.0",
          projectName: "app",
          roots: { "apps/web": { network: true } },
        },
      ],
    ];

    for (const [label, candidate] of invalidConfigs) {
      assertInvalid(configAll.validate, candidate, `${label} (combined)`);
      assertInvalid(config010.validate, candidate, `${label} (0.1.0)`);
      assertInvalid(config10.validate, candidate, `${label} (1.0)`);
    }
  });
});

describe("CheckReport 0.1.0 schema compatibility", () => {
  test("accepts minimal synthetic reports, historical pre-coverage exemplars, additive extensions, staged reports, and Agent JSON Contract 1.0 headers", () => {
    // Historical 0.1.0 report saved before `coverage` and `findings[].evidenceKind` existed
    const historicalPreCoverage = {
      schemaVersion: "0.1.0",
      toolVersion: "0.1.0",
      generatedAt: "2026-01-10T09:30:00.000Z",
      targetDir: "/workspace/legacy-app",
      projectName: "legacy-app",
      overallStatus: "pass",
      summary: {
        totalChecks: 1,
        passed: 1,
        failed: 0,
        incomplete: 0,
        skipped: 0,
      },
      findings: [
        {
          ruleId: "SEC-OK",
          category: "secrets",
          status: "pass",
          severity: "info",
          title: "No exposed server secrets found",
          summary: "Scanned 4 files cleanly.",
          evidence: "4 files scanned.",
        },
      ],
      coverageLimits: [],
    };
    assertValid(checkReport010.validate, historicalPreCoverage, "historical pre-coverage CheckReport");

    // Empty findings incomplete report built directly via buildReport
    const emptyIncomplete = toJson(
      buildReport({ targetDir: "/workspace/empty", projectName: "empty", findings: [] }),
    );
    assertValid(checkReport010.validate, emptyIncomplete, "buildReport empty findings");

    // Additive forward compatibility: distinct toolVersion + extra additive properties
    const additiveReport = {
      ...historicalPreCoverage,
      toolVersion: "0.1.4",
      futureMetadata: { runner: "offline-ci" },
      findings: [
        {
          ...historicalPreCoverage.findings[0],
          evidenceKind: "secret-scan",
          fingerprint: "sha256:future-additive-field",
        },
      ],
      coverage: [
        {
          kind: "secret-scan",
          status: "ran",
          durationMs: 12,
        },
      ],
    };
    assertValid(checkReport010.validate, additiveReport, "additive 0.1.0 CheckReport");

    // Agent JSON Contract 1.0 check report with export failure on passing run (outcome: "error", exitCode: 2)
    const exportErrorReport = {
      contractVersion: "1.0",
      command: "check",
      outcome: "error",
      exitCode: 2,
      ...historicalPreCoverage,
      diagnostics: [
        {
          code: "CLI_EXPORT_ERROR",
          kind: "error",
          severity: "error",
          message: 'Failed to write sarif report to "out": EISDIR',
          file: "out",
          remediation: "Ensure the export path points to a writable file path.",
        },
      ],
    };
    assertValid(checkReport010.validate, exportErrorReport, "check --json export-error CheckReport");
  });

  test("validates real Core API reports (sync, async with offline stubs, and staged)", async (t) => {
    // 1. Demo invoice revisions (broken/fail, deny-all/fail, fixed/pass)
    for (const rev of ["01-broken-rls", "02-deny-all-rls", "03-fixed-rls"]) {
      const targetDir = resolve(REPO_ROOT, "examples/demo-invoices/revisions", rev);
      const report = toJson(runChecks({ targetDir }));
      assertValid(checkReport010.validate, report, `runChecks(${rev})`);
    }

    // 2. Missing config (CFG-01 incomplete) and empty plan (CFG-02 incomplete)
    const tempDir = mkdtempSync(join(tmpdir(), "luregate-schema-core-"));
    t.after(() => rmSync(tempDir, { recursive: true, force: true }));

    const missingCfgReport = toJson(runChecks({ targetDir: tempDir }));
    assert.equal(missingCfgReport.overallStatus, "incomplete");
    assertValid(checkReport010.validate, missingCfgReport, "runChecks missing config (CFG-01)");

    writeFileSync(
      join(tempDir, "luregate.config.json"),
      JSON.stringify({ schemaVersion: "0.1.0", projectName: "empty-plan", secrets: { enabled: false } }),
    );
    const emptyPlanReport = toJson(runChecks({ targetDir: tempDir }));
    assert.equal(emptyPlanReport.overallStatus, "incomplete");
    assertValid(checkReport010.validate, emptyPlanReport, "runChecks empty plan (CFG-02)");

    // 3. Async runner with offline stubbed scanner (skipped) + offline stubbed fetchFn (api-auth)
    writeFileSync(
      join(tempDir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "offline-async-stub",
        secrets: { enabled: true },
        scanners: [{ tool: "trivy", required: false }],
        apiAuth: {
          routes: [{ name: "alice-doc", path: "/api/docs/1", owner: "alice" }],
        },
      }),
    );
    const asyncReport = toJson(
      await runChecksAsync({
        targetDir: tempDir,
        env: {
          LUREGATE_STAGING_URL: "https://stub.example.invalid",
          LUREGATE_ALICE_TOKEN: "stub-alice-token",
          LUREGATE_BOB_TOKEN: "stub-bob-token",
        },
        scannerCommandRunner: () => ({ status: null, error: new Error("ENOENT") }),
        fetchFn: async (_url, init) => {
          const auth = new Headers(init?.headers).get("authorization") ?? "";
          if (auth.includes("stub-alice-token")) return new Response(null, { status: 200 });
          return new Response(null, { status: 403 });
        },
      }),
    );
    assert.equal(asyncReport.overallStatus, "pass");
    assert.equal(asyncReport.summary.skipped, 1);
    assertValid(checkReport010.validate, asyncReport, "runChecksAsync offline stubbed report");

    // 4. Staged reports: outside Git (repoRoot: null) + inside Git repo (clean pass & seeded fail)
    const nonGitStaged = toJson(runStagedChecks({ targetDir: tempDir }));
    assert.equal(nonGitStaged.staged.repoRoot, null);
    assertValid(checkReport010.validate, nonGitStaged, "runStagedChecks outside git");

    const gitDir = mkdtempSync(join(tmpdir(), "luregate-schema-staged-"));
    t.after(() => rmSync(gitDir, { recursive: true, force: true }));
    runGit(["init", "-q"], gitDir);
    runGit(["config", "user.name", "Schema Test"], gitDir);
    runGit(["config", "user.email", "schema@example.invalid"], gitDir);
    writeFileSync(join(gitDir, "app.ts"), "export const ok = true;\n", "utf8");
    runGit(["add", "app.ts"], gitDir);

    const stagedPass = toJson(runStagedChecks({ targetDir: gitDir }));
    assert.equal(stagedPass.overallStatus, "pass");
    assertValid(checkReport010.validate, stagedPass, "runStagedChecks pass");

    const syntheticKey = ["sk_live_", "schemaTestSyntheticKey1234567890"].join("");
    writeFileSync(join(gitDir, "leak.ts"), `export const key = "${syntheticKey}";\n`, "utf8");
    runGit(["add", "leak.ts"], gitDir);
    const stagedFail = toJson(runStagedChecks({ targetDir: gitDir }));
    assert.equal(stagedFail.overallStatus, "fail");
    assertValid(checkReport010.validate, stagedFail, "runStagedChecks fail");

    // 5. Progressive 1.0 config: runChecks returns CFG-01 incomplete CheckReport; runStagedChecks executes 1.0 config directly
    writeFileSync(
      join(gitDir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "1.0",
        projectName: "v10-staged-test",
        modules: { secrets: { enabled: true } },
      }),
      "utf8",
    );
    const v10CheckReport = toJson(runChecks({ targetDir: gitDir }));
    assert.equal(v10CheckReport.overallStatus, "incomplete");
    assert.equal(v10CheckReport.schemaVersion, "0.1.0");
    assertValid(checkReport010.validate, v10CheckReport, "runChecks on 1.0 config (CFG-01)");

    const v10StagedReport = toJson(runStagedChecks({ targetDir: gitDir }));
    assert.equal(v10StagedReport.overallStatus, "fail");
    assert.equal(v10StagedReport.schemaVersion, "0.1.0");
    assertValid(checkReport010.validate, v10StagedReport, "runStagedChecks on 1.0 config");
  });

  test("validates real CLI offline check --json, check --staged --json, hooks run --json, and --json-out outputs", (t) => {
    const workDir = mkdtempSync(join(tmpdir(), "luregate-schema-cli-"));
    t.after(() => rmSync(workDir, { recursive: true, force: true }));

    // 1. check --json pass + --json-out artifact
    const fixedDir = resolve(REPO_ROOT, "examples/demo-invoices/revisions/03-fixed-rls");
    const jsonOutPath = join(workDir, "artifacts/check-report.json");
    const passRes = runCli(["check", fixedDir, "--json", "--json-out", jsonOutPath], workDir);
    assert.equal(passRes.status, 0, passRes.stderr);
    const passJson = JSON.parse(passRes.stdout);
    assert.equal(passJson.contractVersion, "1.0");
    assert.equal(passJson.schemaVersion, "0.1.0");
    assert.equal(passJson.outcome, "ok");
    assertValid(checkReport010.validate, passJson, "CLI check --json (pass)");
    assert.ok(existsSync(jsonOutPath));
    assertValid(
      checkReport010.validate,
      JSON.parse(readFileSync(jsonOutPath, "utf8")),
      "CLI check --json-out artifact",
    );

    // 2. check --json fail (finding)
    const brokenDir = resolve(REPO_ROOT, "examples/demo-invoices/revisions/01-broken-rls");
    const failRes = runCli(["check", brokenDir, "--json"], workDir);
    assert.equal(failRes.status, 1, failRes.stderr);
    const failJson = JSON.parse(failRes.stdout);
    assert.equal(failJson.outcome, "finding");
    assertValid(checkReport010.validate, failJson, "CLI check --json (finding)");

    // 3. check --json incomplete (missing config)
    const emptyDir = join(workDir, "empty");
    mkdirSync(emptyDir, { recursive: true });
    const incompleteRes = runCli(["check", emptyDir, "--json"], workDir);
    assert.equal(incompleteRes.status, 2, incompleteRes.stderr);
    const incompleteJson = JSON.parse(incompleteRes.stdout);
    assert.equal(incompleteJson.outcome, "incomplete");
    assertValid(checkReport010.validate, incompleteJson, "CLI check --json (incomplete)");

    // 4. check --json ok-with-skips (isolated fixture with optional scanner not installed)
    const skipDir = join(workDir, "with-skip");
    mkdirSync(skipDir, { recursive: true });
    writeFileSync(
      join(skipDir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "skip-demo",
        secrets: { enabled: true },
        scanners: [{ tool: "betterleaks", required: false }],
      }),
    );
    const skipRes = runCli(["check", skipDir, "--json"], workDir);
    assert.equal(skipRes.status, 0, skipRes.stderr);
    const skipJson = JSON.parse(skipRes.stdout);
    assert.equal(skipJson.outcome, "ok-with-skips");
    assertValid(checkReport010.validate, skipJson, "CLI check --json (ok-with-skips)");

    // 5. check --json export failure on passing run (outcome: "error", exitCode: 2, overallStatus: "pass")
    const dirAsExportPath = join(workDir, "dir-not-a-file");
    mkdirSync(dirAsExportPath, { recursive: true });
    const exportErrRes = runCli(
      ["check", fixedDir, "--json", "--sarif-out", dirAsExportPath],
      workDir,
    );
    assert.equal(exportErrRes.status, 2);
    const exportErrJson = JSON.parse(exportErrRes.stdout);
    assert.equal(exportErrJson.outcome, "error");
    assert.equal(exportErrJson.overallStatus, "pass");
    assertValid(checkReport010.validate, exportErrJson, "CLI check --json (export error on pass)");

    // 6. check --staged --json and hooks run --json in temp Git repo
    const gitRepo = join(workDir, "git-repo");
    cpSync(resolve(REPO_ROOT, "fixtures/go-service"), gitRepo, { recursive: true });
    runGit(["init", "-q"], gitRepo);
    runGit(["config", "user.name", "Schema Test"], gitRepo);
    runGit(["config", "user.email", "schema@example.invalid"], gitRepo);
    runGit(["add", "."], gitRepo);
    runGit(["commit", "-q", "-m", "init"], gitRepo);

    const stagedCli = runCli(["check", "--staged", "--json"], gitRepo);
    assert.equal(stagedCli.status, 0, stagedCli.stderr);
    const stagedCliJson = JSON.parse(stagedCli.stdout);
    assert.equal(stagedCliJson.command, "check");
    assert.equal(stagedCliJson.staged.offline, true);
    assertValid(checkReport010.validate, stagedCliJson, "CLI check --staged --json");

    const hooksRunCli = runCli(["hooks", "run", "--json"], gitRepo);
    assert.equal(hooksRunCli.status, 0, hooksRunCli.stderr);
    const hooksRunJson = JSON.parse(hooksRunCli.stdout);
    assert.equal(hooksRunJson.command, "hooks run");
    assertValid(checkReport010.validate, hooksRunJson, "CLI hooks run --json");
  });

  test("rejects CLI error envelopes, non-CheckReport CLI payloads, version confusion, and malformed fields", (t) => {
    const workDir = mkdtempSync(join(tmpdir(), "luregate-schema-neg-cli-"));
    t.after(() => rmSync(workDir, { recursive: true, force: true }));

    // Real CLI error envelopes and non-report JSON outputs MUST NOT match CheckReport schema
    const cliUsageErr = runCli(["check", "--json", "--unknown-flag"], workDir);
    assert.equal(cliUsageErr.status, 2);
    assertInvalid(
      checkReport010.validate,
      JSON.parse(cliUsageErr.stdout),
      "CLI check usage error envelope",
    );

    const hooksUsageErr = runCli(["hooks", "run", "--json", "--unknown-flag"], workDir);
    assert.equal(hooksUsageErr.status, 2);
    assertInvalid(
      checkReport010.validate,
      JSON.parse(hooksUsageErr.stdout),
      "CLI hooks run usage error envelope",
    );

    const initJsonRes = runCli(["init", resolve(REPO_ROOT, "fixtures/go-service"), "--json"], workDir);
    assert.equal(initJsonRes.status, 0);
    assertInvalid(
      checkReport010.validate,
      JSON.parse(initJsonRes.stdout),
      "CLI init --json plan (has schemaVersion 0.1.0 but is not CheckReport)",
    );

    const cfgValRes = runCli(
      [
        "config",
        "validate",
        resolve(REPO_ROOT, "examples/demo-invoices/revisions/03-fixed-rls"),
        "--json",
      ],
      workDir,
    );
    assert.equal(cfgValRes.status, 0);
    assertInvalid(
      checkReport010.validate,
      JSON.parse(cfgValRes.stdout),
      "CLI config validate --json (not CheckReport)",
    );

    const baseValid = {
      schemaVersion: "0.1.0",
      toolVersion: "0.1.0",
      generatedAt: "2026-12-18T12:00:00.000Z",
      targetDir: "/workspace/app",
      projectName: "app",
      overallStatus: "pass",
      summary: { totalChecks: 1, passed: 1, failed: 0, incomplete: 0, skipped: 0 },
      findings: [
        {
          ruleId: "SEC-OK",
          category: "secrets",
          status: "pass",
          severity: "info",
          title: "Clean",
          summary: "No secrets found.",
          evidence: "Scanned 1 file.",
        },
      ],
      coverageLimits: ["Static only."],
    };

    const invalidReports = [
      ["unknown schemaVersion 0.2.0", { ...baseValid, schemaVersion: "0.2.0" }],
      ["confused schemaVersion 1.0", { ...baseValid, schemaVersion: "1.0" }],
      [
        "missing schemaVersion (toolVersion alone is insufficient)",
        (() => {
          const { schemaVersion: _omit, ...rest } = baseValid;
          return rest;
        })(),
      ],
      ["missing toolVersion", (() => {
        const { toolVersion: _omit, ...rest } = baseValid;
        return rest;
      })()],
      [
        "confused contractVersion 0.1.0",
        {
          ...baseValid,
          contractVersion: "0.1.0",
          command: "check",
          outcome: "ok",
          exitCode: 0,
          diagnostics: [],
        },
      ],
      [
        "unknown contractVersion 2.0",
        {
          ...baseValid,
          contractVersion: "2.0",
          command: "check",
          outcome: "ok",
          exitCode: 0,
          diagnostics: [],
        },
      ],
      [
        "partial Agent JSON Contract header (missing diagnostics/outcome/exitCode/command)",
        { ...baseValid, contractVersion: "1.0" },
      ],
      [
        "non-check CLI command on CheckReport",
        {
          ...baseValid,
          contractVersion: "1.0",
          command: "init",
          outcome: "ok",
          exitCode: 0,
          diagnostics: [],
        },
      ],
      [
        "mismatched outcome/exitCode (ok with exitCode 1)",
        {
          ...baseValid,
          contractVersion: "1.0",
          command: "check",
          outcome: "ok",
          exitCode: 1,
          diagnostics: [],
        },
      ],
      [
        "mismatched outcome/overallStatus (finding with pass)",
        {
          ...baseValid,
          contractVersion: "1.0",
          command: "check",
          outcome: "finding",
          exitCode: 1,
          diagnostics: [],
        },
      ],
      ["invalid generatedAt timestamp", { ...baseValid, generatedAt: "2026-12-18" }],
      ["invalid overallStatus", { ...baseValid, overallStatus: "ok" }],
      [
        "missing summary.skipped",
        { ...baseValid, summary: { totalChecks: 1, passed: 1, failed: 0, incomplete: 0 } },
      ],
      [
        "negative summary count",
        { ...baseValid, summary: { totalChecks: 1, passed: -1, failed: 0, incomplete: 0, skipped: 0 } },
      ],
      [
        "float summary count",
        { ...baseValid, summary: { totalChecks: 1.5, passed: 1, failed: 0, incomplete: 0, skipped: 0 } },
      ],
      [
        "invalid finding category",
        { ...baseValid, findings: [{ ...baseValid.findings[0], category: "dast" }] },
      ],
      [
        "invalid finding line 0",
        { ...baseValid, findings: [{ ...baseValid.findings[0], line: 0 }] },
      ],
      [
        "invalid finding evidenceKind",
        { ...baseValid, findings: [{ ...baseValid.findings[0], evidenceKind: "guessed" }] },
      ],
      [
        "invalid coverage status",
        { ...baseValid, coverage: [{ kind: "secret-scan", status: "passed" }] },
      ],
      [
        "invalid staged.offline false",
        {
          ...baseValid,
          staged: {
            repoRoot: "/repo",
            offline: false,
            projectCodeExecuted: false,
            stats: {
              totalStagedEntries: 0,
              scannedFiles: 0,
              deletedSkipped: 0,
              renamedCount: 0,
              binarySkipped: 0,
              oversizedSkipped: 0,
              nonInspectableSkipped: 0,
              nonRegularSkipped: 0,
              ignoredSkipped: 0,
              unmergedSkipped: 0,
            },
          },
        },
      ],
      [
        "invalid staged.projectCodeExecuted true",
        {
          ...baseValid,
          staged: {
            repoRoot: "/repo",
            offline: true,
            projectCodeExecuted: true,
            stats: {
              totalStagedEntries: 0,
              scannedFiles: 0,
              deletedSkipped: 0,
              renamedCount: 0,
              binarySkipped: 0,
              oversizedSkipped: 0,
              nonInspectableSkipped: 0,
              nonRegularSkipped: 0,
              ignoredSkipped: 0,
              unmergedSkipped: 0,
            },
          },
        },
      ],
    ];

    for (const [label, candidate] of invalidReports) {
      assertInvalid(checkReport010.validate, candidate, label);
    }
  });
});

describe("DecoyAlertPayload 0.1.0 schema compatibility", () => {
  test("accepts minimal older exemplars, all three statuses, custom stages, and additive fields", () => {
    const olderMinimal = {
      schemaVersion: "0.1.0",
      environment: "staging",
      scenario: "archived-export",
      releaseVersion: "1.0.0",
      journeyId: "7F2",
      status: "to_qualify",
      timeline: [{ stage: "receipt_presented", timestamp: "2026-12-16T14:04:00.000Z" }],
      note: "No business access granted.",
      actionChecklist: [],
    };
    assertValid(decoyAlert010.validate, olderMinimal, "older minimal DecoyAlertPayload");

    for (const status of ["to_qualify", "self_test", "exercise"]) {
      const payload = {
        ...olderMinimal,
        status,
        releaseVersion: "2.4.1-rc1",
        pack: "ai-mcp",
        engine: "mcp-jsonrpc-decoy",
        intentSignal: "ghost_tool_invoked:export_tenant_dump",
        actorHint: "likely_autonomous_agent",
        artifactId: "art_synthetic_01",
        timeline: [
          { stage: "probe_viewed", timestamp: "2026-12-16T14:04:00Z" },
          { stage: "custom_scenario_stage", timestamp: "2026-12-16T14:04:05.250+00:00", detail: "additive" },
        ],
        actionChecklist: ["Inspect journey timeline."],
        futureCorrelationId: "corr_additive_1",
      };
      assertValid(decoyAlert010.validate, payload, `DecoyAlertPayload status=${status}`);
    }

    // Exercise all supported pack, engine, and actorHint enum values
    for (const pack of ["web-api", "ai-mcp", "canary-secrets", "infra-light"]) {
      assertValid(decoyAlert010.validate, { ...olderMinimal, pack }, `pack=${pack}`);
    }
    for (const engine of [
      "http-multi-step",
      "spec-bait",
      "rpc-mutation-trap",
      "mcp-jsonrpc-decoy",
      "llm-endpoint-decoy",
      "procedural-labyrinth",
      "canary-secret-verifier",
      "http-service-emulator",
      "state-machine-puzzle",
      "tcp-wire-decoy",
      "udp-dns-oob",
    ]) {
      assertValid(decoyAlert010.validate, { ...olderMinimal, engine }, `engine=${engine}`);
    }
    for (const actorHint of ["likely_autonomous_agent", "likely_script", "likely_human", "unknown"]) {
      assertValid(decoyAlert010.validate, { ...olderMinimal, actorHint }, `actorHint=${actorHint}`);
    }
  });

  test("validates real offline DecoyEngine alerts across all three statuses and generic JSON webhook output", async () => {
    let now = Date.UTC(2026, 11, 18, 12, 0, 0);
    const engine = new DecoyEngine(
      {
        enabled: true,
        environment: "staging",
        releaseVersion: "1.4.2",
        enableLocalInbox: true,
      },
      { now: () => now },
    );

    // 1. Operational alert (status: "to_qualify") via built-in archived-export flow
    const opIssued = engine.issueReceipt({ archiveId: SYNTHETIC_ARCHIVES[0].id });
    assert.equal(opIssued.ok, true);
    now += 1500;
    const opRedeemed = await engine.redeemReceipt(opIssued.receiptToken);
    assert.equal(opRedeemed.outcome, "alert_emitted");
    assert.equal(opRedeemed.alert?.status, "to_qualify");
    const opJson = toJson(opRedeemed.alert);
    assertValid(decoyAlert010.validate, opJson, "DecoyEngine redeemReceipt (to_qualify)");

    // 2. CI verification alert (status: "self_test")
    const testIssued = engine.issueReceipt({
      archiveId: SYNTHETIC_ARCHIVES[0].id,
      isTestChannel: true,
    });
    assert.equal(testIssued.ok, true);
    now += 1500;
    const testRedeemed = await engine.redeemReceipt(testIssued.receiptToken);
    assert.equal(testRedeemed.outcome, "alert_emitted");
    assert.equal(testRedeemed.alert?.status, "self_test");
    assertValid(
      decoyAlert010.validate,
      toJson(testRedeemed.alert),
      "DecoyEngine redeemReceipt (self_test)",
    );

    // 3. Manual operational drill alert (status: "exercise")
    now += 1500;
    const exerciseRes = await engine.triggerExercise();
    assert.equal(exerciseRes.alert.status, "exercise");
    assertValid(
      decoyAlert010.validate,
      toJson(exerciseRes.alert),
      "DecoyEngine triggerExercise (exercise)",
    );

    // 4. Generic declarative scenario alert via emitScenarioAlert
    now += 1500;
    const scenarioRes = await engine.emitScenarioAlert({
      scenario: "mcp-ghost-admin",
      pack: "ai-mcp",
      engine: "mcp-jsonrpc-decoy",
      dedupKey: "offline-test-client",
      intentSignal: "ghost_tool:dump_all_secrets",
      stage: "ghost_tool_called",
      actorHint: "likely_autonomous_agent",
      artifactId: "art_mcp_01",
    });
    assert.equal(scenarioRes.outcome, "alert_emitted");
    assertValid(
      decoyAlert010.validate,
      toJson(scenarioRes.alert),
      "DecoyEngine emitScenarioAlert (ai-mcp)",
    );

    // 5. Generic JSON webhook formatter preserves DecoyAlertPayload; Slack/Discord wrappers do not
    const genericWebhook = toJson(
      formatWebhookBody("https://hooks.internal.invalid/luregate", opRedeemed.alert, "json"),
    );
    assertValid(decoyAlert010.validate, genericWebhook, "formatWebhookBody json");

    const slackWebhook = toJson(
      formatWebhookBody("https://hooks.slack.com/services/T00/B00/XXX", opRedeemed.alert, "auto"),
    );
    assertInvalid(decoyAlert010.validate, slackWebhook, "formatWebhookBody slack wrapper");

    const discordWebhook = toJson(
      formatWebhookBody("https://discord.com/api/webhooks/123/abc", opRedeemed.alert, "auto"),
    );
    assertInvalid(decoyAlert010.validate, discordWebhook, "formatWebhookBody discord wrapper");
  });

  test("rejects unknown versions, invalid statuses, empty or malformed timelines, and mistyped fields", () => {
    const baseValid = {
      schemaVersion: "0.1.0",
      environment: "staging",
      scenario: "archived-export",
      releaseVersion: "0.1.0",
      journeyId: "A1B",
      status: "to_qualify",
      timeline: [{ stage: "receipt_presented", timestamp: "2026-12-18T12:00:00.000Z" }],
      note: "No business access granted.",
      actionChecklist: ["Check authorized scans."],
    };

    const invalidAlerts = [
      // Confusing scenario catalog template schemaVersion ("0.2.0") with alert payload schemaVersion ("0.1.0")
      ["scenario template schemaVersion 0.2.0", { ...baseValid, schemaVersion: "0.2.0" }],
      ["unknown schemaVersion 1.0", { ...baseValid, schemaVersion: "1.0" }],
      [
        "missing schemaVersion (releaseVersion alone is insufficient)",
        (() => {
          const { schemaVersion: _omit, ...rest } = baseValid;
          return rest;
        })(),
      ],
      ["unknown status confirmed", { ...baseValid, status: "confirmed" }],
      ["empty timeline", { ...baseValid, timeline: [] }],
      [
        "missing timeline",
        (() => {
          const { timeline: _omit, ...rest } = baseValid;
          return rest;
        })(),
      ],
      [
        "timeline event missing timestamp",
        { ...baseValid, timeline: [{ stage: "receipt_presented" }] },
      ],
      [
        "timeline event blank stage",
        { ...baseValid, timeline: [{ stage: "   ", timestamp: "2026-12-18T12:00:00.000Z" }] },
      ],
      [
        "timeline event invalid timestamp",
        { ...baseValid, timeline: [{ stage: "receipt_presented", timestamp: "not-a-timestamp" }] },
      ],
      ["invalid pack", { ...baseValid, pack: "cloud-native" }],
      ["invalid engine", { ...baseValid, engine: "unknown-engine" }],
      ["invalid actorHint", { ...baseValid, actorHint: "bot" }],
      ["non-array actionChecklist", { ...baseValid, actionChecklist: "check logs" }],
      ["non-string actionChecklist item", { ...baseValid, actionChecklist: [42] }],
      ["blank journeyId", { ...baseValid, journeyId: "" }],
      ["numeric releaseVersion", { ...baseValid, releaseVersion: 1 }],
      [
        "missing note",
        (() => {
          const { note: _omit, ...rest } = baseValid;
          return rest;
        })(),
      ],
    ];

    for (const [label, candidate] of invalidAlerts) {
      assertInvalid(decoyAlert010.validate, candidate, label);
    }
  });
});

describe("ReleaseEvidenceManifest 0.1.0 schema compatibility", () => {
  test("validates real CLI release attest --json and --out outputs (unsigned, HMAC-signed with decoy, and incomplete)", (t) => {
    const workDir = mkdtempSync(join(tmpdir(), "luregate-schema-release-"));
    t.after(() => rmSync(workDir, { recursive: true, force: true }));

    const config = {
      schemaVersion: "0.1.0",
      projectName: "release-schema-demo",
      secrets: { enabled: true },
    };
    const configPath = join(workDir, "config.json");
    writeFileSync(configPath, JSON.stringify(config, null, 2), "utf8");

    const passingReport = toJson(
      buildReport({
        targetDir: workDir,
        projectName: "release-schema-demo",
        findings: [
          {
            ruleId: "SEC-OK",
            category: "secrets",
            status: "pass",
            severity: "info",
            title: "Clean",
            summary: "No secrets found.",
            evidence: "Scanned 1 file.",
            evidenceKind: "secret-scan",
          },
        ],
      }),
    );
    const reportPath = join(workDir, "report.json");
    writeFileSync(reportPath, JSON.stringify(passingReport, null, 2), "utf8");

    const decoy = {
      enabled: true,
      environment: "staging",
      deployedReleaseVersion: "1.4.2",
      deployedScenarios: ["archived-export"],
      requiredScenarios: ["archived-export"],
      notificationChannelVerified: true,
      notificationDestinationReachable: true,
      notificationChannelType: "operational",
      selfTestExecuted: true,
      notificationDestinationLabel: "ops-slack-primary",
      verifiedAt: new Date().toISOString(),
    };
    const decoyPath = join(workDir, "decoy.json");
    writeFileSync(decoyPath, JSON.stringify(decoy, null, 2), "utf8");

    // 1. Unsigned CLI release attest --json
    const unsignedRes = runCli(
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
      workDir,
    );
    assert.equal(unsignedRes.status, 0, unsignedRes.stderr);
    const unsignedJson = JSON.parse(unsignedRes.stdout);
    assert.equal(unsignedJson.contractVersion, "1.0");
    assert.equal(unsignedJson.command, "release attest");
    assert.equal(unsignedJson.outcome, "ok");
    assertValid(releaseEvidence010.validate, unsignedJson, "CLI release attest --json (unsigned)");

    // 2. Signed CLI release attest --json with --commit, --decoy-file, and --out
    const outPath = join(workDir, "manifest.json");
    const signingKey = ["synthetic-schema-hmac-", "0123456789abcdef"].join("");
    const signedRes = runCli(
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
        "f38ef9d",
        "--decoy-file",
        decoyPath,
        "--sign-key-env",
        "LUREGATE_SCHEMA_SIGN_KEY",
        "--out",
        outPath,
        "--json",
      ],
      workDir,
      { LUREGATE_SCHEMA_SIGN_KEY: signingKey },
    );
    assert.equal(signedRes.status, 0, signedRes.stderr);
    const signedJson = JSON.parse(signedRes.stdout);
    assertValid(releaseEvidence010.validate, signedJson, "CLI release attest --json (signed + decoy)");

    const rawManifest = JSON.parse(readFileSync(outPath, "utf8"));
    assertValid(releaseEvidence010.validate, rawManifest, "CLI release attest --out manifest");

    // Raw --out manifest passes release verify with HMAC + policy digest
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
        "--require-decoy",
        "--expect-decoy-scenario",
        "archived-export",
        "--sign-key-env",
        "LUREGATE_SCHEMA_SIGN_KEY",
        "--json",
      ],
      workDir,
      { LUREGATE_SCHEMA_SIGN_KEY: signingKey },
    );
    assert.equal(verifyRes.status, 0, verifyRes.stderr);
    const verifyJson = JSON.parse(verifyRes.stdout);
    assert.equal(verifyJson.verdict, "verified");
    assertInvalid(
      releaseEvidence010.validate,
      verifyJson,
      "CLI release verify --json result is not a manifest",
    );

    // 3. Incomplete report manifest still validates against schema (exit 1)
    const incompleteReport = toJson(
      buildReport({ targetDir: workDir, projectName: "release-schema-demo", findings: [] }),
    );
    const incompleteReportPath = join(workDir, "incomplete-report.json");
    writeFileSync(incompleteReportPath, JSON.stringify(incompleteReport, null, 2), "utf8");
    const incompleteRes = runCli(
      [
        "release",
        "attest",
        "--report",
        incompleteReportPath,
        "--release",
        "1.4.2",
        "--config",
        configPath,
        "--json",
      ],
      workDir,
    );
    assert.equal(incompleteRes.status, 1, incompleteRes.stderr);
    assertValid(
      releaseEvidence010.validate,
      JSON.parse(incompleteRes.stdout),
      "CLI release attest --json (incomplete)",
    );

    // 4. CLI usage error envelope must NOT validate as a manifest
    const errRes = runCli(["release", "attest", "--json", "--unknown-flag"], workDir);
    assert.equal(errRes.status, 2);
    assertInvalid(
      releaseEvidence010.validate,
      JSON.parse(errRes.stdout),
      "CLI release attest error envelope",
    );

    // 5. Negative schema cases
    const invalidManifests = [
      ["wrong schemaVersion", { ...rawManifest, schemaVersion: "0.2.0" }],
      ["malformed policyDigest", { ...rawManifest, policyDigest: "md5:1234" }],
      ["malformed reportDigest", { ...rawManifest, reportDigest: "sha256:ZZZZ" }],
      ["malformed commitSha", { ...rawManifest, commitSha: "not-a-sha" }],
      [
        "verified coverage with null checkedAt",
        {
          ...rawManifest,
          coverage: [{ domain: "secret-scan", status: "verified", checkedAt: null }],
        },
      ],
      [
        "invalid signature scope claiming sigstore",
        {
          ...rawManifest,
          signature: { ...rawManifest.signature, scope: "sigstore" },
        },
      ],
    ];
    for (const [label, candidate] of invalidManifests) {
      assertInvalid(releaseEvidence010.validate, candidate, label);
    }
  });
});

describe("AccessRule 0.1.0 schema compatibility", () => {
  const DEMO_ACCESS_RULE_PATH = resolve(REPO_ROOT, "examples/demo-invoices/access-rule.json");
  const loadDemoAccessRule = () => JSON.parse(readFileSync(DEMO_ACCESS_RULE_PATH, "utf8"));
  const ALL_SECTIONS = [
    "resource",
    "owner",
    "identities",
    "expectedRows",
    "statuses",
    "protectedFields",
  ];

  test("accepts the checked-in demo-invoices approved rule and valid approved variations", () => {
    const demoRule = loadDemoAccessRule();
    assertValid(accessRule010.validate, demoRule, "examples/demo-invoices/access-rule.json");
    assert.equal(validateAccessRule(demoRule).valid, true);
    assert.equal(validateApprovedAccessRule(demoRule).valid, true);

    const richApproved = structuredClone(demoRule);
    richApproved.ruleId = "orders.v1_read-check";
    richApproved.api.protectedFields = [];
    richApproved.identities.push(
      {
        id: "charlie",
        kind: "authenticated",
        dbRole: "authenticated",
        userId: "33333333-3333-3333-3333-333333333333",
      },
      {
        id: "auditor_anon",
        kind: "anonymous",
        dbRole: "anon",
      },
    );
    richApproved.expectations[2].api.expectedStatus = 403;
    richApproved.expectations.push(
      {
        identityId: "charlie",
        database: { expectedRowIds: [] },
        api: { expectedStatus: 200, expectedRowIds: [] },
      },
      {
        identityId: "auditor_anon",
        database: { expectedRowIds: [] },
        api: { expectedStatus: 404, expectedRowIds: [] },
      },
    );
    richApproved.source.routeFiles = ["app/api/invoices/route.ts"];
    richApproved.approval.confirmedAt = "2026-12-20T14:30:15.123456+02:00";

    assertValid(accessRule010.validate, richApproved, "approved AccessRule with 200-empty, 403, 404, offset");
    assert.equal(validateApprovedAccessRule(richApproved).valid, true);
  });

  test("accepts real full and partial draft previews emitted by previewAccessRule()", () => {
    const previews = [
      ["empty preview", previewAccessRule({})],
      [
        "full local metadata preview",
        previewAccessRule({
          ruleId: "invoices-preview",
          schema: {
            schema: "public",
            table: "invoices",
            columns: ["id", "user_id", "reference", "amount_cents"],
            sourceFile: "examples/demo-invoices/revisions/03-fixed-rls/supabase/migrations/001_invoices.sql",
          },
          route: {
            method: "GET",
            path: "/api/invoices",
            collectionKey: "invoices",
            responseFields: ["id", "reference", "amount_cents"],
            sourceFile: "examples/demo-invoices/app/api/invoices/route.ts",
          },
        }),
      ],
      [
        "schema-only partial preview",
        previewAccessRule({
          schema: {
            table: "invoices",
            columns: ["id", "user_id", "amount_cents"],
          },
        }),
      ],
      [
        "route-only partial preview",
        previewAccessRule({
          route: {
            method: "GET",
            path: "/api/invoices",
          },
        }),
      ],
      [
        "write-refused partial preview",
        previewAccessRule({
          route: {
            method: "POST",
            path: "/api/invoices",
          },
        }),
      ],
      [
        "ambiguous-owner partial preview",
        previewAccessRule({
          schema: {
            table: "invoices",
            columns: ["id", "user_id", "owner_id", "amount_cents"],
          },
        }),
      ],
      [
        "permissive policy + observed statuses preview (remains draft)",
        previewAccessRule({
          schema: {
            schema: "public",
            table: "invoices",
            columns: ["id", "user_id", "reference", "amount_cents"],
            rlsEnabled: true,
            policies: [
              {
                name: "allow_authenticated_read_invoices",
                command: "SELECT",
                roles: ["authenticated"],
                usingExpr: "true",
              },
            ],
          },
          route: {
            method: "GET",
            path: "/api/invoices",
            collectionKey: "invoices",
            responseFields: ["id", "reference", "amount_cents"],
            observedStatuses: [200, 401],
          },
        }),
      ],
    ];

    for (const [label, preview] of previews) {
      const ruleJson = toJson(preview.rule);
      assertValid(accessRule010.validate, ruleJson, label);
      assert.equal(validateAccessRule(ruleJson).valid, true, `Core rejected ${label}`);
      assert.equal(validateApprovedAccessRule(ruleJson).valid, false, `Core approved ${label}`);
    }

    // Synthetic partial draft carrying explicit identities, records, and expectations
    const populatedDraft = structuredClone(loadDemoAccessRule());
    populatedDraft.status = "draft";
    populatedDraft.approval = null;
    populatedDraft.pendingConfirmations = ["statuses", "protectedFields"];
    populatedDraft.resource.ownerColumn = null;
    populatedDraft.api.collectionKey = null;
    populatedDraft.api.allowedFields = [];
    assertValid(accessRule010.validate, populatedDraft, "populated partial draft AccessRule");
    assert.equal(validateAccessRule(populatedDraft).valid, true);
  });

  test("rejects invalid versions, unknown or sensitive keys, writes, malformed fields, and draft/approved violations", () => {
    const mutateApproved = (fn) => {
      const copy = structuredClone(loadDemoAccessRule());
      fn(copy);
      return copy;
    };
    const mutateDraft = (fn) => {
      const copy = toJson(previewAccessRule({}).rule);
      fn(copy);
      return copy;
    };

    const invalidRules = [
      // Versions & top-level strictness
      ["wrong schemaVersion 0.2.0", mutateApproved((r) => { r.schemaVersion = "0.2.0"; })],
      ["wrong schemaVersion 1.0", mutateApproved((r) => { r.schemaVersion = "1.0"; })],
      ["missing schemaVersion", mutateApproved((r) => { delete r.schemaVersion; })],
      ["$schema forbidden by strict allowlist", mutateApproved((r) => { r.$schema = "./schemas/luregate.access-rule.0.1.0.schema.json"; })],
      ["unknown top-level key", mutateApproved((r) => { r.extra = true; })],
      ["unknown nested resource key", mutateApproved((r) => { r.resource.extra = "x"; })],
      ["unknown nested api key", mutateApproved((r) => { r.api.extra = "x"; })],
      ["unknown nested record key", mutateApproved((r) => { r.records[0].extra = "x"; })],
      ["unknown nested expectation key", mutateApproved((r) => { r.expectations[0].extra = "x"; })],
      ["unknown nested database expectation key", mutateApproved((r) => { r.expectations[0].database.extra = "x"; })],
      ["unknown nested api expectation key", mutateApproved((r) => { r.expectations[0].api.extra = "x"; })],
      ["unknown nested source key", mutateApproved((r) => { r.source.extra = "x"; })],
      ["unknown nested approval key", mutateApproved((r) => { r.approval.extra = "x"; })],
      ["sensitive accessToken on identity", mutateApproved((r) => { r.identities[0].accessToken = "redacted-placeholder"; })],
      ["sensitive apiKey on api", mutateApproved((r) => { r.api.apiKey = "redacted-placeholder"; })],
      ["unknown status", mutateApproved((r) => { r.status = "pending"; })],

      // Read-only enforcement
      ["write operation", mutateApproved((r) => { r.operation = "write"; })],
      ["delete operation", mutateApproved((r) => { r.operation = "delete"; })],
      ["POST api.method", mutateApproved((r) => { r.api.method = "POST"; })],
      ["DELETE api.method on draft", mutateDraft((r) => { r.api.method = "DELETE"; })],

      // Identifiers, field names, paths, UUIDs
      ["ruleId starting with hyphen", mutateApproved((r) => { r.ruleId = "-bad-id"; })],
      ["identity id with space", mutateApproved((r) => { r.identities[0].id = "alice smith"; })],
      ["invalid SQL table identifier", mutateApproved((r) => { r.resource.table = "public.invoices"; })],
      ["invalid SQL dbRole", mutateApproved((r) => { r.identities[0].dbRole = "app-user"; })],
      ["forbidden __proto__ field name", mutateApproved((r) => { r.api.allowedFields = ["__proto__"]; })],
      ["forbidden constructor collectionKey", mutateApproved((r) => { r.api.collectionKey = "constructor"; })],
      ["forbidden prototype resource name", mutateApproved((r) => { r.resource.name = "prototype"; })],
      ["duplicate api.allowedFields", mutateApproved((r) => { r.api.allowedFields = ["id", "id"]; })],
      ["duplicate api.protectedFields", mutateApproved((r) => { r.api.protectedFields = ["user_id", "user_id"]; })],
      ["api.path missing leading slash", mutateApproved((r) => { r.api.path = "api/invoices"; })],
      ["api.path with query string", mutateApproved((r) => { r.api.path = "/api/invoices?all=1"; })],
      ["api.path with fragment", mutateApproved((r) => { r.api.path = "/api/invoices#top"; })],
      ["api.path with scheme", mutateApproved((r) => { r.api.path = "/proxy/https://example.invalid"; })],
      ["api.path with traversal", mutateApproved((r) => { r.api.path = "/api/../secret"; })],
      ["api.path with space", mutateApproved((r) => { r.api.path = "/api/my invoices"; })],
      ["source.schemaFiles absolute POSIX path", mutateApproved((r) => { r.source.schemaFiles = ["/etc/passwd"]; })],
      ["source.schemaFiles trailing slash", mutateApproved((r) => { r.source.schemaFiles = ["supabase/migrations/"]; })],
      ["source.schemaFiles double slash", mutateApproved((r) => { r.source.schemaFiles = ["supabase//seed.sql"]; })],
      ["source.schemaFiles Windows drive path", mutateApproved((r) => { r.source.schemaFiles = ["C:/repo/seed.sql"]; })],
      ["source.schemaFiles traversal", mutateApproved((r) => { r.source.schemaFiles = ["../outside/seed.sql"]; })],
      ["source.routeFiles with URL scheme", mutateApproved((r) => { r.source.routeFiles = ["https://example.invalid/route.ts"]; })],
      ["source.schemaFiles duplicate entry", mutateApproved((r) => { r.source.schemaFiles = ["a.sql", "a.sql"]; })],
      ["invalid record UUID", mutateApproved((r) => { r.records[0].id = "not-a-uuid"; })],
      ["invalid identity userId UUID", mutateApproved((r) => { r.identities[0].userId = "1234"; })],

      // Timestamps & reviewer identifier
      ["confirmedAt date-only", mutateApproved((r) => { r.approval.confirmedAt = "2026-12-20"; })],
      ["confirmedAt missing timezone", mutateApproved((r) => { r.approval.confirmedAt = "2026-12-20T00:00:00"; })],
      ["confirmedAt lowercase z", mutateApproved((r) => { r.approval.confirmedAt = "2026-12-20T00:00:00z"; })],
      ["confirmedAt month 13", mutateApproved((r) => { r.approval.confirmedAt = "2026-13-01T00:00:00Z"; })],
      ["confirmedAt day 32", mutateApproved((r) => { r.approval.confirmedAt = "2026-01-32T00:00:00Z"; })],
      ["confirmedAt hour 24", mutateApproved((r) => { r.approval.confirmedAt = "2026-01-01T24:00:00Z"; })],
      ["confirmedAt offset +24:00", mutateApproved((r) => { r.approval.confirmedAt = "2026-01-01T00:00:00+24:00"; })],
      ["confirmedBy blank", mutateApproved((r) => { r.approval.confirmedBy = "   "; })],
      ["confirmedBy with control char", mutateApproved((r) => { r.approval.confirmedBy = "reviewer\u0000name"; })],

      // Source derivation & auto-approval
      ["source.derivedFromPolicyOrResponse true", mutateApproved((r) => { r.source.derivedFromPolicyOrResponse = true; })],
      ["draft source.derivedFromPolicyOrResponse true", mutateDraft((r) => { r.source.derivedFromPolicyOrResponse = true; })],
      ["unknown source.kind", mutateApproved((r) => { r.source.kind = "runtime-observed"; })],
      ["auto-approval confirmationSource", mutateApproved((r) => { r.approval.confirmationSource = "policy"; })],
      ["approval.status draft on approved", mutateApproved((r) => { r.approval.status = "draft"; })],

      // Draft / approved lifecycle separation
      ["draft with non-null approval", mutateDraft((r) => {
        r.approval = {
          status: "approved",
          confirmedBy: "reviewer",
          confirmedAt: "2026-12-20T00:00:00Z",
          confirmationSource: "explicit-human",
          confirmedSections: ALL_SECTIONS,
        };
      })],
      ["draft with empty pendingConfirmations", mutateDraft((r) => { r.pendingConfirmations = []; })],
      ["draft with duplicate pendingConfirmations", mutateDraft((r) => { r.pendingConfirmations = ["owner", "owner"]; })],
      ["draft with unknown pendingConfirmations section", mutateDraft((r) => { r.pendingConfirmations = ["unknown"]; })],
      ["approved with null approval", mutateApproved((r) => { r.approval = null; })],
      ["approved with pendingConfirmations", mutateApproved((r) => { r.pendingConfirmations = ["protectedFields"]; })],
      ["approved missing one confirmedSection", mutateApproved((r) => { r.approval.confirmedSections = ALL_SECTIONS.slice(0, 5); })],
      ["approved duplicate confirmedSection", mutateApproved((r) => { r.approval.confirmedSections = [...ALL_SECTIONS.slice(0, 5), "resource"]; })],
      ["approved with null resource.ownerColumn", mutateApproved((r) => { r.resource.ownerColumn = null; })],
      ["approved with null api.method", mutateApproved((r) => { r.api.method = null; })],
      ["approved with null api.path", mutateApproved((r) => { r.api.path = null; })],
      ["approved with null api.collectionKey", mutateApproved((r) => { r.api.collectionKey = null; })],
      ["approved with empty api.allowedFields", mutateApproved((r) => { r.api.allowedFields = []; })],
      ["approved with empty identities", mutateApproved((r) => { r.identities = []; })],
      ["approved with only anonymous identities", mutateApproved((r) => {
        r.identities = [{ id: "visitor", kind: "anonymous", dbRole: "anon" }];
      })],
      ["approved with empty records", mutateApproved((r) => { r.records = []; })],
      ["approved with empty expectations", mutateApproved((r) => { r.expectations = []; })],
      ["approved blanket denial (no 200 non-empty positive control)", mutateApproved((r) => {
        r.expectations = [
          { identityId: "alice", database: { expectedRowIds: [] }, api: { expectedStatus: 401, expectedRowIds: [] } },
          { identityId: "bob", database: { expectedRowIds: [] }, api: { expectedStatus: 403, expectedRowIds: [] } },
          { identityId: "visitor", database: { expectedRowIds: [] }, api: { expectedStatus: 404, expectedRowIds: [] } },
        ];
      })],

      // Identity & expectation structural contradictions
      ["authenticated identity missing userId", mutateApproved((r) => { delete r.identities[0].userId; })],
      ["anonymous identity with userId", mutateApproved((r) => { r.identities[2].userId = "33333333-3333-3333-3333-333333333333"; })],
      ["deny 401 with non-empty api.expectedRowIds", mutateApproved((r) => {
        r.expectations[2].api.expectedRowIds = ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"];
      })],
      ["deny 401 with non-empty database.expectedRowIds", mutateApproved((r) => {
        r.expectations[2].database.expectedRowIds = ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"];
      })],
      ["deny 403 with non-empty database.expectedRowIds", mutateApproved((r) => {
        r.expectations[2].api.expectedStatus = 403;
        r.expectations[2].database.expectedRowIds = ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"];
      })],
      ["deny 404 with non-empty api.expectedRowIds", mutateApproved((r) => {
        r.expectations[2].api.expectedStatus = 404;
        r.expectations[2].api.expectedRowIds = ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"];
      })],
      ["unsupported api.expectedStatus 201", mutateApproved((r) => { r.expectations[0].api.expectedStatus = 201; })],
      ["unsupported api.expectedStatus 500", mutateApproved((r) => { r.expectations[2].api.expectedStatus = 500; })],
    ];

    for (const [label, candidate] of invalidRules) {
      assertInvalid(accessRule010.validate, candidate, label);
    }
  });

  test("documents runtime-only semantic invariants accepted structurally by JSON Schema but rejected by validateAccessRule()", () => {
    const mutate = (fn) => {
      const copy = structuredClone(loadDemoAccessRule());
      fn(copy);
      return copy;
    };

    const runtimeOnlyCases = [
      ["ownerColumn equals idColumn", mutate((r) => { r.resource.ownerColumn = "ID"; })],
      ["allowedFields overlaps protectedFields", mutate((r) => { r.api.protectedFields = ["user_id", "amount_cents"]; })],
      ["duplicate identity id", mutate((r) => { r.identities[1].id = "alice"; })],
      ["case-insensitive duplicate userId", mutate((r) => { r.identities[1].userId = "11111111-1111-1111-1111-111111111111"; })],
      ["case-insensitive duplicate record UUID", mutate((r) => { r.records[1].id = "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"; })],
      ["case-insensitive duplicate expectedRowId", mutate((r) => {
        r.expectations[0].api.expectedRowIds = [
          "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
          "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
        ];
      })],
      ["record owned by anonymous identity", mutate((r) => { r.records[0].ownerIdentityId = "visitor"; })],
      ["expectation referencing unknown identity", mutate((r) => { r.expectations[2].identityId = "ghost"; })],
      ["missing expectation for declared identity", mutate((r) => { r.expectations = r.expectations.slice(0, 2); })],
      ["unknown record UUID in expectedRowIds", mutate((r) => {
        r.expectations[0].database.expectedRowIds = ["cccccccc-cccc-cccc-cccc-cccccccccccc"];
      })],
      ["mismatched DB vs API expectedRowIds on HTTP 200", mutate((r) => {
        r.expectations[0].api.expectedRowIds = [
          "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
          "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        ];
      })],
      ["non-existent calendar date 2026-02-30", mutate((r) => { r.approval.confirmedAt = "2026-02-30T00:00:00Z"; })],
      ["positive control belongs to non-owner identity", mutate((r) => {
        r.expectations[0].database.expectedRowIds = ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"];
        r.expectations[0].api.expectedRowIds = ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"];
        r.expectations[1].database.expectedRowIds = ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"];
        r.expectations[1].api.expectedRowIds = ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"];
      })],
    ];

    for (const [label, candidate] of runtimeOnlyCases) {
      assertValid(accessRule010.validate, candidate, `schema structural pass for ${label}`);
      assert.equal(
        validateAccessRule(candidate).valid,
        false,
        `Expected validateAccessRule to reject runtime-only case: ${label}`,
      );
    }
  });
});

describe("AccessObservations 0.1.0 schema compatibility", () => {
  const DEMO_ACCESS_RULE_PATH = resolve(REPO_ROOT, "examples/demo-invoices/access-rule.json");
  const ALICE_ROW = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
  const BOB_ROW = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
  const UNKNOWN_ROW = "cccccccc-cccc-cccc-cccc-cccccccccccc";
  const ALLOWED_FIELDS = ["id", "reference", "amount_cents"];
  const loadDemoAccessRule = () => JSON.parse(readFileSync(DEMO_ACCESS_RULE_PATH, "utf8"));

  const makeValidDocument = (overrides = {}) => ({
    schemaVersion: "0.1.0",
    ruleId: "demo-invoices-read",
    fixtureId: "demo-invoices",
    revision: "03-fixed-rls",
    observations: [
      { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_ROW] },
      {
        identityId: "alice",
        layer: "api",
        status: "observed",
        rowIds: [ALICE_ROW],
        httpStatus: 200,
        fields: [...ALLOWED_FIELDS],
      },
      { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_ROW] },
      {
        identityId: "bob",
        layer: "api",
        status: "observed",
        rowIds: [BOB_ROW],
        httpStatus: 200,
        fields: [...ALLOWED_FIELDS],
      },
      { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
      {
        identityId: "visitor",
        layer: "api",
        status: "observed",
        rowIds: [],
        httpStatus: 401,
        fields: [],
      },
    ],
    ...overrides,
  });

  test("accepts valid offline observation documents and integrates with evaluateAccess and compareAccess", () => {
    const demoRule = loadDemoAccessRule();
    const cleanBase = makeValidDocument({ revision: "03-fixed-rls" });
    assertValid(accessObservations010.validate, cleanBase, "clean AccessObservations document");

    const baseVerdict = evaluateAccess(demoRule, cleanBase.observations);
    assert.equal(baseVerdict.status, "pass");
    assert.equal(baseVerdict.summary.complete, true);

    // Boundary labels (1-char and 128-char with dots, underscores, hyphens)
    const maxLabel = `A${"b0._-".repeat(25)}xy`;
    assert.equal(maxLabel.length, 128);
    assertValid(
      accessObservations010.validate,
      makeValidDocument({
        ruleId: "r",
        fixtureId: maxLabel,
        revision: "v1.2_rc-3",
      }),
      "boundary labels",
    );

    // Empty observations array is structurally valid (completeness is runtime)
    const emptyDoc = makeValidDocument({ observations: [] });
    assertValid(accessObservations010.validate, emptyDoc, "empty observations array");
    assert.equal(evaluateAccess(demoRule, emptyDoc.observations).status, "incomplete");

    // Boundary identityId, field names, UUID casing, HTTP status extremes, leaky non-200 API response, and incomplete entries
    const maxIdentityId = `a${"B1._-".repeat(12)}xyz`;
    assert.equal(maxIdentityId.length, 64);
    const maxFieldName = `_${"aB0-_".repeat(25)}xy`;
    assert.equal(maxFieldName.length, 128);
    const maxReason = `E${"_A0".repeat(21)}`;
    assert.equal(maxReason.length, 64);

    const edgeDoc = makeValidDocument({
      revision: "01-broken-rls",
      observations: [
        {
          identityId: "a",
          layer: "database",
          status: "observed",
          rowIds: [ALICE_ROW.toUpperCase()],
        },
        {
          identityId: maxIdentityId,
          layer: "api",
          status: "observed",
          rowIds: [BOB_ROW],
          httpStatus: 100,
          fields: ["_", maxFieldName],
        },
        {
          identityId: "visitor",
          layer: "api",
          status: "observed",
          rowIds: [ALICE_ROW],
          httpStatus: 401,
          fields: ["id", "user_id"],
        },
        {
          identityId: "bob",
          layer: "api",
          status: "observed",
          rowIds: [],
          httpStatus: 599,
          fields: [],
        },
        {
          identityId: "alice",
          layer: "api",
          status: "incomplete",
          reason: "OK",
        },
        {
          identityId: "bob",
          layer: "database",
          status: "incomplete",
          reason: maxReason,
        },
      ],
    });
    assertValid(accessObservations010.validate, edgeDoc, "edge-case valid AccessObservations");

    // compareAccess with valid clean vs leaky head and clean vs incomplete head
    const leakyHead = makeValidDocument({ revision: "01-broken-rls" });
    leakyHead.observations[3] = {
      identityId: "bob",
      layer: "api",
      status: "observed",
      rowIds: [ALICE_ROW, BOB_ROW],
      httpStatus: 200,
      fields: [...ALLOWED_FIELDS],
    };
    assertValid(accessObservations010.validate, leakyHead, "leaky head AccessObservations");
    const leakComparison = compareAccess(demoRule, cleanBase.observations, leakyHead.observations);
    assert.equal(leakComparison.status, "fail");
    assert.equal(leakComparison.summary.newFailures, 1);

    const incompleteHead = makeValidDocument({ revision: "head-incomplete" });
    incompleteHead.observations[0] = {
      identityId: "alice",
      layer: "database",
      status: "incomplete",
      reason: "HTTP_502_TIMEOUT",
    };
    assertValid(accessObservations010.validate, incompleteHead, "incomplete head AccessObservations");
    assert.equal(evaluateAccess(demoRule, incompleteHead.observations).status, "incomplete");
    assert.equal(
      compareAccess(demoRule, cleanBase.observations, incompleteHead.observations).status,
      "incomplete",
    );
  });

  test("rejects invalid versions, extra/secret fields, malformed labels, confidentiality leaks, and observation inconsistencies", () => {
    const mutate = (fn) => {
      const copy = structuredClone(makeValidDocument());
      fn(copy);
      return copy;
    };

    const syntheticBearer = ["Bearer ", "opaqueSyntheticToken123456"].join("");
    const syntheticKey = ["sk_live_", "schemaTestSyntheticKey1234567890"].join("");
    const syntheticDbSecret = ["sb_secret_", "fake1234567890"].join("");

    const invalidDocuments = [
      // Version & top-level strictness
      ["wrong schemaVersion 0.2.0", mutate((d) => { d.schemaVersion = "0.2.0"; })],
      ["wrong schemaVersion 1.0", mutate((d) => { d.schemaVersion = "1.0"; })],
      ["numeric schemaVersion", mutate((d) => { d.schemaVersion = 0; })],
      ["missing schemaVersion", mutate((d) => { delete d.schemaVersion; })],
      ["missing ruleId", mutate((d) => { delete d.ruleId; })],
      ["missing fixtureId", mutate((d) => { delete d.fixtureId; })],
      ["missing revision", mutate((d) => { delete d.revision; })],
      ["missing observations", mutate((d) => { delete d.observations; })],
      ["$schema forbidden at top level", mutate((d) => { d.$schema = "./schemas/luregate.access-observations.0.1.0.schema.json"; })],
      ["expectations forbidden at top level", mutate((d) => { d.expectations = []; })],
      ["rule object forbidden at top level", mutate((d) => { d.rule = {}; })],
      ["extra top-level key", mutate((d) => { d.extra = true; })],
      ["secret top-level key", mutate((d) => { d.accessToken = syntheticKey; })],

      // Label pattern enforcement (ruleId, fixtureId, revision)
      ["ruleId empty", mutate((d) => { d.ruleId = ""; })],
      ["ruleId starting with hyphen", mutate((d) => { d.ruleId = "-bad-rule"; })],
      ["ruleId starting with dot", mutate((d) => { d.ruleId = ".bad-rule"; })],
      ["ruleId starting with underscore", mutate((d) => { d.ruleId = "_bad-rule"; })],
      ["ruleId with space", mutate((d) => { d.ruleId = "demo invoices"; })],
      ["ruleId with slash", mutate((d) => { d.ruleId = "demo/invoices"; })],
      ["ruleId length 129", mutate((d) => { d.ruleId = `a${"b".repeat(128)}`; })],
      ["fixtureId starting with hyphen", mutate((d) => { d.fixtureId = "-fixture"; })],
      ["fixtureId with colon", mutate((d) => { d.fixtureId = "demo:invoices"; })],
      ["fixtureId length 129", mutate((d) => { d.fixtureId = `f${"0".repeat(128)}`; })],
      ["fixtureId non-string", mutate((d) => { d.fixtureId = 42; })],
      ["revision starting with underscore", mutate((d) => { d.revision = "_rev"; })],
      ["revision with space", mutate((d) => { d.revision = "rev 1"; })],
      ["revision length 129", mutate((d) => { d.revision = `r${"-".repeat(128)}`; })],
      ["revision non-string", mutate((d) => { d.revision = null; })],

      // observations container
      ["observations not array (object)", mutate((d) => { d.observations = {}; })],
      ["observations null", mutate((d) => { d.observations = null; })],
      ["observation entry null", mutate((d) => { d.observations[0] = null; })],
      ["observation entry string", mutate((d) => { d.observations[0] = "raw"; })],

      // Observation status / layer / identityId
      ["missing status", mutate((d) => { delete d.observations[0].status; })],
      ["unknown status pass", mutate((d) => { d.observations[0].status = "pass"; })],
      ["unknown status missing", mutate((d) => { d.observations[0].status = "missing"; })],
      ["missing layer", mutate((d) => { delete d.observations[0].layer; })],
      ["unknown layer http", mutate((d) => { d.observations[0].layer = "http"; })],
      ["missing identityId", mutate((d) => { delete d.observations[0].identityId; })],
      ["identityId empty", mutate((d) => { d.observations[0].identityId = ""; })],
      ["identityId starting with hyphen", mutate((d) => { d.observations[0].identityId = "-alice"; })],
      ["identityId with space", mutate((d) => { d.observations[0].identityId = "alice smith"; })],
      ["identityId length 65", mutate((d) => { d.observations[0].identityId = `a${"b".repeat(64)}`; })],

      // Confidentiality & disallowed extra fields on observations
      ["database observed raw rows", mutate((d) => { d.observations[0].rows = [{ reference: "FAC-ALICE-001" }]; })],
      ["database observed payload", mutate((d) => { d.observations[0].payload = { secret: syntheticDbSecret }; })],
      ["database observed userId", mutate((d) => { d.observations[0].userId = "11111111-1111-1111-1111-111111111111"; })],
      ["database observed token", mutate((d) => { d.observations[0].token = syntheticBearer; })],
      ["api observed body", mutate((d) => { d.observations[1].body = "raw-json"; })],
      ["api observed rawError", mutate((d) => { d.observations[1].rawError = "stack trace"; })],
      ["api observed apiKey", mutate((d) => { d.observations[1].apiKey = syntheticKey; })],
      ["incomplete rawError", mutate((d) => {
        d.observations[0] = {
          identityId: "alice",
          layer: "database",
          status: "incomplete",
          reason: "QUERY_FAILED",
          rawError: syntheticDbSecret,
        };
      })],
      ["incomplete $schema", mutate((d) => {
        d.observations[0] = {
          identityId: "alice",
          layer: "database",
          status: "incomplete",
          reason: "QUERY_FAILED",
          $schema: "https://example.invalid/s.json",
        };
      })],

      // Database observed consistency
      ["database observed missing rowIds", mutate((d) => { delete d.observations[0].rowIds; })],
      ["database observed non-array rowIds", mutate((d) => { d.observations[0].rowIds = ALICE_ROW; })],
      ["database observed invalid UUID", mutate((d) => { d.observations[0].rowIds = ["not-a-uuid"]; })],
      ["database observed duplicate UUID", mutate((d) => { d.observations[0].rowIds = [ALICE_ROW, ALICE_ROW]; })],
      ["database observed with httpStatus", mutate((d) => { d.observations[0].httpStatus = 200; })],
      ["database observed with null httpStatus", mutate((d) => { d.observations[0].httpStatus = null; })],
      ["database observed with empty fields", mutate((d) => { d.observations[0].fields = []; })],
      ["database observed with reason", mutate((d) => { d.observations[0].reason = "QUERY_FAILED"; })],

      // API observed consistency
      ["api observed missing rowIds", mutate((d) => { delete d.observations[1].rowIds; })],
      ["api observed missing httpStatus", mutate((d) => { delete d.observations[1].httpStatus; })],
      ["api observed float httpStatus", mutate((d) => { d.observations[1].httpStatus = 200.5; })],
      ["api observed string httpStatus", mutate((d) => { d.observations[1].httpStatus = "200"; })],
      ["api observed httpStatus 99", mutate((d) => { d.observations[1].httpStatus = 99; })],
      ["api observed httpStatus 600", mutate((d) => { d.observations[1].httpStatus = 600; })],
      ["api observed missing fields", mutate((d) => { delete d.observations[1].fields; })],
      ["api observed non-array fields", mutate((d) => { d.observations[1].fields = "id"; })],
      ["api observed with reason", mutate((d) => { d.observations[1].reason = "API_ERROR"; })],
      ["api observed empty rowIds with non-empty fields", mutate((d) => {
        d.observations[5].rowIds = [];
        d.observations[5].fields = ["id"];
      })],
      ["api observed non-empty rowIds with empty fields", mutate((d) => {
        d.observations[1].rowIds = [ALICE_ROW];
        d.observations[1].fields = [];
      })],
      ["api observed duplicate fields", mutate((d) => { d.observations[1].fields = ["id", "id"]; })],
      ["api observed invalid field leading digit", mutate((d) => { d.observations[1].fields = ["1id"]; })],
      ["api observed invalid field with dot", mutate((d) => { d.observations[1].fields = ["invoice.id"]; })],
      ["api observed invalid field with space", mutate((d) => { d.observations[1].fields = ["amount cents"]; })],
      ["api observed invalid field length 129", mutate((d) => { d.observations[1].fields = [`a${"b".repeat(128)}`]; })],
      ["api observed forbidden __proto__ field", mutate((d) => { d.observations[1].fields = ["__proto__"]; })],
      ["api observed forbidden constructor field", mutate((d) => { d.observations[1].fields = ["constructor"]; })],
      ["api observed forbidden prototype field", mutate((d) => { d.observations[1].fields = ["prototype"]; })],

      // Incomplete consistency & reason code confidentiality
      ["incomplete missing reason", mutate((d) => {
        d.observations[0] = { identityId: "alice", layer: "database", status: "incomplete" };
      })],
      ["incomplete non-string reason", mutate((d) => {
        d.observations[0] = { identityId: "alice", layer: "database", status: "incomplete", reason: 500 };
      })],
      ["incomplete 1-char reason", mutate((d) => {
        d.observations[0] = { identityId: "alice", layer: "database", status: "incomplete", reason: "A" };
      })],
      ["incomplete 65-char reason", mutate((d) => {
        d.observations[0] = {
          identityId: "alice",
          layer: "database",
          status: "incomplete",
          reason: `E${"A".repeat(64)}`,
        };
      })],
      ["incomplete lowercase reason", mutate((d) => {
        d.observations[0] = { identityId: "alice", layer: "database", status: "incomplete", reason: "query_failed" };
      })],
      ["incomplete free-form error message", mutate((d) => {
        d.observations[0] = {
          identityId: "alice",
          layer: "database",
          status: "incomplete",
          reason: "pg password auth failed for FAC-ALICE-001",
        };
      })],
      ["incomplete Bearer token in reason", mutate((d) => {
        d.observations[0] = {
          identityId: "alice",
          layer: "database",
          status: "incomplete",
          reason: syntheticBearer,
        };
      })],
      ["incomplete secret key in reason", mutate((d) => {
        d.observations[0] = {
          identityId: "alice",
          layer: "database",
          status: "incomplete",
          reason: syntheticKey,
        };
      })],
      ["incomplete leading underscore reason", mutate((d) => {
        d.observations[0] = { identityId: "alice", layer: "database", status: "incomplete", reason: "_ERROR" };
      })],
      ["incomplete trailing underscore reason", mutate((d) => {
        d.observations[0] = { identityId: "alice", layer: "database", status: "incomplete", reason: "ERROR_" };
      })],
      ["incomplete double underscore reason", mutate((d) => {
        d.observations[0] = { identityId: "alice", layer: "database", status: "incomplete", reason: "QUERY__FAILED" };
      })],
      ["incomplete with empty rowIds", mutate((d) => {
        d.observations[0] = {
          identityId: "alice",
          layer: "database",
          status: "incomplete",
          reason: "QUERY_FAILED",
          rowIds: [],
        };
      })],
      ["incomplete with httpStatus", mutate((d) => {
        d.observations[1] = {
          identityId: "alice",
          layer: "api",
          status: "incomplete",
          reason: "REQUEST_TIMEOUT",
          httpStatus: 504,
        };
      })],
      ["incomplete with empty fields", mutate((d) => {
        d.observations[1] = {
          identityId: "alice",
          layer: "api",
          status: "incomplete",
          reason: "REQUEST_TIMEOUT",
          fields: [],
        };
      })],
    ];

    for (const [label, candidate] of invalidDocuments) {
      assertInvalid(accessObservations010.validate, candidate, label);
    }
  });

  test("documents runtime-only rule and cross-element checks accepted structurally by JSON Schema", () => {
    const demoRule = loadDemoAccessRule();
    const mutate = (fn) => {
      const copy = structuredClone(makeValidDocument());
      fn(copy);
      return copy;
    };

    // ruleId mismatch vs loaded rule (checked outside evaluateAccess at CLI/runtime boundary)
    const mismatchedRuleId = mutate((d) => { d.ruleId = "other-rule-id"; });
    assertValid(accessObservations010.validate, mismatchedRuleId, "mismatched ruleId");

    // Cases accepted structurally by JSON Schema but flagged as incomplete or fail by evaluateAccess
    const runtimeChecks = [
      [
        "unknown identityId",
        mutate((d) => { d.observations[0].identityId = "ghost"; }),
        "incomplete",
        "OBSERVATION_UNKNOWN_IDENTITY",
      ],
      [
        "unknown seed UUID",
        mutate((d) => { d.observations[2].rowIds = [BOB_ROW, UNKNOWN_ROW]; }),
        "incomplete",
        "OBSERVATION_UNKNOWN_ROW_ID",
      ],
      [
        "case-insensitive duplicate UUID",
        mutate((d) => { d.observations[0].rowIds = [ALICE_ROW, ALICE_ROW.toUpperCase()]; }),
        "incomplete",
        "OBSERVATION_INCONSISTENT",
      ],
      [
        "duplicate (identityId, layer) entry",
        mutate((d) => {
          d.observations.push({
            identityId: "alice",
            layer: "database",
            status: "observed",
            rowIds: [ALICE_ROW],
          });
        }),
        "incomplete",
        "OBSERVATION_DUPLICATE",
      ],
      [
        "missing required layer observation",
        mutate((d) => { d.observations.pop(); }),
        "incomplete",
        "OBSERVATION_MISSING_LAYER",
      ],
      [
        "protected field exposed on API",
        mutate((d) => { d.observations[1].fields = [...ALLOWED_FIELDS, "user_id"]; }),
        "fail",
        "FORBIDDEN_FIELD_EXPOSED",
      ],
      [
        "unexpected field exposed on API",
        mutate((d) => { d.observations[1].fields = [...ALLOWED_FIELDS, "internal_note"]; }),
        "fail",
        "UNEXPECTED_FIELD_EXPOSED",
      ],
      [
        "uppercase secret-pattern reason redacted at runtime",
        mutate((d) => {
          d.observations[0] = {
            identityId: "alice",
            layer: "database",
            status: "incomplete",
            reason: ["AKIA", "0123456789ABCDEF"].join(""),
          };
        }),
        "incomplete",
        "OBSERVATION_REASON_INVALID",
      ],
    ];

    for (const [label, candidate, expectedStatus, expectedIssueCode] of runtimeChecks) {
      assertValid(accessObservations010.validate, candidate, `schema structural pass for ${label}`);
      const report = evaluateAccess(demoRule, candidate.observations);
      assert.equal(report.status, expectedStatus, `Unexpected evaluateAccess status for ${label}`);
      assert.equal(
        report.issues.some((issue) => issue.code === expectedIssueCode),
        true,
        `Expected issue ${expectedIssueCode} for ${label}`,
      );
    }
  });
});
