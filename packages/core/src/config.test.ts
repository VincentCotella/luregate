import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  explainConfigFile,
  explainConfigObject,
  formatConfigExplainTerminal,
  formatConfigJsonSchema,
  formatConfigMigrationTerminal,
  formatConfigValidationTerminal,
  getConfigJsonSchema,
  loadConfig,
  previewConfigMigrationFile,
  previewConfigMigrationObject,
  PROGRESSIVE_MODULE_IDS,
  validateConfigFile,
  validateConfigObject,
} from "./index.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const CHECKED_IN_SCHEMA_PATH = resolve(REPO_ROOT, "schemas/luregate.config.schema.json");

function withTempDir(prefix: string, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("checked-in schemas/luregate.config.schema.json matches formatConfigJsonSchema byte-for-byte", () => {
  const onDisk = readFileSync(CHECKED_IN_SCHEMA_PATH, "utf8");
  const generated = formatConfigJsonSchema("all");
  assert.equal(onDisk, generated);

  const parsed = JSON.parse(onDisk) as {
    $schema: string;
    oneOf: Array<{ $ref: string }>;
    $defs: {
      ModuleId: { enum: string[] };
      ProgressiveModulesMap: { properties: Record<string, unknown> };
    };
  };
  assert.equal(parsed.$schema, "https://json-schema.org/draft/2020-12/schema");
  assert.equal(parsed.oneOf.length, 2);
  assert.deepEqual(parsed.$defs.ModuleId.enum, [...PROGRESSIVE_MODULE_IDS]);
  assert.deepEqual(
    Object.keys(parsed.$defs.ProgressiveModulesMap.properties),
    [...PROGRESSIVE_MODULE_IDS],
  );

  const v010 = getConfigJsonSchema("0.1.0");
  const v10 = getConfigJsonSchema("1.0");
  assert.equal(v010.$ref, "#/$defs/ConfigV010");
  assert.equal(v10.$ref, "#/$defs/ConfigV10");
});

test("0.1.0 reader loadConfig is preserved for legacy configs, rejects unsupported schemaVersion, and redacts JSON errors", () => {
  const fixedDir = resolve(REPO_ROOT, "examples/demo-invoices/revisions/03-fixed-rls");
  const demoLoaded = loadConfig(fixedDir);
  assert.ok(demoLoaded.config);
  assert.equal(demoLoaded.config.schemaVersion, "0.1.0");
  assert.equal(demoLoaded.config.projectName, "demo-invoices (fixed)");

  withTempDir("luregate-loadconfig-compat-", (dir) => {
    // Omitted schemaVersion still loads as 0.1.0 for backwards compatibility
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({ $schema: "./schemas/luregate.config.schema.json", projectName: "legacy-app" }),
    );
    const legacy = loadConfig(dir);
    assert.ok(legacy.config);
    assert.equal(legacy.config.schemaVersion, "0.1.0");
    assert.equal(legacy.config.$schema, "./schemas/luregate.config.schema.json");

    // schemaVersion 1.0 returns clear message without crashing
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({ schemaVersion: "1.0", projectName: "progressive-app" }),
    );
    const v10 = loadConfig(dir);
    assert.equal(v10.config, undefined);
    assert.match(v10.error ?? "", /schemaVersion "1\.0"/);

    // Malformed JSON containing a secret does not leak the secret value
    const rawSecret = "sb_secret_NEVER_ECHO_THIS_VALUE_998877";
    writeFileSync(
      join(dir, "luregate.config.json"),
      `{"schemaVersion":"0.1.0","projectName":"bad","apiAuth":{"aliceToken":"${rawSecret}", broken`,
    );
    const badJson = loadConfig(dir);
    assert.equal(badJson.config, undefined);
    assert.ok(badJson.error);
    assert.doesNotMatch(badJson.error, new RegExp(rawSecret));
  });
});

test("validateConfigFile validates 0.1.0 and progressive 1.0 configurations locally and offline", () => {
  const fixedDir = resolve(REPO_ROOT, "examples/demo-invoices/revisions/03-fixed-rls");
  const demoValid = validateConfigFile(fixedDir);
  assert.equal(demoValid.valid, true);
  assert.equal(demoValid.schemaVersion, "0.1.0");
  assert.deepEqual(demoValid.errors, []);
  assert.deepEqual(demoValid.guarantees, {
    offline: true,
    filesWritten: false,
    scannersExecuted: false,
    permissionElevation: false,
    secretsExposed: false,
  });

  const progressive = {
    $schema: "./schemas/luregate.config.schema.json",
    schemaVersion: "1.0",
    projectName: "acme-monorepo",
    modules: {
      secrets: { enabled: true, ignorePaths: ["fixtures"] },
      gitleaks: { enabled: true, required: false, timeoutMs: 90_000 },
      trivy: { enabled: true, required: true, minSeverity: "high" },
      "decoy-self-test": {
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
        overrides: {
          gitleaks: { required: true },
        },
      },
      staging: {
        modules: ["decoy-self-test"],
        network: true,
      },
    },
  };

  const res = validateConfigObject(progressive);
  assert.equal(res.valid, true, JSON.stringify(res.errors));
  assert.equal(res.schemaVersion, "1.0");
  assert.deepEqual(res.errors, []);
  assert.deepEqual(res.warnings, []);
});

test("validator rejects unsupported settings, permission elevations, offline network contradictions, and escaping paths", () => {
  // 1. 0.1.0 unsupported per-scanner options & duplicates & escaping path
  const badV010 = validateConfigObject({
    schemaVersion: "0.1.0",
    projectName: "bad-v010",
    migrationsDir: "../outside/migrations",
    privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
    scanners: [
      { tool: "gitleaks", minSeverity: "high" },
      { tool: "trivy", targetUrl: "https://staging.example.test" },
      { tool: "trivy", required: false },
    ],
    unknownTopKey: true,
  });
  assert.equal(badV010.valid, false);
  assert.ok(badV010.errors.some((e) => e.code === "CFG_INVALID_PATH" && e.path === "migrationsDir"));
  assert.ok(
    badV010.errors.some(
      (e) => e.code === "CFG_UNKNOWN_PROPERTY" && e.path === "scanners[0].minSeverity",
    ),
  );
  assert.ok(
    badV010.errors.some(
      (e) => e.code === "CFG_UNKNOWN_PROPERTY" && e.path === "scanners[1].targetUrl",
    ),
  );
  assert.ok(badV010.errors.some((e) => e.code === "CFG_DUPLICATE_SCANNER"));
  assert.ok(badV010.errors.some((e) => e.code === "CFG_UNKNOWN_PROPERTY" && e.path === "unknownTopKey"));

  // 2. 1.0 permission elevation at root, offline profile with network module, unlisted override, escaping root
  const badV10 = validateConfigObject({
    schemaVersion: "1.0",
    projectName: "bad-v10",
    modules: {
      "nonexistent-scanner": { enabled: true },
      "api-auth": {
        aliceToken: "sk-proj-SUPER_SECRET_INLINE_1234567890abcdef",
        routes: [{ name: "r", path: "/api/r", owner: "alice" }],
      },
      "decoy-self-test": {
        secret: "inline-decoy-secret-999",
      },
    },
    roots: {
      "../escape": { modules: {} },
      "apps/web": { network: true, modules: {} },
      "./apps/web": { modules: {} },
    },
    profiles: {
      local: {
        modules: ["secrets", "api-auth"],
        network: false,
        overrides: {
          trivy: { minSeverity: "medium" },
          secrets: { enabled: false },
        },
      },
    },
  });

  assert.equal(badV10.valid, false);
  const codes = new Set(badV10.errors.map((e) => e.code));
  assert.ok(codes.has("CFG_UNSUPPORTED_MODULE"));
  assert.ok(codes.has("CFG_INLINE_SECRET_FORBIDDEN"));
  assert.ok(codes.has("CFG_INVALID_ROOT"));
  assert.ok(codes.has("CFG_PERMISSION_ELEVATION"));
  assert.ok(codes.has("CFG_DUPLICATE_ROOT"));
  assert.ok(codes.has("CFG_NETWORK_MODULE_IN_OFFLINE_PROFILE"));
  assert.ok(codes.has("CFG_PROFILE_OVERRIDE_UNLISTED_MODULE"));
  assert.ok(codes.has("CFG_PROFILE_CONFLICTING_ENABLE"));

  // Zero secret values leaked in diagnostics or formatted terminal output
  const serialized = `${JSON.stringify(badV10)}\n${formatConfigValidationTerminal(badV10)}`;
  assert.doesNotMatch(serialized, /SUPER_SECRET_INLINE/);
  assert.doesNotMatch(serialized, /inline-decoy-secret-999/);
});

test("diagnostics redact secrets from malformed JSON, embedded URL credentials, and legacy inline tokens", () => {
  withTempDir("luregate-redact-test-", (dir) => {
    const secretA = "sk-proj-REDACTED_CHECK_SECRET_AABBCCDD11223344";
    const secretB = "alice-super-secret-bearer-token-987654";
    const secretPass = "dbPasswordTopSecret42";

    // Malformed JSON with secrets
    writeFileSync(
      join(dir, "luregate.config.json"),
      `{\n  "schemaVersion": "0.1.0",\n  "apiAuth": { "aliceToken": "${secretB}", "baseUrl": "https://user:${secretPass}@staging.example.test" }\n  "oops": "${secretA}"\n}`,
    );
    const badJsonRes = validateConfigFile(dir);
    assert.equal(badJsonRes.valid, false);
    assert.equal(badJsonRes.errors[0]?.code, "CFG_INVALID_JSON");
    const badJsonText = `${JSON.stringify(badJsonRes)}\n${formatConfigValidationTerminal(badJsonRes)}`;
    assert.doesNotMatch(badJsonText, new RegExp(secretA));
    assert.doesNotMatch(badJsonText, new RegExp(secretB));
    assert.doesNotMatch(badJsonText, new RegExp(secretPass));

    // Valid JSON with URL credentials + invalid env var containing a secret
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify({
        schemaVersion: "0.1.0",
        projectName: "cred-url",
        apiAuth: {
          baseUrl: `https://deploy:${secretPass}@staging.example.test/api?token=${secretB}`,
          aliceToken: secretB,
          aliceTokenEnv: secretA,
          routes: [{ name: "r", path: "/r", owner: "alice" }],
        },
      }),
    );
    const urlRes = validateConfigFile(dir);
    assert.equal(urlRes.valid, false);
    assert.ok(urlRes.errors.some((e) => e.code === "CFG_URL_CREDENTIALS"));
    assert.ok(urlRes.errors.some((e) => e.code === "CFG_INVALID_ENV_VAR"));
    assert.ok(urlRes.warnings.some((w) => w.code === "CFG_INLINE_SECRET_DEPRECATED"));
    const urlText = `${JSON.stringify(urlRes)}\n${formatConfigValidationTerminal(urlRes)}`;
    assert.doesNotMatch(urlText, new RegExp(secretA));
    assert.doesNotMatch(urlText, new RegExp(secretB));
    assert.doesNotMatch(urlText, new RegExp(secretPass));

    // Directory instead of file is rejected cleanly
    const subDir = join(dir, "not-a-file");
    mkdirSync(subDir);
    const dirRes = validateConfigFile(dir, subDir);
    assert.equal(dirRes.valid, false);
    assert.equal(dirRes.errors[0]?.code, "CFG_FILE_READ_ERROR");
  });
});

test("explainConfig enforces defaults -> project -> root -> profile precedence and reports provenance", () => {
  const cfg = {
    schemaVersion: "1.0",
    projectName: "precedence-demo",
    modules: {
      secrets: {
        enabled: true,
        ignorePaths: ["fixtures"],
      },
      gitleaks: {
        enabled: true,
        required: false,
        timeoutMs: 90_000,
      },
      trivy: {
        enabled: true,
        required: true,
        minSeverity: "medium",
      },
      "api-auth": {
        enabled: true,
        baseUrlEnv: "LUREGATE_STAGING_URL",
        routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
      },
    },
    roots: {
      "apps/web": {
        modules: {
          secrets: {
            scanPaths: ["src"],
          },
          trivy: {
            minSeverity: "critical",
          },
        },
      },
      "services/api": {
        modules: {
          rls: {
            enabled: true,
            migrationsDir: "supabase/migrations",
            privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
          },
          gitleaks: {
            required: false,
          },
        },
      },
    },
    profiles: {
      ci: {
        modules: ["secrets", "rls", "gitleaks", "trivy"],
        network: false,
        overrides: {
          gitleaks: { required: true },
          trivy: { minSeverity: "high" },
        },
      },
      staging: {
        modules: ["api-auth"],
        network: true,
      },
    },
  };

  // Explain apps/web with profile ci: verify all 4 layers on trivy.minSeverity
  const webCi = explainConfigObject(cfg, { root: "./apps/web/", profile: "ci" });
  assert.equal(webCi.ok, true);
  assert.deepEqual(webCi.precedenceOrder, ["defaults", "project", "root", "profile"]);
  assert.deepEqual(webCi.availableRoots, [".", "apps/web", "services/api"]);
  assert.deepEqual(webCi.availableProfiles, ["ci", "staging"]);
  assert.equal(webCi.roots.length, 1);

  const webRoot = webCi.roots[0]!;
  assert.equal(webRoot.root, "apps/web");
  assert.equal(webRoot.profile, "ci");
  assert.equal(webRoot.network.requested, false);
  assert.deepEqual(webRoot.activeModules, ["secrets", "gitleaks", "trivy"]);

  const trivyMod = webRoot.modules.find((m) => m.id === "trivy")!;
  const minSev = trivyMod.settings.find((s) => s.key === "minSeverity")!;
  assert.equal(minSev.value, "high");
  assert.equal(minSev.source, "profile:ci");
  assert.deepEqual(minSev.overriddenLayers, [
    { source: "defaults", value: "high" },
    { source: "project", value: "medium" },
    { source: "root:apps/web", value: "critical" },
  ]);

  // secrets inherits ignorePaths from project while overriding scanPaths at root
  const secretsMod = webRoot.modules.find((m) => m.id === "secrets")!;
  assert.deepEqual(secretsMod.settings.find((s) => s.key === "scanPaths")?.value, ["src"]);
  assert.equal(secretsMod.settings.find((s) => s.key === "scanPaths")?.source, "root:apps/web");
  assert.deepEqual(secretsMod.settings.find((s) => s.key === "ignorePaths")?.value, ["fixtures"]);
  assert.equal(secretsMod.settings.find((s) => s.key === "ignorePaths")?.source, "project");

  // rls is listed in ci profile, but unconfigured on apps/web -> stays disabled with warning
  const webRls = webRoot.modules.find((m) => m.id === "rls")!;
  assert.equal(webRls.enabled, false);
  assert.equal(webRls.configured, false);
  assert.ok(webRoot.warnings.some((w) => w.code === "CFG_PROFILE_MODULE_UNCONFIGURED"));

  // api-auth excluded by ci profile
  const webApiAuth = webRoot.modules.find((m) => m.id === "api-auth")!;
  assert.equal(webApiAuth.enabled, false);
  assert.equal(webApiAuth.settings.find((s) => s.key === "enabled")?.source, "profile:ci");

  // Explain services/api with profile ci: rls IS active, gitleaks.required overridden by profile:ci
  const apiCi = explainConfigObject(cfg, { root: "services/api", profile: "ci" });
  assert.equal(apiCi.ok, true);
  assert.deepEqual(apiCi.roots[0]!.activeModules, ["secrets", "rls", "gitleaks", "trivy"]);
  const glReq = apiCi.roots[0]!.modules
    .find((m) => m.id === "gitleaks")!
    .settings.find((s) => s.key === "required")!;
  assert.equal(glReq.value, true);
  assert.equal(glReq.source, "profile:ci");
  assert.deepEqual(glReq.overriddenLayers, [
    { source: "defaults", value: true },
    { source: "project", value: false },
    { source: "root:services/api", value: false },
  ]);

  // Explain without profile: network is NOT elevated automatically and emits warning
  const noProfile = explainConfigObject(cfg, { root: "." });
  assert.equal(noProfile.ok, true);
  assert.equal(noProfile.roots[0]!.network.requested, false);
  assert.equal(noProfile.roots[0]!.network.runnerBoundRequired, true);
  assert.ok(noProfile.warnings.some((w) => w.code === "CFG_NETWORK_REQUIRES_PROFILE"));

  // Explain staging profile: requests network: true with explicit runner upper bound note
  const staging = explainConfigObject(cfg, { root: ".", profile: "staging" });
  assert.equal(staging.ok, true);
  assert.equal(staging.roots[0]!.network.requested, true);
  assert.equal(staging.roots[0]!.network.source, "profile:staging");
  assert.equal(staging.roots[0]!.network.runnerBoundRequired, true);
  assert.deepEqual(staging.roots[0]!.activeModules, ["api-auth"]);
  assert.deepEqual(staging.roots[0]!.requiredCapabilities.envVars, [
    "LUREGATE_ALICE_TOKEN",
    "LUREGATE_BOB_TOKEN",
    "LUREGATE_STAGING_URL",
  ]);

  const terminal = formatConfigExplainTerminal(webCi);
  assert.match(terminal, /defaults -> project -> root -> profile/);
  assert.match(terminal, /permissionElevation=false/);
});

test("explainConfig rejects unknown roots, escaping roots, and unknown profiles clearly", () => {
  const cfgV10 = {
    schemaVersion: "1.0",
    projectName: "multi",
    roots: { "apps/web": { modules: {} } },
    profiles: { local: { modules: ["secrets"], network: false } },
  };

  const badRoot = explainConfigObject(cfgV10, { root: "services/missing" });
  assert.equal(badRoot.ok, false);
  assert.equal(badRoot.errors[0]?.code, "CFG_UNKNOWN_ROOT");
  assert.match(badRoot.errors[0]!.message, /apps\/web/);

  const escapeRoot = explainConfigObject(cfgV10, { root: "../outside" });
  assert.equal(escapeRoot.ok, false);
  assert.equal(escapeRoot.errors[0]?.code, "CFG_INVALID_ROOT");

  const badProfile = explainConfigObject(cfgV10, { profile: "staging" });
  assert.equal(badProfile.ok, false);
  assert.equal(badProfile.errors[0]?.code, "CFG_UNKNOWN_PROFILE");
  assert.match(badProfile.errors[0]!.message, /local/);

  // 0.1.0 config with --profile reports unknown profile and suggests migrate
  const badV010Profile = explainConfigObject(
    { schemaVersion: "0.1.0", projectName: "legacy" },
    { profile: "ci" },
  );
  assert.equal(badV010Profile.ok, false);
  assert.equal(badV010Profile.errors[0]?.code, "CFG_UNKNOWN_PROFILE");
  assert.match(badV010Profile.errors[0]!.message, /config migrate/);
});

test("previewConfigMigration is deterministic, strips/redacts inline secrets, validates output, and never mutates files", () => {
  const secretAlice = "alice-secret-value-do-not-leak-001";
  const secretBob = "bob-secret-value-do-not-leak-002";

  const v010InputA = {
    schemaVersion: "0.1.0",
    projectName: "billing-api",
    migrationsDir: "supabase/migrations",
    privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
    scanPaths: ["src"],
    ignorePaths: ["fixtures"],
    scanners: [
      { tool: "trivy", required: true, minSeverity: "high" },
      { tool: "gitleaks", required: false },
      { tool: "nuclei", required: false, targetUrlEnv: "LUREGATE_STAGING_URL" },
    ],
    apiAuth: {
      baseUrlEnv: "LUREGATE_STAGING_URL",
      aliceToken: secretAlice,
      bobToken: secretBob,
      routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
    },
    decoy: {
      enabled: true,
      packs: ["web-api"],
    },
  };

  // Same logical config with reversed scanner order and different key order
  const v010InputB = {
    decoy: { packs: ["web-api"], enabled: true },
    apiAuth: {
      routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
      bobToken: secretBob,
      aliceToken: secretAlice,
      baseUrlEnv: "LUREGATE_STAGING_URL",
    },
    scanners: [
      { tool: "nuclei", required: false, targetUrlEnv: "LUREGATE_STAGING_URL" },
      { tool: "gitleaks", required: false },
      { tool: "trivy", required: true, minSeverity: "high" },
    ],
    ignorePaths: ["fixtures"],
    scanPaths: ["src"],
    privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
    migrationsDir: "supabase/migrations",
    projectName: "billing-api",
    schemaVersion: "0.1.0",
  };

  const resA = previewConfigMigrationObject(v010InputA);
  const resB = previewConfigMigrationObject(v010InputB);

  assert.equal(resA.ok, true);
  assert.equal(resA.status, "preview");
  assert.equal(resA.mutated, false);
  assert.equal(resA.fromVersion, "0.1.0");
  assert.equal(resA.toVersion, "1.0");
  assert.equal(resA.previewJson, resB.previewJson);
  assert.deepEqual(resA.changes, resB.changes);

  // Migrated preview passes local 1.0 validator cleanly
  const validatedPreview = validateConfigObject(resA.previewConfig);
  assert.equal(validatedPreview.valid, true, JSON.stringify(validatedPreview.errors));

  // Inline tokens were removed & mapped to env vars, and NEVER appear in output
  assert.equal(resA.previewConfig?.modules?.["api-auth"]?.aliceTokenEnv, "LUREGATE_ALICE_TOKEN");
  assert.equal(resA.previewConfig?.modules?.["api-auth"]?.bobTokenEnv, "LUREGATE_BOB_TOKEN");
  assert.ok(resA.changes.some((c) => c.kind === "redact-remove" && c.from === "apiAuth.aliceToken"));
  assert.ok(resA.changes.some((c) => c.kind === "redact-remove" && c.from === "apiAuth.bobToken"));

  const allText = `${JSON.stringify(resA)}\n${formatConfigMigrationTerminal(resA)}`;
  assert.doesNotMatch(allText, new RegExp(secretAlice));
  assert.doesNotMatch(allText, new RegExp(secretBob));

  // Profiles synthesized accurately
  assert.deepEqual(resA.previewConfig?.profiles, {
    local: { modules: ["secrets", "rls"], network: false },
    ci: { modules: ["secrets", "rls", "gitleaks", "trivy"], network: false },
    staging: { modules: ["api-auth", "nuclei"], network: true },
  });

  // Offline-only 0.1.0 config never synthesizes a staging/network profile
  const offlineOnly = previewConfigMigrationObject({
    schemaVersion: "0.1.0",
    projectName: "offline-app",
    secrets: { enabled: true },
    scanners: [{ tool: "gitleaks", required: false }],
  });
  assert.equal(offlineOnly.ok, true);
  assert.equal(offlineOnly.previewConfig?.profiles?.staging, undefined);
  assert.deepEqual(offlineOnly.previewConfig?.profiles?.local, {
    modules: ["secrets"],
    network: false,
  });
  assert.deepEqual(offlineOnly.previewConfig?.profiles?.ci, {
    modules: ["secrets", "gitleaks"],
    network: false,
  });

  // On-disk preview never mutates the file or creates extra files
  withTempDir("luregate-migrate-nomutate-", (dir) => {
    const rawOriginal = `${JSON.stringify(v010InputA, null, 2)}\n`;
    const cfgPath = join(dir, "luregate.config.json");
    writeFileSync(cfgPath, rawOriginal);

    const diskPreview1 = previewConfigMigrationFile(dir);
    const diskPreview2 = previewConfigMigrationFile(dir);
    assert.equal(diskPreview1.ok, true);
    assert.equal(diskPreview1.previewJson, diskPreview2.previewJson);
    assert.equal(readFileSync(cfgPath, "utf8"), rawOriginal);
    assert.deepEqual(readdirSync(dir), ["luregate.config.json"]);

    // Explaining the 0.1.0 file on disk also redacts inline tokens
    const explained010 = explainConfigFile({ targetDir: dir });
    assert.equal(explained010.ok, true);
    const explainedText = `${JSON.stringify(explained010)}\n${formatConfigExplainTerminal(explained010)}`;
    assert.doesNotMatch(explainedText, new RegExp(secretAlice));
    assert.doesNotMatch(explainedText, new RegExp(secretBob));
  });

  // Already 1.0 config returns up-to-date without changes
  const upToDate = previewConfigMigrationObject({
    schemaVersion: "1.0",
    projectName: "already-modern",
    modules: { secrets: { enabled: true } },
  });
  assert.equal(upToDate.ok, true);
  assert.equal(upToDate.status, "up-to-date");
  assert.deepEqual(upToDate.changes, []);
});
