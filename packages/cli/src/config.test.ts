import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import type {
  ConfigExplainResult,
  ConfigMigrationPreviewResult,
  ConfigValidationResult,
} from "@luregate/core";
import { parseConfigArgs, runConfigCommand } from "./config.js";

const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const CLI_BIN = resolve(import.meta.dirname, "bin.js");
const SCHEMA_FILE = resolve(REPO_ROOT, "schemas/luregate.config.schema.json");

function withTempDir(prefix: string, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function runCliOffline(
  args: string[],
  cwd: string,
): { status: number | null; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_BIN, ...args], {
    cwd,
    encoding: "utf8",
    // Empty PATH proves no external scanner binaries or subprocesses are invoked.
    env: {
      PATH: "",
      NO_COLOR: "1",
    },
  });
  if (res.error) throw res.error;
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
  };
}

test("CLI config schema outputs the local Draft 2020-12 JSON Schema offline with exact repo parity", () => {
  const expected = readFileSync(SCHEMA_FILE, "utf8");
  const res = runCliOffline(["config", "schema"], REPO_ROOT);
  assert.equal(res.status, 0);
  assert.equal(res.stderr, "");
  assert.equal(res.stdout, expected);

  const v10Res = runCliOffline(["config", "schema", "--version=1.0"], REPO_ROOT);
  assert.equal(v10Res.status, 0);
  const v10Json = JSON.parse(v10Res.stdout) as { $ref: string };
  assert.equal(v10Json.$ref, "#/$defs/ConfigV10");

  const badVersion = runCliOffline(["config", "schema", "--version", "9.9"], REPO_ROOT);
  assert.equal(badVersion.status, 2);
  assert.match(badVersion.stderr, /Invalid value/);
});

test("CLI config validate handles valid/invalid 0.1.0 and 1.0 configs offline and redacts secrets in errors", () => {
  withTempDir("luregate-cli-config-validate-", (dir) => {
    // 1. Valid 0.1.0 config
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify(
        {
          schemaVersion: "0.1.0",
          projectName: "offline-service",
          secrets: { enabled: true },
          scanners: [{ tool: "gitleaks", required: false }],
        },
        null,
        2,
      ),
    );
    const ok010 = runCliOffline(["config", "validate", dir, "--json"], dir);
    assert.equal(ok010.status, 0);
    assert.equal(ok010.stderr, "");
    const parsed010 = JSON.parse(ok010.stdout) as ConfigValidationResult;
    assert.equal(parsed010.valid, true);
    assert.equal(parsed010.schemaVersion, "0.1.0");
    assert.equal(parsed010.guarantees.offline, true);
    assert.equal(parsed010.guarantees.scannersExecuted, false);

    // 2. Valid 1.0 progressive config via --config
    const customPath = join(dir, "progressive.config.json");
    writeFileSync(
      customPath,
      JSON.stringify(
        {
          schemaVersion: "1.0",
          projectName: "progressive-service",
          modules: {
            secrets: { enabled: true },
            gitleaks: { enabled: true, required: false },
          },
          profiles: {
            local: { modules: ["secrets"], network: false },
            ci: {
              modules: ["secrets", "gitleaks"],
              network: false,
              overrides: { gitleaks: { required: true } },
            },
          },
        },
        null,
        2,
      ),
    );
    const ok10 = runCliOffline(["config", "validate", "--config", customPath], dir);
    assert.equal(ok10.status, 0);
    assert.match(ok10.stdout, /Configuration valid \(1\.0\)/);

    // 3. Invalid config containing plaintext secrets -> exit 1, zero secret exposure
    const secretToken = "sk-proj-CLI_ERROR_SECRET_NEVER_PRINT_1234567890";
    const badJsonPath = join(dir, "broken.json");
    writeFileSync(
      badJsonPath,
      `{"schemaVersion":"1.0","projectName":"leak-test","modules":{"api-auth":{"aliceToken":"${secretToken}"`,
    );
    const broken = runCliOffline(["config", "validate", "--config", badJsonPath, "--json"], dir);
    assert.equal(broken.status, 1);
    assert.doesNotMatch(`${broken.stdout}\n${broken.stderr}`, new RegExp(secretToken));
    const brokenJson = JSON.parse(broken.stdout) as ConfigValidationResult;
    assert.equal(brokenJson.valid, false);
    assert.equal(brokenJson.errors[0]?.code, "CFG_INVALID_JSON");

    // 4. Invalid 1.0 semantic config (inline secret + offline profile with network module)
    const semanticPath = join(dir, "semantic-bad.json");
    writeFileSync(
      semanticPath,
      JSON.stringify({
        schemaVersion: "1.0",
        projectName: "bad-semantic",
        modules: {
          "api-auth": {
            aliceToken: secretToken,
            baseUrl: "https://ci:TopSecretPass99@staging.example.test",
            routes: [{ name: "r", path: "/api/r", owner: "alice" }],
          },
        },
        profiles: {
          local: { modules: ["secrets", "api-auth"], network: false },
        },
      }),
    );
    const semanticBad = runCliOffline(["config", "validate", "--config", semanticPath], dir);
    assert.equal(semanticBad.status, 1);
    assert.doesNotMatch(`${semanticBad.stdout}\n${semanticBad.stderr}`, new RegExp(secretToken));
    assert.doesNotMatch(`${semanticBad.stdout}\n${semanticBad.stderr}`, /TopSecretPass99/);
    assert.match(semanticBad.stdout, /CFG_INLINE_SECRET_FORBIDDEN/);
    assert.match(semanticBad.stdout, /CFG_NETWORK_MODULE_IN_OFFLINE_PROFILE/);

    // 5. Missing config file -> exit 2
    const missing = runCliOffline(
      ["config", "validate", "--config", join(dir, "does-not-exist.json")],
      dir,
    );
    assert.equal(missing.status, 2);
  });
});

test("CLI config explain verifies defaults -> project -> root -> profile precedence and rejects unknown roots/profiles", () => {
  withTempDir("luregate-cli-config-explain-", (dir) => {
    writeFileSync(
      join(dir, "luregate.config.json"),
      JSON.stringify(
        {
          schemaVersion: "1.0",
          projectName: "workspace-demo",
          modules: {
            secrets: { enabled: true, ignorePaths: ["generated"] },
            trivy: { enabled: true, required: true, minSeverity: "medium" },
            gitleaks: { enabled: true, required: false },
          },
          roots: {
            "apps/web": {
              modules: {
                secrets: { scanPaths: ["src"] },
                trivy: { minSeverity: "critical" },
              },
            },
          },
          profiles: {
            local: { modules: ["secrets"], network: false },
            ci: {
              modules: ["secrets", "gitleaks", "trivy"],
              network: false,
              overrides: {
                trivy: { minSeverity: "high" },
                gitleaks: { required: true },
              },
            },
          },
        },
        null,
        2,
      ),
    );

    // Full 4-layer precedence check via CLI JSON output
    const ok = runCliOffline(
      ["config", "explain", dir, "--root", "apps/web", "--profile", "ci", "--json"],
      dir,
    );
    assert.equal(ok.status, 0);
    assert.equal(ok.stderr, "");
    const explained = JSON.parse(ok.stdout) as ConfigExplainResult;
    assert.equal(explained.ok, true);
    assert.deepEqual(explained.precedenceOrder, ["defaults", "project", "root", "profile"]);
    assert.equal(explained.roots.length, 1);

    const trivy = explained.roots[0]!.modules.find((m) => m.id === "trivy")!;
    const minSev = trivy.settings.find((s) => s.key === "minSeverity")!;
    assert.equal(minSev.value, "high");
    assert.equal(minSev.source, "profile:ci");
    assert.deepEqual(minSev.overriddenLayers, [
      { source: "defaults", value: "high" },
      { source: "project", value: "medium" },
      { source: "root:apps/web", value: "critical" },
    ]);

    // Unknown profile -> exit 1 with available profiles listed
    const badProfile = runCliOffline(
      ["config", "explain", dir, "--profile=unknown-env", "--json"],
      dir,
    );
    assert.equal(badProfile.status, 1);
    const badProfileJson = JSON.parse(badProfile.stdout) as ConfigExplainResult;
    assert.equal(badProfileJson.ok, false);
    assert.equal(badProfileJson.errors[0]?.code, "CFG_UNKNOWN_PROFILE");
    assert.match(badProfileJson.errors[0]!.message, /ci, local/);

    // Unknown root -> exit 1 with available roots listed
    const badRoot = runCliOffline(
      ["config", "explain", dir, "--root", "services/unknown", "--json"],
      dir,
    );
    assert.equal(badRoot.status, 1);
    const badRootJson = JSON.parse(badRoot.stdout) as ConfigExplainResult;
    assert.equal(badRootJson.ok, false);
    assert.equal(badRootJson.errors[0]?.code, "CFG_UNKNOWN_ROOT");
    assert.match(badRootJson.errors[0]!.message, /apps\/web/);

    // Escaping root -> exit 1
    const escapeRoot = runCliOffline(["config", "explain", dir, "--root", "../etc"], dir);
    assert.equal(escapeRoot.status, 1);
    assert.match(escapeRoot.stdout, /CFG_INVALID_ROOT/);
  });
});

test("CLI config migrate produces deterministic dry-run preview without mutating disk or leaking secrets", () => {
  withTempDir("luregate-cli-config-migrate-", (dir) => {
    const secretAlice = "alice-cli-migrate-secret-991122";
    const secretBob = "bob-cli-migrate-secret-334455";
    const original = `${JSON.stringify(
      {
        schemaVersion: "0.1.0",
        projectName: "legacy-billing",
        migrationsDir: "supabase/migrations",
        privateTables: [{ table: "invoices", ownerColumn: "user_id" }],
        scanPaths: ["src"],
        scanners: [
          { tool: "trivy", required: true, minSeverity: "high" },
          { tool: "gitleaks", required: false },
        ],
        apiAuth: {
          baseUrlEnv: "LUREGATE_STAGING_URL",
          aliceToken: secretAlice,
          bobToken: secretBob,
          routes: [{ name: "invoice", path: "/api/invoices/1", owner: "alice" }],
        },
      },
      null,
      2,
    )}\n`;

    const cfgPath = join(dir, "luregate.config.json");
    writeFileSync(cfgPath, original);

    const run1 = runCliOffline(["config", "migrate", dir, "--json"], dir);
    const run2 = runCliOffline(["config", "migrate", dir, "--json"], dir);

    assert.equal(run1.status, 0);
    assert.equal(run2.status, 0);
    assert.equal(run1.stderr, "");
    assert.equal(run1.stdout, run2.stdout, "Migration preview JSON must be deterministic across runs");

    // Verify zero secret leakage
    assert.doesNotMatch(`${run1.stdout}\n${run1.stderr}`, new RegExp(secretAlice));
    assert.doesNotMatch(`${run1.stdout}\n${run1.stderr}`, new RegExp(secretBob));

    // Verify preview payload
    const parsed = JSON.parse(run1.stdout) as ConfigMigrationPreviewResult;
    assert.equal(parsed.ok, true);
    assert.equal(parsed.mutated, false);
    assert.equal(parsed.guarantees.filesWritten, false);
    assert.equal(parsed.previewConfig?.schemaVersion, "1.0");
    assert.equal(parsed.previewConfig?.modules?.["api-auth"]?.aliceTokenEnv, "LUREGATE_ALICE_TOKEN");
    assert.equal(parsed.previewConfig?.modules?.["api-auth"]?.bobTokenEnv, "LUREGATE_BOB_TOKEN");

    // Verify terminal mode is deterministic and does not leak secrets
    const term1 = runCliOffline(["config", "migrate", dir], dir);
    const term2 = runCliOffline(["config", "migrate", dir], dir);
    assert.equal(term1.status, 0);
    assert.equal(term1.stdout, term2.stdout);
    assert.match(term1.stdout, /DRY-RUN/);
    assert.doesNotMatch(term1.stdout, new RegExp(secretAlice));
    assert.doesNotMatch(term1.stdout, new RegExp(secretBob));

    // Rejects any write/apply flag to enforce dry-run only
    const writeAttempt = runCliOffline(["config", "migrate", dir, "--write"], dir);
    assert.equal(writeAttempt.status, 2);
    const applyAttempt = runCliOffline(["config", "migrate", dir, "--apply"], dir);
    assert.equal(applyAttempt.status, 2);

    // Original file and directory listing are completely untouched
    assert.equal(readFileSync(cfgPath, "utf8"), original);
    assert.deepEqual(readdirSync(dir), ["luregate.config.json"]);
  });
});

test("parseConfigArgs and runConfigCommand reject unknown subcommands, unknown flags, and missing values", () => {
  const badArgs = [
    ["unknown-sub"],
    ["validate", "--unknown-flag"],
    ["validate", "--config"],
    ["explain", "--root"],
    ["explain", "--profile="],
    ["migrate", "--root", "apps/web"],
    ["migrate", "--apply"],
    ["schema", "--json"],
  ];

  for (const args of badArgs) {
    const parsed = parseConfigArgs(args);
    assert.equal(parsed.ok, false, `Expected parseConfigArgs(${JSON.stringify(args)}) to fail`);
    const stderrLines: string[] = [];
    const code = runConfigCommand(args, {
      writeStdout: () => {},
      writeStderr: (line) => stderrLines.push(line),
    });
    assert.equal(code, 2);
    assert.equal(stderrLines.length, 1);
  }

  // Help returns 0
  const helpOut: string[] = [];
  assert.equal(
    runConfigCommand(["--help"], {
      writeStdout: (line) => helpOut.push(line),
      writeStderr: () => {},
    }),
    0,
  );
  assert.match(helpOut[0] ?? "", /luregate config validate/);
});

test("config commands inspect fresh init outputs without changing a repeated init", () => {
  for (const flags of [[], ["--stack", "supabase", "--table", "orders", "--owner", "account_id"]]) {
    withTempDir("luregate-init-config-", (dir) => {
      const init = ["init", "--apply", "--json", "--cursor", ...flags];
      const first = runCliOffline(init, dir);
      assert.equal(first.status, 0, first.stderr);
      const path = join(dir, "luregate.config.json");
      const original = readFileSync(path);
      for (const command of ["validate", "explain", "migrate"]) {
        const result = runCliOffline(["config", command, "--json"], dir);
        assert.equal(result.status, 0, result.stderr + result.stdout);
        const output = JSON.parse(result.stdout);
        assert.equal(output.guarantees.offline, true);
        if (command === "validate") assert.equal(output.schemaVersion, "0.1.0");
        if (command === "migrate") assert.equal(output.previewConfig.schemaVersion, "1.0");
        assert.deepEqual(readFileSync(path), original);
      }
      const second = runCliOffline(init, dir);
      assert.equal(second.status, 0, second.stderr);
      assert.equal(JSON.parse(second.stdout).plan.pendingChanges, 0);
    });
  }
});
