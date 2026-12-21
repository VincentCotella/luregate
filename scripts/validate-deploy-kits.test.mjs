import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..");
const validatorScript = join(repoRoot, "scripts/validate-deploy-kits.mjs");
const configuredBinDir = process.env.DEPLOY_KITS_BIN_DIR?.trim() || null;

function runValidator(args, env = process.env) {
  return spawnSync(process.execPath, [validatorScript, ...args], {
    encoding: "utf8",
    env,
  });
}

function hasBinary(name) {
  if (configuredBinDir) {
    const res = spawnSync(join(configuredBinDir, name), ["version"], { encoding: "utf8" });
    return !res.error;
  }
  const pathEnv = process.env.PATH ?? "";
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    const res = spawnSync(join(dir, name), ["version"], { encoding: "utf8" });
    if (!res.error) return true;
  }
  return false;
}

function copyKitsFixture(targetRoot) {
  mkdirSync(join(targetRoot, "kits"), { recursive: true });
  cpSync(join(repoRoot, "kits/caddy"), join(targetRoot, "kits/caddy"), { recursive: true });
  cpSync(join(repoRoot, "kits/helm"), join(targetRoot, "kits/helm"), { recursive: true });
  cpSync(join(repoRoot, "kits/kubernetes"), join(targetRoot, "kits/kubernetes"), { recursive: true });
}

describe("validate-deploy-kits.mjs CLI unit tests", () => {
  test("missing binaries produce skipped checks (never false pass) in JSON mode", () => {
    const emptyBinDir = mkdtempSync(join(tmpdir(), "luregate-empty-bin-"));
    try {
      // Non-executable file and directory must not be mistaken for valid binaries
      writeFileSync(join(emptyBinDir, "caddy"), "#!/bin/sh\nexit 0\n", "utf8");
      chmodSync(join(emptyBinDir, "caddy"), 0o644);
      mkdirSync(join(emptyBinDir, "helm"));

      const res = runValidator(["--bin-dir", emptyBinDir, "--json"]);
      assert.equal(res.status, 0, res.stderr || res.stdout);
      const report = JSON.parse(res.stdout);

      assert.equal(report.schema, "luregate.deploy-kits-validation.v1");
      assert.equal(report.offline, true);
      assert.equal(report.status, "pass");
      assert.equal(report.summary.pass, 0, "missing binaries must never report pass");
      assert.equal(report.summary.fail, 0);
      assert.ok(report.summary.skipped > 0);
      assert.equal(report.summary.skipped, report.summary.total);

      for (const tool of ["caddy", "helm", "kubectl"]) {
        assert.equal(report.tools[tool].found, false, `${tool} should not be found`);
        assert.equal(report.tools[tool].source, "missing");
      }
      for (const check of report.checks) {
        assert.equal(check.status, "skipped", `check ${check.id} must be skipped`);
      }
    } finally {
      rmSync(emptyBinDir, { recursive: true, force: true });
    }
  });

  test("missing binaries produce [SKIPPED] and never [PASS] in text mode", () => {
    const emptyBinDir = mkdtempSync(join(tmpdir(), "luregate-empty-bin-text-"));
    try {
      const res = runValidator(["--bin-dir", emptyBinDir]);
      assert.equal(res.status, 0, res.stderr || res.stdout);
      assert.match(res.stdout, /\[SKIPPED\]/);
      assert.doesNotMatch(res.stdout, /\[PASS\]/);
      assert.match(res.stdout, /0 passed, 0 failed,/);
    } finally {
      rmSync(emptyBinDir, { recursive: true, force: true });
    }
  });

  test("usage errors exit with code 2", () => {
    const missingRoot = join(tmpdir(), "luregate-does-not-exist-root-99999");
    for (const badArgs of [
      ["--bogus-flag"],
      ["--bin-dir"],
      ["--bin-dir", ""],
      ["--repo-root"],
      ["--repo-root", missingRoot],
      ["unexpected-positional"],
    ]) {
      const res = runValidator(badArgs);
      assert.equal(
        res.status,
        2,
        `expected exit 2 for ${JSON.stringify(badArgs)}, got ${res.status} (${res.stderr || res.stdout})`,
      );
      assert.match(res.stderr, /Usage:/);
    }
  });

  test("failing binary exits with code 1 and reports fail status", () => {
    const stubBinDir = mkdtempSync(join(tmpdir(), "luregate-stub-bin-"));
    try {
      const caddyStub = join(stubBinDir, "caddy");
      writeFileSync(
        caddyStub,
        [
          "#!/bin/sh",
          'if [ "$1" = "version" ]; then echo "v2.0.0-stub"; exit 0; fi',
          'echo "synthetic validation failure" >&2',
          "exit 1",
        ].join("\n"),
        "utf8",
      );
      chmodSync(caddyStub, 0o755);

      const res = runValidator(["--bin-dir", stubBinDir, "--json"]);
      assert.equal(res.status, 1, res.stderr || res.stdout);
      const report = JSON.parse(res.stdout);
      assert.equal(report.status, "fail");
      const validateCheck = report.checks.find((c) => c.id === "caddy.validate");
      assert.equal(validateCheck?.status, "fail");
      assert.match(validateCheck?.message ?? "", /synthetic validation failure/);
      const adaptCheck = report.checks.find((c) => c.id === "caddy.adapt_security");
      assert.equal(adaptCheck?.status, "skipped");
      assert.equal(report.tools.helm.found, false);
      assert.equal(report.tools.kubectl.found, false);
    } finally {
      rmSync(stubBinDir, { recursive: true, force: true });
    }
  });
});

describe("validate-deploy-kits.mjs real-binary integration tests", () => {
  const hasCaddy = hasBinary("caddy");
  const hasHelm = hasBinary("helm");
  const hasKubectl = hasBinary("kubectl");
  const baseArgs = configuredBinDir ? ["--bin-dir", configuredBinDir] : [];

  test("validates repository deploy kits offline with available real binaries", (t) => {
    if (!hasCaddy && !hasHelm && !hasKubectl) {
      t.skip("no caddy, helm, or kubectl binaries found on PATH or DEPLOY_KITS_BIN_DIR");
      return;
    }

    const res = runValidator([...baseArgs, "--json"]);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const report = JSON.parse(res.stdout);
    assert.equal(report.offline, true);
    assert.equal(report.status, "pass");
    assert.equal(report.summary.fail, 0);

    const byId = new Map(report.checks.map((c) => [c.id, c]));

    if (hasCaddy) {
      assert.equal(report.tools.caddy.found, true);
      assert.match(report.tools.caddy.version ?? "", /^v2\./);
      assert.equal(byId.get("caddy.validate")?.status, "pass");
      assert.equal(byId.get("caddy.adapt_security")?.status, "pass");
      t.diagnostic(`caddy ${report.tools.caddy.version} passed`);
    } else {
      assert.equal(byId.get("caddy.validate")?.status, "skipped");
      assert.equal(byId.get("caddy.adapt_security")?.status, "skipped");
    }

    if (hasHelm) {
      assert.equal(report.tools.helm.found, true);
      for (const id of [
        "helm.lint",
        "helm.template_default",
        "helm.template_ingress",
        "helm.template_guards",
        "helm.template_existing_secret",
      ]) {
        assert.equal(byId.get(id)?.status, "pass", `expected ${id} to pass`);
      }
      t.diagnostic(`helm ${report.tools.helm.version} passed`);
    } else {
      assert.equal(byId.get("helm.lint")?.status, "skipped");
    }

    if (hasKubectl) {
      assert.equal(report.tools.kubectl.found, true);
      for (const id of [
        "kubectl.kustomize_default",
        "kubectl.kustomize_ingress_overlay",
        "kubectl.secret_example",
      ]) {
        assert.equal(byId.get(id)?.status, "pass", `expected ${id} to pass`);
      }
      assert.equal(
        byId.get("kubectl.cluster_schema")?.status,
        "skipped",
        "cluster-side schema validation must remain explicitly skipped offline",
      );
      t.diagnostic(`${report.tools.kubectl.version} offline checks passed (cluster schema skipped)`);
    } else {
      assert.equal(byId.get("kubectl.kustomize_default")?.status, "skipped");
      assert.equal(byId.get("kubectl.cluster_schema")?.status, "skipped");
    }
  });

  test("catches real Caddyfile syntax regression", (t) => {
    if (!hasCaddy) {
      t.skip("caddy binary not available");
      return;
    }
    const fixtureRoot = mkdtempSync(join(tmpdir(), "luregate-bad-caddy-"));
    try {
      copyKitsFixture(fixtureRoot);
      writeFileSync(
        join(fixtureRoot, "kits/caddy/Caddyfile.decoy"),
        "(luregate_decoy) {\n\tinvalid_directive_xyz\n}\n",
        "utf8",
      );
      const res = runValidator([...baseArgs, "--repo-root", fixtureRoot, "--json"]);
      assert.equal(res.status, 1, res.stderr || res.stdout);
      const report = JSON.parse(res.stdout);
      assert.equal(report.checks.find((c) => c.id === "caddy.validate")?.status, "fail");
    } finally {
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });

  test("catches Helm security regression when readOnlyRootFilesystem is disabled", (t) => {
    if (!hasHelm) {
      t.skip("helm binary not available");
      return;
    }
    const fixtureRoot = mkdtempSync(join(tmpdir(), "luregate-bad-helm-"));
    try {
      copyKitsFixture(fixtureRoot);
      const valuesPath = join(fixtureRoot, "kits/helm/luregate-decoy/values.yaml");
      const mutated = readFileSync(valuesPath, "utf8").replace(
        "readOnlyRootFilesystem: true",
        "readOnlyRootFilesystem: false",
      );
      writeFileSync(valuesPath, mutated, "utf8");
      const res = runValidator([...baseArgs, "--repo-root", fixtureRoot, "--json"]);
      assert.equal(res.status, 1, res.stderr || res.stdout);
      const report = JSON.parse(res.stdout);
      assert.equal(report.checks.find((c) => c.id === "helm.template_default")?.status, "fail");
      assert.match(
        report.checks.find((c) => c.id === "helm.template_default")?.message ?? "",
        /readOnlyRootFilesystem/,
      );
    } finally {
      rmSync(fixtureRoot, { recursive: true, force: true });
    }
  });
});
