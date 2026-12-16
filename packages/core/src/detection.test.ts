import assert from "node:assert/strict";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import {
  DETECTION_SCHEMA_VERSION,
  detectWorkspace,
  formatDetectionReport,
  parseRootOverrideSpec,
  type WorkspaceDetectionReport,
} from "./detection.js";
import { applyInitPlan, formatInitJson, formatInitPlan, planInit } from "./init.js";
import type { LuregateConfig } from "./types.js";

function writeTree(baseDir: string, files: Record<string, string>): void {
  for (const [relPath, content] of Object.entries(files)) {
    const abs = join(baseDir, relPath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
}

function getRoot(report: WorkspaceDetectionReport, root: string) {
  const found = report.roots.find((r) => r.root === root);
  assert.ok(found, `Expected root "${root}" in detection report`);
  return found;
}

function getCap(report: WorkspaceDetectionReport, root: string, id: string) {
  const r = getRoot(report, root);
  const cap = r.capabilities.find((c) => c.id === id);
  assert.ok(cap, `Expected capability "${id}" on root "${root}"`);
  return cap;
}

test("detects Next.js + Supabase stack with evidence, confidence, and no assumed ownership", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-next-sb-"));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  writeTree(tmp, {
    "package.json": JSON.stringify({
      name: "web-app",
      dependencies: {
        next: "15.1.0",
        react: "19.0.0",
        "@supabase/supabase-js": "^2.49.0",
      },
    }),
    "package-lock.json": '{"lockfileVersion":3}\n',
    "next.config.mjs": "throw new Error('must never be executed');\n",
    "supabase/config.toml": '[api]\nport = 54321\n[db]\nport = 54322\n',
    "supabase/migrations/20260101000000_init.sql":
      "CREATE TABLE public.items (id uuid PRIMARY KEY);\nALTER TABLE public.items ENABLE ROW LEVEL SECURITY;\n",
  });

  const report = detectWorkspace({ targetDir: tmp });
  assert.equal(report.schemaVersion, DETECTION_SCHEMA_VERSION);
  assert.equal(report.workspaceKind, "single-root");
  assert.deepEqual(report.guarantees, {
    offline: true,
    projectCodeExecuted: false,
    secretsRead: false,
    implicitActivation: false,
    assumedOwnership: false,
  });

  const nodeCap = getCap(report, ".", "node");
  assert.equal(nodeCap.status, "detected");
  assert.equal(nodeCap.confidence, "high");
  assert.ok(nodeCap.evidence.some((e) => e.path === "package.json"));
  assert.ok(nodeCap.evidence.some((e) => e.path === "package-lock.json"));

  const nextCap = getCap(report, ".", "nextjs");
  assert.equal(nextCap.status, "detected");
  assert.equal(nextCap.confidence, "high");
  assert.ok(nextCap.evidence.some((e) => e.path === "package.json"));
  assert.ok(nextCap.evidence.some((e) => e.path === "next.config.mjs"));

  const sbCap = getCap(report, ".", "supabase");
  assert.equal(sbCap.status, "detected");
  assert.equal(sbCap.confidence, "high");
  assert.ok(sbCap.evidence.some((e) => e.path === "supabase/config.toml"));
  assert.ok(
    sbCap.evidence.some((e) => e.path === "supabase/migrations/20260101000000_init.sql"),
  );

  assert.equal(report.ambiguities.length, 0);

  const sugIds = report.suggestions.map((s) => s.id);
  assert.ok(sugIds.includes("native-secrets"));
  assert.ok(sugIds.includes("nextjs-public-vars-and-deps"));
  assert.ok(sugIds.includes("supabase-rls-and-pgtap"));
  assert.ok(report.suggestions.every((s) => s.autoEnabled === false));

  const sbSuggestion = report.suggestions.find((s) => s.id === "supabase-rls-and-pgtap");
  assert.ok(sbSuggestion);
  assert.equal(sbSuggestion.requiresConfirmation, true);
  assert.match(sbSuggestion.confirmationNote ?? "", /No private tables or owner columns/);

  // Verify no demo ownership assumptions leak into serialized output or init plan
  const serialized = JSON.stringify(report);
  assert.doesNotMatch(serialized, /\binvoices\b|\buser_id\b/i);

  const plan = planInit({ targetDir: tmp });
  assert.equal(plan.detection.workspaceKind, "single-root");
  assert.doesNotMatch(formatInitPlan(plan, false), /\binvoices\b|\buser_id\b/i);
});

test("detects FastAPI + PostgreSQL stack from pyproject.toml, Alembic, and PostgreSQL migrations", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-fastapi-pg-"));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  writeTree(tmp, {
    "pyproject.toml": [
      "[project]",
      'name = "billing-api"',
      "dependencies = [",
      '  "fastapi>=0.115.0",',
      '  "psycopg[binary]>=3.2.0",',
      '  "uvicorn>=0.30.0",',
      "]",
    ].join("\n"),
    "alembic.ini": "[alembic]\nscript_location = alembic\nsqlalchemy.url = postgresql://user:SUPER_SECRET_PASS@localhost/db\n",
    "migrations/001_schema.sql":
      "CREATE TABLE accounts (id UUID PRIMARY KEY, created_at TIMESTAMPTZ NOT NULL);\n",
    "docker-compose.yml": [
      "services:",
      "  db:",
      "    image: postgres:16-alpine",
      "    environment:",
      "      POSTGRES_PASSWORD: must_never_appear_in_detection",
    ].join("\n"),
  });

  const report = detectWorkspace({ targetDir: tmp });
  assert.equal(report.workspaceKind, "single-root");

  assert.equal(getCap(report, ".", "python").confidence, "high");
  assert.equal(getCap(report, ".", "fastapi").confidence, "high");
  assert.equal(getCap(report, ".", "postgresql").confidence, "high");
  assert.equal(getCap(report, ".", "docker").confidence, "high");
  assert.equal(report.ambiguities.length, 0);

  const sugIds = report.suggestions.map((s) => s.id);
  assert.ok(sugIds.includes("fastapi-deps-and-staging-auth"));
  assert.ok(sugIds.includes("postgresql-rls-and-migration-review"));
  assert.ok(sugIds.includes("container-config-checks"));

  const fastapiSug = report.suggestions.find((s) => s.id === "fastapi-deps-and-staging-auth");
  assert.equal(fastapiSug?.requiresConfirmation, true);

  // Confirm DB password / env values from alembic.ini or compose are never captured
  const json = JSON.stringify(report);
  assert.doesNotMatch(json, /SUPER_SECRET_PASS/);
  assert.doesNotMatch(json, /must_never_appear_in_detection/);
});

test("detects Go module with checksum and optional PostgreSQL driver", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-go-"));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  writeTree(tmp, {
    "go.mod": [
      "module example.com/gateway",
      "",
      "go 1.23",
      "",
      "require (",
      "  github.com/jackc/pgx/v5 v5.7.1",
      ")",
    ].join("\n"),
    "go.sum": "github.com/jackc/pgx/v5 v5.7.1 h1:abc=\n",
  });

  const report = detectWorkspace({ targetDir: tmp });
  assert.equal(report.workspaceKind, "single-root");

  const goCap = getCap(report, ".", "go");
  assert.equal(goCap.status, "detected");
  assert.equal(goCap.confidence, "high");
  assert.ok(goCap.evidence.some((e) => e.path === "go.mod"));
  assert.ok(goCap.evidence.some((e) => e.path === "go.sum"));

  const pgCap = getCap(report, ".", "postgresql");
  assert.equal(pgCap.status, "detected");
  assert.equal(pgCap.confidence, "medium");

  assert.ok(report.suggestions.some((s) => s.id === "go-deps-and-staging-checks"));
});

test("detects infrastructure-only repository (Docker, Kubernetes, Helm, Terraform, CI) and isolates Helm templates", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-infra-"));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  writeTree(tmp, {
    "Dockerfile": "FROM node:22-alpine\nWORKDIR /app\n",
    "terraform/main.tf": 'terraform {\n  required_version = ">= 1.9"\n}\nresource "null_resource" "ok" {}\n',
    "terraform/.terraform.lock.hcl": "# lockfile\n",
    "k8s/deployment.yaml": [
      "apiVersion: apps/v1",
      "kind: Deployment",
      "metadata:",
      "  name: web",
    ].join("\n"),
    "k8s/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - deployment.yaml\n",
    "charts/app/Chart.yaml": "apiVersion: v2\nname: app\nversion: 0.1.0\n",
    "charts/app/templates/deployment.yaml":
      "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n",
    ".github/workflows/ci.yml": "name: CI\non: [push]\n",
  });

  const report = detectWorkspace({ targetDir: tmp });
  assert.equal(report.workspaceKind, "multi-root");
  assert.equal(report.ambiguities.length, 0);

  assert.equal(getCap(report, ".", "docker").confidence, "high");
  assert.equal(getCap(report, ".", "github-actions").confidence, "high");
  assert.equal(getCap(report, "terraform", "terraform").confidence, "high");
  assert.equal(getCap(report, "k8s", "kubernetes").confidence, "high");
  assert.equal(getCap(report, "charts/app", "helm").confidence, "high");

  // Helm templates directory must NOT be classified as a separate Kubernetes root or ambiguity
  assert.equal(
    report.roots.some((r) => r.root === "charts/app/templates"),
    false,
  );

  const sugIds = report.suggestions.map((s) => `${s.root}:${s.id}`);
  assert.ok(sugIds.includes(".:native-secrets"));
  assert.ok(sugIds.includes(".:container-config-checks"));
  assert.ok(sugIds.includes(".:ci-github-actions"));
  assert.ok(sugIds.includes("terraform:terraform-iac-checks"));
  assert.ok(sugIds.includes("k8s:kubernetes-workload-checks"));
  assert.ok(sugIds.includes("charts/app:helm-rendered-manifest-checks"));
});

test("detects mixed multi-root workspace independently per root", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-mixed-"));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  writeTree(tmp, {
    ".github/workflows/pr.yml": "name: PR\non: [pull_request]\n",
    "apps/web/package.json": JSON.stringify({
      name: "web",
      dependencies: { next: "15.0.0", "@supabase/ssr": "^0.5.0" },
    }),
    "apps/web/supabase/config.toml": "[api]\nport = 54321\n",
    "services/api/requirements.txt": "fastapi==0.115.0\nasyncpg==0.30.0\n",
    "services/api/migrations/001_init.sql": "CREATE TABLE events (id UUID PRIMARY KEY);\n",
    "services/worker/go.mod": "module example.com/worker\n\ngo 1.23\n",
    "infra/network/main.tf": 'provider "aws" {}\n',
  });

  const report = detectWorkspace({ targetDir: tmp });
  assert.equal(report.workspaceKind, "multi-root");
  assert.deepEqual(
    report.roots.map((r) => r.root),
    [".", "apps/web", "infra/network", "services/api", "services/worker"],
  );

  assert.deepEqual(
    getRoot(report, ".").capabilities.map((c) => c.id),
    ["github-actions"],
  );
  assert.deepEqual(
    getRoot(report, "apps/web").capabilities.map((c) => c.id),
    ["nextjs", "node", "supabase"],
  );
  assert.deepEqual(
    getRoot(report, "services/api").capabilities.map((c) => c.id),
    ["fastapi", "postgresql", "python"],
  );
  assert.deepEqual(
    getRoot(report, "services/worker").capabilities.map((c) => c.id),
    ["go"],
  );
  assert.deepEqual(
    getRoot(report, "infra/network").capabilities.map((c) => c.id),
    ["terraform"],
  );
  assert.equal(report.ambiguities.length, 0);
});

test("unrecognized repository offers native secret checks without framework assumptions", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-empty-"));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  writeTree(tmp, {
    "README.md": "# Plain repo\n",
    "notes.txt": "hello\n",
  });

  const report = detectWorkspace({ targetDir: tmp });
  assert.equal(report.workspaceKind, "unrecognized");
  assert.equal(report.roots.length, 1);
  assert.equal(report.roots[0]?.root, ".");
  assert.deepEqual(report.roots[0]?.capabilities, []);
  assert.deepEqual(
    report.suggestions.map((s) => s.id),
    ["native-secrets"],
  );
});

test("reports ambiguities without implicitly enabling capabilities or assuming ownership", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-ambiguous-"));
  t.after(() => rmSync(tmp, { recursive: true, force: true }));

  writeTree(tmp, {
    // 1. Multiple CI providers on root
    ".github/workflows/ci.yml": "name: CI\n",
    ".gitlab-ci.yml": "stages: [test]\n",
    // 2. Generic SQL migrations without PostgreSQL markers/drivers
    "db-service/migrations/001_create.sql": "CREATE TABLE records (id INTEGER PRIMARY KEY, title TEXT);\n",
    // 3. Supabase JS client without local supabase/ directory
    "client-only/package.json": JSON.stringify({
      name: "client-only",
      dependencies: { "@supabase/supabase-js": "^2.45.0" },
    }),
    // 4. Empty supabase/ directory
    "empty-sb/supabase/.gitkeep": "",
    // 5. Next.js config without next dependency
    "orphan-next/package.json": JSON.stringify({ name: "orphan", dependencies: {} }),
    "orphan-next/next.config.mjs": "export default {};\n",
    // 6. Compose-named file without services:
    "odd-compose/compose.yml": "version: '3'\nmetadata:\n  name: not-compose\n",
    // 7. Helm-templated YAML outside a Chart.yaml directory
    "orphan-k8s/deployment.yaml":
      "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Values.name }}\n",
    // 8. Malformed package.json
    "broken-node/package.json": "{ invalid json",
  });

  const report = detectWorkspace({ targetDir: tmp });

  const ambCodes = new Set(report.ambiguities.map((a) => `${a.root}:${a.code}`));
  assert.ok(ambCodes.has(".:multiple-ci-providers"));
  assert.ok(ambCodes.has("db-service:ambiguous-sql-dialect"));
  assert.ok(ambCodes.has("client-only:supabase-client-without-local-project"));
  assert.ok(ambCodes.has("empty-sb:incomplete-supabase-directory"));
  assert.ok(ambCodes.has("orphan-next:incomplete-manifest"));
  assert.ok(ambCodes.has("odd-compose:ambiguous-compose-file"));
  assert.ok(ambCodes.has("orphan-k8s:ambiguous-kubernetes-manifest"));
  assert.ok(ambCodes.has("broken-node:malformed-manifest"));

  // Ambiguous capabilities must be status="ambiguous" and MUST NOT emit active suggestions
  assert.equal(getCap(report, "db-service", "postgresql").status, "ambiguous");
  assert.equal(getRoot(report, "db-service").suggestions.length, 0);

  assert.equal(getCap(report, "client-only", "supabase").status, "ambiguous");
  assert.equal(
    getRoot(report, "client-only").suggestions.some((s) => s.id === "supabase-rls-and-pgtap"),
    false,
  );

  assert.equal(getCap(report, "empty-sb", "supabase").status, "ambiguous");
  assert.equal(getRoot(report, "empty-sb").suggestions.length, 0);

  assert.equal(getCap(report, "orphan-next", "nextjs").status, "ambiguous");
  assert.equal(
    getRoot(report, "orphan-next").suggestions.some((s) => s.id === "nextjs-public-vars-and-deps"),
    false,
  );

  assert.equal(getCap(report, "odd-compose", "docker").status, "ambiguous");
  assert.equal(getRoot(report, "odd-compose").suggestions.length, 0);

  assert.equal(getCap(report, "orphan-k8s", "kubernetes").status, "ambiguous");
  assert.equal(getRoot(report, "orphan-k8s").suggestions.length, 0);

  assert.equal(getCap(report, "broken-node", "node").status, "ambiguous");
  assert.equal(getRoot(report, "broken-node").suggestions.length, 0);

  // Multiple CI providers mark both CI suggestions as requiring confirmation
  const rootGh = getRoot(report, ".").suggestions.find((s) => s.id === "ci-github-actions");
  const rootGl = getRoot(report, ".").suggestions.find((s) => s.id === "ci-gitlab-ci");
  assert.equal(rootGh?.requiresConfirmation, true);
  assert.equal(rootGl?.requiresConfirmation, true);

  // Client-only Supabase at root must not implicitly switch init to supabase stack
  const clientPlan = planInit({ targetDir: join(tmp, "client-only") });
  const cfgChange = clientPlan.changes.find((c) => c.relativePath === "luregate.config.json");
  assert.ok(cfgChange);
  const cfg = JSON.parse(cfgChange.content) as LuregateConfig;
  assert.equal(cfg.migrationsDir, undefined);
  assert.equal(cfg.privateTables, undefined);
});

test("explicit per-root overrides enable, disable, ignore roots, resolve ambiguities, and reject invalid specs", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-overrides-"));
  const outside = mkdtempSync(join(tmpdir(), "luregate-detect-outside-"));
  t.after(() => {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });

  writeTree(tmp, {
    ".github/workflows/ci.yml": "name: CI\n",
    ".gitlab-ci.yml": "stages: [test]\n",
    "supabase/config.toml": "[api]\nport = 54321\n",
    "db-service/migrations/001_init.sql": "CREATE TABLE entries (id INT PRIMARY KEY);\n",
    "legacy/package.json": JSON.stringify({ name: "legacy", dependencies: { next: "14.0.0" } }),
    "legacy/sub/go.mod": "module example.com/legacy-sub\n\ngo 1.22\n",
  });

  const report = detectWorkspace({
    targetDir: tmp,
    overrides: [
      { root: ".", disable: ["gitlab-ci", "supabase"], reason: "Keep GitHub Actions only" },
      { root: "db-service", enable: ["postgresql"], reason: "Confirmed PostgreSQL" },
      { root: "legacy", ignore: true, reason: "Archived code" },
    ],
  });

  // Disabling gitlab-ci resolves multiple-ci-providers ambiguity on "."
  assert.equal(
    report.ambiguities.some((a) => a.code === "multiple-ci-providers"),
    false,
  );
  assert.equal(getCap(report, ".", "gitlab-ci").status, "disabled-override");
  assert.equal(getCap(report, ".", "supabase").status, "disabled-override");
  assert.equal(
    getRoot(report, ".").suggestions.some((s) => s.id === "ci-gitlab-ci"),
    false,
  );
  assert.equal(
    getRoot(report, ".").suggestions.some((s) => s.id === "supabase-rls-and-pgtap"),
    false,
  );

  // Enabling postgresql resolves ambiguous-sql-dialect on db-service
  assert.equal(
    report.ambiguities.some((a) => a.root === "db-service"),
    false,
  );
  const pgCap = getCap(report, "db-service", "postgresql");
  assert.equal(pgCap.status, "enabled-override");
  assert.equal(pgCap.confidence, "high");
  assert.equal(pgCap.overridden, true);
  assert.ok(
    getRoot(report, "db-service").suggestions.some(
      (s) => s.id === "postgresql-rls-and-migration-review",
    ),
  );

  // Ignoring legacy suppresses legacy and its subtree
  const legacyRoot = getRoot(report, "legacy");
  assert.equal(legacyRoot.ignored, true);
  assert.deepEqual(legacyRoot.capabilities, []);
  assert.deepEqual(legacyRoot.suggestions, []);
  assert.equal(
    report.roots.some((r) => r.root === "legacy/sub"),
    false,
  );

  // Disabling supabase on "." prevents implicit supabase stack selection in planInit
  const plan = planInit({
    targetDir: tmp,
    overrides: [{ root: ".", disable: ["supabase"] }],
  });
  const cfg = JSON.parse(
    plan.changes.find((c) => c.relativePath === "luregate.config.json")!.content,
  ) as LuregateConfig;
  assert.equal(cfg.migrationsDir, undefined);
  assert.equal(cfg.privateTables, undefined);

  // CLI override spec parsing
  assert.deepEqual(parseRootOverrideSpec("apps/web:enable:nextjs,supabase"), {
    root: "apps/web",
    enable: ["nextjs", "supabase"],
  });
  assert.deepEqual(parseRootOverrideSpec(".:disable:gitlab-ci"), {
    root: ".",
    disable: ["gitlab-ci"],
  });
  assert.deepEqual(parseRootOverrideSpec("./legacy/:ignore"), {
    root: "legacy",
    ignore: true,
  });

  // Invalid overrides must be rejected cleanly
  assert.throws(
    () => parseRootOverrideSpec(".:enable:unknown-cap"),
    /Unknown capability/,
  );
  assert.throws(
    () => parseRootOverrideSpec(".:ignore:go"),
    /does not accept capabilities/,
  );
  assert.throws(
    () =>
      detectWorkspace({
        targetDir: tmp,
        overrides: [{ root: ".", enable: ["go"], disable: ["go"] }],
      }),
    /cannot be both enabled and disabled/,
  );
  assert.throws(
    () =>
      detectWorkspace({
        targetDir: tmp,
        overrides: [{ root: "legacy", ignore: true, enable: ["go"] }],
      }),
    /cannot combine "ignore: true"/,
  );
  assert.throws(
    () =>
      detectWorkspace({
        targetDir: tmp,
        overrides: [{ root: "../outside", enable: ["go"] }],
      }),
    /escapes the workspace/,
  );
  assert.throws(
    () =>
      detectWorkspace({
        targetDir: tmp,
        overrides: [{ root: outside, enable: ["go"] }],
      }),
    /escapes the workspace/,
  );
  assert.throws(
    () =>
      detectWorkspace({
        targetDir: tmp,
        overrides: [{ root: "does-not-exist", enable: ["go"] }],
      }),
    /does not exist inside the workspace/,
  );
});

test("enforces exclusions (deps, generated dirs), never reads secrets, never escapes workspace, and respects bounds", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-safety-"));
  const outside = mkdtempSync(join(tmpdir(), "luregate-detect-external-"));
  const lockedFiles: string[] = [];
  t.after(() => {
    for (const f of lockedFiles) {
      try {
        chmodSync(f, 0o600);
      } catch {
        // ignore cleanup error
      }
    }
    rmSync(tmp, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });

  writeTree(outside, {
    "package.json": JSON.stringify({ name: "external-next", dependencies: { next: "15.0.0" } }),
    "main.tf": 'resource "null_resource" "ext" {}\n',
  });

  writeTree(tmp, {
    // Valid app at root
    "go.mod": "module example.com/safe\n\ngo 1.23\n",
    // Dependencies & generated trees (must be ignored)
    "node_modules/next/package.json": JSON.stringify({ name: "next", dependencies: { next: "15.0.0" } }),
    ".next/package.json": JSON.stringify({ name: "next-build", dependencies: { next: "15.0.0" } }),
    "dist/package.json": JSON.stringify({ name: "dist-pkg" }),
    "vendor/github.com/mod/go.mod": "module vendor/mod\n\ngo 1.23\n",
    ".venv/pyproject.toml": '[project]\ndependencies = ["fastapi"]\n',
    "__pycache__/requirements.txt": "fastapi\n",
    ".terraform/modules/net/main.tf": 'resource "null_resource" "cached" {}\n',
    "target/Dockerfile": "FROM scratch\n",
    // Sensitive files (must NEVER be read)
    ".env": "DATABASE_URL=postgres://admin:SENTINEL_ENV_SECRET@db/prod\n",
    ".env.local": "STRIPE_KEY=sk_live_SENTINEL_LOCAL_SECRET\n",
    "secrets.yaml": "apiVersion: v1\nkind: Secret\ndata:\n  key: SENTINEL_K8S_SECRET\n",
    "terraform.tfvars": 'db_password = "SENTINEL_TFVARS_SECRET"\n',
    "terraform.tfstate": '{"secret": "SENTINEL_TFSTATE_SECRET"}\n',
    "private.pem": "-----BEGIN PRIVATE KEY-----\nSENTINEL_PEM_SECRET\n",
    "mcp.json": '{"token":"SENTINEL_MCP_SECRET"}\n',
    // Python setup.py must never be executed
    "py-tool/setup.py": "import sys; sys.exit(99)\n",
  });

  // Make sensitive files unreadable (when running as non-root) to prove detection never calls open() on them
  const isNonRoot = typeof process.getuid === "function" && process.getuid() !== 0;
  if (isNonRoot) {
    for (const rel of [".env", "secrets.yaml", "terraform.tfvars"]) {
      const abs = join(tmp, rel);
      chmodSync(abs, 0o000);
      lockedFiles.push(abs);
    }
  }

  // An alias must not make an excluded credential file look like a manifest.
  symlinkSync(join(tmp, "mcp.json"), join(tmp, "package.json"));
  // Symlinks escaping workspace + internal symlink cycle
  symlinkSync(outside, join(tmp, "external-dir-link"));
  symlinkSync(join(outside, "main.tf"), join(tmp, "external-file.tf"));
  mkdirSync(join(tmp, "loop-dir"), { recursive: true });
  symlinkSync(tmp, join(tmp, "loop-dir", "back-to-root"));

  const report = detectWorkspace({ targetDir: tmp });

  // Only "." (go) and "py-tool" (python via setup.py existence) should be detected
  assert.deepEqual(
    report.roots.map((r) => r.root),
    [".", "py-tool"],
  );
  assert.deepEqual(
    getRoot(report, ".").capabilities.map((c) => c.id),
    ["go"],
  );
  assert.deepEqual(
    getRoot(report, "py-tool").capabilities.map((c) => c.id),
    ["python"],
  );
  assert.equal(getCap(report, "py-tool", "python").confidence, "medium");

  assert.ok(report.stats.skippedIgnoredDirs >= 8);
  assert.ok(report.stats.skippedSensitiveFiles >= 7);
  assert.ok(report.stats.skippedOutsideWorkspace >= 2);

  const json = JSON.stringify(report);
  for (const sentinel of [
    "SENTINEL_ENV_SECRET",
    "SENTINEL_LOCAL_SECRET",
    "SENTINEL_K8S_SECRET",
    "SENTINEL_TFVARS_SECRET",
    "SENTINEL_TFSTATE_SECRET",
    "SENTINEL_PEM_SECRET",
    "SENTINEL_MCP_SECRET",
  ]) {
    assert.equal(json.includes(sentinel), false, `Output must never contain ${sentinel}`);
  }

  // Test strict bounds enforcement (maxDepth, maxReadBytesPerFile)
  writeTree(tmp, {
    "a/b/c/deep/go.mod": "module example.com/deep\n\ngo 1.23\n",
    "huge/package.json": JSON.stringify({
      name: "huge",
      description: "x".repeat(2048),
      dependencies: { next: "15.0.0" },
    }),
  });

  const bounded = detectWorkspace({
    targetDir: tmp,
    limits: {
      maxDepth: 2,
      maxReadBytesPerFile: 128,
    },
  });
  assert.equal(bounded.stats.truncated, true);
  assert.ok(bounded.stats.truncationReasons.includes("max-depth"));
  assert.ok(bounded.stats.truncationReasons.includes("max-file-bytes"));
  assert.equal(
    bounded.roots.some((r) => r.root === "a/b/c/deep"),
    false,
  );
  assert.ok(
    bounded.ambiguities.some(
      (a) => a.root === "huge" && a.code === "truncated-manifest",
    ),
  );
});

test("detection output is deterministic across runs, different temp paths, and insertion order", (t) => {
  const tmpA = mkdtempSync(join(tmpdir(), "luregate-detect-det-a-"));
  const tmpB = mkdtempSync(join(tmpdir(), "luregate-detect-det-b-"));
  t.after(() => {
    rmSync(tmpA, { recursive: true, force: true });
    rmSync(tmpB, { recursive: true, force: true });
  });

  const entries: Array<[string, string]> = [
    [".github/workflows/ci.yml", "name: CI\n"],
    ["apps/web/package.json", JSON.stringify({ name: "web", dependencies: { next: "15.0.0" } })],
    ["apps/web/package-lock.json", "{}\n"],
    ["services/api/pyproject.toml", '[project]\ndependencies = ["fastapi", "psycopg"]\n'],
    ["services/worker/go.mod", "module example.com/w\n\ngo 1.23\n"],
    ["infra/main.tf", 'provider "aws" {}\n'],
    ["db/migrations/001.sql", "CREATE TABLE x (id INT);\n"],
  ];

  // Create files in forward order in tmpA and reverse order in tmpB
  writeTree(tmpA, Object.fromEntries(entries));
  writeTree(tmpB, Object.fromEntries([...entries].reverse()));

  const reportA1 = detectWorkspace({ targetDir: tmpA });
  const reportA2 = detectWorkspace({ targetDir: tmpA });
  const reportB = detectWorkspace({ targetDir: tmpB });

  assert.equal(JSON.stringify(reportA1), JSON.stringify(reportA2));
  assert.equal(JSON.stringify(reportA1), JSON.stringify(reportB));
  assert.equal(formatDetectionReport(reportA1), formatDetectionReport(reportB));

  // Verify formatInitJson + idempotency with applyInitPlan
  const initPlan1 = planInit({ targetDir: tmpA });
  const jsonDry1 = formatInitJson(initPlan1, false);
  const jsonDry2 = formatInitJson(planInit({ targetDir: tmpA }), false);
  assert.equal(JSON.stringify(jsonDry1), JSON.stringify(jsonDry2));
  assert.equal(jsonDry1.mode, "dry-run");
  assert.ok(jsonDry1.plan.pendingChanges > 0);
  assert.equal(existsSync(join(tmpA, "luregate.config.json")), false);

  applyInitPlan(initPlan1);
  assert.equal(existsSync(join(tmpA, "luregate.config.json")), true);
  assert.equal(
    readFileSync(join(tmpA, ".github/workflows/ci.yml"), "utf8"),
    "name: CI\n",
  );

  const initPlan2 = planInit({ targetDir: tmpA });
  const jsonAfter = formatInitJson(initPlan2, false);
  assert.equal(jsonAfter.plan.pendingChanges, 0);
  assert.ok(jsonAfter.plan.changes.every((c) => c.action === "unchanged"));
});

test("detects secondary manifest formats (requirements dir, Pipfile, Prisma, Bitbucket, tf.json) and rejects symlink override escape", (t) => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-detect-variants-"));
  const outside = mkdtempSync(join(tmpdir(), "luregate-detect-sym-out-"));
  t.after(() => {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  });

  writeTree(tmp, {
    "bitbucket-pipelines.yml": "pipelines:\n  default:\n    - step:\n        script: [echo ok]\n",
    "py-reqdir/requirements/prod.txt": "fastapi>=0.115\npsycopg2-binary>=2.9\n",
    "py-pipfile/Pipfile": '[packages]\nfastapi = "*"\n',
    "prisma-app/prisma/schema.prisma": 'datasource db {\n  provider = "postgresql"\n}\n',
    "tf-json/main.tf.json": JSON.stringify({ terraform: { required_version: ">= 1.9" } }),
  });

  symlinkSync(outside, join(tmp, "escape-link"));

  const report = detectWorkspace({ targetDir: tmp });
  assert.equal(getCap(report, ".", "bitbucket-pipelines").confidence, "high");
  assert.equal(getCap(report, "py-reqdir", "fastapi").confidence, "high");
  assert.equal(getCap(report, "py-reqdir", "postgresql").confidence, "medium");
  assert.equal(getCap(report, "py-pipfile", "fastapi").confidence, "high");
  assert.equal(getCap(report, "prisma-app", "postgresql").confidence, "high");
  assert.equal(getCap(report, "tf-json", "terraform").confidence, "high");

  assert.throws(
    () =>
      detectWorkspace({
        targetDir: tmp,
        overrides: [{ root: "escape-link", enable: ["go"] }],
      }),
    /escapes the workspace/,
  );

  const dirBounded = detectWorkspace({
    targetDir: tmp,
    limits: { maxDirectories: 2 },
  });
  assert.equal(dirBounded.stats.truncated, true);
  assert.ok(dirBounded.stats.truncationReasons.includes("max-directories"));

  const fileBounded = detectWorkspace({
    targetDir: tmp,
    limits: { maxFiles: 2 },
  });
  assert.equal(fileBounded.stats.truncated, true);
  assert.ok(fileBounded.stats.truncationReasons.includes("max-files"));

  const byteBounded = detectWorkspace({
    targetDir: tmp,
    limits: { maxTotalReadBytes: 16 },
  });
  assert.equal(byteBounded.stats.truncated, true);
  assert.ok(byteBounded.stats.truncationReasons.includes("max-total-bytes"));
  assert.ok(byteBounded.stats.bytesRead <= 16);
});
