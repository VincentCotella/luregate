import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, extname, join, posix, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const FIXTURES_DIR = dirname(fileURLToPath(import.meta.url));
const EXPECTATIONS_PATH = join(FIXTURES_DIR, "expectations.json");

const EXPECTED_FIXTURE_IDS = [
  "fastapi-postgres",
  "go-service",
  "infra-only",
  "mixed-workspace",
  "nextjs-supabase",
];

const FORBIDDEN_DIRS = new Set([
  "node_modules",
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".venv",
  "venv",
  "__pycache__",
  "target",
  ".terraform",
  "coverage",
]);

const SECRET_PATTERNS = [
  { id: "supabase-secret", regex: /\bsb_secret_[A-Za-z0-9_-]{12,}\b/ },
  { id: "stripe-secret", regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { id: "openai-key", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/ },
  { id: "anthropic-key", regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { id: "aws-access-key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "github-pat", regex: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/ },
  { id: "private-key", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  {
    id: "db-uri-password",
    regex: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^:\s"']+:[^@\s"'${}]{6,}@[^\s"']+/,
  },
];

const DANGEROUS_CLIENT_VAR_KEYWORDS = [
  "SERVICE_ROLE",
  "SECRET",
  "PRIVATE_KEY",
  "DATABASE_URL",
  "DB_PASSWORD",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "STRIPE_SECRET",
];

const ALLOWED_URL_HOSTS = new Set([
  "127.0.0.1",
  "localhost",
  "example.com",
  "example.invalid",
  "example.org",
]);

function loadExpectations() {
  return JSON.parse(readFileSync(EXPECTATIONS_PATH, "utf8"));
}

function isSafeRelativePosixPath(value) {
  if (typeof value !== "string" || value.length === 0) return false;
  if (value.startsWith("/") || value.includes("\\")) return false;
  const normalized = posix.normalize(value);
  if (normalized === ".." || normalized.startsWith("../")) return false;
  return normalized === value;
}

function isPlaceholderValue(raw) {
  const value = raw.trim().replace(/^["']|["']$/g, "").toLowerCase();
  return (
    value === "" ||
    value.includes("your_") ||
    value.includes("placeholder") ||
    value.includes("changeme") ||
    value.includes("replace_me") ||
    value.includes("<password>") ||
    value.includes("example")
  );
}

function walkFiles(baseDir, currentDir = baseDir, results = []) {
  for (const entry of readdirSync(currentDir, { withFileTypes: true })) {
    const absPath = join(currentDir, entry.name);
    const relPosix = relative(baseDir, absPath).split("\\").join("/");
    if (entry.isDirectory()) {
      results.push({ type: "dir", relPath: relPosix, absPath, name: entry.name });
      walkFiles(baseDir, absPath, results);
    } else if (entry.isFile()) {
      results.push({ type: "file", relPath: relPosix, absPath, name: entry.name });
    }
  }
  return results;
}

function listFilesOwnedByRoot(fixtureDir, root, allRoots) {
  const entries = walkFiles(fixtureDir).filter((entry) => entry.type === "file");
  const nestedSubroots = allRoots.filter((candidate) => {
    if (candidate === root || candidate === ".") return false;
    if (root === ".") return true;
    return candidate.startsWith(`${root}/`);
  });

  return entries.filter((entry) => {
    const inRoot = root === "." ? true : entry.relPath.startsWith(`${root}/`);
    if (!inRoot) return false;
    return !nestedSubroots.some((sub) => entry.relPath.startsWith(`${sub}/`));
  });
}

function assertEvidenceMarker(capabilityId, evidencePath, absPath) {
  assert.ok(existsSync(absPath), `Expected evidence file to exist: ${evidencePath}`);
  const st = statSync(absPath);
  assert.ok(st.isFile(), `Expected evidence path to be a file: ${evidencePath}`);
  const content = readFileSync(absPath, "utf8");
  assert.ok(content.trim().length > 0, `Expected non-empty evidence file: ${evidencePath}`);

  const base = basename(evidencePath);

  switch (capabilityId) {
    case "node": {
      if (base === "package.json") {
        const pkg = JSON.parse(content);
        assert.equal(typeof pkg.name, "string");
        assert.ok(pkg.dependencies && typeof pkg.dependencies === "object");
      } else if (base === "package-lock.json") {
        const lock = JSON.parse(content);
        assert.equal(lock.lockfileVersion, 3);
        assert.ok(lock.packages && typeof lock.packages === "object");
      } else {
        assert.fail(`Unexpected node evidence file: ${evidencePath}`);
      }
      break;
    }
    case "nextjs": {
      if (base === "package.json") {
        const pkg = JSON.parse(content);
        assert.ok(pkg.dependencies?.next || pkg.devDependencies?.next, `${evidencePath} must declare next dependency`);
      } else if (base.startsWith("next.config.")) {
        assert.match(content, /export\s+default|module\.exports/);
      } else {
        assert.fail(`Unexpected nextjs evidence file: ${evidencePath}`);
      }
      break;
    }
    case "python": {
      if (base === "pyproject.toml") {
        assert.match(content, /\[project\]/);
        assert.match(content, /dependencies\s*=/);
      } else if (base === "requirements.txt") {
        assert.match(content, /^[a-z0-9_.-]+==/m);
      } else {
        assert.fail(`Unexpected python evidence file: ${evidencePath}`);
      }
      break;
    }
    case "fastapi": {
      if (base === "pyproject.toml" || base === "requirements.txt") {
        assert.match(content, /fastapi/i);
      } else if (extname(base) === ".py") {
        assert.match(content, /from\s+fastapi\s+import\s+FastAPI/);
        assert.match(content, /FastAPI\s*\(/);
      } else {
        assert.fail(`Unexpected fastapi evidence file: ${evidencePath}`);
      }
      break;
    }
    case "go": {
      if (base === "go.mod") {
        assert.match(content, /^module\s+\S+/m);
        assert.match(content, /^go\s+1\.\d+/m);
      } else if (base === "go.sum") {
        assert.match(content, /^\S+\s+v\S+\s+h1:[A-Za-z0-9+/]+=*$/m);
      } else {
        assert.fail(`Unexpected go evidence file: ${evidencePath}`);
      }
      break;
    }
    case "docker": {
      assert.equal(base, "Dockerfile");
      assert.match(content, /^FROM\s+\S+/m);
      assert.match(content, /^(?:USER\s+\S+|FROM\s+\S*:nonroot)/m);
      break;
    }
    case "docker-compose": {
      assert.ok(base === "docker-compose.yml" || base === "compose.yaml", `Unexpected compose filename: ${base}`);
      assert.match(content, /^services:/m);
      break;
    }
    case "terraform": {
      assert.equal(extname(base), ".tf");
      assert.match(content, /\b(?:terraform|variable|resource|locals|output)\b/);
      break;
    }
    case "kubernetes": {
      assert.ok(extname(base) === ".yaml" || extname(base) === ".yml");
      assert.match(content, /^apiVersion:\s*\S+/m);
      assert.match(content, /^kind:\s*(?:Deployment|Service|NetworkPolicy|Ingress|StatefulSet|DaemonSet)\b/m);
      break;
    }
    case "helm": {
      if (base === "Chart.yaml") {
        assert.match(content, /^apiVersion:\s*v2\b/m);
        assert.match(content, /^name:\s*\S+/m);
        assert.match(content, /^version:\s*\S+/m);
        const templatesDir = join(dirname(absPath), "templates");
        assert.ok(existsSync(templatesDir) && statSync(templatesDir).isDirectory(), "Helm chart must include templates/");
      } else if (base === "values.yaml") {
        assert.match(content, /:/);
      } else {
        assert.fail(`Unexpected helm evidence file: ${evidencePath}`);
      }
      break;
    }
    case "supabase": {
      if (base === "config.toml") {
        assert.match(content, /^project_id\s*=\s*"[^"]+"/m);
      } else if (extname(base) === ".sql") {
        assert.match(content, /CREATE\s+TABLE/i);
        assert.match(content, /ENABLE\s+ROW\s+LEVEL\s+SECURITY/i);
      } else {
        assert.fail(`Unexpected supabase evidence file: ${evidencePath}`);
      }
      break;
    }
    case "postgres-migrations": {
      assert.equal(extname(base), ".sql");
      assert.match(content, /CREATE\s+TABLE/i);
      break;
    }
    case "github-actions": {
      assert.ok(evidencePath.includes(".github/workflows/"));
      assert.match(content, /^on:/m);
      assert.match(content, /^jobs:/m);
      break;
    }
    case "gitlab-ci": {
      assert.equal(base, ".gitlab-ci.yml");
      assert.match(content, /^stages:/m);
      assert.match(content, /^\s*script:/m);
      break;
    }
    case "bitbucket-pipelines": {
      assert.equal(base, "bitbucket-pipelines.yml");
      assert.match(content, /^pipelines:/m);
      assert.match(content, /^\s*script:/m);
      break;
    }
    default:
      assert.fail(`Unhandled capability validator for "${capabilityId}"`);
  }
}

function hasCapabilityMarkerInFiles(capabilityId, files) {
  return files.some(({ relPath, absPath, name }) => {
    switch (capabilityId) {
      case "node":
        return name === "package.json" || name === "package-lock.json";
      case "nextjs":
        if (name.startsWith("next.config.")) return true;
        if (name === "package.json") {
          const pkg = JSON.parse(readFileSync(absPath, "utf8"));
          return Boolean(pkg.dependencies?.next || pkg.devDependencies?.next);
        }
        return false;
      case "python":
        return name === "pyproject.toml" || name === "requirements.txt";
      case "fastapi":
        if (name === "pyproject.toml" || name === "requirements.txt" || extname(name) === ".py") {
          return /\bfastapi\b/i.test(readFileSync(absPath, "utf8"));
        }
        return false;
      case "go":
        return name === "go.mod" || name === "go.sum";
      case "docker":
        return name === "Dockerfile";
      case "docker-compose":
        return name === "docker-compose.yml" || name === "docker-compose.yaml" || name === "compose.yml" || name === "compose.yaml";
      case "terraform":
        return extname(name) === ".tf";
      case "helm":
        return name === "Chart.yaml";
      case "kubernetes":
        if (extname(name) !== ".yaml" && extname(name) !== ".yml") return false;
        if (relPath.includes("/templates/")) return false;
        const text = readFileSync(absPath, "utf8");
        return /^apiVersion:\s*\S+/m.test(text) && /^kind:\s*(?:Deployment|Service|NetworkPolicy|Ingress)\b/m.test(text);
      case "supabase":
        return relPath === "supabase/config.toml" || relPath.endsWith("/supabase/config.toml");
      case "postgres-migrations":
        return extname(name) === ".sql";
      case "github-actions":
        return /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(relPath);
      case "gitlab-ci":
        return name === ".gitlab-ci.yml";
      case "bitbucket-pipelines":
        return name === "bitbucket-pipelines.yml";
      default:
        return false;
    }
  });
}

test("expectations manifest is structurally valid and matches the five fixture directories 1:1", () => {
  const manifest = loadExpectations();
  assert.equal(manifest.schemaVersion, "1.0.0");
  assert.equal(manifest.pathBase, "fixture-root");
  assert.ok(manifest.capabilityVocabulary && typeof manifest.capabilityVocabulary === "object");

  const vocab = new Set(Object.keys(manifest.capabilityVocabulary));
  assert.ok(vocab.size >= 15);

  const diskDirs = readdirSync(FIXTURES_DIR, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort();
  assert.deepEqual(diskDirs, EXPECTED_FIXTURE_IDS);

  const manifestIds = manifest.fixtures.map((f) => f.id).sort();
  assert.deepEqual(manifestIds, EXPECTED_FIXTURE_IDS);

  for (const fixture of manifest.fixtures) {
    assert.ok(isSafeRelativePosixPath(fixture.path), `Unsafe fixture path: ${fixture.path}`);
    assert.equal(fixture.path, fixture.id);
    assert.ok(Array.isArray(fixture.roots) && fixture.roots.length > 0);
    assert.ok(Array.isArray(fixture.importantAbsences?.capabilities));
    assert.ok(Array.isArray(fixture.importantAbsences?.paths));
    assert.ok(Array.isArray(fixture.importantAbsences?.assumptions) && fixture.importantAbsences.assumptions.length > 0);

    const seenRoots = new Set();
    const presentAcrossFixture = new Set();

    for (const rootSpec of fixture.roots) {
      assert.ok(isSafeRelativePosixPath(rootSpec.root), `Unsafe root path: ${rootSpec.root}`);
      assert.ok(!seenRoots.has(rootSpec.root), `Duplicate root "${rootSpec.root}" in ${fixture.id}`);
      seenRoots.add(rootSpec.root);

      const presentInRoot = new Set();
      for (const cap of rootSpec.capabilities) {
        assert.ok(vocab.has(cap.id), `Unknown capability "${cap.id}" in ${fixture.id}`);
        assert.ok(!presentInRoot.has(cap.id), `Duplicate capability "${cap.id}" in ${fixture.id}:${rootSpec.root}`);
        presentInRoot.add(cap.id);
        presentAcrossFixture.add(cap.id);

        assert.ok(Array.isArray(cap.evidencePaths) && cap.evidencePaths.length > 0);
        for (const evPath of cap.evidencePaths) {
          assert.ok(isSafeRelativePosixPath(evPath), `Unsafe evidence path: ${evPath}`);
          if (rootSpec.root !== ".") {
            assert.ok(
              evPath.startsWith(`${rootSpec.root}/`),
              `Evidence path "${evPath}" must reside under root "${rootSpec.root}"`,
            );
          }
        }
      }

      for (const absentCap of rootSpec.absentCapabilities) {
        assert.ok(vocab.has(absentCap), `Unknown absent capability "${absentCap}" in ${fixture.id}`);
        assert.ok(
          !presentInRoot.has(absentCap),
          `Capability "${absentCap}" cannot be both present and absent in ${fixture.id}:${rootSpec.root}`,
        );
      }
    }

    for (const absentCap of fixture.importantAbsences.capabilities) {
      assert.ok(vocab.has(absentCap), `Unknown fixture-level absent capability "${absentCap}" in ${fixture.id}`);
      assert.ok(
        !presentAcrossFixture.has(absentCap),
        `Fixture-level absent capability "${absentCap}" is declared present in ${fixture.id}`,
      );
    }

    for (const absentPath of fixture.importantAbsences.paths) {
      assert.ok(isSafeRelativePosixPath(absentPath), `Unsafe absent path: ${absentPath}`);
    }
  }
});

test("every fixture root and evidence path exists with authentic local markers", () => {
  const manifest = loadExpectations();

  for (const fixture of manifest.fixtures) {
    const fixtureDir = resolve(FIXTURES_DIR, fixture.path);
    assert.ok(existsSync(fixtureDir) && statSync(fixtureDir).isDirectory());

    const allRootPaths = fixture.roots.map((r) => r.root);

    for (const rootSpec of fixture.roots) {
      const absRoot = resolve(fixtureDir, rootSpec.root);
      assert.ok(
        existsSync(absRoot) && statSync(absRoot).isDirectory(),
        `Expected root directory to exist: ${fixture.id}/${rootSpec.root}`,
      );

      for (const cap of rootSpec.capabilities) {
        for (const evidencePath of cap.evidencePaths) {
          const absEvidence = resolve(fixtureDir, evidencePath);
          assertEvidenceMarker(cap.id, evidencePath, absEvidence);

          if (rootSpec.root === ".") {
            for (const subRoot of allRootPaths) {
              if (subRoot !== ".") {
                assert.ok(
                  !evidencePath.startsWith(`${subRoot}/`),
                  `Root "." evidence "${evidencePath}" must not overlap sub-root "${subRoot}"`,
                );
              }
            }
          }
        }
      }
    }
  }
});

test("important absences and per-root capability isolation hold across all five fixtures", () => {
  const manifest = loadExpectations();

  for (const fixture of manifest.fixtures) {
    const fixtureDir = resolve(FIXTURES_DIR, fixture.path);
    const allFiles = walkFiles(fixtureDir).filter((entry) => entry.type === "file");
    const allRoots = fixture.roots.map((r) => r.root);

    for (const absentPath of fixture.importantAbsences.paths) {
      const absTarget = resolve(fixtureDir, absentPath);
      assert.ok(!existsSync(absTarget), `Absent path unexpectedly exists: ${fixture.id}/${absentPath}`);
    }

    for (const absentCap of fixture.importantAbsences.capabilities) {
      assert.equal(
        hasCapabilityMarkerInFiles(absentCap, allFiles),
        false,
        `Fixture "${fixture.id}" must not contain markers for absent capability "${absentCap}"`,
      );
    }

    for (const rootSpec of fixture.roots) {
      const ownedFiles = listFilesOwnedByRoot(fixtureDir, rootSpec.root, allRoots);
      assert.ok(ownedFiles.length > 0, `Root "${rootSpec.root}" in "${fixture.id}" must own at least one file`);

      for (const absentCap of rootSpec.absentCapabilities) {
        assert.equal(
          hasCapabilityMarkerInFiles(absentCap, ownedFiles),
          false,
          `Root "${fixture.id}:${rootSpec.root}" must not contain markers for absent capability "${absentCap}"`,
        );
      }
    }
  }

  const mixed = manifest.fixtures.find((f) => f.id === "mixed-workspace");
  assert.ok(mixed);
  assert.equal(mixed.kind, "multi-root");
  assert.deepEqual(
    mixed.roots.map((r) => r.root),
    [".", "apps/web", "services/api", "infra"],
  );
});

test("all fixtures obey offline hygiene: no secrets, no real hosts, no generated trees, and bounded size", () => {
  const manifest = loadExpectations();

  for (const fixture of manifest.fixtures) {
    const fixtureDir = resolve(FIXTURES_DIR, fixture.path);
    const entries = walkFiles(fixtureDir);
    const files = entries.filter((e) => e.type === "file");

    assert.ok(files.length >= 5 && files.length <= 25, `Fixture "${fixture.id}" should stay compact (found ${files.length} files)`);

    let totalBytes = 0;

    for (const entry of entries) {
      if (entry.type === "dir") {
        assert.ok(
          !FORBIDDEN_DIRS.has(entry.name),
          `Forbidden dependency/build directory in ${fixture.id}: ${entry.relPath}`,
        );
        continue;
      }

      assert.ok(
        entry.name !== ".env" && entry.name !== ".env.local",
        `Committed .env file forbidden in ${fixture.id}: ${entry.relPath}`,
      );
      assert.ok(
        entry.name !== "luregate.config.json" && entry.name !== "AGENTS.md",
        `Pre-existing Luregate config forbidden in ${fixture.id}: ${entry.relPath}`,
      );

      const size = statSync(entry.absPath).size;
      totalBytes += size;
      assert.ok(size < 16 * 1024, `Fixture file too large (${size} bytes): ${fixture.id}/${entry.relPath}`);

      const content = readFileSync(entry.absPath, "utf8");
      const lines = content.split(/\r?\n/);

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i] ?? "";
        const lineNum = i + 1;

        for (const pattern of SECRET_PATTERNS) {
          const match = pattern.regex.exec(line);
          if (match?.[0] && !isPlaceholderValue(match[0])) {
            assert.fail(
              `Potential secret (${pattern.id}) found in ${fixture.id}/${entry.relPath}:${lineNum}`,
            );
          }
        }

        const publicEnv = /\b((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]+)\b/.exec(line);
        if (publicEnv?.[1]) {
          const varName = publicEnv[1];
          const dangerous = DANGEROUS_CLIENT_VAR_KEYWORDS.some((kw) => varName.includes(kw));
          assert.equal(
            dangerous,
            false,
            `Dangerous browser-public variable "${varName}" found in ${fixture.id}/${entry.relPath}:${lineNum}`,
          );
        }

        const urlMatches = line.matchAll(/\bhttps?:\/\/([a-zA-Z0-9.-]+)/g);
        for (const urlMatch of urlMatches) {
          const host = (urlMatch[1] ?? "").toLowerCase();
          assert.ok(
            ALLOWED_URL_HOSTS.has(host),
            `Non-reserved external URL host "${host}" found in ${fixture.id}/${entry.relPath}:${lineNum}`,
          );
        }
      }
    }

    assert.ok(
      totalBytes < 64 * 1024,
      `Fixture "${fixture.id}" exceeds compact budget (${totalBytes} bytes)`,
    );
  }
});
