import {
  closeSync,
  type Dirent,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  statSync,
} from "node:fs";
import { basename, extname, join, relative, resolve, sep } from "node:path";

export const DETECTION_SCHEMA_VERSION = "0.1.0" as const;

export const ALL_CAPABILITIES = [
  "node",
  "nextjs",
  "python",
  "fastapi",
  "go",
  "supabase",
  "postgresql",
  "docker",
  "kubernetes",
  "helm",
  "terraform",
  "github-actions",
  "gitlab-ci",
  "bitbucket-pipelines",
] as const;

export type CapabilityId = (typeof ALL_CAPABILITIES)[number];

export type CapabilityCategory =
  | "runtime"
  | "framework"
  | "database"
  | "infrastructure"
  | "ci";

export type DetectionConfidence = "high" | "medium" | "low";

export type CapabilityStatus =
  | "detected"
  | "ambiguous"
  | "enabled-override"
  | "disabled-override";

export type EvidenceKind =
  | "manifest"
  | "lockfile"
  | "config"
  | "migration"
  | "dockerfile"
  | "compose"
  | "kubernetes"
  | "helm"
  | "terraform"
  | "ci-workflow"
  | "override";

export type EvidenceStrength = "strong" | "moderate" | "weak";

export interface DetectionEvidence {
  path: string;
  kind: EvidenceKind;
  detail: string;
  strength: EvidenceStrength;
}

export interface DetectedCapability {
  id: CapabilityId;
  category: CapabilityCategory;
  status: CapabilityStatus;
  confidence: DetectionConfidence;
  overridden: boolean;
  evidence: DetectionEvidence[];
}

export type AmbiguityCode =
  | "ambiguous-sql-dialect"
  | "supabase-client-without-local-project"
  | "incomplete-supabase-directory"
  | "ambiguous-compose-file"
  | "ambiguous-kubernetes-manifest"
  | "multiple-ci-providers"
  | "incomplete-manifest"
  | "malformed-manifest"
  | "truncated-manifest";

export interface DetectionAmbiguity {
  code: AmbiguityCode;
  root: string;
  capabilities: CapabilityId[];
  reason: string;
  evidencePaths: string[];
  resolutionHint: string;
}

export interface RootDetectionOverride {
  root: string;
  enable?: CapabilityId[];
  disable?: CapabilityId[];
  ignore?: boolean;
  reason?: string;
}

export interface AppliedRootOverride {
  root: string;
  enable: CapabilityId[];
  disable: CapabilityId[];
  ignore: boolean;
  reason?: string;
}

export type SuggestionId =
  | "native-secrets"
  | "nextjs-public-vars-and-deps"
  | "node-dependency-scanning"
  | "fastapi-deps-and-staging-auth"
  | "python-dependency-scanning"
  | "go-deps-and-staging-checks"
  | "container-config-checks"
  | "kubernetes-workload-checks"
  | "helm-rendered-manifest-checks"
  | "terraform-iac-checks"
  | "supabase-rls-and-pgtap"
  | "postgresql-rls-and-migration-review"
  | "ci-github-actions"
  | "ci-gitlab-ci"
  | "ci-bitbucket-pipelines";

export interface DetectionSuggestion {
  id: SuggestionId;
  root: string;
  capabilities: CapabilityId[];
  confidence: DetectionConfidence;
  title: string;
  summary: string;
  autoEnabled: false;
  requiresConfirmation: boolean;
  confirmationNote?: string;
  evidencePaths: string[];
  recommendedModules: string[];
  intendedFiles: string[];
}

export interface DetectedRoot {
  root: string;
  ignored: boolean;
  capabilities: DetectedCapability[];
  ambiguities: DetectionAmbiguity[];
  suggestions: DetectionSuggestion[];
}

export interface DetectionLimits {
  maxDepth: number;
  maxDirectories: number;
  maxFiles: number;
  maxReadBytesPerFile: number;
  maxTotalReadBytes: number;
}

export interface DetectionStats {
  directoriesVisited: number;
  filesVisited: number;
  filesRead: number;
  bytesRead: number;
  skippedIgnoredDirs: number;
  skippedSensitiveFiles: number;
  skippedOutsideWorkspace: number;
  truncated: boolean;
  truncationReasons: string[];
}

export interface WorkspaceDetectionReport {
  schemaVersion: typeof DETECTION_SCHEMA_VERSION;
  workspaceKind: "single-root" | "multi-root" | "unrecognized";
  roots: DetectedRoot[];
  ambiguities: DetectionAmbiguity[];
  suggestions: DetectionSuggestion[];
  overrides: AppliedRootOverride[];
  limits: DetectionLimits;
  stats: DetectionStats;
  guarantees: {
    offline: true;
    projectCodeExecuted: false;
    secretsRead: false;
    implicitActivation: false;
    assumedOwnership: false;
  };
}

export interface DetectWorkspaceOptions {
  targetDir: string;
  overrides?: RootDetectionOverride[];
  ignorePaths?: string[];
  limits?: Partial<DetectionLimits>;
}

export const DEFAULT_DETECTION_LIMITS: DetectionLimits = {
  maxDepth: 6,
  maxDirectories: 500,
  maxFiles: 2000,
  maxReadBytesPerFile: 64 * 1024,
  maxTotalReadBytes: 2 * 1024 * 1024,
};

export const DEFAULT_DETECTION_IGNORE_DIRS = [
  ".astro",
  ".branches",
  ".cache",
  ".git",
  ".gradle",
  ".hg",
  ".idea",
  ".mypy_cache",
  ".netlify",
  ".next",
  ".nuxt",
  ".output",
  ".parcel-cache",
  ".pytest_cache",
  ".ruff_cache",
  ".svelte-kit",
  ".svn",
  ".temp",
  ".terraform",
  ".terragrunt-cache",
  ".tmp",
  ".tox",
  ".turbo",
  ".venv",
  ".vercel",
  ".vite",
  ".vscode",
  "__pycache__",
  "build",
  "coverage",
  "dist",
  "env",
  "generated",
  "node_modules",
  "out",
  "storybook-static",
  "target",
  "tmp",
  "vendor",
  "venv",
] as const;

const IGNORE_DIR_SET = new Set<string>(DEFAULT_DETECTION_IGNORE_DIRS);
const CAPABILITY_SET = new Set<string>(ALL_CAPABILITIES);

const CAPABILITY_CATEGORY: Record<CapabilityId, CapabilityCategory> = {
  node: "runtime",
  nextjs: "framework",
  python: "runtime",
  fastapi: "framework",
  go: "runtime",
  supabase: "database",
  postgresql: "database",
  docker: "infrastructure",
  kubernetes: "infrastructure",
  helm: "infrastructure",
  terraform: "infrastructure",
  "github-actions": "ci",
  "gitlab-ci": "ci",
  "bitbucket-pipelines": "ci",
};

const NODE_LOCKFILES = new Set([
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lock",
  "bun.lockb",
]);

const NEXT_CONFIG_FILES = new Set([
  "next.config.js",
  "next.config.mjs",
  "next.config.cjs",
  "next.config.ts",
  "next.config.mts",
]);

const PYTHON_LOCKFILES = new Set(["poetry.lock", "uv.lock", "Pipfile.lock"]);

const NODE_SUPABASE_PACKAGES = new Set([
  "@supabase/supabase-js",
  "@supabase/ssr",
  "@supabase/auth-helpers-nextjs",
  "@supabase/auth-helpers-react",
  "supabase",
]);

const NODE_POSTGRES_PACKAGES = new Set([
  "pg",
  "postgres",
  "pg-pool",
  "@vercel/postgres",
  "@neondatabase/serverless",
]);

const PYTHON_POSTGRES_PACKAGES = new Set([
  "psycopg",
  "psycopg2",
  "psycopg2-binary",
  "psycopg-binary",
  "asyncpg",
  "aiopg",
  "pg8000",
]);

const GO_POSTGRES_MODULES = [
  "github.com/jackc/pgx",
  "github.com/lib/pq",
  "gorm.io/driver/postgres",
];

const KUBERNETES_KINDS = new Set([
  "ClusterRole",
  "ClusterRoleBinding",
  "ConfigMap",
  "CronJob",
  "CustomResourceDefinition",
  "DaemonSet",
  "Deployment",
  "Gateway",
  "HTTPRoute",
  "HorizontalPodAutoscaler",
  "Ingress",
  "Job",
  "Kustomization",
  "Namespace",
  "NetworkPolicy",
  "PersistentVolumeClaim",
  "Pod",
  "PodDisruptionBudget",
  "ReplicaSet",
  "Role",
  "RoleBinding",
  "Service",
  "ServiceAccount",
  "StatefulSet",
]);

const KUBERNETES_HINT_DIRS = new Set([
  "k8s",
  "kubernetes",
  "manifests",
  "deploy",
  "deployments",
]);

const SENSITIVE_EXTENSIONS = new Set([
  ".pem",
  ".key",
  ".p12",
  ".pfx",
  ".jks",
  ".keystore",
  ".kdbx",
  ".tfvars",
  ".tfstate",
  ".backup",
]);

const SENSITIVE_EXACT_NAMES = new Set([
  ".npmrc",
  ".pypirc",
  ".netrc",
  ".pgpass",
  ".my.cnf",
  "kubeconfig",
  "mcp.json",
  ".mcp.json",
  "claude_desktop_config.json",
]);

const SENSITIVE_NAME_REGEX =
  /(^|[._-])(secret|secrets|credential|credentials|password|passwd|private[_-]?key|id_rsa|id_ed25519|kubeconfig|vault|token|tokens)([._-]|$)/i;

const POSTGRES_SQL_MARKERS = [
  /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i,
  /\bCREATE\s+POLICY\b/i,
  /\bauth\.uid\s*\(\s*\)/i,
  /\b(TIMESTAMPTZ|JSONB|UUID|BIGSERIAL|SERIAL|BYTEA|INET|CIDR|CITEXT|TSVECTOR)\b/i,
  /\bCREATE\s+EXTENSION\b/i,
  /\bDO\s+\$\$/i,
  /\bPLPGSQL\b/i,
  /::\s*(uuid|jsonb|text|integer|timestamptz)\b/i,
];

const MAX_SQL_MIGRATIONS_TO_INSPECT_PER_ROOT = 5;

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareRoots(a: string, b: string): number {
  if (a === b) return 0;
  if (a === ".") return -1;
  if (b === ".") return 1;
  return compareStrings(a, b);
}

function toPosixRelative(rootDir: string, fullPath: string): string {
  const rel = relative(rootDir, fullPath);
  if (!rel) return ".";
  return rel.split(sep).join("/");
}

function normalizeRootInput(rawRoot: string): string {
  const trimmed = rawRoot.trim();
  if (trimmed === "" || trimmed === "." || trimmed === "./") return ".";
  const posix = trimmed.replace(/\\/g, "/").replace(/\/+/g, "/");
  const stripped = posix.replace(/^\.\//, "").replace(/\/$/, "");
  return stripped === "" ? "." : stripped;
}

function isInsideRealRoot(realPath: string, realRoot: string): boolean {
  if (realPath === realRoot) return true;
  const prefix = realRoot.endsWith(sep) ? realRoot : `${realRoot}${sep}`;
  return realPath.startsWith(prefix);
}

export function isCapabilityId(value: string): value is CapabilityId {
  return CAPABILITY_SET.has(value);
}

export function isSensitiveFilename(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  if (lower.startsWith(".env")) return true;
  if (SENSITIVE_EXACT_NAMES.has(lower)) return true;
  if (lower.endsWith(".tfvars.json") || lower.includes(".tfstate")) return true;
  if (lower.startsWith("service-account") && lower.endsWith(".json")) return true;
  if (SENSITIVE_EXTENSIONS.has(extname(lower))) return true;
  if (SENSITIVE_NAME_REGEX.test(lower)) return true;
  return false;
}

function isIgnoredDirName(name: string): boolean {
  return IGNORE_DIR_SET.has(name) || name.endsWith(".egg-info");
}

function isDockerfileName(name: string): boolean {
  return (
    name === "Dockerfile" ||
    name.startsWith("Dockerfile.") ||
    name.endsWith(".Dockerfile")
  );
}

function isComposeFilename(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    lower === "docker-compose.yml" ||
    lower === "docker-compose.yaml" ||
    lower === "compose.yml" ||
    lower === "compose.yaml" ||
    /^docker-compose\.[a-z0-9._-]+\.ya?ml$/.test(lower) ||
    /^compose\.[a-z0-9._-]+\.ya?ml$/.test(lower)
  );
}

function isRequirementsFile(fileName: string, relDir: string): boolean {
  const lower = fileName.toLowerCase();
  if (lower === "requirements.txt") return true;
  if (/^requirements[-_.][a-z0-9._-]+\.txt$/.test(lower)) return true;
  if (
    (relDir === "requirements" || relDir.endsWith("/requirements")) &&
    lower.endsWith(".txt")
  ) {
    return true;
  }
  return false;
}

function resolveRequirementsOwnerRoot(relDir: string): string {
  if (relDir === "requirements") return ".";
  if (relDir.endsWith("/requirements")) {
    return relDir.slice(0, -"/requirements".length) || ".";
  }
  return relDir;
}

function resolveSupabaseOwnerRoot(relDir: string): string | null {
  if (relDir === "supabase") return ".";
  if (relDir.endsWith("/supabase")) {
    return relDir.slice(0, -"/supabase".length) || ".";
  }
  if (relDir === "supabase/migrations") return ".";
  if (relDir.endsWith("/supabase/migrations")) {
    return relDir.slice(0, -"/supabase/migrations".length) || ".";
  }
  return null;
}

function resolveNonSupabaseMigrationOwnerRoot(relDir: string): string | null {
  if (relDir === "db/migrations") return ".";
  if (relDir.endsWith("/db/migrations")) {
    return relDir.slice(0, -"/db/migrations".length) || ".";
  }
  if (relDir === "migrations") return ".";
  if (relDir.endsWith("/migrations")) {
    return relDir.slice(0, -"/migrations".length) || ".";
  }
  return null;
}

function resolveGithubActionsOwnerRoot(relDir: string): string | null {
  if (relDir === ".github/workflows") return ".";
  if (relDir.endsWith("/.github/workflows")) {
    return relDir.slice(0, -"/.github/workflows".length) || ".";
  }
  return null;
}

function resolvePrismaOwnerRoot(relDir: string): string | null {
  if (relDir === "prisma") return ".";
  if (relDir.endsWith("/prisma")) {
    return relDir.slice(0, -"/prisma".length) || ".";
  }
  return null;
}

function resolveAlembicVersionsOwnerRoot(relDir: string): string | null {
  if (relDir === "alembic/versions") return ".";
  if (relDir.endsWith("/alembic/versions")) {
    return relDir.slice(0, -"/alembic/versions".length) || ".";
  }
  return null;
}

function normalizePythonPackageName(raw: string): string {
  return raw.trim().toLowerCase().replace(/[-_.]+/g, "-");
}

function extractPythonRequirementName(spec: string): string | null {
  const cleaned = spec.trim();
  if (!cleaned || cleaned.startsWith("#") || cleaned.startsWith("-")) {
    return null;
  }
  const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(cleaned);
  return match?.[1] ? normalizePythonPackageName(match[1]) : null;
}

function parsePythonRequirements(content: string): string[] {
  const pkgs = new Set<string>();
  for (const rawLine of content.split(/\r?\n/)) {
    const withoutComment = rawLine.split("#")[0] ?? "";
    const name = extractPythonRequirementName(withoutComment);
    if (name) pkgs.add(name);
  }
  return [...pkgs].sort(compareStrings);
}

function parsePyprojectDependencies(content: string): string[] {
  const pkgs = new Set<string>();
  const lines = content.split(/\r?\n/);
  let section = "";
  let inDepArray = false;

  const extractQuotedDeps = (line: string): void => {
    const regex = /["']([^"']+)["']/g;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(line)) !== null) {
      const candidate = m[1];
      if (!candidate) continue;
      const name = extractPythonRequirementName(candidate);
      if (name) pkgs.add(name);
    }
  };

  for (const rawLine of lines) {
    const line = (rawLine.split("#")[0] ?? "").trim();
    if (!line) continue;

    const sectionMatch = /^\[([^\]]+)\]$/.exec(line);
    if (sectionMatch?.[1]) {
      section = sectionMatch[1].trim().toLowerCase();
      inDepArray = false;
      continue;
    }

    if (inDepArray) {
      extractQuotedDeps(line);
      if (line.includes("]")) {
        inDepArray = false;
      }
      continue;
    }

    if (section === "project") {
      const depMatch = /^dependencies\s*=\s*(.*)$/.exec(line);
      if (depMatch?.[1] !== undefined) {
        const rhs = depMatch[1];
        extractQuotedDeps(rhs);
        if (rhs.includes("[") && !rhs.includes("]")) {
          inDepArray = true;
        }
      }
      continue;
    }

    if (
      section === "project.optional-dependencies" ||
      section === "dependency-groups"
    ) {
      const groupMatch = /^[A-Za-z0-9_.-]+\s*=\s*(.*)$/.exec(line);
      if (groupMatch?.[1] !== undefined) {
        const rhs = groupMatch[1];
        extractQuotedDeps(rhs);
        if (rhs.includes("[") && !rhs.includes("]")) {
          inDepArray = true;
        }
      }
      continue;
    }

    if (
      section === "tool.poetry.dependencies" ||
      section === "tool.poetry.dev-dependencies" ||
      /^tool\.poetry\.group\.[a-z0-9_.-]+\.dependencies$/.test(section)
    ) {
      const keyMatch = /^["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=/.exec(line);
      if (keyMatch?.[1]) {
        const normalized = normalizePythonPackageName(keyMatch[1]);
        if (normalized !== "python") pkgs.add(normalized);
      }
    }
  }

  return [...pkgs].sort(compareStrings);
}

function parsePipfileDependencies(content: string): string[] {
  const pkgs = new Set<string>();
  let section = "";
  for (const rawLine of content.split(/\r?\n/)) {
    const line = (rawLine.split("#")[0] ?? "").trim();
    if (!line) continue;
    const secMatch = /^\[([^\]]+)\]$/.exec(line);
    if (secMatch?.[1]) {
      section = secMatch[1].trim().toLowerCase();
      continue;
    }
    if (section === "packages" || section === "dev-packages") {
      const keyMatch = /^["']?([A-Za-z0-9][A-Za-z0-9._-]*)["']?\s*=/.exec(line);
      if (keyMatch?.[1]) {
        pkgs.add(normalizePythonPackageName(keyMatch[1]));
      }
    }
  }
  return [...pkgs].sort(compareStrings);
}

function parseSetupCfgDependencies(content: string): string[] {
  const pkgs = new Set<string>();
  let inOptions = false;
  let inInstallRequires = false;

  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = (rawLine.split("#")[0] ?? "").trim();
    if (!trimmed) continue;

    const secMatch = /^\[([^\]]+)\]$/.exec(trimmed);
    if (secMatch?.[1]) {
      inOptions = secMatch[1].trim().toLowerCase() === "options";
      inInstallRequires = false;
      continue;
    }
    if (!inOptions) continue;

    if (!/^\s/.test(rawLine)) {
      const reqMatch = /^install_requires\s*=\s*(.*)$/.exec(trimmed);
      if (reqMatch?.[1] !== undefined) {
        inInstallRequires = true;
        const inline = extractPythonRequirementName(reqMatch[1]);
        if (inline) pkgs.add(inline);
      } else {
        inInstallRequires = false;
      }
      continue;
    }

    if (inInstallRequires) {
      const dep = extractPythonRequirementName(trimmed);
      if (dep) pkgs.add(dep);
    }
  }

  return [...pkgs].sort(compareStrings);
}

interface BoundedReadResult {
  content: string;
  truncated: boolean;
  readFailed?: boolean;
}

function validateLimits(input?: Partial<DetectionLimits>): DetectionLimits {
  const merged: DetectionLimits = {
    maxDepth: input?.maxDepth ?? DEFAULT_DETECTION_LIMITS.maxDepth,
    maxDirectories:
      input?.maxDirectories ?? DEFAULT_DETECTION_LIMITS.maxDirectories,
    maxFiles: input?.maxFiles ?? DEFAULT_DETECTION_LIMITS.maxFiles,
    maxReadBytesPerFile:
      input?.maxReadBytesPerFile ??
      DEFAULT_DETECTION_LIMITS.maxReadBytesPerFile,
    maxTotalReadBytes:
      input?.maxTotalReadBytes ?? DEFAULT_DETECTION_LIMITS.maxTotalReadBytes,
  };

  for (const [key, value] of Object.entries(merged)) {
    if (!Number.isInteger(value) || value < 1) {
      throw new Error(
        `Invalid detection limit "${key}": must be a positive integer.`,
      );
    }
  }
  return merged;
}

/**
 * Parses a CLI override specification:
 *   <root>:enable:<cap1[,cap2,...]>
 *   <root>:disable:<cap1[,cap2,...]>
 *   <root>:ignore
 */
export function parseRootOverrideSpec(spec: string): RootDetectionOverride {
  const trimmed = spec.trim();
  const firstColon = trimmed.indexOf(":");
  if (firstColon === -1) {
    throw new Error(
      `Invalid override "${spec}". Expected "<root>:enable:<caps>", "<root>:disable:<caps>", or "<root>:ignore".`,
    );
  }

  const rawRoot = trimmed.slice(0, firstColon);
  const remainder = trimmed.slice(firstColon + 1);
  if (!rawRoot.trim()) {
    throw new Error(
      `Invalid override "${spec}": missing root path before ":". Use "." for the repository root.`,
    );
  }

  const secondColon = remainder.indexOf(":");
  const action =
    secondColon === -1
      ? remainder.trim().toLowerCase()
      : remainder.slice(0, secondColon).trim().toLowerCase();
  const payload =
    secondColon === -1 ? "" : remainder.slice(secondColon + 1).trim();

  if (action === "ignore") {
    if (payload !== "") {
      throw new Error(
        `Invalid override "${spec}": "ignore" does not accept capabilities.`,
      );
    }
    return { root: normalizeRootInput(rawRoot), ignore: true };
  }

  if (action !== "enable" && action !== "disable") {
    throw new Error(
      `Invalid override action "${action}" in "${spec}". Expected "enable", "disable", or "ignore".`,
    );
  }

  const caps = payload
    .split(",")
    .map((c) => c.trim().toLowerCase())
    .filter(Boolean);

  if (caps.length === 0) {
    throw new Error(
      `Invalid override "${spec}": "${action}" requires at least one capability (${ALL_CAPABILITIES.join(", ")}).`,
    );
  }

  const validated: CapabilityId[] = [];
  for (const cap of caps) {
    if (!isCapabilityId(cap)) {
      throw new Error(
        `Unknown capability "${cap}" in override "${spec}". Supported capabilities: ${ALL_CAPABILITIES.join(", ")}.`,
      );
    }
    validated.push(cap);
  }

  return action === "enable"
    ? { root: normalizeRootInput(rawRoot), enable: validated }
    : { root: normalizeRootInput(rawRoot), disable: validated };
}

function validateAndNormalizeOverrides(
  overrides: RootDetectionOverride[] | undefined,
  workspaceResolved: string,
  workspaceRealRoot: string,
): Map<string, AppliedRootOverride> {
  const byRoot = new Map<
    string,
    {
      enable: Set<CapabilityId>;
      disable: Set<CapabilityId>;
      ignore: boolean;
      reason?: string;
    }
  >();

  if (!overrides || overrides.length === 0) {
    return new Map();
  }

  for (const item of overrides) {
    if (!item || typeof item !== "object") {
      throw new Error("Invalid detection override: entry must be an object.");
    }
    if (typeof item.root !== "string" || item.root.trim() === "") {
      throw new Error(
        'Invalid detection override: "root" must be a non-empty string (use "." for repository root).',
      );
    }

    const rawRoot = item.root.trim();
    const resolvedRoot = resolve(workspaceResolved, rawRoot);
    const lexicalRel = relative(workspaceResolved, resolvedRoot);
    if (
      lexicalRel.startsWith("..") ||
      lexicalRel === ".." ||
      (rawRoot.startsWith("/") && !isInsideRealRoot(resolvedRoot, workspaceResolved))
    ) {
      throw new Error(
        `Invalid detection override root "${item.root}": path escapes the workspace.`,
      );
    }

    if (!existsSync(resolvedRoot)) {
      throw new Error(
        `Invalid detection override root "${item.root}": directory does not exist inside the workspace.`,
      );
    }

    let realTarget: string;
    try {
      realTarget = realpathSync(resolvedRoot);
    } catch {
      throw new Error(
        `Invalid detection override root "${item.root}": unable to resolve path.`,
      );
    }
    if (!isInsideRealRoot(realTarget, workspaceRealRoot)) {
      throw new Error(
        `Invalid detection override root "${item.root}": resolved symlink escapes the workspace.`,
      );
    }
    if (!statSync(realTarget).isDirectory()) {
      throw new Error(
        `Invalid detection override root "${item.root}": target is not a directory.`,
      );
    }

    const normalizedRoot = toPosixRelative(workspaceRealRoot, realTarget);
    const current = byRoot.get(normalizedRoot) ?? {
      enable: new Set<CapabilityId>(),
      disable: new Set<CapabilityId>(),
      ignore: false,
      reason: undefined,
    };

    if (item.ignore !== undefined && typeof item.ignore !== "boolean") {
      throw new Error(
        `Invalid detection override for "${normalizedRoot}": "ignore" must be a boolean.`,
      );
    }
    if (item.ignore) {
      current.ignore = true;
    }

    const validateCapList = (
      list: CapabilityId[] | undefined,
      field: "enable" | "disable",
    ): void => {
      if (list === undefined) return;
      if (!Array.isArray(list)) {
        throw new Error(
          `Invalid detection override for "${normalizedRoot}": "${field}" must be an array.`,
        );
      }
      for (const cap of list) {
        if (typeof cap !== "string" || !isCapabilityId(cap)) {
          throw new Error(
            `Unknown capability "${String(cap)}" in override "${normalizedRoot}.${field}". Supported capabilities: ${ALL_CAPABILITIES.join(", ")}.`,
          );
        }
        current[field].add(cap);
      }
    };

    validateCapList(item.enable, "enable");
    validateCapList(item.disable, "disable");

    if (item.reason !== undefined) {
      if (typeof item.reason !== "string") {
        throw new Error(
          `Invalid detection override for "${normalizedRoot}": "reason" must be a string.`,
        );
      }
      const trimmedReason = item.reason.trim();
      if (trimmedReason) {
        current.reason = trimmedReason;
      }
    }

    byRoot.set(normalizedRoot, current);
  }

  const normalizedMap = new Map<string, AppliedRootOverride>();
  for (const root of [...byRoot.keys()].sort(compareRoots)) {
    const entry = byRoot.get(root)!;
    if (entry.ignore && entry.enable.size > 0) {
      throw new Error(
        `Conflicting detection override for "${root}": cannot combine "ignore: true" with enabled capabilities (${[...entry.enable].sort(compareStrings).join(", ")}).`,
      );
    }
    for (const cap of entry.enable) {
      if (entry.disable.has(cap)) {
        throw new Error(
          `Conflicting detection override for "${root}": capability "${cap}" cannot be both enabled and disabled.`,
        );
      }
    }

    const applied: AppliedRootOverride = {
      root,
      enable: [...entry.enable].sort(compareStrings),
      disable: [...entry.disable].sort(compareStrings),
      ignore: entry.ignore,
    };
    if (entry.reason) {
      applied.reason = entry.reason;
    }
    normalizedMap.set(root, applied);
  }

  return normalizedMap;
}

interface RootAccumulator {
  root: string;
  evidenceByCap: Map<CapabilityId, DetectionEvidence[]>;
  ambiguities: DetectionAmbiguity[];
  hasPackageJson: boolean;
  hasNodeLockfile: boolean;
  hasNextDep: boolean;
  hasNextConfig: boolean;
  hasGoMod: boolean;
  hasGoSum: boolean;
  hasSupabaseDir: boolean;
  hasSupabaseConfig: boolean;
  supabaseMigrationPaths: string[];
  hasSupabaseClientDep: boolean;
  hasPostgresDriverOrCompose: boolean;
  hasPostgresStrongMarker: boolean;
  hasAlembic: boolean;
  alembicPaths: string[];
  genericMigrationSqlPaths: string[];
  pgMigrationSqlPaths: string[];
}

function getOrCreateRoot(
  map: Map<string, RootAccumulator>,
  root: string,
): RootAccumulator {
  let acc = map.get(root);
  if (!acc) {
    acc = {
      root,
      evidenceByCap: new Map(),
      ambiguities: [],
      hasPackageJson: false,
      hasNodeLockfile: false,
      hasNextDep: false,
      hasNextConfig: false,
      hasGoMod: false,
      hasGoSum: false,
      hasSupabaseDir: false,
      hasSupabaseConfig: false,
      supabaseMigrationPaths: [],
      hasSupabaseClientDep: false,
      hasPostgresDriverOrCompose: false,
      hasPostgresStrongMarker: false,
      hasAlembic: false,
      alembicPaths: [],
      genericMigrationSqlPaths: [],
      pgMigrationSqlPaths: [],
    };
    map.set(root, acc);
  }
  return acc;
}

function addEvidence(
  acc: RootAccumulator,
  cap: CapabilityId,
  item: DetectionEvidence,
): void {
  const list = acc.evidenceByCap.get(cap) ?? [];
  const dup = list.some(
    (e) =>
      e.path === item.path &&
      e.kind === item.kind &&
      e.detail === item.detail &&
      e.strength === item.strength,
  );
  if (!dup) {
    list.push(item);
    acc.evidenceByCap.set(cap, list);
  }
}

function addAmbiguity(
  acc: RootAccumulator,
  ambiguity: DetectionAmbiguity,
): void {
  const normalized: DetectionAmbiguity = {
    ...ambiguity,
    capabilities: [...new Set(ambiguity.capabilities)].sort(compareStrings),
    evidencePaths: [...new Set(ambiguity.evidencePaths)].sort(compareStrings),
  };
  const dup = acc.ambiguities.some(
    (a) =>
      a.code === normalized.code &&
      a.root === normalized.root &&
      a.reason === normalized.reason &&
      a.capabilities.join(",") === normalized.capabilities.join(","),
  );
  if (!dup) {
    acc.ambiguities.push(normalized);
  }
}

function strengthRank(s: EvidenceStrength): number {
  return s === "strong" ? 3 : s === "moderate" ? 2 : 1;
}

function confidenceFromEvidence(
  evidence: DetectionEvidence[],
): DetectionConfidence {
  if (evidence.some((e) => e.strength === "strong")) return "high";
  if (evidence.some((e) => e.strength === "moderate")) return "medium";
  return "low";
}

function sortEvidence(evidence: DetectionEvidence[]): DetectionEvidence[] {
  return [...evidence].sort((a, b) => {
    const strengthDiff = strengthRank(b.strength) - strengthRank(a.strength);
    if (strengthDiff !== 0) return strengthDiff;
    const pathDiff = compareStrings(a.path, b.path);
    if (pathDiff !== 0) return pathDiff;
    return compareStrings(a.detail, b.detail);
  });
}

function sortAmbiguities(
  ambiguities: DetectionAmbiguity[],
): DetectionAmbiguity[] {
  return [...ambiguities].sort((a, b) => {
    const rootDiff = compareRoots(a.root, b.root);
    if (rootDiff !== 0) return rootDiff;
    const codeDiff = compareStrings(a.code, b.code);
    if (codeDiff !== 0) return codeDiff;
    return compareStrings(a.reason, b.reason);
  });
}

function buildSuggestionsForRoot(
  root: string,
  capabilities: DetectedCapability[],
  ambiguities: DetectionAmbiguity[],
): DetectionSuggestion[] {
  const active = new Map<CapabilityId, DetectedCapability>();
  for (const cap of capabilities) {
    if (cap.status === "detected" || cap.status === "enabled-override") {
      active.set(cap.id, cap);
    }
  }

  const evidencePathsFor = (...caps: CapabilityId[]): string[] => {
    const paths = new Set<string>();
    for (const c of caps) {
      const found = active.get(c);
      if (!found) continue;
      for (const ev of found.evidence) {
        paths.add(ev.path);
      }
    }
    return [...paths].sort(compareStrings);
  };

  const confidenceFor = (...caps: CapabilityId[]): DetectionConfidence => {
    let best: DetectionConfidence = "low";
    for (const c of caps) {
      const found = active.get(c);
      if (!found) continue;
      if (found.confidence === "high") return "high";
      if (found.confidence === "medium") best = "medium";
    }
    return best;
  };

  const suggestions: DetectionSuggestion[] = [];

  if (root === ".") {
    suggestions.push({
      id: "native-secrets",
      root: ".",
      capabilities: [],
      confidence: "high",
      title: "Native offline secret checks",
      summary:
        "Run built-in offline secret checks across the repository without executing project code or requiring a recognized framework.",
      autoEnabled: false,
      requiresConfirmation: false,
      evidencePaths: [],
      recommendedModules: ["secrets"],
      intendedFiles: ["luregate.config.json"],
    });
  }

  if (active.has("nextjs")) {
    const triggerCaps: CapabilityId[] = active.has("node")
      ? ["nextjs", "node"]
      : ["nextjs"];
    suggestions.push({
      id: "nextjs-public-vars-and-deps",
      root,
      capabilities: [...triggerCaps].sort(compareStrings),
      confidence: confidenceFor(...triggerCaps),
      title: "Next.js public variable rules & optional dependency scanning",
      summary:
        "Verify NEXT_PUBLIC_* browser exposure rules with native secret checks and consider optional offline dependency scanning (Trivy/Gitleaks).",
      autoEnabled: false,
      requiresConfirmation: false,
      evidencePaths: evidencePathsFor(...triggerCaps),
      recommendedModules: ["secrets", "trivy", "gitleaks"],
      intendedFiles: ["luregate.config.json", "AGENTS.md"],
    });
  } else if (active.has("node")) {
    suggestions.push({
      id: "node-dependency-scanning",
      root,
      capabilities: ["node"],
      confidence: confidenceFor("node"),
      title: "Node.js secret checks & optional dependency scanning",
      summary:
        "Keep built-in secret checks active and consider optional lockfile and dependency scanning (Trivy/Gitleaks).",
      autoEnabled: false,
      requiresConfirmation: false,
      evidencePaths: evidencePathsFor("node"),
      recommendedModules: ["secrets", "trivy"],
      intendedFiles: ["luregate.config.json"],
    });
  }

  if (active.has("fastapi")) {
    const triggerCaps: CapabilityId[] = active.has("python")
      ? ["fastapi", "python"]
      : ["fastapi"];
    suggestions.push({
      id: "fastapi-deps-and-staging-auth",
      root,
      capabilities: [...triggerCaps].sort(compareStrings),
      confidence: confidenceFor(...triggerCaps),
      title: "FastAPI dependency tooling & optional staging authorization contract",
      summary:
        "Scan Python dependencies offline and optionally add an explicit apiAuth staging contract once staging routes and fixture identities are confirmed.",
      autoEnabled: false,
      requiresConfirmation: true,
      confirmationNote:
        "Confirm staging base URL env var, fixture identities, and private API routes before enabling apiAuth (no staging target is assumed).",
      evidencePaths: evidencePathsFor(...triggerCaps),
      recommendedModules: ["secrets", "trivy", "apiAuth"],
      intendedFiles: ["luregate.config.json"],
    });
  } else if (active.has("python")) {
    suggestions.push({
      id: "python-dependency-scanning",
      root,
      capabilities: ["python"],
      confidence: confidenceFor("python"),
      title: "Python dependency tooling",
      summary:
        "Consider optional offline Python dependency and secret scanning (Trivy/Gitleaks).",
      autoEnabled: false,
      requiresConfirmation: false,
      evidencePaths: evidencePathsFor("python"),
      recommendedModules: ["secrets", "trivy"],
      intendedFiles: ["luregate.config.json"],
    });
  }

  if (active.has("go")) {
    suggestions.push({
      id: "go-deps-and-staging-checks",
      root,
      capabilities: ["go"],
      confidence: confidenceFor("go"),
      title: "Go dependency tooling & optional staging checks",
      summary:
        "Scan Go modules offline (Trivy) and optionally configure staging apiAuth checks after confirming routes and fixture credentials.",
      autoEnabled: false,
      requiresConfirmation: true,
      confirmationNote:
        "Confirm staging target and fixture credentials before enabling optional HTTP staging checks.",
      evidencePaths: evidencePathsFor("go"),
      recommendedModules: ["secrets", "trivy", "apiAuth"],
      intendedFiles: ["luregate.config.json"],
    });
  }

  if (active.has("docker")) {
    suggestions.push({
      id: "container-config-checks",
      root,
      capabilities: ["docker"],
      confidence: confidenceFor("docker"),
      title: "Container configuration checks",
      summary:
        "Scan Dockerfiles and Compose manifests offline for container configuration issues (Trivy).",
      autoEnabled: false,
      requiresConfirmation: false,
      evidencePaths: evidencePathsFor("docker"),
      recommendedModules: ["trivy"],
      intendedFiles: ["luregate.config.json"],
    });
  }

  if (active.has("kubernetes")) {
    suggestions.push({
      id: "kubernetes-workload-checks",
      root,
      capabilities: ["kubernetes"],
      confidence: confidenceFor("kubernetes"),
      title: "Kubernetes workload configuration checks",
      summary:
        "Validate Kubernetes workload manifests offline for security misconfigurations (Trivy/Opengrep) without reading cluster secrets.",
      autoEnabled: false,
      requiresConfirmation: false,
      evidencePaths: evidencePathsFor("kubernetes"),
      recommendedModules: ["trivy"],
      intendedFiles: ["luregate.config.json"],
    });
  }

  if (active.has("helm")) {
    suggestions.push({
      id: "helm-rendered-manifest-checks",
      root,
      capabilities: ["helm"],
      confidence: confidenceFor("helm"),
      title: "Helm chart & rendered manifest validation in trusted CI",
      summary:
        "Review Helm chart templates offline and validate rendered Kubernetes manifests in a trusted CI job.",
      autoEnabled: false,
      requiresConfirmation: true,
      confirmationNote:
        "Confirm non-secret values files and trusted CI rendering steps before enabling rendered manifest validation.",
      evidencePaths: evidencePathsFor("helm"),
      recommendedModules: ["trivy"],
      intendedFiles: ["luregate.config.json"],
    });
  }

  if (active.has("terraform")) {
    suggestions.push({
      id: "terraform-iac-checks",
      root,
      capabilities: ["terraform"],
      confidence: confidenceFor("terraform"),
      title: "Terraform infrastructure configuration checks",
      summary:
        "Scan Terraform HCL definitions offline for IaC misconfigurations (Trivy) without reading tfvars or state files.",
      autoEnabled: false,
      requiresConfirmation: false,
      evidencePaths: evidencePathsFor("terraform"),
      recommendedModules: ["trivy"],
      intendedFiles: ["luregate.config.json"],
    });
  }

  if (active.has("supabase")) {
    const triggerCaps: CapabilityId[] = active.has("postgresql")
      ? ["postgresql", "supabase"]
      : ["supabase"];
    suggestions.push({
      id: "supabase-rls-and-pgtap",
      root,
      capabilities: [...triggerCaps].sort(compareStrings),
      confidence: confidenceFor(...triggerCaps),
      title: "Supabase RLS review & optional pgTAP generation",
      summary:
        "Review SQL migrations for Row Level Security and optionally generate pgTAP tests after explicitly declaring private tables and owner columns.",
      autoEnabled: false,
      requiresConfirmation: true,
      confirmationNote:
        "No private tables or owner columns are assumed. Pass --table <name> --owner <column> or declare privateTables explicitly.",
      evidencePaths: evidencePathsFor(...triggerCaps),
      recommendedModules: ["rls", "pgtap"],
      intendedFiles: ["luregate.config.json"],
    });
  } else if (active.has("postgresql")) {
    suggestions.push({
      id: "postgresql-rls-and-migration-review",
      root,
      capabilities: ["postgresql"],
      confidence: confidenceFor("postgresql"),
      title: "PostgreSQL migration & access-control review",
      summary:
        "Review PostgreSQL schema migrations and optionally configure explicit RLS ownership rules or staging authorization tests.",
      autoEnabled: false,
      requiresConfirmation: true,
      confirmationNote:
        "No private tables, schemas, or owner columns are inferred automatically. Confirm ownership rules before enabling RLS checks.",
      evidencePaths: evidencePathsFor("postgresql"),
      recommendedModules: ["rls", "secrets"],
      intendedFiles: ["luregate.config.json"],
    });
  }

  const hasMultipleCiAmbiguity = ambiguities.some(
    (a) => a.code === "multiple-ci-providers",
  );

  if (active.has("github-actions")) {
    suggestions.push({
      id: "ci-github-actions",
      root,
      capabilities: ["github-actions"],
      confidence: confidenceFor("github-actions"),
      title: "GitHub Actions workflow integration",
      summary:
        "Add a pinned, least-privilege Luregate GitHub Actions workflow alongside existing workflows without overwriting them.",
      autoEnabled: false,
      requiresConfirmation: hasMultipleCiAmbiguity,
      ...(hasMultipleCiAmbiguity
        ? {
            confirmationNote:
              "Multiple CI providers were detected on this root; confirm which CI template(s) to adopt.",
          }
        : {}),
      evidencePaths: evidencePathsFor("github-actions"),
      recommendedModules: ["ci-github-actions"],
      intendedFiles: [".github/workflows/luregate.yml"],
    });
  }

  if (active.has("gitlab-ci")) {
    suggestions.push({
      id: "ci-gitlab-ci",
      root,
      capabilities: ["gitlab-ci"],
      confidence: confidenceFor("gitlab-ci"),
      title: "GitLab CI template integration",
      summary:
        "Include the pinned Luregate GitLab CI template while preserving existing pipeline jobs and stages.",
      autoEnabled: false,
      requiresConfirmation: true,
      confirmationNote: hasMultipleCiAmbiguity
        ? "Multiple CI providers were detected on this root; confirm and include the GitLab CI template explicitly."
        : "Include the pinned GitLab CI template explicitly so existing pipeline jobs are preserved.",
      evidencePaths: evidencePathsFor("gitlab-ci"),
      recommendedModules: ["ci-gitlab-ci"],
      intendedFiles: [".gitlab-ci.yml"],
    });
  }

  if (active.has("bitbucket-pipelines")) {
    suggestions.push({
      id: "ci-bitbucket-pipelines",
      root,
      capabilities: ["bitbucket-pipelines"],
      confidence: confidenceFor("bitbucket-pipelines"),
      title: "Bitbucket Pipelines integration",
      summary:
        "Add a Luregate check step to Bitbucket Pipelines while preserving existing pipeline steps.",
      autoEnabled: false,
      requiresConfirmation: true,
      confirmationNote: hasMultipleCiAmbiguity
        ? "Multiple CI providers were detected on this root; confirm and configure Bitbucket Pipelines manually."
        : "Review Bitbucket Pipelines configuration explicitly; Luregate does not overwrite bitbucket-pipelines.yml.",
      evidencePaths: evidencePathsFor("bitbucket-pipelines"),
      recommendedModules: ["ci-bitbucket-pipelines"],
      intendedFiles: ["bitbucket-pipelines.yml"],
    });
  }

  return suggestions.sort((a, b) => compareStrings(a.id, b.id));
}

export function detectWorkspace(
  options: DetectWorkspaceOptions,
): WorkspaceDetectionReport {
  const workspaceResolved = resolve(options.targetDir);
  if (!existsSync(workspaceResolved) || !statSync(workspaceResolved).isDirectory()) {
    throw new Error(
      `Detection target directory does not exist or is not a directory: ${workspaceResolved}`,
    );
  }
  const workspaceRealRoot = realpathSync(workspaceResolved);
  const limits = validateLimits(options.limits);
  const overridesByRoot = validateAndNormalizeOverrides(
    options.overrides,
    workspaceResolved,
    workspaceRealRoot,
  );

  const customIgnoreSet = new Set<string>(
    (options.ignorePaths ?? []).map((p) => normalizeRootInput(p)),
  );
  const ignoredSubtreeRoots = new Set<string>();
  for (const [root, ov] of overridesByRoot.entries()) {
    if (ov.ignore && root !== ".") {
      ignoredSubtreeRoots.add(root);
    }
  }

  const truncationReasonSet = new Set<string>();
  const stats: DetectionStats = {
    directoriesVisited: 0,
    filesVisited: 0,
    filesRead: 0,
    bytesRead: 0,
    skippedIgnoredDirs: 0,
    skippedSensitiveFiles: 0,
    skippedOutsideWorkspace: 0,
    truncated: false,
    truncationReasons: [],
  };

  const recordTruncation = (reason: string): void => {
    stats.truncated = true;
    truncationReasonSet.add(reason);
  };

  const readBoundedFile = (fullPath: string): BoundedReadResult | null => {
    const fileName = basename(fullPath);
    if (isSensitiveFilename(fileName)) {
      stats.skippedSensitiveFiles++;
      return null;
    }

    let realFile: string;
    try {
      realFile = realpathSync(fullPath);
    } catch {
      stats.skippedOutsideWorkspace++;
      return null;
    }
    if (!isInsideRealRoot(realFile, workspaceRealRoot)) {
      stats.skippedOutsideWorkspace++;
      return null;
    }

    const remaining = limits.maxTotalReadBytes - stats.bytesRead;
    if (remaining <= 0) {
      recordTruncation("max-total-bytes");
      return { content: "", truncated: true };
    }

    let fd: number | undefined;
    try {
      fd = openSync(realFile, "r");
      const st = fstatSync(fd);
      if (!st.isFile()) {
        return null;
      }
      const perFileCap = Math.min(st.size, limits.maxReadBytesPerFile);
      const toRead = Math.min(perFileCap, remaining);
      let truncated = false;
      if (st.size > limits.maxReadBytesPerFile) {
        truncated = true;
        recordTruncation("max-file-bytes");
      }
      if (perFileCap > remaining) {
        truncated = true;
        recordTruncation("max-total-bytes");
      }

      const buf = Buffer.alloc(toRead);
      let offset = 0;
      while (offset < toRead) {
        const bytes = readSync(fd, buf, offset, toRead - offset, offset);
        if (bytes === 0) break;
        offset += bytes;
      }
      stats.filesRead++;
      stats.bytesRead += offset;
      return {
        content: buf.subarray(0, offset).toString("utf8"),
        truncated,
      };
    } catch {
      return { content: "", truncated: false, readFailed: true };
    } finally {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // ignore close errors
        }
      }
    }
  };

  const rootAccumulators = new Map<string, RootAccumulator>();
  const helmChartRoots = new Set<string>();
  const visitedRealDirs = new Set<string>([workspaceRealRoot]);
  const migrationSqlFilesByRoot = new Map<string, string[]>();

  const isInsideHelmTemplates = (relDir: string): boolean => {
    for (const chartRoot of helmChartRoots) {
      const templatesPrefix =
        chartRoot === "." ? "templates" : `${chartRoot}/templates`;
      if (
        relDir === templatesPrefix ||
        relDir.startsWith(`${templatesPrefix}/`)
      ) {
        return true;
      }
    }
    return false;
  };

  const inspectFile = (fullPath: string, relDir: string, fileName: string): void => {
    const relPath = relDir === "." ? fileName : `${relDir}/${fileName}`;
    const lowerName = fileName.toLowerCase();

    if (isSensitiveFilename(fileName)) {
      stats.skippedSensitiveFiles++;
      return;
    }

    // 1. GitHub Actions workflows (existence only)
    const ghOwner = resolveGithubActionsOwnerRoot(relDir);
    if (ghOwner !== null && (lowerName.endsWith(".yml") || lowerName.endsWith(".yaml"))) {
      const acc = getOrCreateRoot(rootAccumulators, ghOwner);
      addEvidence(acc, "github-actions", {
        path: relPath,
        kind: "ci-workflow",
        detail: "Found GitHub Actions workflow file",
        strength: "strong",
      });
      return;
    }

    // 2. GitLab CI & Bitbucket Pipelines (existence only)
    if (fileName === ".gitlab-ci.yml") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      addEvidence(acc, "gitlab-ci", {
        path: relPath,
        kind: "ci-workflow",
        detail: "Found GitLab CI pipeline (.gitlab-ci.yml)",
        strength: "strong",
      });
      return;
    }
    if (fileName === "bitbucket-pipelines.yml") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      addEvidence(acc, "bitbucket-pipelines", {
        path: relPath,
        kind: "ci-workflow",
        detail: "Found Bitbucket Pipelines config (bitbucket-pipelines.yml)",
        strength: "strong",
      });
      return;
    }

    // 3. Supabase files
    const supabaseOwner = resolveSupabaseOwnerRoot(relDir);
    if (supabaseOwner !== null) {
      const acc = getOrCreateRoot(rootAccumulators, supabaseOwner);
      acc.hasSupabaseDir = true;
      if (
        (relDir === "supabase" || relDir.endsWith("/supabase")) &&
        fileName === "config.toml"
      ) {
        const read = readBoundedFile(fullPath);
        if (read && !read.readFailed) {
          acc.hasSupabaseConfig = true;
          addEvidence(acc, "supabase", {
            path: relPath,
            kind: "config",
            detail: "Found Supabase configuration (supabase/config.toml)",
            strength: "strong",
          });
          if (read.truncated) {
            addAmbiguity(acc, {
              code: "truncated-manifest",
              root: supabaseOwner,
              capabilities: ["supabase"],
              reason: `File "${relPath}" exceeded bounded read limit and was partially inspected.`,
              evidencePaths: [relPath],
              resolutionHint: `Confirm Supabase configuration explicitly with --override ${supabaseOwner}:enable:supabase.`,
            });
          }
        }
        return;
      }
      if (
        (relDir === "supabase/migrations" ||
          relDir.endsWith("/supabase/migrations")) &&
        lowerName.endsWith(".sql")
      ) {
        acc.supabaseMigrationPaths.push(relPath);
        return;
      }
    }

    // 4. Non-Supabase SQL migrations (deferred bounded SQL inspection after walk)
    const migOwner = resolveNonSupabaseMigrationOwnerRoot(relDir);
    if (migOwner !== null && lowerName.endsWith(".sql")) {
      const list = migrationSqlFilesByRoot.get(migOwner) ?? [];
      list.push(fullPath);
      migrationSqlFilesByRoot.set(migOwner, list);
      return;
    }

    // 5. Alembic versions
    const alembicOwner = resolveAlembicVersionsOwnerRoot(relDir);
    if (alembicOwner !== null && lowerName.endsWith(".py")) {
      const acc = getOrCreateRoot(rootAccumulators, alembicOwner);
      acc.hasAlembic = true;
      if (acc.alembicPaths.length < 3) {
        acc.alembicPaths.push(relPath);
      }
      return;
    }

    // 6. Prisma schema
    const prismaOwner = resolvePrismaOwnerRoot(relDir);
    if (prismaOwner !== null && fileName === "schema.prisma") {
      const read = readBoundedFile(fullPath);
      if (read && !read.readFailed) {
        if (/\bprovider\s*=\s*["']postgres(?:ql)?["']/i.test(read.content)) {
          const acc = getOrCreateRoot(rootAccumulators, prismaOwner);
          acc.hasPostgresStrongMarker = true;
          addEvidence(acc, "postgresql", {
            path: relPath,
            kind: "config",
            detail: 'Prisma datasource declares provider "postgresql"',
            strength: "strong",
          });
        }
      }
      return;
    }

    // 7. Node.js & Next.js
    if (fileName === "package.json") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      acc.hasPackageJson = true;
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;

      if (read.truncated) {
        addEvidence(acc, "node", {
          path: relPath,
          kind: "manifest",
          detail: "Found package.json (exceeded bounded read limit)",
          strength: "moderate",
        });
        addAmbiguity(acc, {
          code: "truncated-manifest",
          root: relDir,
          capabilities: ["node"],
          reason: `Manifest "${relPath}" exceeded the bounded read limit (${limits.maxReadBytesPerFile} bytes) and could not be fully parsed.`,
          evidencePaths: [relPath],
          resolutionHint: `Confirm frameworks for "${relDir}" via explicit root overrides (e.g. --override ${relDir}:enable:node).`,
        });
        return;
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(read.content);
      } catch {
        addEvidence(acc, "node", {
          path: relPath,
          kind: "manifest",
          detail: "Found malformed package.json (invalid JSON)",
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "malformed-manifest",
          root: relDir,
          capabilities: ["node"],
          reason: `Manifest "${relPath}" is not valid JSON.`,
          evidencePaths: [relPath],
          resolutionHint: `Fix JSON syntax in "${relPath}" or override root capabilities explicitly.`,
        });
        return;
      }

      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        addEvidence(acc, "node", {
          path: relPath,
          kind: "manifest",
          detail: "Found malformed package.json (expected JSON object)",
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "malformed-manifest",
          root: relDir,
          capabilities: ["node"],
          reason: `Manifest "${relPath}" must be a JSON object.`,
          evidencePaths: [relPath],
          resolutionHint: `Fix "${relPath}" or override root capabilities explicitly.`,
        });
        return;
      }

      addEvidence(acc, "node", {
        path: relPath,
        kind: "manifest",
        detail: "Found package.json manifest",
        strength: "strong",
      });

      const obj = parsed as Record<string, unknown>;
      const depNames = new Set<string>();
      for (const field of [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
      ]) {
        const block = obj[field];
        if (block && typeof block === "object" && !Array.isArray(block)) {
          for (const depName of Object.keys(block as Record<string, unknown>)) {
            depNames.add(depName);
          }
        }
      }

      if (depNames.has("next")) {
        acc.hasNextDep = true;
        addEvidence(acc, "nextjs", {
          path: relPath,
          kind: "manifest",
          detail: 'Declares "next" dependency in package.json',
          strength: "strong",
        });
      }

      const supabasePkgs = [...depNames]
        .filter((d) => NODE_SUPABASE_PACKAGES.has(d))
        .sort(compareStrings);
      for (const pkg of supabasePkgs) {
        acc.hasSupabaseClientDep = true;
        addEvidence(acc, "supabase", {
          path: relPath,
          kind: "manifest",
          detail: `Declares Supabase package "${pkg}" in package.json`,
          strength: "moderate",
        });
      }

      const pgPkgs = [...depNames]
        .filter((d) => NODE_POSTGRES_PACKAGES.has(d))
        .sort(compareStrings);
      for (const pkg of pgPkgs) {
        acc.hasPostgresDriverOrCompose = true;
        addEvidence(acc, "postgresql", {
          path: relPath,
          kind: "manifest",
          detail: `Declares PostgreSQL client "${pkg}" in package.json`,
          strength: "moderate",
        });
      }
      return;
    }

    if (NODE_LOCKFILES.has(fileName)) {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      acc.hasNodeLockfile = true;
      addEvidence(acc, "node", {
        path: relPath,
        kind: "lockfile",
        detail: `Found Node lockfile (${fileName})`,
        strength: "moderate",
      });
      return;
    }

    if (NEXT_CONFIG_FILES.has(fileName)) {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      acc.hasNextConfig = true;
      addEvidence(acc, "nextjs", {
        path: relPath,
        kind: "config",
        detail: `Found Next.js config (${fileName}, not executed)`,
        strength: "moderate",
      });
      return;
    }

    // 8. Python & FastAPI
    if (
      fileName === "pyproject.toml" ||
      fileName === "Pipfile" ||
      fileName === "setup.cfg" ||
      isRequirementsFile(fileName, relDir)
    ) {
      const ownerRoot = isRequirementsFile(fileName, relDir)
        ? resolveRequirementsOwnerRoot(relDir)
        : relDir;
      const acc = getOrCreateRoot(rootAccumulators, ownerRoot);
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;

      addEvidence(acc, "python", {
        path: relPath,
        kind: "manifest",
        detail: `Found Python manifest (${fileName})`,
        strength: "strong",
      });

      if (read.truncated) {
        addAmbiguity(acc, {
          code: "truncated-manifest",
          root: ownerRoot,
          capabilities: ["python"],
          reason: `Manifest "${relPath}" exceeded bounded read limit and dependencies may be incomplete.`,
          evidencePaths: [relPath],
          resolutionHint: `Confirm Python frameworks explicitly with --override ${ownerRoot}:enable:fastapi (if applicable).`,
        });
      }

      const deps =
        fileName === "pyproject.toml"
          ? parsePyprojectDependencies(read.content)
          : fileName === "Pipfile"
            ? parsePipfileDependencies(read.content)
            : fileName === "setup.cfg"
              ? parseSetupCfgDependencies(read.content)
              : parsePythonRequirements(read.content);

      if (deps.includes("fastapi")) {
        addEvidence(acc, "fastapi", {
          path: relPath,
          kind: "manifest",
          detail: `Declares "fastapi" dependency in ${fileName}`,
          strength: "strong",
        });
      }

      for (const dep of deps) {
        if (PYTHON_POSTGRES_PACKAGES.has(dep)) {
          acc.hasPostgresDriverOrCompose = true;
          addEvidence(acc, "postgresql", {
            path: relPath,
            kind: "manifest",
            detail: `Declares PostgreSQL driver "${dep}" in ${fileName}`,
            strength: "moderate",
          });
        } else if (dep === "supabase") {
          acc.hasSupabaseClientDep = true;
          addEvidence(acc, "supabase", {
            path: relPath,
            kind: "manifest",
            detail: `Declares "supabase" dependency in ${fileName}`,
            strength: "moderate",
          });
        }
      }
      return;
    }

    if (fileName === "setup.py") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      addEvidence(acc, "python", {
        path: relPath,
        kind: "manifest",
        detail: "Found setup.py (not executed)",
        strength: "moderate",
      });
      return;
    }

    if (PYTHON_LOCKFILES.has(fileName)) {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      addEvidence(acc, "python", {
        path: relPath,
        kind: "lockfile",
        detail: `Found Python lockfile (${fileName})`,
        strength: "moderate",
      });
      return;
    }

    if (fileName === "alembic.ini") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      acc.hasAlembic = true;
      acc.alembicPaths.push(relPath);
      return;
    }

    // 9. Go
    if (fileName === "go.mod") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      acc.hasGoMod = true;
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;

      if (!/^\s*module\s+\S+/m.test(read.content)) {
        addEvidence(acc, "go", {
          path: relPath,
          kind: "manifest",
          detail: "Found malformed go.mod (missing module declaration)",
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "malformed-manifest",
          root: relDir,
          capabilities: ["go"],
          reason: `File "${relPath}" does not contain a valid Go module declaration.`,
          evidencePaths: [relPath],
          resolutionHint: `Fix "${relPath}" or set an explicit root override.`,
        });
        return;
      }

      addEvidence(acc, "go", {
        path: relPath,
        kind: "manifest",
        detail: "Found Go module manifest (go.mod)",
        strength: "strong",
      });

      for (const pgMod of GO_POSTGRES_MODULES) {
        if (read.content.includes(pgMod)) {
          acc.hasPostgresDriverOrCompose = true;
          addEvidence(acc, "postgresql", {
            path: relPath,
            kind: "manifest",
            detail: `Declares Go PostgreSQL driver "${pgMod}" in go.mod`,
            strength: "moderate",
          });
        }
      }
      return;
    }

    if (fileName === "go.sum") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      acc.hasGoSum = true;
      addEvidence(acc, "go", {
        path: relPath,
        kind: "lockfile",
        detail: "Found Go checksum file (go.sum)",
        strength: "moderate",
      });
      return;
    }

    if (fileName === "go.work") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      const read = readBoundedFile(fullPath);
      if (read && !read.readFailed && /^\s*(go\s+\d|use\b)/m.test(read.content)) {
        addEvidence(acc, "go", {
          path: relPath,
          kind: "manifest",
          detail: "Found Go workspace file (go.work)",
          strength: "moderate",
        });
      }
      return;
    }

    // 10. Docker & Compose
    if (isDockerfileName(fileName)) {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;
      if (/^\s*FROM\s+\S+/im.test(read.content)) {
        addEvidence(acc, "docker", {
          path: relPath,
          kind: "dockerfile",
          detail: `Found container build file (${fileName})`,
          strength: "strong",
        });
      } else {
        addEvidence(acc, "docker", {
          path: relPath,
          kind: "dockerfile",
          detail: `Found malformed ${fileName} (missing FROM instruction)`,
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "malformed-manifest",
          root: relDir,
          capabilities: ["docker"],
          reason: `File "${relPath}" does not contain a FROM instruction.`,
          evidencePaths: [relPath],
          resolutionHint: `Verify "${relPath}" or override explicitly with --override ${relDir}:enable:docker.`,
        });
      }
      return;
    }

    if (isComposeFilename(fileName)) {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;

      if (/^services\s*:/m.test(read.content)) {
        addEvidence(acc, "docker", {
          path: relPath,
          kind: "compose",
          detail: `Found Compose manifest (${fileName})`,
          strength: "strong",
        });

        // Inspect only image references (never environment/secret values)
        const imageRegex = /^\s+image\s*:\s*["']?([A-Za-z0-9._:/-]+)["']?/gm;
        let imgMatch: RegExpExecArray | null;
        while ((imgMatch = imageRegex.exec(read.content)) !== null) {
          const image = (imgMatch[1] ?? "").toLowerCase();
          if (
            /(?:^|\/)(?:postgres|postgresql|postgis|timescaledb)(?::|$)/.test(
              image,
            ) ||
            image.includes("supabase/postgres")
          ) {
            acc.hasPostgresDriverOrCompose = true;
            addEvidence(acc, "postgresql", {
              path: relPath,
              kind: "compose",
              detail: `Compose service references a PostgreSQL container image`,
              strength: "moderate",
            });
            break;
          }
        }
      } else {
        addEvidence(acc, "docker", {
          path: relPath,
          kind: "compose",
          detail: `Found Compose-named file (${fileName}) without a top-level "services:" block`,
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "ambiguous-compose-file",
          root: relDir,
          capabilities: ["docker"],
          reason: `File "${relPath}" is named like a Compose manifest but lacks a top-level "services:" block.`,
          evidencePaths: [relPath],
          resolutionHint: `Confirm with --override ${relDir}:enable:docker or suppress with --override ${relDir}:disable:docker.`,
        });
      }
      return;
    }

    // 11. Helm chart
    if (fileName === "Chart.yaml" || fileName === "Chart.yml") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;

      const hasApiVersion = /^apiVersion\s*:\s*\S+/m.test(read.content);
      const hasName = /^name\s*:\s*\S+/m.test(read.content);
      if (hasApiVersion && hasName) {
        helmChartRoots.add(relDir);
        addEvidence(acc, "helm", {
          path: relPath,
          kind: "helm",
          detail: `Found Helm chart metadata (${fileName})`,
          strength: "strong",
        });
      } else {
        addEvidence(acc, "helm", {
          path: relPath,
          kind: "helm",
          detail: `Found malformed ${fileName} (missing apiVersion/name)`,
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "malformed-manifest",
          root: relDir,
          capabilities: ["helm"],
          reason: `File "${relPath}" is missing required Helm chart fields (apiVersion/name).`,
          evidencePaths: [relPath],
          resolutionHint: `Fix "${relPath}" or override explicitly with --override ${relDir}:enable:helm.`,
        });
      }
      return;
    }

    // 12. Terraform
    if (lowerName.endsWith(".tf")) {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;
      if (
        /^\s*(terraform|provider|resource|module|data|variable|output|locals)\b/m.test(
          read.content,
        )
      ) {
        addEvidence(acc, "terraform", {
          path: relPath,
          kind: "terraform",
          detail: `Found Terraform HCL configuration (${fileName})`,
          strength: "strong",
        });
      } else {
        addEvidence(acc, "terraform", {
          path: relPath,
          kind: "terraform",
          detail: `Found Terraform file (${fileName}) without recognized HCL blocks`,
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "malformed-manifest",
          root: relDir,
          capabilities: ["terraform"],
          reason: `Terraform file "${relPath}" contains no recognized HCL block declarations.`,
          evidencePaths: [relPath],
          resolutionHint: `Verify "${relPath}" or override explicitly with --override ${relDir}:enable:terraform.`,
        });
      }
      return;
    }

    if (lowerName.endsWith(".tf.json")) {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;
      try {
        const parsed = JSON.parse(read.content) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          const keys = Object.keys(parsed as Record<string, unknown>);
          const hasTfKey = keys.some((k) =>
            [
              "terraform",
              "provider",
              "resource",
              "module",
              "data",
              "variable",
              "output",
              "locals",
            ].includes(k),
          );
          if (hasTfKey) {
            addEvidence(acc, "terraform", {
              path: relPath,
              kind: "terraform",
              detail: `Found Terraform JSON configuration (${fileName})`,
              strength: "strong",
            });
            return;
          }
        }
      } catch {
        // handled below
      }
      addEvidence(acc, "terraform", {
        path: relPath,
        kind: "terraform",
        detail: `Found malformed Terraform JSON (${fileName})`,
        strength: "weak",
      });
      addAmbiguity(acc, {
        code: "malformed-manifest",
        root: relDir,
        capabilities: ["terraform"],
        reason: `Terraform JSON file "${relPath}" is invalid or contains no Terraform top-level blocks.`,
        evidencePaths: [relPath],
        resolutionHint: `Fix "${relPath}" or override explicitly with --override ${relDir}:enable:terraform.`,
      });
      return;
    }

    if (fileName === ".terraform.lock.hcl") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      addEvidence(acc, "terraform", {
        path: relPath,
        kind: "lockfile",
        detail: "Found Terraform dependency lockfile (.terraform.lock.hcl)",
        strength: "moderate",
      });
      return;
    }

    // 13. Kubernetes manifests & Kustomize
    if (fileName === "kustomization.yaml" || fileName === "kustomization.yml") {
      const acc = getOrCreateRoot(rootAccumulators, relDir);
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;
      if (
        /^resources\s*:/m.test(read.content) ||
        /^apiVersion\s*:\s*kustomize\.config\.k8s\.io/m.test(read.content) ||
        /^kind\s*:\s*Kustomization\b/m.test(read.content)
      ) {
        addEvidence(acc, "kubernetes", {
          path: relPath,
          kind: "kubernetes",
          detail: `Found Kustomize manifest (${fileName})`,
          strength: "strong",
        });
      } else {
        addAmbiguity(acc, {
          code: "ambiguous-kubernetes-manifest",
          root: relDir,
          capabilities: ["kubernetes"],
          reason: `File "${relPath}" does not declare Kustomize resources or apiVersion/kind.`,
          evidencePaths: [relPath],
          resolutionHint: `Confirm with --override ${relDir}:enable:kubernetes or suppress with --override ${relDir}:disable:kubernetes.`,
        });
      }
      return;
    }

    if (
      (lowerName.endsWith(".yml") || lowerName.endsWith(".yaml")) &&
      !lowerName.startsWith("values") &&
      !NODE_LOCKFILES.has(fileName) &&
      !isInsideHelmTemplates(relDir)
    ) {
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) return;

      const hasHelmTemplateSyntax = /\{\{[- ]?\s*\.Values\b|\{\{[- ]?\s*include\b/.test(
        read.content,
      );
      if (hasHelmTemplateSyntax) {
        const acc = getOrCreateRoot(rootAccumulators, relDir);
        addEvidence(acc, "kubernetes", {
          path: relPath,
          kind: "kubernetes",
          detail: `Found Helm-templated YAML (${fileName}) outside a Chart.yaml directory`,
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "ambiguous-kubernetes-manifest",
          root: relDir,
          capabilities: ["kubernetes", "helm"],
          reason: `YAML file "${relPath}" contains Helm template expressions without an enclosing Chart.yaml.`,
          evidencePaths: [relPath],
          resolutionHint: `Confirm workload type with --override ${relDir}:enable:helm or --override ${relDir}:enable:kubernetes.`,
        });
        return;
      }

      const docs = read.content.split(/^---\s*$/m);
      let matchedStrong = false;
      let sawPartialApiOrKind = false;
      for (const doc of docs) {
        const apiMatch = /^apiVersion\s*:\s*["']?([A-Za-z0-9./-]+)["']?/m.exec(doc);
        const kindMatch = /^kind\s*:\s*["']?([A-Za-z0-9]+)["']?/m.exec(doc);
        if (apiMatch?.[1] && kindMatch?.[1]) {
          if (KUBERNETES_KINDS.has(kindMatch[1])) {
            const acc = getOrCreateRoot(rootAccumulators, relDir);
            addEvidence(acc, "kubernetes", {
              path: relPath,
              kind: "kubernetes",
              detail: `Found Kubernetes ${kindMatch[1]} manifest (apiVersion: ${apiMatch[1]})`,
              strength: "strong",
            });
            matchedStrong = true;
          }
        } else if (apiMatch?.[1] || kindMatch?.[1]) {
          sawPartialApiOrKind = true;
        }
      }

      if (!matchedStrong && sawPartialApiOrKind) {
        const dirBase = basename(relDir).toLowerCase();
        if (KUBERNETES_HINT_DIRS.has(dirBase)) {
          const acc = getOrCreateRoot(rootAccumulators, relDir);
          addEvidence(acc, "kubernetes", {
            path: relPath,
            kind: "kubernetes",
            detail: `Incomplete Kubernetes-like YAML (${fileName})`,
            strength: "weak",
          });
          addAmbiguity(acc, {
            code: "ambiguous-kubernetes-manifest",
            root: relDir,
            capabilities: ["kubernetes"],
            reason: `YAML file "${relPath}" declares only one of apiVersion or kind.`,
            evidencePaths: [relPath],
            resolutionHint: `Confirm with --override ${relDir}:enable:kubernetes or suppress with --override ${relDir}:disable:kubernetes.`,
          });
        }
      }
    }
  };

  // Bounded deterministic DFS walk
  const walk = (dirPath: string, depth: number): void => {
    if (stats.directoriesVisited >= limits.maxDirectories) {
      recordTruncation("max-directories");
      return;
    }
    stats.directoriesVisited++;

    const relDir = toPosixRelative(workspaceRealRoot, dirPath);

    if (relDir === "supabase" || relDir.endsWith("/supabase")) {
      const owner = resolveSupabaseOwnerRoot(relDir);
      if (owner !== null) {
        const acc = getOrCreateRoot(rootAccumulators, owner);
        acc.hasSupabaseDir = true;
      }
    }

    let entries: Dirent[];
    try {
      entries = readdirSync(dirPath, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => compareStrings(a.name, b.name));

    // Pre-pass for files directly in this directory so Chart.yaml marks Helm roots before visiting templates/
    const subdirs: Array<{ fullPath: string; relPath: string; name: string }> =
      [];

    for (const entry of entries) {
      const name = entry.name;
      const fullPath = join(dirPath, name);
      const relPath = relDir === "." ? name : `${relDir}/${name}`;

      if (customIgnoreSet.has(relPath) || ignoredSubtreeRoots.has(relPath)) {
        if (entry.isDirectory()) {
          stats.skippedIgnoredDirs++;
        }
        continue;
      }

      const isDir = entry.isDirectory();
      const isFile = entry.isFile();

      if (entry.isSymbolicLink()) {
        let realTarget: string;
        try {
          realTarget = realpathSync(fullPath);
        } catch {
          stats.skippedOutsideWorkspace++;
          continue;
        }
        if (!isInsideRealRoot(realTarget, workspaceRealRoot)) {
          stats.skippedOutsideWorkspace++;
          continue;
        }
        // A manifest alias could otherwise expose a sensitive file or an ignored tree.
        // Discover internal targets only through their original workspace paths.
        continue;
      } else if (isDir) {
        // Track canonical path for non-symlink directories as well
        try {
          const st = lstatSync(fullPath);
          if (st.isSymbolicLink()) {
            stats.skippedOutsideWorkspace++;
            continue;
          }
          visitedRealDirs.add(realpathSync(fullPath));
        } catch {
          continue;
        }
      }

      if (isDir) {
        if (isIgnoredDirName(name)) {
          stats.skippedIgnoredDirs++;
          continue;
        }
        subdirs.push({ fullPath, relPath, name });
        continue;
      }

      if (isFile) {
        if (stats.filesVisited >= limits.maxFiles) {
          recordTruncation("max-files");
          continue;
        }
        stats.filesVisited++;
        inspectFile(fullPath, relDir, name);
      }
    }

    // Record Helm templates directory evidence if this dir is a Helm chart root
    if (helmChartRoots.has(relDir)) {
      const hasTemplatesDir = subdirs.some((d) => d.name === "templates");
      if (hasTemplatesDir) {
        const acc = getOrCreateRoot(rootAccumulators, relDir);
        const tplPath = relDir === "." ? "templates" : `${relDir}/templates`;
        addEvidence(acc, "helm", {
          path: tplPath,
          kind: "helm",
          detail: "Found Helm templates/ directory",
          strength: "moderate",
        });
      }
    }

    if (depth >= limits.maxDepth) {
      if (subdirs.length > 0) {
        recordTruncation("max-depth");
      }
      return;
    }

    for (const sub of subdirs) {
      walk(sub.fullPath, depth + 1);
    }
  };

  walk(workspaceRealRoot, 0);

  // Bounded SQL migration inspection (non-Supabase migrations)
  for (const ownerRoot of [...migrationSqlFilesByRoot.keys()].sort(compareRoots)) {
    const sqlFiles = [...(migrationSqlFilesByRoot.get(ownerRoot) ?? [])].sort(
      compareStrings,
    );
    const acc = getOrCreateRoot(rootAccumulators, ownerRoot);
    const toInspect = sqlFiles.slice(0, MAX_SQL_MIGRATIONS_TO_INSPECT_PER_ROOT);

    for (const fullPath of toInspect) {
      const relPath = toPosixRelative(workspaceRealRoot, fullPath);
      const read = readBoundedFile(fullPath);
      if (!read || read.readFailed) continue;

      const hasPgSyntax = POSTGRES_SQL_MARKERS.some((re) =>
        re.test(read.content),
      );
      if (hasPgSyntax) {
        acc.hasPostgresStrongMarker = true;
        acc.pgMigrationSqlPaths.push(relPath);
      } else if (/\bCREATE\s+TABLE\b|\bALTER\s+TABLE\b/i.test(read.content)) {
        acc.genericMigrationSqlPaths.push(relPath);
      }
    }
  }

  // Ensure "." root always exists in accumulators (so native-secrets is offered even on empty repos)
  getOrCreateRoot(rootAccumulators, ".");

  // Ensure every overridden root exists in accumulators
  for (const ovRoot of overridesByRoot.keys()) {
    getOrCreateRoot(rootAccumulators, ovRoot);
  }

  // Finalize per-root capabilities, ambiguities, overrides, and suggestions
  const detectedRoots: DetectedRoot[] = [];

  for (const root of [...rootAccumulators.keys()].sort(compareRoots)) {
    const acc = rootAccumulators.get(root)!;
    const override = overridesByRoot.get(root);

    if (override?.ignore) {
      detectedRoots.push({
        root,
        ignored: true,
        capabilities: [],
        ambiguities: [],
        suggestions: [],
      });
      continue;
    }

    // Post-walk cross-artifact evidence synthesis for this root
    if (acc.supabaseMigrationPaths.length > 0) {
      const sortedPaths = [...acc.supabaseMigrationPaths].sort(compareStrings);
      const samplePath = sortedPaths[0]!;
      addEvidence(acc, "supabase", {
        path: samplePath,
        kind: "migration",
        detail: `Found ${sortedPaths.length} SQL migration file(s) under supabase/migrations`,
        strength: "strong",
      });
    }

    if (acc.hasSupabaseDir && !acc.hasSupabaseConfig && acc.supabaseMigrationPaths.length === 0) {
      const supabaseDirPath = root === "." ? "supabase" : `${root}/supabase`;
      addEvidence(acc, "supabase", {
        path: supabaseDirPath,
        kind: "config",
        detail: "Found empty or incomplete supabase/ directory without config.toml or migrations",
        strength: "weak",
      });
      addAmbiguity(acc, {
        code: "incomplete-supabase-directory",
        root,
        capabilities: ["supabase"],
        reason: `Directory "${supabaseDirPath}" exists without config.toml or SQL migrations.`,
        evidencePaths: [supabaseDirPath],
        resolutionHint: `Confirm with --override ${root}:enable:supabase or suppress with --override ${root}:disable:supabase.`,
      });
    }

    if (
      acc.hasSupabaseClientDep &&
      !acc.hasSupabaseConfig &&
      acc.supabaseMigrationPaths.length === 0
    ) {
      const evPaths = (acc.evidenceByCap.get("supabase") ?? []).map(
        (e) => e.path,
      );
      addAmbiguity(acc, {
        code: "supabase-client-without-local-project",
        root,
        capabilities: ["supabase"],
        reason:
          "Supabase client dependency is declared without local supabase/config.toml or supabase/migrations; cannot confirm whether local RLS checks apply.",
        evidencePaths: evPaths,
        resolutionHint: `Confirm local Supabase scope with --override ${root}:enable:supabase or suppress with --override ${root}:disable:supabase.`,
      });
    }

    // PostgreSQL SQL migrations & Alembic resolution
    if (acc.pgMigrationSqlPaths.length > 0) {
      const sortedPg = [...acc.pgMigrationSqlPaths].sort(compareStrings);
      addEvidence(acc, "postgresql", {
        path: sortedPg[0]!,
        kind: "migration",
        detail: `Found ${sortedPg.length} PostgreSQL SQL migration file(s)`,
        strength: "strong",
      });
    }

    if (acc.genericMigrationSqlPaths.length > 0) {
      const sortedGen = [...acc.genericMigrationSqlPaths].sort(compareStrings);
      if (acc.hasPostgresDriverOrCompose || acc.hasPostgresStrongMarker) {
        addEvidence(acc, "postgresql", {
          path: sortedGen[0]!,
          kind: "migration",
          detail: `Found ${sortedGen.length} SQL migration file(s) alongside PostgreSQL driver/service evidence`,
          strength: "strong",
        });
      } else {
        addEvidence(acc, "postgresql", {
          path: sortedGen[0]!,
          kind: "migration",
          detail: `Found ${sortedGen.length} SQL migration file(s) with unconfirmed SQL dialect`,
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "ambiguous-sql-dialect",
          root,
          capabilities: ["postgresql"],
          reason:
            "SQL migrations were found without PostgreSQL-specific syntax, driver, or service evidence (dialect may be PostgreSQL, MySQL, or SQLite).",
          evidencePaths: sortedGen,
          resolutionHint: `Confirm with --override ${root}:enable:postgresql or suppress with --override ${root}:disable:postgresql.`,
        });
      }
    }

    if (acc.hasAlembic) {
      const sortedAlembic = [...acc.alembicPaths].sort(compareStrings);
      const alembicPath = sortedAlembic[0] ?? (root === "." ? "alembic.ini" : `${root}/alembic.ini`);
      if (acc.hasPostgresDriverOrCompose || acc.hasPostgresStrongMarker) {
        addEvidence(acc, "postgresql", {
          path: alembicPath,
          kind: "migration",
          detail: "Found Alembic migration setup alongside PostgreSQL driver/service evidence",
          strength: "strong",
        });
      } else {
        addEvidence(acc, "postgresql", {
          path: alembicPath,
          kind: "migration",
          detail: "Found Alembic migration setup without confirmed database dialect",
          strength: "weak",
        });
        addAmbiguity(acc, {
          code: "ambiguous-sql-dialect",
          root,
          capabilities: ["postgresql"],
          reason:
            "Alembic migration files were found without a confirmed PostgreSQL driver or service.",
          evidencePaths: sortedAlembic,
          resolutionHint: `Confirm with --override ${root}:enable:postgresql or suppress with --override ${root}:disable:postgresql.`,
        });
      }
    }

    // Corroborated PostgreSQL: multiple independent moderate signals (e.g. driver + compose postgres) -> strong
    const pgEvidence = acc.evidenceByCap.get("postgresql") ?? [];
    if (
      !pgEvidence.some((e) => e.strength === "strong") &&
      pgEvidence.some((e) => e.kind === "manifest") &&
      pgEvidence.some((e) => e.kind === "compose")
    ) {
      addEvidence(acc, "postgresql", {
        path: pgEvidence[0]!.path,
        kind: "config",
        detail: "Corroborated PostgreSQL driver and Compose service on the same root",
        strength: "strong",
      });
    }

    // Incomplete manifests ambiguities
    if (acc.hasNodeLockfile && !acc.hasPackageJson) {
      const evPaths = (acc.evidenceByCap.get("node") ?? []).map((e) => e.path);
      addAmbiguity(acc, {
        code: "incomplete-manifest",
        root,
        capabilities: ["node"],
        reason: "Found Node lockfile without a sibling package.json manifest.",
        evidencePaths: evPaths,
        resolutionHint: `Confirm with --override ${root}:enable:node or suppress with --override ${root}:disable:node.`,
      });
    }

    if (acc.hasNextConfig && !acc.hasNextDep) {
      const evPaths = (acc.evidenceByCap.get("nextjs") ?? []).map((e) => e.path);
      addAmbiguity(acc, {
        code: "incomplete-manifest",
        root,
        capabilities: ["nextjs"],
        reason: 'Found Next.js config file without a matching "next" dependency in package.json.',
        evidencePaths: evPaths,
        resolutionHint: `Confirm with --override ${root}:enable:nextjs or suppress with --override ${root}:disable:nextjs.`,
      });
    }

    if (acc.hasGoSum && !acc.hasGoMod) {
      const evPaths = (acc.evidenceByCap.get("go") ?? []).map((e) => e.path);
      addAmbiguity(acc, {
        code: "incomplete-manifest",
        root,
        capabilities: ["go"],
        reason: "Found go.sum without a sibling go.mod manifest.",
        evidencePaths: evPaths,
        resolutionHint: `Confirm with --override ${root}:enable:go or suppress with --override ${root}:disable:go.`,
      });
    }

    // Determine capabilities before applying overrides
    const ambiguousCapsOnRoot = new Set<CapabilityId>();
    for (const amb of acc.ambiguities) {
      if (
        amb.code === "ambiguous-sql-dialect" ||
        amb.code === "supabase-client-without-local-project" ||
        amb.code === "incomplete-supabase-directory" ||
        amb.code === "ambiguous-compose-file" ||
        amb.code === "ambiguous-kubernetes-manifest" ||
        amb.code === "incomplete-manifest"
      ) {
        for (const c of amb.capabilities) {
          // Only mark a capability ambiguous if it does not already have strong evidence
          const evList = acc.evidenceByCap.get(c) ?? [];
          if (!evList.some((e) => e.strength === "strong")) {
            ambiguousCapsOnRoot.add(c);
          }
        }
      }
    }

    // Build DetectedCapability records and apply explicit root overrides
    const allCapIds = new Set<CapabilityId>(acc.evidenceByCap.keys());
    if (override) {
      for (const c of override.enable) allCapIds.add(c);
      for (const c of override.disable) allCapIds.add(c);
    }

    const enabledOverrideSet = new Set<CapabilityId>(override?.enable ?? []);
    const disabledOverrideSet = new Set<CapabilityId>(override?.disable ?? []);

    const capabilities: DetectedCapability[] = [];
    for (const capId of [...allCapIds].sort(compareStrings)) {
      const rawEvidence = [...(acc.evidenceByCap.get(capId) ?? [])];
      if (enabledOverrideSet.has(capId)) {
        rawEvidence.push({
          path: root,
          kind: "override",
          detail: override?.reason
            ? `Explicitly enabled via root override (${override.reason})`
            : "Explicitly enabled via root override",
          strength: "strong",
        });
        capabilities.push({
          id: capId,
          category: CAPABILITY_CATEGORY[capId],
          status: "enabled-override",
          confidence: "high",
          overridden: true,
          evidence: sortEvidence(rawEvidence),
        });
        continue;
      }

      if (disabledOverrideSet.has(capId)) {
        rawEvidence.push({
          path: root,
          kind: "override",
          detail: override?.reason
            ? `Explicitly disabled via root override (${override.reason})`
            : "Explicitly disabled via root override",
          strength: "strong",
        });
        capabilities.push({
          id: capId,
          category: CAPABILITY_CATEGORY[capId],
          status: "disabled-override",
          confidence: confidenceFromEvidence(
            acc.evidenceByCap.get(capId) ?? [],
          ),
          overridden: true,
          evidence: sortEvidence(rawEvidence),
        });
        continue;
      }

      const sortedEv = sortEvidence(rawEvidence);
      const confidence = confidenceFromEvidence(sortedEv);
      const isAmbiguous = ambiguousCapsOnRoot.has(capId) || confidence === "low";

      capabilities.push({
        id: capId,
        category: CAPABILITY_CATEGORY[capId],
        status: isAmbiguous ? "ambiguous" : "detected",
        confidence,
        overridden: false,
        evidence: sortedEv,
      });
    }

    // Filter out ambiguities resolved by explicit overrides
    let resolvedAmbiguities = acc.ambiguities.filter((amb) => {
      if (amb.capabilities.length === 0) return true;
      const allResolved = amb.capabilities.every(
        (c) => enabledOverrideSet.has(c) || disabledOverrideSet.has(c),
      );
      return !allResolved;
    });

    // Check multiple active CI providers on the same root (after overrides)
    const activeCiCaps = capabilities.filter(
      (c) =>
        CAPABILITY_CATEGORY[c.id] === "ci" &&
        (c.status === "detected" || c.status === "enabled-override"),
    );
    if (activeCiCaps.length > 1) {
      const ciIds = activeCiCaps.map((c) => c.id).sort(compareStrings);
      const ciPaths = [
        ...new Set(
          activeCiCaps.flatMap((c) => c.evidence.map((e) => e.path)),
        ),
      ].sort(compareStrings);
      resolvedAmbiguities.push({
        code: "multiple-ci-providers",
        root,
        capabilities: ciIds,
        reason: `Multiple CI providers detected on root "${root}": ${ciIds.join(", ")}.`,
        evidencePaths: ciPaths,
        resolutionHint: `Disable unused CI provider(s) explicitly (e.g. --override ${root}:disable:${ciIds[ciIds.length - 1]}) or confirm which CI templates to keep.`,
      });
    }

    resolvedAmbiguities = sortAmbiguities(resolvedAmbiguities);

    const suggestions = buildSuggestionsForRoot(
      root,
      capabilities,
      resolvedAmbiguities,
    );

    // Only keep non-root entries that have capabilities, ambiguities, or overrides
    if (
      root !== "." &&
      capabilities.length === 0 &&
      resolvedAmbiguities.length === 0 &&
      !override
    ) {
      continue;
    }

    detectedRoots.push({
      root,
      ignored: false,
      capabilities,
      ambiguities: resolvedAmbiguities,
      suggestions,
    });
  }

  const allAmbiguities = sortAmbiguities(
    detectedRoots.flatMap((r) => r.ambiguities),
  );
  const allSuggestions = detectedRoots
    .flatMap((r) => r.suggestions)
    .sort((a, b) => {
      const rootDiff = compareRoots(a.root, b.root);
      if (rootDiff !== 0) return rootDiff;
      return compareStrings(a.id, b.id);
    });
  const appliedOverrides = [...overridesByRoot.values()].sort((a, b) =>
    compareRoots(a.root, b.root),
  );

  stats.truncationReasons = [...truncationReasonSet].sort(compareStrings);

  const rootsWithSignals = detectedRoots.filter(
    (r) =>
      !r.ignored &&
      r.capabilities.some((c) => c.status !== "disabled-override"),
  );
  const workspaceKind: WorkspaceDetectionReport["workspaceKind"] =
    rootsWithSignals.length === 0
      ? "unrecognized"
      : rootsWithSignals.length > 1
        ? "multi-root"
        : "single-root";

  return {
    schemaVersion: DETECTION_SCHEMA_VERSION,
    workspaceKind,
    roots: detectedRoots,
    ambiguities: allAmbiguities,
    suggestions: allSuggestions,
    overrides: appliedOverrides,
    limits,
    stats,
    guarantees: {
      offline: true,
      projectCodeExecuted: false,
      secretsRead: false,
      implicitActivation: false,
      assumedOwnership: false,
    },
  };
}

export function formatDetectionReport(report: WorkspaceDetectionReport): string {
  const lines: string[] = [];
  lines.push(
    `Detected workspace (${report.workspaceKind}) · ${report.roots.length} root(s) · offline, no project code executed, no secrets read`,
  );

  for (const rootEntry of report.roots) {
    lines.push("");
    if (rootEntry.ignored) {
      lines.push(`  Root: ${rootEntry.root} [IGNORED BY OVERRIDE]`);
      continue;
    }

    lines.push(`  Root: ${rootEntry.root}`);
    if (rootEntry.capabilities.length === 0) {
      lines.push("    Capabilities: none recognized (native secret checks still offered)");
    } else {
      for (const cap of rootEntry.capabilities) {
        const statusTag =
          cap.status === "detected"
            ? "detected"
            : cap.status === "ambiguous"
              ? "AMBIGUOUS (not enabled)"
              : cap.status === "enabled-override"
                ? "override:enabled"
                : "override:disabled";
        const evidenceSummary = cap.evidence
          .map((e) => `${e.path} (${e.detail})`)
          .join("; ");
        lines.push(
          `    - ${cap.id} [${statusTag}, confidence=${cap.confidence}]: ${evidenceSummary}`,
        );
      }
    }

    if (rootEntry.ambiguities.length > 0) {
      lines.push("    Ambiguities:");
      for (const amb of rootEntry.ambiguities) {
        lines.push(`      ! [${amb.code}] ${amb.reason}`);
        lines.push(`        Hint: ${amb.resolutionHint}`);
      }
    }
  }

  if (report.suggestions.length > 0) {
    lines.push("");
    lines.push("Suggested integrations (advisory; nothing activated implicitly):");
    for (const sug of report.suggestions) {
      const confirmTag = sug.requiresConfirmation ? " · confirmation required" : "";
      lines.push(
        `  - [${sug.root}] ${sug.title} (confidence=${sug.confidence}${confirmTag})`,
      );
      lines.push(`    ${sug.summary}`);
      if (sug.confirmationNote) {
        lines.push(`    Note: ${sug.confirmationNote}`);
      }
    }
  }

  if (report.stats.truncated) {
    lines.push("");
    lines.push(
      `Bounds notice: inspection hit limit(s): ${report.stats.truncationReasons.join(", ")}.`,
    );
  }

  return lines.join("\n");
}
