import { spawnSync } from "node:child_process";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { VERIFY_DEMO_SCENARIOS, type VerifyDemoScenario } from "./verify.js";

const GIT_TIMEOUT_MS = 15_000;
const GIT_MAX_METADATA_BUFFER = 1024 * 1024;

export const MAX_REVISION_MANIFEST_BYTES = 4 * 1024;
export const MAX_HARNESS_FILE_BYTES = 256 * 1024;

const DEMO_PREFIX = "examples/demo-invoices";
const REVISION_MANIFEST_PATH = `${DEMO_PREFIX}/revision.json`;
const ACCESS_RULE_PATH = `${DEMO_PREFIX}/access-rule.json`;

const INVARIANT_DEMO_FILES = Object.freeze([
  "read-api.mjs",
  "read-api.test.mjs",
  "read-postgres.mjs",
  "read-postgres.test.mjs",
  "verify-evidence.mjs",
  "verify-evidence.test.mjs",
] as const);

const SEED_PATH = `${DEMO_PREFIX}/supabase/seed.sql`;

const USED_MIGRATION_REVISIONS = Object.freeze([
  "01-broken-rls",
  "03-fixed-rls",
] as const);

const REQUIRED_MIGRATION_FILE = "001_invoices.sql";

const COMMIT_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const OID_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const SIZE_RE = /^(?:0|[1-9][0-9]*)$/;
const REVISION_CONTROL_OR_SPACE_RE = /[\x00-\x20\x7f\\]/;
const STRICT_MANIFEST_RE = /^\{\s*"scenario"\s*:\s*"([a-z-]+)"\s*\}$/;
const TREE_ENTRY_RE = /^([0-7]{6}) (blob|tree|commit) ([0-9a-f]{40}|[0-9a-f]{64})\t([\s\S]+)$/;

const REGULAR_FILE_MODES = new Set(["100644", "100755"]);
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true });

const BASE_GIT_ARGS = Object.freeze([
  "--no-pager",
  "--no-replace-objects",
  "-c",
  "core.fsmonitor=false",
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "protocol.file.allow=never",
]);

export type InvoiceSnapshotErrorCode =
  | "INVALID_ARGUMENTS"
  | "INVALID_REVISION"
  | "NOT_A_GIT_REPO"
  | "GIT_UNAVAILABLE"
  | "GIT_FAILED"
  | "MISSING_FILE"
  | "SYMLINK_REJECTED"
  | "UNSUPPORTED_ENTRY"
  | "FILE_TOO_LARGE"
  | "INVALID_MANIFEST"
  | "HARNESS_MISMATCH"
  | "HARNESS_REDUCED";

export class InvoiceSnapshotError extends Error {
  readonly code: InvoiceSnapshotErrorCode;

  constructor(code: InvoiceSnapshotErrorCode, message: string) {
    super(message);
    this.name = "InvoiceSnapshotError";
    this.code = code;
  }
}

export interface InvoiceSnapshots {
  base: string;
  head: string;
  baseScenario: VerifyDemoScenario;
  headScenario: VerifyDemoScenario;
  ruleChanged: boolean;
}

interface GitTreeEntry {
  mode: string;
  type: "blob" | "tree" | "commit";
  oid: string;
  name: string;
}

interface GitExecResult {
  status: number | null;
  stdout: Buffer;
}

interface TrustedHarnessFiles {
  invariantFiles: Map<string, Buffer>;
  ruleBytes: Buffer;
  migrationsByRevision: Map<string, Map<string, Buffer>>;
}

interface RevisionSnapshot {
  commitSha: string;
  scenario: VerifyDemoScenario;
  ruleEntry: GitTreeEntry;
  invariantEntries: Map<string, GitTreeEntry>;
  migrationsByRevision: Map<string, Map<string, GitTreeEntry>>;
}

function isVerifyDemoScenario(value: string): value is VerifyDemoScenario {
  return (VERIFY_DEMO_SCENARIOS as readonly string[]).includes(value);
}

function buildIsolatedGitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_ATTR_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_NO_LAZY_FETCH: "1",
    LC_ALL: "C",
  };
  if (process.env.PATH !== undefined) env.PATH = process.env.PATH;
  if (process.env.SystemRoot !== undefined) env.SystemRoot = process.env.SystemRoot;
  return env;
}

function runGit(cwd: string, args: string[], maxBuffer = GIT_MAX_METADATA_BUFFER): GitExecResult {
  const res = spawnSync("git", [...BASE_GIT_ARGS, ...args], {
    cwd,
    env: buildIsolatedGitEnv(),
    stdio: ["ignore", "pipe", "pipe"],
    timeout: GIT_TIMEOUT_MS,
    maxBuffer,
    shell: false,
  });

  if (res.error) {
    const errCode = (res.error as NodeJS.ErrnoException).code;
    if (errCode === "ENOENT") {
      throw new InvoiceSnapshotError("GIT_UNAVAILABLE", "Git executable is unavailable.");
    }
    throw new InvoiceSnapshotError("GIT_FAILED", "Local Git command failed to execute.");
  }

  if (res.signal !== null) {
    throw new InvoiceSnapshotError("GIT_FAILED", "Local Git command terminated unexpectedly.");
  }

  const stdout = Buffer.isBuffer(res.stdout)
    ? res.stdout
    : Buffer.from(res.stdout ?? "", "utf8");
  return { status: res.status, stdout };
}

function validateRevisionInput(value: string, label: "base" | "head"): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 256 ||
    value.startsWith("-") ||
    REVISION_CONTROL_OR_SPACE_RE.test(value) ||
    value.includes(":") ||
    value.includes("..")
  ) {
    throw new InvoiceSnapshotError(
      "INVALID_REVISION",
      `Invalid ${label} revision reference.`,
    );
  }
  return value;
}

function resolveRepositoryRoot(root: string): string {
  if (typeof root !== "string" || root.length === 0 || root.includes("\0")) {
    throw new InvoiceSnapshotError("INVALID_ARGUMENTS", "Repository root must be a non-empty path.");
  }

  const resolved = resolve(root);
  let realRoot: string;
  try {
    const stat = lstatSync(resolved);
    if (!stat.isDirectory() && !stat.isSymbolicLink()) {
      throw new InvoiceSnapshotError("NOT_A_GIT_REPO", "Repository root is not a directory.");
    }
    realRoot = realpathSync(resolved);
    if (!lstatSync(realRoot).isDirectory()) {
      throw new InvoiceSnapshotError("NOT_A_GIT_REPO", "Repository root is not a directory.");
    }
  } catch (error) {
    if (error instanceof InvoiceSnapshotError) throw error;
    throw new InvoiceSnapshotError("NOT_A_GIT_REPO", "Repository root is inaccessible.");
  }

  const top = runGit(realRoot, ["rev-parse", "--show-toplevel"]);
  if (top.status !== 0) {
    throw new InvoiceSnapshotError("NOT_A_GIT_REPO", "Path is not a local Git repository.");
  }

  let realTop: string;
  try {
    realTop = realpathSync(top.stdout.toString("utf8").trim());
  } catch {
    throw new InvoiceSnapshotError("NOT_A_GIT_REPO", "Repository root could not be verified.");
  }

  if (realTop !== realRoot) {
    throw new InvoiceSnapshotError(
      "NOT_A_GIT_REPO",
      "Path must be the top-level directory of the local Git repository.",
    );
  }

  return realRoot;
}

function resolveLocalCommitSha(repoRoot: string, ref: string, label: "base" | "head"): string {
  const validated = validateRevisionInput(ref, label);
  const res = runGit(repoRoot, [
    "rev-parse",
    "--verify",
    "--end-of-options",
    `${validated}^{commit}`,
  ]);
  if (res.status !== 0) {
    throw new InvoiceSnapshotError(
      "INVALID_REVISION",
      `Local ${label} commit revision could not be resolved.`,
    );
  }

  const sha = res.stdout.toString("utf8").trim();
  if (!COMMIT_SHA_RE.test(sha)) {
    throw new InvoiceSnapshotError(
      "INVALID_REVISION",
      `Resolved ${label} revision is not a full commit SHA.`,
    );
  }

  const typeRes = runGit(repoRoot, ["cat-file", "-t", "--", sha]);
  if (typeRes.status !== 0 || typeRes.stdout.toString("utf8").trim() !== "commit") {
    throw new InvoiceSnapshotError(
      "INVALID_REVISION",
      `Resolved ${label} revision is not a local commit object.`,
    );
  }

  return sha;
}

function readLocalDirectoryEntries(repoRoot: string, relDir: string): string[] {
  const segments = relDir.split("/");
  let current = repoRoot;
  for (const segment of segments) {
    current = join(current, segment);
    let stat;
    try {
      stat = lstatSync(current);
    } catch {
      throw new InvoiceSnapshotError(
        "MISSING_FILE",
        `Required trusted directory is missing: ${relDir}.`,
      );
    }
    if (stat.isSymbolicLink()) {
      throw new InvoiceSnapshotError(
        "SYMLINK_REJECTED",
        `Symbolic link is not allowed in trusted directory path: ${relDir}.`,
      );
    }
    if (!stat.isDirectory()) {
      throw new InvoiceSnapshotError(
        "UNSUPPORTED_ENTRY",
        `Expected directory in trusted root: ${relDir}.`,
      );
    }
  }

  try {
    return readdirSync(current).sort((a, b) => a.localeCompare(b));
  } catch {
    throw new InvoiceSnapshotError(
      "MISSING_FILE",
      `Trusted directory could not be read: ${relDir}.`,
    );
  }
}

function readLocalRegularFile(repoRoot: string, relPath: string, maxBytes: number): Buffer {
  const segments = relPath.split("/");
  let current = repoRoot;
  for (let i = 0; i < segments.length - 1; i++) {
    current = join(current, segments[i]!);
    let dirStat;
    try {
      dirStat = lstatSync(current);
    } catch {
      throw new InvoiceSnapshotError(
        "MISSING_FILE",
        `Required trusted file is missing: ${relPath}.`,
      );
    }
    if (dirStat.isSymbolicLink()) {
      throw new InvoiceSnapshotError(
        "SYMLINK_REJECTED",
        `Symbolic link is not allowed in trusted path: ${relPath}.`,
      );
    }
    if (!dirStat.isDirectory()) {
      throw new InvoiceSnapshotError(
        "UNSUPPORTED_ENTRY",
        `Expected directory along trusted path: ${relPath}.`,
      );
    }
  }

  const filePath = join(current, segments[segments.length - 1]!);
  let preStat;
  try {
    preStat = lstatSync(filePath);
  } catch {
    throw new InvoiceSnapshotError(
      "MISSING_FILE",
      `Required trusted file is missing: ${relPath}.`,
    );
  }
  if (preStat.isSymbolicLink()) {
    throw new InvoiceSnapshotError(
      "SYMLINK_REJECTED",
      `Symbolic link is not allowed in trusted root: ${relPath}.`,
    );
  }
  if (!preStat.isFile()) {
    throw new InvoiceSnapshotError(
      "UNSUPPORTED_ENTRY",
      `Trusted harness entry is not a regular file: ${relPath}.`,
    );
  }
  if (preStat.size > maxBytes) {
    throw new InvoiceSnapshotError(
      "FILE_TOO_LARGE",
      `Trusted harness file exceeds maximum allowed size: ${relPath}.`,
    );
  }

  const flags =
    fsConstants.O_RDONLY |
    (fsConstants.O_NOFOLLOW ?? 0) |
    (fsConstants.O_NONBLOCK ?? 0);
  let fd: number;
  try {
    fd = openSync(filePath, flags);
  } catch (error) {
    const errCode = (error as NodeJS.ErrnoException).code;
    if (errCode === "ELOOP") {
      throw new InvoiceSnapshotError(
        "SYMLINK_REJECTED",
        `Symbolic link is not allowed in trusted root: ${relPath}.`,
      );
    }
    throw new InvoiceSnapshotError(
      "MISSING_FILE",
      `Trusted harness file could not be opened: ${relPath}.`,
    );
  }

  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new InvoiceSnapshotError(
        "UNSUPPORTED_ENTRY",
        `Trusted harness entry is not a regular file: ${relPath}.`,
      );
    }
    if (stat.size > maxBytes) {
      throw new InvoiceSnapshotError(
        "FILE_TOO_LARGE",
        `Trusted harness file exceeds maximum allowed size: ${relPath}.`,
      );
    }

    const buffer = Buffer.allocUnsafe(maxBytes + 1);
    let totalRead = 0;
    while (totalRead <= maxBytes) {
      const n = readSync(fd, buffer, totalRead, maxBytes + 1 - totalRead, null);
      if (n === 0) break;
      totalRead += n;
    }
    if (totalRead > maxBytes) {
      throw new InvoiceSnapshotError(
        "FILE_TOO_LARGE",
        `Trusted harness file exceeds maximum allowed size: ${relPath}.`,
      );
    }
    return Buffer.from(buffer.subarray(0, totalRead));
  } finally {
    closeSync(fd);
  }
}

function loadTrustedHarnessFiles(repoRoot: string): TrustedHarnessFiles {
  const invariantFiles = new Map<string, Buffer>();
  for (const name of INVARIANT_DEMO_FILES) {
    const relPath = `${DEMO_PREFIX}/${name}`;
    invariantFiles.set(relPath, readLocalRegularFile(repoRoot, relPath, MAX_HARNESS_FILE_BYTES));
  }
  invariantFiles.set(SEED_PATH, readLocalRegularFile(repoRoot, SEED_PATH, MAX_HARNESS_FILE_BYTES));

  const ruleBytes = readLocalRegularFile(repoRoot, ACCESS_RULE_PATH, MAX_HARNESS_FILE_BYTES);

  const migrationsByRevision = new Map<string, Map<string, Buffer>>();
  for (const revisionId of USED_MIGRATION_REVISIONS) {
    const relDir = `${DEMO_PREFIX}/revisions/${revisionId}/supabase/migrations`;
    const names = readLocalDirectoryEntries(repoRoot, relDir);
    if (!names.includes(REQUIRED_MIGRATION_FILE)) {
      throw new InvoiceSnapshotError(
        "MISSING_FILE",
        `Required trusted migration is missing: ${relDir}/${REQUIRED_MIGRATION_FILE}.`,
      );
    }
    const files = new Map<string, Buffer>();
    for (const fileName of names) {
      const relPath = `${relDir}/${fileName}`;
      files.set(fileName, readLocalRegularFile(repoRoot, relPath, MAX_HARNESS_FILE_BYTES));
    }
    migrationsByRevision.set(revisionId, files);
  }

  return { invariantFiles, ruleBytes, migrationsByRevision };
}

function listGitTree(repoRoot: string, treeOrCommitOid: string, displayPath: string): Map<string, GitTreeEntry> {
  if (!OID_RE.test(treeOrCommitOid)) {
    throw new InvoiceSnapshotError("GIT_FAILED", "Invalid Git tree identifier.");
  }

  const res = runGit(repoRoot, ["ls-tree", "-z", "--", treeOrCommitOid]);
  if (res.status !== 0) {
    throw new InvoiceSnapshotError(
      "GIT_FAILED",
      `Failed to read Git tree for ${displayPath}.`,
    );
  }

  const entries = new Map<string, GitTreeEntry>();
  if (res.stdout.length === 0) return entries;

  const raw = res.stdout.toString("utf8");
  const records = raw.split("\0");
  for (const record of records) {
    if (record.length === 0) continue;
    const match = TREE_ENTRY_RE.exec(record);
    if (!match) {
      throw new InvoiceSnapshotError(
        "GIT_FAILED",
        `Unexpected Git tree entry encountered in ${displayPath}.`,
      );
    }
    const [, mode, type, oid, name] = match;
    if (entries.has(name!)) {
      throw new InvoiceSnapshotError(
        "GIT_FAILED",
        `Duplicate Git tree entry encountered in ${displayPath}.`,
      );
    }
    entries.set(name!, {
      mode: mode!,
      type: type as GitTreeEntry["type"],
      oid: oid!,
      name: name!,
    });
  }

  return entries;
}

function requireSubtree(
  repoRoot: string,
  parentEntries: Map<string, GitTreeEntry>,
  name: string,
  relPath: string,
  label: "base" | "head",
  missingCode: "MISSING_FILE" | "HARNESS_REDUCED" = "MISSING_FILE",
): Map<string, GitTreeEntry> {
  const entry = parentEntries.get(name);
  if (!entry) {
    throw new InvoiceSnapshotError(
      missingCode,
      `Required directory is missing in ${label} revision: ${relPath}.`,
    );
  }
  if (entry.mode === "120000") {
    throw new InvoiceSnapshotError(
      "SYMLINK_REJECTED",
      `Symbolic link is not allowed in ${label} revision: ${relPath}.`,
    );
  }
  if (entry.type !== "tree" || entry.mode !== "040000") {
    throw new InvoiceSnapshotError(
      "UNSUPPORTED_ENTRY",
      `Expected directory entry in ${label} revision: ${relPath}.`,
    );
  }
  return listGitTree(repoRoot, entry.oid, `${label}:${relPath}`);
}

function requireBlobEntry(
  parentEntries: Map<string, GitTreeEntry>,
  name: string,
  relPath: string,
  label: "base" | "head",
  missingCode: "MISSING_FILE" | "HARNESS_REDUCED",
): GitTreeEntry {
  const entry = parentEntries.get(name);
  if (!entry) {
    throw new InvoiceSnapshotError(
      missingCode,
      `Required file is missing in ${label} revision: ${relPath}.`,
    );
  }
  if (entry.mode === "120000") {
    throw new InvoiceSnapshotError(
      "SYMLINK_REJECTED",
      `Symbolic link is not allowed in ${label} revision: ${relPath}.`,
    );
  }
  if (entry.type !== "blob" || !REGULAR_FILE_MODES.has(entry.mode)) {
    throw new InvoiceSnapshotError(
      "UNSUPPORTED_ENTRY",
      `Unsupported Git entry type in ${label} revision: ${relPath}.`,
    );
  }
  return entry;
}

function readGitBlob(
  repoRoot: string,
  entry: GitTreeEntry,
  relPath: string,
  label: "base" | "head",
  maxBytes: number,
  cache: Map<string, Buffer>,
): Buffer {
  if (entry.mode === "120000") {
    throw new InvoiceSnapshotError(
      "SYMLINK_REJECTED",
      `Symbolic link is not allowed in ${label} revision: ${relPath}.`,
    );
  }
  if (entry.type !== "blob" || !REGULAR_FILE_MODES.has(entry.mode) || !OID_RE.test(entry.oid)) {
    throw new InvoiceSnapshotError(
      "UNSUPPORTED_ENTRY",
      `Unsupported Git blob entry in ${label} revision: ${relPath}.`,
    );
  }

  const cached = cache.get(entry.oid);
  if (cached !== undefined) {
    if (cached.length > maxBytes) {
      throw new InvoiceSnapshotError(
        "FILE_TOO_LARGE",
        `File exceeds maximum allowed size in ${label} revision: ${relPath}.`,
      );
    }
    return cached;
  }

  const sizeRes = runGit(repoRoot, ["cat-file", "-s", "--", entry.oid]);
  if (sizeRes.status !== 0) {
    throw new InvoiceSnapshotError(
      "GIT_FAILED",
      `Failed to inspect object size in ${label} revision: ${relPath}.`,
    );
  }
  const sizeText = sizeRes.stdout.toString("utf8").trim();
  if (!SIZE_RE.test(sizeText)) {
    throw new InvoiceSnapshotError(
      "GIT_FAILED",
      `Invalid object size reported in ${label} revision: ${relPath}.`,
    );
  }
  const expectedSize = Number(sizeText);
  if (!Number.isSafeInteger(expectedSize) || expectedSize > maxBytes) {
    throw new InvoiceSnapshotError(
      "FILE_TOO_LARGE",
      `File exceeds maximum allowed size in ${label} revision: ${relPath}.`,
    );
  }

  const blobRes = runGit(
    repoRoot,
    ["cat-file", "blob", "--", entry.oid],
    maxBytes + 1024,
  );
  if (blobRes.status !== 0) {
    throw new InvoiceSnapshotError(
      "GIT_FAILED",
      `Failed to read Git object in ${label} revision: ${relPath}.`,
    );
  }
  if (blobRes.stdout.length !== expectedSize || blobRes.stdout.length > maxBytes) {
    throw new InvoiceSnapshotError(
      "FILE_TOO_LARGE",
      `Git object size mismatch in ${label} revision: ${relPath}.`,
    );
  }

  cache.set(entry.oid, blobRes.stdout);
  return blobRes.stdout;
}

function parseRevisionScenario(rawBytes: Buffer, label: "base" | "head"): VerifyDemoScenario {
  if (rawBytes.length === 0) {
    throw new InvoiceSnapshotError(
      "INVALID_MANIFEST",
      `Scenario manifest is empty in ${label} revision: ${REVISION_MANIFEST_PATH}.`,
    );
  }

  let text: string;
  try {
    text = UTF8_DECODER.decode(rawBytes);
  } catch {
    throw new InvoiceSnapshotError(
      "INVALID_MANIFEST",
      `Scenario manifest is not valid UTF-8 in ${label} revision: ${REVISION_MANIFEST_PATH}.`,
    );
  }

  const trimmed = text.trim();
  const match = STRICT_MANIFEST_RE.exec(trimmed);
  if (!match) {
    throw new InvoiceSnapshotError(
      "INVALID_MANIFEST",
      `Scenario manifest must be a strict {"scenario":"<name>"} object in ${label} revision.`,
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new InvoiceSnapshotError(
      "INVALID_MANIFEST",
      `Scenario manifest is invalid JSON in ${label} revision.`,
    );
  }

  if (
    !parsed ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    Object.keys(parsed).length !== 1 ||
    !Object.hasOwn(parsed, "scenario")
  ) {
    throw new InvoiceSnapshotError(
      "INVALID_MANIFEST",
      `Scenario manifest must contain only the "scenario" field in ${label} revision.`,
    );
  }

  const scenario = (parsed as { scenario: unknown }).scenario;
  if (typeof scenario !== "string" || scenario !== match[1] || !isVerifyDemoScenario(scenario)) {
    throw new InvoiceSnapshotError(
      "INVALID_MANIFEST",
      `Scenario manifest contains an unsupported scenario in ${label} revision.`,
    );
  }

  return scenario;
}

function readRevisionSnapshot(
  repoRoot: string,
  commitSha: string,
  label: "base" | "head",
  blobCache: Map<string, Buffer>,
): RevisionSnapshot {
  const rootEntries = listGitTree(repoRoot, commitSha, `${label}:.`);
  const examplesEntries = requireSubtree(repoRoot, rootEntries, "examples", "examples", label);
  const demoEntries = requireSubtree(repoRoot, examplesEntries, "demo-invoices", DEMO_PREFIX, label);

  const manifestEntry = requireBlobEntry(
    demoEntries,
    "revision.json",
    REVISION_MANIFEST_PATH,
    label,
    "MISSING_FILE",
  );
  const manifestBytes = readGitBlob(
    repoRoot,
    manifestEntry,
    REVISION_MANIFEST_PATH,
    label,
    MAX_REVISION_MANIFEST_BYTES,
    blobCache,
  );
  const scenario = parseRevisionScenario(manifestBytes, label);

  const ruleEntry = requireBlobEntry(
    demoEntries,
    "access-rule.json",
    ACCESS_RULE_PATH,
    label,
    "HARNESS_REDUCED",
  );

  const invariantEntries = new Map<string, GitTreeEntry>();
  for (const name of INVARIANT_DEMO_FILES) {
    const relPath = `${DEMO_PREFIX}/${name}`;
    invariantEntries.set(
      relPath,
      requireBlobEntry(demoEntries, name, relPath, label, "HARNESS_REDUCED"),
    );
  }

  const supabaseEntries = requireSubtree(
    repoRoot,
    demoEntries,
    "supabase",
    `${DEMO_PREFIX}/supabase`,
    label,
    "HARNESS_REDUCED",
  );
  invariantEntries.set(
    SEED_PATH,
    requireBlobEntry(supabaseEntries, "seed.sql", SEED_PATH, label, "HARNESS_REDUCED"),
  );

  const revisionsEntries = requireSubtree(
    repoRoot,
    demoEntries,
    "revisions",
    `${DEMO_PREFIX}/revisions`,
    label,
    "HARNESS_REDUCED",
  );

  const migrationsByRevision = new Map<string, Map<string, GitTreeEntry>>();
  for (const revisionId of USED_MIGRATION_REVISIONS) {
    const revPath = `${DEMO_PREFIX}/revisions/${revisionId}`;
    const revEntries = requireSubtree(repoRoot, revisionsEntries, revisionId, revPath, label, "HARNESS_REDUCED");
    const revSupabasePath = `${revPath}/supabase`;
    const revSupabaseEntries = requireSubtree(
      repoRoot,
      revEntries,
      "supabase",
      revSupabasePath,
      label,
      "HARNESS_REDUCED",
    );
    const migrationsPath = `${revSupabasePath}/migrations`;
    const migrationsEntries = requireSubtree(
      repoRoot,
      revSupabaseEntries,
      "migrations",
      migrationsPath,
      label,
      "HARNESS_REDUCED",
    );

    const validatedMigrations = new Map<string, GitTreeEntry>();
    for (const [name, entry] of migrationsEntries) {
      const relPath = `${migrationsPath}/${name}`;
      if (entry.mode === "120000") {
        throw new InvoiceSnapshotError(
          "SYMLINK_REJECTED",
          `Symbolic link is not allowed in ${label} revision: ${relPath}.`,
        );
      }
      if (entry.type !== "blob" || !REGULAR_FILE_MODES.has(entry.mode)) {
        throw new InvoiceSnapshotError(
          "UNSUPPORTED_ENTRY",
          `Unsupported entry in migrations directory for ${label} revision: ${relPath}.`,
        );
      }
      validatedMigrations.set(name, entry);
    }

    if (!validatedMigrations.has(REQUIRED_MIGRATION_FILE)) {
      throw new InvoiceSnapshotError(
        "HARNESS_REDUCED",
        `Required migration is missing in ${label} revision: ${migrationsPath}/${REQUIRED_MIGRATION_FILE}.`,
      );
    }

    migrationsByRevision.set(revisionId, validatedMigrations);
  }

  return {
    commitSha,
    scenario,
    ruleEntry,
    invariantEntries,
    migrationsByRevision,
  };
}

function verifySnapshotAgainstTrustedRoot(
  repoRoot: string,
  snapshot: RevisionSnapshot,
  label: "base" | "head",
  trusted: TrustedHarnessFiles,
  blobCache: Map<string, Buffer>,
): void {
  for (const [relPath, expectedBytes] of trusted.invariantFiles) {
    const entry = snapshot.invariantEntries.get(relPath);
    if (!entry) {
      throw new InvoiceSnapshotError(
        "HARNESS_REDUCED",
        `Required test harness file is missing in ${label} revision: ${relPath}.`,
      );
    }
    const actualBytes = readGitBlob(
      repoRoot,
      entry,
      relPath,
      label,
      MAX_HARNESS_FILE_BYTES,
      blobCache,
    );
    if (!actualBytes.equals(expectedBytes)) {
      throw new InvoiceSnapshotError(
        "HARNESS_MISMATCH",
        `Test harness file differs from trusted root in ${label} revision: ${relPath}.`,
      );
    }
  }

  for (const [revisionId, trustedFiles] of trusted.migrationsByRevision) {
    const migrationsPath = `${DEMO_PREFIX}/revisions/${revisionId}/supabase/migrations`;
    const snapshotFiles = snapshot.migrationsByRevision.get(revisionId);
    if (!snapshotFiles) {
      throw new InvoiceSnapshotError(
        "HARNESS_REDUCED",
        `Required migrations directory is missing in ${label} revision: ${migrationsPath}.`,
      );
    }

    for (const fileName of trustedFiles.keys()) {
      if (!snapshotFiles.has(fileName)) {
        if (fileName === REQUIRED_MIGRATION_FILE) {
          throw new InvoiceSnapshotError(
            "HARNESS_REDUCED",
            `Test harness migration was removed in ${label} revision: ${migrationsPath}/${fileName}.`,
          );
        }
        throw new InvoiceSnapshotError(
          "HARNESS_MISMATCH",
          `Migration set in ${label} revision differs from trusted root: ${migrationsPath}/${fileName}.`,
        );
      }
    }

    for (const fileName of snapshotFiles.keys()) {
      if (!trustedFiles.has(fileName)) {
        throw new InvoiceSnapshotError(
          "HARNESS_MISMATCH",
          `Unexpected migration file present in ${label} revision: ${migrationsPath}/${fileName}.`,
        );
      }
    }

    for (const [fileName, expectedBytes] of trustedFiles) {
      const relPath = `${migrationsPath}/${fileName}`;
      const entry = snapshotFiles.get(fileName)!;
      const actualBytes = readGitBlob(
        repoRoot,
        entry,
        relPath,
        label,
        MAX_HARNESS_FILE_BYTES,
        blobCache,
      );
      if (!actualBytes.equals(expectedBytes)) {
        throw new InvoiceSnapshotError(
          "HARNESS_MISMATCH",
          `Migration file differs from trusted root in ${label} revision: ${relPath}.`,
        );
      }
    }
  }
}

/**
 * Synchronously inspect two local Git commits (`base` and `head`) inside a trusted
 * repository root without checking out files, fetching over the network, or executing
 * any code from Git.
 *
 * Returns full commit SHAs, validated demo scenarios read from
 * `examples/demo-invoices/revision.json`, and whether `access-rule.json` changed in `head`.
 */
export function readInvoiceSnapshots(
  root: string,
  base: string,
  head: string,
): InvoiceSnapshots {
  const repoRoot = resolveRepositoryRoot(root);
  const baseSha = resolveLocalCommitSha(repoRoot, base, "base");
  const headSha = resolveLocalCommitSha(repoRoot, head, "head");

  const trusted = loadTrustedHarnessFiles(repoRoot);
  const blobCache = new Map<string, Buffer>();

  const baseSnapshot = readRevisionSnapshot(repoRoot, baseSha, "base", blobCache);
  verifySnapshotAgainstTrustedRoot(repoRoot, baseSnapshot, "base", trusted, blobCache);

  const baseRuleBytes = readGitBlob(
    repoRoot,
    baseSnapshot.ruleEntry,
    ACCESS_RULE_PATH,
    "base",
    MAX_HARNESS_FILE_BYTES,
    blobCache,
  );
  if (!baseRuleBytes.equals(trusted.ruleBytes)) {
    throw new InvoiceSnapshotError(
      "HARNESS_MISMATCH",
      `Access rule in base revision differs from trusted root: ${ACCESS_RULE_PATH}.`,
    );
  }

  const headSnapshot =
    headSha === baseSha
      ? baseSnapshot
      : readRevisionSnapshot(repoRoot, headSha, "head", blobCache);

  if (headSnapshot !== baseSnapshot) {
    verifySnapshotAgainstTrustedRoot(repoRoot, headSnapshot, "head", trusted, blobCache);
  }

  const headRuleBytes = readGitBlob(
    repoRoot,
    headSnapshot.ruleEntry,
    ACCESS_RULE_PATH,
    "head",
    MAX_HARNESS_FILE_BYTES,
    blobCache,
  );
  const ruleChanged = !baseRuleBytes.equals(headRuleBytes);

  return {
    base: baseSha,
    head: headSha,
    baseScenario: baseSnapshot.scenario,
    headScenario: headSnapshot.scenario,
    ruleChanged,
  };
}
