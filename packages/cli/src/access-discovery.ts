import { constants } from "node:fs";
import { lstat, open, readdir, realpath } from "node:fs/promises";
import { isAbsolute, join, relative, resolve } from "node:path";
import {
  compareCodePoint,
  previewAccessRule,
  redactSecretText,
  validateSafeRelativePath,
} from "@luregate/core";

/**
 * Local static metadata discovery for Milestone A (`previewAccessRule`).
 *
 * Strictly read-only and non-executing:
 * - Inspects only `supabase/migrations/*.sql` (direct children) for `CREATE TABLE`
 *   definitions in the `public` schema.
 * - Inspects only exact static Next.js App Router route handlers under `app/` and
 *   `src/app/` (including unambiguous `(group)` route-group segments;
 *   `route.ts`, `route.tsx`, `route.js`, `route.jsx`) for exported `GET` handlers.
 * - Never executes SQL, TypeScript, JavaScript, subprocesses, or network requests.
 * - Never reads `.env*` files, credentials, or `process.env`.
 * - Never derives expected access, identities, rows, or approval from RLS policies,
 *   SQL expressions, or route implementation code; output is always an unapproved
 *   draft returned by `previewAccessRule`.
 *
 * Known limitations (documented fail-closed boundaries):
 * 1. SQL scope: only top-level `CREATE TABLE` statements in direct children
 *    `supabase/migrations/*.sql` are parsed. Nested subdirectories, `supabase/schema.sql`,
 *    ORMs (Prisma/Drizzle), and dynamic DDL inside `DO $$ ... $$` or functions are ignored.
 * 2. SQL schema mutations: `ALTER TABLE` actions on the target table other than
 *    `ENABLE/DISABLE/FORCE/NO FORCE ROW LEVEL SECURITY` and `OWNER TO` (such as
 *    `ADD/DROP/RENAME/ALTER COLUMN`), as well as `DROP TABLE`, `INHERITS`, `LIKE`,
 *    `PARTITION OF`, and `CREATE TABLE ... AS SELECT`, are rejected rather than guessed.
 * 3. SQL schema resolution: only the `public` schema is supported. Unqualified
 *    `CREATE TABLE` statements are accepted as `public` only while `search_path` is
 *    not changed to a non-public or unknown value within the same migration file.
 * 4. SQL identifiers: unquoted identifiers are folded to lowercase (PostgreSQL rules);
 *    double-quoted identifiers preserve case. Column and table names must match
 *    `^[a-z_][a-z0-9_]*$` (max 128 chars) so `previewAccessRule` never drops a column silently.
 *    Composite or multiple primary keys are rejected as ambiguous.
 * 5. Policies & RLS: `CREATE POLICY` statements and RLS flags are NOT interpreted and
 *    NOT forwarded as access expectations.
 * 6. Next.js routing: only exact static path segments and unambiguous `(group)`
 *    route-group directories under `app/` and `src/app/` are resolved. Duplicate
 *    matches across route groups or roots are rejected as ambiguous. Dynamic segments
 *    `[id]`/`[...slug]`, parallel slots `@slot`, intercepting routes `(.)`/`(..)`/`(...)`,
 *    `pages/api`, custom routers (e.g. Hono), `basePath`, middleware, and
 *    `next.config.*` rewrites are not resolved.
 * 7. Route exports: only direct top-level named `GET` exports are accepted (`export function`,
 *    `export async function`, `export const/let/var`, destructured `export const { GET }`,
 *    and local `export { GET }`). Re-exports (`export { GET } from "..."`,
 *    `export * from "..."`) and ambient/type-only exports are not followed; response fields
 *    and HTTP status codes are never inferred statically from handler code.
 * 8. Resource bounds: migration count (1024 files, 2048 directory entries),
 *    migration file sizes (512 KiB), total migration bytes (16 MiB), route directory
 *    scan limits, route file size (256 KiB), route path length/depth, and identifier
 *    lengths are strictly bounded. Symlinks anywhere along the root, migrations, or
 *    app route paths (including inside route groups) are rejected, and every read
 *    verifies `realpath` containment and uses `O_NOFOLLOW` with post-open `fstat`
 *    checks.
 * 9. File encoding: non-UTF-8 files and files containing NUL bytes are rejected.
 * 10. Non-binding draft: `collectionKey` is proposed as `table`, and `idColumn` /
 *     `ownerColumn` are proposed by `previewAccessRule` only; human confirmation
 *     remains mandatory for all six sections before any rule is approved.
 */

const MAX_MIGRATION_DIR_ENTRIES = 2048;
const MAX_MIGRATION_FILES = 1024;
const MAX_MIGRATION_FILE_BYTES = 512 * 1024;
const MAX_TOTAL_MIGRATION_BYTES = 16 * 1024 * 1024;
const MAX_ROUTE_FILE_BYTES = 256 * 1024;
const MAX_ROUTE_DIR_ENTRIES = 1024;
const MAX_ROUTE_DIRS_VISITED = 256;
const MAX_ROUTE_GROUP_DEPTH = 8;
const MAX_ROUTE_LENGTH = 256;
const MAX_ROUTE_DEPTH = 16;
const MAX_IDENTIFIER_LENGTH = 128;
const MAX_ROOT_LENGTH = 4096;
const MAX_RELATIVE_ROOT_LENGTH = 512;

const SQL_IDENT_RE = /^[a-z_][a-z0-9_]*$/i;
const ROUTE_SEGMENT_RE = /^[a-z0-9][a-z0-9._-]*$/i;
const ROUTE_GROUP_RE = /^\([a-z0-9][a-z0-9_-]*\)$/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const APP_ROOT_CANDIDATES: readonly (readonly string[])[] = Object.freeze([
  ["app"],
  ["src", "app"],
]);

const ROUTE_HANDLER_FILENAMES: readonly string[] = Object.freeze([
  "route.ts",
  "route.tsx",
  "route.js",
  "route.jsx",
]);

export type AccessDiscoveryErrorCode =
  | "DISCOVERY_INVALID_INPUT"
  | "DISCOVERY_INVALID_ROOT"
  | "DISCOVERY_SYMLINK_FORBIDDEN"
  | "DISCOVERY_PATH_OUT_OF_BOUNDS"
  | "DISCOVERY_FILE_TOO_LARGE"
  | "DISCOVERY_TOO_MANY_FILES"
  | "DISCOVERY_INVALID_ENCODING"
  | "DISCOVERY_INVALID_SQL"
  | "DISCOVERY_MISSING_MIGRATIONS"
  | "DISCOVERY_MISSING_TABLE"
  | "DISCOVERY_AMBIGUOUS_TABLE"
  | "DISCOVERY_AMBIGUOUS_COLUMN"
  | "DISCOVERY_AMBIGUOUS_PRIMARY_KEY"
  | "DISCOVERY_INVALID_COLUMN"
  | "DISCOVERY_UNSUPPORTED_MIGRATION"
  | "DISCOVERY_UNSUPPORTED_TABLE"
  | "DISCOVERY_MISSING_ROUTE"
  | "DISCOVERY_MISSING_ROUTE_GET"
  | "DISCOVERY_AMBIGUOUS_ROUTE"
  | "DISCOVERY_INVALID_ROUTE_FILE"
  | "DISCOVERY_UNSUPPORTED_ROUTE_EXPORT";

export class AccessDiscoveryError extends Error {
  readonly code: AccessDiscoveryErrorCode;

  constructor(code: AccessDiscoveryErrorCode, message: string) {
    super(redactSecretText(message));
    this.name = "AccessDiscoveryError";
    this.code = code;
  }
}

export interface AccessDiscoveryOptions {
  schemaRoot?: string;
  appRoot?: string;
}

interface ValidatedInputs {
  resolvedRoot: string;
  realRoot: string;
  schemaRootSegments: string[];
  appRootSegments: string[];
  table: string;
  tableLower: string;
  route: string;
  routeSegments: string[];
}

interface DiscoveredTable {
  columns: string[];
  primaryKeyColumn?: string;
  sourceFile: string;
}

function isErrnoCode(err: unknown, code: string): boolean {
  return (
    typeof err === "object" &&
    err !== null &&
    "code" in err &&
    (err as { code?: unknown }).code === code
  );
}

function isStrictlyWithinRoot(candidateReal: string, realRoot: string): boolean {
  const rel = relative(realRoot, candidateReal);
  return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel);
}

function assertValidSegment(segment: string, context: string): void {
  if (
    segment.length === 0 ||
    segment === "." ||
    segment === ".." ||
    segment.includes("/") ||
    segment.includes("\\") ||
    CONTROL_CHAR_RE.test(segment)
  ) {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `Invalid path segment encountered while inspecting ${context}.`,
    );
  }
}

function parseRelativeSubroot(
  raw: string | undefined,
  optionName: string,
): string[] {
  if (raw === undefined) {
    return [];
  }
  if (
    typeof raw !== "string" ||
    raw.length > MAX_RELATIVE_ROOT_LENGTH ||
    CONTROL_CHAR_RE.test(raw) ||
    raw.includes("://") ||
    isAbsolute(raw)
  ) {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_INPUT",
      `${optionName} must be a relative directory path under root.`,
    );
  }
  const checked = validateSafeRelativePath(raw);
  if (!checked.ok) {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_INPUT",
      `${optionName}: ${checked.error}`,
    );
  }
  if (checked.value === ".") {
    return [];
  }
  const segments = checked.value.split("/");
  for (const seg of segments) {
    assertValidSegment(seg, optionName);
  }
  return segments;
}

async function validateInputs(
  root: string,
  table: string,
  route: string,
  options: AccessDiscoveryOptions = {},
): Promise<ValidatedInputs> {
  if (
    typeof root !== "string" ||
    root.length === 0 ||
    root.length > MAX_ROOT_LENGTH ||
    root.trim().length === 0 ||
    CONTROL_CHAR_RE.test(root)
  ) {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_INPUT",
      "root must be a non-empty filesystem path without control characters.",
    );
  }

  if (
    typeof table !== "string" ||
    table.length === 0 ||
    table.length > MAX_IDENTIFIER_LENGTH ||
    FORBIDDEN_KEYS.has(table) ||
    !SQL_IDENT_RE.test(table)
  ) {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_INPUT",
      "table must be a simple unquoted public SQL identifier.",
    );
  }

  if (
    typeof route !== "string" ||
    route.length === 0 ||
    route.length > MAX_ROUTE_LENGTH ||
    !route.startsWith("/") ||
    CONTROL_CHAR_RE.test(route) ||
    /\s/.test(route) ||
    route.includes("://") ||
    route.includes("?") ||
    route.includes("#") ||
    route.includes("\\")
  ) {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_INPUT",
      "route must be a relative API path starting with '/'.",
    );
  }

  let routeSegments: string[];
  if (route === "/") {
    routeSegments = [];
  } else {
    if (route.endsWith("/")) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_INPUT",
        "route must not end with a trailing slash.",
      );
    }
    routeSegments = route.slice(1).split("/");
    if (routeSegments.length > MAX_ROUTE_DEPTH) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_INPUT",
        `route exceeds maximum segment depth (${MAX_ROUTE_DEPTH}).`,
      );
    }
    for (const seg of routeSegments) {
      if (
        seg.length === 0 ||
        seg === "." ||
        seg === ".." ||
        seg.startsWith("_") ||
        !ROUTE_SEGMENT_RE.test(seg)
      ) {
        throw new AccessDiscoveryError(
          "DISCOVERY_INVALID_INPUT",
          `Invalid static route segment in "${route}".`,
        );
      }
    }
  }

  const resolvedRoot = resolve(root);
  let rootStat;
  try {
    rootStat = await lstat(resolvedRoot);
  } catch (err) {
    if (isErrnoCode(err, "ENOENT")) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_ROOT",
        "Discovery root directory does not exist.",
      );
    }
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_ROOT",
      "Discovery root directory could not be inspected.",
    );
  }

  if (rootStat.isSymbolicLink()) {
    throw new AccessDiscoveryError(
      "DISCOVERY_SYMLINK_FORBIDDEN",
      "Discovery root must not be a symbolic link.",
    );
  }
  if (!rootStat.isDirectory()) {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_ROOT",
      "Discovery root must be a directory.",
    );
  }

  let realRoot: string;
  try {
    realRoot = await realpath(resolvedRoot);
  } catch {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_ROOT",
      "Discovery root directory could not be resolved.",
    );
  }

  const schemaRootSegments = parseRelativeSubroot(options.schemaRoot, "schemaRoot");
  const appRootSegments = parseRelativeSubroot(options.appRoot, "appRoot");

  return {
    resolvedRoot,
    realRoot,
    schemaRootSegments,
    appRootSegments,
    table,
    tableLower: table.toLowerCase(),
    route,
    routeSegments,
  };
}

/**
 * Resolves a relative directory path under `resolvedRoot`, rejecting symlinks on
 * every segment and verifying `realpath` stays strictly inside `realRoot`.
 * Returns `null` if any segment does not exist.
 */
async function resolveSafeDirectory(
  resolvedRoot: string,
  realRoot: string,
  segments: readonly string[],
): Promise<string | null> {
  let current = resolvedRoot;
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    assertValidSegment(seg, segments.slice(0, i + 1).join("/"));
    current = join(current, seg);
    let info;
    try {
      info = await lstat(current);
    } catch (err) {
      if (isErrnoCode(err, "ENOENT")) {
        return null;
      }
      throw new AccessDiscoveryError(
        "DISCOVERY_PATH_OUT_OF_BOUNDS",
        `Cannot inspect directory "${segments.slice(0, i + 1).join("/")}".`,
      );
    }
    if (info.isSymbolicLink()) {
      throw new AccessDiscoveryError(
        "DISCOVERY_SYMLINK_FORBIDDEN",
        `Refusing symbolic link "${segments.slice(0, i + 1).join("/")}".`,
      );
    }
    if (!info.isDirectory()) {
      return null;
    }
  }

  let realDir: string;
  try {
    realDir = await realpath(current);
  } catch {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `Cannot resolve directory "${segments.join("/")}".`,
    );
  }
  if (!isStrictlyWithinRoot(realDir, realRoot)) {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `Directory "${segments.join("/")}" resolves outside the discovery root.`,
    );
  }
  return current;
}

/**
 * Reads a regular UTF-8 file under `resolvedRoot` with strict symlink, containment,
 * `O_NOFOLLOW`, `fstat`, byte-budget, NUL-byte, and fatal UTF-8 checks.
 */
async function readRegularUtf8FileSafe(
  resolvedRoot: string,
  realRoot: string,
  segments: readonly string[],
  maxBytes: number,
): Promise<{ content: string; byteLength: number }> {
  const displayPath = segments.join("/");
  if (segments.length === 0) {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      "Refusing empty relative file path.",
    );
  }

  const parentSegments = segments.slice(0, -1);
  const fileName = segments[segments.length - 1]!;
  assertValidSegment(fileName, displayPath);

  const parentDir = await resolveSafeDirectory(
    resolvedRoot,
    realRoot,
    parentSegments,
  );
  if (!parentDir) {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `Parent directory for "${displayPath}" is missing.`,
    );
  }

  const fullPath = join(parentDir, fileName);
  let preStat;
  try {
    preStat = await lstat(fullPath);
  } catch {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `Cannot inspect file "${displayPath}".`,
    );
  }

  if (preStat.isSymbolicLink()) {
    throw new AccessDiscoveryError(
      "DISCOVERY_SYMLINK_FORBIDDEN",
      `Refusing symbolic link "${displayPath}".`,
    );
  }
  if (!preStat.isFile()) {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `Path "${displayPath}" is not a regular file.`,
    );
  }
  if (preStat.size > maxBytes) {
    throw new AccessDiscoveryError(
      "DISCOVERY_FILE_TOO_LARGE",
      `File "${displayPath}" exceeds maximum allowed size (${maxBytes} bytes).`,
    );
  }

  let realFile: string;
  try {
    realFile = await realpath(fullPath);
  } catch {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `Cannot resolve file "${displayPath}".`,
    );
  }
  if (!isStrictlyWithinRoot(realFile, realRoot)) {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `File "${displayPath}" resolves outside the discovery root.`,
    );
  }

  const openFlags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  let handle;
  try {
    handle = await open(fullPath, openFlags);
  } catch (err) {
    if (isErrnoCode(err, "ELOOP")) {
      throw new AccessDiscoveryError(
        "DISCOVERY_SYMLINK_FORBIDDEN",
        `Refusing symbolic link "${displayPath}".`,
      );
    }
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `Cannot open file "${displayPath}".`,
    );
  }

  try {
    const fdStat = await handle.stat();
    if (!fdStat.isFile()) {
      throw new AccessDiscoveryError(
        "DISCOVERY_PATH_OUT_OF_BOUNDS",
        `Opened path "${displayPath}" is not a regular file.`,
      );
    }
    if (fdStat.size > maxBytes) {
      throw new AccessDiscoveryError(
        "DISCOVERY_FILE_TOO_LARGE",
        `File "${displayPath}" exceeds maximum allowed size (${maxBytes} bytes).`,
      );
    }

    const chunks: Buffer[] = [];
    const chunkBuf = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1));
    let totalBytes = 0;

    while (true) {
      const remaining = maxBytes + 1 - totalBytes;
      const toRead = Math.min(chunkBuf.length, remaining);
      const { bytesRead } = await handle.read(chunkBuf, 0, toRead, null);
      if (bytesRead === 0) break;
      totalBytes += bytesRead;
      if (totalBytes > maxBytes) {
        throw new AccessDiscoveryError(
          "DISCOVERY_FILE_TOO_LARGE",
          `File "${displayPath}" exceeds maximum allowed size (${maxBytes} bytes).`,
        );
      }
      chunks.push(Buffer.from(chunkBuf.subarray(0, bytesRead)));
    }

    const combined = Buffer.concat(chunks, totalBytes);
    if (combined.includes(0)) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_ENCODING",
        `File "${displayPath}" contains NUL bytes and is not valid text.`,
      );
    }

    let content: string;
    try {
      content = new TextDecoder("utf-8", { fatal: true }).decode(combined);
    } catch {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_ENCODING",
        `File "${displayPath}" is not valid UTF-8.`,
      );
    }

    return { content, byteLength: totalBytes };
  } finally {
    await handle.close().catch(() => {});
  }
}

// ---------------------------------------------------------------------------
// SQL Lexer & CREATE TABLE Parser (PostgreSQL / Supabase migrations)
// ---------------------------------------------------------------------------

type SqlTokenKind = "word" | "quotedIdent" | "string" | "symbol" | "other";

interface SqlToken {
  kind: SqlTokenKind;
  value: string;
  /** Uppercased value for unquoted words only; empty for quoted identifiers. */
  upper: string;
  /** PostgreSQL folded identifier name (lowercase for unquoted, exact for quoted). */
  ident: string;
  /** True if preceded immediately by an identifier/literal token with no gap (e.g. U&"..."). */
  adjacentPrefix?: string;
}

function isSqlIdentStart(ch: string): boolean {
  return /[a-zA-Z_]/.test(ch);
}

function isSqlIdentChar(ch: string): boolean {
  return /[a-zA-Z0-9_$]/.test(ch);
}

function readDollarTag(sql: string, start: number): string | null {
  if (sql[start] !== "$") return null;
  const next = sql[start + 1];
  if (next === "$") return "$$";
  if (next !== undefined && isSqlIdentStart(next)) {
    let i = start + 2;
    while (i < sql.length && isSqlIdentChar(sql[i]!)) {
      i++;
    }
    if (sql[i] === "$") {
      return sql.slice(start, i + 1);
    }
  }
  return null;
}

function tokenizeSql(sql: string, fileLabel: string): SqlToken[] {
  const tokens: SqlToken[] = [];
  let i = 0;

  while (i < sql.length) {
    const ch = sql[i]!;

    // Whitespace
    if (/\s/.test(ch)) {
      i++;
      continue;
    }

    // Line comment: -- ...
    if (ch === "-" && sql[i + 1] === "-") {
      i += 2;
      while (i < sql.length && sql[i] !== "\n") {
        i++;
      }
      continue;
    }

    // Nested block comment: /* ... /* ... */ ... */
    if (ch === "/" && sql[i + 1] === "*") {
      i += 2;
      let depth = 1;
      while (i < sql.length && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (sql[i] === "*" && sql[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      if (depth !== 0) {
        throw new AccessDiscoveryError(
          "DISCOVERY_INVALID_SQL",
          `Unterminated block comment in "${fileLabel}".`,
        );
      }
      continue;
    }

    // Single-quoted string literal (including E'...' escape strings)
    if (ch === "'") {
      const prev = tokens[tokens.length - 1];
      const isEscapeString =
        prev !== undefined &&
        prev.kind === "word" &&
        prev.upper === "E" &&
        i > 0 &&
        (sql[i - 1] === "e" || sql[i - 1] === "E");
      let j = i + 1;
      while (j < sql.length) {
        const cur = sql[j]!;
        if (isEscapeString && cur === "\\") {
          j += 2;
          continue;
        }
        if (cur === "'") {
          if (sql[j + 1] === "'") {
            j += 2;
            continue;
          }
          break;
        }
        j++;
      }
      if (j >= sql.length || sql[j] !== "'") {
        throw new AccessDiscoveryError(
          "DISCOVERY_INVALID_SQL",
          `Unterminated string literal in "${fileLabel}".`,
        );
      }
      tokens.push({ kind: "string", value: "", upper: "", ident: "" });
      i = j + 1;
      continue;
    }

    // Dollar-quoted string literal: $$...$$ or $tag$...$tag$
    if (ch === "$") {
      const prevChar = i > 0 ? sql[i - 1]! : "";
      if (!isSqlIdentChar(prevChar)) {
        const tag = readDollarTag(sql, i);
        if (tag !== null) {
          const end = sql.indexOf(tag, i + tag.length);
          if (end === -1) {
            throw new AccessDiscoveryError(
              "DISCOVERY_INVALID_SQL",
              `Unterminated dollar-quoted string in "${fileLabel}".`,
            );
          }
          tokens.push({ kind: "string", value: "", upper: "", ident: "" });
          i = end + tag.length;
          continue;
        }
      }
    }

    // Double-quoted identifier: "..."
    if (ch === '"') {
      const adjacentPrefix =
        i >= 2 && sql.slice(i - 2, i).toUpperCase() === "U&" ? "U&" : undefined;
      let j = i + 1;
      let ident = "";
      let closed = false;
      while (j < sql.length) {
        const cur = sql[j]!;
        if (cur === '"') {
          if (sql[j + 1] === '"') {
            ident += '"';
            j += 2;
            continue;
          }
          closed = true;
          j++;
          break;
        }
        ident += cur;
        j++;
      }
      if (!closed || ident.length === 0) {
        throw new AccessDiscoveryError(
          "DISCOVERY_INVALID_SQL",
          `Invalid or unterminated quoted identifier in "${fileLabel}".`,
        );
      }
      tokens.push({
        kind: "quotedIdent",
        value: ident,
        upper: "",
        ident,
        ...(adjacentPrefix ? { adjacentPrefix } : {}),
      });
      i = j;
      continue;
    }

    // Punctuation symbols relevant to DDL grammar
    if (ch === "(" || ch === ")" || ch === "," || ch === ";" || ch === ".") {
      tokens.push({ kind: "symbol", value: ch, upper: "", ident: "" });
      i++;
      continue;
    }

    // Unquoted word / keyword / identifier
    if (isSqlIdentStart(ch)) {
      let j = i + 1;
      while (j < sql.length && isSqlIdentChar(sql[j]!)) {
        j++;
      }
      const value = sql.slice(i, j);
      tokens.push({
        kind: "word",
        value,
        upper: value.toUpperCase(),
        ident: value.toLowerCase(),
      });
      i = j;
      continue;
    }

    // Numbers / operators / everything else
    tokens.push({ kind: "other", value: ch, upper: "", ident: "" });
    i++;
  }

  return tokens;
}

function splitSqlStatements(tokens: SqlToken[]): SqlToken[][] {
  const statements: SqlToken[][] = [];
  let current: SqlToken[] = [];
  for (const token of tokens) {
    if (token.kind === "symbol" && token.value === ";") {
      if (current.length > 0) {
        statements.push(current);
        current = [];
      }
      continue;
    }
    current.push(token);
  }
  if (current.length > 0) {
    statements.push(current);
  }
  return statements;
}

function isSqlWord(token: SqlToken | undefined, upper: string): boolean {
  return token !== undefined && token.kind === "word" && token.upper === upper;
}

function isSqlSymbol(token: SqlToken | undefined, sym: string): boolean {
  return token !== undefined && token.kind === "symbol" && token.value === sym;
}

function isSqlIdentToken(token: SqlToken | undefined): token is SqlToken {
  return (
    token !== undefined &&
    (token.kind === "word" || token.kind === "quotedIdent")
  );
}

interface ParsedRelationName {
  schema: string | null;
  name: string;
  nextIndex: number;
}

function parseRelationName(
  stmt: SqlToken[],
  startIndex: number,
  fileLabel: string,
): ParsedRelationName | null {
  const first = stmt[startIndex];
  if (!isSqlIdentToken(first)) return null;
  if (first.adjacentPrefix === "U&") {
    throw new AccessDiscoveryError(
      "DISCOVERY_UNSUPPORTED_TABLE",
      `Unicode-escaped identifier in "${fileLabel}" is not supported.`,
    );
  }

  if (isSqlSymbol(stmt[startIndex + 1], ".")) {
    const second = stmt[startIndex + 2];
    if (!isSqlIdentToken(second)) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_SQL",
        `Incomplete schema-qualified table name in "${fileLabel}".`,
      );
    }
    if (second.adjacentPrefix === "U&") {
      throw new AccessDiscoveryError(
        "DISCOVERY_UNSUPPORTED_TABLE",
        `Unicode-escaped identifier in "${fileLabel}" is not supported.`,
      );
    }
    // Reject 3+ part names like catalog.schema.table as unsupported for discovery.
    if (isSqlSymbol(stmt[startIndex + 3], ".")) {
      throw new AccessDiscoveryError(
        "DISCOVERY_UNSUPPORTED_TABLE",
        `Three-part table names in "${fileLabel}" are not supported.`,
      );
    }
    return { schema: first.ident, name: second.ident, nextIndex: startIndex + 3 };
  }

  return { schema: null, name: first.ident, nextIndex: startIndex + 1 };
}

function matchesTargetPublicTable(
  rel: ParsedRelationName,
  targetTableLower: string,
  currentSearchPath: "public" | null,
  fileLabel: string,
  stmtLabel: string,
): boolean {
  if (rel.name !== targetTableLower) {
    return false;
  }
  if (rel.schema !== null) {
    return rel.schema === "public";
  }
  if (currentSearchPath !== "public") {
    throw new AccessDiscoveryError(
      "DISCOVERY_AMBIGUOUS_TABLE",
      `Unqualified ${stmtLabel} for "${targetTableLower}" in "${fileLabel}" follows a non-public or unknown search_path.`,
    );
  }
  return true;
}

function findMatchingParen(tokens: SqlToken[], openIndex: number): number {
  let depth = 0;
  for (let i = openIndex; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (isSqlSymbol(tok, "(")) {
      depth++;
    } else if (isSqlSymbol(tok, ")")) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevelCommas(tokens: SqlToken[]): SqlToken[][] {
  const items: SqlToken[][] = [];
  let current: SqlToken[] = [];
  let depth = 0;
  for (const tok of tokens) {
    if (isSqlSymbol(tok, "(")) {
      depth++;
      current.push(tok);
    } else if (isSqlSymbol(tok, ")")) {
      depth--;
      current.push(tok);
    } else if (isSqlSymbol(tok, ",") && depth === 0) {
      items.push(current);
      current = [];
    } else {
      current.push(tok);
    }
  }
  items.push(current);
  return items;
}

function extractSinglePkColumnFromList(
  tokens: SqlToken[],
  pkStartAfterKey: number,
  fileLabel: string,
  targetTableLower: string,
): string {
  const openTok = tokens[pkStartAfterKey];
  if (!isSqlSymbol(openTok, "(")) {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_SQL",
      `Malformed PRIMARY KEY clause on table "${targetTableLower}" in "${fileLabel}".`,
    );
  }
  const closeIdx = findMatchingParen(tokens, pkStartAfterKey);
  if (closeIdx === -1) {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_SQL",
      `Unterminated PRIMARY KEY column list on table "${targetTableLower}" in "${fileLabel}".`,
    );
  }
  const inner = tokens.slice(pkStartAfterKey + 1, closeIdx);
  const cols = splitTopLevelCommas(inner).filter((part) => part.length > 0);
  if (cols.length !== 1 || cols[0]!.length !== 1 || !isSqlIdentToken(cols[0]![0])) {
    throw new AccessDiscoveryError(
      "DISCOVERY_AMBIGUOUS_PRIMARY_KEY",
      `Composite or non-simple PRIMARY KEY on table "${targetTableLower}" in "${fileLabel}" is not supported.`,
    );
  }
  return cols[0]![0]!.ident;
}

function hasInlinePrimaryKey(item: SqlToken[]): boolean {
  let depth = 0;
  for (let i = 1; i < item.length - 1; i++) {
    const tok = item[i]!;
    if (isSqlSymbol(tok, "(")) {
      depth++;
      continue;
    }
    if (isSqlSymbol(tok, ")")) {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth === 0 && isSqlWord(tok, "PRIMARY") && isSqlWord(item[i + 1], "KEY")) {
      return true;
    }
  }
  return false;
}

const TABLE_CONSTRAINT_START_KEYWORDS = new Set([
  "CONSTRAINT",
  "PRIMARY",
  "UNIQUE",
  "CHECK",
  "FOREIGN",
  "EXCLUDE",
]);

function parseCreateTableBody(
  bodyTokens: SqlToken[],
  targetTableLower: string,
  fileLabel: string,
): DiscoveredTable {
  const items = splitTopLevelCommas(bodyTokens);
  const columns: string[] = [];
  const seenColumns = new Set<string>();
  const pkColumns = new Set<string>();

  for (const item of items) {
    if (item.length === 0) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_SQL",
        `Empty entry in CREATE TABLE body for "${targetTableLower}" in "${fileLabel}".`,
      );
    }

    const first = item[0]!;
    if (isSqlWord(first, "LIKE")) {
      throw new AccessDiscoveryError(
        "DISCOVERY_UNSUPPORTED_TABLE",
        `Table "${targetTableLower}" in "${fileLabel}" uses LIKE clause, whose columns cannot be resolved statically.`,
      );
    }

    // Table-level constraint
    if (first.kind === "word" && TABLE_CONSTRAINT_START_KEYWORDS.has(first.upper)) {
      let idx = 0;
      if (isSqlWord(item[idx], "CONSTRAINT")) {
        idx += 2; // skip CONSTRAINT <name>
      }
      if (isSqlWord(item[idx], "PRIMARY") && isSqlWord(item[idx + 1], "KEY")) {
        const pkCol = extractSinglePkColumnFromList(
          item,
          idx + 2,
          fileLabel,
          targetTableLower,
        );
        pkColumns.add(pkCol);
      }
      continue;
    }

    if (!isSqlIdentToken(first)) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_SQL",
        `Unexpected token in CREATE TABLE body for "${targetTableLower}" in "${fileLabel}".`,
      );
    }
    if (first.adjacentPrefix === "U&") {
      throw new AccessDiscoveryError(
        "DISCOVERY_UNSUPPORTED_TABLE",
        `Unicode-escaped column identifier in "${fileLabel}" is not supported.`,
      );
    }

    const colName = first.ident;
    if (
      colName.length === 0 ||
      colName.length > MAX_IDENTIFIER_LENGTH ||
      FORBIDDEN_KEYS.has(colName) ||
      !SQL_IDENT_RE.test(colName)
    ) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_COLUMN",
        `Column identifier on table "${targetTableLower}" in "${fileLabel}" is invalid or unsupported.`,
      );
    }
    if (item.length < 2) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_SQL",
        `Column "${colName}" on table "${targetTableLower}" in "${fileLabel}" is missing a type definition.`,
      );
    }
    if (seenColumns.has(colName)) {
      throw new AccessDiscoveryError(
        "DISCOVERY_AMBIGUOUS_COLUMN",
        `Duplicate column "${colName}" on table "${targetTableLower}" in "${fileLabel}".`,
      );
    }

    seenColumns.add(colName);
    columns.push(colName);

    if (hasInlinePrimaryKey(item)) {
      pkColumns.add(colName);
    }
  }

  if (columns.length === 0) {
    throw new AccessDiscoveryError(
      "DISCOVERY_UNSUPPORTED_TABLE",
      `Table "${targetTableLower}" in "${fileLabel}" defines no columns.`,
    );
  }

  if (pkColumns.size > 1) {
    throw new AccessDiscoveryError(
      "DISCOVERY_AMBIGUOUS_PRIMARY_KEY",
      `Multiple primary key declarations found on table "${targetTableLower}" in "${fileLabel}".`,
    );
  }

  const primaryKeyColumn = pkColumns.size === 1 ? [...pkColumns][0]! : undefined;
  if (primaryKeyColumn !== undefined && !seenColumns.has(primaryKeyColumn)) {
    throw new AccessDiscoveryError(
      "DISCOVERY_INVALID_SQL",
      `PRIMARY KEY column "${primaryKeyColumn}" is not defined on table "${targetTableLower}" in "${fileLabel}".`,
    );
  }

  return {
    columns,
    ...(primaryKeyColumn !== undefined ? { primaryKeyColumn } : {}),
    sourceFile: fileLabel,
  };
}

function updateSearchPathState(
  stmt: SqlToken[],
  current: "public" | null,
): "public" | null {
  if (isSqlWord(stmt[0], "RESET") && isSqlWord(stmt[1], "SEARCH_PATH")) {
    return "public";
  }
  if (!isSqlWord(stmt[0], "SET")) {
    return current;
  }
  let idx = 1;
  if (isSqlWord(stmt[idx], "LOCAL") || isSqlWord(stmt[idx], "SESSION")) {
    idx++;
  }
  if (!isSqlWord(stmt[idx], "SEARCH_PATH")) {
    return current;
  }
  idx++;
  if (isSqlWord(stmt[idx], "TO") || (stmt[idx]?.kind === "other" && stmt[idx]?.value === "=")) {
    idx++;
  } else {
    return null;
  }
  const valueTokens = stmt.slice(idx);
  if (
    valueTokens.length === 1 &&
    isSqlIdentToken(valueTokens[0]) &&
    valueTokens[0]!.ident === "public"
  ) {
    return "public";
  }
  return null;
}

function isAllowedAlterTableAction(action: SqlToken[]): boolean {
  if (action.length === 0) return false;
  // ENABLE | DISABLE [ROW LEVEL SECURITY]
  if (
    (isSqlWord(action[0], "ENABLE") || isSqlWord(action[0], "DISABLE")) &&
    isSqlWord(action[1], "ROW") &&
    isSqlWord(action[2], "LEVEL") &&
    isSqlWord(action[3], "SECURITY")
  ) {
    return true;
  }
  // FORCE | NO FORCE ROW LEVEL SECURITY
  if (
    isSqlWord(action[0], "FORCE") &&
    isSqlWord(action[1], "ROW") &&
    isSqlWord(action[2], "LEVEL") &&
    isSqlWord(action[3], "SECURITY")
  ) {
    return true;
  }
  if (
    isSqlWord(action[0], "NO") &&
    isSqlWord(action[1], "FORCE") &&
    isSqlWord(action[2], "ROW") &&
    isSqlWord(action[3], "LEVEL") &&
    isSqlWord(action[4], "SECURITY")
  ) {
    return true;
  }
  // OWNER TO <role>
  if (isSqlWord(action[0], "OWNER") && isSqlWord(action[1], "TO")) {
    return true;
  }
  return false;
}

function inspectMigrationSql(
  sql: string,
  fileLabel: string,
  targetTableLower: string,
): DiscoveredTable[] {
  const tokens = tokenizeSql(sql, fileLabel);
  const statements = splitSqlStatements(tokens);
  const matches: DiscoveredTable[] = [];
  let currentSearchPath: "public" | null = "public";

  for (const stmt of statements) {
    currentSearchPath = updateSearchPathState(stmt, currentSearchPath);

    // Reject DROP TABLE targeting our table so we never return a dropped table.
    if (isSqlWord(stmt[0], "DROP") && isSqlWord(stmt[1], "TABLE")) {
      let idx = 2;
      if (isSqlWord(stmt[idx], "IF") && isSqlWord(stmt[idx + 1], "EXISTS")) {
        idx += 2;
      }
      const listParts = splitTopLevelCommas(stmt.slice(idx));
      for (const part of listParts) {
        const rel = parseRelationName(part, 0, fileLabel);
        if (
          rel &&
          matchesTargetPublicTable(rel, targetTableLower, currentSearchPath, fileLabel, "DROP TABLE")
        ) {
          throw new AccessDiscoveryError(
            "DISCOVERY_UNSUPPORTED_MIGRATION",
            `DROP TABLE affecting "${targetTableLower}" in "${fileLabel}" is not supported by static CREATE TABLE discovery.`,
          );
        }
      }
      continue;
    }

    // Check ALTER TABLE targeting our table (allow RLS / OWNER TO only),
    // and reject renaming any other table to the target table name.
    if (isSqlWord(stmt[0], "ALTER") && isSqlWord(stmt[1], "TABLE")) {
      let idx = 2;
      if (isSqlWord(stmt[idx], "IF") && isSqlWord(stmt[idx + 1], "EXISTS")) {
        idx += 2;
      }
      if (isSqlWord(stmt[idx], "ONLY")) {
        idx++;
      }
      const rel = parseRelationName(stmt, idx, fileLabel);
      if (rel) {
        const actions = splitTopLevelCommas(stmt.slice(rel.nextIndex));
        if (
          matchesTargetPublicTable(rel, targetTableLower, currentSearchPath, fileLabel, "ALTER TABLE")
        ) {
          for (const action of actions) {
            if (!isAllowedAlterTableAction(action)) {
              throw new AccessDiscoveryError(
                "DISCOVERY_UNSUPPORTED_MIGRATION",
                `Unsupported ALTER TABLE mutation on "${targetTableLower}" in "${fileLabel}".`,
              );
            }
          }
        } else {
          for (const action of actions) {
            if (isSqlWord(action[0], "RENAME") && isSqlWord(action[1], "TO")) {
              const targetRel = parseRelationName(action, 2, fileLabel);
              if (
                targetRel &&
                targetRel.name === targetTableLower &&
                (targetRel.schema === "public" ||
                  (targetRel.schema === null &&
                    (rel.schema === "public" ||
                      (rel.schema === null && currentSearchPath === "public"))))
              ) {
                throw new AccessDiscoveryError(
                  "DISCOVERY_UNSUPPORTED_MIGRATION",
                  `ALTER TABLE ... RENAME TO "${targetTableLower}" in "${fileLabel}" is not supported by static CREATE TABLE discovery.`,
                );
              }
            }
          }
        }
      }
      continue;
    }

    if (!isSqlWord(stmt[0], "CREATE")) {
      continue;
    }

    let idx = 1;
    let isTemp = false;
    if (isSqlWord(stmt[idx], "GLOBAL") || isSqlWord(stmt[idx], "LOCAL")) {
      idx++;
    }
    if (isSqlWord(stmt[idx], "TEMP") || isSqlWord(stmt[idx], "TEMPORARY")) {
      isTemp = true;
      idx++;
    } else if (isSqlWord(stmt[idx], "UNLOGGED")) {
      idx++;
    }

    if (!isSqlWord(stmt[idx], "TABLE")) {
      continue;
    }
    idx++;

    if (isTemp) {
      continue;
    }

    if (
      isSqlWord(stmt[idx], "IF") &&
      isSqlWord(stmt[idx + 1], "NOT") &&
      isSqlWord(stmt[idx + 2], "EXISTS")
    ) {
      idx += 3;
    }

    const rel = parseRelationName(stmt, idx, fileLabel);
    if (!rel) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_SQL",
        `Malformed CREATE TABLE statement in "${fileLabel}".`,
      );
    }

    if (
      !matchesTargetPublicTable(rel, targetTableLower, currentSearchPath, fileLabel, "CREATE TABLE")
    ) {
      continue;
    }

    const afterName = stmt[rel.nextIndex];
    if (isSqlWord(afterName, "PARTITION")) {
      throw new AccessDiscoveryError(
        "DISCOVERY_UNSUPPORTED_TABLE",
        `Partitioned CREATE TABLE "${targetTableLower}" in "${fileLabel}" is not supported.`,
      );
    }
    if (isSqlWord(afterName, "AS")) {
      throw new AccessDiscoveryError(
        "DISCOVERY_UNSUPPORTED_TABLE",
        `CREATE TABLE ... AS for "${targetTableLower}" in "${fileLabel}" is not supported.`,
      );
    }
    if (!isSqlSymbol(afterName, "(")) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_SQL",
        `Expected column list '(' after CREATE TABLE "${targetTableLower}" in "${fileLabel}".`,
      );
    }

    const closeIdx = findMatchingParen(stmt, rel.nextIndex);
    if (closeIdx === -1) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_SQL",
        `Unterminated column list for CREATE TABLE "${targetTableLower}" in "${fileLabel}".`,
      );
    }

    // Reject INHERITS because inherited columns are not declared in this body.
    const trailing = stmt.slice(closeIdx + 1);
    for (const tok of trailing) {
      if (isSqlWord(tok, "INHERITS")) {
        throw new AccessDiscoveryError(
          "DISCOVERY_UNSUPPORTED_TABLE",
          `Table "${targetTableLower}" in "${fileLabel}" uses INHERITS, whose columns cannot be resolved statically.`,
        );
      }
    }

    const bodyTokens = stmt.slice(rel.nextIndex + 1, closeIdx);
    matches.push(parseCreateTableBody(bodyTokens, targetTableLower, fileLabel));
  }

  return matches;
}

async function discoverTableSchema(
  inputs: ValidatedInputs,
): Promise<DiscoveredTable> {
  const migrationsSegments = [...inputs.schemaRootSegments, "supabase", "migrations"];
  const migrationsLabel = migrationsSegments.join("/");
  const migrationsDir = await resolveSafeDirectory(
    inputs.resolvedRoot,
    inputs.realRoot,
    migrationsSegments,
  );
  if (!migrationsDir) {
    throw new AccessDiscoveryError(
      "DISCOVERY_MISSING_MIGRATIONS",
      `Directory ${migrationsLabel} was not found under discovery root.`,
    );
  }

  let entries;
  try {
    entries = await readdir(migrationsDir, { withFileTypes: true });
  } catch {
    throw new AccessDiscoveryError(
      "DISCOVERY_MISSING_MIGRATIONS",
      `Unable to read ${migrationsLabel} directory.`,
    );
  }

  if (entries.length > MAX_MIGRATION_DIR_ENTRIES) {
    throw new AccessDiscoveryError(
      "DISCOVERY_TOO_MANY_FILES",
      `${migrationsLabel} exceeds maximum directory entry limit (${MAX_MIGRATION_DIR_ENTRIES}).`,
    );
  }

  entries.sort((a, b) => compareCodePoint(a.name, b.name));

  const sqlFileNames: string[] = [];
  for (const entry of entries) {
    assertValidSegment(entry.name, `${migrationsLabel}/${entry.name}`);
    const entryPath = join(migrationsDir, entry.name);
    let info;
    try {
      info = await lstat(entryPath);
    } catch {
      throw new AccessDiscoveryError(
        "DISCOVERY_PATH_OUT_OF_BOUNDS",
        `Unable to inspect ${migrationsLabel}/${entry.name}.`,
      );
    }
    if (info.isSymbolicLink()) {
      throw new AccessDiscoveryError(
        "DISCOVERY_SYMLINK_FORBIDDEN",
        `Refusing symbolic link "${migrationsLabel}/${entry.name}".`,
      );
    }
    if (entry.name.toLowerCase().endsWith(".sql")) {
      if (!info.isFile()) {
        throw new AccessDiscoveryError(
          "DISCOVERY_PATH_OUT_OF_BOUNDS",
          `Migration entry "${migrationsLabel}/${entry.name}" is not a regular file.`,
        );
      }
      sqlFileNames.push(entry.name);
    }
  }

  if (sqlFileNames.length === 0) {
    throw new AccessDiscoveryError(
      "DISCOVERY_MISSING_MIGRATIONS",
      `No .sql migration files found in ${migrationsLabel}.`,
    );
  }
  if (sqlFileNames.length > MAX_MIGRATION_FILES) {
    throw new AccessDiscoveryError(
      "DISCOVERY_TOO_MANY_FILES",
      `${migrationsLabel} contains too many SQL files (max ${MAX_MIGRATION_FILES}).`,
    );
  }

  const allMatches: DiscoveredTable[] = [];
  let totalBytes = 0;

  for (const fileName of sqlFileNames) {
    const relSegments = [...migrationsSegments, fileName];
    const relPath = relSegments.join("/");
    const remainingBudget = MAX_TOTAL_MIGRATION_BYTES - totalBytes;
    const fileLimit = Math.min(MAX_MIGRATION_FILE_BYTES, remainingBudget);
    if (fileLimit <= 0) {
      throw new AccessDiscoveryError(
        "DISCOVERY_FILE_TOO_LARGE",
        `Total SQL migration size exceeds limit (${MAX_TOTAL_MIGRATION_BYTES} bytes).`,
      );
    }
    const { content, byteLength } = await readRegularUtf8FileSafe(
      inputs.resolvedRoot,
      inputs.realRoot,
      relSegments,
      fileLimit,
    );
    totalBytes += byteLength;

    const found = inspectMigrationSql(content, relPath, inputs.tableLower);
    allMatches.push(...found);
  }

  if (allMatches.length === 0) {
    throw new AccessDiscoveryError(
      "DISCOVERY_MISSING_TABLE",
      `No CREATE TABLE public.${inputs.table} definition found in ${migrationsLabel}.`,
    );
  }
  if (allMatches.length > 1) {
    const files = [...new Set(allMatches.map((m) => m.sourceFile))].join(", ");
    throw new AccessDiscoveryError(
      "DISCOVERY_AMBIGUOUS_TABLE",
      `Multiple CREATE TABLE public.${inputs.table} definitions found (${files}).`,
    );
  }

  return allMatches[0]!;
}

// ---------------------------------------------------------------------------
// JS/TS Lexer & Next.js App Router GET Export Parser
// ---------------------------------------------------------------------------

type JsTokenKind = "ident" | "punct" | "string" | "template" | "regex" | "number";

interface JsToken {
  kind: JsTokenKind;
  value: string;
  /** True when a line terminator appeared before this token (for ASI / regex checks). */
  newlineBefore: boolean;
}

const REGEX_PRECEDING_KEYWORDS = new Set([
  "return",
  "throw",
  "case",
  "delete",
  "void",
  "typeof",
  "in",
  "instanceof",
  "new",
  "of",
  "await",
  "yield",
  "export",
  "default",
  "else",
  "do",
]);

const REGEX_PRECEDING_PUNCTS = new Set([
  "(",
  "[",
  "{",
  ",",
  ";",
  ":",
  "?",
  "=",
  "!",
  "&",
  "|",
  "^",
  "~",
  "+",
  "-",
  "*",
  "%",
  "<",
  ">",
]);

function canPrecedeRegex(prev: JsToken | undefined): boolean {
  if (!prev) return true;
  if (prev.kind === "punct") {
    return REGEX_PRECEDING_PUNCTS.has(prev.value);
  }
  if (prev.kind === "template" && prev.value === "${") {
    return true;
  }
  if (prev.kind === "ident") {
    return REGEX_PRECEDING_KEYWORDS.has(prev.value);
  }
  return false;
}

function isJsIdentStart(ch: string): boolean {
  return /[a-zA-Z_$]/.test(ch);
}

function isJsIdentChar(ch: string): boolean {
  return /[a-zA-Z0-9_$]/.test(ch);
}

function tokenizeJs(source: string, fileLabel: string): JsToken[] {
  const tokens: JsToken[] = [];
  const templateBraceStack: number[] = [];
  let braceDepth = 0;
  let i = 0;
  let sawNewline = false;

  const pushToken = (kind: JsTokenKind, value: string): void => {
    tokens.push({ kind, value, newlineBefore: sawNewline });
    sawNewline = false;
  };

  while (i < source.length) {
    const ch = source[i]!;

    // Whitespace & newlines
    if (ch === "\n" || ch === "\r" || ch === "\u2028" || ch === "\u2029") {
      sawNewline = true;
      i++;
      continue;
    }
    if (/\s/.test(ch)) {
      i++;
      continue;
    }

    // Single-line comment
    if (ch === "/" && source[i + 1] === "/") {
      i += 2;
      while (
        i < source.length &&
        source[i] !== "\n" &&
        source[i] !== "\r" &&
        source[i] !== "\u2028" &&
        source[i] !== "\u2029"
      ) {
        i++;
      }
      continue;
    }

    // Block comment
    if (ch === "/" && source[i + 1] === "*") {
      i += 2;
      let closed = false;
      while (i < source.length) {
        const cur = source[i]!;
        if (cur === "\n" || cur === "\r" || cur === "\u2028" || cur === "\u2029") {
          sawNewline = true;
        }
        if (cur === "*" && source[i + 1] === "/") {
          closed = true;
          i += 2;
          break;
        }
        i++;
      }
      if (!closed) {
        throw new AccessDiscoveryError(
          "DISCOVERY_INVALID_ROUTE_FILE",
          `Unterminated block comment in "${fileLabel}".`,
        );
      }
      continue;
    }

    // String literal '...' or "..."
    if (ch === "'" || ch === '"') {
      let j = i + 1;
      let closed = false;
      while (j < source.length) {
        const cur = source[j]!;
        if (cur === "\\") {
          j += 2;
          continue;
        }
        if (cur === ch) {
          closed = true;
          j++;
          break;
        }
        if (cur === "\n" || cur === "\r") {
          break;
        }
        j++;
      }
      if (!closed) {
        throw new AccessDiscoveryError(
          "DISCOVERY_INVALID_ROUTE_FILE",
          `Unterminated string literal in "${fileLabel}".`,
        );
      }
      pushToken("string", "");
      i = j;
      continue;
    }

    // Template literal `...` (tracks nested ${ ... } expressions)
    if (ch === "`") {
      let j = i + 1;
      let closed = false;
      while (j < source.length) {
        const cur = source[j]!;
        if (cur === "\\") {
          j += 2;
          continue;
        }
        if (cur === "$" && source[j + 1] === "{") {
          templateBraceStack.push(braceDepth);
          braceDepth++;
          pushToken("template", "${");
          i = j + 2;
          closed = true;
          break;
        }
        if (cur === "`") {
          pushToken("template", "");
          i = j + 1;
          closed = true;
          break;
        }
        if (cur === "\n" || cur === "\r") {
          sawNewline = true;
        }
        j++;
      }
      if (!closed) {
        throw new AccessDiscoveryError(
          "DISCOVERY_INVALID_ROUTE_FILE",
          `Unterminated template literal in "${fileLabel}".`,
        );
      }
      continue;
    }

    // Closing brace that resumes an enclosing template literal
    if (
      ch === "}" &&
      templateBraceStack.length > 0 &&
      braceDepth - 1 === templateBraceStack[templateBraceStack.length - 1]
    ) {
      templateBraceStack.pop();
      braceDepth--;
      pushToken("template", "}");
      let j = i + 1;
      let closed = false;
      while (j < source.length) {
        const cur = source[j]!;
        if (cur === "\\") {
          j += 2;
          continue;
        }
        if (cur === "$" && source[j + 1] === "{") {
          templateBraceStack.push(braceDepth);
          braceDepth++;
          pushToken("template", "${");
          i = j + 2;
          closed = true;
          break;
        }
        if (cur === "`") {
          pushToken("template", "");
          i = j + 1;
          closed = true;
          break;
        }
        if (cur === "\n" || cur === "\r") {
          sawNewline = true;
        }
        j++;
      }
      if (!closed) {
        throw new AccessDiscoveryError(
          "DISCOVERY_INVALID_ROUTE_FILE",
          `Unterminated template literal continuation in "${fileLabel}".`,
        );
      }
      continue;
    }

    // Regex literal vs division operator
    if (ch === "/" && canPrecedeRegex(tokens[tokens.length - 1])) {
      let j = i + 1;
      let inCharClass = false;
      let closed = false;
      while (j < source.length) {
        const cur = source[j]!;
        if (cur === "\\") {
          j += 2;
          continue;
        }
        if (cur === "[") {
          inCharClass = true;
        } else if (cur === "]") {
          inCharClass = false;
        } else if (cur === "/" && !inCharClass) {
          closed = true;
          j++;
          while (j < source.length && /[a-zA-Z]/.test(source[j]!)) {
            j++;
          }
          break;
        } else if (cur === "\n" || cur === "\r") {
          break;
        }
        j++;
      }
      if (!closed) {
        throw new AccessDiscoveryError(
          "DISCOVERY_INVALID_ROUTE_FILE",
          `Unterminated regular expression literal in "${fileLabel}".`,
        );
      }
      pushToken("regex", "");
      i = j;
      continue;
    }

    // Identifier / keyword
    if (isJsIdentStart(ch)) {
      let j = i + 1;
      while (j < source.length && isJsIdentChar(source[j]!)) {
        j++;
      }
      pushToken("ident", source.slice(i, j));
      i = j;
      continue;
    }

    // Number literal (skip cleanly)
    if (/[0-9]/.test(ch)) {
      let j = i + 1;
      while (j < source.length && /[0-9a-zA-Z_.]/.test(source[j]!)) {
        j++;
      }
      pushToken("number", "");
      i = j;
      continue;
    }

    // Track brace depth for top-level export detection
    if (ch === "{") {
      braceDepth++;
      pushToken("punct", "{");
      i++;
      continue;
    }
    if (ch === "}") {
      braceDepth = Math.max(0, braceDepth - 1);
      pushToken("punct", "}");
      i++;
      continue;
    }

    // Punctuation / operator (single-char is sufficient for export parsing)
    pushToken("punct", ch);
    i++;
  }

  return tokens;
}

function isJsIdent(tok: JsToken | undefined, value?: string): boolean {
  if (!tok || tok.kind !== "ident") return false;
  return value === undefined ? true : tok.value === value;
}

function isJsPunct(tok: JsToken | undefined, value: string): boolean {
  return tok !== undefined && tok.kind === "punct" && tok.value === value;
}

function findMatchingDelimiter(
  tokens: JsToken[],
  openIndex: number,
  openChar: string,
  closeChar: string,
): number {
  let depth = 0;
  for (let i = openIndex; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (openChar === "{" && tok.kind === "template") {
      if (tok.value === "${") {
        depth++;
        continue;
      }
      if (tok.value === "}") {
        depth--;
        if (depth === 0) return i;
        continue;
      }
    }
    if (isJsPunct(tok, openChar)) {
      depth++;
    } else if (isJsPunct(tok, closeChar)) {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function countGetInDestructuringPattern(
  tokens: JsToken[],
  startIndex: number,
  endIndex: number,
  fileLabel: string,
): number {
  let count = 0;
  let i = startIndex;
  const open = tokens[i];
  if (isJsPunct(open, "{")) {
    const close = findMatchingDelimiter(tokens, i, "{", "}");
    if (close === -1 || close > endIndex) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_ROUTE_FILE",
        `Unterminated destructuring export in "${fileLabel}".`,
      );
    }
    // Walk top-level properties inside { ... }
    let j = i + 1;
    while (j < close) {
      if (isJsPunct(tokens[j], ",") || isJsPunct(tokens[j], ".")) {
        j++;
        continue;
      }
      // Skip rest element `...name`
      if (
        isJsPunct(tokens[j], ".") &&
        isJsPunct(tokens[j + 1], ".") &&
        isJsPunct(tokens[j + 2], ".")
      ) {
        j += 3;
      }
      const key = tokens[j];
      if (isJsPunct(tokens[j + 1], ":")) {
        // `{ key: target }` — recursively inspect target
        let targetEnd = j + 2;
        let depth = 0;
        while (targetEnd < close) {
          const t = tokens[targetEnd]!;
          if (isJsPunct(t, "{") || isJsPunct(t, "[") || isJsPunct(t, "(")) {
            depth++;
          } else if (isJsPunct(t, "}") || isJsPunct(t, "]") || isJsPunct(t, ")")) {
            depth--;
          } else if (depth === 0 && (isJsPunct(t, ",") || isJsPunct(t, "="))) {
            break;
          }
          targetEnd++;
        }
        const targetTok = tokens[j + 2];
        if (isJsPunct(targetTok, "{") || isJsPunct(targetTok, "[")) {
          count += countGetInDestructuringPattern(tokens, j + 2, targetEnd, fileLabel);
        } else if (isJsIdent(targetTok, "GET")) {
          count++;
        }
        j = targetEnd;
        // Skip default value `= expr`
        if (isJsPunct(tokens[j], "=")) {
          j++;
          let d = 0;
          while (j < close) {
            const t = tokens[j]!;
            if (isJsPunct(t, "{") || isJsPunct(t, "[") || isJsPunct(t, "(")) {
              d++;
            } else if (isJsPunct(t, "}") || isJsPunct(t, "]") || isJsPunct(t, ")")) {
              d--;
            } else if (d === 0 && isJsPunct(t, ",")) {
              break;
            }
            j++;
          }
        }
        continue;
      }
      // Shorthand `{ GET }` or `{ GET = fallback }`
      if (isJsIdent(key, "GET")) {
        count++;
      }
      j++;
      let d = 0;
      while (j < close) {
        const t = tokens[j]!;
        if (isJsPunct(t, "{") || isJsPunct(t, "[") || isJsPunct(t, "(")) {
          d++;
        } else if (isJsPunct(t, "}") || isJsPunct(t, "]") || isJsPunct(t, ")")) {
          d--;
        } else if (d === 0 && isJsPunct(t, ",")) {
          break;
        }
        j++;
      }
    }
    return count;
  }

  if (isJsPunct(open, "[")) {
    const close = findMatchingDelimiter(tokens, i, "[", "]");
    if (close === -1 || close > endIndex) {
      throw new AccessDiscoveryError(
        "DISCOVERY_INVALID_ROUTE_FILE",
        `Unterminated array destructuring export in "${fileLabel}".`,
      );
    }
    let j = i + 1;
    while (j < close) {
      if (isJsPunct(tokens[j], ",")) {
        j++;
        continue;
      }
      if (isJsPunct(tokens[j], "{") || isJsPunct(tokens[j], "[")) {
        const endChar = isJsPunct(tokens[j], "{") ? "}" : "]";
        const startChar = isJsPunct(tokens[j], "{") ? "{" : "[";
        const nestedClose = findMatchingDelimiter(tokens, j, startChar, endChar);
        if (nestedClose === -1) break;
        count += countGetInDestructuringPattern(tokens, j, nestedClose, fileLabel);
        j = nestedClose + 1;
      } else {
        if (isJsIdent(tokens[j], "GET")) {
          count++;
        }
        j++;
      }
      let d = 0;
      while (j < close) {
        const t = tokens[j]!;
        if (isJsPunct(t, "{") || isJsPunct(t, "[") || isJsPunct(t, "(")) {
          d++;
        } else if (isJsPunct(t, "}") || isJsPunct(t, "]") || isJsPunct(t, ")")) {
          d--;
        } else if (d === 0 && isJsPunct(t, ",")) {
          break;
        }
        j++;
      }
    }
  }

  return count;
}

function inspectRouteGetExports(source: string, fileLabel: string): void {
  const tokens = tokenizeJs(source, fileLabel);
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  let getExportCount = 0;

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;

    if (tok.kind === "template") {
      if (tok.value === "${") {
        braceDepth++;
      } else if (tok.value === "}") {
        braceDepth = Math.max(0, braceDepth - 1);
      }
      continue;
    }

    if (braceDepth === 0 && parenDepth === 0 && bracketDepth === 0 && isJsIdent(tok, "export")) {
      const next = tokens[i + 1];

      // Type-only exports and ambient declarations never create runtime HTTP handlers.
      if (
        isJsIdent(next, "type") ||
        isJsIdent(next, "interface") ||
        isJsIdent(next, "declare") ||
        isJsIdent(next, "namespace") ||
        isJsIdent(next, "enum") ||
        isJsIdent(next, "default")
      ) {
        continue;
      }

      // export * from "..." (wildcard re-export cannot be resolved without following imports)
      if (isJsPunct(next, "*")) {
        if (isJsIdent(tokens[i + 2], "as")) {
          // `export * as ns from "..."` creates a namespace, not a GET handler.
          continue;
        }
        throw new AccessDiscoveryError(
          "DISCOVERY_UNSUPPORTED_ROUTE_EXPORT",
          `Wildcard re-export in "${fileLabel}" is not supported by static GET discovery.`,
        );
      }

      // export [async] function GET(...)
      if (isJsIdent(next, "function")) {
        const nameTok = isJsPunct(tokens[i + 2], "*") ? tokens[i + 3] : tokens[i + 2];
        if (isJsIdent(nameTok, "GET")) {
          getExportCount++;
        }
        continue;
      }
      if (isJsIdent(next, "async") && isJsIdent(tokens[i + 2], "function")) {
        const nameTok = isJsPunct(tokens[i + 3], "*") ? tokens[i + 4] : tokens[i + 3];
        if (isJsIdent(nameTok, "GET")) {
          getExportCount++;
        }
        continue;
      }

      // export const|let|var ...
      if (isJsIdent(next, "const") || isJsIdent(next, "let") || isJsIdent(next, "var")) {
        // Walk each top-level declarator in `export const a = ..., b = ...;`
        let j = i + 2;
        let expectDeclarator = true;
        let localBrace = 0;
        let localParen = 0;
        let localBracket = 0;
        let localAngle = 0;
        let inValue = false;
        let inTypeAnnotation = false;

        while (j < tokens.length) {
          const cur = tokens[j]!;
          if (
            localBrace === 0 &&
            localParen === 0 &&
            localBracket === 0 &&
            localAngle === 0
          ) {
            if (isJsPunct(cur, ";")) break;
            if (cur.newlineBefore && !expectDeclarator && !isJsPunct(cur, ",") && !isJsPunct(cur, "=")) {
              break;
            }
            if (expectDeclarator) {
              inValue = false;
              inTypeAnnotation = false;
              if (isJsIdent(cur, "GET")) {
                getExportCount++;
                expectDeclarator = false;
                j++;
                continue;
              }
              if (isJsPunct(cur, "{") || isJsPunct(cur, "[")) {
                getExportCount += countGetInDestructuringPattern(
                  tokens,
                  j,
                  tokens.length - 1,
                  fileLabel,
                );
                const close = findMatchingDelimiter(
                  tokens,
                  j,
                  cur.value,
                  cur.value === "{" ? "}" : "]",
                );
                if (close === -1) {
                  throw new AccessDiscoveryError(
                    "DISCOVERY_INVALID_ROUTE_FILE",
                    `Unterminated destructuring export in "${fileLabel}".`,
                  );
                }
                expectDeclarator = false;
                j = close + 1;
                continue;
              }
              expectDeclarator = false;
              j++;
              continue;
            }
            if (isJsPunct(cur, ":") && !inValue) {
              inTypeAnnotation = true;
              j++;
              continue;
            }
            if (isJsPunct(cur, "=")) {
              inValue = true;
              inTypeAnnotation = false;
              j++;
              continue;
            }
            if (isJsPunct(cur, ",")) {
              expectDeclarator = true;
              j++;
              continue;
            }
          }

          if (cur.kind === "template") {
            if (cur.value === "${") localBrace++;
            else if (cur.value === "}") localBrace = Math.max(0, localBrace - 1);
          }
          else if (isJsPunct(cur, "{")) localBrace++;
          else if (isJsPunct(cur, "}")) localBrace = Math.max(0, localBrace - 1);
          else if (isJsPunct(cur, "(")) localParen++;
          else if (isJsPunct(cur, ")")) localParen = Math.max(0, localParen - 1);
          else if (isJsPunct(cur, "[")) localBracket++;
          else if (isJsPunct(cur, "]")) localBracket = Math.max(0, localBracket - 1);
          else if (inTypeAnnotation && isJsPunct(cur, "<") && !isJsPunct(tokens[j + 1], "=")) localAngle++;
          else if (inTypeAnnotation && isJsPunct(cur, ">") && localAngle > 0) localAngle--;

          j++;
        }
        continue;
      }

      // export { GET, foo as GET } [from "..."]
      if (isJsPunct(next, "{")) {
        const close = findMatchingDelimiter(tokens, i + 1, "{", "}");
        if (close === -1) {
          throw new AccessDiscoveryError(
            "DISCOVERY_INVALID_ROUTE_FILE",
            `Unterminated export clause in "${fileLabel}".`,
          );
        }
        const isReexport = isJsIdent(tokens[close + 1], "from");
        let j = i + 2;
        while (j < close) {
          if (isJsPunct(tokens[j], ",")) {
            j++;
            continue;
          }
          // Skip `type` specifier (`export { type GET }`)
          if (isJsIdent(tokens[j], "type") && !isJsPunct(tokens[j + 1], ",") && j + 1 < close) {
            // Handle edge case `export { type as GET }` where `type` is the identifier name
            if (!isJsIdent(tokens[j + 1], "as")) {
              while (j < close && !isJsPunct(tokens[j], ",")) j++;
              continue;
            }
          }
          const specStart = j;
          while (j < close && !isJsPunct(tokens[j], ",")) j++;
          const spec = tokens.slice(specStart, j);
          if (spec.length === 1 && isJsIdent(spec[0], "GET")) {
            if (isReexport) {
              throw new AccessDiscoveryError(
                "DISCOVERY_UNSUPPORTED_ROUTE_EXPORT",
                `Re-exported GET handler in "${fileLabel}" is not supported by static discovery.`,
              );
            }
            getExportCount++;
          } else if (
            spec.length === 3 &&
            isJsIdent(spec[1], "as") &&
            isJsIdent(spec[2], "GET")
          ) {
            if (isReexport) {
              throw new AccessDiscoveryError(
                "DISCOVERY_UNSUPPORTED_ROUTE_EXPORT",
                `Re-exported GET handler in "${fileLabel}" is not supported by static discovery.`,
              );
            }
            getExportCount++;
          }
        }
        continue;
      }
    }

    if (isJsPunct(tok, "{")) braceDepth++;
    else if (isJsPunct(tok, "}")) braceDepth = Math.max(0, braceDepth - 1);
    else if (isJsPunct(tok, "(")) parenDepth++;
    else if (isJsPunct(tok, ")")) parenDepth = Math.max(0, parenDepth - 1);
    else if (isJsPunct(tok, "[")) bracketDepth++;
    else if (isJsPunct(tok, "]")) bracketDepth = Math.max(0, bracketDepth - 1);
  }

  if (getExportCount === 0) {
    throw new AccessDiscoveryError(
      "DISCOVERY_MISSING_ROUTE_GET",
      `Route file "${fileLabel}" does not export a direct top-level GET handler. Dynamic routes, pages/api, and custom routers (e.g. Hono) require manual fixture/rule definition.`,
    );
  }
  if (getExportCount > 1) {
    throw new AccessDiscoveryError(
      "DISCOVERY_AMBIGUOUS_ROUTE",
      `Route file "${fileLabel}" declares multiple GET exports.`,
    );
  }
}

function isRouteGroupSegment(segment: string): boolean {
  return ROUTE_GROUP_RE.test(segment);
}

async function discoverRouteCandidatesInDir(
  inputs: ValidatedInputs,
  dirPath: string,
  dirSegments: string[],
  segIndex: number,
  groupDepth: number,
  state: { dirsVisited: number; candidates: string[] },
): Promise<void> {
  state.dirsVisited += 1;
  if (state.dirsVisited > MAX_ROUTE_DIRS_VISITED) {
    throw new AccessDiscoveryError(
      "DISCOVERY_TOO_MANY_FILES",
      `App Router directory scan exceeded maximum visited directory limit (${MAX_ROUTE_DIRS_VISITED}).`,
    );
  }

  const dirLabel = dirSegments.join("/");
  let entries;
  try {
    entries = await readdir(dirPath, { withFileTypes: true });
  } catch {
    throw new AccessDiscoveryError(
      "DISCOVERY_PATH_OUT_OF_BOUNDS",
      `Unable to read route directory "${dirLabel}".`,
    );
  }

  if (entries.length > MAX_ROUTE_DIR_ENTRIES) {
    throw new AccessDiscoveryError(
      "DISCOVERY_TOO_MANY_FILES",
      `Route directory "${dirLabel}" exceeds maximum directory entry limit (${MAX_ROUTE_DIR_ENTRIES}).`,
    );
  }

  entries.sort((a, b) => compareCodePoint(a.name, b.name));

  const targetSegment =
    segIndex < inputs.routeSegments.length ? inputs.routeSegments[segIndex] : null;
  const routeHandlerSet = new Set(ROUTE_HANDLER_FILENAMES);

  for (const entry of entries) {
    const isExactMatch = targetSegment !== null && entry.name === targetSegment;
    const isRouteGroup = isRouteGroupSegment(entry.name);
    const isRouteHandler = targetSegment === null && routeHandlerSet.has(entry.name);

    if (!isExactMatch && !isRouteGroup && !isRouteHandler) {
      continue;
    }

    assertValidSegment(entry.name, `${dirLabel}/${entry.name}`);
    const childPath = join(dirPath, entry.name);
    const childSegments = [...dirSegments, entry.name];
    const childLabel = childSegments.join("/");

    let info;
    try {
      info = await lstat(childPath);
    } catch {
      throw new AccessDiscoveryError(
        "DISCOVERY_PATH_OUT_OF_BOUNDS",
        `Unable to inspect route candidate "${childLabel}".`,
      );
    }

    if (info.isSymbolicLink()) {
      throw new AccessDiscoveryError(
        "DISCOVERY_SYMLINK_FORBIDDEN",
        `Refusing symbolic link "${childLabel}".`,
      );
    }

    if (isRouteHandler) {
      if (!info.isFile()) {
        throw new AccessDiscoveryError(
          "DISCOVERY_PATH_OUT_OF_BOUNDS",
          `Route candidate "${childLabel}" is not a regular file.`,
        );
      }
      state.candidates.push(childLabel);
      continue;
    }

    if (!info.isDirectory()) {
      continue;
    }

    let realChild: string;
    try {
      realChild = await realpath(childPath);
    } catch {
      throw new AccessDiscoveryError(
        "DISCOVERY_PATH_OUT_OF_BOUNDS",
        `Cannot resolve directory "${childLabel}".`,
      );
    }
    if (!isStrictlyWithinRoot(realChild, inputs.realRoot)) {
      throw new AccessDiscoveryError(
        "DISCOVERY_PATH_OUT_OF_BOUNDS",
        `Directory "${childLabel}" resolves outside the discovery root.`,
      );
    }

    if (isExactMatch) {
      await discoverRouteCandidatesInDir(
        inputs,
        childPath,
        childSegments,
        segIndex + 1,
        groupDepth,
        state,
      );
    } else if (isRouteGroup) {
      if (groupDepth + 1 > MAX_ROUTE_GROUP_DEPTH) {
        throw new AccessDiscoveryError(
          "DISCOVERY_TOO_MANY_FILES",
          `Route group nesting under "${childLabel}" exceeds maximum depth (${MAX_ROUTE_GROUP_DEPTH}).`,
        );
      }
      await discoverRouteCandidatesInDir(
        inputs,
        childPath,
        childSegments,
        segIndex,
        groupDepth + 1,
        state,
      );
    }
  }
}

async function discoverRouteFile(inputs: ValidatedInputs): Promise<string> {
  const state = { dirsVisited: 0, candidates: [] as string[] };

  for (const appRootSegments of APP_ROOT_CANDIDATES) {
    const baseAppSegments = [...inputs.appRootSegments, ...appRootSegments];
    const appDir = await resolveSafeDirectory(
      inputs.resolvedRoot,
      inputs.realRoot,
      baseAppSegments,
    );
    if (!appDir) {
      continue;
    }

    await discoverRouteCandidatesInDir(
      inputs,
      appDir,
      baseAppSegments,
      0,
      0,
      state,
    );
  }

  const candidates = state.candidates;

  if (candidates.length === 0) {
    const appPrefix = inputs.appRootSegments.length > 0 ? `${inputs.appRootSegments.join("/")}/` : "";
    throw new AccessDiscoveryError(
      "DISCOVERY_MISSING_ROUTE",
      `No static Next.js App Router route file found for "${inputs.route}" under ${appPrefix}app/ or ${appPrefix}src/app/. Dynamic routes, pages/api, and custom routers (e.g. Hono) require manual fixture/rule definition.`,
    );
  }
  if (candidates.length > 1) {
    throw new AccessDiscoveryError(
      "DISCOVERY_AMBIGUOUS_ROUTE",
      `Multiple Next.js App Router route files match "${inputs.route}" (${candidates.join(", ")}).`,
    );
  }

  const routeRelPath = candidates[0]!;
  const routeSegments = routeRelPath.split("/");
  const { content } = await readRegularUtf8FileSafe(
    inputs.resolvedRoot,
    inputs.realRoot,
    routeSegments,
    MAX_ROUTE_FILE_BYTES,
  );

  inspectRouteGetExports(content, routeRelPath);
  return routeRelPath;
}

/**
 * Discovers a single `public.<table>` definition from `supabase/migrations/*.sql`
 * and a single static Next.js App Router `GET` route handler under `app/` or
 * `src/app/`, then builds an unapproved draft via `previewAccessRule`.
 *
 * Refuses missing or ambiguous artifacts, symlinks, out-of-bounds or oversized
 * files, invalid encodings, misleading comments/strings, unsupported schema
 * mutations, and invalid inputs. Never executes code or derives permissions.
 */
export async function discoverAccessRule(
  root: string,
  table: string,
  route: string,
  options: AccessDiscoveryOptions = {},
): Promise<ReturnType<typeof previewAccessRule>> {
  const inputs = await validateInputs(root, table, route, options);
  const discoveredTable = await discoverTableSchema(inputs);
  const routeSourceFile = await discoverRouteFile(inputs);

  return previewAccessRule({
    schema: {
      schema: "public",
      table: inputs.table,
      columns: discoveredTable.columns,
      ...(discoveredTable.primaryKeyColumn !== undefined
        ? { primaryKeyColumn: discoveredTable.primaryKeyColumn }
        : {}),
      sourceFile: discoveredTable.sourceFile,
    },
    route: {
      method: "GET",
      path: inputs.route,
      collectionKey: inputs.table,
      sourceFile: routeSourceFile,
    },
  });
}
