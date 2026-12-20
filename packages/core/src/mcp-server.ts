import { existsSync, lstatSync, realpathSync, statSync } from "node:fs";
import { isAbsolute, relative, resolve, sep } from "node:path";
import {
  BUILTIN_NATIVE_CHECK_REGISTRY,
  executeChecks,
} from "./checks/registry.js";
import { DEFAULT_CONFIG_FILENAME } from "./config.js";
import { explainConfigFile, explainConfigObject } from "./config-explain.js";
import { isSensitiveFieldName, redactSecretText } from "./config-redact.js";
import { validateConfigFile, validateConfigObject } from "./config-validate.js";
import {
  DEFAULT_DETECTION_LIMITS,
  detectWorkspace,
  type DetectionLimits,
} from "./detection.js";

export const MCP_PROTOCOL_VERSION = "2024-11-05" as const;
export const MCP_SERVER_NAME = "luregate-local-mcp" as const;
export const MCP_SERVER_VERSION = "0.1.0" as const;
export const DEFAULT_MAX_MESSAGE_BYTES = 256 * 1024;
export const MAX_HEADER_BYTES = 16 * 1024;

export const JSON_RPC_ERROR_CODES = Object.freeze({
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
} as const);

export const LOCAL_MCP_GUARANTEES = Object.freeze({
  offline: true,
  readOnly: true,
  filesWritten: false,
  subprocessesExecuted: false,
  networkAccessed: false,
  ambientEnvRead: false,
  pathBoundaryEnforced: true,
  secretsRedacted: true,
} as const);

export const LOCAL_MCP_TOOL_NAMES = Object.freeze([
  "luregate_detect",
  "luregate_check_offline",
  "luregate_validate_config",
  "luregate_explain_config",
] as const);

export type LocalMcpToolName = (typeof LOCAL_MCP_TOOL_NAMES)[number];

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: JsonRpcId;
  method: string;
  params?: unknown;
}

export interface JsonRpcSuccessResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  result: unknown;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcErrorResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  error: JsonRpcErrorObject;
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

export type McpStdioFraming = "auto" | "newline" | "content-length";

export interface LocalMcpServerOptions {
  /**
   * Mandatory allowlist of existing directories that MCP tools may inspect.
   * Relative paths resolve against the first allowed root. All absolute paths
   * and symlinks must resolve inside one of these directories.
   */
  allowedRoots: readonly string[];
  /** Maximum UTF-8 byte length accepted for a single JSON-RPC message. */
  maxMessageBytes?: number;
  /** Optional server metadata overrides. */
  serverInfo?: {
    name?: string;
    version?: string;
  };
}

export interface LocalMcpStdioOptions extends LocalMcpServerOptions {
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  framing?: McpStdioFraming;
}

export interface LocalMcpHandler {
  readonly allowedRoots: readonly string[];
  readonly maxMessageBytes: number;
  handleMessage(message: unknown): JsonRpcResponse | null;
  handleRawMessage(raw: string | Buffer): JsonRpcResponse | null;
}

export interface LocalMcpStdioController {
  readonly closed: Promise<void>;
  close(): void;
}

export interface McpToolDefinition {
  name: LocalMcpToolName;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: {
    readOnlyHint: true;
    destructiveHint: false;
    idempotentHint: true;
    openWorldHint: false;
  };
}

class McpRpcError extends Error {
  readonly code: number;
  constructor(code: number, message: string) {
    super(message);
    this.name = "McpRpcError";
    this.code = code;
  }
}

const MAX_SANITIZE_DEPTH = 32;
const EMPTY_FROZEN_ENV: Readonly<Record<string, string | undefined>> = Object.freeze({});
const SUPPORTED_PROTOCOL_VERSIONS = new Set<string>([MCP_PROTOCOL_VERSION]);
const DETECTION_LIMIT_KEYS = new Set<string>([
  "maxDepth",
  "maxDirectories",
  "maxFiles",
  "maxReadBytesPerFile",
  "maxTotalReadBytes",
]);

const TOOL_DEFINITIONS: readonly McpToolDefinition[] = Object.freeze([
  {
    name: "luregate_detect",
    description:
      "Detect workspace stacks, capabilities, ambiguities, and advisory suggestions locally and offline within an allowed root.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        targetDir: {
          type: "string",
          description:
            "Directory to inspect (relative to the first allowed root, or absolute within allowedRoots). Defaults to '.'.",
        },
        ignorePaths: {
          type: "array",
          items: { type: "string" },
          description: "Optional workspace-relative paths to ignore during detection.",
        },
        limits: {
          type: "object",
          additionalProperties: false,
          description: "Optional narrower detection bounds (cannot exceed built-in defaults).",
          properties: {
            maxDepth: { type: "integer", minimum: 1, maximum: DEFAULT_DETECTION_LIMITS.maxDepth },
            maxDirectories: {
              type: "integer",
              minimum: 1,
              maximum: DEFAULT_DETECTION_LIMITS.maxDirectories,
            },
            maxFiles: { type: "integer", minimum: 1, maximum: DEFAULT_DETECTION_LIMITS.maxFiles },
            maxReadBytesPerFile: {
              type: "integer",
              minimum: 1,
              maximum: DEFAULT_DETECTION_LIMITS.maxReadBytesPerFile,
            },
            maxTotalReadBytes: {
              type: "integer",
              minimum: 1,
              maximum: DEFAULT_DETECTION_LIMITS.maxTotalReadBytes,
            },
          },
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "luregate_check_offline",
    description:
      "Run local static Luregate checks with caller-enforced offline=true and disableExternalScanners=true. Never runs external scanners, network calls, or reads ambient environment variables.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        targetDir: {
          type: "string",
          description:
            "Project directory to check (relative to the first allowed root, or absolute within allowedRoots). Defaults to '.'.",
        },
        configPath: {
          type: "string",
          description:
            "Optional config file path (relative to targetDir, or absolute within allowedRoots).",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "luregate_validate_config",
    description:
      "Validate a Luregate 0.1.0 or 1.0 configuration offline from either an inline JSON object or a file within an allowed root. Never echoes raw inline secret values.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        config: {
          type: "object",
          description: "Inline JSON configuration object to validate (mutually exclusive with targetDir/configPath).",
        },
        targetDir: {
          type: "string",
          description:
            "Project directory containing luregate.config.json (relative to the first allowed root, or absolute within allowedRoots). Defaults to '.'.",
        },
        configPath: {
          type: "string",
          description:
            "Optional config file path (relative to targetDir, or absolute within allowedRoots).",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: "luregate_explain_config",
    description:
      "Explain effective Luregate configuration settings with redacted values offline from either an inline JSON object or a file within an allowed root.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        config: {
          type: "object",
          description: "Inline JSON configuration object to explain (mutually exclusive with targetDir/configPath).",
        },
        targetDir: {
          type: "string",
          description:
            "Project directory containing luregate.config.json (relative to the first allowed root, or absolute within allowedRoots). Defaults to '.'.",
        },
        configPath: {
          type: "string",
          description:
            "Optional config file path (relative to targetDir, or absolute within allowedRoots).",
        },
        root: {
          type: "string",
          description: "Optional workspace root selector for progressive 1.0 configs.",
        },
        profile: {
          type: "string",
          description: "Optional profile name to explain.",
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isValidJsonRpcId(value: unknown): value is JsonRpcId {
  return (
    value === null ||
    typeof value === "string" ||
    (typeof value === "number" && Number.isFinite(value))
  );
}

function hasTraversalSegment(rawPath: string): boolean {
  const parts = rawPath.split(/[\\/]+/);
  return parts.some((part) => part === "..");
}

function isInsideRealRoot(realPath: string, realRoot: string): boolean {
  if (realPath === realRoot) return true;
  const prefix = realRoot.endsWith(sep) ? realRoot : `${realRoot}${sep}`;
  return realPath.startsWith(prefix);
}

function isInsideAnyAllowedRoot(realPath: string, allowedRealRoots: readonly string[]): boolean {
  return allowedRealRoots.some((root) => isInsideRealRoot(realPath, root));
}

function validateAndResolveAllowedRoots(rawRoots: readonly string[]): string[] {
  if (!Array.isArray(rawRoots) || rawRoots.length === 0) {
    throw new Error("Local MCP server requires at least one directory in allowedRoots.");
  }

  const resolvedRoots: string[] = [];
  const seen = new Set<string>();

  for (const raw of rawRoots) {
    if (typeof raw !== "string" || raw.trim() === "" || raw.includes("\0")) {
      throw new Error("Each entry in allowedRoots must be a non-empty path without NUL bytes.");
    }
    const candidate = resolve(raw);
    if (!existsSync(candidate)) {
      throw new Error(`allowedRoots entry does not exist: ${raw}`);
    }
    const st = statSync(candidate);
    if (!st.isDirectory()) {
      throw new Error(`allowedRoots entry is not a directory: ${raw}`);
    }
    const real = realpathSync(candidate);
    if (!seen.has(real)) {
      seen.add(real);
      resolvedRoots.push(real);
    }
  }

  return resolvedRoots;
}

function validateMaxMessageBytes(value: number | undefined): number {
  const effective = value ?? DEFAULT_MAX_MESSAGE_BYTES;
  if (!Number.isInteger(effective) || effective < 64) {
    throw new Error("maxMessageBytes must be an integer >= 64.");
  }
  return effective;
}

function validatePathString(raw: unknown, label: string): string {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      `${label} must be a non-empty string.`,
    );
  }
  if (raw.includes("\0")) {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      `${label} must not contain NUL bytes.`,
    );
  }
  if (hasTraversalSegment(raw)) {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      `${label} must not contain '..' path traversal segments.`,
    );
  }
  return raw;
}

function resolveContainedDirectory(
  rawDir: unknown,
  allowedRealRoots: readonly string[],
): string {
  const input = rawDir === undefined ? "." : validatePathString(rawDir, "targetDir");
  const candidate = isAbsolute(input)
    ? resolve(input)
    : resolve(allowedRealRoots[0]!, input);

  let realTarget: string;
  try {
    realTarget = realpathSync(candidate);
  } catch {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      "targetDir does not exist or cannot be resolved within allowedRoots.",
    );
  }

  if (!isInsideAnyAllowedRoot(realTarget, allowedRealRoots)) {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      "targetDir resolves outside allowedRoots.",
    );
  }

  let st;
  try {
    st = statSync(realTarget);
  } catch {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      "targetDir cannot be inspected.",
    );
  }
  if (!st.isDirectory()) {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      "targetDir must be a directory.",
    );
  }

  return realTarget;
}

function resolveContainedConfigPath(
  rawConfigPath: unknown,
  targetRealDir: string,
  allowedRealRoots: readonly string[],
  options: { requireExists: boolean },
): string | undefined {
  if (rawConfigPath === undefined) {
    // Guard against a symlinked default luregate.config.json escaping allowedRoots.
    const defaultCandidate = resolve(targetRealDir, DEFAULT_CONFIG_FILENAME);
    try {
      lstatSync(defaultCandidate);
    } catch {
      return undefined;
    }
    let defaultReal: string;
    try {
      defaultReal = realpathSync(defaultCandidate);
    } catch {
      throw new McpRpcError(
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        "Default config file cannot be resolved safely within allowedRoots.",
      );
    }
    if (!isInsideAnyAllowedRoot(defaultReal, allowedRealRoots)) {
      throw new McpRpcError(
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        "Default config file resolves outside allowedRoots.",
      );
    }
    if (!statSync(defaultReal).isFile()) {
      throw new McpRpcError(JSON_RPC_ERROR_CODES.INVALID_PARAMS, "Default config must be a regular file.");
    }
    return defaultReal;
  }

  const input = validatePathString(rawConfigPath, "configPath");
  const candidate = isAbsolute(input)
    ? resolve(input)
    : resolve(targetRealDir, input);

  // Check if path exists (including dangling symlinks).
  let lstatOk = false;
  let isSymlink = false;
  try {
    const lst = lstatSync(candidate);
    lstatOk = true;
    isSymlink = lst.isSymbolicLink();
  } catch {
    lstatOk = false;
  }

  if (!lstatOk) {
    if (!isInsideAnyAllowedRoot(candidate, allowedRealRoots)) {
      throw new McpRpcError(
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        "configPath is outside allowedRoots.",
      );
    }
    if (options.requireExists) {
      throw new McpRpcError(
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        "configPath does not exist within allowedRoots.",
      );
    }
    return candidate;
  }

  let realConfig: string;
  try {
    realConfig = realpathSync(candidate);
  } catch {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      isSymlink
        ? "configPath symlink cannot be resolved safely within allowedRoots."
        : "configPath cannot be resolved safely within allowedRoots.",
    );
  }

  if (!isInsideAnyAllowedRoot(realConfig, allowedRealRoots)) {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      "configPath resolves outside allowedRoots.",
    );
  }

  const st = statSync(realConfig);
  if (!st.isFile()) {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      "configPath must reference a regular file.",
    );
  }

  return realConfig;
}

// Project configuration can select new paths after the tool arguments have been validated.
function assertLocalCheckPath(path: string, roots: readonly string[]): void {
  const denied = () => new McpRpcError(
    JSON_RPC_ERROR_CODES.INVALID_PARAMS,
    "Static check paths must resolve to regular files or directories within allowedRoots.",
  );
  if (!isInsideAnyAllowedRoot(path, roots)) throw denied();
  try {
    const real = realpathSync(path);
    if (!isInsideAnyAllowedRoot(real, roots)) throw denied();
    const stat = statSync(real);
    if (!stat.isFile() && !stat.isDirectory()) throw denied();
  } catch (error) {
    // Let the check report missing inputs as incomplete.
    if (error instanceof McpRpcError) throw error;
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw denied();
  }
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new McpRpcError(
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        `Unsupported argument "${redactSecretText(key)}" for ${label}.`,
      );
    }
  }
}

function parseDetectionLimits(raw: unknown): Partial<DetectionLimits> | undefined {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw)) {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      "limits must be a JSON object.",
    );
  }
  assertAllowedKeys(raw, DETECTION_LIMIT_KEYS, "luregate_detect.limits");

  const parsed: Partial<DetectionLimits> = {};
  for (const key of DETECTION_LIMIT_KEYS) {
    const val = raw[key];
    if (val === undefined) continue;
    const cap = DEFAULT_DETECTION_LIMITS[key as keyof DetectionLimits];
    if (typeof val !== "number" || !Number.isInteger(val) || val < 1 || val > cap) {
      throw new McpRpcError(
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        `limits.${key} must be an integer between 1 and ${cap}.`,
      );
    }
    parsed[key as keyof DetectionLimits] = val;
  }
  return parsed;
}

function parseIgnorePaths(raw: unknown): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new McpRpcError(
      JSON_RPC_ERROR_CODES.INVALID_PARAMS,
      "ignorePaths must be an array of relative path strings.",
    );
  }
  const result: string[] = [];
  for (const item of raw) {
    const validated = validatePathString(item, "ignorePaths entry");
    if (isAbsolute(validated) || /^[A-Za-z]:/.test(validated)) {
      throw new McpRpcError(
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        "ignorePaths entries must be workspace-relative.",
      );
    }
    result.push(validated);
  }
  return result;
}

function sanitizePathsInString(input: string, allowedRealRoots: readonly string[]): string {
  let out = input;

  // Replace longest allowed roots first to avoid partial prefix masking.
  const indexed = allowedRealRoots
    .map((root, idx) => ({
      root,
      label: allowedRealRoots.length === 1 ? "<allowed-root>" : `<allowed-root:${idx}>`,
    }))
    .sort((a, b) => b.root.length - a.root.length);

  for (const { root, label } of indexed) {
    if (!root) continue;
    out = out.split(root).join(label);
    const posixRoot = root.split(sep).join("/");
    if (posixRoot !== root) {
      out = out.split(posixRoot).join(label);
    }
  }

  // Redact user home directories that may leak in external/error strings.
  out = out.replace(/\/(?:home|Users)\/[^/\s"'`]+/g, "/<redacted-user>");
  out = out.replace(/\/root(?=\/|$|[\s"'`])/g, "/<redacted-user>");
  out = out.replace(/\b[A-Za-z]:\\Users\\[^\\\s"'`]+/g, "<redacted-user>");

  // Redact sensitive secrets, bearer tokens, keys, URLs with userinfo, etc.
  out = redactSecretText(out);
  return out;
}

function sanitizeMcpValue(
  value: unknown,
  allowedRealRoots: readonly string[],
  depth = 0,
  seen = new WeakSet<object>(),
): unknown {
  if (depth > MAX_SANITIZE_DEPTH) {
    return "[TRUNCATED]";
  }
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return value;
  }
  if (typeof value === "string") {
    return sanitizePathsInString(value, allowedRealRoots);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeMcpValue(item, allowedRealRoots, depth + 1, seen));
  }
  if (typeof value === "object") {
    if (seen.has(value)) return "[CIRCULAR]";
    seen.add(value);

    const record = value as Record<string, unknown>;
    const sanitized: Record<string, unknown> = {};

    // Special case: config-explain emits { key: "<settingName>", value: ... }.
    const isSettingEntry =
      typeof record.key === "string" &&
      isSensitiveFieldName(record.key) &&
      Object.prototype.hasOwnProperty.call(record, "value");

    for (const [k, v] of Object.entries(record)) {
      if (isSettingEntry && k === "value" && v !== null && v !== undefined) {
        sanitized[k] = "[REDACTED]";
        continue;
      }
      if (isSensitiveFieldName(k) && typeof v === "string" && v.length > 0) {
        sanitized[k] = "[REDACTED]";
        continue;
      }
      sanitized[k] = sanitizeMcpValue(v, allowedRealRoots, depth + 1, seen);
    }

    seen.delete(value);
    return sanitized;
  }
  return undefined;
}

function formatRootRelativePath(
  fullPath: string,
  allowedRealRoots: readonly string[],
): string {
  for (let i = 0; i < allowedRealRoots.length; i++) {
    const root = allowedRealRoots[i]!;
    if (isInsideRealRoot(fullPath, root)) {
      const rel = relative(root, fullPath);
      const posixRel = rel ? rel.split(sep).join("/") : ".";
      return allowedRealRoots.length === 1
        ? posixRel
        : `<allowed-root:${i}>/${posixRel}`;
    }
  }
  return sanitizePathsInString(fullPath, allowedRealRoots);
}

function errorResponse(id: JsonRpcId, code: number, message: string): JsonRpcErrorResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message: redactSecretText(message),
    },
  };
}

function successResponse(id: JsonRpcId, result: unknown): JsonRpcSuccessResponse {
  return {
    jsonrpc: "2.0",
    id,
    result,
  };
}

function formatToolCallResult(payload: unknown): {
  content: [{ type: "text"; text: string }];
  isError: false;
} {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    isError: false,
  };
}

const DETECT_ARGS_KEYS = new Set(["targetDir", "ignorePaths", "limits"]);
const CHECK_ARGS_KEYS = new Set(["targetDir", "configPath"]);
const VALIDATE_ARGS_KEYS = new Set(["config", "targetDir", "configPath"]);
const EXPLAIN_ARGS_KEYS = new Set(["config", "targetDir", "configPath", "root", "profile"]);

function executeTool(
  toolName: string,
  rawArgs: Record<string, unknown>,
  allowedRealRoots: readonly string[],
): unknown {
  if (toolName === "luregate_detect") {
    assertAllowedKeys(rawArgs, DETECT_ARGS_KEYS, toolName);
    const targetDir = resolveContainedDirectory(rawArgs.targetDir, allowedRealRoots);
    const ignorePaths = parseIgnorePaths(rawArgs.ignorePaths);
    const limits = parseDetectionLimits(rawArgs.limits);
    const report = detectWorkspace({ targetDir, ignorePaths, limits });
    return sanitizeMcpValue(
      {
        tool: toolName,
        target: formatRootRelativePath(targetDir, allowedRealRoots),
        report,
        guarantees: LOCAL_MCP_GUARANTEES,
      },
      allowedRealRoots,
    );
  }

  if (toolName === "luregate_check_offline") {
    assertAllowedKeys(rawArgs, CHECK_ARGS_KEYS, toolName);
    const targetDir = resolveContainedDirectory(rawArgs.targetDir, allowedRealRoots);
    const configPath = resolveContainedConfigPath(
      rawArgs.configPath,
      targetDir,
      allowedRealRoots,
      { requireExists: false },
    );
    // Caller-enforced offline boundary: never enable network, external scanners, or ambient env.
    const report = executeChecks(
      {
        targetDir,
        configPath,
        offline: true,
        disableExternalScanners: true,
        assertCheckPath: (path) => assertLocalCheckPath(path, allowedRealRoots),
        env: EMPTY_FROZEN_ENV,
      },
      BUILTIN_NATIVE_CHECK_REGISTRY,
    );
    return sanitizeMcpValue(
      {
        tool: toolName,
        target: formatRootRelativePath(targetDir, allowedRealRoots),
        report,
        guarantees: LOCAL_MCP_GUARANTEES,
      },
      allowedRealRoots,
    );
  }

  if (toolName === "luregate_validate_config") {
    assertAllowedKeys(rawArgs, VALIDATE_ARGS_KEYS, toolName);
    const hasInline = Object.prototype.hasOwnProperty.call(rawArgs, "config");
    const hasPath =
      Object.prototype.hasOwnProperty.call(rawArgs, "targetDir") ||
      Object.prototype.hasOwnProperty.call(rawArgs, "configPath");
    if (hasInline && hasPath) {
      throw new McpRpcError(
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        "Provide either inline 'config' or 'targetDir'/'configPath', not both.",
      );
    }

    let validation;
    if (hasInline) {
      if (!isPlainObject(rawArgs.config)) {
        throw new McpRpcError(
          JSON_RPC_ERROR_CODES.INVALID_PARAMS,
          "config must be a JSON object.",
        );
      }
      validation = validateConfigObject(rawArgs.config, "inline-config.json");
    } else {
      const targetDir = resolveContainedDirectory(rawArgs.targetDir, allowedRealRoots);
      const configPath = resolveContainedConfigPath(
        rawArgs.configPath,
        targetDir,
        allowedRealRoots,
        { requireExists: false },
      );
      validation = validateConfigFile(targetDir, configPath);
    }

    // Omit raw validated config echo so inline legacy secrets cannot be returned.
    return sanitizeMcpValue(
      {
        tool: toolName,
        valid: validation.valid,
        configPath: validation.configPath,
        fileMissing: validation.fileMissing,
        schemaVersion: validation.schemaVersion,
        projectName: validation.config?.projectName,
        errors: validation.errors,
        warnings: validation.warnings,
        guarantees: {
          ...validation.guarantees,
          ...LOCAL_MCP_GUARANTEES,
        },
      },
      allowedRealRoots,
    );
  }

  if (toolName === "luregate_explain_config") {
    assertAllowedKeys(rawArgs, EXPLAIN_ARGS_KEYS, toolName);
    const hasInline = Object.prototype.hasOwnProperty.call(rawArgs, "config");
    const hasPath =
      Object.prototype.hasOwnProperty.call(rawArgs, "targetDir") ||
      Object.prototype.hasOwnProperty.call(rawArgs, "configPath");
    if (hasInline && hasPath) {
      throw new McpRpcError(
        JSON_RPC_ERROR_CODES.INVALID_PARAMS,
        "Provide either inline 'config' or 'targetDir'/'configPath', not both.",
      );
    }

    const root = rawArgs.root === undefined ? undefined : rawArgs.root;
    const profile = rawArgs.profile === undefined ? undefined : rawArgs.profile;
    if (root !== undefined && typeof root !== "string") {
      throw new McpRpcError(JSON_RPC_ERROR_CODES.INVALID_PARAMS, "root must be a string.");
    }
    if (profile !== undefined && typeof profile !== "string") {
      throw new McpRpcError(JSON_RPC_ERROR_CODES.INVALID_PARAMS, "profile must be a string.");
    }

    let explained;
    if (hasInline) {
      if (!isPlainObject(rawArgs.config)) {
        throw new McpRpcError(
          JSON_RPC_ERROR_CODES.INVALID_PARAMS,
          "config must be a JSON object.",
        );
      }
      explained = explainConfigObject(rawArgs.config, {
        configPath: "inline-config.json",
        root,
        profile,
      });
    } else {
      const targetDir = resolveContainedDirectory(rawArgs.targetDir, allowedRealRoots);
      const configPath = resolveContainedConfigPath(
        rawArgs.configPath,
        targetDir,
        allowedRealRoots,
        { requireExists: false },
      );
      explained = explainConfigFile({
        targetDir,
        configPath,
        root,
        profile,
      });
    }

    return sanitizeMcpValue(
      {
        tool: toolName,
        result: explained,
        guarantees: {
          ...explained.guarantees,
          ...LOCAL_MCP_GUARANTEES,
        },
      },
      allowedRealRoots,
    );
  }

  throw new McpRpcError(
    JSON_RPC_ERROR_CODES.INVALID_PARAMS,
    `Unknown tool "${redactSecretText(toolName)}".`,
  );
}

/**
 * Pure, transport-agnostic local MCP JSON-RPC 2.0 request handler.
 * Enforces allowedRoots, strict message sizing, offline/read-only execution, and redaction.
 */
export function createLocalMcpHandler(options: LocalMcpServerOptions): LocalMcpHandler {
  if (!options || typeof options !== "object") {
    throw new Error("Local MCP server options are required.");
  }

  const allowedRealRoots = Object.freeze(validateAndResolveAllowedRoots(options.allowedRoots));
  const maxMessageBytes = validateMaxMessageBytes(options.maxMessageBytes);
  const serverName = options.serverInfo?.name?.trim() || MCP_SERVER_NAME;
  const serverVersion = options.serverInfo?.version?.trim() || MCP_SERVER_VERSION;

  const handleMessage = (message: unknown): JsonRpcResponse | null => {
    if (!isPlainObject(message)) {
      return errorResponse(
        null,
        JSON_RPC_ERROR_CODES.INVALID_REQUEST,
        "Invalid JSON-RPC request: expected a JSON object.",
      );
    }

    const hasId = Object.prototype.hasOwnProperty.call(message, "id");
    const rawId = message.id;
    if (hasId && !isValidJsonRpcId(rawId)) {
      return errorResponse(
        null,
        JSON_RPC_ERROR_CODES.INVALID_REQUEST,
        "Invalid JSON-RPC request: 'id' must be a string, finite number, or null.",
      );
    }
    const id: JsonRpcId = hasId ? (rawId as JsonRpcId) : null;
    const isNotification = !hasId;

    if (message.jsonrpc !== "2.0" || typeof message.method !== "string" || message.method === "") {
      return errorResponse(
        id,
        JSON_RPC_ERROR_CODES.INVALID_REQUEST,
        'Invalid JSON-RPC request: expected jsonrpc="2.0" and non-empty string "method".',
      );
    }

    const { method, params } = message;

    // Notifications produce no response per JSON-RPC 2.0.
    if (isNotification) {
      return null;
    }

    try {
      if (method === "initialize") {
        if (params !== undefined && !isPlainObject(params)) {
          throw new McpRpcError(
            JSON_RPC_ERROR_CODES.INVALID_PARAMS,
            "initialize params must be a JSON object.",
          );
        }
        const requestedVersion =
          params && typeof params.protocolVersion === "string"
            ? params.protocolVersion
            : MCP_PROTOCOL_VERSION;
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(requestedVersion)
          ? requestedVersion
          : MCP_PROTOCOL_VERSION;

        return successResponse(id, {
          protocolVersion,
          capabilities: {
            tools: {},
          },
          serverInfo: {
            name: serverName,
            version: serverVersion,
          },
        });
      }

      if (method === "ping") {
        if (params !== undefined && !isPlainObject(params)) {
          throw new McpRpcError(
            JSON_RPC_ERROR_CODES.INVALID_PARAMS,
            "ping params must be a JSON object when provided.",
          );
        }
        return successResponse(id, {});
      }

      if (method === "tools/list") {
        if (params !== undefined && !isPlainObject(params)) {
          throw new McpRpcError(
            JSON_RPC_ERROR_CODES.INVALID_PARAMS,
            "tools/list params must be a JSON object when provided.",
          );
        }
        return successResponse(id, { tools: TOOL_DEFINITIONS });
      }

      if (method === "tools/call") {
        if (!isPlainObject(params)) {
          throw new McpRpcError(
            JSON_RPC_ERROR_CODES.INVALID_PARAMS,
            "tools/call params must be a JSON object.",
          );
        }
        if (typeof params.name !== "string" || params.name.trim() === "") {
          throw new McpRpcError(
            JSON_RPC_ERROR_CODES.INVALID_PARAMS,
            "tools/call requires a non-empty string 'name'.",
          );
        }
        if (params.arguments !== undefined && !isPlainObject(params.arguments)) {
          throw new McpRpcError(
            JSON_RPC_ERROR_CODES.INVALID_PARAMS,
            "tools/call 'arguments' must be a JSON object when provided.",
          );
        }

        const payload = executeTool(params.name, params.arguments ?? {}, allowedRealRoots);
        return successResponse(id, formatToolCallResult(payload));
      }

      return errorResponse(
        id,
        JSON_RPC_ERROR_CODES.METHOD_NOT_FOUND,
        `Method not found: ${redactSecretText(method)}`,
      );
    } catch (err) {
      if (err instanceof McpRpcError) {
        return errorResponse(
          id,
          err.code,
          sanitizePathsInString(err.message, allowedRealRoots),
        );
      }
      const safeMessage = sanitizePathsInString(
        err instanceof Error ? err.message : String(err),
        allowedRealRoots,
      );
      return errorResponse(id, JSON_RPC_ERROR_CODES.INTERNAL_ERROR, safeMessage);
    }
  };

  const handleRawMessage = (raw: string | Buffer): JsonRpcResponse | null => {
    const byteLength = typeof raw === "string" ? Buffer.byteLength(raw, "utf8") : raw.byteLength;
    if (byteLength > maxMessageBytes) {
      return errorResponse(
        null,
        JSON_RPC_ERROR_CODES.INVALID_REQUEST,
        `JSON-RPC message exceeds maximum allowed size (${maxMessageBytes} bytes).`,
      );
    }

    const text = typeof raw === "string" ? raw : raw.toString("utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      return errorResponse(null, JSON_RPC_ERROR_CODES.PARSE_ERROR, "Parse error: invalid JSON.");
    }

    return handleMessage(parsed);
  };

  return {
    allowedRoots: allowedRealRoots,
    maxMessageBytes,
    handleMessage,
    handleRawMessage,
  };
}

function encodeStdioResponse(
  response: JsonRpcResponse,
  mode: "newline" | "content-length",
): Buffer {
  const json = JSON.stringify(response);
  if (mode === "content-length") {
    const body = Buffer.from(json, "utf8");
    const header = Buffer.from(`Content-Length: ${body.byteLength}\r\n\r\n`, "ascii");
    return Buffer.concat([header, body]);
  }
  return Buffer.from(`${json}\n`, "utf8");
}

function parseContentLengthHeader(headerText: string): number | null {
  let contentLength: number | null = null;
  const lines = headerText.split(/\r?\n/);
  for (const line of lines) {
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (name === "content-length") {
      if (contentLength !== null) return null;
      if (!/^\d+$/.test(value)) return null;
      const parsed = Number.parseInt(value, 10);
      if (!Number.isSafeInteger(parsed) || parsed < 0) return null;
      contentLength = parsed;
    }
  }
  return contentLength;
}

function findHeaderEnd(buf: Buffer): { headerEnd: number; separatorLength: number } | null {
  const crlf = buf.indexOf("\r\n\r\n");
  const lf = buf.indexOf("\n\n");
  if (crlf === -1 && lf === -1) return null;
  if (crlf !== -1 && (lf === -1 || crlf < lf)) {
    return { headerEnd: crlf, separatorLength: 4 };
  }
  return { headerEnd: lf, separatorLength: 2 };
}

/**
 * Attaches a local read-only MCP JSON-RPC 2.0 handler to stdio (or injected streams).
 * Supports newline-delimited JSON-RPC (standard MCP stdio) and Content-Length framing.
 * Replies use the framing detected from the request (defaulting to newline).
 */
export function serveLocalMcpStdio(options: LocalMcpStdioOptions): LocalMcpStdioController {
  const handler = createLocalMcpHandler(options);
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const configuredFraming: McpStdioFraming = options.framing ?? "auto";
  const maxMessageBytes = handler.maxMessageBytes;

  let buffer: Buffer = Buffer.alloc(0);
  let lastReplyMode: "newline" | "content-length" =
    configuredFraming === "content-length" ? "content-length" : "newline";
  let discardingLine = false;
  let discardingContentBytes = 0;
  let stopped = false;

  let resolveClosed!: () => void;
  const closed = new Promise<void>((resolvePromise) => {
    resolveClosed = resolvePromise;
  });

  const writeResponse = (
    response: JsonRpcResponse | null,
    mode: "newline" | "content-length",
  ): void => {
    if (!response || stopped) return;
    output.write(encodeStdioResponse(response, mode));
  };

  const processBuffer = (): void => {
    while (!stopped && buffer.byteLength > 0) {
      if (discardingContentBytes > 0) {
        if (buffer.byteLength <= discardingContentBytes) {
          discardingContentBytes -= buffer.byteLength;
          buffer = Buffer.alloc(0);
          return;
        }
        buffer = buffer.subarray(discardingContentBytes);
        discardingContentBytes = 0;
        continue;
      }

      if (discardingLine) {
        const nl = buffer.indexOf(0x0a); // '\n'
        if (nl === -1) {
          buffer = Buffer.alloc(0);
          return;
        }
        buffer = buffer.subarray(nl + 1);
        discardingLine = false;
        continue;
      }

      // Skip leading CR/LF/whitespace between framed messages.
      if (configuredFraming !== "content-length") {
        let trimIdx = 0;
        while (
          trimIdx < buffer.byteLength &&
          (buffer[trimIdx] === 0x0a || buffer[trimIdx] === 0x0d || buffer[trimIdx] === 0x20 || buffer[trimIdx] === 0x09)
        ) {
          trimIdx++;
        }
        if (trimIdx > 0) {
          buffer = buffer.subarray(trimIdx);
          if (buffer.byteLength === 0) return;
        }
      }

      const startsWithHeader =
        configuredFraming === "content-length" ||
        (configuredFraming === "auto" &&
          buffer.byteLength >= 15 &&
          buffer.subarray(0, 15).toString("ascii").toLowerCase() === "content-length:");

      // Wait for more bytes in auto mode if the buffer is a prefix of "content-length:".
      if (
        configuredFraming === "auto" &&
        buffer.byteLength < 15 &&
        "content-length:".startsWith(buffer.toString("ascii").toLowerCase()) &&
        buffer.indexOf(0x0a) === -1
      ) {
        return;
      }

      if (startsWithHeader) {
        const headerInfo = findHeaderEnd(buffer);
        if (!headerInfo) {
          if (buffer.byteLength > MAX_HEADER_BYTES) {
            lastReplyMode = "content-length";
            writeResponse(
              errorResponse(
                null,
                JSON_RPC_ERROR_CODES.INVALID_REQUEST,
                `Header exceeds maximum allowed size (${MAX_HEADER_BYTES} bytes).`,
              ),
              lastReplyMode,
            );
            discardingLine = true;
            buffer = Buffer.alloc(0);
          }
          return;
        }

        const headerText = buffer.subarray(0, headerInfo.headerEnd).toString("ascii");
        const contentLength = parseContentLengthHeader(headerText);
        const bodyStart = headerInfo.headerEnd + headerInfo.separatorLength;
        lastReplyMode = "content-length";

        if (contentLength === null) {
          writeResponse(
            errorResponse(
              null,
              JSON_RPC_ERROR_CODES.INVALID_REQUEST,
              "Invalid, missing, or duplicate Content-Length header.",
            ),
            lastReplyMode,
          );
          buffer = Buffer.alloc(0);
          finish();
          return;
        }

        if (contentLength > maxMessageBytes) {
          writeResponse(
            errorResponse(
              null,
              JSON_RPC_ERROR_CODES.INVALID_REQUEST,
              `JSON-RPC message exceeds maximum allowed size (${maxMessageBytes} bytes).`,
            ),
            lastReplyMode,
          );
          const available = buffer.byteLength - bodyStart;
          if (available >= contentLength) {
            buffer = buffer.subarray(bodyStart + contentLength);
          } else {
            discardingContentBytes = contentLength - available;
            buffer = Buffer.alloc(0);
          }
          continue;
        }

        if (buffer.byteLength < bodyStart + contentLength) {
          return;
        }

        const payload = buffer.subarray(bodyStart, bodyStart + contentLength);
        buffer = buffer.subarray(bodyStart + contentLength);
        writeResponse(handler.handleRawMessage(payload), lastReplyMode);
        continue;
      }

      // Newline-delimited JSON-RPC framing.
      const nl = buffer.indexOf(0x0a); // '\n'
      if (nl === -1) {
        if (buffer.byteLength > maxMessageBytes) {
          lastReplyMode = "newline";
          writeResponse(
            errorResponse(
              null,
              JSON_RPC_ERROR_CODES.INVALID_REQUEST,
              `JSON-RPC message exceeds maximum allowed size (${maxMessageBytes} bytes).`,
            ),
            lastReplyMode,
          );
          discardingLine = true;
          buffer = Buffer.alloc(0);
        }
        return;
      }

      let line = buffer.subarray(0, nl);
      buffer = buffer.subarray(nl + 1);
      if (line.byteLength > 0 && line[line.byteLength - 1] === 0x0d) {
        line = line.subarray(0, line.byteLength - 1);
      }
      if (line.byteLength === 0) continue;

      lastReplyMode = "newline";
      writeResponse(handler.handleRawMessage(line), lastReplyMode);
    }
  };

  const onData = (chunk: string | Buffer): void => {
    if (stopped) return;
    const chunkBuf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    if (chunkBuf.byteLength === 0) return;

    if (discardingContentBytes > 0 || discardingLine) {
      buffer = chunkBuf;
      processBuffer();
      return;
    }

    buffer = buffer.byteLength === 0 ? chunkBuf : Buffer.concat([buffer, chunkBuf]);
    processBuffer();
  };

  const finish = (): void => {
    if (stopped) return;
    stopped = true;
    input.off("data", onData);
    input.off("end", onEnd);
    input.off("close", onEnd);
    input.off("error", onError);
    resolveClosed();
  };

  const onEnd = (): void => {
    // Handle a trailing newline-delimited message without final '\n' when stream ends cleanly.
    if (!stopped && buffer.byteLength > 0 && !discardingLine && discardingContentBytes === 0) {
      if (configuredFraming !== "content-length") {
        const trailing = buffer;
        buffer = Buffer.alloc(0);
        if (trailing.toString("utf8").trim().length > 0) {
          lastReplyMode = "newline";
          writeResponse(handler.handleRawMessage(trailing), lastReplyMode);
        }
      }
    }
    finish();
  };

  const onError = (): void => {
    finish();
  };

  input.on("data", onData);
  input.on("end", onEnd);
  input.on("close", onEnd);
  input.on("error", onError);

  return {
    closed,
    close: finish,
  };
}
