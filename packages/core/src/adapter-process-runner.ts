import { spawn, type ChildProcess } from "node:child_process";
import { accessSync, constants, lstatSync, statSync } from "node:fs";
import { isAbsolute } from "node:path";
import {
  ADAPTER_PROTOCOL_LIMITS,
  ADAPTER_PROTOCOL_MAX_LINE_BYTES,
  ADAPTER_PROTOCOL_VERSION,
  convertAdapterResponseToFindings,
  formatAdapterJsonLine,
  parseAdapterJsonLine,
  redactAbsolutePaths,
  validateAdapterRequest,
  validateAdapterResponse,
  type AdapterProtocolIssue,
  type AdapterRequest,
  type AdapterResponse,
  type AdapterResponseStatus,
} from "./adapter-protocol.js";
import { redactSecretText } from "./config-redact.js";
import type { Finding } from "./types.js";

/**
 * Fail-closed subprocess runner for the experimental external adapter protocol 0.1.0
 * (JSON lines over stdin/stdout).
 *
 * Security scope:
 * - Enforces application-level hardening only: `shell: false`, explicit absolute
 *   executable path validation (`lstat` regular file, symlink rejection by default),
 *   minimal explicit environment allowlist (`LC_ALL: "C"` + explicit caller entries only;
 *   never copies the ambient parent environment), `offline: true` request enforcement,
 *   immediate stdin EOF, hard wall-clock timeout with SIGTERM -> SIGKILL escalation,
 *   bounded stdout/stderr capture, strict single-line JSONL framing, full protocol 0.1.0
 *   validation (version, `EXT-<ID>-` rule ID anti-spoofing, network-evidence refusal),
 *   and secret/path redaction.
 * - Does NOT provide OS-level sandboxing (no network namespace isolation, no mount/chroot
 *   filesystem jail, no seccomp/AppArmor/bwrap). OS-level sandbox execution and external
 *   pilot feedback remain caller responsibilities / pending work; see
 *   docs/adapter-protocol.md and docs/offline-isolation.md.
 */

export const ADAPTER_PROCESS_DEFAULT_MAX_STDOUT_BYTES = ADAPTER_PROTOCOL_MAX_LINE_BYTES;
export const ADAPTER_PROCESS_DEFAULT_MAX_STDERR_BYTES = 64 * 1024;
export const ADAPTER_PROCESS_DEFAULT_KILL_GRACE_MS = 250;
export const ADAPTER_PROCESS_MAX_KILL_GRACE_MS = 30_000;
export const ADAPTER_PROCESS_MAX_STDERR_PREVIEW_CHARS = 512;

export type AdapterProcessErrorCode =
  | "ADAPTER-PROCESS-EXECUTABLE"
  | "ADAPTER-PROCESS-CWD"
  | "ADAPTER-PROCESS-ENV"
  | "ADAPTER-PROCESS-OFFLINE"
  | "ADAPTER-PROCESS-REQUEST"
  | "ADAPTER-PROCESS-OPTIONS"
  | "ADAPTER-PROCESS-SPAWN"
  | "ADAPTER-PROCESS-TIMEOUT"
  | "ADAPTER-PROCESS-STDOUT-LIMIT"
  | "ADAPTER-PROCESS-STDERR-LIMIT"
  | "ADAPTER-PROCESS-SIGNAL"
  | "ADAPTER-PROCESS-EXIT"
  | "ADAPTER-PROCESS-FRAMING"
  | "ADAPTER-PROCESS-PROTOCOL";

export type AdapterProcessStderrOverflowPolicy = "fail" | "truncate";

export interface AdapterProcessRunnerOptions {
  /** Explicit absolute path to the operator-installed adapter executable. */
  readonly executable: string;
  /** Optional argv entries passed directly without a shell. Must not contain control chars or NUL. */
  readonly args?: readonly string[];
  /** Optional explicit absolute working directory (validated as an existing directory). */
  readonly cwd?: string;
  /**
   * When `true` (default), requests with `offline: false` are rejected before spawning.
   * Note: this is a protocol/host guard, not an OS network sandbox.
   */
  readonly requireOffline?: boolean;
  /**
   * Optional hard timeout cap in milliseconds (1..ADAPTER_PROTOCOL_LIMITS.maxTimeoutMs).
   * Effective timeout is `min(options.timeoutMs, request.timeoutMs)` when set.
   */
  readonly timeoutMs?: number;
  /** Grace period in ms between SIGTERM and SIGKILL. Default 250 ms. */
  readonly killGraceMs?: number;
  /** Maximum stdout bytes allowed before terminating the child. Default 4 MiB. */
  readonly maxStdoutBytes?: number;
  /** Maximum stderr bytes captured. Default 64 KiB. */
  readonly maxStderrBytes?: number;
  /**
   * Action when stderr exceeds `maxStderrBytes`:
   * - `"fail"` (default): terminate the child and return `ADAPTER-PROCESS-STDERR-LIMIT`.
   * - `"truncate"`: retain only the bounded redacted prefix and continue with `stderrTruncated: true`.
   */
  readonly stderrOverflowPolicy?: AdapterProcessStderrOverflowPolicy;
  /** Reject symlinked executables via `lstat`. Default `true`. */
  readonly rejectSymlink?: boolean;
  /**
   * Optional explicit `PATH` value passed to the child.
   * Omitted by default so the ambient parent `PATH` is never inherited implicitly.
   */
  readonly path?: string;
  /**
   * Explicit environment entries passed to the child. Never merged with the ambient
   * parent environment. `LC_ALL` is always forced to `"C"`.
   */
  readonly env?: Readonly<Record<string, string>>;
  /**
   * Optional explicit allowlist of keys permitted in `env`.
   * When provided, any key in `env` outside this list is rejected before spawning.
   */
  readonly allowedEnvKeys?: readonly string[];
  /**
   * Optional lowercase adapter slug (`^[a-z][a-z0-9-]*$`, <= 64) used for attribution in
   * fail-closed fallback findings when no valid adapter descriptor was received.
   */
  readonly adapterLabel?: string;
}

export interface AdapterProcessError {
  readonly code: AdapterProcessErrorCode;
  /** Redacted, bounded explanation; never echoes raw stderr secrets or ambient env values. */
  readonly message: string;
  /** Structured protocol issues when request or response validation fails. */
  readonly issues?: readonly AdapterProtocolIssue[];
  /** Bounded, redacted stderr excerpt (if captured). */
  readonly stderrPreview?: string;
}

export interface AdapterProcessSuccessResult {
  readonly ok: true;
  readonly status: AdapterResponseStatus;
  readonly request: AdapterRequest;
  readonly response: AdapterResponse;
  readonly findings: readonly Finding[];
  readonly exitCode: 0;
  readonly signal: null;
  readonly durationMs: number;
  readonly stderrTruncated: boolean;
  readonly stderrPreview?: string;
}

export interface AdapterProcessFailureResult {
  readonly ok: false;
  readonly status: "incomplete";
  readonly error: AdapterProcessError;
  readonly findings: readonly Finding[];
  readonly exitCode: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly durationMs: number;
  readonly timedOut: boolean;
  readonly stdoutTruncated: boolean;
  readonly stderrTruncated: boolean;
}

export type AdapterProcessRunResult = AdapterProcessSuccessResult | AdapterProcessFailureResult;

const ADAPTER_LABEL_RE = /^[a-z][a-z0-9-]*$/;
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const DEFAULT_ADAPTER_LABEL = "external-adapter";
const MAX_ERROR_MESSAGE_CHARS = 512;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isIntegerInRange(value: unknown, min: number, max: number): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= min && value <= max;
}

function truncateText(text: string, maxLength: number): string {
  return text.length > maxLength ? `${text.slice(0, maxLength - 1)}…` : text;
}

function sanitizeMessage(text: string, maxLength: number = MAX_ERROR_MESSAGE_CHARS): string {
  const redacted = redactAbsolutePaths(redactSecretText(text));
  return truncateText(redacted.trim(), maxLength);
}

function normalizeAdapterLabel(label: string | undefined): string {
  if (
    typeof label === "string" &&
    label.length <= ADAPTER_PROTOCOL_LIMITS.maxAdapterIdLength &&
    ADAPTER_LABEL_RE.test(label)
  ) {
    return label;
  }
  return DEFAULT_ADAPTER_LABEL;
}

function buildFallbackFinding(
  label: string,
  error: AdapterProcessError,
  meta: {
    readonly exitCode: number | null;
    readonly signal: NodeJS.Signals | null;
    readonly timedOut: boolean;
    readonly stdoutTruncated: boolean;
    readonly stderrTruncated: boolean;
  },
): Finding {
  const details: string[] = [`code=${error.code}`];
  if (meta.timedOut) details.push("timedOut=true");
  if (meta.stdoutTruncated) details.push("stdoutTruncated=true");
  if (meta.stderrTruncated) details.push("stderrTruncated=true");
  if (meta.exitCode !== null) details.push(`exitCode=${meta.exitCode}`);
  if (meta.signal !== null) details.push(`signal=${meta.signal}`);

  return Object.freeze({
    ruleId: `EXT-${label.toUpperCase()}-RUNNER-ERROR`,
    category: "scanner" as const,
    status: "incomplete" as const,
    severity: "high" as const,
    sourceTool: label,
    evidenceKind: "external-scanner" as const,
    title: `External adapter "${label}" failed to complete`,
    summary: error.message,
    evidence: `Adapter subprocess did not return a valid protocol ${ADAPTER_PROTOCOL_VERSION} response (${details.join(", ")}). Failed closed as incomplete; raw adapter stderr is untrusted and redacted.`,
    assistantPrompt: `Fix the adapter execution error (${error.code}), or disable "${label}" if it is optional.`,
  });
}

function makeFailure(
  label: string,
  code: AdapterProcessErrorCode,
  message: string,
  extra: {
    readonly issues?: readonly AdapterProtocolIssue[];
    readonly stderrPreview?: string;
    readonly exitCode?: number | null;
    readonly signal?: NodeJS.Signals | null;
    readonly durationMs?: number;
    readonly timedOut?: boolean;
    readonly stdoutTruncated?: boolean;
    readonly stderrTruncated?: boolean;
  } = {},
): AdapterProcessFailureResult {
  const safeMessage = sanitizeMessage(message) || "External adapter execution failed.";
  const safeStderrPreview = extra.stderrPreview
    ? sanitizeMessage(extra.stderrPreview, ADAPTER_PROCESS_MAX_STDERR_PREVIEW_CHARS)
    : undefined;
  const error: AdapterProcessError = Object.freeze({
    code,
    message: safeMessage,
    ...(extra.issues ? { issues: Object.freeze([...extra.issues]) } : {}),
    ...(safeStderrPreview ? { stderrPreview: safeStderrPreview } : {}),
  });
  const exitCode = extra.exitCode ?? null;
  const signal = extra.signal ?? null;
  const timedOut = extra.timedOut ?? false;
  const stdoutTruncated = extra.stdoutTruncated ?? false;
  const stderrTruncated = extra.stderrTruncated ?? false;
  const durationMs = Math.max(0, Math.round(extra.durationMs ?? 0));

  return Object.freeze({
    ok: false,
    status: "incomplete" as const,
    error,
    findings: Object.freeze([
      buildFallbackFinding(label, error, {
        exitCode,
        signal,
        timedOut,
        stdoutTruncated,
        stderrTruncated,
      }),
    ]),
    exitCode,
    signal,
    durationMs,
    timedOut,
    stdoutTruncated,
    stderrTruncated,
  });
}

function validateExecutable(
  executable: unknown,
  rejectSymlink: boolean,
): { ok: true; value: string } | { ok: false; message: string } {
  if (typeof executable !== "string" || executable.length === 0) {
    return { ok: false, message: "Executable path must be a non-empty absolute path string." };
  }
  if (CONTROL_CHAR_RE.test(executable)) {
    return { ok: false, message: "Executable path must not contain control characters or NUL bytes." };
  }
  if (!isAbsolute(executable)) {
    return { ok: false, message: "Executable path must be absolute; relative paths are rejected." };
  }

  let lstat;
  try {
    lstat = lstatSync(executable);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return {
      ok: false,
      message: `Executable path cannot be inspected${code ? ` (${code})` : ""}.`,
    };
  }

  if (lstat.isSymbolicLink()) {
    if (rejectSymlink) {
      return { ok: false, message: "Executable path must not be a symbolic link." };
    }
    let targetStat;
    try {
      targetStat = statSync(executable);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      return {
        ok: false,
        message: `Executable symlink target cannot be inspected${code ? ` (${code})` : ""}.`,
      };
    }
    if (!targetStat.isFile()) {
      return { ok: false, message: "Executable symlink target must be a regular file." };
    }
  } else if (!lstat.isFile()) {
    return { ok: false, message: "Executable path must refer to a regular file." };
  }

  try {
    accessSync(executable, constants.X_OK);
  } catch {
    return { ok: false, message: "Executable path is not executable." };
  }

  return { ok: true, value: executable };
}

function validateCwd(cwd: unknown): { ok: true; value: string | undefined } | { ok: false; message: string } {
  if (cwd === undefined) return { ok: true, value: undefined };
  if (typeof cwd !== "string" || cwd.length === 0) {
    return { ok: false, message: "Working directory must be a non-empty absolute path string." };
  }
  if (CONTROL_CHAR_RE.test(cwd)) {
    return { ok: false, message: "Working directory must not contain control characters or NUL bytes." };
  }
  if (!isAbsolute(cwd)) {
    return { ok: false, message: "Working directory must be an absolute path." };
  }
  let stats;
  try {
    stats = statSync(cwd);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return { ok: false, message: `Working directory cannot be inspected${code ? ` (${code})` : ""}.` };
  }
  if (!stats.isDirectory()) {
    return { ok: false, message: "Working directory must refer to an existing directory." };
  }
  return { ok: true, value: cwd };
}

function validateArgs(args: unknown): { ok: true; value: readonly string[] } | { ok: false; message: string } {
  if (args === undefined) return { ok: true, value: [] };
  if (!Array.isArray(args)) {
    return { ok: false, message: "args must be an array of strings." };
  }
  const validated: string[] = [];
  for (const [index, arg] of args.entries()) {
    if (typeof arg !== "string") {
      return { ok: false, message: `args[${index}] must be a string.` };
    }
    if (CONTROL_CHAR_RE.test(arg)) {
      return { ok: false, message: `args[${index}] must not contain control characters or NUL bytes.` };
    }
    validated.push(arg);
  }
  return { ok: true, value: validated };
}

function buildMinimalEnv(
  options: AdapterProcessRunnerOptions,
): { ok: true; value: Record<string, string> } | { ok: false; message: string } {
  const childEnv: Record<string, string> = {
    LC_ALL: "C",
  };

  if (options.path !== undefined) {
    if (typeof options.path !== "string" || CONTROL_CHAR_RE.test(options.path)) {
      return { ok: false, message: "options.path must be a string without control characters or NUL bytes." };
    }
    childEnv.PATH = options.path;
  }

  let allowlist: Set<string> | null = null;
  if (options.allowedEnvKeys !== undefined) {
    if (!Array.isArray(options.allowedEnvKeys)) {
      return { ok: false, message: "options.allowedEnvKeys must be an array of environment variable names." };
    }
    allowlist = new Set<string>();
    for (const key of options.allowedEnvKeys) {
      if (typeof key !== "string" || !ENV_KEY_RE.test(key)) {
        return { ok: false, message: "options.allowedEnvKeys contains an invalid environment variable name." };
      }
      allowlist.add(key);
    }
  }

  if (options.env !== undefined) {
    if (!isPlainObject(options.env)) {
      return { ok: false, message: "options.env must be a plain object mapping variable names to strings." };
    }
    for (const [key, value] of Object.entries(options.env)) {
      if (!ENV_KEY_RE.test(key)) {
        return { ok: false, message: "options.env contains an invalid environment variable name." };
      }
      if (key === "LC_ALL") {
        return { ok: false, message: 'options.env must not override forced LC_ALL="C".' };
      }
      if (allowlist !== null && !allowlist.has(key)) {
        return { ok: false, message: `Environment variable "${key}" is not in options.allowedEnvKeys.` };
      }
      if (typeof value !== "string" || value.includes("\0")) {
        return { ok: false, message: `Environment variable "${key}" must be a string without NUL bytes.` };
      }
      childEnv[key] = value;
    }
  }

  return { ok: true, value: childEnv };
}

function sendSignal(child: ChildProcess, signal: NodeJS.Signals): void {
  const pid = child.pid;
  if (pid && process.platform !== "win32") {
    try {
      process.kill(-pid, signal);
      return;
    } catch {
      // Fall back to direct child signal if process group is unavailable or already gone.
    }
  }
  try {
    child.kill(signal);
  } catch {
    // Child already exited.
  }
}

function formatRedactedStderr(chunks: readonly Buffer[], totalBytes: number): string | undefined {
  if (totalBytes === 0 || chunks.length === 0) return undefined;
  const raw = Buffer.concat(chunks, totalBytes).toString("utf8");
  const safe = sanitizeMessage(raw, ADAPTER_PROCESS_MAX_STDERR_PREVIEW_CHARS);
  return safe || undefined;
}

function extractSingleJsonLine(
  stdoutBuf: Buffer,
  maxStdoutBytes: number,
): { ok: true; value: string } | { ok: false; message: string } {
  if (stdoutBuf.length === 0) {
    return { ok: false, message: "Adapter exited 0 without emitting a response frame." };
  }
  if (stdoutBuf.length > maxStdoutBytes) {
    return { ok: false, message: `Adapter stdout exceeded ${maxStdoutBytes} bytes.` };
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(stdoutBuf);
  } catch {
    return { ok: false, message: "Adapter stdout is not valid UTF-8." };
  }

  if (text.trim().length === 0) {
    return { ok: false, message: "Adapter exited 0 without emitting a response frame." };
  }

  if (!text.endsWith("\n")) {
    return { ok: false, message: "Adapter response frame must be terminated by a newline." };
  }

  let singleLine = text.slice(0, -1);
  if (singleLine.endsWith("\r")) {
    singleLine = singleLine.slice(0, -1);
  }

  if (singleLine.includes("\n") || singleLine.includes("\r")) {
    return {
      ok: false,
      message: "Adapter emitted multiple lines on stdout; protocol 0.1.0 requires exactly one JSON-lines frame.",
    };
  }

  if (singleLine.trim().length === 0) {
    return { ok: false, message: "Adapter exited 0 without emitting a response frame." };
  }

  return { ok: true, value: singleLine };
}

/**
 * Executes an operator-installed external adapter executable for one protocol 0.1.0
 * request/response exchange over stdin/stdout.
 *
 * Always fails closed: every configuration, spawn, timeout, signal, exit-code, output-cap,
 * framing, or protocol error returns `{ ok: false, status: "incomplete", error, findings }`
 * with redacted diagnostics and an `EXT-<LABEL>-RUNNER-ERROR` incomplete finding.
 *
 * Does NOT provide OS-level network or filesystem sandboxing; callers must wrap execution
 * in an OS sandbox (e.g. `bwrap --unshare-net --clearenv`) when running untrusted code.
 */
export async function runAdapterProcess(
  rawRequest: unknown,
  options: AdapterProcessRunnerOptions,
): Promise<AdapterProcessRunResult> {
  const startMs = Date.now();
  const label = normalizeAdapterLabel(options?.adapterLabel);

  if (!isPlainObject(options)) {
    return makeFailure(label, "ADAPTER-PROCESS-OPTIONS", "Runner options must be an object.");
  }

  const requireOffline = options.requireOffline ?? true;
  if (typeof requireOffline !== "boolean") {
    return makeFailure(label, "ADAPTER-PROCESS-OPTIONS", "options.requireOffline must be a boolean.");
  }

  const rejectSymlink = options.rejectSymlink ?? true;
  if (typeof rejectSymlink !== "boolean") {
    return makeFailure(label, "ADAPTER-PROCESS-OPTIONS", "options.rejectSymlink must be a boolean.");
  }

  const killGraceMs = options.killGraceMs ?? ADAPTER_PROCESS_DEFAULT_KILL_GRACE_MS;
  if (!isIntegerInRange(killGraceMs, 0, ADAPTER_PROCESS_MAX_KILL_GRACE_MS)) {
    return makeFailure(
      label,
      "ADAPTER-PROCESS-OPTIONS",
      `options.killGraceMs must be an integer between 0 and ${ADAPTER_PROCESS_MAX_KILL_GRACE_MS}.`,
    );
  }

  const maxStdoutBytes = options.maxStdoutBytes ?? ADAPTER_PROCESS_DEFAULT_MAX_STDOUT_BYTES;
  if (!isIntegerInRange(maxStdoutBytes, 1, ADAPTER_PROTOCOL_MAX_LINE_BYTES)) {
    return makeFailure(
      label,
      "ADAPTER-PROCESS-OPTIONS",
      `options.maxStdoutBytes must be an integer between 1 and ${ADAPTER_PROTOCOL_MAX_LINE_BYTES}.`,
    );
  }

  const maxStderrBytes = options.maxStderrBytes ?? ADAPTER_PROCESS_DEFAULT_MAX_STDERR_BYTES;
  if (!isIntegerInRange(maxStderrBytes, 1, ADAPTER_PROTOCOL_MAX_LINE_BYTES)) {
    return makeFailure(
      label,
      "ADAPTER-PROCESS-OPTIONS",
      `options.maxStderrBytes must be an integer between 1 and ${ADAPTER_PROTOCOL_MAX_LINE_BYTES}.`,
    );
  }

  const stderrOverflowPolicy: AdapterProcessStderrOverflowPolicy = options.stderrOverflowPolicy ?? "fail";
  if (stderrOverflowPolicy !== "fail" && stderrOverflowPolicy !== "truncate") {
    return makeFailure(
      label,
      "ADAPTER-PROCESS-OPTIONS",
      'options.stderrOverflowPolicy must be "fail" or "truncate".',
    );
  }

  if (
    options.timeoutMs !== undefined &&
    !isIntegerInRange(options.timeoutMs, 1, ADAPTER_PROTOCOL_LIMITS.maxTimeoutMs)
  ) {
    return makeFailure(
      label,
      "ADAPTER-PROCESS-OPTIONS",
      `options.timeoutMs must be an integer between 1 and ${ADAPTER_PROTOCOL_LIMITS.maxTimeoutMs}.`,
    );
  }

  const validatedRequest = validateAdapterRequest(rawRequest);
  if (!validatedRequest.ok) {
    return makeFailure(
      label,
      "ADAPTER-PROCESS-REQUEST",
      "Adapter request failed protocol 0.1.0 validation.",
      { issues: validatedRequest.issues, durationMs: Date.now() - startMs },
    );
  }

  if (requireOffline && !validatedRequest.value.offline) {
    return makeFailure(
      label,
      "ADAPTER-PROCESS-OFFLINE",
      "Refusing to run adapter with offline: false while requireOffline is true.",
      { durationMs: Date.now() - startMs },
    );
  }

  const executableCheck = validateExecutable(options.executable, rejectSymlink);
  if (!executableCheck.ok) {
    return makeFailure(label, "ADAPTER-PROCESS-EXECUTABLE", executableCheck.message, {
      durationMs: Date.now() - startMs,
    });
  }

  const cwdCheck = validateCwd(options.cwd);
  if (!cwdCheck.ok) {
    return makeFailure(label, "ADAPTER-PROCESS-CWD", cwdCheck.message, {
      durationMs: Date.now() - startMs,
    });
  }

  const argsCheck = validateArgs(options.args);
  if (!argsCheck.ok) {
    return makeFailure(label, "ADAPTER-PROCESS-EXECUTABLE", argsCheck.message, {
      durationMs: Date.now() - startMs,
    });
  }

  const envCheck = buildMinimalEnv(options);
  if (!envCheck.ok) {
    return makeFailure(label, "ADAPTER-PROCESS-ENV", envCheck.message, {
      durationMs: Date.now() - startMs,
    });
  }

  const effectiveTimeoutMs =
    options.timeoutMs !== undefined
      ? Math.min(options.timeoutMs, validatedRequest.value.timeoutMs)
      : validatedRequest.value.timeoutMs;

  const requestFrame = formatAdapterJsonLine(validatedRequest.value);
  if (Buffer.byteLength(requestFrame, "utf8") > ADAPTER_PROTOCOL_MAX_LINE_BYTES) {
    return makeFailure(
      label,
      "ADAPTER-PROCESS-REQUEST",
      `Serialized adapter request exceeds ${ADAPTER_PROTOCOL_MAX_LINE_BYTES} bytes.`,
      { durationMs: Date.now() - startMs },
    );
  }

  return new Promise<AdapterProcessRunResult>((resolve) => {
    let settled = false;
    let timedOut = false;
    let stdoutTruncated = false;
    let stderrTruncated = false;
    let terminating = false;
    let timeoutTimer: NodeJS.Timeout | undefined;
    let killTimer: NodeJS.Timeout | undefined;

    const stdoutChunks: Buffer[] = [];
    let stdoutBytes = 0;
    const stderrChunks: Buffer[] = [];
    let stderrBytes = 0;

    let child: ChildProcess;
    try {
      child = spawn(executableCheck.value, [...argsCheck.value], {
        shell: false,
        cwd: cwdCheck.value,
        env: envCheck.value,
        stdio: ["pipe", "pipe", "pipe"],
        detached: process.platform !== "win32",
      });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      resolve(
        makeFailure(
          label,
          "ADAPTER-PROCESS-SPAWN",
          `Failed to spawn adapter executable${code ? ` (${code})` : ""}.`,
          { durationMs: Date.now() - startMs },
        ),
      );
      return;
    }

    const clearTimers = () => {
      if (timeoutTimer) {
        clearTimeout(timeoutTimer);
        timeoutTimer = undefined;
      }
      if (killTimer) {
        clearTimeout(killTimer);
        killTimer = undefined;
      }
    };

    const finalize = (result: AdapterProcessRunResult) => {
      if (settled) return;
      settled = true;
      clearTimers();
      resolve(result);
    };

    const triggerTermination = () => {
      if (terminating || settled) return;
      terminating = true;
      try {
        child.stdin?.destroy();
      } catch {
        // Ignore stream destruction errors.
      }
      sendSignal(child, "SIGTERM");
      killTimer = setTimeout(() => {
        sendSignal(child, "SIGKILL");
        try {
          child.stdout?.destroy();
          child.stderr?.destroy();
        } catch {
          // Ignore stream destruction errors.
        }
      }, killGraceMs);
      killTimer.unref();
    };

    timeoutTimer = setTimeout(() => {
      timedOut = true;
      triggerTermination();
    }, effectiveTimeoutMs);
    timeoutTimer.unref();

    child.stdin?.on("error", () => {
      // Ignore EPIPE when the child exits before reading stdin.
    });
    child.stdout?.on("error", () => {
      // Handled via close/error lifecycle.
    });
    child.stderr?.on("error", () => {
      // Handled via close/error lifecycle.
    });

    child.stdout?.on("data", (chunk: Buffer | string) => {
      if (stdoutTruncated || terminating || settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      if (stdoutBytes + buf.length > maxStdoutBytes) {
        stdoutTruncated = true;
        triggerTermination();
        return;
      }
      stdoutChunks.push(buf);
      stdoutBytes += buf.length;
    });

    child.stderr?.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      const remaining = maxStderrBytes - stderrBytes;
      if (buf.length > remaining) {
        if (remaining > 0) {
          stderrChunks.push(buf.subarray(0, remaining));
          stderrBytes += remaining;
        }
        stderrTruncated = true;
        if (stderrOverflowPolicy === "fail") {
          triggerTermination();
        }
        return;
      }
      stderrChunks.push(buf);
      stderrBytes += buf.length;
    });

    child.once("error", (err: NodeJS.ErrnoException) => {
      const code = err?.code;
      finalize(
        makeFailure(
          label,
          "ADAPTER-PROCESS-SPAWN",
          `Failed to start adapter executable${code ? ` (${code})` : ""}.`,
          {
            stderrPreview: formatRedactedStderr(stderrChunks, stderrBytes),
            durationMs: Date.now() - startMs,
            timedOut,
            stdoutTruncated,
            stderrTruncated,
          },
        ),
      );
    });

    child.once("close", (exitCode, signal) => {
      const durationMs = Date.now() - startMs;
      const stderrPreview = formatRedactedStderr(stderrChunks, stderrBytes);

      if (timedOut) {
        finalize(
          makeFailure(
            label,
            "ADAPTER-PROCESS-TIMEOUT",
            `Adapter did not finish within ${effectiveTimeoutMs} ms and was terminated.`,
            {
              stderrPreview,
              exitCode,
              signal,
              durationMs,
              timedOut: true,
              stdoutTruncated,
              stderrTruncated,
            },
          ),
        );
        return;
      }

      if (stdoutTruncated) {
        finalize(
          makeFailure(
            label,
            "ADAPTER-PROCESS-STDOUT-LIMIT",
            `Adapter stdout exceeded ${maxStdoutBytes} bytes and was terminated.`,
            {
              stderrPreview,
              exitCode,
              signal,
              durationMs,
              stdoutTruncated: true,
              stderrTruncated,
            },
          ),
        );
        return;
      }

      if (stderrTruncated && stderrOverflowPolicy === "fail") {
        finalize(
          makeFailure(
            label,
            "ADAPTER-PROCESS-STDERR-LIMIT",
            `Adapter stderr exceeded ${maxStderrBytes} bytes and was terminated.`,
            {
              stderrPreview,
              exitCode,
              signal,
              durationMs,
              stderrTruncated: true,
            },
          ),
        );
        return;
      }

      if (signal !== null) {
        finalize(
          makeFailure(
            label,
            "ADAPTER-PROCESS-SIGNAL",
            `Adapter was terminated by signal ${signal}.`,
            {
              stderrPreview,
              exitCode,
              signal,
              durationMs,
              stderrTruncated,
            },
          ),
        );
        return;
      }

      if (exitCode !== 0) {
        finalize(
          makeFailure(
            label,
            "ADAPTER-PROCESS-EXIT",
            `Adapter exited with non-zero exit code ${exitCode ?? "unknown"}.`,
            {
              stderrPreview,
              exitCode,
              signal,
              durationMs,
              stderrTruncated,
            },
          ),
        );
        return;
      }

      const stdoutBuf = Buffer.concat(stdoutChunks, stdoutBytes);
      const lineResult = extractSingleJsonLine(stdoutBuf, maxStdoutBytes);
      if (!lineResult.ok) {
        finalize(
          makeFailure(label, "ADAPTER-PROCESS-FRAMING", lineResult.message, {
            stderrPreview,
            exitCode,
            signal,
            durationMs,
            stderrTruncated,
          }),
        );
        return;
      }

      const parsed = parseAdapterJsonLine(lineResult.value, maxStdoutBytes);
      if (!parsed.ok) {
        finalize(
          makeFailure(label, "ADAPTER-PROCESS-FRAMING", parsed.error, {
            stderrPreview,
            exitCode,
            signal,
            durationMs,
            stderrTruncated,
          }),
        );
        return;
      }

      const validatedResponse = validateAdapterResponse(parsed.value, validatedRequest.value);
      if (!validatedResponse.ok) {
        finalize(
          makeFailure(
            label,
            "ADAPTER-PROCESS-PROTOCOL",
            "Adapter response failed protocol 0.1.0 validation.",
            {
              issues: validatedResponse.issues,
              stderrPreview,
              exitCode,
              signal,
              durationMs,
              stderrTruncated,
            },
          ),
        );
        return;
      }

      const findings = convertAdapterResponseToFindings(validatedResponse.value);
      finalize(
        Object.freeze({
          ok: true,
          status: validatedResponse.value.status,
          request: validatedRequest.value,
          response: validatedResponse.value,
          findings: Object.freeze(findings),
          exitCode: 0 as const,
          signal: null,
          durationMs,
          stderrTruncated,
          ...(stderrPreview ? { stderrPreview } : {}),
        }),
      );
    });

    try {
      child.stdin?.end(requestFrame, "utf8");
    } catch {
      // Handled via stdin error / close lifecycle.
    }
  });
}
