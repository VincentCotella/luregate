import { closeSync, fstatSync, mkdirSync, openSync, readSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import {
  buildReleaseEvidenceManifest,
  DEFAULT_CONFIG_FILENAME,
  redactReleaseEvidenceText,
  RELEASE_EVIDENCE_SCHEMA_ID,
  sanitizeJsonParseError,
  styleAnsi,
  verifyReleaseEvidence,
  type CheckReport,
  type ReleaseDecoyEvidence,
  type ReleaseEvidenceManifest,
  type ReleaseVerificationDiagnosticCode,
  type ReleaseVerificationResult,
} from "@luregate/core";
import {
  AGENT_JSON_CONTRACT_VERSION,
  buildCliErrorEnvelope,
  hasJsonFlag,
  redactCliText,
  type AgentDiagnostic,
  type AgentDiagnosticKind,
  type AgentJsonCommand,
  type AgentJsonOutcome,
} from "./agent-json.js";

const MAX_RELEASE_JSON_BYTES = 10 * 1024 * 1024;
const DEFAULT_RELEASE_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

const INCOMPLETE_VERIFICATION_CODES = new Set<ReleaseVerificationDiagnosticCode>([
  "GATE_STATUS_INCOMPLETE",
  "DECOY_NOTIFICATION_UNVERIFIED",
  "DECOY_SELF_TEST_ONLY",
  "DECOY_NO_SCENARIOS_DEPLOYED",
  "COVERAGE_DOMAIN_NOT_VERIFIED",
]);

export type ParsedReleaseArgs =
  | {
      subcommand: "help";
    }
  | {
      subcommand: "attest";
      reportPath: string;
      releaseVersion: string;
      configPath?: string;
      commitSha?: string;
      decoyFilePath?: string;
      signKeyEnv?: string;
      outPath?: string;
      asJson: boolean;
    }
  | {
      subcommand: "verify";
      manifestPath: string;
      expectRelease?: string;
      expectPolicyDigest?: string;
      expectReportDigest?: string;
      maxAgeMs: number;
      requireDecoy: boolean;
      expectDecoyScenarios: string[];
      signKeyEnv?: string;
      asJson: boolean;
    };

export type ParseReleaseArgsResult =
  | { ok: true; value: ParsedReleaseArgs }
  | { ok: false; error: string };

export interface RunReleaseCommandDeps {
  cwd?: string;
  env?: Record<string, string | undefined>;
  now?: Date | number | string;
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
}

function redactSafeText(input: string): string {
  return redactReleaseEvidenceText(redactCliText(input));
}

function splitFlagAndInlineValue(arg: string): { flag: string; inlineValue?: string } {
  const eqIdx = arg.indexOf("=");
  if (eqIdx === -1) return { flag: arg };
  return {
    flag: arg.slice(0, eqIdx),
    inlineValue: arg.slice(eqIdx + 1),
  };
}

function readOptionValue(
  args: string[],
  index: number,
  flag: string,
  inlineValue: string | undefined,
): { ok: true; value: string; nextIndex: number } | { ok: false; error: string } {
  if (inlineValue !== undefined) {
    if (inlineValue.trim() === "") {
      return { ok: false, error: `Missing value for ${flag}.` };
    }
    return { ok: true, value: inlineValue, nextIndex: index };
  }
  const next = args[index + 1];
  if (next === undefined || next.startsWith("--")) {
    return { ok: false, error: `Missing value for ${flag}.` };
  }
  if (next.trim() === "") {
    return { ok: false, error: `Missing value for ${flag}.` };
  }
  return { ok: true, value: next, nextIndex: index + 1 };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseMaxAgeMs(raw: string): { ok: true; value: number } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) {
    return {
      ok: false,
      error: `Invalid value "${redactSafeText(raw)}" for --max-age-ms (expected a non-negative number of milliseconds).`,
    };
  }
  const value = Number(trimmed);
  if (!Number.isFinite(value) || value < 0) {
    return {
      ok: false,
      error: `Invalid value "${redactSafeText(raw)}" for --max-age-ms (expected a finite non-negative number).`,
    };
  }
  return { ok: true, value };
}

export function formatReleaseHelp(): string {
  return `Usage:
  luregate release attest --report <path> --release <version> [--config <path>] [--commit <sha>] [--decoy-file <path>] [--sign-key-env <ENV>] [--out <path>] [--json]
  luregate release verify --manifest <path> [--expect-release <version>] [--expect-policy-digest <sha256:...>] [--expect-report-digest <sha256:...>] [--max-age-ms <n>] [--require-decoy] [--expect-decoy-scenario <id>]... [--sign-key-env <ENV>] [--json]

Notes:
  - Both release commands run strictly offline using local files only (zero network access).
  - "release attest" writes a file only when --out <path> is explicitly supplied.
  - When --out is used, it writes the raw 0.1.0 Release Evidence Manifest JSON suitable for "release verify --manifest <out>".
  - Local HMAC-SHA256 signing/verification requires --sign-key-env <ENV> explicitly. It is a local shared-key integrity check, not a replacement for Sigstore/Cosign.
  - "release verify" is fail-closed: omitting --expect-policy-digest fails with POLICY_DIGEST_EXPECTATION_MISSING.
  - Default freshness window for "release verify" is ${DEFAULT_RELEASE_MAX_AGE_MS} ms (24 hours) when --max-age-ms is omitted.

Exit codes:
  0  attest: manifest built from passing report | verify: verdict is "verified"
  1  attest: bound report is "fail" or "incomplete" | verify: verdict is "failed" or "incomplete"
  2  CLI usage error, missing env key, missing/invalid input file, or output write error`;
}

export function parseReleaseArgs(args: string[]): ParseReleaseArgsResult {
  const rawSub = args[0];
  if (!rawSub || rawSub === "help" || rawSub === "--help" || rawSub === "-h") {
    return { ok: true, value: { subcommand: "help" } };
  }

  if (rawSub !== "attest" && rawSub !== "verify") {
    return {
      ok: false,
      error: `Unknown release subcommand "${redactSafeText(rawSub)}". Supported: attest, verify.`,
    };
  }

  const rest = args.slice(1);

  if (rawSub === "attest") {
    let reportPath: string | undefined;
    let releaseVersion: string | undefined;
    let configPath: string | undefined;
    let commitSha: string | undefined;
    let decoyFilePath: string | undefined;
    let signKeyEnv: string | undefined;
    let outPath: string | undefined;
    let asJson = false;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (!arg) continue;
      if (arg === "--help" || arg === "-h") {
        return { ok: true, value: { subcommand: "help" } };
      }
      const { flag, inlineValue } = splitFlagAndInlineValue(arg);

      if (flag === "--json" && inlineValue === undefined) {
        asJson = true;
        continue;
      }

      if (flag === "--report") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        reportPath = read.value;
        continue;
      }
      if (flag === "--release") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        releaseVersion = read.value;
        continue;
      }
      if (flag === "--config") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        configPath = read.value;
        continue;
      }
      if (flag === "--commit") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        commitSha = read.value;
        continue;
      }
      if (flag === "--decoy-file") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        decoyFilePath = read.value;
        continue;
      }
      if (flag === "--sign-key-env") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        if (!ENV_VAR_NAME_RE.test(read.value)) {
          return {
            ok: false,
            error: `Invalid environment variable name "${redactSafeText(read.value)}" for --sign-key-env.`,
          };
        }
        signKeyEnv = read.value;
        continue;
      }
      if (flag === "--out") {
        const read = readOptionValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        outPath = read.value;
        continue;
      }

      return {
        ok: false,
        error: `Unknown argument for "luregate release attest": ${redactSafeText(arg)}`,
      };
    }

    if (!reportPath) {
      return { ok: false, error: 'Missing required option "--report <path>".' };
    }
    if (!releaseVersion) {
      return { ok: false, error: 'Missing required option "--release <version>".' };
    }

    return {
      ok: true,
      value: {
        subcommand: "attest",
        reportPath,
        releaseVersion,
        configPath,
        commitSha,
        decoyFilePath,
        signKeyEnv,
        outPath,
        asJson,
      },
    };
  }

  // verify
  let manifestPath: string | undefined;
  let expectRelease: string | undefined;
  let expectPolicyDigest: string | undefined;
  let expectReportDigest: string | undefined;
  let maxAgeMs = DEFAULT_RELEASE_MAX_AGE_MS;
  let requireDecoy = false;
  const expectDecoyScenarios: string[] = [];
  let signKeyEnv: string | undefined;
  let asJson = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (!arg) continue;
    if (arg === "--help" || arg === "-h") {
      return { ok: true, value: { subcommand: "help" } };
    }
    const { flag, inlineValue } = splitFlagAndInlineValue(arg);

    if (flag === "--json" && inlineValue === undefined) {
      asJson = true;
      continue;
    }
    if (flag === "--require-decoy" && inlineValue === undefined) {
      requireDecoy = true;
      continue;
    }
    if (flag === "--manifest") {
      const read = readOptionValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      manifestPath = read.value;
      continue;
    }
    if (flag === "--expect-release") {
      const read = readOptionValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      expectRelease = read.value;
      continue;
    }
    if (flag === "--expect-policy-digest") {
      const read = readOptionValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      if (!SHA256_DIGEST_RE.test(read.value)) {
        return {
          ok: false,
          error: 'Invalid value for --expect-policy-digest (expected "sha256:<64-lowercase-hex>").',
        };
      }
      expectPolicyDigest = read.value;
      continue;
    }
    if (flag === "--expect-report-digest") {
      const read = readOptionValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      if (!SHA256_DIGEST_RE.test(read.value)) {
        return {
          ok: false,
          error: 'Invalid value for --expect-report-digest (expected "sha256:<64-lowercase-hex>").',
        };
      }
      expectReportDigest = read.value;
      continue;
    }
    if (flag === "--max-age-ms") {
      const read = readOptionValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      const parsedAge = parseMaxAgeMs(read.value);
      if (!parsedAge.ok) return parsedAge;
      maxAgeMs = parsedAge.value;
      continue;
    }
    if (flag === "--expect-decoy-scenario") {
      const read = readOptionValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      expectDecoyScenarios.push(read.value.trim());
      continue;
    }
    if (flag === "--sign-key-env") {
      const read = readOptionValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      if (!ENV_VAR_NAME_RE.test(read.value)) {
        return {
          ok: false,
          error: `Invalid environment variable name "${redactSafeText(read.value)}" for --sign-key-env.`,
        };
      }
      signKeyEnv = read.value;
      continue;
    }

    return {
      ok: false,
      error: `Unknown argument for "luregate release verify": ${redactSafeText(arg)}`,
    };
  }

  if (!manifestPath) {
    return { ok: false, error: 'Missing required option "--manifest <path>".' };
  }

  return {
    ok: true,
    value: {
      subcommand: "verify",
      manifestPath,
      expectRelease,
      expectPolicyDigest,
      expectReportDigest,
      maxAgeMs,
      requireDecoy: requireDecoy || expectDecoyScenarios.length > 0,
      expectDecoyScenarios,
      signKeyEnv,
      asJson,
    },
  };
}

function inferReleaseCommand(args: string[]): AgentJsonCommand {
  const sub = args[0];
  if (sub === "attest") return "release attest";
  if (sub === "verify") return "release verify";
  return "release";
}

function readJsonFile(
  absPath: string,
  label: string,
): { ok: true; value: unknown } | { ok: false; code: string; message: string } {
  const safeLabel = redactSafeText(label);
  const safePath = redactSafeText(absPath);

  let fd: number | undefined;
  let raw: string;
  try {
    fd = openSync(absPath, "r");
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return {
        ok: false,
        code: "CLI_IO_ERROR",
        message: `${safeLabel} path is not a regular file: ${safePath}`,
      };
    }
    if (st.size > MAX_RELEASE_JSON_BYTES) {
      return {
        ok: false,
        code: "CLI_IO_ERROR",
        message: `${safeLabel} exceeds maximum allowed size (${MAX_RELEASE_JSON_BYTES} bytes): ${safePath}`,
      };
    }
    const buf = Buffer.alloc(st.size);
    let offset = 0;
    while (offset < st.size) {
      const n = readSync(fd, buf, offset, st.size - offset, offset);
      if (n === 0) break;
      offset += n;
    }
    raw = buf.subarray(0, offset).toString("utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === "ENOENT") {
      return {
        ok: false,
        code: "CLI_FILE_NOT_FOUND",
        message: `${safeLabel} file not found: ${safePath}`,
      };
    }
    return {
      ok: false,
      code: "CLI_IO_ERROR",
      message: `Failed to read ${safeLabel} file "${safePath}": ${redactSafeText(err instanceof Error ? err.message : String(err))}`,
    };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close errors
      }
    }
  }

  try {
    return { ok: true, value: JSON.parse(raw) };
  } catch (err) {
    return {
      ok: false,
      code: "CLI_INVALID_JSON",
      message: `Invalid JSON in ${safeLabel} file "${safePath}": ${redactSafeText(sanitizeJsonParseError(err))}`,
    };
  }
}

function resolveSigningKey(
  envVarName: string | undefined,
  env: Record<string, string | undefined>,
): { ok: true; key?: string } | { ok: false; code: string; message: string } {
  if (!envVarName) {
    return { ok: true };
  }
  const raw = env[envVarName];
  if (raw === undefined || raw.trim() === "") {
    return {
      ok: false,
      code: "CLI_MISSING_ENV_VAR",
      message: `Environment variable "${envVarName}" specified by --sign-key-env is not set or empty.`,
    };
  }
  return { ok: true, key: raw };
}

function emitError(
  opts: {
    asJson: boolean;
    command: AgentJsonCommand;
    code: string;
    message: string;
    file?: string;
    remediation?: string;
  },
  writeStdout: (line: string) => void,
  writeStderr: (line: string) => void,
): 2 {
  const safeMessage = redactSafeText(opts.message);
  if (opts.asJson) {
    const envelope = buildCliErrorEnvelope({
      command: opts.command,
      code: opts.code,
      message: safeMessage,
      file: opts.file ? redactSafeText(opts.file) : undefined,
      remediation: opts.remediation ? redactSafeText(opts.remediation) : undefined,
    });
    writeStdout(JSON.stringify(envelope, null, 2));
  } else {
    writeStderr(`luregate ${opts.command}: ${safeMessage}`);
  }
  return 2;
}

function buildAttestOutcomeAndDiagnostics(manifest: ReleaseEvidenceManifest): {
  outcome: AgentJsonOutcome;
  exitCode: 0 | 1;
  diagnostics: AgentDiagnostic[];
} {
  if (manifest.overallStatus === "fail") {
    return {
      outcome: "finding",
      exitCode: 1,
      diagnostics: [
        {
          code: "GATE_STATUS_FAILED",
          kind: "finding",
          severity: "error",
          path: "overallStatus",
          message: 'Bound Gate CheckReport overallStatus is "fail"; release manifest records a failing gate.',
          remediation: "Resolve the failing Gate checks, re-run `luregate check`, and re-run `luregate release attest`.",
        },
      ],
    };
  }
  if (manifest.overallStatus === "incomplete") {
    return {
      outcome: "incomplete",
      exitCode: 1,
      diagnostics: [
        {
          code: "GATE_STATUS_INCOMPLETE",
          kind: "incomplete",
          severity: "warning",
          path: "overallStatus",
          message: 'Bound Gate CheckReport overallStatus is "incomplete"; release evidence cannot be promoted.',
          remediation: "Complete the missing checks, re-run `luregate check`, and re-run `luregate release attest`.",
        },
      ],
    };
  }
  return {
    outcome: "ok",
    exitCode: 0,
    diagnostics: [],
  };
}

function formatAttestTerminal(manifest: ReleaseEvidenceManifest, outPath?: string): string {
  const badge =
    manifest.overallStatus === "pass"
      ? styleAnsi("✓ [OK]", "ok")
      : manifest.overallStatus === "fail"
        ? styleAnsi("✕ [FAIL]", "fail")
        : styleAnsi("! [INCOMPLETE]", "lure");

  const lines = [
    `${badge} Release evidence manifest · ${manifest.projectName} · v${manifest.releaseVersion}`,
    `  Schema        : ${manifest.schemaVersion}`,
    `  Overall status: ${manifest.overallStatus}`,
    `  Policy digest : ${manifest.policyDigest}`,
    `  Report digest : ${manifest.reportDigest}`,
  ];
  if (manifest.commitSha) {
    lines.push(`  Commit SHA    : ${manifest.commitSha}`);
  }
  if (manifest.decoy) {
    lines.push(
      `  Decoy         : ${manifest.decoy.enabled ? "enabled" : "disabled"} (v${manifest.decoy.deployedReleaseVersion}, ${manifest.decoy.deployedScenarios.length} scenario(s))`,
    );
  }
  lines.push(
    `  Signature     : ${manifest.signature ? `${manifest.signature.algorithm} (${manifest.signature.scope})` : "unsigned"}`,
  );
  if (outPath) {
    lines.push(`  Written to    : ${redactSafeText(outPath)}`);
  }
  return lines.join("\n");
}

function buildVerifyDiagnostics(
  result: ReleaseVerificationResult,
  extraWarnings: AgentDiagnostic[],
): AgentDiagnostic[] {
  const diagnostics: AgentDiagnostic[] = result.diagnostics.map((d) => {
    const kind: AgentDiagnosticKind =
      d.severity === "warning"
        ? "warning"
        : INCOMPLETE_VERIFICATION_CODES.has(d.code)
          ? "incomplete"
          : "finding";
    const entry: AgentDiagnostic = {
      code: d.code,
      kind,
      severity: d.severity,
      message: redactSafeText(d.message),
    };
    if (d.field !== undefined) {
      entry.path = redactSafeText(d.field);
    }
    return entry;
  });
  return [...diagnostics, ...extraWarnings];
}

function formatVerifyTerminal(
  result: ReleaseVerificationResult,
  diagnostics: AgentDiagnostic[],
): string {
  const badge =
    result.verdict === "verified"
      ? styleAnsi("✓ [VERIFIED]", "ok")
      : result.verdict === "incomplete"
        ? styleAnsi("! [INCOMPLETE]", "lure")
        : styleAnsi("✕ [FAILED]", "fail");

  const lines = [
    `${badge} Release evidence verification · ${result.releaseVersion ? `v${result.releaseVersion}` : "unknown release"}`,
    `  Verdict       : ${result.verdict}`,
    `  Evaluated at  : ${result.evaluatedAt}`,
  ];
  if (result.ageMs !== null) {
    lines.push(`  Age           : ${result.ageMs} ms`);
  }
  if (diagnostics.length > 0) {
    lines.push("  Diagnostics:");
    for (const d of diagnostics) {
      lines.push(`    - [${d.code}] ${d.message}`);
    }
  }
  return lines.join("\n");
}

export function runReleaseCommand(args: string[], deps: RunReleaseCommandDeps = {}): number {
  const cwd = deps.cwd ?? process.cwd();
  const env = deps.env ?? process.env;
  const writeStdout = deps.writeStdout ?? ((line: string) => console.log(line));
  const writeStderr = deps.writeStderr ?? ((line: string) => console.error(line));
  const wantsJsonError = hasJsonFlag(args);

  const parsed = parseReleaseArgs(args);
  if (!parsed.ok) {
    return emitError(
      {
        asJson: wantsJsonError,
        command: inferReleaseCommand(args),
        code: "CLI_USAGE_ERROR",
        message: parsed.error,
        remediation: "Run `luregate release --help` for supported subcommands and options.",
      },
      writeStdout,
      writeStderr,
    );
  }

  const cmd = parsed.value;
  if (cmd.subcommand === "help") {
    writeStdout(formatReleaseHelp());
    return 0;
  }

  if (cmd.subcommand === "attest") {
    const command: AgentJsonCommand = "release attest";

    const reportAbs = resolve(cwd, cmd.reportPath);
    const reportRead = readJsonFile(reportAbs, "Report");
    if (!reportRead.ok) {
      return emitError(
        {
          asJson: cmd.asJson,
          command,
          code: reportRead.code,
          message: reportRead.message,
          file: cmd.reportPath,
          remediation: "Pass a valid Luregate CheckReport (0.1.0) JSON file via `--report <path>`.",
        },
        writeStdout,
        writeStderr,
      );
    }

    const configAbs = resolve(cwd, cmd.configPath ?? DEFAULT_CONFIG_FILENAME);
    const configRead = readJsonFile(configAbs, "Config");
    if (!configRead.ok) {
      return emitError(
        {
          asJson: cmd.asJson,
          command,
          code: configRead.code,
          message: cmd.configPath
            ? configRead.message
            : `No configuration file found at "${DEFAULT_CONFIG_FILENAME}". Pass "--config <path>" explicitly.`,
          file: cmd.configPath ?? DEFAULT_CONFIG_FILENAME,
          remediation: "Pass a valid Luregate configuration JSON file via `--config <path>`.",
        },
        writeStdout,
        writeStderr,
      );
    }
    if (!isPlainObject(configRead.value)) {
      return emitError(
        {
          asJson: cmd.asJson,
          command,
          code: "CLI_INVALID_INPUT",
          message: `Config file "${cmd.configPath ?? DEFAULT_CONFIG_FILENAME}" must contain a JSON object.`,
          file: cmd.configPath ?? DEFAULT_CONFIG_FILENAME,
        },
        writeStdout,
        writeStderr,
      );
    }

    let decoy: ReleaseDecoyEvidence | undefined;
    if (cmd.decoyFilePath) {
      const decoyAbs = resolve(cwd, cmd.decoyFilePath);
      const decoyRead = readJsonFile(decoyAbs, "Decoy evidence");
      if (!decoyRead.ok) {
        return emitError(
          {
            asJson: cmd.asJson,
            command,
            code: decoyRead.code,
            message: decoyRead.message,
            file: cmd.decoyFilePath,
            remediation: "Pass a valid Decoy evidence JSON file via `--decoy-file <path>`.",
          },
          writeStdout,
          writeStderr,
        );
      }
      if (!isPlainObject(decoyRead.value)) {
        return emitError(
          {
            asJson: cmd.asJson,
            command,
            code: "CLI_INVALID_INPUT",
            message: `Decoy evidence file "${cmd.decoyFilePath}" must contain a JSON object.`,
            file: cmd.decoyFilePath,
          },
          writeStdout,
          writeStderr,
        );
      }
      decoy = decoyRead.value as unknown as ReleaseDecoyEvidence;
    }

    const keyRes = resolveSigningKey(cmd.signKeyEnv, env);
    if (!keyRes.ok) {
      return emitError(
        {
          asJson: cmd.asJson,
          command,
          code: keyRes.code,
          message: keyRes.message,
          remediation: "Export the signing key in the environment variable named by `--sign-key-env`, or omit `--sign-key-env` for an unsigned manifest.",
        },
        writeStdout,
        writeStderr,
      );
    }

    let manifest: ReleaseEvidenceManifest;
    try {
      manifest = buildReleaseEvidenceManifest({
        schemaUri: RELEASE_EVIDENCE_SCHEMA_ID,
        releaseVersion: cmd.releaseVersion,
        commitSha: cmd.commitSha,
        generatedAt: deps.now !== undefined ? new Date(deps.now) : undefined,
        config: configRead.value,
        report: reportRead.value as CheckReport,
        decoy,
        signingKey: keyRes.key,
      });
    } catch (err) {
      return emitError(
        {
          asJson: cmd.asJson,
          command,
          code: "CLI_INVALID_INPUT",
          message: err instanceof Error ? err.message : String(err),
          remediation: "Verify the report, config, commit SHA, release version, and optional decoy file match the 0.1.0 contract.",
        },
        writeStdout,
        writeStderr,
      );
    }

    if (cmd.outPath) {
      const outAbs = resolve(cwd, cmd.outPath);
      try {
        mkdirSync(dirname(outAbs), { recursive: true });
        writeFileSync(outAbs, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
      } catch (err) {
        return emitError(
          {
            asJson: cmd.asJson,
            command,
            code: "CLI_EXPORT_ERROR",
            message: `Failed to write manifest to "${cmd.outPath}": ${err instanceof Error ? err.message : String(err)}`,
            file: cmd.outPath,
            remediation: "Ensure `--out <path>` points to a writable file path.",
          },
          writeStdout,
          writeStderr,
        );
      }
    }

    const { outcome, exitCode, diagnostics } = buildAttestOutcomeAndDiagnostics(manifest);

    if (cmd.asJson) {
      const payload = {
        contractVersion: AGENT_JSON_CONTRACT_VERSION,
        command,
        outcome,
        exitCode,
        ...manifest,
        diagnostics,
      };
      writeStdout(JSON.stringify(payload, null, 2));
    } else {
      writeStdout(formatAttestTerminal(manifest, cmd.outPath));
    }
    return exitCode;
  }

  // verify
  const command: AgentJsonCommand = "release verify";

  const manifestAbs = resolve(cwd, cmd.manifestPath);
  const manifestRead = readJsonFile(manifestAbs, "Manifest");
  if (!manifestRead.ok) {
    return emitError(
      {
        asJson: cmd.asJson,
        command,
        code: manifestRead.code,
        message: manifestRead.message,
        file: cmd.manifestPath,
        remediation: "Pass a readable Release Evidence Manifest (0.1.0) JSON file via `--manifest <path>`.",
      },
      writeStdout,
      writeStderr,
    );
  }

  const keyRes = resolveSigningKey(cmd.signKeyEnv, env);
  if (!keyRes.ok) {
    return emitError(
      {
        asJson: cmd.asJson,
        command,
        code: keyRes.code,
        message: keyRes.message,
        remediation: "Export the HMAC verification key in the environment variable named by `--sign-key-env`.",
      },
      writeStdout,
      writeStderr,
    );
  }

  const extraWarnings: AgentDiagnostic[] = [];
  let expectedReleaseVersion = cmd.expectRelease ?? "";
  if (!cmd.expectRelease && isPlainObject(manifestRead.value) && typeof manifestRead.value.releaseVersion === "string" && manifestRead.value.releaseVersion.trim() !== "") {
    expectedReleaseVersion = manifestRead.value.releaseVersion.trim();
    extraWarnings.push({
      code: "RELEASE_VERSION_UNPINNED",
      kind: "warning",
      severity: "warning",
      path: "releaseVersion",
      message: "No --expect-release flag provided; verified against the manifest's own releaseVersion.",
      remediation: "Pass `--expect-release <version>` to pin verification to the expected release.",
    });
  }

  const result = verifyReleaseEvidence(manifestRead.value, {
    expectedReleaseVersion,
    expectedPolicyDigest: cmd.expectPolicyDigest,
    expectedReportDigest: cmd.expectReportDigest,
    maxAgeMs: cmd.maxAgeMs,
    now: deps.now,
    requireDecoy: cmd.requireDecoy,
    requiredDecoyScenarios:
      cmd.expectDecoyScenarios.length > 0 ? cmd.expectDecoyScenarios : undefined,
    hmac: keyRes.key !== undefined ? { key: keyRes.key, required: true } : undefined,
  });

  const outcome: AgentJsonOutcome =
    result.verdict === "verified"
      ? "ok"
      : result.verdict === "incomplete"
        ? "incomplete"
        : "finding";
  const exitCode: 0 | 1 = result.verdict === "verified" ? 0 : 1;
  const diagnostics = buildVerifyDiagnostics(result, extraWarnings);

  if (cmd.asJson) {
    const payload = {
      contractVersion: AGENT_JSON_CONTRACT_VERSION,
      command,
      outcome,
      exitCode,
      ...result,
      diagnostics,
    };
    writeStdout(JSON.stringify(payload, null, 2));
  } else {
    writeStdout(formatVerifyTerminal(result, diagnostics));
  }
  return exitCode;
}
