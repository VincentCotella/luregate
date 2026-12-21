#!/usr/bin/env node
// Offline, zero-network CI helper for Luregate Release Evidence Manifests (0.1.0).
// Reuses @luregate/core release-evidence verification primitives.
//
// Trust boundary:
//   Local verification helper only. It does NOT perform network calls, external
//   CI attestation publication, or asymmetric/keyless signing (Sigstore/Cosign).

import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  writeSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  parseStrictIsoTimestamp,
  redactReleaseEvidenceText,
  RELEASE_COVERAGE_DOMAINS,
  RELEASE_EVIDENCE_SCHEMA_VERSION,
  verifyReleaseEvidence,
} from "../packages/core/dist/release-evidence.js";

const MAX_MANIFEST_BYTES = 10 * 1024 * 1024;
const DEFAULT_MAX_AGE_SECONDS = 24 * 60 * 60;
const SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const HEX_64_RE = /^[0-9a-f]{64}$/;
const COMMIT_SHA_RE = /^[0-9a-fA-F]{7,64}$/;
const VALID_NOTIFICATION_CHANNELS = new Set(["operational", "self_test", "none"]);
const HTTP_URL_RE = /\bhttps?:\/\/[^\s"'<>]+/i;
const SUMMARY_STRUCTURAL_ERROR_CODES = new Set([
  "MANIFEST_INVALID",
  "MANIFEST_SECRET_LEAK",
  "COVERAGE_INVALID",
  "RELEASE_TIMESTAMP_INVALID",
  "REPORT_TIMESTAMP_INVALID",
  "DECOY_TIMESTAMP_INVALID",
]);

const OPEN_NOFOLLOW = typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0;

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function safeText(value) {
  return redactReleaseEvidenceText(String(value ?? ""));
}

/**
 * Escapes untrusted text for safe insertion inside a Markdown table cell or line.
 * Redacts potential secret/webhook patterns first as defense in depth.
 */
export function escapeMarkdownCell(value) {
  return safeText(value)
    .replace(/\r\n|\r|\n/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim();
}

function formatCode(value) {
  const escaped = escapeMarkdownCell(value);
  return `\`${escaped}\``;
}

function validateFilePathInput(rawPath, label) {
  if (!isNonEmptyString(rawPath)) {
    return { ok: false, error: `${label} path must be a non-empty string.` };
  }
  if (rawPath.includes("\0")) {
    return { ok: false, error: `${label} path contains an invalid NUL byte.` };
  }
  return { ok: true, value: rawPath };
}

function readJsonFileSafe(absPath, label) {
  const pathCheck = validateFilePathInput(absPath, label);
  if (!pathCheck.ok) {
    return { ok: false, error: pathCheck.error };
  }

  let preStat;
  try {
    preStat = lstatSync(absPath);
  } catch (err) {
    const code = err?.code;
    if (code === "ENOENT") {
      return { ok: false, error: `${label} file not found.` };
    }
    return { ok: false, error: `Failed to inspect ${label.toLowerCase()} path.` };
  }

  if (preStat.isSymbolicLink() || !preStat.isFile()) {
    return { ok: false, error: `${label} path must be a regular file (symlinks are rejected).` };
  }

  if (preStat.size > MAX_MANIFEST_BYTES) {
    return {
      ok: false,
      error: `${label} file exceeds maximum allowed size (${MAX_MANIFEST_BYTES} bytes).`,
    };
  }

  let fd;
  let raw;
  try {
    fd = openSync(absPath, constants.O_RDONLY | OPEN_NOFOLLOW);
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, error: `${label} path must be a regular file (symlinks are rejected).` };
    }
    if (st.size > MAX_MANIFEST_BYTES) {
      return {
        ok: false,
        error: `${label} file exceeds maximum allowed size (${MAX_MANIFEST_BYTES} bytes).`,
      };
    }

    const chunks = [];
    const buf = Buffer.alloc(64 * 1024);
    let totalBytes = 0;
    while (true) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      totalBytes += n;
      if (totalBytes > MAX_MANIFEST_BYTES) {
        return {
          ok: false,
          error: `${label} file exceeds maximum allowed size (${MAX_MANIFEST_BYTES} bytes).`,
        };
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    raw = Buffer.concat(chunks, totalBytes).toString("utf8");
  } catch (err) {
    const code = err?.code;
    if (code === "ELOOP") {
      return { ok: false, error: `${label} path must be a regular file (symlinks are rejected).` };
    }
    if (code === "ENOENT") {
      return { ok: false, error: `${label} file not found.` };
    }
    return { ok: false, error: `Failed to read ${label.toLowerCase()} file.` };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }

  try {
    return { ok: true, value: JSON.parse(raw) };
  } catch {
    // Do not echo raw JSON parse error messages because runtimes may quote input snippets.
    return { ok: false, error: `Invalid JSON in ${label.toLowerCase()} file.` };
  }
}

function writeTextFileSafe(absPath, content, { append = false, label = "Output" } = {}) {
  const pathCheck = validateFilePathInput(absPath, label);
  if (!pathCheck.ok) {
    return { ok: false, error: pathCheck.error };
  }

  try {
    const existing = lstatSync(absPath);
    if (existing.isSymbolicLink() || !existing.isFile()) {
      return { ok: false, error: `${label} path must be a regular file (symlinks are rejected).` };
    }
  } catch (err) {
    if (err?.code !== "ENOENT") {
      return { ok: false, error: `Failed to inspect ${label.toLowerCase()} path.` };
    }
  }

  try {
    mkdirSync(dirname(absPath), { recursive: true });
  } catch {
    return { ok: false, error: `Failed to create parent directory for ${label.toLowerCase()} file.` };
  }

  let fd;
  try {
    const flags =
      constants.O_WRONLY |
      constants.O_CREAT |
      (append ? constants.O_APPEND : constants.O_TRUNC) |
      OPEN_NOFOLLOW;
    fd = openSync(absPath, flags, 0o644);
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, error: `${label} path must be a regular file (symlinks are rejected).` };
    }
    const buf = Buffer.from(content, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      offset += writeSync(fd, buf, offset, buf.length - offset);
    }
    return { ok: true };
  } catch (err) {
    if (err?.code === "ELOOP") {
      return { ok: false, error: `${label} path must be a regular file (symlinks are rejected).` };
    }
    return { ok: false, error: `Failed to write ${label.toLowerCase()} file.` };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

function validateOptionalBlocks(manifest) {
  const diagnostics = [];

  if (manifest.decoy !== undefined) {
    const d = manifest.decoy;
    if (!isPlainObject(d)) {
      diagnostics.push({
        code: "MANIFEST_INVALID",
        severity: "error",
        field: "decoy",
        message: "decoy must be a JSON object when present.",
      });
    } else {
      if (typeof d.enabled !== "boolean") {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "decoy.enabled",
          message: "decoy.enabled must be a boolean.",
        });
      }
      if (!isNonEmptyString(d.deployedReleaseVersion)) {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "decoy.deployedReleaseVersion",
          message: "decoy.deployedReleaseVersion must be a non-empty string.",
        });
      }
      if (
        !Array.isArray(d.deployedScenarios) ||
        !d.deployedScenarios.every((s) => isNonEmptyString(s))
      ) {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "decoy.deployedScenarios",
          message: "decoy.deployedScenarios must be an array of non-empty strings.",
        });
      }
      if (
        !Array.isArray(d.requiredScenarios) ||
        !d.requiredScenarios.every((s) => isNonEmptyString(s))
      ) {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "decoy.requiredScenarios",
          message: "decoy.requiredScenarios must be an array of non-empty strings.",
        });
      }
      if (typeof d.notificationChannelVerified !== "boolean") {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "decoy.notificationChannelVerified",
          message: "decoy.notificationChannelVerified must be a boolean.",
        });
      }
      if (typeof d.notificationDestinationReachable !== "boolean") {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "decoy.notificationDestinationReachable",
          message: "decoy.notificationDestinationReachable must be a boolean.",
        });
      }
      if (
        d.notificationChannelType !== undefined &&
        (typeof d.notificationChannelType !== "string" ||
          !VALID_NOTIFICATION_CHANNELS.has(d.notificationChannelType))
      ) {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "decoy.notificationChannelType",
          message: "decoy.notificationChannelType must be operational, self_test, or none.",
        });
      }
      if (d.selfTestExecuted !== undefined && typeof d.selfTestExecuted !== "boolean") {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "decoy.selfTestExecuted",
          message: "decoy.selfTestExecuted must be a boolean when present.",
        });
      }
      if (d.environment !== undefined && !isNonEmptyString(d.environment)) {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "decoy.environment",
          message: "decoy.environment must be a non-empty string when present.",
        });
      }
      if (d.notificationDestinationLabel !== undefined) {
        if (
          !isNonEmptyString(d.notificationDestinationLabel) ||
          HTTP_URL_RE.test(d.notificationDestinationLabel)
        ) {
          diagnostics.push({
            code: "MANIFEST_INVALID",
            severity: "error",
            field: "decoy.notificationDestinationLabel",
            message: "decoy.notificationDestinationLabel must be a non-URL symbolic label.",
          });
        }
      }
      if (typeof d.verifiedAt !== "string" || parseStrictIsoTimestamp(d.verifiedAt) === null) {
        diagnostics.push({
          code: "DECOY_TIMESTAMP_INVALID",
          severity: "error",
          field: "decoy.verifiedAt",
          message: "decoy.verifiedAt must be a valid RFC 3339 / ISO 8601 timestamp.",
        });
      }
    }
  }

  if (manifest.signature !== undefined) {
    const s = manifest.signature;
    if (!isPlainObject(s)) {
      diagnostics.push({
        code: "MANIFEST_INVALID",
        severity: "error",
        field: "signature",
        message: "signature must be a JSON object when present.",
      });
    } else {
      if (s.algorithm !== "hmac-sha256" || s.scope !== "local-shared-key") {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "signature",
          message: "signature must use algorithm hmac-sha256 and scope local-shared-key.",
        });
      }
      if (s.keyId !== undefined && !isNonEmptyString(s.keyId)) {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "signature.keyId",
          message: "signature.keyId must be a non-empty string when present.",
        });
      }
      if (typeof s.signedAt !== "string" || parseStrictIsoTimestamp(s.signedAt) === null) {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "signature.signedAt",
          message: "signature.signedAt must be a valid RFC 3339 / ISO 8601 timestamp.",
        });
      }
      if (typeof s.payloadDigest !== "string" || !SHA256_DIGEST_RE.test(s.payloadDigest)) {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "signature.payloadDigest",
          message: "signature.payloadDigest must be a valid sha256:<64-hex> digest.",
        });
      }
      if (typeof s.value !== "string" || !HEX_64_RE.test(s.value)) {
        diagnostics.push({
          code: "MANIFEST_INVALID",
          severity: "error",
          field: "signature.value",
          message: "signature.value must be a 64-character lowercase hex string.",
        });
      }
    }
  }

  return diagnostics;
}

function resolveAnchorTimestampForSummary(manifest) {
  let maxMs = null;
  const consider = (value) => {
    if (typeof value !== "string") return;
    const ms = parseStrictIsoTimestamp(value);
    if (ms !== null && (maxMs === null || ms > maxMs)) {
      maxMs = ms;
    }
  };
  if (isPlainObject(manifest)) {
    consider(manifest.generatedAt);
    consider(manifest.reportGeneratedAt);
    if (isPlainObject(manifest.decoy)) {
      consider(manifest.decoy.verifiedAt);
    }
    if (Array.isArray(manifest.coverage)) {
      for (const entry of manifest.coverage) {
        if (isPlainObject(entry)) {
          consider(entry.checkedAt);
        }
      }
    }
  }
  return maxMs !== null ? new Date(maxMs).toISOString() : "2000-01-01T00:00:00.000Z";
}

function validateManifestForSummary(manifest) {
  const safeRelease =
    isPlainObject(manifest) && isNonEmptyString(manifest.releaseVersion)
      ? manifest.releaseVersion.trim()
      : "placeholder";
  const safePolicyDigest =
    isPlainObject(manifest) &&
    typeof manifest.policyDigest === "string" &&
    SHA256_DIGEST_RE.test(manifest.policyDigest)
      ? manifest.policyDigest
      : undefined;

  const coreResult = verifyReleaseEvidence(manifest, {
    expectedReleaseVersion: safeRelease,
    expectedPolicyDigest: safePolicyDigest,
    maxAgeMs: Number.MAX_SAFE_INTEGER,
    now: resolveAnchorTimestampForSummary(manifest),
    requireDecoy: false,
  });

  if (!coreResult.checks.noSecretLeak) {
    return {
      ok: false,
      secretLeak: true,
      diagnostics: [
        {
          code: "MANIFEST_SECRET_LEAK",
          severity: "error",
          message: "Manifest contains an unredacted secret, credential, or webhook URL.",
        },
      ],
    };
  }

  const diagnostics = coreResult.diagnostics
    .filter((d) => SUMMARY_STRUCTURAL_ERROR_CODES.has(d.code))
    .map((d) => ({
      code: d.code,
      severity: d.severity,
      ...(d.field !== undefined ? { field: safeText(d.field) } : {}),
      message: safeText(d.message),
    }));

  if (isPlainObject(manifest)) {
    diagnostics.push(...validateOptionalBlocks(manifest));
  }

  if (diagnostics.length > 0) {
    return { ok: false, secretLeak: false, diagnostics };
  }

  return { ok: true, secretLeak: false, diagnostics: [] };
}

/**
 * Renders a redacted failure Markdown summary when a manifest fails secret-leak
 * or structural validation so no untrusted content is ever echoed.
 */
function renderRedactedFailureMarkdown(title, diagnostics) {
  const lines = [
    `## ${title}`,
    "",
    "- Verification verdict: **failed**",
    "- Details: manifest content was withheld because validation or secret-leak checks failed.",
    "",
    "### Diagnostics",
    "",
  ];
  for (const d of diagnostics) {
    lines.push(`- ${formatCode(d.code)} (${escapeMarkdownCell(d.severity)}): ${escapeMarkdownCell(d.message)}`);
  }
  lines.push(
    "",
    "_Local verification helper only. Shared-key HMAC (`local-shared-key`) does not replace Sigstore/Cosign or external CI attestation/publication._",
  );
  return `${lines.join("\n")}\n`;
}

/**
 * Renders a Markdown summary covering release metadata, timestamped 6-domain
 * coverage, optional Decoy parity, and optional verification diagnostics.
 */
export function renderReleaseEvidenceSummaryMarkdown(manifest, options = {}) {
  const verification = options.verification ?? null;
  const policyDigestPinned = options.policyDigestPinned;
  const title = "Luregate Release Evidence Summary";

  const signatureLabel = isPlainObject(manifest.signature)
    ? `${formatCode(manifest.signature.algorithm)} (${formatCode(manifest.signature.scope)}${
        isNonEmptyString(manifest.signature.keyId)
          ? `, keyId: ${formatCode(manifest.signature.keyId)}`
          : ""
      }, unverified)`
    : formatCode("unsigned");

  const lines = [
    `## ${title}`,
    "",
    `- Schema version: ${formatCode(manifest.schemaVersion)}`,
    `- Release: ${formatCode(manifest.releaseVersion)}`,
    `- Project: ${formatCode(manifest.projectName)}`,
  ];

  if (isNonEmptyString(manifest.commitSha)) {
    lines.push(`- Commit SHA: ${formatCode(manifest.commitSha)}`);
  }

  lines.push(
    `- Overall status: **${escapeMarkdownCell(manifest.overallStatus)}**`,
    `- Generated at: ${formatCode(manifest.generatedAt)}`,
    `- Report generated at: ${formatCode(manifest.reportGeneratedAt)}`,
    `- Policy digest: ${formatCode(manifest.policyDigest)}`,
    `- Report digest: ${formatCode(manifest.reportDigest)}`,
    `- Signature scope: ${signatureLabel}`,
  );

  if (verification) {
    lines.push(`- Verification verdict: **${escapeMarkdownCell(verification.verdict)}**`);
    lines.push(`- Evaluated at: ${formatCode(verification.evaluatedAt)}`);
    if (verification.ageMs !== null && verification.ageMs !== undefined) {
      lines.push(`- Age: ${formatCode(`${verification.ageMs} ms`)}`);
    }
    if (policyDigestPinned === true) {
      lines.push("- Policy digest binding: `pinned`");
    } else if (policyDigestPinned === false) {
      lines.push("- Policy digest binding: `unpinned (manifest self-reported)`");
    }
  }

  lines.push("", "### Coverage by Domain", "");
  lines.push("| Domain | Status | Checked at | Detail / Tools |");
  lines.push("| --- | --- | --- | --- |");

  const coverageByDomain = new Map();
  if (Array.isArray(manifest.coverage)) {
    for (const entry of manifest.coverage) {
      if (isPlainObject(entry) && typeof entry.domain === "string") {
        coverageByDomain.set(entry.domain, entry);
      }
    }
  }

  for (const domain of RELEASE_COVERAGE_DOMAINS) {
    const entry = coverageByDomain.get(domain);
    if (!entry) {
      lines.push(`| ${escapeMarkdownCell(domain)} | missing | - | Domain entry missing from manifest. |`);
      continue;
    }

    const status = escapeMarkdownCell(entry.status);
    const checkedAt =
      typeof entry.checkedAt === "string" ? escapeMarkdownCell(entry.checkedAt) : "not run";

    const detailParts = [];
    if (isNonEmptyString(entry.detail)) {
      detailParts.push(escapeMarkdownCell(entry.detail));
    }
    if (Array.isArray(entry.tools) && entry.tools.length > 0) {
      const escapedTools = entry.tools.map((t) => escapeMarkdownCell(t)).join(", ");
      detailParts.push(`Tools: ${escapedTools}`);
    }
    const detailCell = detailParts.length > 0 ? detailParts.join(" — ") : "-";

    lines.push(`| ${escapeMarkdownCell(domain)} | ${status} | ${checkedAt} | ${detailCell} |`);
  }

  if (isPlainObject(manifest.decoy)) {
    const d = manifest.decoy;
    const required = Array.isArray(d.requiredScenarios) ? d.requiredScenarios : [];
    const deployed = Array.isArray(d.deployedScenarios) ? d.deployedScenarios : [];
    const deployedSet = new Set(deployed);
    const missing = required.filter((s) => !deployedSet.has(s));
    const releaseMatches = d.deployedReleaseVersion === manifest.releaseVersion;
    const channelType = isNonEmptyString(d.notificationChannelType)
      ? d.notificationChannelType
      : "unspecified";

    lines.push("", "### Decoy Parity Summary", "");
    lines.push(`- Enabled: ${formatCode(String(Boolean(d.enabled)))}`);
    if (isNonEmptyString(d.environment)) {
      lines.push(`- Environment: ${formatCode(d.environment)}`);
    }
    lines.push(
      `- Deployed release: ${formatCode(d.deployedReleaseVersion)} (matches manifest: ${formatCode(
        releaseMatches ? "yes" : "no",
      )})`,
    );
    lines.push(
      `- Required scenarios (${required.length}): ${
        required.length > 0 ? required.map((s) => formatCode(s)).join(", ") : "none"
      }`,
    );
    lines.push(
      `- Deployed scenarios (${deployed.length}): ${
        deployed.length > 0 ? deployed.map((s) => formatCode(s)).join(", ") : "none"
      }`,
    );
    lines.push(
      `- Missing required scenarios: ${
        missing.length > 0 ? missing.map((s) => formatCode(s)).join(", ") : "none"
      }`,
    );
    lines.push(
      `- Notification destination reachable: ${formatCode(
        d.notificationDestinationReachable ? "yes" : "no",
      )}`,
    );
    lines.push(
      `- Notification receipt verified: ${formatCode(
        d.notificationChannelVerified ? "yes" : "no",
      )}`,
    );
    lines.push(`- Notification channel type: ${formatCode(channelType)}`);
    if (typeof d.selfTestExecuted === "boolean") {
      lines.push(`- Self-test executed: ${formatCode(d.selfTestExecuted ? "yes" : "no")}`);
    }
    if (isNonEmptyString(d.notificationDestinationLabel)) {
      lines.push(`- Destination label: ${formatCode(d.notificationDestinationLabel)}`);
    }
    lines.push(`- Verified at: ${formatCode(d.verifiedAt)}`);
  }

  if (verification && Array.isArray(verification.diagnostics) && verification.diagnostics.length > 0) {
    lines.push("", "### Verification Diagnostics", "");
    for (const d of verification.diagnostics) {
      lines.push(
        `- ${formatCode(d.code)} (${escapeMarkdownCell(d.severity)}): ${escapeMarkdownCell(d.message)}`,
      );
    }
  }

  lines.push(
    "",
    "_Local verification helper only. Shared-key HMAC (`local-shared-key`) does not replace Sigstore/Cosign or external CI attestation/publication._",
  );

  return `${lines.join("\n")}\n`;
}

function formatHelp() {
  return `Usage:
  node scripts/release-evidence-ci.mjs summary --manifest <path> [--out-md <path>] [--step-summary <path>]
  node scripts/release-evidence-ci.mjs verify --manifest <path> --expected-release <ver> [--required-scenario <id>...] [--require-decoy] [--max-age-seconds <n>] [--now <rfc3339>] [--expected-policy-digest <sha256:...>] [--expected-report-digest <sha256:...>] [--expected-commit <sha>] [--summary-out <path>] [--json]

Notes:
  - Strictly offline (zero network access).
  - Rejects symlinks, non-regular files, and manifests exceeding ${MAX_MANIFEST_BYTES} bytes.
  - Never echoes raw secrets, webhook URLs, or raw JSON parser errors.
  - When --expected-policy-digest is omitted in verify mode, policyDigest is marked unpinned (manifest self-reported).
  - Local verification helper only; does not replace Sigstore/Cosign or external CI attestation publication.

Exit codes:
  0  summary rendered cleanly | verify verdict is "verified"
  1  manifest validation/secret-leak failure | verify verdict is "failed" or "incomplete"
  2  CLI usage error, symlink/non-regular file, I/O error, or invalid JSON`;
}

function splitFlag(arg) {
  const eq = arg.indexOf("=");
  if (eq === -1) return { flag: arg, inlineValue: undefined };
  return { flag: arg.slice(0, eq), inlineValue: arg.slice(eq + 1) };
}

function readFlagValue(args, index, flag, inlineValue) {
  if (inlineValue !== undefined) {
    if (!isNonEmptyString(inlineValue)) {
      return { ok: false, error: `Missing value for ${flag}.` };
    }
    return { ok: true, value: inlineValue, nextIndex: index };
  }
  const next = args[index + 1];
  if (next === undefined || next.startsWith("--") || !isNonEmptyString(next)) {
    return { ok: false, error: `Missing value for ${flag}.` };
  }
  return { ok: true, value: next, nextIndex: index + 1 };
}

function parseMaxAgeSeconds(raw) {
  const trimmed = raw.trim();
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) {
    return {
      ok: false,
      error: "Invalid value for --max-age-seconds (expected a non-negative number).",
    };
  }
  const seconds = Number(trimmed);
  const ms = seconds * 1000;
  if (!Number.isFinite(seconds) || seconds < 0 || !Number.isFinite(ms)) {
    return {
      ok: false,
      error: "Invalid value for --max-age-seconds (expected a finite non-negative number).",
    };
  }
  return { ok: true, value: ms, seconds };
}

function parseArgs(args) {
  const sub = args[0];
  if (!sub || sub === "help" || sub === "--help" || sub === "-h") {
    return { ok: true, value: { subcommand: "help" } };
  }
  if (sub !== "summary" && sub !== "verify") {
    return {
      ok: false,
      error: `Unknown subcommand "${safeText(sub)}". Supported: summary, verify.`,
    };
  }

  const rest = args.slice(1);
  if (sub === "summary") {
    let manifestPath;
    let outMdPath;
    let stepSummaryPath;

    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (arg === "--help" || arg === "-h") {
        return { ok: true, value: { subcommand: "help" } };
      }
      const { flag, inlineValue } = splitFlag(arg);
      if (flag === "--manifest") {
        const read = readFlagValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        manifestPath = read.value;
        continue;
      }
      if (flag === "--out-md") {
        const read = readFlagValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        outMdPath = read.value;
        continue;
      }
      if (flag === "--step-summary") {
        const read = readFlagValue(rest, i, flag, inlineValue);
        if (!read.ok) return read;
        i = read.nextIndex;
        stepSummaryPath = read.value;
        continue;
      }
      return { ok: false, error: `Unknown argument for summary: ${safeText(flag)}` };
    }

    if (!manifestPath) {
      return { ok: false, error: 'Missing required option "--manifest <path>".' };
    }
    return {
      ok: true,
      value: { subcommand: "summary", manifestPath, outMdPath, stepSummaryPath },
    };
  }

  // verify
  let manifestPath;
  let expectedRelease;
  const requiredScenarios = [];
  let requireDecoy = false;
  let maxAgeMs = DEFAULT_MAX_AGE_SECONDS * 1000;
  let now;
  let expectedPolicyDigest;
  let expectedReportDigest;
  let expectedCommit;
  let summaryOutPath;
  let asJson = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (arg === "--help" || arg === "-h") {
      return { ok: true, value: { subcommand: "help" } };
    }
    const { flag, inlineValue } = splitFlag(arg);
    if (flag === "--json" && inlineValue === undefined) {
      asJson = true;
      continue;
    }
    if (flag === "--require-decoy" && inlineValue === undefined) {
      requireDecoy = true;
      continue;
    }
    if (flag === "--manifest") {
      const read = readFlagValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      manifestPath = read.value;
      continue;
    }
    if (flag === "--expected-release") {
      const read = readFlagValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      expectedRelease = read.value.trim();
      continue;
    }
    if (flag === "--required-scenario") {
      const read = readFlagValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      requiredScenarios.push(read.value.trim());
      continue;
    }
    if (flag === "--max-age-seconds") {
      const read = readFlagValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      const parsedAge = parseMaxAgeSeconds(read.value);
      if (!parsedAge.ok) return parsedAge;
      maxAgeMs = parsedAge.value;
      continue;
    }
    if (flag === "--now") {
      const read = readFlagValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      if (parseStrictIsoTimestamp(read.value) === null) {
        return {
          ok: false,
          error: "Invalid value for --now (expected a valid RFC 3339 / ISO 8601 timestamp).",
        };
      }
      now = read.value;
      continue;
    }
    if (flag === "--expected-policy-digest") {
      const read = readFlagValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      if (!SHA256_DIGEST_RE.test(read.value)) {
        return {
          ok: false,
          error: 'Invalid value for --expected-policy-digest (expected "sha256:<64-lowercase-hex>").',
        };
      }
      expectedPolicyDigest = read.value;
      continue;
    }
    if (flag === "--expected-report-digest") {
      const read = readFlagValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      if (!SHA256_DIGEST_RE.test(read.value)) {
        return {
          ok: false,
          error: 'Invalid value for --expected-report-digest (expected "sha256:<64-lowercase-hex>").',
        };
      }
      expectedReportDigest = read.value;
      continue;
    }
    if (flag === "--expected-commit") {
      const read = readFlagValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      if (!COMMIT_SHA_RE.test(read.value)) {
        return {
          ok: false,
          error: "Invalid value for --expected-commit (expected a 7-64 character hex SHA).",
        };
      }
      expectedCommit = read.value.toLowerCase();
      continue;
    }
    if (flag === "--summary-out") {
      const read = readFlagValue(rest, i, flag, inlineValue);
      if (!read.ok) return read;
      i = read.nextIndex;
      summaryOutPath = read.value;
      continue;
    }
    return { ok: false, error: `Unknown argument for verify: ${safeText(flag)}` };
  }

  if (!manifestPath) {
    return { ok: false, error: 'Missing required option "--manifest <path>".' };
  }
  if (!expectedRelease) {
    return { ok: false, error: 'Missing required option "--expected-release <ver>".' };
  }

  return {
    ok: true,
    value: {
      subcommand: "verify",
      manifestPath,
      expectedRelease,
      requiredScenarios,
      requireDecoy: requireDecoy || requiredScenarios.length > 0,
      maxAgeMs,
      now,
      expectedPolicyDigest,
      expectedReportDigest,
      expectedCommit,
      summaryOutPath,
      asJson,
    },
  };
}

function buildVerifyOutputPayload(result, policyDigestPinned) {
  const safeDiagnostics = result.diagnostics.map((d) => ({
    code: d.code,
    severity: d.severity,
    ...(d.field !== undefined ? { field: safeText(d.field) } : {}),
    message: safeText(d.message),
  }));

  return {
    schemaVersion: RELEASE_EVIDENCE_SCHEMA_VERSION,
    verdict: result.verdict,
    verified: result.verified,
    releaseVersion: result.checks.noSecretLeak && result.releaseVersion ? safeText(result.releaseVersion) : null,
    evaluatedAt: result.evaluatedAt,
    ageMs: result.ageMs,
    policyDigestPinned,
    checks: result.checks,
    diagnostics: safeDiagnostics,
  };
}

export function runReleaseEvidenceCiCli(args, deps = {}) {
  const cwd = deps.cwd ?? process.cwd();
  const writeStdout = deps.writeStdout ?? ((line) => process.stdout.write(`${line}\n`));
  const writeStderr = deps.writeStderr ?? ((line) => process.stderr.write(`${line}\n`));

  const parsed = parseArgs(args);
  if (!parsed.ok) {
    writeStderr(`release-evidence-ci: ${safeText(parsed.error)}`);
    return 2;
  }

  const cmd = parsed.value;
  if (cmd.subcommand === "help") {
    writeStdout(formatHelp());
    return 0;
  }

  const manifestAbs = resolve(cwd, cmd.manifestPath);
  const readRes = readJsonFileSafe(manifestAbs, "Manifest");
  if (!readRes.ok) {
    writeStderr(`release-evidence-ci: ${safeText(readRes.error)}`);
    return 2;
  }

  const manifest = readRes.value;

  if (cmd.subcommand === "summary") {
    const validation = validateManifestForSummary(manifest);
    if (!validation.ok) {
      for (const d of validation.diagnostics) {
        writeStderr(`release-evidence-ci: [${d.code}] ${safeText(d.message)}`);
      }
      return 1;
    }

    const markdown = renderReleaseEvidenceSummaryMarkdown(manifest);
    if (cmd.outMdPath) {
      const writeRes = writeTextFileSafe(resolve(cwd, cmd.outMdPath), markdown, {
        append: false,
        label: "Markdown summary",
      });
      if (!writeRes.ok) {
        writeStderr(`release-evidence-ci: ${safeText(writeRes.error)}`);
        return 2;
      }
    }
    if (cmd.stepSummaryPath) {
      const writeRes = writeTextFileSafe(resolve(cwd, cmd.stepSummaryPath), markdown, {
        append: true,
        label: "Step summary",
      });
      if (!writeRes.ok) {
        writeStderr(`release-evidence-ci: ${safeText(writeRes.error)}`);
        return 2;
      }
    }
    if (!cmd.outMdPath) {
      writeStdout(markdown.trimEnd());
    }
    return 0;
  }

  // verify
  const policyDigestPinned = cmd.expectedPolicyDigest !== undefined;
  const manifestSelfPolicyDigest =
    isPlainObject(manifest) &&
    typeof manifest.policyDigest === "string" &&
    SHA256_DIGEST_RE.test(manifest.policyDigest)
      ? manifest.policyDigest
      : undefined;

  const result = verifyReleaseEvidence(manifest, {
    expectedReleaseVersion: cmd.expectedRelease,
    expectedCommitSha: cmd.expectedCommit,
    expectedPolicyDigest: policyDigestPinned ? cmd.expectedPolicyDigest : manifestSelfPolicyDigest,
    expectedReportDigest: cmd.expectedReportDigest,
    maxAgeMs: cmd.maxAgeMs,
    now: cmd.now ?? new Date().toISOString(),
    requireDecoy: cmd.requireDecoy,
    requiredDecoyScenarios: cmd.requiredScenarios,
  });

  const payload = buildVerifyOutputPayload(result, policyDigestPinned);

  if (cmd.summaryOutPath) {
    const summaryMarkdown =
      result.checks.noSecretLeak && result.checks.schemaValid
        ? renderReleaseEvidenceSummaryMarkdown(manifest, {
            verification: payload,
            policyDigestPinned,
          })
        : renderRedactedFailureMarkdown("Luregate Release Evidence Summary", payload.diagnostics);
    const writeRes = writeTextFileSafe(resolve(cwd, cmd.summaryOutPath), summaryMarkdown, {
      append: false,
      label: "Verification summary",
    });
    if (!writeRes.ok) {
      writeStderr(`release-evidence-ci: ${safeText(writeRes.error)}`);
      return 2;
    }
  }

  if (cmd.asJson) {
    writeStdout(JSON.stringify(payload, null, 2));
  } else {
    const label = payload.verified ? "VERIFIED" : payload.verdict.toUpperCase();
    const lines = [
      `[${label}] Release evidence verification${payload.releaseVersion ? ` · v${payload.releaseVersion}` : ""}`,
      `  Verdict       : ${payload.verdict}`,
      `  Evaluated at  : ${payload.evaluatedAt}`,
      `  Policy digest : ${policyDigestPinned ? "pinned" : "unpinned (manifest self-reported)"}`,
    ];
    if (payload.ageMs !== null) {
      lines.push(`  Age           : ${payload.ageMs} ms`);
    }
    if (payload.diagnostics.length > 0) {
      lines.push("  Diagnostics:");
      for (const d of payload.diagnostics) {
        lines.push(`    - [${d.code}] ${d.message}`);
      }
    }
    writeStdout(lines.join("\n"));
  }

  return payload.verified ? 0 : 1;
}

const isMainModule =
  typeof process.argv[1] === "string" &&
  fileURLToPath(import.meta.url) === resolve(process.argv[1]);

if (isMainModule) {
  process.exitCode = runReleaseEvidenceCiCli(process.argv.slice(2));
}
