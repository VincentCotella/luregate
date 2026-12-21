#!/usr/bin/env node
// Offline, zero-network verifier for Luregate CI export parity (SARIF 2.1.0,
// GitLab SAST v15.1.4, optional Markdown & JSON report) and DefectDojo-style
// reimport deduplication stability.
//
// Exit codes:
//   0  All validations and parity checks passed
//   1  Schema, parity, secret redaction, or stability check failed
//   2  Usage, I/O, symlink, or JSON parse error
//
// Never echoes raw file contents or matched secret values.

import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
} from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  compareDefectDojoReimport,
  computeFindingFingerprint,
  extractIngestionFingerprints,
  FINGERPRINT_ALGORITHM,
  validateGitHubSarifDocument,
  validateGitLabSecurityReport,
} from "../packages/core/dist/ci-ingestion.js";

const EXIT_OK = 0;
const EXIT_VERIFY_FAIL = 1;
const EXIT_USAGE_ERROR = 2;
const MAX_FILE_BYTES = 16 * 1024 * 1024;
const VALID_OVERALL_STATUSES = new Set(["pass", "fail", "incomplete"]);

const RAW_SECRET_PATTERNS = Object.freeze([
  { id: "pem-private-key", regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { id: "supabase-secret", regex: /\bsb_secret_[A-Za-z0-9_-]{8,}\b/ },
  { id: "stripe-secret", regex: /\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b/ },
  { id: "openai-anthropic-key", regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b/ },
  { id: "aws-access-key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "github-pat", regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/ },
  { id: "github-fine-grained-pat", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { id: "gitlab-pat", regex: /\bglpat-[A-Za-z0-9_-]{16,}\b/ },
  { id: "jwt-token", regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },
  {
    id: "db-uri-password",
    regex: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^:\s"']+:(?!\[REDACTED\])[^@\s"'${}]{6,}@[^\s"';]+/i,
  },
  {
    id: "auth-bearer-token",
    regex: /\bBearer\s+(?!\[REDACTED\])(?=[A-Za-z0-9._~+/=-]*[0-9_./+=-])[A-Za-z0-9._~+/=-]{12,}\b/,
  },
  {
    id: "auth-basic-token",
    regex: /\bBasic\s+(?!\[REDACTED\])[A-Za-z0-9+/]{16,}={0,2}\b/,
  },
]);

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function addIssue(list, code, target, message) {
  list.push({ code, target, message });
}

function formatUsage() {
  return [
    "Usage:",
    "  node scripts/verify-ci-exports.mjs --sarif <path> --gitlab <path> [options]",
    "",
    "Options:",
    "  --sarif <path>            Current SARIF 2.1.0 export (required)",
    "  --gitlab <path>           Current GitLab SAST v15.1.4 export (required)",
    "  --previous-sarif <path>   Baseline SARIF 2.1.0 export for reimport comparison",
    "  --previous-gitlab <path>  Baseline GitLab SAST export for reimport comparison",
    "  --markdown <path>         Optional Markdown export to check for secret redaction",
    "  --report-json <path>      Optional JSON report export for fingerprint & redaction parity",
    "  --expect-stable           Fail (exit 1) if baseline and current fingerprints differ",
    "  --json                    Emit structured JSON verification output",
    "  --help, -h                Show this help text",
    "",
    "Exit codes:",
    "  0  Pass (all schema, parity, redaction, and stability checks passed)",
    "  1  Verification failure (schema, parity, secret leak, or unexpected drift)",
    "  2  Usage, I/O, symlink, or JSON parse error",
  ].join("\n");
}

function splitFlagAndInlineValue(arg) {
  const eqIdx = arg.indexOf("=");
  if (eqIdx === -1) return { flag: arg, inlineValue: undefined };
  return { flag: arg.slice(0, eqIdx), inlineValue: arg.slice(eqIdx + 1) };
}

function parseCliArgs(argv) {
  const valueFlags = new Map([
    ["--sarif", "sarifPath"],
    ["--gitlab", "gitlabPath"],
    ["--previous-sarif", "previousSarifPath"],
    ["--previous-gitlab", "previousGitlabPath"],
    ["--markdown", "markdownPath"],
    ["--report-json", "reportJsonPath"],
  ]);

  const opts = {
    sarifPath: undefined,
    gitlabPath: undefined,
    previousSarifPath: undefined,
    previousGitlabPath: undefined,
    markdownPath: undefined,
    reportJsonPath: undefined,
    expectStable: false,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const raw = argv[i];
    if (!raw) continue;

    if (raw === "--help" || raw === "-h") {
      opts.help = true;
      continue;
    }
    if (raw === "--json") {
      opts.json = true;
      continue;
    }
    if (raw === "--expect-stable") {
      opts.expectStable = true;
      continue;
    }

    const { flag, inlineValue } = splitFlagAndInlineValue(raw);
    const key = valueFlags.get(flag);
    if (!key) {
      if (raw.startsWith("-")) {
        return { ok: false, error: `Unknown option: ${flag}` };
      }
      return { ok: false, error: "Unexpected positional argument." };
    }

    if (opts[key] !== undefined) {
      return { ok: false, error: `Duplicate option: ${flag}` };
    }

    let value;
    if (inlineValue !== undefined) {
      value = inlineValue;
    } else {
      const next = argv[i + 1];
      if (!next || next.startsWith("-")) {
        return { ok: false, error: `Missing path value for ${flag}.` };
      }
      value = next;
      i += 1;
    }

    if (value.trim() === "") {
      return { ok: false, error: `Empty path value for ${flag}.` };
    }
    opts[key] = value;
  }

  if (opts.help) {
    return { ok: true, value: opts };
  }
  if (!opts.sarifPath) {
    return { ok: false, error: "Missing required option: --sarif <path>." };
  }
  if (!opts.gitlabPath) {
    return { ok: false, error: "Missing required option: --gitlab <path>." };
  }

  return { ok: true, value: opts };
}

class InputError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "InputError";
    this.code = code;
  }
}

/**
 * Reads a regular UTF-8 file while refusing symlinks (lstat + O_NOFOLLOW) and
 * enforcing a bounded file size. Never echoes raw file content in error messages.
 */
function readRegularFileNoFollow(filePath, label) {
  const absPath = resolve(filePath);
  let lst;
  try {
    lst = lstatSync(absPath);
  } catch (err) {
    const code = err && typeof err === "object" && "code" in err ? String(err.code) : "IO_ERROR";
    throw new InputError("FILE_STAT_ERROR", `Cannot access ${label} (${code}).`);
  }

  if (lst.isSymbolicLink()) {
    throw new InputError("SYMLINK_REJECTED", `Refusing to read symlink for ${label}.`);
  }
  if (!lst.isFile()) {
    throw new InputError("NOT_REGULAR_FILE", `Expected a regular file for ${label}.`);
  }

  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd;
  try {
    fd = openSync(absPath, flags);
  } catch (err) {
    const code = err && typeof err === "object" && "code" in err ? String(err.code) : "IO_ERROR";
    if (code === "ELOOP") {
      throw new InputError("SYMLINK_REJECTED", `Refusing to read symlink for ${label}.`);
    }
    throw new InputError("FILE_OPEN_ERROR", `Cannot open ${label} (${code}).`);
  }

  try {
    const fst = fstatSync(fd);
    if (!fst.isFile()) {
      throw new InputError("NOT_REGULAR_FILE", `Expected a regular file for ${label}.`);
    }
    if (fst.size > MAX_FILE_BYTES) {
      throw new InputError("FILE_TOO_LARGE", `${label} exceeds maximum size of ${MAX_FILE_BYTES} bytes.`);
    }
    return readFileSync(fd, "utf8");
  } catch (err) {
    if (err instanceof InputError) throw err;
    throw new InputError("FILE_READ_ERROR", `Cannot read ${label}.`);
  } finally {
    closeSync(fd);
  }
}

function parseJsonStrict(rawText, label) {
  try {
    return JSON.parse(rawText);
  } catch {
    // Deliberately omit V8's snippet from SyntaxError so no secret text is echoed.
    throw new InputError("INVALID_JSON", `${label} is not valid JSON.`);
  }
}

/**
 * Returns matched secret pattern IDs only (never matched secret values).
 */
export function scanRawSecretPatterns(text) {
  const hits = [];
  for (const pattern of RAW_SECRET_PATTERNS) {
    if (pattern.regex.test(text)) {
      hits.push(pattern.id);
    }
  }
  return hits;
}

function filterSarifResultsByStatus(sarifDoc, excludeStatus) {
  if (!isPlainObject(sarifDoc) || !Array.isArray(sarifDoc.runs)) {
    return sarifDoc;
  }
  return {
    ...sarifDoc,
    runs: sarifDoc.runs.map((run) => {
      if (!isPlainObject(run) || !Array.isArray(run.results)) return run;
      return {
        ...run,
        results: run.results.filter(
          (res) => !(isPlainObject(res) && isPlainObject(res.properties) && res.properties.status === excludeStatus),
        ),
      };
    }),
  };
}

function getSarifExecutionSuccessful(sarifDoc) {
  if (!isPlainObject(sarifDoc) || !Array.isArray(sarifDoc.runs)) return undefined;
  const run = sarifDoc.runs[0];
  if (!isPlainObject(run) || !Array.isArray(run.invocations)) return undefined;
  const inv = run.invocations[0];
  return isPlainObject(inv) && typeof inv.executionSuccessful === "boolean"
    ? inv.executionSuccessful
    : undefined;
}

function sortedMultiset(values) {
  return [...values].sort();
}

function arraysEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function toReimportSummary(comparison) {
  return {
    stable: comparison.stable,
    baselineCount: comparison.baselineCount,
    candidateCount: comparison.candidateCount,
    deduplicated: comparison.matchedFingerprints,
    opened: comparison.onlyInCandidate,
    closed: comparison.onlyInBaseline,
  };
}

function validateGitLabFingerprintFields(gitlabDoc, target, errors) {
  if (!isPlainObject(gitlabDoc) || !Array.isArray(gitlabDoc.vulnerabilities)) return;
  const seenCount = new Map();

  for (const [idx, vuln] of gitlabDoc.vulnerabilities.entries()) {
    const vPath = `$.vulnerabilities[${idx}]`;
    if (!isPlainObject(vuln)) continue;

    const cve = vuln.cve;
    if (typeof cve === "string") {
      const nextCount = (seenCount.get(cve) ?? 0) + 1;
      seenCount.set(cve, nextCount);
      const expectedId = nextCount === 1 ? cve : `${cve}:${nextCount}`;
      if (vuln.id !== expectedId) {
        addIssue(
          errors,
          "GITLAB_ID_MISMATCH",
          `${target}:${vPath}.id`,
          `Expected vulnerability id to match stable fingerprint pattern for index ${idx}.`,
        );
      }
    }

    const identifiers = Array.isArray(vuln.identifiers) ? vuln.identifiers : [];
    const fpIdent = identifiers.find(
      (ident) => isPlainObject(ident) && ident.type === "luregate_fingerprint",
    );
    if (!fpIdent) {
      addIssue(
        errors,
        "GITLAB_FINGERPRINT_IDENTIFIER_MISSING",
        `${target}:${vPath}.identifiers`,
        `Missing "luregate_fingerprint" identifier entry.`,
      );
    } else if (fpIdent.name !== FINGERPRINT_ALGORITHM || fpIdent.value !== cve) {
      addIssue(
        errors,
        "GITLAB_FINGERPRINT_IDENTIFIER_MISMATCH",
        `${target}:${vPath}.identifiers`,
        `Identifier "luregate_fingerprint" does not match algorithm "${FINGERPRINT_ALGORITHM}" and vulnerability cve digest.`,
      );
    }

    const algoField = isPlainObject(vuln.details) ? vuln.details.fingerprint_algorithm : undefined;
    if (!isPlainObject(algoField) || algoField.value !== FINGERPRINT_ALGORITHM) {
      addIssue(
        errors,
        "GITLAB_FINGERPRINT_ALGORITHM_MISMATCH",
        `${target}:${vPath}.details.fingerprint_algorithm`,
        `Expected details.fingerprint_algorithm.value to be "${FINGERPRINT_ALGORITHM}".`,
      );
    }
  }
}

function verifySarifGitLabParity(sarifDoc, gitlabDoc, label, errors) {
  const sarifFailOnly = filterSarifResultsByStatus(sarifDoc, "incomplete");
  let comparison;
  try {
    comparison = compareDefectDojoReimport(sarifFailOnly, gitlabDoc);
  } catch (err) {
    addIssue(
      errors,
      "PARITY_EXTRACT_ERROR",
      label,
      err instanceof Error ? err.message : "Failed to extract fingerprints for parity check.",
    );
    return undefined;
  }

  if (!comparison.stable) {
    addIssue(
      errors,
      "CROSS_FORMAT_FINGERPRINT_MISMATCH",
      label,
      `SARIF fail fingerprints (${comparison.baselineCount}) do not match GitLab SAST fingerprints (${comparison.candidateCount}).`,
    );
  }

  const executionSuccessful = getSarifExecutionSuccessful(sarifDoc);
  const gitlabScanStatus = isPlainObject(gitlabDoc?.scan) ? gitlabDoc.scan.status : undefined;
  if (executionSuccessful === false && gitlabScanStatus !== "failure") {
    addIssue(
      errors,
      "INCOMPLETE_STATUS_PARITY_MISMATCH",
      label,
      'SARIF executionSuccessful is false, but GitLab scan.status is not "failure".',
    );
  }

  return comparison;
}

function verifyReportJsonParity(reportDoc, sarifDoc, gitlabDoc, errors) {
  if (!isPlainObject(reportDoc)) {
    addIssue(errors, "REPORT_JSON_INVALID", "report-json", "JSON report must be a JSON object.");
    return;
  }
  if (!VALID_OVERALL_STATUSES.has(reportDoc.overallStatus)) {
    addIssue(
      errors,
      "REPORT_JSON_INVALID",
      "report-json:$.overallStatus",
      'Expected overallStatus to be "pass", "fail", or "incomplete".',
    );
  }
  if (!Array.isArray(reportDoc.findings)) {
    addIssue(errors, "REPORT_JSON_INVALID", "report-json:$.findings", "findings must be an array.");
    return;
  }

  const expectedFailFps = [];
  const expectedIncompleteFps = [];
  for (const [idx, finding] of reportDoc.findings.entries()) {
    if (!isPlainObject(finding) || typeof finding.ruleId !== "string" || typeof finding.category !== "string") {
      addIssue(errors, "REPORT_JSON_INVALID", `report-json:$.findings[${idx}]`, "Malformed finding entry.");
      return;
    }
    if (finding.status === "fail") {
      expectedFailFps.push(computeFindingFingerprint(finding));
    } else if (finding.status === "incomplete") {
      expectedIncompleteFps.push(computeFindingFingerprint(finding));
    }
  }

  const sortedExpectedFail = sortedMultiset(expectedFailFps);
  const sortedExpectedAction = sortedMultiset([...expectedFailFps, ...expectedIncompleteFps]);

  try {
    const sarifFailFps = sortedMultiset(
      extractIngestionFingerprints(filterSarifResultsByStatus(sarifDoc, "incomplete")),
    );
    const sarifActionFps = sortedMultiset(extractIngestionFingerprints(sarifDoc));
    const gitlabFps = sortedMultiset(extractIngestionFingerprints(gitlabDoc));

    if (!arraysEqual(sortedExpectedFail, sarifFailFps)) {
      addIssue(
        errors,
        "REPORT_SARIF_FINGERPRINT_MISMATCH",
        "report-json:sarif",
        "SARIF fail fingerprints do not match recomputed luregate/v1 digests from JSON report.",
      );
    }
    if (!arraysEqual(sortedExpectedAction, sarifActionFps)) {
      addIssue(
        errors,
        "REPORT_SARIF_ACTION_MISMATCH",
        "report-json:sarif",
        "SARIF action (fail+incomplete) fingerprints do not match recomputed luregate/v1 digests from JSON report.",
      );
    }
    if (!arraysEqual(sortedExpectedFail, gitlabFps)) {
      addIssue(
        errors,
        "REPORT_GITLAB_FINGERPRINT_MISMATCH",
        "report-json:gitlab",
        "GitLab SAST fingerprints do not match recomputed luregate/v1 digests from JSON report.",
      );
    }
  } catch (err) {
    addIssue(
      errors,
      "REPORT_PARITY_ERROR",
      "report-json",
      err instanceof Error ? err.message : "Failed to compare report-json fingerprints.",
    );
  }

  const isIncomplete =
    reportDoc.overallStatus === "incomplete" || expectedIncompleteFps.length > 0;
  if (isIncomplete) {
    if (getSarifExecutionSuccessful(sarifDoc) !== false) {
      addIssue(
        errors,
        "REPORT_SARIF_STATUS_MISMATCH",
        "report-json:sarif",
        "JSON report is incomplete, but SARIF executionSuccessful is not false.",
      );
    }
    if (!isPlainObject(gitlabDoc?.scan) || gitlabDoc.scan.status !== "failure") {
      addIssue(
        errors,
        "REPORT_GITLAB_STATUS_MISMATCH",
        "report-json:gitlab",
        'JSON report is incomplete, but GitLab scan.status is not "failure".',
      );
    }
  }
}

/**
 * Verifies CI exports from disk and returns `{ exitCode, result }`.
 */
export function verifyCiExports(options) {
  const errors = [];
  const artifacts = {};

  const readTargets = [
    ["sarif", options.sarifPath, true],
    ["gitlab", options.gitlabPath, true],
    ["previous-sarif", options.previousSarifPath, true],
    ["previous-gitlab", options.previousGitlabPath, true],
    ["markdown", options.markdownPath, false],
    ["report-json", options.reportJsonPath, true],
  ];

  // Phase 1: safe file read + JSON syntax validation (exit 2 on I/O, symlink, or parse errors).
  for (const [label, path, isJson] of readTargets) {
    if (!path) continue;
    const raw = readRegularFileNoFollow(path, label);
    const parsed = isJson ? parseJsonStrict(raw, label) : undefined;
    artifacts[label] = { raw, parsed };
  }

  // Phase 2: secret redaction scan on every provided artifact (never echoes secret values).
  for (const [label, entry] of Object.entries(artifacts)) {
    const hits = scanRawSecretPatterns(entry.raw);
    for (const patternId of hits) {
      addIssue(
        errors,
        "RAW_SECRET_DETECTED",
        label,
        `Detected unredacted secret pattern "${patternId}" in ${label} output.`,
      );
    }
  }

  // Phase 3: structural validation via @luregate/core ci-ingestion validators.
  const sarifValidation = validateGitHubSarifDocument(artifacts.sarif.parsed);
  if (!sarifValidation.valid) {
    for (const err of sarifValidation.errors) {
      addIssue(errors, "SARIF_INVALID", `sarif:${err.path}`, err.message);
    }
  }

  const gitlabValidation = validateGitLabSecurityReport(artifacts.gitlab.parsed);
  if (!gitlabValidation.valid) {
    for (const err of gitlabValidation.errors) {
      addIssue(errors, "GITLAB_INVALID", `gitlab:${err.path}`, err.message);
    }
  } else {
    validateGitLabFingerprintFields(artifacts.gitlab.parsed, "gitlab", errors);
  }

  let prevSarifValid = false;
  if (artifacts["previous-sarif"]) {
    const prevSarifValidation = validateGitHubSarifDocument(artifacts["previous-sarif"].parsed);
    prevSarifValid = prevSarifValidation.valid;
    if (!prevSarifValidation.valid) {
      for (const err of prevSarifValidation.errors) {
        addIssue(errors, "PREVIOUS_SARIF_INVALID", `previous-sarif:${err.path}`, err.message);
      }
    }
  }

  let prevGitlabValid = false;
  if (artifacts["previous-gitlab"]) {
    const prevGitlabValidation = validateGitLabSecurityReport(artifacts["previous-gitlab"].parsed);
    prevGitlabValid = prevGitlabValidation.valid;
    if (!prevGitlabValidation.valid) {
      for (const err of prevGitlabValidation.errors) {
        addIssue(errors, "PREVIOUS_GITLAB_INVALID", `previous-gitlab:${err.path}`, err.message);
      }
    } else {
      validateGitLabFingerprintFields(artifacts["previous-gitlab"].parsed, "previous-gitlab", errors);
    }
  }

  if (artifacts.markdown && artifacts.markdown.raw.trim() === "") {
    addIssue(errors, "MARKDOWN_EMPTY", "markdown", "Markdown export must not be empty.");
  }

  // Phase 4: cross-format parity (current set, optional baseline set, optional report-json).
  let currentParity = null;
  if (sarifValidation.valid && gitlabValidation.valid) {
    const cmp = verifySarifGitLabParity(
      artifacts.sarif.parsed,
      artifacts.gitlab.parsed,
      "current",
      errors,
    );
    if (cmp) {
      currentParity = {
        matched: cmp.stable,
        sarifFailCount: cmp.baselineCount,
        gitlabVulnerabilityCount: cmp.candidateCount,
        fingerprints: cmp.matchedFingerprints,
      };
    }

    if (artifacts["report-json"]) {
      verifyReportJsonParity(
        artifacts["report-json"].parsed,
        artifacts.sarif.parsed,
        artifacts.gitlab.parsed,
        errors,
      );
    }
  }

  let previousParity = null;
  if (prevSarifValid && prevGitlabValid) {
    const cmp = verifySarifGitLabParity(
      artifacts["previous-sarif"].parsed,
      artifacts["previous-gitlab"].parsed,
      "previous",
      errors,
    );
    if (cmp) {
      previousParity = {
        matched: cmp.stable,
        sarifFailCount: cmp.baselineCount,
        gitlabVulnerabilityCount: cmp.candidateCount,
        fingerprints: cmp.matchedFingerprints,
      };
    }
  }

  // Phase 5: DefectDojo-style reimport simulation (baseline vs current).
  const reimport = {};
  if (prevSarifValid && sarifValidation.valid) {
    try {
      const fullComparison = compareDefectDojoReimport(
        artifacts["previous-sarif"].parsed,
        artifacts.sarif.parsed,
      );
      const failOnlyComparison = compareDefectDojoReimport(
        filterSarifResultsByStatus(artifacts["previous-sarif"].parsed, "incomplete"),
        filterSarifResultsByStatus(artifacts.sarif.parsed, "incomplete"),
      );
      reimport.sarif = toReimportSummary(failOnlyComparison);
      reimport.sarifAllResults = toReimportSummary(fullComparison);
      if (options.expectStable && !failOnlyComparison.stable) {
        addIssue(
          errors,
          "FINGERPRINT_DRIFT",
          "reimport:sarif",
          `Expected stable SARIF fingerprints across runs (${failOnlyComparison.onlyInCandidate.length} opened, ${failOnlyComparison.onlyInBaseline.length} closed).`,
        );
      }
    } catch (err) {
      addIssue(
        errors,
        "REIMPORT_ERROR",
        "reimport:sarif",
        err instanceof Error ? err.message : "Failed to compare SARIF reimport.",
      );
    }
  }

  if (prevGitlabValid && gitlabValidation.valid) {
    try {
      const glComparison = compareDefectDojoReimport(
        artifacts["previous-gitlab"].parsed,
        artifacts.gitlab.parsed,
      );
      reimport.gitlab = toReimportSummary(glComparison);
      if (options.expectStable && !glComparison.stable) {
        addIssue(
          errors,
          "FINGERPRINT_DRIFT",
          "reimport:gitlab",
          `Expected stable GitLab SAST fingerprints across runs (${glComparison.onlyInCandidate.length} opened, ${glComparison.onlyInBaseline.length} closed).`,
        );
      }
    } catch (err) {
      addIssue(
        errors,
        "REIMPORT_ERROR",
        "reimport:gitlab",
        err instanceof Error ? err.message : "Failed to compare GitLab reimport.",
      );
    }
  }

  if (reimport.sarif && reimport.gitlab) {
    const transitionsMatch =
      arraysEqual(reimport.sarif.deduplicated, reimport.gitlab.deduplicated) &&
      arraysEqual(reimport.sarif.opened, reimport.gitlab.opened) &&
      arraysEqual(reimport.sarif.closed, reimport.gitlab.closed);
    if (!transitionsMatch) {
      addIssue(
        errors,
        "REIMPORT_PARITY_MISMATCH",
        "reimport",
        "DefectDojo reimport transitions (deduplicated/opened/closed) differ between SARIF and GitLab SAST.",
      );
    }
  }

  const ok = errors.length === 0;
  return {
    exitCode: ok ? EXIT_OK : EXIT_VERIFY_FAIL,
    result: {
      ok,
      fingerprintAlgorithm: FINGERPRINT_ALGORITHM,
      checkedArtifacts: Object.keys(artifacts),
      parity: {
        current: currentParity,
        ...(previousParity ? { previous: previousParity } : {}),
      },
      ...(Object.keys(reimport).length > 0 ? { reimport } : {}),
      errors,
    },
  };
}

function formatTextReport(result) {
  const lines = [];
  if (result.ok) {
    lines.push(
      `PASS: CI exports verified offline (${result.fingerprintAlgorithm}; artifacts: ${result.checkedArtifacts.join(", ")}).`,
    );
    if (result.parity.current) {
      lines.push(
        `  Current parity: ${result.parity.current.sarifFailCount} SARIF fail finding(s) == ${result.parity.current.gitlabVulnerabilityCount} GitLab vulnerability(ies).`,
      );
    }
    if (result.reimport?.sarif) {
      const s = result.reimport.sarif;
      lines.push(
        `  Reimport (SARIF): ${s.deduplicated.length} deduplicated, ${s.opened.length} opened, ${s.closed.length} closed.`,
      );
    }
    if (result.reimport?.gitlab) {
      const g = result.reimport.gitlab;
      lines.push(
        `  Reimport (GitLab): ${g.deduplicated.length} deduplicated, ${g.opened.length} opened, ${g.closed.length} closed.`,
      );
    }
    return lines.join("\n");
  }

  lines.push(`FAIL: ${result.errors.length} CI export verification error(s):`);
  for (const err of result.errors) {
    lines.push(`  - [${err.code}] (${err.target}) ${err.message}`);
  }
  return lines.join("\n");
}

function main() {
  const parsed = parseCliArgs(process.argv.slice(2));
  if (!parsed.ok) {
    if (process.argv.includes("--json")) {
      console.log(
        JSON.stringify(
          {
            ok: false,
            error: { code: "CLI_USAGE_ERROR", message: parsed.error },
          },
          null,
          2,
        ),
      );
    } else {
      console.error(`Error: ${parsed.error}`);
      console.error("Run with --help for usage.");
    }
    process.exitCode = EXIT_USAGE_ERROR;
    return;
  }

  if (parsed.value.help) {
    console.log(formatUsage());
    process.exitCode = EXIT_OK;
    return;
  }

  try {
    const { exitCode, result } = verifyCiExports(parsed.value);
    if (parsed.value.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      const out = formatTextReport(result);
      if (exitCode === EXIT_OK) console.log(out);
      else console.error(out);
    }
    process.exitCode = exitCode;
  } catch (err) {
    const code = err instanceof InputError ? err.code : "UNEXPECTED_ERROR";
    const message = err instanceof InputError ? err.message : "Failed to verify CI exports.";
    if (parsed.value.json) {
      console.log(
        JSON.stringify(
          {
            ok: false,
            error: { code, message },
          },
          null,
          2,
        ),
      );
    } else {
      console.error(`Error [${code}]: ${message}`);
    }
    process.exitCode = EXIT_USAGE_ERROR;
  }
}

const isEntrypoint =
  process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1]);

if (isEntrypoint) {
  main();
}
