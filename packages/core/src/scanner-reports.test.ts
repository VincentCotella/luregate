import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import {
  parseGitleaksJson as indexParseGitleaksJson,
  parseNucleiJsonl as indexParseNucleiJsonl,
  parseOpengrepJson as indexParseOpengrepJson,
  parseTrivyJson as indexParseTrivyJson,
  redactValue,
  type ExternalScannerTool,
  type SeverityThreshold,
} from "./index.js";
import {
  meetsSeverityThreshold,
  normalizeScannerSeverity,
  parseBetterleaksJson,
  parseGitleaksJson,
  parseNucleiJsonl,
  parseOpengrepJson,
  parseScannerReport,
  parseScannerReportSafe,
  parseSemgrepJson,
  parseTrivyJson,
  redactScannerSecret,
  SCANNER_REPORT_SPECS,
  ScannerInvalidReportError,
} from "./checks/scanner-reports.js";
import * as scannersModule from "./checks/scanners.js";

const PACKAGE_ROOT = resolve(import.meta.dirname, "..");
const FIXTURES_DIR = resolve(PACKAGE_ROOT, "test-fixtures/scanners");

function readFixture(relPath: string): string {
  return readFileSync(resolve(FIXTURES_DIR, relPath), "utf8");
}

test("pure scanner report parser module has zero filesystem, env, subprocess, or network access", () => {
  const checkedFiles = [
    resolve(PACKAGE_ROOT, "src/checks/scanner-reports.ts"),
    resolve(PACKAGE_ROOT, "dist/checks/scanner-reports.js"),
    resolve(PACKAGE_ROOT, "src/config-redact.ts"),
    resolve(PACKAGE_ROOT, "dist/config-redact.js"),
  ];

  const forbiddenPatterns: Array<{ label: string; regex: RegExp }> = [
    { label: "node:fs", regex: /\bnode:fs\b|["']fs["']/ },
    { label: "node:child_process", regex: /\bnode:child_process\b|["']child_process["']/ },
    { label: "node:os", regex: /\bnode:os\b|["']os["']/ },
    { label: "node:path", regex: /\bnode:path\b|["']path["']/ },
    { label: "node:http/https/net/dns", regex: /\bnode:(?:http|https|net|dns|tls)\b/ },
    { label: "process.env", regex: /\bprocess\.env\b/ },
    { label: "fetch call", regex: /\bfetch\s*\(/ },
    { label: "spawn call", regex: /\bspawn(?:Sync)?\s*\(/ },
    { label: "secrets.ts import", regex: /["']\.\/secrets\.js["']/ },
  ];

  for (const filePath of checkedFiles) {
    const content = readFileSync(filePath, "utf8");
    for (const { label, regex } of forbiddenPatterns) {
      assert.equal(
        regex.test(content),
        false,
        `Pure parser module ${filePath} must not reference ${label}`,
      );
    }
  }
});

test("scanners.ts and index.ts preserve backwards-compatible parser exports and redaction parity", () => {
  assert.equal(scannersModule.parseGitleaksJson, parseGitleaksJson);
  assert.equal(scannersModule.parseBetterleaksJson, parseBetterleaksJson);
  assert.equal(scannersModule.parseTrivyJson, parseTrivyJson);
  assert.equal(scannersModule.parseOpengrepJson, parseOpengrepJson);
  assert.equal(scannersModule.parseSemgrepJson, parseSemgrepJson);
  assert.equal(scannersModule.parseNucleiJsonl, parseNucleiJsonl);
  assert.equal(scannersModule.parseScannerReport, parseScannerReport);
  assert.equal(scannersModule.parseScannerReportSafe, parseScannerReportSafe);
  assert.equal(scannersModule.ScannerInvalidReportError, ScannerInvalidReportError);

  assert.equal(indexParseGitleaksJson, parseGitleaksJson);
  assert.equal(indexParseTrivyJson, parseTrivyJson);
  assert.equal(indexParseOpengrepJson, parseOpengrepJson);
  assert.equal(indexParseNucleiJsonl, parseNucleiJsonl);

  const sampleSecrets = [
    "",
    "short",
    "1234567890",
    "12345678901",
    '  "lgt-sentinel-parity-check-987654"  ',
  ];
  for (const value of sampleSecrets) {
    assert.equal(redactScannerSecret(value), redactValue(value));
  }

  const expectedTools: ExternalScannerTool[] = [
    "gitleaks",
    "betterleaks",
    "trivy",
    "opengrep",
    "semgrep",
    "nuclei",
  ];
  assert.deepEqual(Object.keys(SCANNER_REPORT_SPECS).sort(), [...expectedTools].sort());
});

test("gitleaks fixture contract: parses findings, redacts long/short secrets, ignores Match, handles valid empty vs malformed", () => {
  const raw = readFixture("gitleaks/findings.json");
  const findings = parseGitleaksJson(raw);
  assert.deepEqual(parseScannerReport("gitleaks", raw), findings);

  assert.equal(findings.length, 2);
  assert.equal(findings[0]?.ruleId, "EXT-GITLEAKS-generic-api-key");
  assert.equal(findings[0]?.sourceTool, "gitleaks");
  assert.equal(findings[0]?.severity, "critical");
  assert.equal(findings[0]?.status, "fail");
  assert.equal(findings[0]?.category, "scanner");
  assert.equal(findings[0]?.file, "config/deploy.env");
  assert.equal(findings[0]?.line, 12);
  assert.equal(findings[0]?.evidence, "config/deploy.env:12 -> redacted lgt-sent***789");

  assert.equal(findings[1]?.ruleId, "EXT-GITLEAKS-short-token");
  assert.equal(findings[1]?.evidence, ".env.staging:3 -> redacted ***");

  const serialized = JSON.stringify(findings);
  assert.doesNotMatch(serialized, /lgt-sentinel-gitleaks-secret-0123456789/);
  assert.doesNotMatch(serialized, /lgt-sentinel-gitleaks-match-9876543210/);
  assert.doesNotMatch(serialized, /short9876/);

  // Valid empty forms: [] and Go nil-slice null
  assert.deepEqual(parseGitleaksJson(readFixture("gitleaks/empty-array.json")), []);
  assert.deepEqual(parseGitleaksJson(readFixture("gitleaks/empty-null.json")), []);

  // Malformed fixture must throw ScannerInvalidReportError and redact raw snippet
  const malformed = readFixture("gitleaks/malformed.json");
  assert.throws(
    () => parseGitleaksJson(malformed),
    (err: unknown) => {
      assert.ok(err instanceof ScannerInvalidReportError);
      assert.equal(err.tool, "gitleaks");
      assert.match(err.message, /gitleaks report is not valid JSON/);
      assert.doesNotMatch(err.message, /lgt-sentinel-gitleaks-malformed-999999/);
      return true;
    },
  );

  // Empty string is NOT a valid Gitleaks report
  assert.throws(() => parseGitleaksJson(""), ScannerInvalidReportError);
  assert.throws(() => parseGitleaksJson("   \n"), ScannerInvalidReportError);
});

test("betterleaks fixture contract: distinct tool attribution, redaction, valid empty vs malformed", () => {
  const raw = readFixture("betterleaks/findings.json");
  const findings = parseBetterleaksJson(raw);
  assert.deepEqual(parseGitleaksJson(raw, "betterleaks"), findings);
  assert.deepEqual(parseScannerReport("betterleaks", raw), findings);

  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.ruleId, "EXT-BETTERLEAKS-webhook-signing-secret");
  assert.equal(findings[0]?.sourceTool, "betterleaks");
  assert.equal(findings[0]?.severity, "critical");
  assert.match(findings[0]?.title ?? "", /^betterleaks:/);
  assert.match(findings[0]?.summary ?? "", /\(betterleaks\)/);
  assert.match(findings[0]?.assistantPrompt ?? "", /betterleaks/);
  assert.equal(findings[0]?.file, "src/webhooks/verify.ts");
  assert.equal(findings[0]?.line, 27);
  assert.equal(findings[0]?.evidence, "src/webhooks/verify.ts:27 -> redacted lgt-sent***789");

  const serialized = JSON.stringify(findings);
  assert.doesNotMatch(serialized, /lgt-sentinel-betterleaks-secret-0123456789/);
  assert.doesNotMatch(serialized, /lgt-sentinel-betterleaks-match-9876543210/);

  assert.deepEqual(parseBetterleaksJson(readFixture("betterleaks/empty-array.json")), []);
  assert.deepEqual(parseBetterleaksJson(readFixture("betterleaks/empty-null.json")), []);

  const safeMalformed = parseScannerReportSafe(
    "betterleaks",
    readFixture("betterleaks/malformed.json"),
  );
  assert.equal(safeMalformed.ok, false);
  assert.equal(safeMalformed.finding.ruleId, "EXT-BETTERLEAKS-INVALID-REPORT");
  assert.equal(safeMalformed.finding.status, "incomplete");
  assert.equal(safeMalformed.finding.sourceTool, "betterleaks");
  assert.match(safeMalformed.error.message, /betterleaks report must be a JSON array/);
});

test("trivy fixture contract: vulnerabilities, IaC misconfigurations, severity thresholds, valid empty forms, and sentinel isolation", () => {
  const raw = readFixture("trivy/findings.json");

  const criticalOnly = parseTrivyJson(raw, "critical");
  assert.deepEqual(
    criticalOnly.map((f) => [f.ruleId, f.severity]),
    [["EXT-TRIVY-CVE-2026-0001", "critical"]],
  );

  const highAndAbove = parseTrivyJson(raw, "high");
  assert.deepEqual(parseScannerReport("trivy", raw, { minSeverity: "high" }), highAndAbove);
  assert.deepEqual(parseTrivyJson(raw), highAndAbove); // default minSeverity is "high"
  assert.deepEqual(
    highAndAbove.map((f) => [f.ruleId, f.severity, f.file, f.line]),
    [
      ["EXT-TRIVY-CVE-2026-0001", "critical", "package-lock.json", undefined],
      ["EXT-TRIVY-CVE-2026-0002", "high", "package-lock.json", undefined],
      ["EXT-TRIVY-DS002", "high", "Dockerfile", 1],
    ],
  );

  const mediumAndAbove = parseTrivyJson(raw, "medium");
  assert.deepEqual(
    mediumAndAbove.map((f) => [f.ruleId, f.severity]),
    [
      ["EXT-TRIVY-CVE-2026-0001", "critical"],
      ["EXT-TRIVY-CVE-2026-0002", "high"],
      ["EXT-TRIVY-CVE-2026-0003", "medium"],
      ["EXT-TRIVY-DS002", "high"],
      ["EXT-TRIVY-DS026", "medium"],
    ],
  );

  for (const finding of mediumAndAbove) {
    assert.equal(finding.sourceTool, "trivy");
    assert.equal(finding.category, "scanner");
    assert.equal(finding.status, "fail");
  }

  // Raw code snippets and ignored Secrets sections must not leak into findings
  const serialized = JSON.stringify(mediumAndAbove);
  assert.doesNotMatch(serialized, /lgt-sentinel-trivy-code-line-9876543210/);
  assert.doesNotMatch(serialized, /lgt-sentinel-trivy-secret-section-9876543210/);

  // Valid empty forms: Results:[], omitted Results with SchemaVersion, null Results with SchemaVersion
  assert.deepEqual(parseTrivyJson(readFixture("trivy/empty-results.json")), []);
  assert.deepEqual(parseTrivyJson(readFixture("trivy/empty-no-results.json")), []);
  assert.deepEqual(parseTrivyJson(readFixture("trivy/empty-null-results.json")), []);

  // Malformed fixture (missing both Results and numeric SchemaVersion)
  const safeMalformed = parseScannerReportSafe("trivy", readFixture("trivy/malformed.json"));
  assert.equal(safeMalformed.ok, false);
  assert.equal(safeMalformed.finding.ruleId, "EXT-TRIVY-INVALID-REPORT");
  assert.equal(safeMalformed.finding.status, "incomplete");
  assert.match(safeMalformed.error.message, /trivy report is missing a valid "Results" array/);
});

test("opengrep fixture contract: severity normalization, thresholds, source-line isolation, empty vs malformed", () => {
  const raw = readFixture("opengrep/findings.json");

  const criticalOnly = parseOpengrepJson(raw, "opengrep", "critical");
  assert.deepEqual(
    criticalOnly.map((f) => [f.ruleId, f.severity]),
    [["EXT-OPENGREP-synthetic.auth.jwt-none-alg", "critical"]],
  );

  const highAndAbove = parseOpengrepJson(raw);
  assert.deepEqual(parseScannerReport("opengrep", raw, { minSeverity: "high" }), highAndAbove);
  assert.deepEqual(
    highAndAbove.map((f) => [f.ruleId, f.severity, f.file, f.line]),
    [
      ["EXT-OPENGREP-synthetic.auth.jwt-none-alg", "critical", "src/auth/jwt.ts", 14],
      ["EXT-OPENGREP-synthetic.sql.raw-concat", "high", "src/db/invoices.ts", 41],
    ],
  );

  const mediumAndAbove = parseOpengrepJson(raw, "opengrep", "medium");
  assert.deepEqual(
    mediumAndAbove.map((f) => [f.ruleId, f.severity]),
    [
      ["EXT-OPENGREP-synthetic.auth.jwt-none-alg", "critical"],
      ["EXT-OPENGREP-synthetic.sql.raw-concat", "high"],
      ["EXT-OPENGREP-synthetic.cookie.missing-secure", "medium"],
    ],
  );

  for (const finding of mediumAndAbove) {
    assert.equal(finding.sourceTool, "opengrep");
    assert.match(finding.title, /^opengrep:/);
  }

  const serialized = JSON.stringify(mediumAndAbove);
  assert.doesNotMatch(serialized, /lgt-sentinel-opengrep-source-line-9876543210/);
  assert.doesNotMatch(serialized, /lgt-sentinel-opengrep-metavar-9876543210/);

  assert.deepEqual(parseOpengrepJson(readFixture("opengrep/empty.json")), []);

  const safeMalformed = parseScannerReportSafe("opengrep", readFixture("opengrep/malformed.json"));
  assert.equal(safeMalformed.ok, false);
  assert.equal(safeMalformed.finding.ruleId, "EXT-OPENGREP-INVALID-REPORT");
  assert.equal(safeMalformed.finding.sourceTool, "opengrep");
  assert.match(safeMalformed.error.message, /opengrep report must contain a "results" array/);
});

test("semgrep fixture contract: distinct tool attribution, MODERATE/LOW mapping, source-line isolation, empty vs malformed", () => {
  const raw = readFixture("semgrep/findings.json");

  const highAndAbove = parseSemgrepJson(raw, "high");
  assert.deepEqual(parseOpengrepJson(raw, "semgrep", "high"), highAndAbove);
  assert.deepEqual(parseScannerReport("semgrep", raw, { minSeverity: "high" }), highAndAbove);
  assert.deepEqual(
    highAndAbove.map((f) => [f.ruleId, f.severity, f.sourceTool, f.file, f.line]),
    [["EXT-SEMGREP-synthetic.express.ssrf-fetch", "high", "semgrep", "src/proxy/fetch.ts", 31]],
  );

  const mediumAndAbove = parseSemgrepJson(raw, "medium");
  assert.deepEqual(
    mediumAndAbove.map((f) => [f.ruleId, f.severity]),
    [
      ["EXT-SEMGREP-synthetic.express.ssrf-fetch", "high"],
      ["EXT-SEMGREP-synthetic.cors.wildcard-origin", "medium"],
    ],
  );
  assert.match(mediumAndAbove[0]?.title ?? "", /^semgrep:/);
  assert.match(mediumAndAbove[0]?.assistantPrompt ?? "", /semgrep/);

  const serialized = JSON.stringify(mediumAndAbove);
  assert.doesNotMatch(serialized, /lgt-sentinel-semgrep-source-line-9876543210/);
  assert.doesNotMatch(serialized, /lgt-sentinel-semgrep-metavar-9876543210/);

  assert.deepEqual(parseSemgrepJson(readFixture("semgrep/empty.json")), []);

  const safeMalformed = parseScannerReportSafe("semgrep", readFixture("semgrep/malformed.json"));
  assert.equal(safeMalformed.ok, false);
  assert.equal(safeMalformed.finding.ruleId, "EXT-SEMGREP-INVALID-REPORT");
  assert.equal(safeMalformed.finding.sourceTool, "semgrep");
  assert.match(safeMalformed.error.message, /semgrep report field "errors" must be an array/);
});

test("nuclei fixture contract: JSONL thresholds, URL credential/query sanitization, raw HTTP body isolation, empty vs malformed", () => {
  const raw = readFixture("nuclei/findings.jsonl");

  const criticalOnly = parseNucleiJsonl(raw, "critical");
  assert.deepEqual(
    criticalOnly.map((f) => [f.ruleId, f.severity]),
    [["EXT-NUCLEI-exposed-env", "critical"]],
  );
  assert.equal(
    criticalOnly[0]?.evidence,
    "https://staging.example.invalid/.env -> template exposed-env",
  );

  const highAndAbove = parseNucleiJsonl(raw, "high");
  assert.deepEqual(parseScannerReport("nuclei", raw, { minSeverity: "high" }), highAndAbove);
  assert.deepEqual(
    highAndAbove.map((f) => [f.ruleId, f.severity]),
    [
      ["EXT-NUCLEI-exposed-env", "critical"],
      ["EXT-NUCLEI-debug-profiler-exposure", "high"],
    ],
  );

  // Credentialed matched-at URL must be sanitized in both evidence and assistantPrompt
  assert.match(
    highAndAbove[1]?.evidence ?? "",
    /^https:\/\/\[REDACTED\]@staging\.example\.invalid\/debug\?token=\[REDACTED\] -> template debug-profiler-exposure$/,
  );
  assert.match(
    highAndAbove[1]?.assistantPrompt ?? "",
    /https:\/\/\[REDACTED\]@staging\.example\.invalid\/debug\?token=\[REDACTED\]/,
  );

  const mediumAndAbove = parseNucleiJsonl(raw, "medium");
  assert.deepEqual(
    mediumAndAbove.map((f) => [f.ruleId, f.severity]),
    [
      ["EXT-NUCLEI-exposed-env", "critical"],
      ["EXT-NUCLEI-debug-profiler-exposure", "high"],
      ["EXT-NUCLEI-missing-hsts-header", "medium"],
    ],
  );

  // Raw request, response, curl-command, extracted-results, URL password, and query token must never leak
  const serialized = JSON.stringify(mediumAndAbove);
  for (const sentinel of [
    "lgt-sentinel-nuclei-extracted-9876543210",
    "lgt-sentinel-nuclei-req-9876543210",
    "lgt-sentinel-nuclei-resp-9876543210",
    "lgt-sentinel-nuclei-curl-9876543210",
    "lgt-sentinel-nuclei-url-pass",
    "lgt-sentinel-nuclei-query-tok",
  ]) {
    assert.equal(
      serialized.includes(sentinel),
      false,
      `Nuclei output leaked sentinel "${sentinel}"`,
    );
  }

  // Valid empty forms: 0-byte file and whitespace/CRLF-only lines
  assert.deepEqual(parseNucleiJsonl(readFixture("nuclei/empty.jsonl")), []);
  assert.deepEqual(parseNucleiJsonl("\r\n   \n\t\n"), []);

  // Malformed line 2 after valid line 1 must fail explicitly with line number
  const safeMalformed = parseScannerReportSafe("nuclei", readFixture("nuclei/malformed.jsonl"));
  assert.equal(safeMalformed.ok, false);
  assert.equal(safeMalformed.finding.ruleId, "EXT-NUCLEI-INVALID-REPORT");
  assert.equal(safeMalformed.finding.sourceTool, "nuclei");
  assert.match(safeMalformed.error.message, /nuclei JSONL line 2/);
});

test("provider-shaped synthetic tokens embedded in malformed JSON or scanner prose are redacted", () => {
  const synthOpenAi = ["sk-proj-", "SENTINEL_RAW_TOKEN_1234567890abcdef"].join("");
  const synthDbUri = `postgres://admin:SENTINEL_DB_PASS_999@db.example.invalid:5432/app`;

  // 1. Malformed JSON parse errors across JSON formats must never echo raw token snippets
  for (const tool of ["gitleaks", "betterleaks", "trivy", "opengrep", "semgrep", "nuclei"] as const) {
    const broken = `{"token":"${synthOpenAi}","dsn":"${synthDbUri}"`;
    const result = parseScannerReportSafe(tool, broken);
    assert.equal(result.ok, false, `Expected ${tool} to reject truncated JSON`);
    assert.equal(result.finding.status, "incomplete");
    assert.equal(result.finding.ruleId, `EXT-${tool.toUpperCase()}-INVALID-REPORT`);
    const combined = `${result.error.message} ${JSON.stringify(result.finding)}`;
    assert.equal(combined.includes(synthOpenAi), false, `${tool} error leaked OpenAI sentinel`);
    assert.equal(combined.includes("SENTINEL_DB_PASS_999"), false, `${tool} error leaked DB sentinel`);
  }

  // 2. Embedded credentials inside scanner message/description fields are redacted
  const ogWithSecretMsg = parseOpengrepJson(
    JSON.stringify({
      results: [
        {
          check_id: "hardcoded-key",
          path: "src/client.ts",
          start: { line: 7 },
          extra: {
            severity: "ERROR",
            message: `Found leaked credential ${synthOpenAi} and ${synthDbUri}`,
          },
        },
      ],
    }),
  );
  assert.equal(ogWithSecretMsg.length, 1);
  assert.equal(JSON.stringify(ogWithSecretMsg).includes(synthOpenAi), false);
  assert.equal(JSON.stringify(ogWithSecretMsg).includes("SENTINEL_DB_PASS_999"), false);
  assert.match(ogWithSecretMsg[0]?.summary ?? "", /\[REDACTED\]/);
});

test("severity normalization and threshold helper cover all canonical mappings", () => {
  assert.equal(normalizeScannerSeverity("CRITICAL"), "critical");
  assert.equal(normalizeScannerSeverity("high"), "high");
  assert.equal(normalizeScannerSeverity("ERROR"), "high");
  assert.equal(normalizeScannerSeverity("MEDIUM"), "medium");
  assert.equal(normalizeScannerSeverity("WARNING"), "medium");
  assert.equal(normalizeScannerSeverity("moderate"), "medium");
  assert.equal(normalizeScannerSeverity("LOW"), "info");
  assert.equal(normalizeScannerSeverity("INFO"), "info");
  assert.equal(normalizeScannerSeverity("UNKNOWN"), "info");
  assert.equal(normalizeScannerSeverity(undefined), "info");

  const matrix: Array<[SeverityThreshold, Record<"critical" | "high" | "medium" | "info", boolean>]> = [
    ["critical", { critical: true, high: false, medium: false, info: false }],
    ["high", { critical: true, high: true, medium: false, info: false }],
    ["medium", { critical: true, high: true, medium: true, info: false }],
  ];
  for (const [threshold, expected] of matrix) {
    for (const [sev, shouldMatch] of Object.entries(expected)) {
      assert.equal(
        meetsSeverityThreshold(sev as "critical" | "high" | "medium" | "info", threshold),
        shouldMatch,
      );
    }
  }
});

test("parseScannerReportSafe returns ok envelope for valid reports and fails closed on unsupported tools", () => {
  const valid = parseScannerReportSafe("trivy", readFixture("trivy/empty-results.json"));
  assert.equal(valid.ok, true);
  assert.equal(valid.tool, "trivy");
  assert.equal(valid.format, "trivy-json");
  assert.deepEqual(valid.findings, []);

  const unsupported = parseScannerReportSafe(
    "unknown-tool" as ExternalScannerTool,
    "[]",
  );
  assert.equal(unsupported.ok, false);
  assert.equal(unsupported.finding.ruleId, "EXT-UNKNOWN-TOOL-INVALID-REPORT");
  assert.equal(unsupported.finding.status, "incomplete");
  assert.throws(
    () => parseScannerReport("unknown-tool" as ExternalScannerTool, "[]"),
    ScannerInvalidReportError,
  );
});
