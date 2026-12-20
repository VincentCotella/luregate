import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import {
  runExternalScanners,
  type ExternalScannerConfig,
  type ExternalScannerTool,
  type ScannerCommandRunner,
} from "./index.js";
import {
  parseBetterleaksJson,
  parseGitleaksJson,
  parseNucleiJsonl,
  parseOpengrepJson,
  parseScannerReport,
  parseScannerReportSafe,
  parseSemgrepJson,
  parseTrivyJson,
  ScannerInvalidReportError,
} from "./checks/scanner-reports.js";

const CAPTURED_FIXTURES_DIR = resolve(import.meta.dirname, "../test-fixtures/scanners/captured");

function readCaptured(relPath: string): string {
  return readFileSync(resolve(CAPTURED_FIXTURES_DIR, relPath), "utf8");
}

function findOutputPath(args: string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--report-path" || arg === "--output" || arg === "-o") {
      return args[i + 1];
    }
  }
  return undefined;
}

function listFilesRecursive(dir: string): string[] {
  const entries = readdirSync(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...listFilesRecursive(fullPath));
    } else if (entry.isFile()) {
      files.push(fullPath);
    }
  }
  return files.sort();
}

function withTempDir(prefix: string, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("captured fixtures use normalized timestamps and omit local paths and credential prefixes", () => {
  const files = listFilesRecursive(CAPTURED_FIXTURES_DIR);
  assert.equal(files.length, 14);

  const forbiddenPatterns: Array<{ label: string; regex: RegExp }> = [
    { label: "local path", regex: /\/(?:tmp|home|Users)\// },
    { label: "original timestamp", regex: /\b(?!2026-01-01T00:00:00Z\b)\d{4}-\d{2}-\d{2}T\d{2}:/ },
    { label: "OpenAI-style prefix", regex: /\bsk-(?:proj|live)-/ },
    { label: "AWS access key prefix", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
    { label: "GitHub token prefix", regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
    { label: "Slack token prefix", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  ];

  for (const filePath of files) {
    let content = readFileSync(filePath, "utf8");
    if (filePath.endsWith(".jsonl")) {
      for (const line of content.split("\n").filter(Boolean)) {
        const encoded = JSON.parse(line)["template-encoded"];
        if (typeof encoded === "string") content += "\n" + Buffer.from(encoded, "base64").toString("utf8");
      }
    }
    for (const { label, regex } of forbiddenPatterns) {
      assert.equal(
        regex.test(content),
        false,
        `Captured fixture ${filePath} must not contain ${label}`,
      );
    }
  }
});

test("captured gitleaks v8.30.1 reports parse cleanly and redact markers", () => {
  assert.deepEqual(parseGitleaksJson(readCaptured("gitleaks/empty.json")), []);

  const raw = readCaptured("gitleaks/findings.json");
  const findings = parseGitleaksJson(raw);
  assert.deepEqual(parseScannerReport("gitleaks", raw), findings);
  assert.deepEqual(
    findings.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool, f.file, f.line, f.evidence]),
    [
      [
        "EXT-GITLEAKS-lgt-compat-marker",
        "fail",
        "critical",
        "gitleaks",
        "compat-sample/gitleaks_dir/sample.txt",
        1,
        "compat-sample/gitleaks_dir/sample.txt:1 -> redacted lgt-comp***789",
      ],
      [
        "EXT-GITLEAKS-lgt-compat-short",
        "fail",
        "critical",
        "gitleaks",
        "compat-sample/gitleaks_dir/sample.txt",
        2,
        "compat-sample/gitleaks_dir/sample.txt:2 -> redacted ***",
      ],
    ],
  );

  const serialized = JSON.stringify(findings);
  assert.equal(serialized.includes("lgt-compat-marker-0123456789"), false);
  assert.equal(serialized.includes("MARKER_LONG="), false);
  assert.equal(serialized.includes("lgtshort"), false);
  assert.equal(serialized.includes("MARKER_SHORT="), false);
});

test("captured betterleaks v2.0.3 reports document breaking schema v1 envelope and fail closed", () => {
  const emptyRaw = readCaptured("betterleaks/empty.json");
  const findingsRaw = readCaptured("betterleaks/findings.json");

  const emptyParsed = JSON.parse(emptyRaw) as {
    schema_version?: string;
    findings?: unknown[];
    scan?: { betterleaks_version?: string };
  };
  assert.equal(emptyParsed.schema_version, "1");
  assert.equal(emptyParsed.scan?.betterleaks_version, "2.0.3");
  assert.deepEqual(emptyParsed.findings, []);

  const findingsParsed = JSON.parse(findingsRaw) as {
    schema_version?: string;
    findings?: unknown[];
    scan?: { betterleaks_version?: string; num_findings?: number };
  };
  assert.equal(findingsParsed.schema_version, "1");
  assert.equal(findingsParsed.scan?.betterleaks_version, "2.0.3");
  assert.equal(findingsParsed.scan?.num_findings, 2);
  assert.equal(findingsParsed.findings?.length, 2);

  // Current adapter/parser expects a Gitleaks-compatible JSON array and must fail closed on v2.0.3.
  for (const raw of [emptyRaw, findingsRaw]) {
    assert.throws(
      () => parseBetterleaksJson(raw),
      (err: unknown) => {
        assert.ok(err instanceof ScannerInvalidReportError);
        assert.equal(err.tool, "betterleaks");
        assert.match(err.message, /betterleaks report must be a JSON array/);
        return true;
      },
    );

    const safe = parseScannerReportSafe("betterleaks", raw);
    assert.equal(safe.ok, false);
    assert.equal(safe.finding.ruleId, "EXT-BETTERLEAKS-INVALID-REPORT");
    assert.equal(safe.finding.status, "incomplete");
    assert.equal(safe.finding.sourceTool, "betterleaks");

    const serialized = `${safe.error.message} ${JSON.stringify(safe.finding)}`;
    assert.equal(serialized.includes("lgt-compat-marker-0123456789"), false);
    assert.equal(serialized.includes("lgtshort"), false);
  }
});

test("captured trivy v0.77.0 offline misconfig reports handle omitted Results and FAIL/PASS statuses", () => {
  const emptyRaw = readCaptured("trivy/empty.json");
  const emptyParsed = JSON.parse(emptyRaw) as {
    SchemaVersion?: number;
    Trivy?: { Version?: string };
    Results?: unknown;
  };
  assert.equal(emptyParsed.SchemaVersion, 2);
  assert.equal(emptyParsed.Trivy?.Version, "0.77.0");
  assert.equal("Results" in emptyParsed, false);
  assert.deepEqual(parseTrivyJson(emptyRaw), []);

  const findingsRaw = readCaptured("trivy/findings.json");
  assert.deepEqual(parseTrivyJson(findingsRaw, "critical"), []);

  const highFindings = parseTrivyJson(findingsRaw, "high");
  assert.deepEqual(parseTrivyJson(findingsRaw), highFindings);
  assert.deepEqual(parseScannerReport("trivy", findingsRaw, { minSeverity: "high" }), highFindings);
  assert.deepEqual(
    highFindings.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool, f.file, f.line]),
    [["EXT-TRIVY-LGT-COMPAT-HIGH", "fail", "high", "trivy", "sample.json", undefined]],
  );

  const mediumFindings = parseTrivyJson(findingsRaw, "medium");
  assert.deepEqual(
    mediumFindings.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool, f.file, f.line]),
    [
      ["EXT-TRIVY-LGT-COMPAT-HIGH", "fail", "high", "trivy", "sample.json", undefined],
      ["EXT-TRIVY-LGT-COMPAT-MED", "fail", "medium", "trivy", "sample.json", undefined],
    ],
  );
  assert.equal(JSON.stringify(mediumFindings).includes("LGT-COMPAT-PASS"), false);
});

test("captured opengrep v2.2.0 reports parse cleanly, omit extra.lines, and flag real errors[]", () => {
  const emptyRaw = readCaptured("opengrep/empty.json");
  assert.equal((JSON.parse(emptyRaw) as { version?: string }).version, "2.2.0");
  assert.deepEqual(parseOpengrepJson(emptyRaw), []);

  const findingsRaw = readCaptured("opengrep/findings.json");
  assert.deepEqual(parseOpengrepJson(findingsRaw, "opengrep", "critical"), []);

  const highFindings = parseOpengrepJson(findingsRaw, "opengrep", "high");
  assert.deepEqual(parseScannerReport("opengrep", findingsRaw, { minSeverity: "high" }), highFindings);
  assert.deepEqual(
    highFindings.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool, f.file, f.line]),
    [
      [
        "EXT-OPENGREP-lgt-compat-marker-error",
        "fail",
        "high",
        "opengrep",
        "compat-sample/sast_finding/sample.js",
        1,
      ],
    ],
  );

  const mediumFindings = parseOpengrepJson(findingsRaw, "opengrep", "medium");
  assert.deepEqual(
    mediumFindings.map((f) => [f.ruleId, f.severity, f.line]),
    [
      ["EXT-OPENGREP-lgt-compat-marker-error", "high", 1],
      ["EXT-OPENGREP-lgt-compat-marker-warning", "medium", 2],
    ],
  );

  const findingsSerialized = JSON.stringify(mediumFindings);
  for (const rawValue of [
    "lgt_compat_error_marker();",
    "lgt_compat_warning_marker();",
    "lgt_compat_info_marker();",
    "lgt-compat-marker-info",
  ]) {
    assert.equal(findingsSerialized.includes(rawValue), false, `Opengrep output leaked "${rawValue}"`);
  }

  const partialRaw = readCaptured("opengrep/partial-errors.json");
  const partialHigh = parseOpengrepJson(partialRaw, "opengrep", "high");
  assert.deepEqual(
    partialHigh.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool]),
    [
      ["EXT-OPENGREP-lgt-compat-marker-error", "fail", "high", "opengrep"],
      ["EXT-OPENGREP-PARTIAL-REPORT", "incomplete", "high", "opengrep"],
    ],
  );
  assert.match(partialHigh[1]?.evidence ?? "", /levels: warn=1; codes: 3/);

  const partialCritical = parseOpengrepJson(partialRaw, "opengrep", "critical");
  assert.deepEqual(
    partialCritical.map((f) => [f.ruleId, f.status, f.severity]),
    [["EXT-OPENGREP-PARTIAL-REPORT", "incomplete", "high"]],
  );

  const partialSerialized = JSON.stringify(partialHigh);
  assert.equal(partialSerialized.includes("bad.json"), false);
  assert.equal(partialSerialized.includes("was unexpected"), false);
});

test("captured semgrep 1.190.0 reports parse cleanly, omit extra.lines/fingerprint, and flag real errors[]", () => {
  const emptyRaw = readCaptured("semgrep/empty.json");
  assert.equal((JSON.parse(emptyRaw) as { version?: string }).version, "1.190.0");
  assert.deepEqual(parseSemgrepJson(emptyRaw), []);

  const findingsRaw = readCaptured("semgrep/findings.json");
  assert.deepEqual(parseSemgrepJson(findingsRaw, "critical"), []);

  const highFindings = parseSemgrepJson(findingsRaw, "high");
  assert.deepEqual(parseScannerReport("semgrep", findingsRaw, { minSeverity: "high" }), highFindings);
  assert.deepEqual(
    highFindings.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool, f.file, f.line]),
    [
      [
        "EXT-SEMGREP-lgt-compat-marker-error",
        "fail",
        "high",
        "semgrep",
        "compat-sample/sast_finding/sample.js",
        1,
      ],
    ],
  );

  const mediumFindings = parseSemgrepJson(findingsRaw, "medium");
  assert.deepEqual(
    mediumFindings.map((f) => [f.ruleId, f.severity, f.line]),
    [
      ["EXT-SEMGREP-lgt-compat-marker-error", "high", 1],
      ["EXT-SEMGREP-lgt-compat-marker-warning", "medium", 2],
    ],
  );

  const findingsSerialized = JSON.stringify(mediumFindings);
  assert.equal(findingsSerialized.includes("requires login"), false);
  assert.equal(findingsSerialized.includes("lgt-compat-marker-info"), false);

  const partialRaw = readCaptured("semgrep/partial-errors.json");
  const partialHigh = parseSemgrepJson(partialRaw, "high");
  assert.deepEqual(
    partialHigh.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool]),
    [
      ["EXT-SEMGREP-lgt-compat-marker-error", "fail", "high", "semgrep"],
      ["EXT-SEMGREP-PARTIAL-REPORT", "incomplete", "high", "semgrep"],
    ],
  );
  assert.match(partialHigh[1]?.evidence ?? "", /levels: warn=1; codes: 3/);

  const partialCritical = parseSemgrepJson(partialRaw, "critical");
  assert.deepEqual(
    partialCritical.map((f) => [f.ruleId, f.status, f.severity]),
    [["EXT-SEMGREP-PARTIAL-REPORT", "incomplete", "high"]],
  );

  const partialSerialized = JSON.stringify(partialHigh);
  assert.equal(partialSerialized.includes("bad.json"), false);
  assert.equal(partialSerialized.includes("was unexpected"), false);
});

test("captured nuclei v3.11.1 local file-matcher JSONL reports parse cleanly without leaking template payload", () => {
  assert.deepEqual(parseNucleiJsonl(readCaptured("nuclei/empty.jsonl")), []);

  const raw = readCaptured("nuclei/findings.jsonl");
  assert.deepEqual(parseNucleiJsonl(raw, "critical"), []);

  const highFindings = parseNucleiJsonl(raw, "high");
  assert.deepEqual(parseScannerReport("nuclei", raw, { minSeverity: "high" }), highFindings);
  assert.deepEqual(
    highFindings.map((f) => [f.ruleId, f.status, f.severity, f.sourceTool, f.evidence]),
    [
      [
        "EXT-NUCLEI-lgt-compat-inert-high",
        "fail",
        "high",
        "nuclei",
        "compat-sample/nuclei_multi/sample.txt -> template lgt-compat-inert-high",
      ],
    ],
  );

  const mediumFindings = parseNucleiJsonl(raw, "medium");
  assert.deepEqual(
    mediumFindings.map((f) => [f.ruleId, f.severity]),
    [
      ["EXT-NUCLEI-lgt-compat-inert-high", "high"],
      ["EXT-NUCLEI-lgt-compat-inert-medium", "medium"],
    ],
  );

  const serialized = JSON.stringify(mediumFindings);
  for (const leaked of [
    "template-encoded",
    "LGT_NUCLEI_MARKER_HIGH",
    "LGT_NUCLEI_MARKER_MEDIUM",
    "LGT_NUCLEI_MARKER_INFO",
    "lgt-compat-inert-info",
  ]) {
    assert.equal(serialized.includes(leaked), false, `Nuclei output leaked "${leaked}"`);
  }
});

test("runExternalScanners replays captured outputs with observed exit codes offline", () => {
  withTempDir("luregate-captured-replay-", (dir) => {
    const emptyMap: Partial<Record<ExternalScannerTool, string>> = {
      gitleaks: readCaptured("gitleaks/empty.json"),
      trivy: readCaptured("trivy/empty.json"),
      opengrep: readCaptured("opengrep/empty.json"),
      semgrep: readCaptured("semgrep/empty.json"),
      nuclei: readCaptured("nuclei/empty.jsonl"),
    };
    const versionOutputs: Record<ExternalScannerTool, { stdout?: string; stderr?: string }> = {
      gitleaks: { stdout: "gitleaks version 8.30.1\n" },
      betterleaks: { stdout: "2.0.3\n" },
      trivy: { stdout: "Version: 0.77.0\n" },
      opengrep: { stdout: "2.2.0\n" },
      semgrep: { stdout: "1.190.0\n" },
      nuclei: { stderr: "[INF] Nuclei Engine Version: v3.11.1\n" },
    };

    const compatibleConfigs: ExternalScannerConfig[] = [
      { tool: "gitleaks", required: true },
      { tool: "trivy", required: true },
      { tool: "opengrep", required: true },
      { tool: "semgrep", required: true },
      { tool: "nuclei", required: true, targetUrlEnv: "STAGING_TARGET" },
    ];

    const emptyRunner: ScannerCommandRunner = (command, args) => {
      const tool = command as ExternalScannerTool;
      if (args[0] === "--version") {
        return { status: 0, ...versionOutputs[tool] };
      }
      const outPath = findOutputPath(args);
      assert.ok(outPath, `Expected output path for ${command}`);
      writeFileSync(outPath, emptyMap[tool] ?? "", "utf8");
      return { status: 0 };
    };

    const emptyResults = runExternalScanners(dir, compatibleConfigs, {
      runCommand: emptyRunner,
      env: { STAGING_TARGET: "https://staging.example.invalid" },
    });
    assert.deepEqual(
      emptyResults.map((f) => [f.ruleId, f.status, f.sourceTool]),
      [
        ["EXT-GITLEAKS-OK", "pass", "gitleaks"],
        ["EXT-TRIVY-OK", "pass", "trivy"],
        ["EXT-OPENGREP-OK", "pass", "opengrep"],
        ["EXT-SEMGREP-OK", "pass", "semgrep"],
        ["EXT-NUCLEI-OK", "pass", "nuclei"],
      ],
    );

    const findingPayloads: Record<ExternalScannerTool, { status: number; body: string }> = {
      gitleaks: { status: 1, body: readCaptured("gitleaks/findings.json") },
      betterleaks: { status: 1, body: readCaptured("betterleaks/findings.json") },
      trivy: { status: 0, body: readCaptured("trivy/findings.json") },
      opengrep: { status: 0, body: readCaptured("opengrep/partial-errors.json") },
      semgrep: { status: 0, body: readCaptured("semgrep/partial-errors.json") },
      nuclei: { status: 0, body: readCaptured("nuclei/findings.jsonl") },
    };

    const findingRunner: ScannerCommandRunner = (command, args) => {
      const tool = command as ExternalScannerTool;
      if (args[0] === "--version") {
        return { status: 0, ...versionOutputs[tool] };
      }
      const outPath = findOutputPath(args);
      assert.ok(outPath, `Expected output path for ${command}`);
      const payload = findingPayloads[tool];
      writeFileSync(outPath, payload.body, "utf8");
      return { status: payload.status };
    };

    const allConfigs: ExternalScannerConfig[] = [
      { tool: "gitleaks", required: true },
      { tool: "betterleaks", required: true },
      { tool: "trivy", required: true },
      { tool: "opengrep", required: true },
      { tool: "semgrep", required: true },
      { tool: "nuclei", required: true, targetUrlEnv: "STAGING_TARGET" },
    ];

    const findingResults = runExternalScanners(dir, allConfigs, {
      runCommand: findingRunner,
      env: { STAGING_TARGET: "https://staging.example.invalid" },
    });
    assert.deepEqual(
      findingResults.map((f) => [f.ruleId, f.status, f.sourceTool]),
      [
        ["EXT-GITLEAKS-lgt-compat-marker", "fail", "gitleaks"],
        ["EXT-GITLEAKS-lgt-compat-short", "fail", "gitleaks"],
        ["EXT-BETTERLEAKS-INVALID-REPORT", "incomplete", "betterleaks"],
        ["EXT-TRIVY-LGT-COMPAT-HIGH", "fail", "trivy"],
        ["EXT-OPENGREP-lgt-compat-marker-error", "fail", "opengrep"],
        ["EXT-OPENGREP-PARTIAL-REPORT", "incomplete", "opengrep"],
        ["EXT-SEMGREP-lgt-compat-marker-error", "fail", "semgrep"],
        ["EXT-SEMGREP-PARTIAL-REPORT", "incomplete", "semgrep"],
        ["EXT-NUCLEI-lgt-compat-inert-high", "fail", "nuclei"],
      ],
    );

    // Replay real Betterleaks v2.0.3 CLI rejection on default adapter arguments (exit 126).
    const betterleaksCliMismatchRunner: ScannerCommandRunner = (_command, args) => {
      if (args[0] === "--version") {
        return { status: 0, stdout: "2.0.3\n" };
      }
      return {
        status: 126,
        stderr: "betterleaks: error: unknown flag --source\n",
      };
    };

    const mismatchResults = runExternalScanners(
      dir,
      [{ tool: "betterleaks", required: true }],
      { runCommand: betterleaksCliMismatchRunner },
    );
    assert.deepEqual(
      mismatchResults.map((f) => [f.ruleId, f.status, f.sourceTool]),
      [["EXT-BETTERLEAKS-ERR", "incomplete", "betterleaks"]],
    );
    assert.match(mismatchResults[0]?.summary ?? "", /unknown flag --source/);
  });
});
