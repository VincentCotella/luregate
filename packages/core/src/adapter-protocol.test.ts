import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, test } from "node:test";
import Ajv2020Import from "ajv/dist/2020.js";
import {
  ADAPTER_PROTOCOL_LIMITS,
  ADAPTER_PROTOCOL_MAX_LINE_BYTES,
  ADAPTER_PROTOCOL_SCHEMA_ID,
  ADAPTER_PROTOCOL_VERSION,
  convertAdapterResponseToFindings,
  executeAdapterCompatibilitySuite,
  formatAdapterJsonLine,
  parseAdapterJsonLine,
  redactAbsolutePaths,
  validateAdapterRequest,
  validateAdapterResponse,
  type AdapterCompatibilityCaseId,
  type AdapterCompatibilityReport,
  type AdapterHandler,
  type AdapterProtocolIssue,
  type AdapterProtocolIssueCode,
  type AdapterRequest,
  type AdapterResponse,
  type AdapterResponseValidationResult,
} from "./adapter-protocol.js";
import { buildReport } from "./report.js";

const Ajv2020 = Ajv2020Import as unknown as new (options?: Record<string, unknown>) => {
  validateSchema(schema: unknown): boolean;
  compile(schema: unknown): ((data: unknown) => boolean) & { errors?: unknown[] | null };
};

const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const SCHEMA_PATH = resolve(REPO_ROOT, "schemas/luregate.adapter-protocol.0.1.0.schema.json");
const CHECK_REPORT_SCHEMA_PATH = resolve(REPO_ROOT, "schemas/luregate.check-report.0.1.0.schema.json");
const DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema";

const SCHEMA = JSON.parse(readFileSync(SCHEMA_PATH, "utf8")) as {
  $schema: string;
  $id: string;
  title?: string;
  $defs: Record<string, Record<string, unknown> & { properties?: Record<string, Record<string, unknown>> }>;
};

const strictAjv = new Ajv2020({ strict: true, allErrors: true });
const validateWithSchema = strictAjv.compile(SCHEMA);
const validateCheckReport = strictAjv.compile(JSON.parse(readFileSync(CHECK_REPORT_SCHEMA_PATH, "utf8")));

// Assembled at runtime so no secret-shaped literal is ever committed (GitHub push protection).
const SYNTHETIC_LIVE_KEY = ["sk", "live", "lgtCompatFakeKeyValue1234567890"].join("_");
const SYNTHETIC_HOME_PATH = ["/home", "lgt-compat-user", "project", "src", "app.ts"].join("/");
const SYNTHETIC_WINDOWS_PATH = ["C:", "Users", "lgt-compat-user", "project", "src"].join("\\");

const ADAPTER_ID = "lgt-compat-reference";
const PREFIX = "EXT-LGT-COMPAT-REFERENCE";

function descriptor(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { id: ADAPTER_ID, version: "0.1.0", requiresNetwork: false, ...overrides };
}

function passFinding(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ruleId: `${PREFIX}-OK`,
    status: "pass",
    severity: "info",
    title: "No synthetic marker found",
    summary: "Scanned 3 files.",
    evidence: "3 files scanned; lgt-compat-marker absent.",
    file: "src/app.ts",
    line: 1,
    ...overrides,
  };
}

function failFinding(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    ruleId: `${PREFIX}-MARKER`,
    status: "fail",
    severity: "high",
    title: "Synthetic marker detected",
    summary: "Found lgt-compat-marker in src/app.ts.",
    evidence: "src/app.ts:1 -> redacted ***",
    file: "src/app.ts",
    line: 1,
    assistantPrompt: "Remove the lgt-compat-marker line.",
    ...overrides,
  };
}

function describeResponse(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { protocolVersion: "0.1.0", kind: "describe", adapter: descriptor(), status: "ok", findings: [], diagnostics: [], ...overrides };
}

function resultResponse(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    protocolVersion: "0.1.0",
    kind: "result",
    adapter: descriptor(),
    status: "ok",
    findings: [passFinding()],
    diagnostics: [],
    ...overrides,
  };
}

function incompleteResponse(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return resultResponse({
    status: "incomplete",
    findings: [
      failFinding(),
      {
        ruleId: `${PREFIX}-TOOL-MISSING`,
        status: "incomplete",
        severity: "high",
        title: "Optional helper binary not installed",
        summary: "Half of the target was not scanned.",
        evidence: "helper binary lgt-compat-helper was not found on PATH.",
      },
    ],
    diagnostics: [
      { code: "LGT-COMPAT-TOOL-MISSING", severity: "warning", message: "optional helper binary not found; partial scan" },
    ],
    ...overrides,
  });
}

function skippedResponse(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return resultResponse({
    status: "skipped",
    findings: [],
    diagnostics: [{ code: "LGT-COMPAT-NOT-APPLICABLE", severity: "info", message: "No files matching the adapter scope in target." }],
    ...overrides,
  });
}

function errorResponse(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    protocolVersion: "0.1.0",
    kind: "error",
    adapter: descriptor(),
    status: "error",
    findings: [],
    diagnostics: [{ code: "LGT-COMPAT-BAD-CONFIG", severity: "error", message: "config.mode must be one of: fast, full." }],
    ...overrides,
  };
}

function runRequest(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { protocolVersion: "0.1.0", kind: "run", target: ".", offline: true, timeoutMs: 5000, config: {}, ...overrides };
}

function describeRequest(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { ...runRequest(), kind: "describe", ...overrides };
}

function validatedRequest(raw: unknown): AdapterRequest {
  const result = validateAdapterRequest(raw);
  assert.equal(result.ok, true, JSON.stringify(result.ok ? null : result.issues, null, 2));
  return result.value;
}

function validatedResponse(raw: unknown, request?: AdapterRequest): AdapterResponse {
  const result = validateAdapterResponse(raw, request);
  assert.equal(result.ok, true, JSON.stringify(result.ok ? null : result.issues, null, 2));
  return result.value;
}

type AnyValidationResult = { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly issues: readonly AdapterProtocolIssue[] };

function issuesOf(result: AnyValidationResult): readonly AdapterProtocolIssue[] {
  assert.equal(result.ok, false, "Expected validation to fail.");
  return result.issues;
}

function expectIssue(result: AnyValidationResult, code: AdapterProtocolIssueCode, path?: string): AdapterProtocolIssue {
  const issues = issuesOf(result);
  const found = issues.find((issue) => issue.code === code && (path === undefined || issue.path === path));
  assert.ok(found, `Expected issue ${code}${path ? ` at ${path}` : ""}, got:\n${JSON.stringify(issues, null, 2)}`);
  return found;
}

function createReferenceAdapter(): AdapterHandler {
  return (request) => {
    if (request.kind === "describe") return describeResponse();
    switch (request.config.scenario) {
      case "incomplete":
        return incompleteResponse();
      case "skipped":
        return skippedResponse();
      case "error":
        return errorResponse();
      default:
        return resultResponse();
    }
  };
}

function defective(
  mutate: (response: Record<string, unknown>, request: AdapterRequest) => Record<string, unknown> | void,
): AdapterHandler {
  const reference = createReferenceAdapter();
  return async (request) => {
    const raw = await reference(request);
    const copy = JSON.parse(JSON.stringify(raw)) as Record<string, unknown>;
    return mutate(copy, request) ?? copy;
  };
}

const FULL_FIXTURE = {
  runConfig: { scenario: "ok" },
  incompleteConfig: { scenario: "incomplete" },
  skippedConfig: { scenario: "skipped" },
};

function caseById(report: AdapterCompatibilityReport, id: AdapterCompatibilityCaseId) {
  const result = report.cases.find((c) => c.id === id);
  assert.ok(result, `Expected case "${id}" in ${JSON.stringify(report.cases.map((c) => c.id))}`);
  return result;
}

function expectCaseFailure(report: AdapterCompatibilityReport, id: AdapterCompatibilityCaseId, code: AdapterProtocolIssueCode): void {
  const result = caseById(report, id);
  assert.equal(result.ok, false, `Expected case "${id}" to fail`);
  assert.ok(result.issues.some((issue) => issue.code === code), `Expected ${code} in ${JSON.stringify(result.issues, null, 2)}`);
}

describe("adapter-protocol.ts is pure", () => {
  test("module has no filesystem, env, subprocess or network access", () => {
    const forbidden: Array<{ label: string; regex: RegExp }> = [
      { label: "node:fs", regex: /\bnode:fs\b|["']fs["']/ },
      { label: "node:child_process", regex: /\bnode:child_process\b|["']child_process["']/ },
      { label: "node:http/https/net/dns/tls", regex: /\bnode:(?:http|https|net|dns|tls)\b/ },
      { label: "process.env", regex: /\bprocess\.env\b/ },
      { label: "fetch call", regex: /\bfetch\s*\(/ },
      { label: "spawn call", regex: /\bspawn(?:Sync)?\s*\(/ },
    ];
    for (const file of ["../src/adapter-protocol.ts", "./adapter-protocol.js"]) {
      const content = readFileSync(resolve(import.meta.dirname, file), "utf8");
      for (const { label, regex } of forbidden) {
        assert.equal(regex.test(content), false, `${file} must not reference ${label}`);
      }
    }
  });
});

describe("JSON Schema (Draft 2020-12, strict Ajv)", () => {
  test("declares the published $id, draft and pilot title", () => {
    assert.equal(SCHEMA.$schema, DRAFT_2020_12);
    assert.equal(SCHEMA.$id, ADAPTER_PROTOCOL_SCHEMA_ID);
    assert.equal(typeof SCHEMA.title, "string");
  });

  test("compiles under full Ajv strict mode and validates itself", () => {
    assert.equal(strictAjv.validateSchema(SCHEMA), true);
    assert.equal(typeof validateWithSchema, "function");
  });

  test("every object definition is a strict allowlist", () => {
    for (const [name, def] of Object.entries(SCHEMA.$defs)) {
      if (def.type === "object") {
        assert.equal(def.additionalProperties, false, `$defs/${name} must set additionalProperties: false`);
        assert.ok(def.properties && Object.keys(def.properties).length > 0, `$defs/${name} must declare properties`);
      }
    }
  });

  test("bounds mirror ADAPTER_PROTOCOL_LIMITS", () => {
    const defs = SCHEMA.$defs;
    assert.equal(defs.AdapterFindings?.maxItems, ADAPTER_PROTOCOL_LIMITS.maxFindingsPerResponse);
    assert.equal(defs.AdapterDiagnostics?.maxItems, ADAPTER_PROTOCOL_LIMITS.maxDiagnosticsPerResponse);
    assert.equal(defs.ShortText?.maxLength, ADAPTER_PROTOCOL_LIMITS.maxShortTextLength);
    assert.equal(defs.MediumText?.maxLength, ADAPTER_PROTOCOL_LIMITS.maxMediumTextLength);
    assert.equal(defs.LongText?.maxLength, ADAPTER_PROTOCOL_LIMITS.maxLongTextLength);
    assert.equal(defs.AdapterId?.maxLength, ADAPTER_PROTOCOL_LIMITS.maxAdapterIdLength);
    assert.equal(defs.AdapterVersion?.maxLength, ADAPTER_PROTOCOL_LIMITS.maxAdapterVersionLength);
    assert.equal(defs.UppercaseIdentifier?.maxLength, ADAPTER_PROTOCOL_LIMITS.maxIdentifierLength);
    const request = defs.AdapterRequest?.properties?.timeoutMs as { maximum: number };
    assert.equal(request.maximum, ADAPTER_PROTOCOL_LIMITS.maxTimeoutMs);
    const path = defs.WorkspaceRelativePath?.anyOf as Array<{ maxLength?: number }>;
    assert.equal(path[1]?.maxLength, ADAPTER_PROTOCOL_LIMITS.maxPathLength);
  });

  test("root discriminates requests from responses", () => {
    assert.equal(validateWithSchema(runRequest()), true);
    assert.equal(validateWithSchema(resultResponse()), true);
    assert.equal(validateWithSchema({ ...runRequest(), adapter: descriptor(), status: "ok" }), false);
    assert.equal(validateWithSchema({ ...resultResponse(), target: ".", offline: true }), false);
  });
});

interface AgreementCase {
  label: string;
  type: "request" | "response";
  message: unknown;
  valid: boolean;
}

const LONG_200 = "a".repeat(200);
const LONG_201 = "a".repeat(201);
const LONG_1001 = "a".repeat(1001);
const MANY_FINDINGS = Array.from({ length: ADAPTER_PROTOCOL_LIMITS.maxFindingsPerResponse }, () => passFinding());
const TOO_MANY_FINDINGS = [...MANY_FINDINGS, passFinding()];
const MANY_DIAGNOSTICS = Array.from({ length: ADAPTER_PROTOCOL_LIMITS.maxDiagnosticsPerResponse }, (_, i) => ({
  code: `LGT-COMPAT-W${i}`,
  severity: "warning",
  message: "warn",
}));
const TOO_MANY_DIAGNOSTICS = [...MANY_DIAGNOSTICS, { code: "LGT-COMPAT-WX", severity: "warning", message: "warn" }];

const AGREEMENT_CASES: readonly AgreementCase[] = [
  // Requests
  { label: "minimal run request", type: "request", message: runRequest(), valid: true },
  { label: "describe request with nested config", type: "request", message: describeRequest({ target: "apps/web", config: { mode: "fast", paths: ["src", "tests"], nested: { depth: 2 } } }), valid: true },
  { label: "target is the workspace root", type: "request", message: runRequest({ target: "." }), valid: true },
  { label: "hidden target", type: "request", message: runRequest({ target: ".hidden/dir.d/x-y_z" }), valid: true },
  { label: "target with spaces and parentheses", type: "request", message: runRequest({ target: "docs/rapport (1).md" }), valid: true },
  { label: "max timeout", type: "request", message: runRequest({ timeoutMs: 3_600_000 }), valid: true },
  { label: "missing protocolVersion", type: "request", message: { ...runRequest(), protocolVersion: undefined }, valid: false },
  { label: "future protocolVersion", type: "request", message: runRequest({ protocolVersion: "0.2.0" }), valid: false },
  { label: "numeric protocolVersion", type: "request", message: runRequest({ protocolVersion: 1 }), valid: false },
  { label: "unknown kind", type: "request", message: runRequest({ kind: "scan" }), valid: false },
  { label: "missing kind", type: "request", message: { ...runRequest(), kind: undefined }, valid: false },
  { label: "missing target", type: "request", message: { ...runRequest(), target: undefined }, valid: false },
  { label: "empty target", type: "request", message: runRequest({ target: "" }), valid: false },
  { label: "absolute target", type: "request", message: runRequest({ target: "/workspace/app" }), valid: false },
  { label: "leading traversal target", type: "request", message: runRequest({ target: "../other-repo" }), valid: false },
  { label: "inner traversal target", type: "request", message: runRequest({ target: "apps/../secrets" }), valid: false },
  { label: "dot-prefixed target", type: "request", message: runRequest({ target: "./apps" }), valid: false },
  { label: "trailing slash target", type: "request", message: runRequest({ target: "apps/" }), valid: false },
  { label: "double slash target", type: "request", message: runRequest({ target: "apps//web" }), valid: false },
  { label: "windows drive target", type: "request", message: runRequest({ target: "C:\\workspace" }), valid: false },
  { label: "backslash target", type: "request", message: runRequest({ target: "apps\\web" }), valid: false },
  { label: "trailing newline target", type: "request", message: runRequest({ target: "apps\n" }), valid: false },
  { label: "whitespace-only target", type: "request", message: runRequest({ target: " " }), valid: false },
  { label: "three-dots target", type: "request", message: runRequest({ target: "...a" }), valid: false },
  { label: "missing offline", type: "request", message: { ...runRequest(), offline: undefined }, valid: false },
  { label: "string offline", type: "request", message: runRequest({ offline: "true" }), valid: false },
  { label: "zero timeout", type: "request", message: runRequest({ timeoutMs: 0 }), valid: false },
  { label: "fractional timeout", type: "request", message: runRequest({ timeoutMs: 1.5 }), valid: false },
  { label: "over-max timeout", type: "request", message: runRequest({ timeoutMs: 3_600_001 }), valid: false },
  { label: "string timeout", type: "request", message: runRequest({ timeoutMs: "5000" }), valid: false },
  { label: "missing config", type: "request", message: { ...runRequest(), config: undefined }, valid: false },
  { label: "array config", type: "request", message: runRequest({ config: [] }), valid: false },
  { label: "null config", type: "request", message: runRequest({ config: null }), valid: false },
  { label: "unexpected request field", type: "request", message: runRequest({ env: {} }), valid: false },
  { label: "request with response fields", type: "request", message: runRequest({ adapter: descriptor(), status: "ok", findings: [], diagnostics: [] }), valid: false },
  { label: "null request", type: "request", message: null, valid: false },
  { label: "array request", type: "request", message: [runRequest()], valid: false },
  { label: "string request", type: "request", message: "run", valid: false },
  { label: "number request", type: "request", message: 42, valid: false },
  // Responses
  { label: "describe response", type: "response", message: describeResponse(), valid: true },
  { label: "describe with findings", type: "response", message: describeResponse({ findings: [passFinding()] }), valid: false },
  { label: "describe with incomplete status", type: "response", message: describeResponse({ status: "incomplete" }), valid: false },
  { label: "ok result with full finding", type: "response", message: resultResponse({ findings: [passFinding({ evidenceKind: "static-sql", assistantPrompt: "Nothing to do." })] }), valid: true },
  { label: "ok result with fail finding", type: "response", message: resultResponse({ findings: [failFinding()] }), valid: true },
  { label: "ok result with warning diagnostic", type: "response", message: resultResponse({ diagnostics: [{ code: "LGT-COMPAT-SLOW", severity: "warning", message: "scan took 4.9 s" }] }), valid: true },
  { label: "ok result with no findings", type: "response", message: resultResponse({ findings: [] }), valid: false },
  { label: "ok result with skipped finding", type: "response", message: resultResponse({ findings: [passFinding({ status: "skipped" })] }), valid: false },
  { label: "ok result with incomplete finding", type: "response", message: resultResponse({ findings: [passFinding({ status: "incomplete" })] }), valid: false },
  { label: "ok result with error diagnostic", type: "response", message: resultResponse({ diagnostics: [{ code: "LGT-COMPAT-X", severity: "error", message: "boom" }] }), valid: false },
  { label: "incomplete result", type: "response", message: incompleteResponse(), valid: true },
  { label: "incomplete result without diagnostics", type: "response", message: incompleteResponse({ diagnostics: [] }), valid: false },
  { label: "skipped result", type: "response", message: skippedResponse(), valid: true },
  { label: "skipped result with findings", type: "response", message: skippedResponse({ findings: [passFinding()] }), valid: false },
  { label: "skipped result without diagnostics", type: "response", message: skippedResponse({ diagnostics: [] }), valid: false },
  { label: "error status result", type: "response", message: resultResponse({ status: "error", findings: [], diagnostics: [{ code: "LGT-COMPAT-CRASH", severity: "error", message: "helper exited 139" }] }), valid: true },
  { label: "error status result with warning only", type: "response", message: resultResponse({ status: "error", findings: [], diagnostics: [{ code: "LGT-COMPAT-X", severity: "warning", message: "warn" }] }), valid: false },
  { label: "error status result with findings", type: "response", message: resultResponse({ status: "error", findings: [failFinding()], diagnostics: [{ code: "LGT-COMPAT-X", severity: "error", message: "boom" }] }), valid: false },
  { label: "error response", type: "response", message: errorResponse(), valid: true },
  { label: "error response with ok status", type: "response", message: errorResponse({ status: "ok" }), valid: false },
  { label: "error response without error diagnostic", type: "response", message: errorResponse({ diagnostics: [{ code: "LGT-COMPAT-X", severity: "warning", message: "warn" }] }), valid: false },
  { label: "unknown response kind", type: "response", message: resultResponse({ kind: "run" }), valid: false },
  { label: "missing status", type: "response", message: { ...resultResponse(), status: undefined }, valid: false },
  { label: "unknown status", type: "response", message: resultResponse({ status: "pass" }), valid: false },
  { label: "future response version", type: "response", message: resultResponse({ protocolVersion: "1.0.0" }), valid: false },
  { label: "missing adapter", type: "response", message: { ...resultResponse(), adapter: undefined }, valid: false },
  { label: "adapter extra field", type: "response", message: resultResponse({ adapter: descriptor({ env: true }) }), valid: false },
  { label: "adapter id with underscore", type: "response", message: resultResponse({ adapter: descriptor({ id: "Bad_ID" }) }), valid: false },
  { label: "single-letter adapter id", type: "response", message: resultResponse({ adapter: descriptor({ id: "a" }), findings: [passFinding({ ruleId: "EXT-A-OK" })] }), valid: true },
  { label: "empty adapter version", type: "response", message: resultResponse({ adapter: descriptor({ version: "" }) }), valid: false },
  { label: "semver with prerelease and build", type: "response", message: resultResponse({ adapter: descriptor({ version: "1.2.3-beta+build.1" }) }), valid: true },
  { label: "adapter version with space", type: "response", message: resultResponse({ adapter: descriptor({ version: "v 1" }) }), valid: false },
  { label: "string requiresNetwork", type: "response", message: resultResponse({ adapter: descriptor({ requiresNetwork: "false" }) }), valid: false },
  { label: "requiresNetwork true without request context", type: "response", message: resultResponse({ adapter: descriptor({ requiresNetwork: true }) }), valid: true },
  { label: "finding extra field", type: "response", message: resultResponse({ findings: [passFinding({ match: "raw" })] }), valid: false },
  { label: "finding missing ruleId", type: "response", message: resultResponse({ findings: [{ ...passFinding(), ruleId: undefined }] }), valid: false },
  { label: "lowercase ruleId", type: "response", message: resultResponse({ findings: [passFinding({ ruleId: "ext-lower-01" })] }), valid: false },
  { label: "unknown finding status", type: "response", message: resultResponse({ findings: [passFinding({ status: "warning" })] }), valid: false },
  { label: "unknown severity", type: "response", message: resultResponse({ findings: [passFinding({ severity: "low" })] }), valid: false },
  { label: "empty title", type: "response", message: resultResponse({ findings: [passFinding({ title: "" })] }), valid: false },
  { label: "blank title", type: "response", message: resultResponse({ findings: [passFinding({ title: "   " })] }), valid: false },
  { label: "200-char title", type: "response", message: resultResponse({ findings: [passFinding({ title: LONG_200 })] }), valid: true },
  { label: "201-char title", type: "response", message: resultResponse({ findings: [passFinding({ title: LONG_201 })] }), valid: false },
  { label: "missing summary", type: "response", message: resultResponse({ findings: [{ ...passFinding(), summary: undefined }] }), valid: false },
  { label: "null evidence", type: "response", message: resultResponse({ findings: [passFinding({ evidence: null })] }), valid: false },
  { label: "unknown evidenceKind", type: "response", message: resultResponse({ findings: [passFinding({ evidenceKind: "network" })] }), valid: false },
  { label: "absolute file", type: "response", message: resultResponse({ findings: [passFinding({ file: "/etc/passwd" })] }), valid: false },
  { label: "traversal file", type: "response", message: resultResponse({ findings: [passFinding({ file: "../secrets/.env" })] }), valid: false },
  { label: "hidden file", type: "response", message: resultResponse({ findings: [passFinding({ file: ".env" })] }), valid: true },
  { label: "file with trailing newline", type: "response", message: resultResponse({ findings: [passFinding({ file: "src/a.ts\n" })] }), valid: false },
  { label: "line zero", type: "response", message: resultResponse({ findings: [passFinding({ line: 0 })] }), valid: false },
  { label: "fractional line", type: "response", message: resultResponse({ findings: [passFinding({ line: 1.5 })] }), valid: false },
  { label: "string line", type: "response", message: resultResponse({ findings: [passFinding({ line: "1" })] }), valid: false },
  { label: "empty assistantPrompt", type: "response", message: resultResponse({ findings: [passFinding({ assistantPrompt: "" })] }), valid: false },
  { label: "diagnostics not an array", type: "response", message: resultResponse({ diagnostics: "none" }), valid: false },
  { label: "diagnostic extra field", type: "response", message: incompleteResponse({ diagnostics: [{ code: "LGT-COMPAT-X", severity: "warning", message: "m", stack: "..." }] }), valid: false },
  { label: "diagnostic code with space", type: "response", message: incompleteResponse({ diagnostics: [{ code: "bad code", severity: "warning", message: "m" }] }), valid: false },
  { label: "diagnostic severity fatal", type: "response", message: incompleteResponse({ diagnostics: [{ code: "LGT-COMPAT-X", severity: "fatal", message: "m" }] }), valid: false },
  { label: "diagnostic file traversal", type: "response", message: incompleteResponse({ diagnostics: [{ code: "LGT-COMPAT-X", severity: "warning", message: "m", file: "../x" }] }), valid: false },
  { label: "1001-char diagnostic message", type: "response", message: incompleteResponse({ diagnostics: [{ code: "LGT-COMPAT-X", severity: "warning", message: LONG_1001 }] }), valid: false },
  { label: "max findings", type: "response", message: resultResponse({ findings: MANY_FINDINGS }), valid: true },
  { label: "too many findings", type: "response", message: resultResponse({ findings: TOO_MANY_FINDINGS }), valid: false },
  { label: "max diagnostics on incomplete result", type: "response", message: incompleteResponse({ diagnostics: MANY_DIAGNOSTICS }), valid: true },
  { label: "too many diagnostics", type: "response", message: incompleteResponse({ diagnostics: TOO_MANY_DIAGNOSTICS }), valid: false },
  { label: "unexpected response field", type: "response", message: resultResponse({ elapsedMs: 12 }), valid: false },
  { label: "null response", type: "response", message: null, valid: false },
  { label: "array response", type: "response", message: [resultResponse()], valid: false },
];

describe("JSON Schema and TypeScript validators agree", () => {
  for (const testCase of AGREEMENT_CASES) {
    test(`${testCase.valid ? "accepts" : "rejects"} ${testCase.label}`, () => {
      const schemaValid = validateWithSchema(testCase.message);
      const tsResult = testCase.type === "request" ? validateAdapterRequest(testCase.message) : validateAdapterResponse(testCase.message);
      assert.equal(schemaValid, testCase.valid, `schema: ${JSON.stringify(validateWithSchema.errors ?? [], null, 2)}`);
      assert.equal(tsResult.ok, testCase.valid, `typescript: ${JSON.stringify(tsResult.ok ? null : tsResult.issues, null, 2)}`);
    });
  }
});

describe("validateAdapterRequest", () => {
  test("returns a frozen, deep-frozen copy and never mutates the input", () => {
    const raw = runRequest({ config: { nested: { list: [1, 2] } } });
    const snapshot = JSON.parse(JSON.stringify(raw));
    const result = validateAdapterRequest(raw);

    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.deepEqual(result.value, snapshot);
    assert.equal(Object.isFrozen(result.value), true);
    assert.equal(Object.isFrozen(result.value.config), true);
    assert.equal(Object.isFrozen(result.value.config.nested), true);
    assert.equal(Object.isFrozen((result.value.config.nested as { list: unknown[] }).list), true);
    assert.deepEqual(raw, snapshot);
    assert.notEqual(result.value, raw);
  });

  test("reports version, kind, field and unexpected-field issues with precise paths", () => {
    const result = validateAdapterRequest({ ...runRequest(), protocolVersion: "1.0.0", kind: "scan", target: "/abs", timeoutMs: 0, extra: true });
    const issues = issuesOf(result);
    assert.deepEqual(
      issues.map((issue) => [issue.code, issue.path]).sort(),
      [
        ["ADAPTER-PROTOCOL-VERSION", "/protocolVersion"],
        ["ADAPTER-PROTOCOL-KIND", "/kind"],
        ["ADAPTER-PROTOCOL-PATH", "/target"],
        ["ADAPTER-PROTOCOL-FIELD", "/timeoutMs"],
        ["ADAPTER-PROTOCOL-UNEXPECTED-FIELD", "/extra"],
      ].sort(),
    );
    assert.equal(Object.isFrozen(issues), true);
    assert.ok(issues.every((issue) => Object.isFrozen(issue)));
  });

  test("distinguishes path traversal from absolute paths", () => {
    expectIssue(validateAdapterRequest(runRequest({ target: "apps/../secrets" })), "ADAPTER-PROTOCOL-PATH", "/target");
    const traversal = issuesOf(validateAdapterRequest(runRequest({ target: "apps/../secrets" })))[0];
    assert.match(traversal?.message ?? "", /traversal/);
    const absolute = issuesOf(validateAdapterRequest(runRequest({ target: SYNTHETIC_HOME_PATH })))[0];
    assert.equal(absolute?.code, "ADAPTER-PROTOCOL-PATH");
    assert.doesNotMatch(absolute?.message ?? "", /\/home\//);
  });

  test("redacts secrets and absolute paths in echoed values and never echoes unsafe paths", () => {
    const result = validateAdapterRequest(
      runRequest({ kind: SYNTHETIC_LIVE_KEY, protocolVersion: SYNTHETIC_HOME_PATH, target: SYNTHETIC_HOME_PATH }),
    );
    const issues = issuesOf(result);
    const text = JSON.stringify(issues);
    assert.equal(text.includes(SYNTHETIC_LIVE_KEY), false);
    assert.equal(text.includes(SYNTHETIC_HOME_PATH), false);
    assert.equal(
      issues.find((issue) => issue.path === "/kind")?.message,
      'Missing or invalid kind "[REDACTED]"; expected "describe" or "run".',
    );
    assert.equal(
      issues.find((issue) => issue.path === "/protocolVersion")?.message,
      'Unsupported protocolVersion "[REDACTED-PATH]"; this host speaks "0.1.0".',
    );
    const target = issues.find((issue) => issue.path === "/target");
    assert.equal(target?.code, "ADAPTER-PROTOCOL-PATH");
    assert.doesNotMatch(target?.message ?? "", /home|REDACTED/, "unsafe paths are rejected without being echoed");
  });
});

describe("validateAdapterResponse", () => {
  test("returns a frozen sanitized copy and never mutates the input", () => {
    const raw = resultResponse({
      findings: [failFinding({ summary: `token ${SYNTHETIC_LIVE_KEY} seen`, evidence: `read from ${SYNTHETIC_HOME_PATH}` })],
      diagnostics: [{ code: "LGT-COMPAT-NOTE", severity: "info", message: `helper at ${SYNTHETIC_WINDOWS_PATH} skipped` }],
    });
    const snapshot = JSON.parse(JSON.stringify(raw));
    const result = validateAdapterResponse(raw, validatedRequest(runRequest()));

    assert.equal(result.ok, true);
    if (!result.ok) return;
    assert.deepEqual(raw, snapshot);
    assert.equal(Object.isFrozen(result.value), true);
    assert.equal(Object.isFrozen(result.value.adapter), true);
    assert.equal(Object.isFrozen(result.value.findings), true);
    assert.equal(Object.isFrozen(result.value.findings[0]), true);
    assert.equal(Object.isFrozen(result.value.diagnostics), true);

    const finding = result.value.findings[0];
    assert.ok(finding);
    assert.equal(finding.summary, "token [REDACTED] seen");
    assert.equal(finding.evidence, "read from [REDACTED-PATH]");
    assert.equal(result.value.diagnostics[0]?.message, "helper at [REDACTED-PATH] skipped");
    const serialized = JSON.stringify(result.value);
    assert.equal(serialized.includes(SYNTHETIC_LIVE_KEY), false);
    assert.equal(serialized.includes("lgt-compat-user"), false);
    assert.equal(validateWithSchema(JSON.parse(serialized)), true);
  });

  test("rejects unknown versions, kinds, unexpected fields and missing adapters", () => {
    expectIssue(validateAdapterResponse(resultResponse({ protocolVersion: "0.2.0" })), "ADAPTER-PROTOCOL-VERSION", "/protocolVersion");
    expectIssue(validateAdapterResponse(resultResponse({ kind: "stream" })), "ADAPTER-PROTOCOL-KIND", "/kind");
    expectIssue(validateAdapterResponse(resultResponse({ stream: true })), "ADAPTER-PROTOCOL-UNEXPECTED-FIELD", "/stream");
    expectIssue(validateAdapterResponse(resultResponse({ findings: [passFinding({ raw: 1 })] })), "ADAPTER-PROTOCOL-UNEXPECTED-FIELD", "/findings/0/raw");
    expectIssue(validateAdapterResponse(incompleteResponse({ diagnostics: [{ code: "LGT-COMPAT-X", severity: "warning", message: "m", hint: "y" }] })), "ADAPTER-PROTOCOL-UNEXPECTED-FIELD", "/diagnostics/0/hint");
    expectIssue(validateAdapterResponse(resultResponse({ adapter: { ...descriptor(), timeout: 5 } })), "ADAPTER-PROTOCOL-UNEXPECTED-FIELD", "/adapter/timeout");
    expectIssue(validateAdapterResponse("nope"), "ADAPTER-PROTOCOL-TYPE", "/");
    expectIssue(validateAdapterResponse(resultResponse({ findings: [null] })), "ADAPTER-PROTOCOL-TYPE", "/findings/0");
  });

  test("rejects malformed findings and diagnostics with indexed paths", () => {
    const result = validateAdapterResponse(
      incompleteResponse({
        findings: [
          failFinding({ severity: "low" }),
          { ...passFinding(), line: 0 },
          passFinding({ file: "../secrets/.env" }),
          passFinding({ file: SYNTHETIC_HOME_PATH }),
        ],
        diagnostics: [{ code: "bad code", severity: "fatal", message: "" }],
      }),
    );
    const pairs = issuesOf(result).map((issue) => [issue.code, issue.path]);
    assert.ok(pairs.some(([code, path]) => code === "ADAPTER-PROTOCOL-FIELD" && path === "/findings/0/severity"));
    assert.ok(pairs.some(([code, path]) => code === "ADAPTER-PROTOCOL-FIELD" && path === "/findings/1/line"));
    assert.ok(pairs.some(([code, path]) => code === "ADAPTER-PROTOCOL-PATH" && path === "/findings/2/file"));
    assert.ok(pairs.some(([code, path]) => code === "ADAPTER-PROTOCOL-PATH" && path === "/findings/3/file"));
    assert.ok(pairs.some(([code, path]) => code === "ADAPTER-PROTOCOL-FIELD" && path === "/diagnostics/0/code"));
    assert.ok(pairs.some(([code, path]) => code === "ADAPTER-PROTOCOL-FIELD" && path === "/diagnostics/0/severity"));
    assert.ok(pairs.some(([code, path]) => code === "ADAPTER-PROTOCOL-FIELD" && path === "/diagnostics/0/message"));
    assert.equal(JSON.stringify(issuesOf(result)).includes("/home/"), false);
  });

  test("rejects status inconsistencies fail-closed", () => {
    expectIssue(validateAdapterResponse(resultResponse({ findings: [] })), "ADAPTER-PROTOCOL-STATUS", "/findings");
    expectIssue(validateAdapterResponse(resultResponse({ findings: [passFinding({ status: "skipped" })] })), "ADAPTER-PROTOCOL-STATUS", "/findings");
    expectIssue(validateAdapterResponse(resultResponse({ diagnostics: [{ code: "LGT-COMPAT-X", severity: "error", message: "m" }] })), "ADAPTER-PROTOCOL-STATUS", "/diagnostics");
    expectIssue(validateAdapterResponse(incompleteResponse({ diagnostics: [] })), "ADAPTER-PROTOCOL-STATUS", "/diagnostics");
    expectIssue(validateAdapterResponse(skippedResponse({ findings: [passFinding()] })), "ADAPTER-PROTOCOL-STATUS", "/findings");
    expectIssue(validateAdapterResponse(skippedResponse({ diagnostics: [] })), "ADAPTER-PROTOCOL-STATUS", "/diagnostics");
    expectIssue(validateAdapterResponse(resultResponse({ status: "error", findings: [failFinding()], diagnostics: [{ code: "LGT-COMPAT-X", severity: "error", message: "m" }] })), "ADAPTER-PROTOCOL-STATUS", "/findings");
    expectIssue(validateAdapterResponse(resultResponse({ status: "error", findings: [], diagnostics: [] })), "ADAPTER-PROTOCOL-STATUS", "/diagnostics");
    expectIssue(validateAdapterResponse(describeResponse({ findings: [passFinding()] })), "ADAPTER-PROTOCOL-STATUS", "/findings");
    expectIssue(validateAdapterResponse(describeResponse({ status: "incomplete" })), "ADAPTER-PROTOCOL-STATUS", "/status");
    expectIssue(validateAdapterResponse(errorResponse({ status: "ok" }), validatedRequest(runRequest())), "ADAPTER-PROTOCOL-STATUS", "/status");
  });

  test("enforces adapter-prefixed rule IDs so built-in rule IDs cannot be spoofed", () => {
    for (const ruleId of ["RLS-01", "SEC-01", "CFG-OFFLINE", "EXT-OTHER-TOOL-01", "EXT-LGT-COMPAT-REFERENCE"]) {
      expectIssue(validateAdapterResponse(resultResponse({ findings: [passFinding({ ruleId })] })), "ADAPTER-PROTOCOL-RULE-ID", "/findings/0/ruleId");
    }
    assert.equal(validateAdapterResponse(resultResponse({ findings: [passFinding({ ruleId: `${PREFIX}-A` })] })).ok, true);
  });

  test("matches the response kind to the request kind", () => {
    expectIssue(validateAdapterResponse(resultResponse(), validatedRequest(describeRequest())), "ADAPTER-PROTOCOL-KIND", "/kind");
    expectIssue(validateAdapterResponse(errorResponse(), validatedRequest(describeRequest())), "ADAPTER-PROTOCOL-KIND", "/kind");
    expectIssue(validateAdapterResponse(describeResponse(), validatedRequest(runRequest())), "ADAPTER-PROTOCOL-KIND", "/kind");
    assert.equal(validateAdapterResponse(describeResponse(), validatedRequest(describeRequest())).ok, true);
    assert.equal(validateAdapterResponse(resultResponse(), validatedRequest(runRequest())).ok, true);
    assert.equal(validateAdapterResponse(errorResponse(), validatedRequest(runRequest())).ok, true);
    assert.equal(validateAdapterResponse(describeResponse()).ok, true, "without a request, kind matching is not evaluated");
  });

  test("offline: true refuses adapters that declare requiresNetwork: true", () => {
    for (const response of [
      describeResponse({ adapter: descriptor({ requiresNetwork: true }) }),
      resultResponse({ adapter: descriptor({ requiresNetwork: true }) }),
      errorResponse({ adapter: descriptor({ requiresNetwork: true }) }),
    ]) {
      expectIssue(validateAdapterResponse(response, validatedRequest(runRequest({ offline: true }))), "ADAPTER-PROTOCOL-OFFLINE-NETWORK", "/adapter/requiresNetwork");
      expectIssue(validateAdapterResponse(response, validatedRequest(describeRequest({ offline: true }))), "ADAPTER-PROTOCOL-OFFLINE-NETWORK", "/adapter/requiresNetwork");
    }
    assert.equal(validateAdapterResponse(resultResponse({ adapter: descriptor({ requiresNetwork: true }) }), validatedRequest(runRequest({ offline: false }))).ok, true);
    assert.equal(validateAdapterResponse(resultResponse({ adapter: descriptor({ requiresNetwork: true }) })).ok, true, "without a request, offline is not evaluated");
  });

  test("offline: true refuses network evidence in findings", () => {
    for (const evidenceKind of ["http-status", "live-database"]) {
      const result = validateAdapterResponse(
        resultResponse({ findings: [passFinding(), failFinding({ evidenceKind })] }),
        validatedRequest(runRequest({ offline: true })),
      );
      expectIssue(result, "ADAPTER-PROTOCOL-OFFLINE-EVIDENCE", "/findings/1/evidenceKind");
      assert.equal(validateAdapterResponse(resultResponse({ findings: [failFinding({ evidenceKind })] }), validatedRequest(runRequest({ offline: false }))).ok, true);
    }
    for (const evidenceKind of ["external-scanner", "static-sql", "secret-scan", "configuration"]) {
      assert.equal(validateAdapterResponse(resultResponse({ findings: [failFinding({ evidenceKind })] }), validatedRequest(runRequest({ offline: true }))).ok, true);
    }
  });
});

describe("redactAbsolutePaths", () => {
  test("masks POSIX and Windows absolute paths but keeps URLs and prose", () => {
    assert.equal(redactAbsolutePaths(`failed to read ${SYNTHETIC_HOME_PATH}: EACCES`), "failed to read [REDACTED-PATH]: EACCES");
    assert.equal(redactAbsolutePaths(`out=/tmp/lgt-compat/report.json`), "out=[REDACTED-PATH]");
    assert.equal(redactAbsolutePaths(`loaded from ${SYNTHETIC_WINDOWS_PATH}\\app.ts`), "loaded from [REDACTED-PATH]");
    assert.equal(redactAbsolutePaths("and/or read/write 1/2"), "and/or read/write 1/2");
    assert.equal(redactAbsolutePaths("see https://luregate.dev/docs/adapter-protocol for details"), "see https://luregate.dev/docs/adapter-protocol for details");
    assert.equal(redactAbsolutePaths("src/app.ts and .env are relative"), "src/app.ts and .env are relative");
  });
});

describe("convertAdapterResponseToFindings", () => {
  test("describe responses convert to no findings", () => {
    assert.deepEqual(convertAdapterResponseToFindings(validatedResponse(describeResponse())), []);
  });

  test("ok results map adapter findings to attributed scanner findings with provenance", () => {
    const response = validatedResponse(resultResponse({ findings: [passFinding(), failFinding({ evidenceKind: "static-sql" })] }), validatedRequest(runRequest()));
    const findings = convertAdapterResponseToFindings(response);

    assert.equal(findings.length, 2);
    const [pass, fail] = findings as [FindingLike, FindingLike];
    assert.equal(pass.ruleId, `${PREFIX}-OK`);
    assert.equal(pass.category, "scanner");
    assert.equal(pass.sourceTool, ADAPTER_ID);
    assert.equal(pass.evidenceKind, "external-scanner");
    assert.equal(pass.status, "pass");
    assert.equal(pass.file, "src/app.ts");
    assert.equal(pass.line, 1);
    assert.equal(pass.assistantPrompt, undefined);
    assert.equal(fail.evidenceKind, "static-sql");
    assert.equal(fail.assistantPrompt, "Remove the lgt-compat-marker line.");
    assert.match(fail.evidence, /^Reported by external adapter "lgt-compat-reference" 0\.1\.0 via protocol 0\.1\.0\. Luregate validated the response shape only/);
    assert.ok(fail.evidence.endsWith("src/app.ts:1 -> redacted ***"));
  });

  test("non-ok statuses add a visible marker finding that never passes", () => {
    const incomplete = convertAdapterResponseToFindings(validatedResponse(incompleteResponse()));
    assert.equal(incomplete.length, 3);
    const incompleteMarker = incomplete[2];
    assert.equal(incompleteMarker?.ruleId, `${PREFIX}-ADAPTER-INCOMPLETE`);
    assert.equal(incompleteMarker?.status, "incomplete");
    assert.equal(incompleteMarker?.severity, "high");
    assert.equal(incompleteMarker?.sourceTool, ADAPTER_ID);
    assert.match(incompleteMarker?.summary ?? "", /^LGT-COMPAT-TOOL-MISSING: optional helper binary not found/);

    const skipped = convertAdapterResponseToFindings(validatedResponse(skippedResponse()));
    assert.equal(skipped.length, 1);
    assert.equal(skipped[0]?.ruleId, `${PREFIX}-ADAPTER-SKIPPED`);
    assert.equal(skipped[0]?.status, "skipped");
    assert.equal(skipped[0]?.severity, "info");

    const runError = convertAdapterResponseToFindings(validatedResponse(resultResponse({ status: "error", findings: [], diagnostics: [{ code: "LGT-COMPAT-CRASH", severity: "error", message: "helper exited 139" }] })));
    assert.equal(runError.length, 1);
    assert.equal(runError[0]?.ruleId, `${PREFIX}-ADAPTER-ERROR`);
    assert.equal(runError[0]?.status, "incomplete");
    assert.match(runError[0]?.title ?? "", /failed during the run/);

    const rejected = convertAdapterResponseToFindings(validatedResponse(errorResponse()));
    assert.equal(rejected.length, 1);
    assert.equal(rejected[0]?.ruleId, `${PREFIX}-ADAPTER-ERROR`);
    assert.match(rejected[0]?.title ?? "", /rejected the request/);
    assert.match(rejected[0]?.summary ?? "", /^LGT-COMPAT-BAD-CONFIG: /);
  });

  test("converted findings keep fail-closed verdicts in a CheckReport that validates against the published schema", () => {
    const incompleteOnly = incompleteResponse({
      findings: [
        {
          ruleId: `${PREFIX}-TOOL-MISSING`,
          status: "incomplete",
          severity: "high",
          title: "Optional helper binary not installed",
          summary: "Half of the target was not scanned.",
          evidence: "helper binary lgt-compat-helper was not found on PATH.",
        },
      ],
    });
    const scenarios = [
      { label: "ok with a fail finding", response: resultResponse({ findings: [passFinding(), failFinding()] }), expected: "fail" },
      { label: "ok with pass only", response: resultResponse(), expected: "pass" },
      { label: "incomplete without violations", response: incompleteOnly, expected: "incomplete" },
      { label: "incomplete with a confirmed violation still fails", response: incompleteResponse(), expected: "fail" },
      { label: "skipped", response: skippedResponse(), expected: "incomplete" },
      { label: "error", response: errorResponse(), expected: "incomplete" },
    ] as const;
    for (const scenario of scenarios) {
      const report = buildReport({
        projectName: "adapter-protocol-test",
        targetDir: "/workspace/adapter-protocol-test",
        findings: convertAdapterResponseToFindings(validatedResponse(scenario.response, validatedRequest(runRequest()))),
      });
      assert.equal(report.overallStatus, scenario.expected, scenario.label);
      assert.equal(validateCheckReport(JSON.parse(JSON.stringify(report))), true, scenario.label);
    }
  });
});

interface FindingLike {
  ruleId: string;
  category: string;
  status: string;
  severity: string;
  sourceTool?: string;
  evidenceKind?: string;
  file?: string;
  line?: number;
  evidence: string;
  assistantPrompt?: string;
  summary: string;
  title: string;
}

describe("JSON-lines framing", () => {
  test("parseAdapterJsonLine accepts one object per line and round-trips with formatAdapterJsonLine", () => {
    const request = validatedRequest(runRequest({ config: { mode: "fast" } }));
    const frame = formatAdapterJsonLine(request);
    assert.equal(frame.endsWith("\n"), true);
    assert.equal(frame.includes("\n"), true);
    assert.equal(frame.trimEnd().includes("\n"), false, "a frame is exactly one line");
    const parsed = parseAdapterJsonLine(frame);
    assert.equal(parsed.ok, true);
    if (!parsed.ok) return;
    assert.deepEqual(parsed.value, JSON.parse(JSON.stringify(request)));
    assert.equal(validateAdapterRequest(parsed.value).ok, true);

    const response = validatedResponse(resultResponse());
    const parsedResponse = parseAdapterJsonLine(`\r\n${formatAdapterJsonLine(response).trim()}\r\n`);
    assert.equal(parsedResponse.ok, true);
    assert.equal(validateAdapterJsonLineToResponse(parsedResponse).ok, true);
  });

  test("parseAdapterJsonLine fails closed on empty, oversized, malformed and non-object frames", () => {
    assert.equal(parseAdapterJsonLine("").ok, false);
    assert.equal(parseAdapterJsonLine("   \n").ok, false);
    assert.equal(parseAdapterJsonLine("[]").ok, false);
    assert.equal(parseAdapterJsonLine("null").ok, false);
    assert.equal(parseAdapterJsonLine("\"run\"").ok, false);
    assert.equal(parseAdapterJsonLine("{not json").ok, false);
    assert.equal(parseAdapterJsonLine("x".repeat(64), 32).ok, false);
    assert.equal(parseAdapterJsonLine(`${"x".repeat(ADAPTER_PROTOCOL_MAX_LINE_BYTES)} {}`).ok, false);
    assert.equal(parseAdapterJsonLine("{}").ok, true, "an empty object parses; validators reject it afterwards");
  });

  test("parse errors never echo raw snippets or secrets", () => {
    const parsed = parseAdapterJsonLine(`{"kind": "run", "token": "${SYNTHETIC_LIVE_KEY}"`);
    assert.equal(parsed.ok, false);
    if (parsed.ok) return;
    assert.equal(parsed.error.includes(SYNTHETIC_LIVE_KEY), false);
    assert.equal(parsed.error.includes("token"), false);
    assert.match(parsed.error, /not valid JSON/);
  });

  test("formatAdapterJsonLine rejects non-object messages", () => {
    assert.throws(() => formatAdapterJsonLine(null as unknown as AdapterRequest), /plain object/);
    assert.throws(() => formatAdapterJsonLine([] as unknown as AdapterResponse), /plain object/);
  });
});

function validateAdapterJsonLineToResponse(parsed: { ok: true; value: unknown }): AdapterResponseValidationResult {
  return validateAdapterResponse(parsed.value);
}

describe("executeAdapterCompatibilitySuite", () => {
  test("the reference adapter passes all six cases and receives frozen offline requests", async () => {
    const seen: AdapterRequest[] = [];
    const report = await executeAdapterCompatibilitySuite((request) => {
      seen.push(request);
      return createReferenceAdapter()(request);
    }, FULL_FIXTURE);

    assert.equal(report.protocolVersion, ADAPTER_PROTOCOL_VERSION);
    assert.equal(report.adapterId, ADAPTER_ID);
    assert.equal(report.ok, true, JSON.stringify(report, null, 2));
    assert.deepEqual(
      report.cases.map((c) => c.id),
      ["describe", "offline", "run-ok", "run-incomplete", "run-skipped", "secret-leak"],
    );
    assert.deepEqual(report.cases.map((c) => c.status), ["ok", "ok", "ok", "incomplete", "skipped", null]);
    assert.ok(report.cases.every((c) => c.ok && c.issues.length === 0));
    assert.equal(Object.isFrozen(report), true);
    assert.equal(Object.isFrozen(report.cases), true);

    assert.equal(seen.length, 5);
    for (const request of seen) {
      assert.equal(request.offline, true);
      assert.equal(request.timeoutMs, 5000);
      assert.equal(request.target, ".");
      assert.equal(request.protocolVersion, "0.1.0");
      assert.equal(Object.isFrozen(request), true);
      assert.equal(Object.isFrozen(request.config), true);
    }
    assert.equal(seen[0]?.kind, "describe");
    assert.equal(seen[1]?.kind, "describe");
    assert.equal(seen[2]?.config.scenario, "ok");
    assert.equal(seen[3]?.config.scenario, "incomplete");
    assert.equal(seen[4]?.config.scenario, "skipped");
  });

  test("omits the incomplete and skipped cases when no fixture config triggers them", async () => {
    const report = await executeAdapterCompatibilitySuite(createReferenceAdapter());
    assert.equal(report.ok, true);
    assert.deepEqual(report.cases.map((c) => c.id), ["describe", "offline", "run-ok", "secret-leak"]);
  });

  test("forwards fixture target, timeout and describe config", async () => {
    const seen: AdapterRequest[] = [];
    const report = await executeAdapterCompatibilitySuite((request) => {
      seen.push(request);
      return createReferenceAdapter()(request);
    }, { target: "apps/web", timeoutMs: 1234, describeConfig: { probe: true } });

    assert.equal(report.ok, true);
    assert.ok(seen.every((request) => request.target === "apps/web" && request.timeoutMs === 1234));
    assert.deepEqual(seen[0]?.config, { probe: true });
  });

  test("supports asynchronous handlers", async () => {
    const report = await executeAdapterCompatibilitySuite(async (request) => {
      await new Promise((resolve) => setTimeout(resolve, 1));
      return createReferenceAdapter()(request);
    }, FULL_FIXTURE);
    assert.equal(report.ok, true);
    assert.equal(report.adapterId, ADAPTER_ID);
  });

  test("a wrong protocol version fails every exchange and leaves adapterId null", async () => {
    const report = await executeAdapterCompatibilitySuite(defective((response) => { response.protocolVersion = "0.2.0"; }), FULL_FIXTURE);
    assert.equal(report.ok, false);
    assert.equal(report.adapterId, null);
    for (const id of ["describe", "offline", "run-ok", "run-incomplete", "run-skipped"] as const) {
      expectCaseFailure(report, id, "ADAPTER-PROTOCOL-VERSION");
    }
    assert.equal(caseById(report, "secret-leak").ok, true);
  });

  test("a network-requiring adapter is refused under offline: true", async () => {
    const report = await executeAdapterCompatibilitySuite(defective((response) => {
      response.adapter = descriptor({ requiresNetwork: true });
    }), FULL_FIXTURE);
    assert.equal(report.ok, false);
    for (const id of ["describe", "offline", "run-ok", "run-incomplete", "run-skipped"] as const) {
      expectCaseFailure(report, id, "ADAPTER-PROTOCOL-OFFLINE-NETWORK");
    }
  });

  test("a response that leaks a secret fails secret-leak while the sanitized exchange still validates", async () => {
    const report = await executeAdapterCompatibilitySuite(defective((response) => {
      if (response.kind === "result") {
        response.findings = [failFinding({ evidence: `match: ${SYNTHETIC_LIVE_KEY}` })];
      }
    }), { runConfig: { scenario: "ok" } });

    assert.equal(report.ok, false);
    const leak = caseById(report, "secret-leak");
    assert.equal(leak.ok, false);
    assert.ok(leak.issues.every((issue) => issue.code === "ADAPTER-PROTOCOL-SECRET-LEAK"));
    assert.equal(JSON.stringify(report).includes(SYNTHETIC_LIVE_KEY), false);
    assert.equal(caseById(report, "run-ok").ok, true);
  });

  test("a handler that throws fails every exchange without breaking the suite", async () => {
    const report = await executeAdapterCompatibilitySuite(() => {
      throw new Error(`boom at ${SYNTHETIC_HOME_PATH}`);
    }, FULL_FIXTURE);
    assert.equal(report.ok, false);
    assert.equal(report.adapterId, null);
    for (const id of ["describe", "offline", "run-ok", "run-incomplete", "run-skipped"] as const) {
      expectCaseFailure(report, id, "ADAPTER-PROTOCOL-HANDLER");
    }
    assert.equal(JSON.stringify(report).includes("/home/"), false);
  });

  test("a handler that never answers is bounded by the fixture timeout", async () => {
    const report = await executeAdapterCompatibilitySuite(() => new Promise<unknown>(() => {}), {
      timeoutMs: 20,
      runConfig: { scenario: "ok" },
    });
    assert.equal(report.ok, false);
    for (const id of ["describe", "offline", "run-ok"] as const) {
      expectCaseFailure(report, id, "ADAPTER-PROTOCOL-TIMEOUT");
    }
    assert.ok(report.cases.every((c) => c.issues.every((issue) => /20 ms/.test(issue.message))));
  });

  test("a handler returning undefined or garbage fails with type issues", async () => {
    const undefinedReport = await executeAdapterCompatibilitySuite(() => undefined, { runConfig: {} });
    expectCaseFailure(undefinedReport, "describe", "ADAPTER-PROTOCOL-TYPE");

    const garbageReport = await executeAdapterCompatibilitySuite(() => "ok", { runConfig: {} });
    expectCaseFailure(garbageReport, "run-ok", "ADAPTER-PROTOCOL-TYPE");
  });

  test("unexpected statuses, missing diagnostics, traversal, spoofed rule IDs and extra fields each fail the right case", async () => {
    const wrongStatus = await executeAdapterCompatibilitySuite(defective((response, request) => {
      if (response.kind === "result" && request.config.scenario === "ok") return skippedResponse();
    }), { runConfig: { scenario: "ok" } });
    expectCaseFailure(wrongStatus, "run-ok", "ADAPTER-PROTOCOL-STATUS");
    assert.deepEqual(
      caseById(wrongStatus, "run-ok").issues.map((issue) => issue.message),
      ['Case "run-ok" expected status "ok", received "skipped".'],
    );

    const silentIncomplete = await executeAdapterCompatibilitySuite(defective((response) => {
      if (response.kind === "result") response.diagnostics = [];
    }), { incompleteConfig: { scenario: "incomplete" } });
    expectCaseFailure(silentIncomplete, "run-incomplete", "ADAPTER-PROTOCOL-STATUS");

    const traversal = await executeAdapterCompatibilitySuite(defective((response) => {
      if (response.kind === "result" && Array.isArray(response.findings)) {
        const [first] = response.findings as Array<Record<string, unknown>>;
        if (first) first.file = "../secrets/.env";
      }
    }), { runConfig: { scenario: "ok" } });
    expectCaseFailure(traversal, "run-ok", "ADAPTER-PROTOCOL-PATH");

    const spoofed = await executeAdapterCompatibilitySuite(defective((response) => {
      if (response.kind === "result" && Array.isArray(response.findings)) {
        const [first] = response.findings as Array<Record<string, unknown>>;
        if (first) first.ruleId = "RLS-01";
      }
    }), { runConfig: { scenario: "ok" } });
    expectCaseFailure(spoofed, "run-ok", "ADAPTER-PROTOCOL-RULE-ID");

    const extraField = await executeAdapterCompatibilitySuite(defective((response) => {
      response.elapsedMs = 3;
    }), { runConfig: { scenario: "ok" } });
    expectCaseFailure(extraField, "describe", "ADAPTER-PROTOCOL-UNEXPECTED-FIELD");

    const skippedWithFindings = await executeAdapterCompatibilitySuite(defective((response) => {
      if (response.kind === "result" && response.status === "skipped") response.findings = [passFinding()];
    }), { skippedConfig: { scenario: "skipped" } });
    expectCaseFailure(skippedWithFindings, "run-skipped", "ADAPTER-PROTOCOL-STATUS");
    assert.equal(caseById(skippedWithFindings, "run-ok").ok, true);
  });
});
