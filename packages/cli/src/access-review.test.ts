import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, test } from "node:test";
import { pathToFileURL } from "node:url";
import {
  ACCESS_RULE_CONFIRMATION_SECTIONS,
  previewAccessRule,
  validateApprovedAccessRule,
  type DraftAccessRule,
} from "@luregate/core";
import {
  MAX_ACCESS_RULE_BYTES,
  runAccessReview,
  type AccessReviewJsonReport,
} from "./access-review.js";

const MODULE_URL = pathToFileURL(resolve(import.meta.dirname, "./access-review.js")).href;
const REPO_ROOT = resolve(import.meta.dirname, "../../..");
const DEMO_RULE_PATH = resolve(REPO_ROOT, "examples/demo-invoices/access-rule.json");

const ALICE_USER_ID = "11111111-1111-1111-1111-111111111111";
const BOB_USER_ID = "22222222-2222-2222-2222-222222222222";
const ALICE_RECORD_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_RECORD_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

interface SubprocessResult {
  status: number | null;
  stdout: string;
  stderr: string;
}

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function buildCompleteDraft(): DraftAccessRule {
  return {
    schemaVersion: "0.1.0",
    ruleId: "invoices-read-candidate",
    status: "draft",
    operation: "read",
    resource: {
      name: "invoices",
      schema: "public",
      table: "invoices",
      idColumn: "id",
      ownerColumn: "user_id",
    },
    api: {
      method: "GET",
      path: "/api/invoices",
      collectionKey: "invoices",
      allowedFields: ["id", "reference", "amount_cents"],
      protectedFields: ["user_id"],
    },
    identities: [
      {
        id: "alice",
        kind: "authenticated",
        dbRole: "authenticated",
        userId: ALICE_USER_ID,
      },
      {
        id: "bob",
        kind: "authenticated",
        dbRole: "authenticated",
        userId: BOB_USER_ID,
      },
      {
        id: "visitor",
        kind: "anonymous",
        dbRole: "anon",
      },
    ],
    records: [
      { id: ALICE_RECORD_ID, ownerIdentityId: "alice" },
      { id: BOB_RECORD_ID, ownerIdentityId: "bob" },
    ],
    expectations: [
      {
        identityId: "alice",
        database: { expectedRowIds: [ALICE_RECORD_ID] },
        api: { expectedStatus: 200, expectedRowIds: [ALICE_RECORD_ID] },
      },
      {
        identityId: "bob",
        database: { expectedRowIds: [BOB_RECORD_ID] },
        api: { expectedStatus: 200, expectedRowIds: [BOB_RECORD_ID] },
      },
      {
        identityId: "visitor",
        database: { expectedRowIds: [] },
        api: { expectedStatus: 401, expectedRowIds: [] },
      },
    ],
    source: {
      kind: "human-authored",
      schemaFiles: ["supabase/seed.sql"],
      derivedFromPolicyOrResponse: false,
    },
    approval: null,
    pendingConfirmations: [...ACCESS_RULE_CONFIRMATION_SECTIONS],
  };
}

function buildIncompleteDraft(): DraftAccessRule {
  return previewAccessRule({
    ruleId: "invoices-preview-draft",
    schema: {
      schema: "public",
      table: "invoices",
      columns: ["id", "user_id", "reference", "amount_cents"],
      policies: [
        {
          name: "allow_all_read",
          command: "SELECT",
          roles: ["authenticated"],
          usingExpr: "true",
        },
      ],
      sourceFile: "supabase/migrations/001_invoices.sql",
    },
    route: {
      method: "GET",
      path: "/api/invoices",
      collectionKey: "invoices",
      responseFields: ["id", "reference", "amount_cents"],
      observedStatuses: [200],
      sourceFile: "app/api/invoices/route.ts",
    },
  }).rule;
}

function runInSubprocess(cwd: string, args: string[]): SubprocessResult {
  const script = [
    `import { runAccessReview } from ${JSON.stringify(MODULE_URL)};`,
    `const code = await runAccessReview(JSON.parse(process.argv[1]));`,
    `process.exitCode = code;`,
  ].join("\n");
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) env[k] = v;
  }
  env.NO_COLOR = "1";
  const res = spawnSync(process.execPath, ["--input-type=module", "-e", script, JSON.stringify(args)], {
    cwd,
    env,
    encoding: "utf8",
    // Closed stdin verifies the handler is strictly non-interactive.
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null, `Subprocess killed by signal ${res.signal}`);
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function assertContractHeader(report: AccessReviewJsonReport, exitCode: 0 | 2): void {
  assert.equal(report.contractVersion, "1.0");
  assert.equal(report.command, "rule review");
  assert.equal(report.exitCode, exitCode);
  assert.equal(report.outcome, exitCode === 0 ? "ok" : "error");
  assert.deepEqual(report.guarantees, {
    nonInteractive: true,
    localOnly: true,
    derivedFromPolicyOrResponse: false,
    overwritesPrevented: true,
    rawErrorsIncluded: false,
    invalidDataIncluded: false,
  });
}

function assertNoLeaks(text: string, canaries: string[]): void {
  for (const canary of canaries) {
    assert.equal(text.includes(canary), false, `Output leaked forbidden value: ${canary}`);
  }
}

describe("runAccessReview (demo & complete draft positive flows)", () => {
  test("reviews examples/demo-invoices/access-rule.json in JSON and text with closed stdin and no write", () => {
    const dir = makeTempDir("lg-review-demo-");
    try {
      const demoBytes = readFileSync(DEMO_RULE_PATH);
      writeFileSync(join(dir, "access-rule.json"), demoBytes);

      const jsonRes = runInSubprocess(dir, ["--file", "access-rule.json", "--json"]);
      assert.equal(jsonRes.status, 0);
      assert.equal(jsonRes.stderr, "");
      const report = JSON.parse(jsonRes.stdout) as AccessReviewJsonReport;
      assertContractHeader(report, 0);
      assert.equal(report.mode, "review");
      assert.equal(report.file, "access-rule.json");
      assert.equal(report.ruleId, "demo-invoices-read");
      assert.equal(report.schemaVersion, "0.1.0");
      assert.equal(report.inputStatus, "approved");
      assert.equal(report.approvable, true);
      assert.equal(report.saved, false);
      assert.equal(report.savedPath, null);
      assert.equal(report.persistedApproval, false);
      assert.equal(report.approval, null);
      assert.deepEqual(report.pendingConfirmations, []);
      assert.deepEqual(report.existingApproval, {
        confirmedBy: "synthetic-demo-reviewer",
        confirmedAt: "2026-12-20T00:00:00Z",
        confirmationSource: "explicit-human",
        confirmedSections: [...ACCESS_RULE_CONFIRMATION_SECTIONS],
      });
      assert.equal(report.candidateValidation.valid, true);
      assert.equal(report.candidateValidation.issueCount, 0);
      assert.deepEqual(report.diagnostics, []);
      assert.deepEqual(
        report.sections.map((s) => s.section),
        [...ACCESS_RULE_CONFIRMATION_SECTIONS],
      );
      assert.ok(report.sections.every((s) => s.complete && s.confirmed));

      const textRes = runInSubprocess(dir, ["--file", "./access-rule.json"]);
      assert.equal(textRes.status, 0);
      assert.equal(textRes.stderr, "");
      for (const section of ACCESS_RULE_CONFIRMATION_SECTIONS) {
        assert.match(textRes.stdout, new RegExp(section));
      }
      assert.match(textRes.stdout, /No file was written and no persistent approval was created/);
      assert.deepEqual(readFileSync(join(dir, "access-rule.json")), demoBytes);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("reviews a complete manually filled draft without simulating persistent approval or writing files", () => {
    const dir = makeTempDir("lg-review-draft-");
    try {
      const draft = buildCompleteDraft();
      const draftText = `${JSON.stringify(draft, null, 2)}\n`;
      writeFileSync(join(dir, "draft.json"), draftText);

      const res = runInSubprocess(dir, ["--file", "draft.json", "--json"]);
      assert.equal(res.status, 0);
      assert.equal(res.stderr, "");
      const report = JSON.parse(res.stdout) as AccessReviewJsonReport;
      assertContractHeader(report, 0);
      assert.equal(report.mode, "review");
      assert.equal(report.inputStatus, "draft");
      assert.equal(report.approvable, true);
      assert.equal(report.saved, false);
      assert.equal(report.savedPath, null);
      assert.equal(report.persistedApproval, false);
      assert.equal(report.approval, null);
      assert.equal(report.existingApproval, null);
      assert.deepEqual(report.pendingConfirmations, [...ACCESS_RULE_CONFIRMATION_SECTIONS]);
      assert.equal(report.candidateValidation.valid, true);
      assert.equal(report.sections.length, 6);
      assert.ok(report.sections.every((s) => s.complete && !s.confirmed));
      assert.equal(readFileSync(join(dir, "draft.json"), "utf8"), draftText);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("saves an approved rule with current confirmedAt only when all 3 confirmation flags are provided", () => {
    const dir = makeTempDir("lg-review-save-");
    try {
      const draft = buildCompleteDraft();
      const draftText = `${JSON.stringify(draft, null, 2)}\n`;
      writeFileSync(join(dir, "draft.json"), draftText);

      const beforeMs = Date.now();
      const res = runInSubprocess(dir, [
        "--json",
        "--save=approved/invoices.json",
        "--reviewer=Alice Reviewer",
        "--confirm",
        "--file=draft.json",
      ]);
      const afterMs = Date.now();

      assert.equal(res.status, 0);
      assert.equal(res.stderr, "");
      const report = JSON.parse(res.stdout) as AccessReviewJsonReport;
      assertContractHeader(report, 0);
      assert.equal(report.mode, "confirm-save");
      assert.equal(report.inputStatus, "draft");
      assert.equal(report.approvable, true);
      assert.equal(report.saved, true);
      assert.equal(report.savedPath, "approved/invoices.json");
      assert.equal(report.persistedApproval, true);
      assert.deepEqual(report.pendingConfirmations, []);
      assert.ok(report.approval);
      assert.equal(report.approval.status, "approved");
      assert.equal(report.approval.confirmedBy, "Alice Reviewer");
      assert.equal(report.approval.confirmationSource, "explicit-human");
      assert.deepEqual(report.approval.confirmedSections, [...ACCESS_RULE_CONFIRMATION_SECTIONS]);

      const confirmedMs = Date.parse(report.approval.confirmedAt);
      assert.ok(Number.isFinite(confirmedMs));
      assert.ok(confirmedMs >= beforeMs - 1000 && confirmedMs <= afterMs + 1000);
      assert.ok(report.sections.every((s) => s.complete && s.confirmed));

      const savedRaw = readFileSync(join(dir, "approved/invoices.json"), "utf8");
      const savedObj = JSON.parse(savedRaw) as unknown;
      const validated = validateApprovedAccessRule(savedObj);
      assert.equal(validated.valid, true);
      assert.equal(validated.rule?.approval.confirmedBy, "Alice Reviewer");
      assert.equal(validated.rule?.approval.confirmedAt, report.approval.confirmedAt);
      assert.equal(readFileSync(join(dir, "draft.json"), "utf8"), draftText);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("re-confirms demo rule into a new file without modifying the original", () => {
    const dir = makeTempDir("lg-review-demo-save-");
    try {
      const demoBytes = readFileSync(DEMO_RULE_PATH);
      writeFileSync(join(dir, "demo.json"), demoBytes);

      const res = runInSubprocess(dir, [
        "--file",
        "demo.json",
        "--confirm",
        "--reviewer",
        "Maintainer Example",
        "--save",
        "demo-confirmed.json",
        "--json",
      ]);
      assert.equal(res.status, 0);
      assert.equal(res.stderr, "");
      const report = JSON.parse(res.stdout) as AccessReviewJsonReport;
      assertContractHeader(report, 0);
      assert.equal(report.saved, true);
      assert.equal(report.savedPath, "demo-confirmed.json");
      assert.equal(report.persistedApproval, true);
      assert.equal(report.approval?.confirmedBy, "Maintainer Example");
      assert.equal(report.existingApproval?.confirmedBy, "synthetic-demo-reviewer");
      assert.deepEqual(readFileSync(join(dir, "demo.json")), demoBytes);

      const validated = validateApprovedAccessRule(
        JSON.parse(readFileSync(join(dir, "demo-confirmed.json"), "utf8")),
      );
      assert.equal(validated.valid, true);
      assert.notEqual(validated.rule?.approval.confirmedAt, "2026-12-20T00:00:00Z");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("runAccessReview (negative cases, security boundaries, no writes)", () => {
  test("incomplete draft presents all 6 sections, returns exit 2, and never writes", () => {
    const dir = makeTempDir("lg-review-incomplete-");
    try {
      writeFileSync(join(dir, "preview.json"), JSON.stringify(buildIncompleteDraft(), null, 2));

      const reviewRes = runInSubprocess(dir, ["--file", "preview.json", "--json"]);
      assert.equal(reviewRes.status, 2);
      assert.equal(reviewRes.stderr, "");
      const report = JSON.parse(reviewRes.stdout) as AccessReviewJsonReport;
      assertContractHeader(report, 2);
      assert.equal(report.error?.code, "RULE_NOT_APPROVABLE");
      assert.equal(report.approvable, false);
      assert.equal(report.saved, false);
      assert.equal(report.persistedApproval, false);
      assert.equal(report.approval, null);
      assert.equal(report.sections.length, 6);
      const bySection = new Map(report.sections.map((s) => [s.section, s]));
      assert.equal(bySection.get("resource")?.complete, true);
      assert.equal(bySection.get("owner")?.complete, true);
      assert.equal(bySection.get("identities")?.complete, false);
      assert.equal(bySection.get("expectedRows")?.complete, false);
      assert.equal(bySection.get("statuses")?.complete, false);
      assert.ok(report.candidateValidation.issueCount > 0);

      const saveRes = runInSubprocess(dir, [
        "--file",
        "preview.json",
        "--confirm",
        "--reviewer",
        "Alice",
        "--save",
        "never-created/out.json",
        "--json",
      ]);
      assert.equal(saveRes.status, 2);
      assert.equal(existsSync(join(dir, "never-created")), false);
      assert.equal(existsSync(join(dir, "never-created/out.json")), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("rejects partial confirmation flag combinations with exit 2 and writes nothing", () => {
    const dir = makeTempDir("lg-review-partial-flags-");
    try {
      writeFileSync(join(dir, "draft.json"), JSON.stringify(buildCompleteDraft()));

      const partialSets = [
        ["--confirm"],
        ["--reviewer", "Alice"],
        ["--save", "out/rule.json"],
        ["--confirm", "--reviewer", "Alice"],
        ["--confirm", "--save", "out/rule.json"],
        ["--reviewer", "Alice", "--save", "out/rule.json"],
      ];

      for (const extra of partialSets) {
        const res = runInSubprocess(dir, ["--file", "draft.json", ...extra, "--json"]);
        assert.equal(res.status, 2, `Expected exit 2 for flags: ${extra.join(" ")}`);
        assert.equal(res.stderr, "");
        const report = JSON.parse(res.stdout) as AccessReviewJsonReport;
        assertContractHeader(report, 2);
        assert.equal(report.error?.code, "INCOMPLETE_CONFIRMATION");
        assert.equal(report.saved, false);
        assert.equal(report.persistedApproval, false);
      }

      assert.equal(existsSync(join(dir, "out")), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("refuses to overwrite an existing file or reuse the input path", () => {
    const dir = makeTempDir("lg-review-no-overwrite-");
    try {
      const draft = JSON.stringify(buildCompleteDraft());
      writeFileSync(join(dir, "draft.json"), draft);
      writeFileSync(join(dir, "existing.json"), '{"keep":"original"}\n');

      const resExisting = runInSubprocess(dir, [
        "--file",
        "draft.json",
        "--confirm",
        "--reviewer",
        "Alice",
        "--save",
        "existing.json",
        "--json",
      ]);
      assert.equal(resExisting.status, 2);
      const reportExisting = JSON.parse(resExisting.stdout) as AccessReviewJsonReport;
      assertContractHeader(reportExisting, 2);
      assert.equal(reportExisting.error?.code, "FILE_ALREADY_EXISTS");
      assert.equal(readFileSync(join(dir, "existing.json"), "utf8"), '{"keep":"original"}\n');

      const resSame = runInSubprocess(dir, [
        "--file",
        "./draft.json",
        "--confirm",
        "--reviewer",
        "Alice",
        "--save",
        "draft.json",
        "--json",
      ]);
      assert.equal(resSame.status, 2);
      const reportSame = JSON.parse(resSame.stdout) as AccessReviewJsonReport;
      assertContractHeader(reportSame, 2);
      assert.equal(reportSame.error?.code, "FILE_ALREADY_EXISTS");
      assert.equal(readFileSync(join(dir, "draft.json"), "utf8"), draft);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("rejects symlinks (input, parent dir, save target, dangling) and hardlinks without leaking", () => {
    const root = makeTempDir("lg-review-links-");
    const cwd = join(root, "work");
    const outside = join(root, "outside");
    mkdirSync(cwd, { recursive: true });
    mkdirSync(outside, { recursive: true });
    try {
      const draft = JSON.stringify(buildCompleteDraft());
      const secretCanary = "OUTSIDE_SECRET_CANARY_987";
      const outsideRule = join(outside, `${secretCanary}.json`);
      writeFileSync(outsideRule, draft);
      writeFileSync(join(cwd, "real.json"), draft);

      symlinkSync(outsideRule, join(cwd, "escape-link.json"));
      symlinkSync(join(cwd, "real.json"), join(cwd, "internal-link.json"));
      symlinkSync(outside, join(cwd, "symdir"));
      symlinkSync(join(outside, "dangling-target.json"), join(cwd, "dangling-save.json"));
      linkSync(join(cwd, "real.json"), join(cwd, "hardlink.json"));

      for (const badInput of [
        "escape-link.json",
        "internal-link.json",
        "symdir/" + secretCanary + ".json",
        "hardlink.json",
      ]) {
        const res = runInSubprocess(cwd, ["--file", badInput, "--json"]);
        assert.equal(res.status, 2, `Expected exit 2 for ${badInput}`);
        assert.equal(res.stderr, "");
        assertNoLeaks(res.stdout, [secretCanary, outside]);
        const report = JSON.parse(res.stdout) as AccessReviewJsonReport;
        assertContractHeader(report, 2);
        assert.equal(report.error?.code, "UNSAFE_PATH");
        assert.equal(report.saved, false);
      }

      for (const badSave of ["dangling-save.json", "symdir/new.json", "internal-link.json"]) {
        const res = runInSubprocess(cwd, [
          "--file",
          "real.json",
          "--confirm",
          "--reviewer",
          "Alice",
          "--save",
          badSave,
          "--json",
        ]);
        assert.equal(res.status, 2, `Expected exit 2 for save=${badSave}`);
        assertNoLeaks(res.stdout, [secretCanary, outside]);
        const report = JSON.parse(res.stdout) as AccessReviewJsonReport;
        assertContractHeader(report, 2);
        assert.equal(report.error?.code, "UNSAFE_PATH");
        assert.equal(report.saved, false);
      }

      assert.equal(existsSync(join(outside, "dangling-target.json")), false);
      assert.equal(existsSync(join(outside, "new.json")), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("rejects paths outside cwd, non-.json paths, traversal, and Windows separators without leaking", () => {
    const dir = makeTempDir("lg-review-paths-");
    try {
      writeFileSync(join(dir, "draft.json"), JSON.stringify(buildCompleteDraft()));
      const canary = "PATH_CANARY_XYZ";

      const badPaths = [
        `../${canary}.json`,
        `sub/../../${canary}.json`,
        `/tmp/${canary}.json`,
        `sub/../draft.json`,
        `draft.txt`,
        `sub\\draft.json`,
        `dir/`,
        `.`,
        `C:${canary}.json`,
        `.json`,
      ];

      for (const badPath of badPaths) {
        const res = runInSubprocess(dir, ["--file", badPath, "--json"]);
        assert.equal(res.status, 2, `Expected exit 2 for path=${badPath}`);
        assert.equal(res.stderr, "");
        assertNoLeaks(res.stdout, [canary]);
        const report = JSON.parse(res.stdout) as AccessReviewJsonReport;
        assertContractHeader(report, 2);
        assert.equal(report.error?.code, "UNSAFE_PATH");
        assert.equal(report.file, null);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("rejects oversized input, invalid JSON/UTF-8, missing files, and non-regular files", () => {
    const dir = makeTempDir("lg-review-input-errors-");
    try {
      const jsonCanary = "RAW_JSON_CANARY_12345";
      writeFileSync(join(dir, "oversized.json"), Buffer.alloc(MAX_ACCESS_RULE_BYTES + 1, "a"));
      writeFileSync(join(dir, "broken.json"), `{ "broken": "${jsonCanary}" `);
      writeFileSync(join(dir, "empty.json"), "   \n");
      writeFileSync(join(dir, "bad-utf8.json"), Buffer.from([0xff, 0xfe, 0xfd]));
      mkdirSync(join(dir, "folder.json"));

      const cases: Array<[string, string]> = [
        ["oversized.json", "INPUT_TOO_LARGE"],
        ["broken.json", "INVALID_JSON"],
        ["empty.json", "INVALID_JSON"],
        ["bad-utf8.json", "INVALID_JSON"],
        ["folder.json", "UNSAFE_PATH"],
        ["missing.json", "FILE_NOT_FOUND"],
      ];

      for (const [fileName, expectedCode] of cases) {
        const res = runInSubprocess(dir, ["--file", fileName, "--json"]);
        assert.equal(res.status, 2, `Expected exit 2 for ${fileName}`);
        assert.equal(res.stderr, "");
        assertNoLeaks(res.stdout, [jsonCanary, dir, "SyntaxError", "ENOENT"]);
        const report = JSON.parse(res.stdout) as AccessReviewJsonReport;
        assertContractHeader(report, 2);
        assert.equal(report.error?.code, expectedCode);
        assert.equal(report.saved, false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("rejects invalid access rules and invalid CLI flags without leaking secrets or raw invalid data", () => {
    const dir = makeTempDir("lg-review-redact-");
    try {
      const secretKey = "apiToken_CANARY_KEY";
      const secretVal = "sk_live_CANARY_SECRET_VALUE";
      const unknownKey = "weird_CANARY_UNKNOWN_KEY";
      const badRuleId = "bad rule id CANARY_ID";

      const poisonedRule = {
        ...buildCompleteDraft(),
        ruleId: badRuleId,
        operation: "delete",
        [secretKey]: secretVal,
        [unknownKey]: "value",
        source: {
          kind: "human-authored",
          derivedFromPolicyOrResponse: true,
        },
      };
      writeFileSync(join(dir, "poison.json"), JSON.stringify(poisonedRule));

      const ruleRes = runInSubprocess(dir, ["--file", "poison.json", "--json"]);
      assert.equal(ruleRes.status, 2);
      assert.equal(ruleRes.stderr, "");
      assertNoLeaks(ruleRes.stdout, [secretKey, secretVal, unknownKey, badRuleId, "delete"]);
      const ruleReport = JSON.parse(ruleRes.stdout) as AccessReviewJsonReport;
      assertContractHeader(ruleReport, 2);
      assert.equal(ruleReport.error?.code, "INVALID_ACCESS_RULE");
      assert.equal(ruleReport.ruleId, null);
      assert.ok(ruleReport.candidateValidation.issues.length > 0);
      assert.ok(ruleReport.candidateValidation.issues.some((i) => i.path === "<forbidden>"));
      assert.ok(ruleReport.candidateValidation.issues.some((i) => i.path === "<unknown>"));

      const textRuleRes = runInSubprocess(dir, ["--file", "poison.json"]);
      assert.equal(textRuleRes.status, 2);
      assertNoLeaks(textRuleRes.stdout + textRuleRes.stderr, [
        secretKey,
        secretVal,
        unknownKey,
        badRuleId,
      ]);

      writeFileSync(join(dir, "draft.json"), JSON.stringify(buildCompleteDraft()));

      const cliCanary = "CLI_TOKEN_CANARY_777";
      const flagRes = runInSubprocess(dir, [
        "--file",
        "draft.json",
        `--token=${cliCanary}`,
        "--json",
      ]);
      assert.equal(flagRes.status, 2);
      assertNoLeaks(flagRes.stdout, [cliCanary]);
      assert.equal((JSON.parse(flagRes.stdout) as AccessReviewJsonReport).error?.code, "INVALID_ARGUMENTS");

      const revRes = runInSubprocess(dir, [
        "--file",
        "draft.json",
        "--confirm",
        "--reviewer",
        `bad\n${cliCanary}`,
        "--save",
        "out.json",
        "--json",
      ]);
      assert.equal(revRes.status, 2);
      assertNoLeaks(revRes.stdout, [cliCanary]);
      assert.equal((JSON.parse(revRes.stdout) as AccessReviewJsonReport).error?.code, "INVALID_REVIEWER");
      assert.equal(existsSync(join(dir, "out.json")), false);

      const blankRevRes = runInSubprocess(dir, [
        "--file",
        "draft.json",
        "--confirm",
        "--reviewer",
        "   ",
        "--save",
        "out.json",
        "--json",
      ]);
      assert.equal(blankRevRes.status, 2);
      assert.equal((JSON.parse(blankRevRes.stdout) as AccessReviewJsonReport).error?.code, "INVALID_REVIEWER");
      assert.equal(existsSync(join(dir, "out.json")), false);

      const extraArgRes = runInSubprocess(dir, ["--file", "draft.json", "--", "extra"]);
      assert.equal(extraArgRes.status, 2);
      assert.match(extraArgRes.stderr, /INVALID_ARGUMENTS/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("handles unwritable save directory gracefully without leaking raw OS errors", () => {
    if (typeof process.getuid === "function" && process.getuid() === 0) {
      return;
    }
    const dir = makeTempDir("lg-review-ro-");
    const roDir = join(dir, "readonly");
    try {
      mkdirSync(roDir, { mode: 0o555 });
      writeFileSync(join(dir, "draft.json"), JSON.stringify(buildCompleteDraft()));

      const res = runInSubprocess(dir, [
        "--file",
        "draft.json",
        "--confirm",
        "--reviewer",
        "Alice",
        "--save",
        "readonly/out.json",
        "--json",
      ]);
      assert.equal(res.status, 2);
      assert.equal(res.stderr, "");
      assertNoLeaks(res.stdout, ["EACCES", "EPERM", dir]);
      const report = JSON.parse(res.stdout) as AccessReviewJsonReport;
      assertContractHeader(report, 2);
      assert.equal(report.error?.code, "SAVE_FAILED");
      assert.equal(report.saved, false);
      assert.equal(report.persistedApproval, false);
      assert.equal(existsSync(join(roDir, "out.json")), false);
    } finally {
      try {
        chmodSync(roDir, 0o755);
      } catch {
        // Ignore restore failure.
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("direct in-process export signature matches async (args: string[]) => Promise<number>", async () => {
    const fn: (args: string[]) => Promise<number> = runAccessReview;
    const prevErr = console.error;
    const captured: string[] = [];
    console.error = (...items: unknown[]) => captured.push(items.join(" "));
    try {
      const code = await fn([]);
      assert.equal(code, 2);
      assert.match(captured.join("\n"), /INVALID_ARGUMENTS/);
    } finally {
      console.error = prevErr;
    }
  });
});
