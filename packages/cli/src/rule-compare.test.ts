import { strict as assert } from "node:assert";
import { linkSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { AccessObservation, ApprovedAccessRule } from "@luregate/core";
import { escapeMarkdownCell, runRuleCompare } from "./rule-compare.js";

const ALICE_ROW = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const BOB_ROW = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

function makeRule(overrides: Record<string, unknown> = {}): ApprovedAccessRule {
  return {
    schemaVersion: "0.1.0",
    ruleId: "synthetic-notes-read",
    status: "approved",
    operation: "read",
    resource: {
      name: "notes",
      schema: "public",
      table: "notes",
      idColumn: "id",
      ownerColumn: "owner_id",
    },
    api: {
      method: "GET",
      path: "/api/notes",
      collectionKey: "notes",
      allowedFields: ["id", "title"],
      protectedFields: ["owner_id"],
    },
    identities: [
      {
        id: "alice",
        kind: "authenticated",
        dbRole: "authenticated",
        userId: "11111111-1111-1111-1111-111111111111",
      },
      {
        id: "bob",
        kind: "authenticated",
        dbRole: "authenticated",
        userId: "22222222-2222-2222-2222-222222222222",
      },
      { id: "visitor", kind: "anonymous", dbRole: "anon" },
    ],
    records: [
      { id: ALICE_ROW, ownerIdentityId: "alice" },
      { id: BOB_ROW, ownerIdentityId: "bob" },
    ],
    expectations: [
      {
        identityId: "alice",
        database: { expectedRowIds: [ALICE_ROW] },
        api: { expectedStatus: 200, expectedRowIds: [ALICE_ROW] },
      },
      {
        identityId: "bob",
        database: { expectedRowIds: [BOB_ROW] },
        api: { expectedStatus: 200, expectedRowIds: [BOB_ROW] },
      },
      {
        identityId: "visitor",
        database: { expectedRowIds: [] },
        api: { expectedStatus: 401, expectedRowIds: [] },
      },
    ],
    source: { kind: "human-authored", derivedFromPolicyOrResponse: false },
    approval: {
      status: "approved",
      confirmedBy: "synthetic-reviewer",
      confirmedAt: "2026-12-20T00:00:00Z",
      confirmationSource: "explicit-human",
      confirmedSections: [
        "resource",
        "owner",
        "identities",
        "expectedRows",
        "statuses",
        "protectedFields",
      ],
    },
    pendingConfirmations: [],
    ...overrides,
  } as ApprovedAccessRule;
}

function cleanObs(): AccessObservation[] {
  return [
    { identityId: "alice", layer: "database", status: "observed", rowIds: [ALICE_ROW] },
    { identityId: "alice", layer: "api", status: "observed", rowIds: [ALICE_ROW], httpStatus: 200, fields: ["id", "title"] },
    { identityId: "bob", layer: "database", status: "observed", rowIds: [BOB_ROW] },
    { identityId: "bob", layer: "api", status: "observed", rowIds: [BOB_ROW], httpStatus: 200, fields: ["id", "title"] },
    { identityId: "visitor", layer: "database", status: "observed", rowIds: [] },
    { identityId: "visitor", layer: "api", status: "observed", rowIds: [], httpStatus: 401, fields: [] },
  ];
}

function leakingObs(): AccessObservation[] {
  return cleanObs().map((o) =>
    o.identityId === "alice" && o.layer === "api"
      ? { ...o, rowIds: [ALICE_ROW, BOB_ROW], fields: ["id", "title", "owner_id"] }
      : o,
  );
}

function bundle(revision: string, observations: unknown, overrides: Record<string, unknown> = {}) {
  return {
    schemaVersion: "0.1.0",
    ruleId: "synthetic-notes-read",
    fixtureId: "fixture-alpha",
    revision,
    observations,
    ...overrides,
  };
}

function setup(t: { after: (fn: () => void) => void }) {
  const cwd = mkdtempSync(join(tmpdir(), "lg-rule-cmp-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const write = (rel: string, data: unknown) => {
    const abs = join(cwd, rel);
    mkdirSync(join(abs, ".."), { recursive: true });
    writeFileSync(abs, typeof data === "string" ? data : JSON.stringify(data));
  };
  const invoke = async (args: string[]) => {
    const stdout: string[] = [];
    const stderr: string[] = [];
    const code = await runRuleCompare(args, {
      cwd,
      writeStdout: (s) => stdout.push(s),
      writeStderr: (s) => stderr.push(s),
    });
    return { code, stdout: stdout.join("\n"), stderr: stderr.join("\n") };
  };
  return { cwd, write, invoke };
}

test("pass, fix, regression, unchanged violation, and blanket denial", async (t) => {
  const { write, invoke } = setup(t);
  write("rule.json", makeRule());
  write("clean-a.json", bundle("rev-base", cleanObs()));
  write("clean-b.json", bundle("rev-head", cleanObs()));
  write("leak-a.json", bundle("rev-base", leakingObs()));
  write("leak-b.json", bundle("rev-head", leakingObs()));
  write("deny.json", bundle("rev-head", cleanObs().map((o) =>
    o.identityId === "visitor" ? o
      : o.layer === "api" ? { ...o, rowIds: [], httpStatus: 403, fields: [] } : { ...o, rowIds: [] },
  )));

  // pass via ./ relative path
  const pass = await invoke(["--rule", "./rule.json", "--base", "clean-a.json", "--head", "clean-b.json", "--json"]);
  assert.equal(pass.stderr, "");
  assert.equal(pass.code, 0);
  const passJson = JSON.parse(pass.stdout);
  assert.equal(passJson.contractVersion, "1.0");
  assert.equal(passJson.command, "rule compare");
  assert.equal(passJson.source, "imported-observations");
  assert.equal(passJson.status, "pass");
  assert.equal(passJson.outcome, "ok");
  assert.equal(passJson.exitCode, 0);
  assert.equal(passJson.comparison.status, "pass");
  assert.equal("error" in passJson, false);
  assert.equal("ruleChanged" in passJson, false);
  assert.equal("ruleChange" in passJson, false);

  // fix (fail -> pass) yields 0 and reports lost row ID in text
  const fix = await invoke(["--rule", "rule.json", "--base", "leak-a.json", "--head", "clean-b.json"]);
  assert.equal(fix.code, 0);
  assert.equal(fix.stderr, "");
  assert.match(fix.stdout, /imported-observations/);
  assert.match(fix.stdout, /not live proof/i);
  assert.match(fix.stdout, new RegExp(`lost ${BOB_ROW}`));

  // regression (pass -> fail) yields 1 and reports gained row ID & added field
  const reg = await invoke(["--rule", "rule.json", "--base", "clean-a.json", "--head", "leak-b.json", "--json"]);
  assert.equal(reg.code, 1);
  const regJson = JSON.parse(reg.stdout);
  assert.equal(regJson.outcome, "finding");
  assert.equal(regJson.source, "imported-observations");
  assert.equal(regJson.comparison.summary.newFailures, 1);

  const regText = await invoke(["--rule", "rule.json", "--base", "clean-a.json", "--head", "leak-b.json"]);
  assert.equal(regText.code, 1);
  assert.match(regText.stdout, new RegExp(`gained ${BOB_ROW}`));
  assert.match(regText.stdout, /added field owner_id/);

  // unchanged violation (fail -> fail) yields 1 and reports unchanged violation
  const unch = await invoke(["--rule", "rule.json", "--base", "leak-a.json", "--head", "leak-b.json"]);
  assert.equal(unch.code, 1);
  assert.match(unch.stdout, /alice · api · fail → fail/);
  assert.match(unch.stdout, /unchanged violation/);

  // blanket denial yields 1 and warns explicitly
  const deny = await invoke(["--rule", "rule.json", "--base", "clean-a.json", "--head", "deny.json"]);
  assert.equal(deny.code, 1);
  assert.match(deny.stdout, /Blanket denial detected\./);
  assert.match(deny.stdout, new RegExp(`lost ${ALICE_ROW}`));
});

test("direct call signature without deps works via process.cwd", async (t) => {
  const { cwd, write } = setup(t);
  write("rule.json", makeRule());
  write("base.json", bundle("rev-a", cleanObs()));
  write("head.json", bundle("rev-b", cleanObs()));

  const prevCwd = process.cwd();
  const origLog = console.log;
  const origErr = console.error;
  const logs: string[] = [];
  const errs: string[] = [];
  console.log = (...a: unknown[]) => logs.push(a.map(String).join(" "));
  console.error = (...a: unknown[]) => errs.push(a.map(String).join(" "));
  try {
    process.chdir(cwd);
    const code = await runRuleCompare(["--rule", "rule.json", "--base", "base.json", "--head", "head.json", "--json"]);
    assert.equal(code, 0);
  } finally {
    process.chdir(prevCwd);
    console.log = origLog;
    console.error = origErr;
  }
  assert.deepEqual(errs, []);
  const report = JSON.parse(logs.join("\n"));
  assert.equal(report.command, "rule compare");
  assert.equal(report.source, "imported-observations");
  assert.equal(report.exitCode, 0);
});

test("incomplete observations return exit 2 with outcome incomplete and no raw leakage", async (t) => {
  const { write, invoke } = setup(t);
  write("rule.json", makeRule());
  write("base.json", bundle("rev-a", cleanObs()));
  const secret = "sk_live_" + "X".repeat(24);
  write("head-incomplete.json", bundle("rev-b", [
    ...cleanObs().filter((o) => !(o.identityId === "bob" && o.layer === "api")),
    { identityId: "bob", layer: "api", status: "incomplete", reason: secret },
  ]));
  const res = await invoke(["--rule", "rule.json", "--base", "base.json", "--head", "head-incomplete.json", "--json"]);
  assert.equal(res.code, 2);
  assert.equal(res.stdout.includes(secret), false);
  const report = JSON.parse(res.stdout);
  assert.equal(report.status, "incomplete");
  assert.equal(report.outcome, "incomplete");
  assert.equal(report.exitCode, 2);
  assert.equal(report.source, "imported-observations");
  assert.equal(report.comparison.status, "incomplete");
  assert.equal("error" in report, false);

  const text = await invoke(["--rule", "rule.json", "--base", "base.json", "--head", "head-incomplete.json"]);
  assert.equal(text.code, 2);
  assert.equal(text.stdout.includes(secret), false);
  assert.match(text.stdout, /Incomplete evidence/);
});

test("rejects invalid arguments, drafts, invalid envelopes, mismatches, and redacts raw data", async (t) => {
  const { write, invoke } = setup(t);
  const secret = "sk_live_" + "X".repeat(24);
  write("rule.json", makeRule());
  write("draft.json", { ...makeRule(), status: "draft", approval: null, pendingConfirmations: ["owner"], ruleId: secret });
  write("bad-rule.json", { invalid: secret });
  write("base.json", bundle("rev-a", cleanObs()));
  write("head.json", bundle("rev-b", cleanObs()));
  write("bad-json.json", `{"broken": "${secret}"`);
  write("extra-rule.json", bundle("rev-b", cleanObs(), { rule: makeRule() }));
  write("extra-exp.json", bundle("rev-b", cleanObs(), { expectations: [] }));
  write("bad-ver.json", bundle("rev-b", cleanObs(), { schemaVersion: "9.9.9" }));
  write("bad-label.json", bundle("rev-b", cleanObs(), { fixtureId: `bad/${secret}` }));
  write("secret-label.json", bundle("rev-b", cleanObs(), { revision: secret }));
  write("wrong-rule.json", bundle("rev-b", cleanObs(), { ruleId: "other-rule" }));
  write("wrong-fixture.json", bundle("rev-b", cleanObs(), { fixtureId: "fixture-beta" }));
  write("secret-field.json", bundle("rev-b", cleanObs().map((o) =>
    o.identityId === "alice" && o.layer === "api" ? { ...o, fields: ["id", secret] } : o,
  )));
  write("too-large.json", JSON.stringify(bundle("rev-b", [], { pad: "x".repeat(260 * 1024) })));

  const cases: Array<[string[], string]> = [
    [["--rule", "rule.json", "--base", "base.json", "--json"], "INVALID_ARGUMENTS"],
    [["--rule", "rule.json", "--rule", "rule.json", "--base", "base.json", "--head", "head.json", "--json"], "INVALID_ARGUMENTS"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "head.json", "--unknown", "--json"], "INVALID_ARGUMENTS"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "head.json", "--json", "--", "extra"], "INVALID_ARGUMENTS"],
    [["--rule", "rule.json", "--base", "-head.json", "--head", "head.json", "--json"], "INVALID_ARGUMENTS"],
    [["--rule", "draft.json", "--base", "base.json", "--head", "head.json", "--json"], "RULE_NOT_APPROVED"],
    [["--rule", "bad-rule.json", "--base", "base.json", "--head", "head.json", "--json"], "INVALID_RULE"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "bad-json.json", "--json"], "INVALID_JSON"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "extra-rule.json", "--json"], "INVALID_OBSERVATIONS"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "extra-exp.json", "--json"], "INVALID_OBSERVATIONS"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "bad-ver.json", "--json"], "INVALID_OBSERVATIONS"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "bad-label.json", "--json"], "INVALID_OBSERVATIONS"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "secret-label.json", "--json"], "INVALID_OBSERVATIONS"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "wrong-rule.json", "--json"], "RULE_ID_MISMATCH"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "wrong-fixture.json", "--json"], "FIXTURE_MISMATCH"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "secret-field.json", "--json"], "INVALID_OBSERVATIONS"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "too-large.json", "--json"], "INPUT_TOO_LARGE"],
    [["--rule", "rule.json", "--base", "base.json", "--head", "missing.json", "--json"], "FILE_NOT_FOUND"],
  ];
  for (const [args, expectedCode] of cases) {
    const res = await invoke(args);
    assert.equal(res.code, 2, args.join(" "));
    assert.equal(res.stdout.includes(secret), false, `secret leaked for ${args.join(" ")}`);
    assert.equal(res.stderr, "");
    const report = JSON.parse(res.stdout);
    assert.equal(report.command, "rule compare");
    assert.equal(report.source, "imported-observations");
    assert.equal(report.status, "incomplete");
    assert.equal(report.outcome, "error");
    assert.equal(report.exitCode, 2);
    assert.equal(report.comparison, null);
    assert.equal(report.error.code, expectedCode, args.join(" "));
  }

  // text error goes to stderr without raw secret
  const textErr = await invoke(["--rule", "rule.json", "--base", "base.json", "--head", "bad-json.json"]);
  assert.equal(textErr.code, 2);
  assert.equal(textErr.stdout, "");
  assert.match(textErr.stderr, /^INVALID_JSON  /);
  assert.equal(textErr.stderr.includes(secret), false);

  // extra raw payload field inside an observation returns incomplete (exit 2) without leaking secret
  write("raw-payload.json", bundle("rev-b", cleanObs().map((o) =>
    o.identityId === "bob" && o.layer === "api" ? { ...o, rawPayload: secret } : o,
  )));
  const rawRes = await invoke(["--rule", "rule.json", "--base", "base.json", "--head", "raw-payload.json", "--json"]);
  assert.equal(rawRes.code, 2);
  assert.equal(rawRes.stdout.includes(secret), false);
  const rawReport = JSON.parse(rawRes.stdout);
  assert.equal(rawReport.outcome, "incomplete");
  assert.equal(rawReport.comparison.status, "incomplete");
});

test("rejects traversal, absolute paths, symlinks, hardlinks, and non-regular files", async (t) => {
  const { cwd, write, invoke } = setup(t);
  const outside = mkdtempSync(join(tmpdir(), "lg-rule-out-"));
  t.after(() => rmSync(outside, { recursive: true, force: true }));
  writeFileSync(join(outside, "ext.json"), JSON.stringify(bundle("rev-b", cleanObs())));
  write("rule.json", makeRule());
  write("base.json", bundle("rev-a", cleanObs()));
  write("real.json", bundle("rev-b", cleanObs()));
  write("sub/dir.json/placeholder.json", "{}");
  symlinkSync(join(cwd, "real.json"), join(cwd, "sym.json"));
  symlinkSync(outside, join(cwd, "symdir"));
  linkSync(join(cwd, "real.json"), join(cwd, "hard.json"));

  const unsafe = [
    "../ext.json",
    join(outside, "ext.json"),
    "sym.json",
    "symdir/ext.json",
    "hard.json",
    "sub/dir.json",
    "sub/./real.json",
    "base.txt",
    "file:///tmp/x.json",
  ];
  for (const path of unsafe) {
    const res = await invoke(["--rule", "rule.json", "--base", "base.json", "--head", path, "--json"]);
    assert.equal(res.code, 2, path);
    const report = JSON.parse(res.stdout);
    assert.equal(report.comparison, null);
    assert.equal(report.error.code, "UNSAFE_PATH", path);
  }
});

test("markdown output emits verdict, unverified-source warning, table, and rejects --json + --markdown", async (t) => {
  const { write, invoke } = setup(t);
  write("rule.json", makeRule());
  write("clean-a.json", bundle("rev-base", cleanObs()));
  write("clean-b.json", bundle("rev-head", cleanObs()));
  write("leak.json", bundle("rev-head", leakingObs()));
  const secret = "sk_live_" + "X".repeat(24);
  write("incomplete.json", bundle("rev-head", [
    ...cleanObs().filter((o) => !(o.identityId === "bob" && o.layer === "api")),
    { identityId: "bob", layer: "api", status: "incomplete", reason: secret },
  ]));
  write("deny.json", bundle("rev-head", cleanObs().map((o) =>
    o.identityId === "visitor" ? o
      : o.layer === "api" ? { ...o, rowIds: [], httpStatus: 403, fields: [] } : { ...o, rowIds: [] },
  )));

  // pass
  const pass = await invoke(["--rule", "rule.json", "--base", "clean-a.json", "--head", "clean-b.json", "--markdown"]);
  assert.equal(pass.code, 0);
  assert.equal(pass.stderr, "");
  assert.match(pass.stdout, /^### Luregate · Rule read comparison · PASS/m);
  assert.match(pass.stdout, /imported-observations/);
  assert.match(pass.stdout, /not live proof/i);
  assert.match(pass.stdout, /synthetic-notes-read/);
  assert.match(pass.stdout, /fixture-alpha/);
  assert.match(pass.stdout, /rev-base → rev-head/);
  assert.match(pass.stdout, /\| Identity \| Layer \| Base \| Head \| HTTP \| Gained \/ Lost rows \| Fields \/ Violations \|/);
  assert.doesNotMatch(pass.stdout, /Proposed rule change/);

  // fail (regression)
  const fail = await invoke(["--rule", "rule.json", "--base", "clean-a.json", "--head", "leak.json", "--markdown"]);
  assert.equal(fail.code, 1);
  assert.equal(fail.stderr, "");
  assert.match(fail.stdout, /^### Luregate · Rule read comparison · FAIL/m);
  assert.match(fail.stdout, new RegExp(`gained ${BOB_ROW}`));
  assert.match(fail.stdout, /added field owner_id/);
  assert.match(fail.stdout, /forbidden field owner_id/);
  assert.match(fail.stdout, /200 → 200/);

  // incomplete without leaking raw secret reason
  const inc = await invoke(["--rule", "rule.json", "--base", "clean-a.json", "--head", "incomplete.json", "--markdown"]);
  assert.equal(inc.code, 2);
  assert.equal(inc.stderr, "");
  assert.match(inc.stdout, /^### Luregate · Rule read comparison · INCOMPLETE/m);
  assert.match(inc.stdout, /Incomplete evidence/);
  assert.equal(inc.stdout.includes(secret), false);

  // blanket denial
  const deny = await invoke(["--rule", "rule.json", "--base", "clean-a.json", "--head", "deny.json", "--markdown"]);
  assert.equal(deny.code, 1);
  assert.match(deny.stdout, /Blanket denial detected\./);

  // --json and --markdown conflict
  const conflictJson = await invoke(["--rule", "rule.json", "--base", "clean-a.json", "--head", "clean-b.json", "--json", "--markdown"]);
  assert.equal(conflictJson.code, 2);
  assert.equal(conflictJson.stderr, "");
  const conflictReport = JSON.parse(conflictJson.stdout);
  assert.equal(conflictReport.error.code, "INVALID_ARGUMENTS");
  assert.equal(conflictReport.comparison, null);
});

test("markdown table escapes pipes, newlines, backticks, and redacts secrets without path leaks", async (t) => {
  // Direct unit assertions on escapeMarkdownCell
  const secret = "sk_live_" + "Z".repeat(24);
  const escaped = escapeMarkdownCell(`a|b\n\`c\`<script>${secret}\\x`);
  assert.equal(escaped.includes("a|b"), false);
  assert.match(escaped, /a\\\|b/);
  assert.equal(escaped.includes("\n"), false);
  assert.equal(escaped.includes("`c`"), false);
  assert.match(escaped, /\\`c\\`/);
  assert.equal(escaped.includes("<script>"), false);
  assert.match(escaped, /&lt;script&gt;/);
  assert.equal(escaped.includes(secret), false);
  assert.match(escaped, /\[REDACTED\]/);
  assert.match(escaped, /\\\\x$/);

  const { cwd, write, invoke } = setup(t);
  write("rule.json", makeRule());
  write("base.json", bundle("rev-a", cleanObs()));
  const nastyField = "extra|col\n`injected`<script>";
  write("head-nasty.json", bundle("rev-b", cleanObs().map((o) =>
    o.identityId === "alice" && o.layer === "api"
      ? { ...o, fields: ["id", "title", nastyField] }
      : o,
  )));
  const res = await invoke(["--rule", "rule.json", "--base", "base.json", "--head", "head-nasty.json", "--markdown"]);
  assert.equal(res.code, 2);
  assert.equal(res.stderr, "");
  assert.equal(res.stdout.includes(cwd), false);
  assert.equal(res.stdout.includes(nastyField), false);
  assert.equal(res.stdout.includes("extra|col"), false);
  assert.equal(res.stdout.includes("`injected`"), false);
  assert.equal(res.stdout.includes("<script>"), false);
  const aliceApiRow = res.stdout.split("\n").find((line) => line.startsWith("| alice | api |"));
  assert.ok(aliceApiRow, "expected alice api markdown table row");
  assert.match(aliceApiRow, /incomplete \(OBSERVATION_UNREADABLE\)/);
  assert.equal((aliceApiRow.match(/(?<!\\)\|/g) ?? []).length, 8);
  const tableLines = res.stdout.split("\n").filter((line) => line.startsWith("| "));
  assert.equal(tableLines.length, 8); // header + separator + 6 identity/layer rows

  // Secret-like field name is rejected safely with zero leak
  write("head-secret.json", bundle("rev-b", cleanObs().map((o) =>
    o.identityId === "alice" && o.layer === "api"
      ? { ...o, fields: ["id", secret] }
      : o,
  )));
  const secRes = await invoke(["--rule", "rule.json", "--base", "base.json", "--head", "head-secret.json", "--markdown"]);
  assert.equal(secRes.code, 2);
  assert.equal(secRes.stdout, "");
  assert.equal(secRes.stderr.includes(secret), false);
  assert.equal(secRes.stderr.includes(cwd), false);
  assert.match(secRes.stderr, /^INVALID_OBSERVATIONS  /);
});

test("--head-rule handles identical (reordered keys), modified pass->incomplete, modified fail->fail, and markdown banner", async (t) => {
  const { write, invoke } = setup(t);
  const baseRule = makeRule();
  // Same rule content with reordered top-level keys to confirm canonical digest stability
  const reorderedRule = Object.fromEntries(Object.entries(baseRule).reverse());
  const modifiedRule = makeRule({
    api: { ...baseRule.api, allowedFields: ["id", "title", "owner_id"], protectedFields: [] },
    expectations: baseRule.expectations.map((e) =>
      e.identityId === "alice"
        ? {
            ...e,
            database: { expectedRowIds: [ALICE_ROW, BOB_ROW] },
            api: { expectedStatus: 200, expectedRowIds: [ALICE_ROW, BOB_ROW] },
          }
        : e,
    ),
  });

  write("base-rule.json", baseRule);
  write("same-rule.json", reorderedRule);
  write("head-rule.json", modifiedRule);
  write("clean-a.json", bundle("rev-base", cleanObs()));
  write("clean-b.json", bundle("rev-head", cleanObs()));
  write("leak-b.json", bundle("rev-head", leakingObs()));

  // Identical (canonical digest equal): pass stays exit 0, ruleChanged: false
  const sameJson = await invoke([
    "--rule", "base-rule.json", "--head-rule", "same-rule.json",
    "--base", "clean-a.json", "--head", "clean-b.json", "--json",
  ]);
  assert.equal(sameJson.code, 0);
  assert.equal(sameJson.stderr, "");
  const sameReport = JSON.parse(sameJson.stdout);
  assert.equal(sameReport.status, "pass");
  assert.equal(sameReport.outcome, "ok");
  assert.equal(sameReport.exitCode, 0);
  assert.equal(sameReport.ruleChanged, false);
  assert.equal(sameReport.ruleChange.baseDigest, sameReport.ruleChange.headDigest);
  assert.match(sameReport.ruleChange.baseDigest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(sameReport.ruleChange.headApproved, true);
  assert.deepEqual(sameReport.ruleChange.changedSections, []);

  // Identical in markdown has no Proposed rule change banner
  const sameMd = await invoke([
    "--rule", "base-rule.json", "--head-rule=same-rule.json",
    "--base", "clean-a.json", "--head", "clean-b.json", "--markdown",
  ]);
  assert.equal(sameMd.code, 0);
  assert.doesNotMatch(sameMd.stdout, /Proposed rule change/);

  // Modified rule with passing observation under base rule: downgraded to incomplete exit 2
  const modPassJson = await invoke([
    "--rule", "base-rule.json", "--head-rule", "head-rule.json",
    "--base", "clean-a.json", "--head", "clean-b.json", "--json",
  ]);
  assert.equal(modPassJson.code, 2);
  assert.equal(modPassJson.stderr, "");
  const modPass = JSON.parse(modPassJson.stdout);
  assert.equal(modPass.status, "incomplete");
  assert.equal(modPass.outcome, "incomplete");
  assert.equal(modPass.exitCode, 2);
  assert.equal(modPass.ruleChanged, true);
  assert.notEqual(modPass.ruleChange.baseDigest, modPass.ruleChange.headDigest);
  assert.equal(modPass.ruleChange.headApproved, true);
  assert.deepEqual(modPass.ruleChange.changedSections, ["api", "expectations"]);
  // Underlying comparison was still evaluated strictly against base rule (pass)
  assert.equal(modPass.comparison.status, "pass");
  assert.equal(modPass.comparison.ruleId, baseRule.ruleId);

  // Markdown banner on modified rule pass->incomplete
  const modPassMd = await invoke([
    "--rule", "base-rule.json", "--head-rule", "head-rule.json",
    "--base", "clean-a.json", "--head", "clean-b.json", "--markdown",
  ]);
  assert.equal(modPassMd.code, 2);
  assert.match(modPassMd.stdout, /^### Luregate · Rule read comparison · INCOMPLETE/m);
  assert.match(modPassMd.stdout, /^#### Proposed rule change — explicit review required$/m);
  assert.match(modPassMd.stdout, /Passing observations cannot approve a changed rule\./);
  assert.match(modPassMd.stdout, /api, expectations/);

  // Text output on modified rule pass->incomplete
  const modPassText = await invoke([
    "--rule", "base-rule.json", "--head-rule", "head-rule.json",
    "--base", "clean-a.json", "--head", "clean-b.json",
  ]);
  assert.equal(modPassText.code, 2);
  assert.match(modPassText.stdout, /Rule read comparison · INCOMPLETE/);
  assert.match(modPassText.stdout, /Proposed rule change — explicit review required/);

  // Modified rule with failing observation under base rule: stays fail exit 1 (PR rule cannot approve leak!)
  const modFailJson = await invoke([
    "--rule", "base-rule.json", "--head-rule", "head-rule.json",
    "--base", "clean-a.json", "--head", "leak-b.json", "--json",
  ]);
  assert.equal(modFailJson.code, 1);
  assert.equal(modFailJson.stderr, "");
  const modFail = JSON.parse(modFailJson.stdout);
  assert.equal(modFail.status, "fail");
  assert.equal(modFail.outcome, "finding");
  assert.equal(modFail.exitCode, 1);
  assert.equal(modFail.ruleChanged, true);
  assert.deepEqual(modFail.ruleChange.changedSections, ["api", "expectations"]);
  assert.equal(modFail.comparison.status, "fail");

  const modFailMd = await invoke([
    "--rule", "base-rule.json", "--head-rule", "head-rule.json",
    "--base", "clean-a.json", "--head", "leak-b.json", "--markdown",
  ]);
  assert.equal(modFailMd.code, 1);
  assert.match(modFailMd.stdout, /^### Luregate · Rule read comparison · FAIL/m);
  assert.match(modFailMd.stdout, /^#### Proposed rule change — explicit review required$/m);
  assert.match(modFailMd.stdout, /added field owner_id/);
});

test("--head-rule rejects drafts, invalid rules, symlinks, traversal, hardlinks, and never leaks secrets", async (t) => {
  const { cwd, write, invoke } = setup(t);
  const outside = mkdtempSync(join(tmpdir(), "lg-head-rule-out-"));
  t.after(() => rmSync(outside, { recursive: true, force: true }));
  const secret = "sk_live_" + "Q".repeat(24);
  const baseRule = makeRule();
  write("base-rule.json", baseRule);
  write("valid-head.json", baseRule);
  write("draft-head.json", { ...baseRule, status: "draft", approval: null, pendingConfirmations: ["owner"] });
  write("invalid-head.json", { invalid: secret });
  write("secret-key-head.json", { ...baseRule, apiKey: secret });
  write("secret-reviewer-head.json", makeRule({
    approval: { ...baseRule.approval, confirmedBy: `reviewer-${secret}` },
  }));
  write("base.json", bundle("rev-a", cleanObs()));
  write("head.json", bundle("rev-b", cleanObs()));
  writeFileSync(join(outside, "ext-rule.json"), JSON.stringify(baseRule));
  symlinkSync(join(cwd, "valid-head.json"), join(cwd, "sym-rule.json"));
  symlinkSync(outside, join(cwd, "symdir-rule"));
  linkSync(join(cwd, "valid-head.json"), join(cwd, "hard-rule.json"));

  const rejected: Array<[string, string]> = [
    ["draft-head.json", "RULE_NOT_APPROVED"],
    ["invalid-head.json", "INVALID_RULE"],
    ["secret-key-head.json", "INVALID_RULE"],
    ["sym-rule.json", "UNSAFE_PATH"],
    ["symdir-rule/ext-rule.json", "UNSAFE_PATH"],
    ["hard-rule.json", "UNSAFE_PATH"],
    ["../ext-rule.json", "UNSAFE_PATH"],
    [join(outside, "ext-rule.json"), "UNSAFE_PATH"],
    ["missing-rule.json", "FILE_NOT_FOUND"],
  ];
  for (const [path, expectedCode] of rejected) {
    const res = await invoke([
      "--rule", "base-rule.json", "--head-rule", path,
      "--base", "base.json", "--head", "head.json", "--json",
    ]);
    assert.equal(res.code, 2, path);
    assert.equal(res.stderr, "");
    assert.equal(res.stdout.includes(secret), false, `secret leaked for ${path}`);
    assert.equal(res.stdout.includes(cwd), false, `cwd leaked for ${path}`);
    const report = JSON.parse(res.stdout);
    assert.equal(report.comparison, null);
    assert.equal(report.outcome, "error");
    assert.equal(report.error.code, expectedCode, path);
  }

  // Secret-like string inside a schema-valid approval field is never emitted in JSON, text, or markdown
  for (const flag of [["--json"], ["--markdown"], []]) {
    const res = await invoke([
      "--rule", "base-rule.json", "--head-rule", "secret-reviewer-head.json",
      "--base", "base.json", "--head", "head.json", ...flag,
    ]);
    assert.equal(res.code, 2);
    assert.equal(res.stdout.includes(secret), false);
    assert.equal(res.stderr.includes(secret), false);
    assert.equal(res.stdout.includes(cwd), false);
    if (flag[0] === "--json") {
      const report = JSON.parse(res.stdout);
      assert.equal(report.ruleChanged, true);
      assert.deepEqual(report.ruleChange.changedSections, ["approval"]);
    }
  }

  // Duplicate and invalid --head-rule / --markdown flags rejected
  for (const args of [
    ["--rule", "base-rule.json", "--head-rule", "valid-head.json", "--head-rule", "valid-head.json", "--base", "base.json", "--head", "head.json", "--json"],
    ["--rule", "base-rule.json", "--head-rule", "-flag.json", "--base", "base.json", "--head", "head.json", "--json"],
    ["--rule", "base-rule.json", "--base", "base.json", "--head", "head.json", "--markdown", "--markdown"],
  ]) {
    const res = await invoke(args);
    assert.equal(res.code, 2, args.join(" "));
  }
});
