import { strict as assert } from "node:assert";
import { linkSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { AccessObservation, ApprovedAccessRule } from "@luregate/core";
import { runRuleCompare } from "./rule-compare.js";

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
