import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import {
  InvoiceSnapshotError,
  MAX_HARNESS_FILE_BYTES,
  MAX_REVISION_MANIFEST_BYTES,
  readInvoiceSnapshots,
} from "./invoice-snapshots.js";
import { VERIFY_DEMO_SCENARIOS } from "./verify.js";

const DEMO = "examples/demo-invoices";
const CANARY_SIDE_EFFECT = "CANARY_MUST_NOT_EXECUTE";

function baseHarnessFiles(): Record<string, string> {
  const guard = `throw new Error("${CANARY_SIDE_EFFECT}");\n`;
  return {
    [`${DEMO}/revision.json`]: JSON.stringify({ scenario: "correct" }) + "\n",
    [`${DEMO}/access-rule.json`]: JSON.stringify({ ruleId: "demo-invoices-read", version: 1 }) + "\n",
    [`${DEMO}/read-api.mjs`]: `// read-api\n${guard}`,
    [`${DEMO}/read-api.test.mjs`]: `// read-api.test\n${guard}`,
    [`${DEMO}/read-postgres.mjs`]: `// read-postgres\n${guard}`,
    [`${DEMO}/read-postgres.test.mjs`]: `// read-postgres.test\n${guard}`,
    [`${DEMO}/verify-evidence.mjs`]: `// verify-evidence\n${guard}`,
    [`${DEMO}/verify-evidence.test.mjs`]: `// verify-evidence.test\n${guard}`,
    [`${DEMO}/supabase/seed.sql`]: "SELECT 1;\n",
    [`${DEMO}/revisions/01-broken-rls/supabase/migrations/001_invoices.sql`]: "CREATE TABLE invoices (id int);\n",
    [`${DEMO}/revisions/03-fixed-rls/supabase/migrations/001_invoices.sql`]: "ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;\n",
  };
}

function runGit(repo: string, args: string[], env?: NodeJS.ProcessEnv): string {
  const res = spawnSync("git", ["-c", "commit.gpgsign=false", ...args], {
    cwd: repo,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Test",
      GIT_AUTHOR_EMAIL: "test@example.invalid",
      GIT_COMMITTER_NAME: "Test",
      GIT_COMMITTER_EMAIL: "test@example.invalid",
      ...env,
    },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (res.error) throw res.error;
  assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout.trim();
}

function writeFiles(repo: string, files: Record<string, string>): void {
  for (const [relPath, content] of Object.entries(files)) {
    const abs = join(repo, relPath);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, "utf8");
  }
}

function commitAll(repo: string, message: string): string {
  runGit(repo, ["add", "-A"]);
  runGit(repo, ["commit", "--allow-empty", "-m", message]);
  return runGit(repo, ["rev-parse", "HEAD"]);
}

function withSyntheticRepo(fn: (ctx: { repo: string; baseSha: string }) => void): void {
  const repo = mkdtempSync(join(tmpdir(), "lg-invoice-snapshots-"));
  try {
    runGit(repo, ["init", "-b", "main"]);
    writeFiles(repo, baseHarnessFiles());
    const baseSha = commitAll(repo, "base");
    fn({ repo, baseSha });
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
}

function expectSnapshotError(fn: () => unknown, expectedCode: InvoiceSnapshotError["code"]): InvoiceSnapshotError {
  let caught: unknown;
  try {
    fn();
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof InvoiceSnapshotError, `Expected InvoiceSnapshotError(${expectedCode}), got: ${String(caught)}`);
  assert.equal(caught.code, expectedCode, `Unexpected error code "${caught.code}" (${caught.message})`);
  assert.equal(caught.cause, undefined, "Error must not expose raw cause");
  assert.equal(caught.message.includes(CANARY_SIDE_EFFECT), false, "Error must not leak file contents");
  return caught;
}

describe("readInvoiceSnapshots", () => {
  test("reads full SHAs and scenarios from base and head without checkout or execution", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      runGit(repo, ["checkout", "-b", "feature/api-leak"]);
      writeFiles(repo, {
        [`${DEMO}/revision.json`]: JSON.stringify({ scenario: "api-leak" }) + "\n",
        "src/canary.txt": "feature-only\n",
      });
      const headSha = commitAll(repo, "head api-leak");

      // Switch back to main so neither HEAD nor the working tree has feature/api-leak checked out.
      runGit(repo, ["checkout", "main"]);
      const statusBefore = runGit(repo, ["status", "--porcelain"]);
      const branchBefore = runGit(repo, ["rev-parse", "--abbrev-ref", "HEAD"]);

      const result = readInvoiceSnapshots(repo, baseSha.slice(0, 7), "feature/api-leak");
      assert.deepEqual(result, {
        base: baseSha,
        head: headSha,
        baseScenario: "correct",
        headScenario: "api-leak",
        ruleChanged: false,
      });
      assert.match(result.base, /^[0-9a-f]{40,64}$/);
      assert.match(result.head, /^[0-9a-f]{40,64}$/);

      assert.equal(runGit(repo, ["status", "--porcelain"]), statusBefore);
      assert.equal(runGit(repo, ["rev-parse", "--abbrev-ref", "HEAD"]), branchBefore);
      assert.equal(readFileSync(join(repo, `${DEMO}/revision.json`), "utf8").includes("correct"), true);
    });
  });

  test("supports identical base and head commits (empty diff)", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      const result = readInvoiceSnapshots(repo, "HEAD", baseSha);
      assert.deepEqual(result, {
        base: baseSha,
        head: baseSha,
        baseScenario: "correct",
        headScenario: "correct",
        ruleChanged: false,
      });
    });
  });

  test("accepts every scenario listed in VERIFY_DEMO_SCENARIOS", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      for (const scenario of VERIFY_DEMO_SCENARIOS) {
        writeFiles(repo, {
          [`${DEMO}/revision.json`]: `{"scenario":"${scenario}"}`,
        });
        const headSha = commitAll(repo, `scenario ${scenario}`);
        const result = readInvoiceSnapshots(repo, baseSha, headSha);
        assert.equal(result.baseScenario, "correct");
        assert.equal(result.headScenario, scenario);
        assert.equal(result.ruleChanged, false);
      }
    });
  });

  test("signals ruleChanged when head modifies access-rule.json while base matches root", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      runGit(repo, ["checkout", "-b", "rule-edit"]);
      writeFiles(repo, {
        [`${DEMO}/revision.json`]: JSON.stringify({ scenario: "database-leak" }),
        [`${DEMO}/access-rule.json`]: JSON.stringify({ ruleId: "demo-invoices-read", version: 2 }),
      });
      const headSha = commitAll(repo, "edit rule");
      runGit(repo, ["checkout", "main"]);

      const result = readInvoiceSnapshots(repo, baseSha, headSha);
      assert.deepEqual(result, {
        base: baseSha,
        head: headSha,
        baseScenario: "correct",
        headScenario: "database-leak",
        ruleChanged: true,
      });
    });
  });

  test("rejects base access-rule.json differing from trusted root and missing/oversized head access-rule.json", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      writeFiles(repo, {
        [`${DEMO}/access-rule.json`]: JSON.stringify({ ruleId: "demo-invoices-read", version: 99 }),
      });
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, baseSha), "HARNESS_MISMATCH");
    });

    withSyntheticRepo(({ repo, baseSha }) => {
      runGit(repo, ["checkout", "-B", "del-rule", baseSha]);
      rmSync(join(repo, `${DEMO}/access-rule.json`));
      const delRuleSha = commitAll(repo, "delete rule");
      runGit(repo, ["checkout", "main"]);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, delRuleSha), "HARNESS_REDUCED");

      runGit(repo, ["checkout", "-B", "big-rule", baseSha]);
      writeFiles(repo, { [`${DEMO}/access-rule.json`]: "x".repeat(MAX_HARNESS_FILE_BYTES + 1) });
      const bigRuleSha = commitAll(repo, "oversized rule");
      runGit(repo, ["checkout", "main"]);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, bigRuleSha), "FILE_TOO_LARGE");
    });
  });

  test("rejects missing, invalid, non-commit, and flag-like revisions", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      const blobSha = runGit(repo, ["rev-parse", `HEAD:${DEMO}/revision.json`]);
      const treeSha = runGit(repo, ["rev-parse", `HEAD:${DEMO}`]);
      const badRefs = [
        "",
        " ",
        "refs/heads/does-not-exist",
        "deadbeef",
        blobSha,
        treeSha,
        "--all",
        "-h",
        "--upload-pack=sh",
        "HEAD:examples/demo-invoices/revision.json",
        "main..HEAD",
        "main\0extra",
      ];
      for (const badRef of badRefs) {
        expectSnapshotError(() => readInvoiceSnapshots(repo, badRef, baseSha), "INVALID_REVISION");
        expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, badRef), "INVALID_REVISION");
      }
    });
  });

  test("rejects invalid roots and repository subdirectories", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      expectSnapshotError(() => readInvoiceSnapshots("", baseSha, baseSha), "INVALID_ARGUMENTS");
      expectSnapshotError(() => readInvoiceSnapshots(join(repo, "missing"), baseSha, baseSha), "NOT_A_GIT_REPO");
      expectSnapshotError(() => readInvoiceSnapshots(join(repo, DEMO), baseSha, baseSha), "NOT_A_GIT_REPO");
      expectSnapshotError(() => readInvoiceSnapshots(join(repo, `${DEMO}/revision.json`), baseSha, baseSha), "NOT_A_GIT_REPO");
    });

    const nonGit = mkdtempSync(join(tmpdir(), "lg-non-git-"));
    try {
      expectSnapshotError(() => readInvoiceSnapshots(nonGit, "HEAD", "HEAD"), "NOT_A_GIT_REPO");
    } finally {
      rmSync(nonGit, { recursive: true, force: true });
    }
  });

  test("rejects invalid, extra-key, duplicate-key, escaped, and missing revision.json manifests", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      const badManifests: string[] = [
        "",
        "not-json",
        "[]",
        "null",
        '{"scenario":"unknown"}',
        '{"scenario":"correct","extra":true}',
        '{"scenario":"api-leak","scenario":"correct"}',
        '{"scenario":"\\u0063orrect"}',
        '{"\\u0073cenario":"correct"}',
        '{"scenario":123}',
        '{"scenario":"SECRET_CANARY"}',
      ];
      for (const raw of badManifests) {
        runGit(repo, ["checkout", "-B", "bad-manifest", baseSha]);
        writeFiles(repo, { [`${DEMO}/revision.json`]: raw });
        const badSha = commitAll(repo, "bad manifest");
        runGit(repo, ["checkout", "main"]);
        const err = expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, badSha), "INVALID_MANIFEST");
        assert.equal(err.message.includes("SECRET_CANARY"), false);
      }

      // Invalid UTF-8 bytes
      runGit(repo, ["checkout", "-B", "bad-utf8", baseSha]);
      writeFileSync(join(repo, `${DEMO}/revision.json`), Buffer.from([0xff, 0xfe, 0x00]));
      const badUtf8Sha = commitAll(repo, "bad utf8");
      runGit(repo, ["checkout", "main"]);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, badUtf8Sha), "INVALID_MANIFEST");

      // Missing revision.json
      runGit(repo, ["checkout", "-B", "no-manifest", baseSha]);
      rmSync(join(repo, `${DEMO}/revision.json`));
      const missingSha = commitAll(repo, "remove manifest");
      runGit(repo, ["checkout", "main"]);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, missingSha), "MISSING_FILE");
    });
  });

  test("rejects oversized revision.json and harness files in Git and in trusted root", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      // Oversized revision.json in head
      runGit(repo, ["checkout", "-B", "big-manifest", baseSha]);
      writeFiles(repo, {
        [`${DEMO}/revision.json`]: `{"scenario":"correct"}${" ".repeat(MAX_REVISION_MANIFEST_BYTES)}`,
      });
      const bigManifestSha = commitAll(repo, "big manifest");
      runGit(repo, ["checkout", "main"]);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, bigManifestSha), "FILE_TOO_LARGE");

      // Oversized harness file in head
      runGit(repo, ["checkout", "-B", "big-harness", baseSha]);
      writeFiles(repo, {
        [`${DEMO}/read-api.mjs`]: "a".repeat(MAX_HARNESS_FILE_BYTES + 1),
      });
      const bigHarnessSha = commitAll(repo, "big harness");
      runGit(repo, ["checkout", "main"]);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, bigHarnessSha), "FILE_TOO_LARGE");

      // Oversized harness file in trusted root
      writeFiles(repo, {
        [`${DEMO}/read-api.mjs`]: "a".repeat(MAX_HARNESS_FILE_BYTES + 1),
      });
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, baseSha), "FILE_TOO_LARGE");
    });
  });

  test("rejects symlinks in Git revisions and in trusted root", () => {
    const symlinkTargets = [
      `${DEMO}/revision.json`,
      `${DEMO}/access-rule.json`,
      `${DEMO}/read-api.mjs`,
      `${DEMO}/revisions/03-fixed-rls/supabase/migrations/001_invoices.sql`,
    ];

    for (const target of symlinkTargets) {
      withSyntheticRepo(({ repo, baseSha }) => {
        runGit(repo, ["checkout", "-b", "sym-head"]);
        rmSync(join(repo, target));
        symlinkSync("/etc/hosts", join(repo, target));
        const headSha = commitAll(repo, `symlink ${target}`);
        runGit(repo, ["checkout", "main"]);
        expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, headSha), "SYMLINK_REJECTED");
      });
    }

    // Symlinked examples/demo-invoices directory in head
    withSyntheticRepo(({ repo, baseSha }) => {
      runGit(repo, ["checkout", "-b", "sym-dir"]);
      rmSync(join(repo, DEMO), { recursive: true, force: true });
      symlinkSync("/tmp", join(repo, DEMO));
      const headSha = commitAll(repo, "symlink dir");
      runGit(repo, ["checkout", "main"]);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, headSha), "SYMLINK_REJECTED");
    });

    // Symlinked harness file in trusted root
    withSyntheticRepo(({ repo, baseSha }) => {
      const target = join(repo, `${DEMO}/read-postgres.mjs`);
      const backup = join(repo, "real-read-postgres.mjs");
      writeFileSync(backup, readFileSync(target));
      rmSync(target);
      symlinkSync(backup, target);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, baseSha), "SYMLINK_REJECTED");
    });

    // Symlinked parent directory in trusted root
    withSyntheticRepo(({ repo, baseSha }) => {
      const outside = mkdtempSync(join(tmpdir(), "lg-outside-"));
      try {
        const supabaseDir = join(repo, `${DEMO}/supabase`);
        const outsideSupabase = join(outside, "supabase");
        mkdirSync(outsideSupabase, { recursive: true });
        writeFileSync(join(outsideSupabase, "seed.sql"), readFileSync(join(supabaseDir, "seed.sql")));
        rmSync(supabaseDir, { recursive: true, force: true });
        symlinkSync(outsideSupabase, supabaseDir);
        expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, baseSha), "SYMLINK_REJECTED");
      } finally {
        rmSync(outside, { recursive: true, force: true });
      }
    });
  });

  test("rejects directory entries replacing harness files", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      runGit(repo, ["checkout", "-b", "dir-entry"]);
      const target = join(repo, `${DEMO}/read-api.mjs`);
      rmSync(target);
      mkdirSync(target, { recursive: true });
      writeFileSync(join(target, "inner.js"), "export {};\n");
      const headSha = commitAll(repo, "dir instead of file");
      runGit(repo, ["checkout", "main"]);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, headSha), "UNSUPPORTED_ENTRY");
    });
  });

  test("rejects modified or deleted harness files, tests, seed, and migrations", () => {
    const invariantPaths = [
      `${DEMO}/read-api.mjs`,
      `${DEMO}/read-api.test.mjs`,
      `${DEMO}/read-postgres.mjs`,
      `${DEMO}/read-postgres.test.mjs`,
      `${DEMO}/verify-evidence.mjs`,
      `${DEMO}/verify-evidence.test.mjs`,
      `${DEMO}/supabase/seed.sql`,
      `${DEMO}/revisions/01-broken-rls/supabase/migrations/001_invoices.sql`,
      `${DEMO}/revisions/03-fixed-rls/supabase/migrations/001_invoices.sql`,
    ];

    for (const relPath of invariantPaths) {
      withSyntheticRepo(({ repo, baseSha }) => {
        // Modified in head
        runGit(repo, ["checkout", "-B", "mod-head", baseSha]);
        writeFiles(repo, { [relPath]: "// tampered\n" });
        const modSha = commitAll(repo, `modify ${relPath}`);
        runGit(repo, ["checkout", "main"]);
        expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, modSha), "HARNESS_MISMATCH");

        // Deleted in head
        runGit(repo, ["checkout", "-B", "del-head", baseSha]);
        rmSync(join(repo, relPath));
        const delSha = commitAll(repo, `delete ${relPath}`);
        runGit(repo, ["checkout", "main"]);
        expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, delSha), "HARNESS_REDUCED");
      });
    }

    // Extra migration added in head
    withSyntheticRepo(({ repo, baseSha }) => {
      runGit(repo, ["checkout", "-b", "extra-migration"]);
      writeFiles(repo, {
        [`${DEMO}/revisions/03-fixed-rls/supabase/migrations/002_evil.sql`]: "SELECT 2;\n",
      });
      const headSha = commitAll(repo, "add extra migration");
      runGit(repo, ["checkout", "main"]);
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, headSha), "HARNESS_MISMATCH");
    });

    // Extra migration added only in trusted root
    withSyntheticRepo(({ repo, baseSha }) => {
      writeFiles(repo, {
        [`${DEMO}/revisions/01-broken-rls/supabase/migrations/002_extra.sql`]: "SELECT 2;\n",
      });
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, baseSha), "HARNESS_MISMATCH");
    });

    // Dirty trusted root modifying harness file
    withSyntheticRepo(({ repo, baseSha }) => {
      writeFiles(repo, { [`${DEMO}/read-api.test.mjs`]: "// edited locally\n" });
      expectSnapshotError(() => readInvoiceSnapshots(repo, baseSha, baseSha), "HARNESS_MISMATCH");
    });
  });

  test("ignores ambient GIT_DIR and git replace refs", () => {
    withSyntheticRepo(({ repo, baseSha }) => {
      const decoy = mkdtempSync(join(tmpdir(), "lg-decoy-git-"));
      try {
        runGit(decoy, ["init", "-b", "main"]);
        // Create a replacement commit claiming api-leak instead of correct.
        runGit(repo, ["checkout", "-b", "spoof"]);
        writeFiles(repo, { [`${DEMO}/revision.json`]: '{"scenario":"api-leak"}' });
        const spoofSha = commitAll(repo, "spoof");
        runGit(repo, ["checkout", "main"]);
        runGit(repo, ["replace", baseSha, spoofSha]);

        const prevGitDir = process.env.GIT_DIR;
        process.env.GIT_DIR = join(decoy, ".git");
        try {
          const result = readInvoiceSnapshots(repo, baseSha, baseSha);
          assert.equal(result.baseScenario, "correct");
          assert.equal(result.headScenario, "correct");
          assert.equal(result.ruleChanged, false);
        } finally {
          if (prevGitDir === undefined) delete process.env.GIT_DIR;
          else process.env.GIT_DIR = prevGitDir;
        }
      } finally {
        rmSync(decoy, { recursive: true, force: true });
      }
    });
  });
});
