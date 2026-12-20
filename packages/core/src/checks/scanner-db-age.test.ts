import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { buildReport } from "../report.js";
import type { ExternalScannerTool } from "../types.js";
import {
  DEFAULT_SCANNER_DB_MAX_AGE_MS,
  DEFAULT_SCANNER_DB_POLICIES,
  SCANNER_DB_AGE_DAY_MS,
  evaluateScannerDatabaseAge,
  formatDatabaseAgeFinding,
  getDefaultScannerDatabasePolicy,
  inspectLocalDatabaseFileAge,
  redactDatabaseAgeDiagnostic,
  type ScannerDatabaseAgeEvaluation,
} from "./scanner-db-age.js";

const CHECK_REPORT_SCHEMA_PATH = resolve(
  import.meta.dirname,
  "../../../../schemas/luregate.check-report.0.1.0.schema.json",
);

const ALL_SIX_TOOLS: readonly ExternalScannerTool[] = [
  "gitleaks",
  "betterleaks",
  "trivy",
  "opengrep",
  "semgrep",
  "nuclei",
];

const FIXED_NOW_ISO = "2026-12-20T12:00:00.000Z";
const FIXED_NOW_MS = Date.parse(FIXED_NOW_ISO);

function withTempDir(prefix: string, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function withNoFetch(fn: () => void): void {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (() => {
    throw new Error("Network access via fetch() is forbidden in scanner-db-age");
  }) as typeof fetch;
  try {
    fn();
  } finally {
    globalThis.fetch = originalFetch;
  }
}

function assertNoPathLeak(text: string, forbiddenPaths: string[]): void {
  for (const forbidden of forbiddenPaths) {
    assert.ok(
      !text.includes(forbidden),
      `Expected diagnostic not to leak path "${forbidden}", got: ${text}`,
    );
  }
}

test("default scanner database policies cover all six tools and are immutable", () => {
  assert.ok(Object.isFrozen(DEFAULT_SCANNER_DB_MAX_AGE_MS));
  assert.ok(Object.isFrozen(DEFAULT_SCANNER_DB_POLICIES));

  for (const tool of ALL_SIX_TOOLS) {
    const policy = getDefaultScannerDatabasePolicy(tool);
    assert.ok(policy, `Missing default policy for ${tool}`);
    assert.ok(Object.isFrozen(policy));
    assert.ok(Object.isFrozen(policy.metadataFields));
    assert.equal(policy.tool, tool);
    assert.equal(policy.defaultMaxAgeMs, DEFAULT_SCANNER_DB_MAX_AGE_MS[tool]);
    assert.ok(policy.defaultMaxAgeMs > 0);
  }

  assert.equal(DEFAULT_SCANNER_DB_MAX_AGE_MS.trivy, 7 * SCANNER_DB_AGE_DAY_MS);
  assert.equal(DEFAULT_SCANNER_DB_MAX_AGE_MS.nuclei, 30 * SCANNER_DB_AGE_DAY_MS);
  assert.equal(DEFAULT_SCANNER_DB_MAX_AGE_MS.opengrep, 30 * SCANNER_DB_AGE_DAY_MS);
  assert.equal(DEFAULT_SCANNER_DB_MAX_AGE_MS.semgrep, 30 * SCANNER_DB_AGE_DAY_MS);
  assert.equal(DEFAULT_SCANNER_DB_MAX_AGE_MS.gitleaks, 90 * SCANNER_DB_AGE_DAY_MS);
  assert.equal(DEFAULT_SCANNER_DB_MAX_AGE_MS.betterleaks, 90 * SCANNER_DB_AGE_DAY_MS);

  // Prototype keys must never resolve as policies.
  assert.equal(getDefaultScannerDatabasePolicy("toString"), undefined);
  assert.equal(getDefaultScannerDatabasePolicy("__proto__"), undefined);
  assert.equal(getDefaultScannerDatabasePolicy("constructor"), undefined);
  assert.equal(getDefaultScannerDatabasePolicy("custom-scanner"), undefined);
});

test("evaluateScannerDatabaseAge enforces exact maxAgeMs boundaries (maxAgeMs - 1, === maxAgeMs, maxAgeMs + 1)", () => {
  const maxAgeMs = 24 * 60 * 60 * 1000;

  // maxAgeMs - 1 => fresh
  const justUnder = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: new Date(FIXED_NOW_MS - (maxAgeMs - 1)).toISOString() },
    { now: FIXED_NOW_ISO, maxAgeMs },
  );
  assert.equal(justUnder.status, "fresh");
  assert.equal(justUnder.reason, "within-max-age");
  assert.equal(justUnder.blocking, false);
  assert.equal(justUnder.decision, "allow");
  assert.equal(justUnder.ageMs, maxAgeMs - 1);
  assert.equal(justUnder.futureSkewMs, 0);
  assert.equal(justUnder.maxAgeMs, maxAgeMs);
  assert.equal(justUnder.evaluatedAt, FIXED_NOW_ISO);
  assert.ok(Object.isFrozen(justUnder));

  // === maxAgeMs => fresh (inclusive upper bound)
  const exact = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: FIXED_NOW_MS - maxAgeMs },
    { now: FIXED_NOW_MS, maxAgeMs },
  );
  assert.equal(exact.status, "fresh");
  assert.equal(exact.reason, "within-max-age");
  assert.equal(exact.blocking, false);
  assert.equal(exact.decision, "allow");
  assert.equal(exact.ageMs, maxAgeMs);

  // maxAgeMs + 1 => stale (strictly blocking in enforceMaxAge mode)
  const justOver = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: new Date(FIXED_NOW_MS - (maxAgeMs + 1)) },
    { now: new Date(FIXED_NOW_MS), maxAgeMs },
  );
  assert.equal(justOver.status, "stale");
  assert.equal(justOver.reason, "exceeds-max-age");
  assert.equal(justOver.enforceMaxAge, true);
  assert.equal(justOver.blocking, true);
  assert.equal(justOver.decision, "block");
  assert.equal(justOver.ageMs, maxAgeMs + 1);

  // Default policy boundary check for trivy (7 days)
  const trivyDefault = DEFAULT_SCANNER_DB_MAX_AGE_MS.trivy;
  assert.equal(
    evaluateScannerDatabaseAge(
      { tool: "trivy", updatedAt: FIXED_NOW_MS - trivyDefault },
      { now: FIXED_NOW_MS },
    ).status,
    "fresh",
  );
  assert.equal(
    evaluateScannerDatabaseAge(
      { tool: "trivy", updatedAt: FIXED_NOW_MS - trivyDefault - 1 },
      { now: FIXED_NOW_MS },
    ).status,
    "stale",
  );

  // Zero maxAgeMs allows only exact match at age 0
  assert.equal(
    evaluateScannerDatabaseAge(
      { tool: "nuclei", updatedAt: FIXED_NOW_MS },
      { now: FIXED_NOW_MS, maxAgeMs: 0 },
    ).status,
    "fresh",
  );
  assert.equal(
    evaluateScannerDatabaseAge(
      { tool: "nuclei", updatedAt: FIXED_NOW_MS - 1 },
      { now: FIXED_NOW_MS, maxAgeMs: 0 },
    ).status,
    "stale",
  );
});

test("evaluateScannerDatabaseAge accepts RFC 3339 timezone offsets", () => {
  // 2026-12-20T14:00:00+02:00 === 2026-12-20T12:00:00.000Z (age 0ms)
  const res = evaluateScannerDatabaseAge(
    { tool: "opengrep", updatedAt: "2026-12-20T14:00:00+02:00" },
    { now: FIXED_NOW_ISO },
  );
  assert.equal(res.status, "fresh");
  assert.equal(res.ageMs, 0);
  assert.equal(res.updatedAt, FIXED_NOW_ISO);
});

test("evaluateScannerDatabaseAge fails closed on missing metadata, missing timestamp, and unknown policy", () => {
  for (const metadata of [
    null,
    undefined,
    { tool: "trivy" },
    { tool: "trivy", updatedAt: undefined },
    { tool: "trivy", updatedAt: null },
  ]) {
    const res = evaluateScannerDatabaseAge(metadata, { now: FIXED_NOW_ISO });
    assert.equal(res.status, "unknown");
    assert.equal(res.blocking, true);
    assert.equal(res.decision, "block");
    assert.equal(res.updatedAt, null);
    assert.equal(res.ageMs, null);
  }

  const missingMeta = evaluateScannerDatabaseAge(null, { now: FIXED_NOW_ISO });
  assert.equal(missingMeta.reason, "missing-metadata");

  const missingTs = evaluateScannerDatabaseAge(
    { tool: "semgrep", source: "metadata-json" },
    { now: FIXED_NOW_ISO },
  );
  assert.equal(missingTs.reason, "missing-timestamp");
  assert.equal(missingTs.source, "metadata-json");

  const unknownTool = evaluateScannerDatabaseAge(
    { tool: "custom-scanner", updatedAt: FIXED_NOW_ISO },
    { now: FIXED_NOW_ISO },
  );
  assert.equal(unknownTool.status, "unknown");
  assert.equal(unknownTool.reason, "unknown-policy");
  assert.equal(unknownTool.blocking, true);
  assert.equal(unknownTool.maxAgeMs, null);

  // Explicit maxAgeMs unblocks unknown tool when timestamp is fresh.
  const unknownToolWithOverride = evaluateScannerDatabaseAge(
    { tool: "custom-scanner", updatedAt: FIXED_NOW_ISO },
    { now: FIXED_NOW_ISO, maxAgeMs: 60_000 },
  );
  assert.equal(unknownToolWithOverride.status, "fresh");
  assert.equal(unknownToolWithOverride.blocking, false);
});

test("evaluateScannerDatabaseAge fails closed on malformed, future, and invalid clock/limit inputs", () => {
  const invalidTimestamps: unknown[] = [
    "",
    "   ",
    "not-a-timestamp",
    "2026-12-20 12:00:00Z",
    "2026-12-20T12:00:00", // missing timezone
    "2026-02-30T00:00:00Z", // invalid calendar date
    "2026-12-20T12:00:00+25:00", // invalid timezone offset
    "Dec 20, 2026",
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    -1,
    9e20,
    new Date("invalid"),
    {},
    true,
  ];

  for (const bad of invalidTimestamps) {
    const res = evaluateScannerDatabaseAge(
      { tool: "trivy", updatedAt: bad as string },
      { now: FIXED_NOW_ISO },
    );
    assert.equal(res.status, "invalid", `Expected invalid for ${String(bad)}`);
    assert.equal(res.reason, "invalid-timestamp");
    assert.equal(res.blocking, true);
    assert.equal(res.decision, "block");
  }

  // Future timestamp rejected when maxFutureSkewMs is default 0
  const future = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: FIXED_NOW_MS + 1 },
    { now: FIXED_NOW_MS },
  );
  assert.equal(future.status, "invalid");
  assert.equal(future.reason, "future-timestamp");
  assert.equal(future.blocking, true);
  assert.equal(future.ageMs, null);
  assert.equal(future.futureSkewMs, 1);

  // Future timestamp tolerated strictly up to maxFutureSkewMs
  const withinSkew = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: FIXED_NOW_MS + 5_000 },
    { now: FIXED_NOW_MS, maxFutureSkewMs: 5_000 },
  );
  assert.equal(withinSkew.status, "fresh");
  assert.equal(withinSkew.ageMs, 0);
  assert.equal(withinSkew.futureSkewMs, 5_000);

  const overSkew = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: FIXED_NOW_MS + 5_001 },
    { now: FIXED_NOW_MS, maxFutureSkewMs: 5_000 },
  );
  assert.equal(overSkew.status, "invalid");
  assert.equal(overSkew.reason, "future-timestamp");
  assert.equal(overSkew.futureSkewMs, 5_001);

  // Invalid reference clock fails closed (never falls back to Date.now())
  for (const badNow of ["", "not-a-date", Number.NaN, -100, new Date("invalid")]) {
    const res = evaluateScannerDatabaseAge(
      { tool: "trivy", updatedAt: FIXED_NOW_ISO },
      { now: badNow as string },
    );
    assert.equal(res.status, "invalid");
    assert.equal(res.reason, "invalid-clock");
    assert.equal(res.evaluatedAt, null);
    assert.equal(res.blocking, true);
  }

  // Invalid maxAgeMs / maxFutureSkewMs fail closed
  for (const badMaxAge of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
    const res = evaluateScannerDatabaseAge(
      { tool: "trivy", updatedAt: FIXED_NOW_ISO },
      { now: FIXED_NOW_ISO, maxAgeMs: badMaxAge },
    );
    assert.equal(res.status, "invalid");
    assert.equal(res.reason, "invalid-max-age");
    assert.equal(res.blocking, true);
  }

  const badSkew = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: FIXED_NOW_ISO },
    { now: FIXED_NOW_ISO, maxFutureSkewMs: -1 },
  );
  assert.equal(badSkew.status, "invalid");
  assert.equal(badSkew.reason, "invalid-future-skew");
  assert.equal(badSkew.blocking, true);
});

test("advisory mode (enforceMaxAge: false) keeps status honest without blocking", () => {
  const staleWarn = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: FIXED_NOW_MS - 30 * SCANNER_DB_AGE_DAY_MS },
    { now: FIXED_NOW_MS, enforceMaxAge: false },
  );
  assert.equal(staleWarn.status, "stale");
  assert.equal(staleWarn.enforceMaxAge, false);
  assert.equal(staleWarn.blocking, false);
  assert.equal(staleWarn.decision, "warn");

  const unknownWarn = evaluateScannerDatabaseAge(
    { tool: "trivy" },
    { now: FIXED_NOW_MS, enforceMaxAge: false },
  );
  assert.equal(unknownWarn.status, "unknown");
  assert.equal(unknownWarn.blocking, false);
  assert.equal(unknownWarn.decision, "warn");

  const invalidWarn = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: "bad" },
    { now: FIXED_NOW_MS, enforceMaxAge: false },
  );
  assert.equal(invalidWarn.status, "invalid");
  assert.equal(invalidWarn.blocking, false);
  assert.equal(invalidWarn.decision, "warn");
});

test("diagnostics and labels redact secrets and absolute filesystem paths", () => {
  const fakeSecret = ["sk", "live", "1234567890abcdefghijklmnop"].join("_");
  const fakeToken = ["ghp", "1234567890abcdefghijklmnopqrstuv"].join("_");
  const redacted = redactDatabaseAgeDiagnostic(
    `failed reading /home/alice/.cache/trivy/metadata.json and C:\\Users\\alice\\db.json with Bearer ${fakeToken} and token=${fakeSecret} file:///tmp/secret.json \\\\server\\share\\db`,
  );

  assert.ok(!redacted.includes("/home/alice"));
  assert.ok(!redacted.includes("C:\\Users\\alice"));
  assert.ok(!redacted.includes("file:///tmp/secret.json"));
  assert.ok(!redacted.includes("\\\\server\\share\\db"));
  assert.ok(!redacted.includes(fakeSecret));
  assert.ok(!redacted.includes(fakeToken));
  assert.match(redacted, /\[path-redacted\]/);
  assert.match(redacted, /\[REDACTED\]/);

  // Prose with slashes stays intact.
  assert.equal(
    redactDatabaseAgeDiagnostic("refresh daily/weekly using tag/commit"),
    "refresh daily/weekly using tag/commit",
  );

  // Malicious tool, artifact, and revision inputs are sanitized.
  const evalRes = evaluateScannerDatabaseAge(
    {
      tool: `trivy/${fakeSecret}`,
      artifact: "../secret/path.db",
      revision: `rev-${fakeToken}-/etc/passwd`,
      updatedAt: FIXED_NOW_ISO,
    },
    { now: FIXED_NOW_ISO, maxAgeMs: 1000 },
  );
  assert.equal(evalRes.tool, "unknown");
  assert.equal(evalRes.artifact, "unknown-database");
  assert.ok(!evalRes.revision?.includes(fakeToken));
  assert.ok(!evalRes.revision?.includes("/etc/passwd"));
  assert.ok(!evalRes.diagnostic.includes(fakeSecret));
});

test("inspectLocalDatabaseFileAge reads Trivy metadata JSON offline without leaking paths", () => {
  withNoFetch(() => {
    withTempDir("luregate-db-age-json-", (dir) => {
      const metaPath = join(dir, "metadata.json");
      const freshUpdatedAt = new Date(FIXED_NOW_MS - 2 * 60 * 60 * 1000).toISOString();
      const staleUpdatedAt = new Date(FIXED_NOW_MS - 10 * SCANNER_DB_AGE_DAY_MS).toISOString();

      // Fresh Trivy metadata
      writeFileSync(
        metaPath,
        JSON.stringify({
          Version: 2,
          NextUpdate: new Date(FIXED_NOW_MS + 6 * 60 * 60 * 1000).toISOString(),
          UpdatedAt: freshUpdatedAt,
          DownloadedAt: FIXED_NOW_ISO,
        }),
        "utf8",
      );

      const fresh = inspectLocalDatabaseFileAge("metadata.json", {
        tool: "trivy",
        baseDir: dir,
        now: FIXED_NOW_ISO,
      });
      assert.equal(fresh.status, "fresh");
      assert.equal(fresh.source, "metadata-json");
      assert.equal(fresh.updatedAt, freshUpdatedAt);
      assert.equal(fresh.revision, undefined);
      assertNoPathLeak(fresh.diagnostic, [dir, metaPath]);

      // Prefers UpdatedAt over newer DownloadedAt (copying an old DB must stay stale)
      writeFileSync(
        metaPath,
        JSON.stringify({
          Version: "v2-2026-12-10",
          UpdatedAt: staleUpdatedAt,
          DownloadedAt: FIXED_NOW_ISO,
        }),
        "utf8",
      );
      const stale = inspectLocalDatabaseFileAge("metadata.json", {
        tool: "trivy",
        baseDir: dir,
        now: FIXED_NOW_ISO,
      });
      assert.equal(stale.status, "stale");
      assert.equal(stale.reason, "exceeds-max-age");
      assert.equal(stale.updatedAt, staleUpdatedAt);
      assert.equal(stale.revision, "v2-2026-12-10");
      assert.equal(stale.blocking, true);
      assertNoPathLeak(stale.diagnostic, [dir, metaPath]);

      // Missing timestamp in JSON must fail closed as unknown (never fall back to fresh mtime)
      writeFileSync(metaPath, JSON.stringify({ Version: 2, note: "no timestamp" }), "utf8");
      const nowSec = Math.floor(FIXED_NOW_MS / 1000);
      utimesSync(metaPath, nowSec, nowSec);
      const missingTs = inspectLocalDatabaseFileAge("metadata.json", {
        tool: "trivy",
        baseDir: dir,
        now: FIXED_NOW_ISO,
      });
      assert.equal(missingTs.status, "unknown");
      assert.equal(missingTs.reason, "missing-timestamp");
      assert.equal(missingTs.source, "metadata-json");
      assertNoPathLeak(missingTs.diagnostic, [dir, metaPath]);

      // Invalid explicit UpdatedAt must NOT fall back to valid DownloadedAt
      writeFileSync(
        metaPath,
        JSON.stringify({ UpdatedAt: "invalid-date", DownloadedAt: FIXED_NOW_ISO }),
        "utf8",
      );
      const invalidField = inspectLocalDatabaseFileAge("metadata.json", {
        tool: "trivy",
        baseDir: dir,
        now: FIXED_NOW_ISO,
      });
      assert.equal(invalidField.status, "invalid");
      assert.equal(invalidField.reason, "invalid-timestamp");
      assertNoPathLeak(invalidField.diagnostic, [dir, metaPath]);

      // Malformed JSON containing a secret must not leak snippet or secret
      const fakeSecret = ["sk", "live", "9876543210abcdefghijklmnop"].join("_");
      writeFileSync(metaPath, `{"secret":"${fakeSecret}`, "utf8");
      const badJson = inspectLocalDatabaseFileAge("metadata.json", {
        tool: "trivy",
        baseDir: dir,
        now: FIXED_NOW_ISO,
      });
      assert.equal(badJson.status, "invalid");
      assert.equal(badJson.reason, "invalid-metadata-json");
      assert.ok(!badJson.diagnostic.includes(fakeSecret));
      assertNoPathLeak(badJson.diagnostic, [dir, metaPath]);

      // Non-object JSON root
      writeFileSync(metaPath, JSON.stringify([FIXED_NOW_ISO]), "utf8");
      const arrayJson = inspectLocalDatabaseFileAge("metadata.json", {
        tool: "trivy",
        baseDir: dir,
        now: FIXED_NOW_ISO,
      });
      assert.equal(arrayJson.status, "invalid");
      assert.equal(arrayJson.reason, "invalid-metadata-json");

      // Oversized JSON metadata rejected before parsing
      writeFileSync(metaPath, JSON.stringify({ UpdatedAt: FIXED_NOW_ISO, pad: "x".repeat(512) }), "utf8");
      const oversized = inspectLocalDatabaseFileAge("metadata.json", {
        tool: "trivy",
        baseDir: dir,
        now: FIXED_NOW_ISO,
        maxMetadataBytes: 128,
      });
      assert.equal(oversized.status, "invalid");
      assert.equal(oversized.reason, "oversized-metadata");
      assertNoPathLeak(oversized.diagnostic, [dir, metaPath]);
    });
  });
});

test("inspectLocalDatabaseFileAge supports mtime mode, missing files, and symlink/traversal protections", () => {
  withNoFetch(() => {
    withTempDir("luregate-db-age-fs-", (dir) => {
      withTempDir("luregate-db-age-outside-", (outsideDir) => {
        const dbFile = join(dir, "trivy.db");
        writeFileSync(dbFile, "synthetic-db", "utf8");

        const freshTime = new Date(FIXED_NOW_MS - 3_600_000);
        utimesSync(dbFile, freshTime, freshTime);
        const mtimeFresh = inspectLocalDatabaseFileAge("trivy.db", {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
        });
        assert.equal(mtimeFresh.status, "fresh");
        assert.equal(mtimeFresh.source, "file-mtime");
        assertNoPathLeak(mtimeFresh.diagnostic, [dir, dbFile]);

        const staleTime = new Date(FIXED_NOW_MS - 8 * SCANNER_DB_AGE_DAY_MS);
        utimesSync(dbFile, staleTime, staleTime);
        const mtimeStale = inspectLocalDatabaseFileAge(dbFile, {
          tool: "trivy",
          now: FIXED_NOW_MS,
          mode: "mtime",
        });
        assert.equal(mtimeStale.status, "stale");
        assert.equal(mtimeStale.source, "file-mtime");
        assertNoPathLeak(mtimeStale.diagnostic, [dir, dbFile]);

        const futureTime = new Date(FIXED_NOW_MS + 60_000);
        utimesSync(dbFile, futureTime, futureTime);
        const mtimeFuture = inspectLocalDatabaseFileAge("trivy.db", {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
          mode: "mtime",
        });
        assert.equal(mtimeFuture.status, "invalid");
        assert.equal(mtimeFuture.reason, "future-timestamp");

        // Missing file => unknown
        const missing = inspectLocalDatabaseFileAge("missing.json", {
          tool: "nuclei",
          baseDir: dir,
          now: FIXED_NOW_MS,
        });
        assert.equal(missing.status, "unknown");
        assert.equal(missing.reason, "missing-metadata");
        assertNoPathLeak(missing.diagnostic, [dir]);

        // Directory target => not-regular-file
        const subDir = join(dir, "subdir");
        mkdirSync(subDir);
        const dirRes = inspectLocalDatabaseFileAge("subdir", {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
        });
        assert.equal(dirRes.status, "invalid");
        assert.equal(dirRes.reason, "not-regular-file");
        assertNoPathLeak(dirRes.diagnostic, [dir, subDir]);

        // Traversal outside baseDir (relative and absolute)
        const outsideMeta = join(outsideDir, "metadata.json");
        writeFileSync(outsideMeta, JSON.stringify({ UpdatedAt: FIXED_NOW_ISO }), "utf8");
        const relEscape = inspectLocalDatabaseFileAge("../escape/metadata.json", {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
        });
        assert.equal(relEscape.status, "invalid");
        assert.equal(relEscape.reason, "path-traversal-rejected");
        assertNoPathLeak(relEscape.diagnostic, [dir, outsideDir]);

        const absEscape = inspectLocalDatabaseFileAge(outsideMeta, {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
        });
        assert.equal(absEscape.status, "invalid");
        assert.equal(absEscape.reason, "path-traversal-rejected");
        assertNoPathLeak(absEscape.diagnostic, [dir, outsideDir, outsideMeta]);

        // NUL byte rejected
        const nulPath = inspectLocalDatabaseFileAge("metadata.json\0.txt", {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
        });
        assert.equal(nulPath.status, "invalid");
        assert.equal(nulPath.reason, "path-traversal-rejected");

        // Direct symlink rejected by default
        const linkFile = join(dir, "link-metadata.json");
        symlinkSync(outsideMeta, linkFile);
        const symDirect = inspectLocalDatabaseFileAge("link-metadata.json", {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
        });
        assert.equal(symDirect.status, "invalid");
        assert.equal(symDirect.reason, "symlink-rejected");
        assertNoPathLeak(symDirect.diagnostic, [dir, outsideDir, linkFile, outsideMeta]);

        // Direct symlink without baseDir also rejected by default
        const symNoBase = inspectLocalDatabaseFileAge(linkFile, {
          tool: "trivy",
          now: FIXED_NOW_MS,
        });
        assert.equal(symNoBase.status, "invalid");
        assert.equal(symNoBase.reason, "symlink-rejected");
        assertNoPathLeak(symNoBase.diagnostic, [dir, linkFile, outsideMeta]);

        // Intermediate symlink directory under baseDir rejected
        const linkDir = join(dir, "linked-dir");
        symlinkSync(outsideDir, linkDir);
        const symIntermediate = inspectLocalDatabaseFileAge("linked-dir/metadata.json", {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
        });
        assert.equal(symIntermediate.status, "invalid");
        assert.equal(symIntermediate.reason, "symlink-rejected");
        assertNoPathLeak(symIntermediate.diagnostic, [dir, outsideDir, linkDir]);

        // Even with rejectSymlinks: false, escaping baseDir is still blocked
        const symEscapeAllowedFlag = inspectLocalDatabaseFileAge("link-metadata.json", {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
          rejectSymlinks: false,
        });
        assert.equal(symEscapeAllowedFlag.status, "invalid");
        assert.equal(symEscapeAllowedFlag.reason, "path-traversal-rejected");

        // With rejectSymlinks: false, an internal symlink staying inside baseDir succeeds
        const internalMeta = join(dir, "real-metadata.json");
        writeFileSync(internalMeta, JSON.stringify({ UpdatedAt: FIXED_NOW_ISO }), "utf8");
        const internalLink = join(dir, "internal-link.json");
        symlinkSync(internalMeta, internalLink);
        const symInternal = inspectLocalDatabaseFileAge("internal-link.json", {
          tool: "trivy",
          baseDir: dir,
          now: FIXED_NOW_MS,
          rejectSymlinks: false,
        });
        assert.equal(symInternal.status, "fresh");
      });
    });
  });
});

test("formatDatabaseAgeFinding produces CheckReport 0.1.0 compatible findings and never emits false pass", () => {
  const schema = JSON.parse(readFileSync(CHECK_REPORT_SCHEMA_PATH, "utf8")) as {
    $defs: {
      FindingStatus: { enum: string[] };
      Severity: { enum: string[] };
      FindingCategory: { enum: string[] };
      CheckEvidenceKind: { enum: string[] };
    };
  };

  const cases: Array<{
    name: string;
    evaluation: ScannerDatabaseAgeEvaluation;
    options?: Parameters<typeof formatDatabaseAgeFinding>[1];
    expectedRuleId: string;
    expectedStatus: string;
    expectedOverall: string;
  }> = [
    {
      name: "fresh passes",
      evaluation: evaluateScannerDatabaseAge(
        { tool: "trivy", updatedAt: FIXED_NOW_ISO, revision: "db-2026-12-20" },
        { now: FIXED_NOW_ISO },
      ),
      expectedRuleId: "EXT-TRIVY-DB-OK",
      expectedStatus: "pass",
      expectedOverall: "pass",
    },
    {
      name: "stale defaults to incomplete",
      evaluation: evaluateScannerDatabaseAge(
        { tool: "trivy", updatedAt: FIXED_NOW_MS - 10 * SCANNER_DB_AGE_DAY_MS },
        { now: FIXED_NOW_MS },
      ),
      expectedRuleId: "EXT-TRIVY-DB-STALE",
      expectedStatus: "incomplete",
      expectedOverall: "incomplete",
    },
    {
      name: "stale can emit fail when caller requests it",
      evaluation: evaluateScannerDatabaseAge(
        { tool: "nuclei", updatedAt: FIXED_NOW_MS - 45 * SCANNER_DB_AGE_DAY_MS },
        { now: FIXED_NOW_MS },
      ),
      options: { staleFindingStatus: "fail", blockingSeverity: "critical" },
      expectedRuleId: "EXT-NUCLEI-DB-STALE",
      expectedStatus: "fail",
      expectedOverall: "fail",
    },
    {
      name: "stale advisory optional skips instead of passing",
      evaluation: evaluateScannerDatabaseAge(
        { tool: "nuclei", updatedAt: FIXED_NOW_MS - 45 * SCANNER_DB_AGE_DAY_MS },
        { now: FIXED_NOW_MS, enforceMaxAge: false },
      ),
      options: { required: false },
      expectedRuleId: "EXT-NUCLEI-DB-STALE",
      expectedStatus: "skipped",
      expectedOverall: "incomplete",
    },
    {
      name: "unknown defaults to incomplete",
      evaluation: evaluateScannerDatabaseAge(
        { tool: "opengrep" },
        { now: FIXED_NOW_MS },
      ),
      expectedRuleId: "EXT-OPENGREP-DB-UNKNOWN",
      expectedStatus: "incomplete",
      expectedOverall: "incomplete",
    },
    {
      name: "unknown advisory optional skips instead of passing",
      evaluation: evaluateScannerDatabaseAge(
        { tool: "semgrep" },
        { now: FIXED_NOW_MS, enforceMaxAge: false },
      ),
      options: { required: false },
      expectedRuleId: "EXT-SEMGREP-DB-UNKNOWN",
      expectedStatus: "skipped",
      expectedOverall: "incomplete",
    },
    {
      name: "invalid always emits incomplete even when advisory and optional",
      evaluation: evaluateScannerDatabaseAge(
        { tool: "trivy", updatedAt: "bad-timestamp" },
        { now: FIXED_NOW_MS, enforceMaxAge: false },
      ),
      options: { required: false },
      expectedRuleId: "EXT-TRIVY-DB-INVALID",
      expectedStatus: "incomplete",
      expectedOverall: "incomplete",
    },
  ];

  for (const tc of cases) {
    const finding = formatDatabaseAgeFinding(tc.evaluation, tc.options);
    assert.equal(finding.ruleId, tc.expectedRuleId, tc.name);
    assert.equal(finding.status, tc.expectedStatus, tc.name);
    assert.equal(finding.category, "scanner", tc.name);
    assert.equal(finding.evidenceKind, "external-scanner", tc.name);
    assert.equal(finding.sourceTool, tc.evaluation.tool, tc.name);
    assert.ok(schema.$defs.FindingStatus.enum.includes(finding.status), tc.name);
    assert.ok(schema.$defs.Severity.enum.includes(finding.severity), tc.name);
    assert.ok(schema.$defs.FindingCategory.enum.includes(finding.category), tc.name);
    assert.ok(schema.$defs.CheckEvidenceKind.enum.includes(finding.evidenceKind!), tc.name);

    if (tc.evaluation.status !== "fresh") {
      assert.notEqual(finding.status, "pass", `${tc.name} must never emit pass`);
    }

    const report = buildReport({
      targetDir: ".",
      projectName: "db-age-test",
      findings: [finding],
    });
    assert.equal(report.schemaVersion, "0.1.0", tc.name);
    assert.equal(report.overallStatus, tc.expectedOverall, tc.name);
    assert.equal(report.findings[0]?.evidenceKind, "external-scanner", tc.name);
    assert.ok(
      report.coverage?.some(
        (entry) => entry.kind === "external-scanner" && entry.tool === tc.evaluation.tool,
      ),
      `${tc.name} should record external-scanner coverage`,
    );
  }

  // Relative safe file is preserved; absolute paths and traversals are stripped.
  const freshEval = evaluateScannerDatabaseAge(
    { tool: "trivy", updatedAt: FIXED_NOW_ISO },
    { now: FIXED_NOW_ISO },
  );
  assert.equal(
    formatDatabaseAgeFinding(freshEval, { file: "cache/trivy/metadata.json" }).file,
    "cache/trivy/metadata.json",
  );
  assert.equal(
    formatDatabaseAgeFinding(freshEval, { file: "/etc/passwd" }).file,
    undefined,
  );
  assert.equal(
    formatDatabaseAgeFinding(freshEval, { file: "../outside/metadata.json" }).file,
    undefined,
  );
});
