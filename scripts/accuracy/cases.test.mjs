import assert from "node:assert/strict";
import { test } from "node:test";
import { cases } from "./cases.mjs";

const ALLOWED_FAIL_RULES = {
  secrets: new Set(["SEC-01", "SEC-02", "SEC-03"]),
  rls: new Set(["RLS-01", "RLS-02", "RLS-03", "RLS-04"]),
  "api-auth": new Set(["AUTH-01", "AUTH-02", "AUTH-03"]),
};
const KEBAB_CASE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

const FORBIDDEN_LIVE_SECRET_PATTERNS = [
  { label: "Stripe live key", regex: /\bsk_live_[A-Za-z0-9]{10,}\b/ },
  { label: "GitHub token", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { label: "GitHub fine-grained PAT", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "Anthropic key", regex: /\bsk-ant-[A-Za-z0-9_-]{12,}\b/ },
  { label: "OpenAI key", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/ },
  { label: "Slack token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { label: "PEM private key", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
];

const SYNTHETIC_KEY_TOKENS = /\b(?:sb_secret_[A-Za-z0-9_-]+|sk_test_[A-Za-z0-9]+)\b/g;
const URL_HOST_REGEX = /\b(?:https?|postgres(?:ql)?):\/\/[^\s"']+/gi;

function isSafeRelativePosixPath(value) {
  if (typeof value !== "string" || value.length === 0) return false;
  if (value.includes("\0") || value.includes("\\")) return false;
  if (value.startsWith("/") || value.endsWith("/") || /^[A-Za-z]:/.test(value)) return false;
  const segments = value.split("/");
  return segments.every((segment) => segment.length > 0 && segment !== "." && segment !== "..");
}

function isHttpStatus(value) {
  return Number.isInteger(value) && value >= 100 && value <= 599;
}

test("unique labeled cases use only the expected rule IDs for their check", () => {
  const ids = new Set();
  for (const { id, description, check, expected, incomplete } of cases) {
    assert.match(id, KEBAB_CASE);
    assert.ok(!ids.has(id), id);
    ids.add(id);
    assert.ok(description.trim(), id);
    assert.ok(Object.hasOwn(ALLOWED_FAIL_RULES, check), id);
    assert.deepEqual(expected, [...new Set(expected)], id);
    for (const rule of expected) assert.ok(ALLOWED_FAIL_RULES[check].has(rule), id);
    if (incomplete !== undefined) {
      assert.equal(incomplete, true, id);
      assert.deepEqual(expected, [], id);
    }
  }
});

test("each case isolates one check and supplies its required inputs unless deliberately incomplete", () => {
  for (const { id, check, config, files = {}, http, incomplete = false } of cases) {
    const paths = Object.keys(files);
    if (check !== "api-auth") assert.equal(http, undefined, id);
    if (check !== "secrets") assert.deepEqual(config.secrets, { enabled: false }, id);
    if (check === "secrets") {
      assert.deepEqual(Object.keys(config), ["secrets"], id);
      assert.equal(config.secrets.enabled, true, id);
      const roots = config.secrets.scanPaths;
      assert.ok(roots.length && roots.every(isSafeRelativePosixPath), id);
      const missing = roots.some((root) => !paths.some((p) => p === root || p.startsWith(root + "/")));
      assert.equal(missing, incomplete, id);
    } else if (check === "rls") {
      assert.deepEqual(Object.keys(config).sort(), ["migrationsDir", "privateTables", "secrets"], id);
      assert.ok(isSafeRelativePosixPath(config.migrationsDir), id);
      assert.equal(config.privateTables.length, 1, id);
      const [rule] = config.privateTables;
      assert.ok(rule.table.trim() && rule.ownerColumn.trim(), id);
      const sql = paths.filter((p) => p.startsWith(config.migrationsDir + "/") && p.endsWith(".sql"));
      assert.equal(sql.length === 0, incomplete, id);
    } else {
      assert.deepEqual(Object.keys(config).sort(), ["apiAuth", "secrets"], id);
      assert.deepEqual(Object.keys(config.apiAuth), ["routes"], id);
      assert.equal(config.apiAuth.routes.length, 1, id);
      const [route] = config.apiAuth.routes;
      assert.equal(route.method, "GET", id);
      assert.equal(route.owner, "alice", id);
      assert.match(route.path, /^\/[^/]/, id);
      assert.ok(isHttpStatus(route.expectedOwnerStatus ?? 200), id);
      if (route.allowedDenyStatuses) {
        assert.ok(route.allowedDenyStatuses.length && route.allowedDenyStatuses.every(isHttpStatus), id);
      }
      if (incomplete) assert.equal(http, undefined, id);
      else {
        assert.deepEqual(Object.keys(http).sort(), ["anonymous", "other", "owner"], id);
        assert.ok(Object.values(http).every(isHttpStatus), id);
      }
    }
  }
});

test("fixture hygiene: safe relative paths, synthetic non-live tokens, and no real external URLs", () => {
  for (const item of cases) {
    if (item.files === undefined) continue;
    assert.equal(Object.getPrototypeOf(item.files), Object.prototype, item.id);

    for (const [relPath, content] of Object.entries(item.files)) {
      assert.ok(
        isSafeRelativePosixPath(relPath),
        `${item.id}: unsafe file path "${relPath}"`,
      );
      assert.notEqual(
        relPath,
        "luregate.config.json",
        `${item.id}: files must not overwrite luregate.config.json`,
      );
      assert.equal(typeof content, "string", `${item.id}: file content for "${relPath}" must be a string`);

      for (const forbidden of FORBIDDEN_LIVE_SECRET_PATTERNS) {
        assert.doesNotMatch(
          content,
          forbidden.regex,
          `${item.id} (${relPath}): must not contain ${forbidden.label} pattern`,
        );
      }

      for (const match of content.matchAll(SYNTHETIC_KEY_TOKENS)) {
        assert.match(
          match[0],
          /(?:synthetic|placeholder|dummy|fake)/i,
          `${item.id} (${relPath}): test key must be explicitly marked synthetic/placeholder/dummy`,
        );
      }

      for (const match of content.matchAll(URL_HOST_REGEX)) {
        const host = new URL(match[0]).hostname;
        assert.ok(
          host === "localhost" ||
            host === "127.0.0.1" ||
            host.endsWith(".example.invalid") ||
            host.endsWith(".internal"),
          `${item.id} (${relPath}): URL host "${host}" must stay offline/reserved`,
        );
      }
    }
  }
});

test("corpus represents all three check families, all three situations, and every fail rule", () => {
  for (const [check, rules] of Object.entries(ALLOWED_FAIL_RULES)) {
    const group = cases.filter((item) => item.check === check);
    assert.ok(group.filter((item) => !item.incomplete && !item.expected.length).length >= 2, check);
    assert.ok(group.filter((item) => item.expected.length).length >= 2, check);
    assert.ok(group.some((item) => item.incomplete), check);
    assert.deepEqual(new Set(group.flatMap((item) => item.expected)), rules, check);
  }
});
