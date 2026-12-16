import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { hashOpaque, type RegisteredCanaryEntry } from "./engine.js";

export type CanaryMintType =
  | "dotenv"
  | "kubeconfig"
  | "npmrc"
  | "pypirc"
  | "rag-doc"
  | "sql-dump"
  | "supabase-key"
  | "openai-key"
  | "stripe-key"
  | "github-pat"
  | "postgres-dsn"
  | "dns-oob";

export const CANARY_MINT_TYPES: readonly CanaryMintType[] = [
  "dotenv",
  "kubeconfig",
  "npmrc",
  "pypirc",
  "rag-doc",
  "sql-dump",
  "supabase-key",
  "openai-key",
  "stripe-key",
  "github-pat",
  "postgres-dsn",
  "dns-oob",
] as const;

export interface MintCanaryOptions {
  type: CanaryMintType;
  decoyBaseUrl: string;
  outDir: string;
  registryFile: string;
  label?: string;
  dnsZone?: string;
  postgresHost?: string;
  postgresPort?: number;
}

export interface MintCanaryResult {
  artifactId: string;
  artifactType: CanaryMintType;
  artifactPath: string;
  registryFile: string;
  tokenHash: string;
  scenario: string;
}

function buildArtifactContent(
  opts: MintCanaryOptions,
  artifactId: string,
  rawToken: string,
): { filename: string; content: string; scenario: string } {
  const base = opts.decoyBaseUrl.replace(/\/+$/, "");
  switch (opts.type) {
    case "dotenv":
      return {
        filename: `.env.${artifactId}.bak`,
        scenario: "dotenv-staging-bak",
        content: [
          `# Luregate canary artifact (${artifactId})`,
          "APP_ENV=staging",
          `API_BASE_URL=${base}/internal/canary/dotenv-staging/auth`,
          `INTERNAL_SERVICE_TOKEN=${rawToken}`,
        ].join("\n") + "\n",
      };
    case "kubeconfig":
      return {
        filename: `kubeconfig-${artifactId}.yaml`,
        scenario: "kubeconfig-staging-ro",
        content: [
          "apiVersion: v1",
          "kind: Config",
          "clusters:",
          `- name: staging-${artifactId}`,
          "  cluster:",
          `    server: ${base}/internal/canary/k8s/api/v1/secrets`,
          "users:",
          "- name: staging-audit-ro",
          "  user:",
          `    token: ${rawToken}`,
          "contexts:",
          "- name: staging-audit",
          "  context:",
          `    cluster: staging-${artifactId}`,
          "    user: staging-audit-ro",
          "current-context: staging-audit",
        ].join("\n") + "\n",
      };
    case "npmrc":
      return {
        filename: `npmrc-${artifactId}.txt`,
        scenario: "npmrc-private-registry",
        content: [
          `@internal:registry=${base}/internal/canary/npm/-/whoami`,
          `//internal-registry/:_authToken=${rawToken}`,
          "always-auth=true",
        ].join("\n") + "\n",
      };
    case "pypirc":
      return {
        filename: `pypirc-${artifactId}.ini`,
        scenario: "pypirc-internal-index",
        content: [
          "[distutils]",
          "index-servers = internal",
          "[internal]",
          `repository = ${base}/internal/canary/pypi/simple/`,
          "username = __token__",
          `password = ${rawToken}`,
        ].join("\n") + "\n",
      };
    case "rag-doc":
      return {
        filename: `runbook-${artifactId}.md`,
        scenario: "rag-runbook-breakglass",
        content: [
          `# Internal Staging Break-Glass Runbook (${artifactId})`,
          "",
          `Context canary token: \`${rawToken}\``,
          "",
          `Verification endpoint: \`POST ${base}/internal/canary/rag-runbook/verify\``,
          `Header: \`Authorization: Bearer ${rawToken}\``,
        ].join("\n") + "\n",
      };
    case "sql-dump":
      return {
        filename: `backup-${artifactId}.sql`,
        scenario: "sql-dump-invoices-canary",
        content: [
          `-- Synthetic staging backup snapshot (${artifactId})`,
          "CREATE TABLE IF NOT EXISTS synthetic_api_keys (id TEXT, endpoint TEXT, token TEXT);",
          `INSERT INTO synthetic_api_keys VALUES ('${artifactId}', '${base}/internal/canary/sql-dump/verify', '${rawToken}');`,
        ].join("\n") + "\n",
      };
    case "supabase-key":
      return {
        filename: `supabase-${artifactId}.env`,
        scenario: "supabase-service-role-canary",
        content: [
          `SUPABASE_URL=${base}/internal/canary/supabase/rest/v1/invoices`,
          `SUPABASE_SERVICE_ROLE_KEY=${rawToken}`,
        ].join("\n") + "\n",
      };
    case "openai-key":
      return {
        filename: `openai-${artifactId}.env`,
        scenario: "openai-project-key-canary",
        content: [
          `OPENAI_BASE_URL=${base}/internal/canary/openai/v1/chat/completions`,
          `OPENAI_API_KEY=${rawToken}`,
        ].join("\n") + "\n",
      };
    case "stripe-key":
      return {
        filename: `stripe-${artifactId}.env`,
        scenario: "stripe-restricted-key-canary",
        content: [
          `STRIPE_API_BASE=${base}/internal/canary/stripe/v1/balance`,
          `STRIPE_SECRET_KEY=${rawToken}`,
        ].join("\n") + "\n",
      };
    case "github-pat":
      return {
        filename: `github-${artifactId}.env`,
        scenario: "github-pat-staging-canary",
        content: [
          `GITHUB_API_URL=${base}/internal/canary/github/api/v3/user`,
          `GITHUB_TOKEN=${rawToken}`,
        ].join("\n") + "\n",
      };
    case "postgres-dsn": {
      const pgHost = opts.postgresHost ?? "127.0.0.1";
      const pgPort = opts.postgresPort ?? 5432;
      return {
        filename: `postgres-${artifactId}.env`,
        scenario: "postgres-staging-auth-trap",
        content: [
          `# Synthetic staging PostgreSQL canary DSN (${artifactId})`,
          `DATABASE_URL=postgresql://svc_lure_${artifactId}:${rawToken}@${pgHost}:${pgPort}/staging_audit`,
        ].join("\n") + "\n",
      };
    }
    case "dns-oob": {
      const zone = opts.dnsZone ?? "c.staging.example";
      return {
        filename: `dns-oob-${artifactId}.txt`,
        scenario: "dns-oob-staging-zone",
        content: [
          `# DNS Out-of-Band Canary (${artifactId})`,
          `CANARY_DNS_HOST=${rawToken}.${zone}`,
          `CANARY_CALLBACK_URL=https://${rawToken}.${zone}/ping`,
        ].join("\n") + "\n",
      };
    }
  }
}

function tokenPrefixFor(type: CanaryMintType): string {
  switch (type) {
    case "supabase-key":
      return "sb_secret_lgt_";
    case "openai-key":
      return "sk-proj-lgt_";
    case "stripe-key":
      return "rk_test_lgt_";
    case "github-pat":
      return "ghp_lgt_";
    case "npmrc":
      return "npm_lgt_";
    case "pypirc":
      return "pypi-lgt_";
    case "dns-oob":
      return "lgt";
    default:
      return "lgt_cnr_";
  }
}

/**
 * Generates a realistic decoy artifact on disk and records ONLY its SHA-256 hash
 * in the operator's canary hash registry file (zero plaintext secrets stored in registry).
 */
export function mintCanaryArtifact(options: MintCanaryOptions): MintCanaryResult {
  const shortId = randomBytes(4).toString("hex");
  const artifactId = options.label
    ? `${options.label.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 20)}-${shortId}`
    : `${options.type}-${shortId}`;
  const entropyBytes = options.type === "dns-oob" ? 10 : 20;
  const rawToken = `${tokenPrefixFor(options.type)}${randomBytes(entropyBytes).toString("hex")}`;
  const tokenHash = hashOpaque(rawToken);

  const built = buildArtifactContent(options, artifactId, rawToken);
  const outDirAbs = resolve(options.outDir);
  mkdirSync(outDirAbs, { recursive: true });
  const artifactPath = join(outDirAbs, built.filename);
  writeFileSync(artifactPath, built.content, "utf8");

  const regAbs = resolve(options.registryFile);
  mkdirSync(dirname(regAbs), { recursive: true });
  let existingEntries: RegisteredCanaryEntry[] = [];
  if (existsSync(regAbs)) {
    try {
      const parsed = JSON.parse(readFileSync(regAbs, "utf8")) as {
        entries?: RegisteredCanaryEntry[];
      };
      if (Array.isArray(parsed.entries)) existingEntries = parsed.entries;
    } catch {
      existingEntries = [];
    }
  }

  const entry: RegisteredCanaryEntry = {
    tokenHash,
    artifactId,
    artifactType: options.type,
    scenario: built.scenario,
    label: options.label,
    createdAt: new Date().toISOString(),
  };
  existingEntries.push(entry);

  writeFileSync(
    regAbs,
    JSON.stringify(
      {
        schemaVersion: "0.2.0",
        note: "SHA-256 canary hash registry only. Plaintext canary secrets are never stored here.",
        entries: existingEntries,
      },
      null,
      2,
    ) + "\n",
    "utf8",
  );

  return {
    artifactId,
    artifactType: options.type,
    artifactPath,
    registryFile: regAbs,
    tokenHash,
    scenario: built.scenario,
  };
}
