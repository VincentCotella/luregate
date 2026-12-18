import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, extname, join, relative, resolve } from "node:path";
import type { Finding } from "../types.js";

export const DEFAULT_SECRET_IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  ".nuxt",
  "dist",
  "build",
  "out",
  ".turbo",
  "coverage",
  "__pycache__",
  ".venv",
  "venv",
  "target",
]);

export const MAX_SECRET_FILE_BYTES = 512 * 1024;

const TEXT_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".go",
  ".rb",
  ".php",
  ".rs",
  ".json",
  ".env",
  ".local",
  ".example",
  ".sample",
  ".yaml",
  ".yml",
  ".toml",
  ".md",
  ".sql",
  ".sh",
  ".tf",
  ".hcl",
  ".txt",
  ".ini",
  ".conf",
  ".cfg",
  ".properties",
]);

interface SecretPattern {
  id: string;
  label: string;
  regex: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { id: "supabase-secret", label: "Supabase secret key (sb_secret_*)", regex: /\bsb_secret_[A-Za-z0-9_-]{12,}\b/ },
  { id: "stripe-secret", label: "Stripe secret key", regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { id: "openai-key", label: "OpenAI API key", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b/ },
  { id: "anthropic-key", label: "Anthropic API key", regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { id: "aws-access-key", label: "AWS access key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "github-pat", label: "GitHub personal access token", regex: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/ },
  { id: "private-key", label: "PEM private key", regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  {
    id: "db-uri-password",
    label: "Database URI with embedded password",
    regex: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^:\s"']+:[^@\s"'${}]{6,}@[^\s"';]+/,
  },
];

const PUBLISHABLE_ENV_ALLOWLIST = new Set([
  "NEXT_PUBLIC_SUPABASE_ANON_KEY",
  "NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY",
  "NEXT_PUBLIC_SUPABASE_URL",
  "VITE_SUPABASE_ANON_KEY",
  "VITE_SUPABASE_PUBLISHABLE_KEY",
  "VITE_SUPABASE_URL",
  "REACT_APP_SUPABASE_ANON_KEY",
  "REACT_APP_SUPABASE_URL",
  "NUXT_PUBLIC_SUPABASE_ANON_KEY",
  "NUXT_PUBLIC_SUPABASE_URL",
]);

const DANGEROUS_CLIENT_VAR_KEYWORDS = [
  "SERVICE_ROLE",
  "SECRET",
  "PRIVATE_KEY",
  "DATABASE_URL",
  "DB_PASSWORD",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
  "STRIPE_SECRET",
];

const BENCHMARK_DUMMY_LOCAL_PASSWORD = "DUMMY_LOCAL_ONLY";
const LOCAL_DB_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

const CLIENT_ENV_REF_REGEX =
  /(?<![.\w$])(?:(process\.env)(?:(?:\?\.|\.)((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]+)\b|(?:\?\.)?\[\s*["']((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]+)["']\s*\])|(import\.meta\.env)(?:(?:\?\.|\.)(VITE_[A-Z0-9_]+)\b|(?:\?\.)?\[\s*["'](VITE_[A-Z0-9_]+)["']\s*\]))/g;

const CLIENT_ENV_DESTRUCTURE_REGEX =
  /\{([^}]+)\}\s*=\s*(?<![.\w$])(import\.meta\.env|process\.env)\b/g;

interface ClientEnvReference {
  varName: string;
  expression: string;
}

function isDangerousClientVarName(varName: string): boolean {
  return (
    !PUBLISHABLE_ENV_ALLOWLIST.has(varName) &&
    DANGEROUS_CLIENT_VAR_KEYWORDS.some((kw) => varName.includes(kw))
  );
}

function findDangerousClientEnvRef(line: string): ClientEnvReference | null {
  for (const match of line.matchAll(CLIENT_ENV_REF_REGEX)) {
    const varName = match[2] ?? match[3] ?? match[5] ?? match[6];
    if (varName && isDangerousClientVarName(varName)) {
      return { varName, expression: match[0] };
    }
  }

  for (const match of line.matchAll(CLIENT_ENV_DESTRUCTURE_REGEX)) {
    const bindings = match[1];
    const envSource = match[2];
    if (!bindings || !envSource) continue;
    const varPattern =
      envSource === "import.meta.env"
        ? /^(VITE_[A-Z0-9_]+)$/
        : /^((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]+)$/;
    for (const part of bindings.split(",")) {
      const prop = part.split(/[:=]/, 1)[0]?.trim() ?? "";
      if (varPattern.test(prop) && isDangerousClientVarName(prop)) {
        return { varName: prop, expression: `${envSource}.${prop}` };
      }
    }
  }

  return null;
}

function isEnvExampleTemplate(relPath: string): boolean {
  const normalized = relPath.replace(/\\/g, "/");
  return basename(normalized) === ".env.example";
}

function isAllowedDummyLocalDbUri(relPath: string, matchedUri: string): boolean {
  if (!isEnvExampleTemplate(relPath)) return false;

  const schemeEnd = matchedUri.indexOf("://");
  if (schemeEnd === -1 || matchedUri.indexOf("://", schemeEnd + 3) !== -1) {
    return false;
  }

  const authorityAndRest = matchedUri.slice(schemeEnd + 3);
  const authorityEnd = authorityAndRest.search(/[/?#]/);
  const authority =
    authorityEnd === -1 ? authorityAndRest : authorityAndRest.slice(0, authorityEnd);

  const atIndex = authority.indexOf("@");
  if (atIndex === -1 || authority.indexOf("@", atIndex + 1) !== -1) {
    return false;
  }

  const userInfo = authority.slice(0, atIndex);
  const colonIndex = userInfo.indexOf(":");
  if (colonIndex === -1) return false;

  const rawPassword = userInfo.slice(colonIndex + 1);
  if (rawPassword !== BENCHMARK_DUMMY_LOCAL_PASSWORD) return false;

  const hostPort = authority.slice(atIndex + 1);
  let rawHost: string;
  let portPart: string;
  if (hostPort.startsWith("[")) {
    const bracketEnd = hostPort.indexOf("]");
    if (bracketEnd === -1) return false;
    rawHost = hostPort.slice(0, bracketEnd + 1).toLowerCase();
    portPart = hostPort.slice(bracketEnd + 1);
  } else {
    const portColon = hostPort.indexOf(":");
    if (portColon === -1) {
      rawHost = hostPort.toLowerCase();
      portPart = "";
    } else {
      rawHost = hostPort.slice(0, portColon).toLowerCase();
      portPart = hostPort.slice(portColon);
    }
  }

  if (!LOCAL_DB_HOSTS.has(rawHost)) return false;
  if (portPart !== "" && !/^:\d+$/.test(portPart)) return false;

  let parsed: URL;
  try {
    parsed = new URL(matchedUri);
  } catch {
    return false;
  }

  return (
    parsed.password === BENCHMARK_DUMMY_LOCAL_PASSWORD &&
    LOCAL_DB_HOSTS.has(parsed.hostname.toLowerCase())
  );
}

function isMcpConfigFile(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  const base = basename(lower);
  return base === "mcp.json" || base === ".mcp.json" || base === "claude_desktop_config.json" || lower.endsWith("/mcp.json");
}

function isPlaceholderValue(val: string): boolean {
  const v = val.trim().replace(/^["']|["']$/g, "").toLowerCase();
  return (
    v === "" ||
    v.includes("your_") ||
    v.includes("placeholder") ||
    v.includes("changeme") ||
    v.includes("replace_me") ||
    v.includes("<password>") ||
    v.includes("example") ||
    /^x{6,}$/.test(v)
  );
}

export function redactValue(raw: string): string {
  const clean = raw.trim().replace(/^["']|["']$/g, "");
  if (clean.length <= 10) return "***";
  return `${clean.slice(0, 8)}***${clean.slice(-3)}`;
}

export function isInspectableSecretFile(filePath: string): boolean {
  const name = basename(filePath);
  if (name.startsWith(".env") || name === ".mcp.json") return true;
  return TEXT_EXTENSIONS.has(extname(name).toLowerCase());
}

export function scanSecretContent(relPath: string, content: string): Finding[] {
  const findings: Finding[] = [];
  const mcpFile = isMcpConfigFile(relPath);
  const lines = content.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx] ?? "";
    const lineNum = idx + 1;
    const trimmed = line.trim();
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) continue;

    // 1. Browser-exposed variables (Next.js, Vite, Create React App, Nuxt)
    const envVarMatch =
      /(?<![.\w$])((?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC)_[A-Z0-9_]+)\s*=(?![=>])\s*(.+)$/.exec(
        trimmed,
      );
    if (envVarMatch?.[1] && envVarMatch[2] !== undefined) {
      const varName = envVarMatch[1];
      const rawValue = envVarMatch[2].trim();

      const matchesSecretPattern = SECRET_PATTERNS.find((p) => p.regex.test(rawValue));

      const isAllowedPublishable = PUBLISHABLE_ENV_ALLOWLIST.has(varName) && !matchesSecretPattern;
      if (!isAllowedPublishable) {
        const hasDangerousName = DANGEROUS_CLIENT_VAR_KEYWORDS.some((kw) =>
          varName.includes(kw),
        );

        if (matchesSecretPattern || hasDangerousName) {
          findings.push({
            ruleId: "SEC-01",
            category: "secrets",
            status: "fail",
            severity: "critical",
            sourceTool: "luregate-secrets",
            title: `Server secret exposed to browser (${varName})`,
            summary: `Variable "${varName}" will be bundled into client-side code. Server secrets must never use a public browser prefix (NEXT_PUBLIC_, VITE_, REACT_APP_, NUXT_PUBLIC_).`,
            evidence: `${relPath}:${lineNum} -> ${varName}=${redactValue(rawValue)}`,
            file: relPath,
            line: lineNum,
            assistantPrompt:
              `Remove the browser-public prefix from "${varName}" and move its usage exclusively to server-side code. Revoke the exposed key if it was committed. Keep only publishable client keys in the browser, then re-run luregate check.`,
          });
          continue;
        }
      }
    }

    const codePublicRef = findDangerousClientEnvRef(line);
    if (codePublicRef) {
      const { varName, expression } = codePublicRef;
      findings.push({
        ruleId: "SEC-01",
        category: "secrets",
        status: "fail",
        severity: "critical",
        sourceTool: "luregate-secrets",
        title: `Server variable referenced in client code (${varName})`,
        summary: `Code reads "${expression}", which uses a browser-exposed prefix and is exposed to client bundles.`,
        evidence: `${relPath}:${lineNum} -> reference to ${expression}`,
        file: relPath,
        line: lineNum,
        assistantPrompt:
          `Remove client-side usage of "${varName}" and move the privileged call to a server route using a non-public environment variable. Then re-run luregate check.`,
      });
    }

    // 2. Hardcoded credentials in source, env, or MCP configs
    for (const pattern of SECRET_PATTERNS) {
      const flags = pattern.regex.flags.includes("g")
        ? pattern.regex.flags
        : `${pattern.regex.flags}g`;
      const globalRegex = new RegExp(pattern.regex.source, flags);
      let matchedValue: string | undefined;
      for (const match of line.matchAll(globalRegex)) {
        const candidate = match[0];
        if (!candidate || isPlaceholderValue(candidate)) continue;
        if (pattern.id === "db-uri-password" && isAllowedDummyLocalDbUri(relPath, candidate)) {
          continue;
        }
        matchedValue = candidate;
        break;
      }

      if (matchedValue) {
        const ruleId = mcpFile ? "SEC-03" : "SEC-02";
        const title = mcpFile
          ? `Plaintext secret in MCP config (${pattern.label})`
          : `Hardcoded ${pattern.label} detected`;
        findings.push({
          ruleId,
          category: "secrets",
          status: "fail",
          severity: "critical",
          sourceTool: "luregate-secrets",
          title,
          summary: mcpFile
            ? `An MCP configuration file ("${relPath}") contains a plaintext "${pattern.label}". MCP configs are a prime target for automated credential harvesting.`
            : `A value matching "${pattern.label}" appears in plain text in the repository.`,
          evidence: `${relPath}:${lineNum} -> redacted ${redactValue(matchedValue)}`,
          file: relPath,
          line: lineNum,
          assistantPrompt: mcpFile
            ? `Remove the hardcoded secret from "${relPath}" (line ${lineNum}), reference an environment variable instead (or gitignore local MCP configs), and revoke the exposed key immediately. Then re-run luregate check.`
            : `Remove the hardcoded secret in "${relPath}" (line ${lineNum}), replace it with a server-only environment variable, and revoke the key immediately if real. Then re-run luregate check.`,
        });
        break;
      }
    }
  }

  return findings;
}

function collectFiles(rootPath: string, targetDir: string, ignorePaths: Set<string>): string[] {
  const results: string[] = [];

  const maybeAddFile = (fullPath: string) => {
    const rel = relative(targetDir, fullPath);
    if (ignorePaths.has(rel)) return;
    if (!isInspectableSecretFile(fullPath)) return;
    try {
      const st = statSync(fullPath);
      if (st.size > MAX_SECRET_FILE_BYTES) return;
    } catch {
      return;
    }
    results.push(fullPath);
  };

  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const fullPath = join(dir, entry.name);
      const rel = relative(targetDir, fullPath);
      if (entry.isDirectory()) {
        if (DEFAULT_SECRET_IGNORE_DIRS.has(entry.name) || ignorePaths.has(rel)) continue;
        walk(fullPath);
      } else if (entry.isFile()) {
        maybeAddFile(fullPath);
      }
    }
  };

  if (existsSync(rootPath)) {
    const st = statSync(rootPath);
    if (st.isFile()) {
      maybeAddFile(rootPath);
    } else if (st.isDirectory()) {
      walk(rootPath);
    }
  }
  return results;
}

export function runSecretChecks(
  targetDir: string,
  scanPaths?: string[],
  ignorePaths?: string[],
): Finding[] {
  const findings: Finding[] = [];
  const ignoreSet = new Set(ignorePaths ?? []);
  const explicitScanPaths = scanPaths && scanPaths.length > 0 ? scanPaths : undefined;
  const rawRoots = explicitScanPaths ?? ["."];

  const missingRoots: string[] = [];
  const files: string[] = [];
  for (const rawRoot of rawRoots) {
    const resolvedRoot = resolve(targetDir, rawRoot);
    if (!existsSync(resolvedRoot)) {
      missingRoots.push(rawRoot);
      continue;
    }
    files.push(...collectFiles(resolvedRoot, targetDir, ignoreSet));
  }

  if (missingRoots.length > 0) {
    findings.push({
      ruleId: "SEC-00",
      category: "secrets",
      status: "incomplete",
      severity: "high",
      sourceTool: "luregate-secrets",
      title: "Incomplete secret scan (missing scan path)",
      summary: `Configured scan path(s) could not be found: ${missingRoots.join(", ")}.`,
      evidence: "A missing scan target never counts as passing.",
      assistantPrompt:
        "Fix scanPaths in luregate.config.json so every configured path exists, then re-run luregate check.",
    });
  }

  let issueCount = 0;

  for (const fullPath of files) {
    const relPath = relative(targetDir, fullPath);
    const fileFindings = scanSecretContent(relPath, readFileSync(fullPath, "utf8"));
    issueCount += fileFindings.length;
    findings.push(...fileFindings);
  }

  if (issueCount === 0 && missingRoots.length === 0) {
    findings.push({
      ruleId: "SEC-OK",
      category: "secrets",
      status: "pass",
      severity: "info",
      sourceTool: "luregate-secrets",
      title: "No exposed server secrets found",
      summary: `Scanned ${files.length} file(s) offline (source, env, MCP configs): no recognized server secret or sensitive browser variable detected.`,
      evidence: "Publishable client keys (such as Supabase anon/publishable keys) are allowed in browser code.",
    });
  }

  return findings;
}
