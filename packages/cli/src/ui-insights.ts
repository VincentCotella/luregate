import type { CheckEvidenceKind, Finding } from "@luregate/core";

export interface InsightFact {
  label: string;
  value: string;
  mono?: boolean;
  tone?: "default" | "danger" | "warn";
}

export interface InsightDiff {
  currentLabel: string;
  currentValue: string;
  expectedLabel: string;
  expectedValue: string;
}

export interface FindingInsight {
  impact: string;
  verification: {
    label: string;
    note: string;
    staticOnly: boolean;
  };
  facts: InsightFact[];
  diff?: InsightDiff;
  steps: string[];
  verifyCommand: string;
  caveat?: string;
}

const DEFAULT_VERIFICATION: Record<CheckEvidenceKind, FindingInsight["verification"]> = {
  "static-sql": {
    label: "Static SQL analysis",
    note: "Migration text only — no live database query or pgTAP test was executed.",
    staticOnly: true,
  },
  "live-database": {
    label: "Live database test",
    note: "Observed against a database connection.",
    staticOnly: false,
  },
  "secret-scan": {
    label: "Offline secret scan",
    note: "Pattern-based scan of local text files; built bundles and git history are not inspected here.",
    staticOnly: true,
  },
  "http-status": {
    label: "HTTP status check",
    note: "Compares HTTP status codes only; response bodies are not inspected.",
    staticOnly: false,
  },
  "external-scanner": {
    label: "External scanner",
    note: "Imported or reported by an external security tool.",
    staticOnly: false,
  },
  configuration: {
    label: "Configuration check",
    note: "Validates local Luregate configuration before running checks.",
    staticOnly: true,
  },
};

function fallbackVerification(f: Finding): FindingInsight["verification"] {
  if (f.evidenceKind) return DEFAULT_VERIFICATION[f.evidenceKind];
  if (f.category === "rls") return DEFAULT_VERIFICATION["static-sql"];
  if (f.category === "secrets") return DEFAULT_VERIFICATION["secret-scan"];
  if (f.category === "api-auth") return DEFAULT_VERIFICATION["http-status"];
  if (f.category === "scanner") return DEFAULT_VERIFICATION["external-scanner"];
  return DEFAULT_VERIFICATION.configuration;
}

const POLICY_EVIDENCE_RE =
  /^Policy "([^"]+)" on "([^"]+)" \(FOR ([A-Z]+), TO ([^)]+)\) has USING \((.*)\)\.$/;

const OWNER_COLUMN_FROM_SUMMARY_RE = /auth\.uid\(\)\s*=\s*([a-zA-Z0-9_"]+)/;

const ENV_EXPOSED_RE = /->\s*([A-Z0-9_]+)=(.+)$/;
const CODE_REF_RE = /->\s*reference to\s+(.+)$/;
const SECRET_TITLE_VAR_RE = /\(([A-Z0-9_]+)\)\s*$/;
const REDACTED_RE = /->\s*redacted\s+(.+)$/;

function detectBrowserPrefix(varName: string): string | undefined {
  for (const prefix of ["NEXT_PUBLIC_", "VITE_", "REACT_APP_", "NUXT_PUBLIC_"]) {
    if (varName.startsWith(prefix)) return prefix;
  }
  return undefined;
}

function buildRlsInsight(f: Finding, verification: FindingInsight["verification"]): FindingInsight {
  const policyMatch = POLICY_EVIDENCE_RE.exec(f.evidence.trim());
  const ownerCol = OWNER_COLUMN_FROM_SUMMARY_RE.exec(f.summary)?.[1] ?? "user_id";
  const facts: InsightFact[] = [];
  let diff: InsightDiff | undefined;

  if (policyMatch) {
    const [, policyName, tableName, command, roles, usingExpr] = policyMatch;
    const roleList = roles!.split(",").map(r => r.trim()).filter(Boolean);
    const publicOrAnon = roleList.some(r => r === "anon" || r === "public");
    const expr = usingExpr!.trim() || "<empty>";
    const isPermissive = /^(true|\(true\)|1\s*=\s*1)$/i.test(expr);
    facts.push(
      { label: "Table", value: tableName!, mono: true },
      { label: "Policy", value: policyName!, mono: true },
      { label: "Command", value: command!, mono: true },
      { label: "Roles", value: roles!, mono: true, tone: publicOrAnon ? "danger" : "default" },
    );
    if (f.status === "fail") {
      diff = {
        currentLabel: "Current policy rule",
        currentValue: `USING (${expr})`,
        expectedLabel: "Expected owner pattern",
        expectedValue: `USING ((select auth.uid()) = ${ownerCol})`,
      };
      if (isPermissive) {
        facts.push({ label: "Risk pattern", value: "Always-true predicate", tone: "danger" });
      }
    }
  } else {
    const tableMatch = /"([^"]+\.[^"]+)"/.exec(f.summary) ?? /"([^"]+)"/.exec(f.title);
    if (tableMatch?.[1]) {
      facts.push({ label: "Table", value: tableMatch[1], mono: true });
    }
  }

  if (f.ruleId === "RLS-01") {
    return {
      impact: "Without Row Level Security enabled in migrations, any role with table grants may read rows belonging to other users.",
      verification,
      facts,
      diff: {
        currentLabel: "Current state",
        currentValue: "ROW LEVEL SECURITY disabled or missing",
        expectedLabel: "Expected migration",
        expectedValue: `ENABLE ROW LEVEL SECURITY + owner policy on ${ownerCol}`,
      },
      steps: [
        "Add ALTER TABLE ... ENABLE ROW LEVEL SECURITY in a new migration (or update the unapplied migration).",
        `Add a SELECT policy for authenticated using (select auth.uid()) = ${ownerCol}.`,
        "Re-run Gate, then verify both owner reads and cross-user denials with a live pgTAP test.",
      ],
      verifyCommand: "luregate check",
      caveat: "Static SQL checks cannot confirm whether migrations are applied or how live grants behave in production.",
    };
  }

  if (f.ruleId === "RLS-04") {
    return {
      impact: "This SELECT policy applies to anon or public roles without restricting rows to the signed-in owner, risking unauthenticated data exposure.",
      verification,
      facts,
      diff,
      steps: [
        "Restrict the policy target to TO authenticated instead of anon or public (unless public reads are intentional).",
        `Scope row visibility with USING ((select auth.uid()) = ${ownerCol}).`,
        "Re-run Gate, then test anonymous, cross-tenant, and legitimate owner reads against a local database.",
      ],
      verifyCommand: "luregate check",
      caveat: "Verify write policies (INSERT/UPDATE/DELETE) separately — Gate V0 checks SELECT policies only.",
    };
  }

  if (f.ruleId === "RLS-02") {
    return {
      impact: "Any authenticated user matching this policy could read rows they do not own because the USING clause does not enforce ownership.",
      verification,
      facts,
      diff,
      steps: [
        `Replace the permissive condition with USING ((select auth.uid()) = ${ownerCol}) for authenticated users.`,
        "Keep legitimate owner access intact and review whether any other SELECT policy on the same table is overly broad (PostgreSQL ORs permissive policies).",
        "Re-run Gate and confirm with a live pgTAP test (owner sees own rows, other user sees 0 rows).",
      ],
      verifyCommand: "luregate check",
      caveat: "Passing static SQL checks does not execute database queries. Confirm the fix in a real or local PostgreSQL instance.",
    };
  }

  if (f.ruleId === "RLS-03") {
    return {
      impact: "RLS is enabled, but no matching owner-scoped SELECT policy was found for authenticated users — owners may be blocked from reading their own rows or rely on another unverified rule.",
      verification,
      facts,
      diff: {
        currentLabel: "Current state",
        currentValue: "No matching owner-scoped SELECT policy",
        expectedLabel: "Expected policy",
        expectedValue: `FOR SELECT TO authenticated USING ((select auth.uid()) = ${ownerCol})`,
      },
      steps: [
        `Add a SELECT policy targeting authenticated with USING ((select auth.uid()) = ${ownerCol}).`,
        "Confirm no unintended deny-all lockouts occur for legitimate owners.",
        "Re-run Gate and verify against a local database before deploying.",
      ],
      verifyCommand: "luregate check",
    };
  }

  if (f.ruleId === "RLS-00") {
    return {
      impact: "Static SQL analysis could not verify row-level access control for this table, so Gate cannot treat access control as passing.",
      verification,
      facts,
      steps: [
        "Verify migrationsDir and privateTables entries in luregate.config.json match your SQL schema and migration folder.",
        "Ensure CREATE TABLE statements exist under the configured migrations directory.",
        "Re-run Gate to confirm static SQL checks actually execute.",
      ],
      verifyCommand: "luregate check",
    };
  }

  return {
    impact: "Static SQL rules matched the configured owner-scoping pattern in migration text.",
    verification,
    facts,
    steps: [
      "Remember this result inspects SQL text only — run live database tests (pgTAP) to confirm runtime enforcement.",
      "Review INSERT/UPDATE/DELETE policies and Storage buckets separately.",
    ],
    verifyCommand: "luregate check",
  };
}

function buildSecretsInsight(f: Finding, verification: FindingInsight["verification"]): FindingInsight {
  const facts: InsightFact[] = [];
  const envMatch = ENV_EXPOSED_RE.exec(f.evidence);
  const codeMatch = CODE_REF_RE.exec(f.evidence);
  const redactedMatch = REDACTED_RE.exec(f.evidence);
  const titleVar = SECRET_TITLE_VAR_RE.exec(f.title)?.[1];

  if (f.ruleId === "SEC-01") {
    const varName = envMatch?.[1] ?? titleVar;
    const prefix = varName ? detectBrowserPrefix(varName) : undefined;
    if (varName) facts.push({ label: "Variable", value: varName, mono: true, tone: "danger" });
    if (prefix) facts.push({ label: "Exposure vector", value: `Public prefix ${prefix}`, mono: true, tone: "warn" });
    if (envMatch?.[2]) facts.push({ label: "Redacted value", value: envMatch[2], mono: true });
    if (codeMatch?.[1]) facts.push({ label: "Code reference", value: codeMatch[1], mono: true });

    const serverName = varName && prefix ? varName.slice(prefix.length) : "SERVER_ONLY_KEY";
    return {
      impact: "Variables with a public framework prefix are intended to ship to the browser. Anyone inspecting client assets or source bundles could extract this credential and gain privileged access.",
      verification,
      facts,
      diff: varName
        ? {
            currentLabel: "Exposed in browser config/code",
            currentValue: varName,
            expectedLabel: "Server-only environment variable",
            expectedValue: serverName,
          }
        : undefined,
      steps: [
        `Rename ${varName ?? "the variable"} to remove the public prefix (${prefix ?? "NEXT_PUBLIC_ / VITE_"}) and keep it strictly server-side.`,
        "Move any privileged call behind a server route or edge function.",
        "If this key is real and was ever committed or deployed, revoke and rotate it immediately.",
      ],
      verifyCommand: "luregate check",
      caveat: "Values shown in Gate are redacted. Always verify git history and built bundles if a real credential was exposed.",
    };
  }

  if (f.ruleId === "SEC-02" || f.ruleId === "SEC-03") {
    if (redactedMatch?.[1]) {
      facts.push({ label: "Redacted match", value: redactedMatch[1], mono: true, tone: "danger" });
    }
    const isMcp = f.ruleId === "SEC-03";
    if (isMcp) {
      facts.push({ label: "Surface", value: "Local/repo MCP config", tone: "warn" });
    }
    return {
      impact: isMcp
        ? "Plaintext credentials inside MCP configuration files are frequently indexed, shared by accident, or targeted by local tooling and prompt injection."
        : "A hardcoded credential in the repository can leak through git history, forks, CI logs, or developer machines.",
      verification,
      facts,
      steps: [
        "Remove the literal secret value from the file and read it from an environment variable or secret manager.",
        isMcp ? "Ensure local MCP configs containing tokens are listed in .gitignore." : "Check whether the value is a real credential rather than a synthetic fixture.",
        "If real, revoke and rotate the credential immediately — deleting a line does not remove it from git history.",
      ],
      verifyCommand: "luregate check",
    };
  }

  if (f.ruleId === "SEC-00") {
    return {
      impact: "One or more configured scan paths were missing, so Gate could not verify that secrets are absent there.",
      verification,
      facts,
      steps: [
        "Check scanPaths in luregate.config.json and fix or remove missing entries.",
        "Re-run Gate so the secret scan covers the intended directories.",
      ],
      verifyCommand: "luregate check",
    };
  }

  return {
    impact: "No recognized server secret or dangerous public variable name was detected in the scanned text files.",
    verification,
    facts,
    steps: [
      "Remember pattern matching can miss custom token formats, minified bundles, or git history.",
      "Combine with an external secret scanner (such as gitleaks) in CI for broader coverage.",
    ],
    verifyCommand: "luregate check",
  };
}

function buildGenericInsight(f: Finding, verification: FindingInsight["verification"]): FindingInsight {
  const facts: InsightFact[] = [];
  if (f.sourceTool) facts.push({ label: "Source tool", value: f.sourceTool, mono: true });
  if (f.needsConfiguration) facts.push({ label: "Action needed", value: "Configuration required", tone: "warn" });

  if (f.category === "config") {
    return {
      impact: "Without a valid luregate.config.json, Gate cannot know which project rules and private tables to check.",
      verification,
      facts,
      steps: [
        "Run luregate init or create luregate.config.json with your projectName and modules.",
        "Re-run Gate to confirm all intended checks execute.",
      ],
      verifyCommand: "luregate config validate",
    };
  }

  if (f.category === "api-auth") {
    return {
      impact: f.status === "fail"
        ? "An HTTP route returned an unexpected authorization status code, indicating a potential cross-user or anonymous access issue."
        : "HTTP authorization probes could not run with the current configuration or offline mode.",
      verification,
      facts,
      steps: f.status === "fail"
        ? [
            "Inspect the route handler to verify caller identity and resource ownership checks.",
            "Re-run HTTP checks against staging with synthetic test users Alice and Bob.",
          ]
        : [
            "Run luregate check from the CLI with staging URL and synthetic test tokens configured.",
            "Remember the local UI runs strictly offline and never sends HTTP probes.",
          ],
      verifyCommand: "luregate check",
    };
  }

  if (f.status === "fail") {
    return {
      impact: "A configured security check reported a failing finding that should be reviewed before shipping.",
      verification,
      facts,
      steps: [
        "Review the raw evidence and affected location carefully.",
        "Apply the minimal fix, confirm legitimate functionality still works, and re-run Gate.",
      ],
      verifyCommand: "luregate check",
    };
  }

  if (f.status === "incomplete") {
    return {
      impact: "This check could not finish with a verified pass or fail result. Gate refuses to treat missing evidence as passing.",
      verification,
      facts,
      steps: [
        "Review the missing setup or tool prerequisite described above.",
        "Re-run Gate once the required input or environment is available.",
      ],
      verifyCommand: "luregate check",
    };
  }

  return {
    impact: f.status === "skipped"
      ? "This optional check was skipped and provides no verification signal for this run."
      : "This check reported a passing result within its declared scope.",
    verification,
    facts,
    steps: [
      "Check Coverage to understand what remains untested in this local offline run.",
    ],
    verifyCommand: "luregate check",
  };
}

export function buildFindingInsight(finding: Finding): FindingInsight {
  const verification = fallbackVerification(finding);
  if (finding.category === "rls") return buildRlsInsight(finding, verification);
  if (finding.category === "secrets") return buildSecretsInsight(finding, verification);
  return buildGenericInsight(finding, verification);
}
