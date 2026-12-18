// Offline synthetic labeled corpus for Gate accuracy benchmarking (Milestone 2).
// Labels reflect expected security rules independently of current engine behavior.
// Every token and URL in this file is synthetic and non-live.

// Build nonfunctional samples from explicit test markers. No credentials are needed.
function syntheticKey(provider, marker) {
  if (provider === "stripe") return `sk_test_${marker}`;
  if (provider === "supabase") return `sb_secret_${marker}`;
  throw new Error("Unknown synthetic key format");
}

function secrets(...scanPaths) {
  return { secrets: { enabled: true, scanPaths } };
}

function rls(table, ownerColumn = "user_id") {
  return {
    secrets: { enabled: false },
    migrationsDir: "supabase/migrations",
    privateTables: [{ table, ownerColumn }],
  };
}

function api(name, path, statuses = {}) {
  return {
    secrets: { enabled: false },
    apiAuth: { routes: [{ name, method: "GET", path, owner: "alice", ...statuses }] },
  };
}

export const cases = [
  // Secret scanning
  {
    id: "secrets-clean-publishable-client",
    check: "secrets",
    description:
      "Publishable Supabase URL and anon key with NEXT_PUBLIC_ prefix are intended for browser bundles and must not be flagged.",
    expected: [],
    files: {
      ".env.local": [
        "NEXT_PUBLIC_SUPABASE_URL=https://project-ref.example.invalid",
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=synthetic_public_anon_key",
        "",
      ].join("\n"),
      "src/client.ts": [
        "export const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL;",
        "export const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;",
        "",
      ].join("\n"),
    },
    config: secrets(".env.local", "src/client.ts"),
  },
  {
    id: "secrets-clean-placeholder-env",
    check: "secrets",
    description:
      "Template .env.example with explicit placeholder markers and .mcp.json using env-var interpolation contain no real credentials.",
    expected: [],
    files: {
      ".env.example": [
        "# Template values for local development only",
        "DATABASE_URL=postgres://app:your_password_here@localhost:5432/app_dev",
        "STRIPE_SECRET_KEY=" + syntheticKey("stripe", "placeholder0000000000"),
        "SUPABASE_SECRET_KEY=" + syntheticKey("supabase", "your_placeholder_key_0000"),
        "",
      ].join("\n"),
      ".mcp.json": `${JSON.stringify(
        {
          mcpServers: {
            docs: {
              command: "node",
              args: ["mcp-server.js"],
              env: {
                SUPABASE_SECRET_KEY: "${SUPABASE_SECRET_KEY}",
              },
            },
          },
        },
        null,
        2,
      )}\n`,
    },
    config: secrets(".env.example", ".mcp.json"),
  },
  {
    id: "secrets-clean-dummy-marker-db-uri",
    check: "secrets",
    description:
      "A template .env.example with a clearly dummy password marker (DUMMY_LOCAL_ONLY) targeting localhost is not a real credential.",
    expected: [],
    files: {
      ".env.example": "DATABASE_URL=postgresql://dev:DUMMY_LOCAL_ONLY@localhost:5432/app_dev\n",
    },
    config: secrets(".env.example"),
  },
  {
    id: "secrets-fail-browser-service-role",
    check: "secrets",
    description:
      "Supabase service role key exposed with a NEXT_PUBLIC_ browser prefix in .env.local must fail SEC-01.",
    expected: ["SEC-01"],
    files: {
      ".env.local": `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=${syntheticKey("supabase", "synthetic_browser_leak_0001")}\n`,
    },
    config: secrets(".env.local"),
  },
  {
    id: "secrets-fail-vite-client-env-ref",
    check: "secrets",
    description:
      "Vite client code reads import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY, a reference to a server-only key in browser code (SEC-01).",
    expected: ["SEC-01"],
    files: {
      "src/client.ts": "export const privilegedKey = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n",
    },
    config: secrets("src/client.ts"),
  },
  {
    id: "secrets-fail-hardcoded-source-key",
    check: "secrets",
    description:
      "Hardcoded synthetic Supabase secret key in server TypeScript source must fail SEC-02.",
    expected: ["SEC-02"],
    files: {
      "src/billing.ts": [
        "export const billingConfig = {",
        `  supabaseSecret: "${syntheticKey("supabase", "synthetic_hardcoded_0002")}",`,
        "};",
        "",
      ].join("\n"),
    },
    config: secrets("src"),
  },
  {
    id: "secrets-fail-mcp-plaintext-token",
    check: "secrets",
    description:
      "Plaintext synthetic key stored directly inside .mcp.json must fail SEC-03.",
    expected: ["SEC-03"],
    files: {
      ".mcp.json": `${JSON.stringify(
        {
          mcpServers: {
            analytics: {
              command: "node",
              args: ["server.js"],
              env: {
                STRIPE_SECRET_KEY: syntheticKey("stripe", "syntheticLuregateMcp0003"),
              },
            },
          },
        },
        null,
        2,
      )}\n`,
    },
    config: secrets(".mcp.json"),
  },
  {
    id: "secrets-incomplete-missing-path",
    check: "secrets",
    description:
      "Configured secrets.scanPaths points to a nonexistent path, so the secret scan cannot complete and must report incomplete (SEC-00).",
    expected: [],
    incomplete: true,
    config: secrets("src/missing-dir"),
  },

  // Static SQL analysis
  {
    id: "rls-clean-owner-select",
    check: "rls",
    description:
      "Private table enables RLS and defines an authenticated SELECT policy enforcing (select auth.uid()) = user_id.",
    expected: [],
    files: {
      "supabase/migrations/0001_invoices.sql": [
        "CREATE TABLE public.invoices (",
        "  id uuid PRIMARY KEY,",
        "  user_id uuid NOT NULL,",
        "  amount_cents integer NOT NULL",
        ");",
        "ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;",
        'CREATE POLICY "invoices_owner_select"',
        "  ON public.invoices",
        "  FOR SELECT",
        "  TO authenticated",
        "  USING ((select auth.uid()) = user_id);",
        "",
      ].join("\n"),
    },
    config: rls("invoices"),
  },
  {
    id: "rls-clean-multi-migration-fix",
    check: "rls",
    description:
      "Second migration drops an initially permissive policy and replaces it with an owner-scoped SELECT policy using owner_id = auth.uid().",
    expected: [],
    files: {
      "supabase/migrations/0001_init.sql": [
        "CREATE TABLE public.documents (",
        "  id uuid PRIMARY KEY,",
        "  owner_id uuid NOT NULL",
        ");",
        "ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;",
        'CREATE POLICY "docs_all_read" ON public.documents FOR SELECT TO authenticated USING (true);',
        "",
      ].join("\n"),
      "supabase/migrations/0002_restrict_documents.sql": [
        'DROP POLICY "docs_all_read" ON public.documents;',
        'CREATE POLICY "docs_owner_read"',
        "  ON public.documents",
        "  FOR SELECT",
        "  TO authenticated",
        "  USING (owner_id = auth.uid());",
        "",
      ].join("\n"),
    },
    config: rls("documents", "owner_id"),
  },
  {
    id: "rls-clean-pgdump-subselect-alias",
    check: "rls",
    description:
      "A valid owner-scoped SELECT policy using an aliased subquery ((SELECT auth.uid() AS uid) = user_id).",
    expected: [],
    files: {
      "supabase/migrations/0001_notes.sql": [
        "CREATE TABLE public.notes (",
        "  id uuid PRIMARY KEY,",
        "  user_id uuid NOT NULL,",
        "  body text NOT NULL",
        ");",
        "ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;",
        'CREATE POLICY "notes_owner_select"',
        "  ON public.notes",
        "  AS PERMISSIVE",
        "  FOR SELECT",
        "  TO authenticated",
        "  USING (((SELECT auth.uid() AS uid) = user_id));",
        "",
      ].join("\n"),
    },
    config: rls("notes"),
  },
  {
    id: "rls-fail-disabled-rls",
    check: "rls",
    description:
      "Private table is created without ENABLE ROW LEVEL SECURITY, failing RLS-01.",
    expected: ["RLS-01"],
    files: {
      "supabase/migrations/0001_orders.sql": [
        "CREATE TABLE public.orders (",
        "  id uuid PRIMARY KEY,",
        "  user_id uuid NOT NULL",
        ");",
        "",
      ].join("\n"),
    },
    config: rls("orders"),
  },
  {
    id: "rls-fail-permissive-authenticated",
    check: "rls",
    description:
      "Authenticated SELECT policy uses USING (true), allowing any signed-in user to read every row and failing RLS-02.",
    expected: ["RLS-02"],
    files: {
      "supabase/migrations/0001_invoices.sql": [
        "CREATE TABLE public.invoices (",
        "  id uuid PRIMARY KEY,",
        "  user_id uuid NOT NULL",
        ");",
        "ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;",
        'CREATE POLICY "invoices_any_auth_read"',
        "  ON public.invoices",
        "  FOR SELECT",
        "  TO authenticated",
        "  USING (true);",
        "",
      ].join("\n"),
    },
    config: rls("invoices"),
  },
  {
    id: "rls-fail-or-bypass-owner",
    check: "rls",
    description:
      "An authenticated SELECT policy weakens the owner equality with OR user_id IS NOT NULL on a NOT NULL column, allowing cross-tenant reads (RLS-02).",
    expected: ["RLS-02"],
    files: {
      "supabase/migrations/0001_reports.sql": [
        "CREATE TABLE public.reports (",
        "  id uuid PRIMARY KEY,",
        "  user_id uuid NOT NULL",
        ");",
        "ALTER TABLE public.reports ENABLE ROW LEVEL SECURITY;",
        'CREATE POLICY "reports_leaky_or"',
        "  ON public.reports",
        "  FOR SELECT",
        "  TO authenticated",
        "  USING ((select auth.uid()) = user_id OR user_id IS NOT NULL);",
        "",
      ].join("\n"),
    },
    config: rls("reports"),
  },
  {
    id: "rls-fail-deny-all-no-policy",
    check: "rls",
    description:
      "RLS is enabled with zero SELECT policies, denying legitimate owners and failing RLS-03.",
    expected: ["RLS-03"],
    files: {
      "supabase/migrations/0001_tickets.sql": [
        "CREATE TABLE public.tickets (",
        "  id uuid PRIMARY KEY,",
        "  user_id uuid NOT NULL",
        ");",
        "ALTER TABLE public.tickets ENABLE ROW LEVEL SECURITY;",
        "",
      ].join("\n"),
    },
    config: rls("tickets"),
  },
  {
    id: "rls-fail-anon-select",
    check: "rls",
    description:
      "Permissive SELECT policy grants TO anon USING (true) on a private table, failing RLS-04.",
    expected: ["RLS-04"],
    files: {
      "supabase/migrations/0001_profiles.sql": [
        "CREATE TABLE public.profiles (",
        "  id uuid PRIMARY KEY,",
        "  user_id uuid NOT NULL",
        ");",
        "ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;",
        'CREATE POLICY "profiles_owner" ON public.profiles FOR SELECT TO authenticated USING (auth.uid() = user_id);',
        'CREATE POLICY "profiles_anon_read"',
        "  ON public.profiles",
        "  FOR SELECT",
        "  TO anon",
        "  USING (true);",
        "",
      ].join("\n"),
    },
    config: rls("profiles"),
  },
  {
    id: "rls-incomplete-missing-migrations",
    check: "rls",
    description:
      "Configured migrationsDir does not exist, so static SQL RLS analysis cannot inspect the table and must report incomplete (RLS-00).",
    expected: [],
    incomplete: true,
    config: rls("invoices"),
  },

  // HTTP status checks
  {
    id: "api-auth-clean-standard-deny",
    check: "api-auth",
    description:
      "Owner receives HTTP 200 while cross-user gets 403 and unauthenticated gets 401, satisfying default isolation rules.",
    expected: [],
    config: api("alice-invoice", "/api/invoices/alice-1"),
    http: { owner: 200, other: 403, anonymous: 401 },
  },
  {
    id: "api-auth-clean-custom-statuses",
    check: "api-auth",
    description:
      "A route configured with custom expectedOwnerStatus (204) and custom allowedDenyStatuses ([401, 404]) passes when matching codes are returned.",
    expected: [],
    config: api("alice-empty-export", "/api/exports/alice-1", { expectedOwnerStatus: 204, allowedDenyStatuses: [401, 404] }),
    http: { owner: 204, other: 404, anonymous: 401 },
  },
  {
    id: "api-auth-fail-unauthenticated-redirect",
    check: "api-auth",
    description:
      "An unauthenticated probe receives HTTP 302 redirect outside default allowedDenyStatuses (401/403/404), failing AUTH-01.",
    expected: ["AUTH-01"],
    config: api("alice-account", "/api/account/alice"),
    http: { owner: 200, other: 403, anonymous: 302 },
  },
  {
    id: "api-auth-fail-cross-user-bola",
    check: "api-auth",
    description:
      "Authenticated cross-user probe receives HTTP 200 on Alice's private route, outside the expected denial statuses (AUTH-02).",
    expected: ["AUTH-02"],
    config: api("alice-order", "/api/orders/alice-1"),
    http: { owner: 200, other: 200, anonymous: 401 },
  },
  {
    id: "api-auth-fail-deny-all-owner",
    check: "api-auth",
    description:
      "Owner probe receives HTTP 403 instead of expected 200 (deny-all regression), failing AUTH-03.",
    expected: ["AUTH-03"],
    config: api("alice-billing", "/api/billing/alice"),
    http: { owner: 403, other: 403, anonymous: 401 },
  },
  {
    id: "api-auth-fail-public-open-route",
    check: "api-auth",
    description:
      "Unprotected route returns HTTP 200 to both anonymous and cross-user probes, failing AUTH-01 and AUTH-02.",
    expected: ["AUTH-01", "AUTH-02"],
    config: api("alice-statement", "/api/statements/alice-1"),
    http: { owner: 200, other: 200, anonymous: 200 },
  },
  {
    id: "api-auth-incomplete-missing-env",
    check: "api-auth",
    description:
      "No staging URL or test tokens are supplied (http omitted), so HTTP status probes cannot run and must report incomplete (AUTH-00).",
    expected: [],
    incomplete: true,
    config: api("alice-invoice", "/api/invoices/alice-1"),
  },
];
