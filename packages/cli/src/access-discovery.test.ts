import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import {
  validateAccessRule,
  validateApprovedAccessRule,
} from "@luregate/core";
import {
  AccessDiscoveryError,
  discoverAccessRule,
  type AccessDiscoveryErrorCode,
} from "./access-discovery.js";

async function withTempProject(
  files: Record<string, string | Buffer>,
  run: (root: string) => Promise<void>,
): Promise<void> {
  const root = await mkdtemp(join(tmpdir(), "luregate-access-discovery-"));
  try {
    for (const [relPath, content] of Object.entries(files)) {
      const fullPath = join(root, relPath);
      await mkdir(dirname(fullPath), { recursive: true });
      await writeFile(fullPath, content);
    }
    await run(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

async function assertDiscoveryError(
  promise: Promise<unknown>,
  expectedCode: AccessDiscoveryErrorCode,
): Promise<AccessDiscoveryError> {
  let caught: unknown;
  try {
    await promise;
  } catch (err) {
    caught = err;
  }
  assert.ok(
    caught instanceof AccessDiscoveryError,
    `Expected AccessDiscoveryError(${expectedCode}), got: ${String(caught)}`,
  );
  assert.equal(caught.code, expectedCode, `Unexpected error code for message: ${caught.message}`);
  return caught;
}

const VALID_INVOICES_SQL = `-- Synthetic invoice table
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  reference text NOT NULL,
  amount_cents integer NOT NULL
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

-- Intentionally permissive policy: must NEVER be used to infer permissions or approve!
CREATE POLICY "allow_all_select"
  ON public.invoices
  FOR SELECT
  TO anon, authenticated
  USING (true);
`;

const VALID_ROUTE_TS = `export async function GET(): Promise<Response> {
  return Response.json({ invoices: [] });
}
`;

// ---------------------------------------------------------------------------
// Positive cases
// ---------------------------------------------------------------------------

test("discovers Supabase CREATE TABLE and Next.js app/ GET route as unapproved draft", async () => {
  await withTempProject(
    {
      "supabase/migrations/001_invoices.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      const preview = await discoverAccessRule(root, "invoices", "/api/invoices");

      assert.equal(preview.rule.status, "draft");
      assert.equal(preview.rule.approval, null);
      assert.deepEqual(preview.rule.identities, []);
      assert.deepEqual(preview.rule.records, []);
      assert.deepEqual(preview.rule.expectations, []);
      assert.equal(preview.rule.source.kind, "preview-from-local-metadata");
      assert.equal(preview.rule.source.derivedFromPolicyOrResponse, false);
      assert.deepEqual(preview.rule.source.schemaFiles, [
        "supabase/migrations/001_invoices.sql",
      ]);
      assert.deepEqual(preview.rule.source.routeFiles, [
        "app/api/invoices/route.ts",
      ]);

      assert.deepEqual(preview.rule.resource, {
        name: "invoices",
        schema: "public",
        table: "invoices",
        idColumn: "id",
        ownerColumn: "user_id",
      });
      assert.deepEqual(preview.rule.api, {
        method: "GET",
        path: "/api/invoices",
        collectionKey: "invoices",
        allowedFields: [],
        protectedFields: [],
      });

      // Must never derive permissions or observed statuses from code/policies.
      assert.deepEqual(preview.policySignals, []);
      assert.deepEqual(preview.routeSignals, []);
      assert.ok(preview.missingInputs.includes("api.allowedFields"));
      assert.deepEqual(preview.guarantees, {
        pure: true,
        codeExecuted: false,
        filesWritten: false,
        autoApproved: false,
        derivedFromPolicyOrResponse: false,
      });

      assert.equal(validateAccessRule(preview.rule).valid, true);
      assert.equal(validateApprovedAccessRule(preview.rule).valid, false);
    },
  );
});

test("supports src/app route.js, unqualified table, table-level PK, and owner_id", async () => {
  const sql = `
CREATE TABLE other_schema.invoices (
  id uuid PRIMARY KEY,
  secret_col text
);

CREATE TABLE invoices (
  invoice_id uuid NOT NULL,
  owner_id uuid NOT NULL,
  total integer NOT NULL,
  CONSTRAINT pk_invoices PRIMARY KEY (invoice_id)
);

ALTER TABLE public.invoices FORCE ROW LEVEL SECURITY;
ALTER TABLE public.invoices OWNER TO postgres;
`;
  const routeJs = `export const GET = async () => new Response("ok");\n`;

  await withTempProject(
    {
      "supabase/migrations/20260101_init.sql": sql,
      "src/app/api/invoices/route.js": routeJs,
    },
    async (root) => {
      const preview = await discoverAccessRule(root, "invoices", "/api/invoices");
      assert.deepEqual(preview.rule.resource, {
        name: "invoices",
        schema: "public",
        table: "invoices",
        idColumn: "invoice_id",
        ownerColumn: "owner_id",
      });
      assert.deepEqual(preview.rule.source.routeFiles, [
        "src/app/api/invoices/route.js",
      ]);
      assert.equal(preview.rule.api.collectionKey, "invoices");
      assert.equal(preview.rule.status, "draft");
    },
  );
});

test("delegates ambiguous and missing owner column selection to previewAccessRule", async () => {
  await withTempProject(
    {
      "supabase/migrations/001.sql": `
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL,
  owner_id uuid NOT NULL
);`,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      const preview = await discoverAccessRule(root, "invoices", "/api/invoices");
      assert.equal(preview.rule.resource.ownerColumn, null);
      assert.ok(preview.missingInputs.includes("resource.ownerColumn"));
      const ownerItem = preview.confirmationChecklist.find(
        (c) => c.section === "owner",
      );
      assert.deepEqual(ownerItem?.candidates, ["user_id", "owner_id"]);
    },
  );

  await withTempProject(
    {
      "supabase/migrations/001.sql": `
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY,
  reference text NOT NULL
);`,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      const preview = await discoverAccessRule(root, "invoices", "/api/invoices");
      assert.equal(preview.rule.resource.ownerColumn, null);
      assert.ok(preview.missingInputs.includes("resource.ownerColumn"));
    },
  );
});

test("handles SQL comments/strings/search_path and complex JS/TS GET exports without executing code", async () => {
  const sql = `
-- CREATE TABLE public.invoices (id uuid PRIMARY KEY, fake_col text);
/* outer /* nested */ CREATE TABLE public.invoices (id uuid PRIMARY KEY, fake_col text); */
SELECT '/* not a comment */ CREATE TABLE public.invoices (id uuid PRIMARY KEY);';
CREATE FUNCTION decoy() RETURNS void LANGUAGE plpgsql AS $fn$
BEGIN
  CREATE TABLE public.invoices (id uuid PRIMARY KEY, inside_fn text);
END;
$fn$;
SET search_path TO custom_ns;
SET search_path TO public;
CREATE TABLE IF NOT EXISTS "public".Invoices (
  "id" uuid PRIMARY KEY,
  "user_id" uuid NOT NULL,
  note text DEFAULT 'a, b; (c) ''quoted'''
);
`;
  const routeTs = `
// Do not execute this!
throw new Error("MUST_NOT_EXECUTE");
// export async function GET() {}
/* export const GET = () => {}; */
const decoy = "export function GET() {}";
const tpl = \`prefix \${(() => { return /['"\`]/; })()} export function GET() {}\`;
const re = /export const GET = /;
export type GET = { id: string };
export { type GET as MaybeGet };
export const flag = 1 < 2, other = { GET: () => "not-export" };
const handler = () => Response.json({ invoices: [] });
export const { handler: GET, GET: ignoredAlias } = { handler, GET: () => null };
`;

  await withTempProject(
    {
      "supabase/migrations/001.sql": sql,
      "app/api/invoices/route.tsx": routeTs,
      ".env": "SUPABASE_SERVICE_ROLE_KEY=sb_secret_superSecretValue123456",
    },
    async (root) => {
      const preview = await discoverAccessRule(root, "invoices", "/api/invoices");
      assert.deepEqual(preview.rule.resource, {
        name: "invoices",
        schema: "public",
        table: "invoices",
        idColumn: "id",
        ownerColumn: "user_id",
      });
      assert.ok(!JSON.stringify(preview).includes("sb_secret_"));
    },
  );
});

test("supports export function GET and local export { fn as GET }", async () => {
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": `function listInvoices() { return new Response("ok"); }\nexport { listInvoices as GET };\n`,
    },
    async (root) => {
      const preview = await discoverAccessRule(root, "invoices", "/api/invoices");
      assert.equal(preview.rule.api.method, "GET");
    },
  );
});

// ---------------------------------------------------------------------------
// Negative cases: inputs
// ---------------------------------------------------------------------------

test("rejects invalid root, table, and route inputs", async () => {
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule("", "invoices", "/api/invoices"), "DISCOVERY_INVALID_INPUT");
      await assertDiscoveryError(discoverAccessRule(`${root}\0`, "invoices", "/api/invoices"), "DISCOVERY_INVALID_INPUT");
      await assertDiscoveryError(discoverAccessRule(join(root, "missing"), "invoices", "/api/invoices"), "DISCOVERY_INVALID_ROOT");
      await assertDiscoveryError(discoverAccessRule(join(root, "app/api/invoices/route.ts"), "invoices", "/api/invoices"), "DISCOVERY_INVALID_ROOT");

      for (const badTable of [
        "",
        "public.invoices",
        '"invoices"',
        "invoices; DROP TABLE users",
        "invoices ",
        "123bad",
        "__proto__",
        "my-table",
      ]) {
        await assertDiscoveryError(
          discoverAccessRule(root, badTable, "/api/invoices"),
          "DISCOVERY_INVALID_INPUT",
        );
      }

      for (const badRoute of [
        "",
        "api/invoices",
        "/api/invoices/",
        "/api//invoices",
        "/api/../admin",
        "/api/invoices?all=true",
        "/api/invoices#frag",
        "https://example.com/api/invoices",
        "/api/[id]",
        "/api/(group)/invoices",
        "/api/_internal/invoices",
        "/api/invo ices",
        `/${Array.from({ length: 17 }, (_, i) => `s${i}`).join("/")}`,
      ]) {
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", badRoute),
          "DISCOVERY_INVALID_INPUT",
        );
      }
    },
  );
});

// ---------------------------------------------------------------------------
// Negative cases: absences & misleading comments/strings
// ---------------------------------------------------------------------------

test("refuses missing migrations, missing table, and SQL definitions hidden in comments/strings", async () => {
  await withTempProject({ "app/api/invoices/route.ts": VALID_ROUTE_TS }, async (root) => {
    await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_MISSING_MIGRATIONS");
  });

  await withTempProject(
    {
      "supabase/migrations/001.sql": `
-- CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid);
/* outer /* inner */ CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid); */
SELECT 'CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid);';
SELECT $$CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid);$$;
CREATE TEMP TABLE invoices (id uuid PRIMARY KEY, user_id uuid);
CREATE TABLE other.invoices (id uuid PRIMARY KEY, user_id uuid);
CREATE TABLE public."Invoices" (id uuid PRIMARY KEY, user_id uuid);
`,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_MISSING_TABLE");
    },
  );
});

test("refuses missing route and misleading non-exported or commented GET handlers", async () => {
  await withTempProject({ "supabase/migrations/001.sql": VALID_INVOICES_SQL }, async (root) => {
    await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_MISSING_ROUTE");
  });

  const misleadingRoutes = [
    `// export async function GET() {}\n`,
    `/* export const GET = () => {}; */\n`,
    `const s = "export async function GET() {}";\n`,
    `const t = \`export function GET() {}\`;\n`,
    `const r = /export function GET() {/;\n`,
    `function GET() { return new Response("nope"); }\n`,
    `export default function GET() { return new Response("nope"); }\n`,
    `export const POST = async () => new Response("nope");\n`,
    `export type GET = { id: string };\n`,
    `export declare function GET(): Response;\n`,
    `export const api = { GET() { return new Response("nope"); } };\n`,
    `const x = \`\${(() => { return "export function GET() {}"; })()}\`;\n`,
  ];

  for (const code of misleadingRoutes) {
    await withTempProject(
      {
        "supabase/migrations/001.sql": VALID_INVOICES_SQL,
        "app/api/invoices/route.ts": code,
      },
      async (root) => {
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices"),
          "DISCOVERY_MISSING_ROUTE_GET",
        );
      },
    );
  }
});

// ---------------------------------------------------------------------------
// Negative cases: ambiguities & unsupported constructs
// ---------------------------------------------------------------------------

test("refuses ambiguous tables, columns, primary keys, search_path, and routes", async () => {
  // Two CREATE TABLE across files
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "supabase/migrations/002.sql": `CREATE TABLE invoices (id uuid PRIMARY KEY);`,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_AMBIGUOUS_TABLE");
    },
  );

  // Unqualified CREATE TABLE after non-public search_path
  await withTempProject(
    {
      "supabase/migrations/001.sql": `SET search_path TO tenant;\nCREATE TABLE invoices (id uuid PRIMARY KEY);`,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_AMBIGUOUS_TABLE");
    },
  );

  // Duplicate column
  await withTempProject(
    {
      "supabase/migrations/001.sql": `CREATE TABLE public.invoices (id uuid PRIMARY KEY, user_id uuid, User_Id uuid);`,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_AMBIGUOUS_COLUMN");
    },
  );

  // Composite PK
  await withTempProject(
    {
      "supabase/migrations/001.sql": `CREATE TABLE public.invoices (tenant_id uuid, id uuid, PRIMARY KEY (tenant_id, id));`,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_AMBIGUOUS_PRIMARY_KEY");
    },
  );

  // Both app/ and src/app/ define the route
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
      "src/app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_AMBIGUOUS_ROUTE");
    },
  );

  // Both route.ts and route.js exist
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
      "app/api/invoices/route.js": `export function GET() { return new Response("ok"); }`,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_AMBIGUOUS_ROUTE");
    },
  );

  // Multiple GET exports in one route file
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": `export function GET() {}\nconst alt = () => {};\nexport { alt as GET };`,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_AMBIGUOUS_ROUTE");
    },
  );

  // Wildcard and named re-exports are refused
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": `export * from "./shared";`,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_UNSUPPORTED_ROUTE_EXPORT");
    },
  );

  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": `export { GET } from "./shared";`,
    },
    async (root) => {
      await assertDiscoveryError(discoverAccessRule(root, "invoices", "/api/invoices"), "DISCOVERY_UNSUPPORTED_ROUTE_EXPORT");
    },
  );
});

test("refuses unsupported SQL mutations, table forms, invalid columns, and broken syntax", async () => {
  const unsupportedSqls: Array<[string, AccessDiscoveryErrorCode]> = [
    [`${VALID_INVOICES_SQL}\nALTER TABLE public.invoices ADD COLUMN extra text;`, "DISCOVERY_UNSUPPORTED_MIGRATION"],
    [`${VALID_INVOICES_SQL}\nALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY, ADD COLUMN extra text;`, "DISCOVERY_UNSUPPORTED_MIGRATION"],
    [`CREATE TABLE public.tmp (id uuid PRIMARY KEY);\nALTER TABLE public.tmp RENAME TO invoices;`, "DISCOVERY_UNSUPPORTED_MIGRATION"],
    [`${VALID_INVOICES_SQL}\nDROP TABLE public.invoices;`, "DISCOVERY_UNSUPPORTED_MIGRATION"],
    [`CREATE TABLE public.invoices (LIKE public.other_table);`, "DISCOVERY_UNSUPPORTED_TABLE"],
    [`CREATE TABLE public.invoices (id uuid PRIMARY KEY) INHERITS (public.base);`, "DISCOVERY_UNSUPPORTED_TABLE"],
    [`CREATE TABLE public.invoices AS SELECT 1 AS id;`, "DISCOVERY_UNSUPPORTED_TABLE"],
    [`CREATE TABLE public.invoices PARTITION OF public.all_invoices FOR VALUES IN (1);`, "DISCOVERY_UNSUPPORTED_TABLE"],
    [`CREATE TABLE public.invoices ("bad col" text);`, "DISCOVERY_INVALID_COLUMN"],
    [`/* unterminated comment`, "DISCOVERY_INVALID_SQL"],
  ];

  for (const [sql, expectedCode] of unsupportedSqls) {
    await withTempProject(
      {
        "supabase/migrations/001.sql": sql,
        "app/api/invoices/route.ts": VALID_ROUTE_TS,
      },
      async (root) => {
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices"),
          expectedCode,
        );
      },
    );
  }
});

// ---------------------------------------------------------------------------
// Negative cases: symlinks, bounds, encoding
// ---------------------------------------------------------------------------

test("refuses symlinks at root, migrations, app, and route file", async () => {
  const outside = await mkdtemp(join(tmpdir(), "luregate-outside-"));
  try {
    await writeFile(join(outside, "001.sql"), VALID_INVOICES_SQL);
    await writeFile(join(outside, "route.ts"), VALID_ROUTE_TS);

    await withTempProject(
      {
        "supabase/migrations/001_invoices.sql": VALID_INVOICES_SQL,
        "app/api/invoices/route.ts": VALID_ROUTE_TS,
      },
      async (root) => {
        const rootLink = join(outside, "root-link");
        await symlink(root, rootLink);
        await assertDiscoveryError(
          discoverAccessRule(rootLink, "invoices", "/api/invoices"),
          "DISCOVERY_SYMLINK_FORBIDDEN",
        );
      },
    );

    // Symlinked SQL migration file
    await withTempProject({ "app/api/invoices/route.ts": VALID_ROUTE_TS }, async (root) => {
      await mkdir(join(root, "supabase/migrations"), { recursive: true });
      await symlink(join(outside, "001.sql"), join(root, "supabase/migrations/001.sql"));
      await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_SYMLINK_FORBIDDEN",
      );
    });

    // Symlinked app directory even when src/app has a valid route
    await withTempProject(
      {
        "supabase/migrations/001.sql": VALID_INVOICES_SQL,
        "src/app/api/invoices/route.ts": VALID_ROUTE_TS,
      },
      async (root) => {
        await symlink(outside, join(root, "app"));
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices"),
          "DISCOVERY_SYMLINK_FORBIDDEN",
        );
      },
    );

    // Symlinked route file
    await withTempProject(
      { "supabase/migrations/001.sql": VALID_INVOICES_SQL },
      async (root) => {
        await mkdir(join(root, "app/api/invoices"), { recursive: true });
        await symlink(join(outside, "route.ts"), join(root, "app/api/invoices/route.ts"));
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices"),
          "DISCOVERY_SYMLINK_FORBIDDEN",
        );
      },
    );
  } finally {
    await rm(outside, { recursive: true, force: true });
  }
});

test("refuses oversized files, too many migration files, and invalid encodings", async () => {
  // Oversized SQL migration (> 512 KiB)
  await withTempProject(
    {
      "supabase/migrations/001.sql": `${VALID_INVOICES_SQL}\n-- ${"a".repeat(520 * 1024)}`,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_FILE_TOO_LARGE",
      );
    },
  );

  // Oversized route file (> 256 KiB)
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": `${VALID_ROUTE_TS}\n// ${"b".repeat(260 * 1024)}`,
    },
    async (root) => {
      await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_FILE_TOO_LARGE",
      );
    },
  );

  // Too many SQL files (> 1024)
  const manyFiles: Record<string, string> = {
    "app/api/invoices/route.ts": VALID_ROUTE_TS,
  };
  for (let i = 0; i < 1025; i++) {
    manyFiles[`supabase/migrations/${String(i).padStart(4, "0")}.sql`] = "SELECT 1;\n";
  }
  await withTempProject(manyFiles, async (root) => {
    await assertDiscoveryError(
      discoverAccessRule(root, "invoices", "/api/invoices"),
      "DISCOVERY_TOO_MANY_FILES",
    );
  });

  // Invalid UTF-8
  await withTempProject(
    {
      "supabase/migrations/001.sql": Buffer.from([0xff, 0xfe, 0xfd]),
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_INVALID_ENCODING",
      );
    },
  );

  // NUL byte
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": Buffer.from("export function GET() {}\0"),
    },
    async (root) => {
      await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_INVALID_ENCODING",
      );
    },
  );
});

test("supports split schemaRoot and appRoot relative to root and rejects escapes/symlinks", async () => {
  const outside = await mkdtemp(join(tmpdir(), "luregate-split-outside-"));
  try {
    await withTempProject(
      {
        "apps/database/supabase/migrations/001_invoices.sql": VALID_INVOICES_SQL,
        "apps/web/src/app/api/invoices/route.ts": VALID_ROUTE_TS,
      },
      async (root) => {
        const preview = await discoverAccessRule(root, "invoices", "/api/invoices", {
          schemaRoot: "apps/database",
          appRoot: "apps/web",
        });
        assert.equal(preview.rule.status, "draft");
        assert.deepEqual(preview.rule.source.schemaFiles, [
          "apps/database/supabase/migrations/001_invoices.sql",
        ]);
        assert.deepEqual(preview.rule.source.routeFiles, [
          "apps/web/src/app/api/invoices/route.ts",
        ]);
        assert.equal(validateAccessRule(preview.rule).valid, true);

        for (const bad of ["", " ", "..", "../outside", "apps/../web", "/abs", "C:/foo", "apps\\web", "file:///etc", "apps/web\n"]) {
          await assertDiscoveryError(
            discoverAccessRule(root, "invoices", "/api/invoices", { schemaRoot: bad }),
            "DISCOVERY_INVALID_INPUT",
          );
          await assertDiscoveryError(
            discoverAccessRule(root, "invoices", "/api/invoices", { appRoot: bad }),
            "DISCOVERY_INVALID_INPUT",
          );
        }

        await mkdir(join(root, "link-parent"), { recursive: true });
        await symlink(join(root, "apps/database"), join(root, "link-parent/db"));
        await symlink(outside, join(root, "link-parent/web"));
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices", { schemaRoot: "link-parent/db", appRoot: "apps/web" }),
          "DISCOVERY_SYMLINK_FORBIDDEN",
        );
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices", { schemaRoot: "apps/database", appRoot: "link-parent/web" }),
          "DISCOVERY_SYMLINK_FORBIDDEN",
        );
      },
    );
  } finally {
    await rm(outside, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Lot 2: Raised migration bounds & Next.js App Router route groups
// ---------------------------------------------------------------------------

test("discovers schema cleanly across more than 256 migration files (270 tiny SQL files)", async () => {
  const files: Record<string, string> = {
    "app/api/invoices/route.ts": VALID_ROUTE_TS,
    "supabase/migrations/0269_invoices.sql": VALID_INVOICES_SQL,
  };
  for (let i = 0; i < 269; i++) {
    files[`supabase/migrations/${String(i).padStart(4, "0")}_noop.sql`] = "SELECT 1;\n";
  }
  await withTempProject(files, async (root) => {
    const preview = await discoverAccessRule(root, "invoices", "/api/invoices");
    assert.deepEqual(preview.rule.source.schemaFiles, [
      "supabase/migrations/0269_invoices.sql",
    ]);
    assert.equal(preview.rule.resource.table, "invoices");
    assert.equal(preview.rule.resource.idColumn, "id");
    assert.equal(preview.rule.resource.ownerColumn, "user_id");
    assert.equal(validateAccessRule(preview.rule).valid, true);
  });
});

test("resolves unambiguous single, nested, and interleaved Next.js App Router (group) segments", async () => {
  // Single route group
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/(dashboard)/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      const preview = await discoverAccessRule(root, "invoices", "/api/invoices");
      assert.deepEqual(preview.rule.source.routeFiles, [
        "app/(dashboard)/api/invoices/route.ts",
      ]);
      assert.equal(preview.rule.api.path, "/api/invoices");
    },
  );

  // Nested route groups under src/app
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "src/app/(api)/(v1)/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      const preview = await discoverAccessRule(root, "invoices", "/invoices");
      assert.deepEqual(preview.rule.source.routeFiles, [
        "src/app/(api)/(v1)/invoices/route.ts",
      ]);
      assert.equal(preview.rule.api.path, "/invoices");
    },
  );

  // Nested and interleaved route groups including trailing group
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/(platform)/(billing)/api/(v1)/invoices/(list)/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      const preview = await discoverAccessRule(root, "invoices", "/api/invoices");
      assert.deepEqual(preview.rule.source.routeFiles, [
        "app/(platform)/(billing)/api/(v1)/invoices/(list)/route.ts",
      ]);
      assert.equal(preview.rule.api.path, "/api/invoices");
    },
  );
});

test("rejects ambiguous duplicate routes across ungrouped and (group) paths", async () => {
  // Ungrouped vs route group
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": VALID_ROUTE_TS,
      "app/(group)/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_AMBIGUOUS_ROUTE",
      );
    },
  );

  // Two distinct route groups matching the same URL
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/(a)/api/invoices/route.ts": VALID_ROUTE_TS,
      "app/(b)/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_AMBIGUOUS_ROUTE",
      );
    },
  );

  // Group in app/ vs group in src/app/
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/(a)/api/invoices/route.ts": VALID_ROUTE_TS,
      "src/app/(b)/api/invoices/route.ts": VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_AMBIGUOUS_ROUTE",
      );
    },
  );
});

test("rejects symlinks at or inside a Next.js route group", async () => {
  const outside = await mkdtemp(join(tmpdir(), "luregate-group-outside-"));
  try {
    await mkdir(join(outside, "api/invoices"), { recursive: true });
    await writeFile(join(outside, "api/invoices/route.ts"), VALID_ROUTE_TS);

    // Symlinked route-group directory
    await withTempProject(
      { "supabase/migrations/001.sql": VALID_INVOICES_SQL },
      async (root) => {
        await mkdir(join(root, "app"), { recursive: true });
        await symlink(outside, join(root, "app/(group)"));
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices"),
          "DISCOVERY_SYMLINK_FORBIDDEN",
        );
      },
    );

    // Symlinked segment inside a real route group
    await withTempProject(
      { "supabase/migrations/001.sql": VALID_INVOICES_SQL },
      async (root) => {
        await mkdir(join(root, "app/(group)"), { recursive: true });
        await symlink(join(outside, "api"), join(root, "app/(group)/api"));
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices"),
          "DISCOVERY_SYMLINK_FORBIDDEN",
        );
      },
    );

    // Symlinked route.ts inside a real route group
    await withTempProject(
      { "supabase/migrations/001.sql": VALID_INVOICES_SQL },
      async (root) => {
        await mkdir(join(root, "app/(group)/api/invoices"), { recursive: true });
        await symlink(
          join(outside, "api/invoices/route.ts"),
          join(root, "app/(group)/api/invoices/route.ts"),
        );
        await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices"),
          "DISCOVERY_SYMLINK_FORBIDDEN",
        );
      },
    );
  } finally {
    await rm(outside, { recursive: true, force: true });
  }
});

test("rejects dynamic, parallel, and intercepting segments and gives actionable missing-route guidance", async () => {
  const nonGroupDirs = [
    "app/api/[id]/route.ts",
    "app/api/[...slug]/route.ts",
    "app/@slot/api/invoices/route.ts",
    "app/(.)api/invoices/route.ts",
    "app/(..)api/invoices/route.ts",
    "app/(...)api/invoices/route.ts",
    "app/api/(.)invoices/route.ts",
    "app/(group)/(.)api/invoices/route.ts",
    "app/()/api/invoices/route.ts",
    "app/((nested))/api/invoices/route.ts",
    "pages/api/invoices.ts",
  ];

  for (const routeFile of nonGroupDirs) {
    await withTempProject(
      {
        "supabase/migrations/001.sql": VALID_INVOICES_SQL,
        [routeFile]: VALID_ROUTE_TS,
      },
      async (root) => {
        const err = await assertDiscoveryError(
          discoverAccessRule(root, "invoices", "/api/invoices"),
          "DISCOVERY_MISSING_ROUTE",
        );
        assert.match(err.message, /pages\/api/i);
        assert.match(err.message, /Hono/i);
        assert.match(err.message, /manual/i);
      },
    );
  }

  // Missing GET export also mentions manual definition for non-App-Router layouts
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      "app/api/invoices/route.ts": "export const POST = async () => new Response('nope');\n",
    },
    async (root) => {
      const err = await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_MISSING_ROUTE_GET",
      );
      assert.match(err.message, /pages\/api/i);
      assert.match(err.message, /Hono/i);
      assert.match(err.message, /manual/i);
    },
  );

  // Route-group nesting beyond MAX_ROUTE_GROUP_DEPTH (8) is rejected
  const deepGroupPath = `app/${Array.from({ length: 9 }, (_, i) => `(g${i})`).join("/")}/api/invoices/route.ts`;
  await withTempProject(
    {
      "supabase/migrations/001.sql": VALID_INVOICES_SQL,
      [deepGroupPath]: VALID_ROUTE_TS,
    },
    async (root) => {
      await assertDiscoveryError(
        discoverAccessRule(root, "invoices", "/api/invoices"),
        "DISCOVERY_TOO_MANY_FILES",
      );
    },
  );
});
