# Vibe-Coding Security Guardrails (for AGENTS.md)

Before editing database schemas, authentication, API authorization, or environment variables:

1. **Access Control & Data Isolation:**
   - Every private database table (e.g. Supabase/PostgreSQL RLS) must enforce `ENABLE ROW LEVEL SECURITY` with an explicit owner predicate (`(select auth.uid()) = <ownerColumn>`).
   - Never use `USING (true)` or grant `SELECT` to `anon` on private tables.
   - Every private API route must verify authentication and resource ownership server-side (never rely on frontend route guards alone).
2. **Browser Environment Variables & Secrets:**
   - Never prefix server secrets (`service_role`, `sb_secret_*`, Stripe/OpenAI/Anthropic keys, `DATABASE_URL`) with `NEXT_PUBLIC_`, `VITE_`, or `REACT_APP_`.
   - Never commit hardcoded credentials or plaintext tokens in source code, `.env` files, or MCP config files (`mcp.json`).
3. **Check Integrity:**
   - Never silence a failure by deleting tests, weakening `luregate.config.json`, or blocking all legitimate users (`USING (false)`).
   - Always re-run `luregate check` after edits and explain security-relevant changes in the PR.
