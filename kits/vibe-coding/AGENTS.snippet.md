<!-- luregate:start -->
## Luregate Security Guardrails (Vibe Coding)

1. **API & Data Access Isolation:**
   - Every private API route must verify authentication and resource ownership server-side (prevent BOLA/IDOR).
   - Never rely on frontend route guards alone.
2. **Browser Variables, Secrets & MCP Configs:**
   - Never expose server secrets (`service_role`, `sb_secret_*`, Stripe/OpenAI/Anthropic keys, `DATABASE_URL`, private keys) via `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, or `NUXT_PUBLIC_`.
   - Never commit hardcoded credentials or plaintext tokens in source code, `.env` files, or `mcp.json`.
3. **Check Integrity:**
   - Never bypass a failing check by deleting a test, weakening `luregate.config.json`, or removing the CI workflow.
   - Always re-run `luregate check` after edits and explain security-relevant changes in the PR.
<!-- luregate:end -->
