/**
 * Luregate Decoy public proxy for Cloudflare Workers (module syntax, Web Fetch API only).
 *
 * Deploy `cloudflare-worker.mjs` together with `luregate-edge.mjs` (relative import bundled by Wrangler)
 * and bind the Worker to your public hostname (for example `staging.example.com/*`).
 *
 * Bindings (wrangler.toml `[vars]` or dashboard variables):
 * - LUREGATE_DECOY_ORIGIN     required, e.g. "https://decoy.internal.example" (bare origin, no path).
 * - LUREGATE_APP_ORIGIN       optional, e.g. "https://app.internal.example". Omit to continue to the
 *                             origin behind the Worker route with the incoming URL unchanged.
 * - LUREGATE_DECOY_TIMEOUT_MS optional, Decoy upstream timeout (default 5000, max 30000).
 *
 * Behavior (parity with kits/staging-docker/nginx-decoy.conf):
 * - 403 + `Cache-Control: no-store` for /decoy/self-test, /decoy/exercise, /decoy/metrics, /health,
 *   /inbox and /metrics (any casing, trailing or duplicate slashes, percent-encoded variants).
 * - Only /decoy/* goes to the Decoy: 8 sensitive headers stripped, `X-Luregate-Public-Proxy: 1`,
 *   bounded timeout, `Set-Cookie` removed, `Cache-Control: no-store`, minimal 502/504 on failure.
 * - Every other route passes through to the application untouched, including during a Decoy outage.
 */

import { handleLuregateEdgeRequest } from "./luregate-edge.mjs";

export { handleLuregateEdgeRequest } from "./luregate-edge.mjs";

export default {
  async fetch(request, env) {
    return handleLuregateEdgeRequest(request, {
      decoyOrigin: env.LUREGATE_DECOY_ORIGIN,
      appOrigin: env.LUREGATE_APP_ORIGIN,
      timeoutMs: env.LUREGATE_DECOY_TIMEOUT_MS,
    });
  },
};
