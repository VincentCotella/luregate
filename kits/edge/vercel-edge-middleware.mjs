/**
 * Luregate Decoy public proxy for the Vercel Edge Runtime (Web Fetch API middleware only).
 *
 * This kit never reads ambient configuration: your `middleware.js` wrapper passes the origins
 * explicitly (see kits/edge/README.md), which keeps this file free of Node.js APIs and of any
 * framework import. Non-Decoy routes are either continued natively through the optional
 * `passthrough(request)` hook (recommended for Next.js: `NextResponse.next()`) or forwarded with
 * the runtime `fetch` to the incoming URL or to `appOrigin`.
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

/**
 * Builds a `(request) => Promise<Response>` middleware.
 *
 * options:
 * - decoyOrigin  required `http(s)://host[:port]` of the Decoy service (missing => `/decoy/*` fails closed with 502).
 * - appOrigin    optional `http(s)://host[:port]` of the business application for fetch-based pass-through.
 * - timeoutMs    optional Decoy upstream timeout in milliseconds (default 5000, max 30000).
 * - passthrough  optional `(request) => Response | Promise<Response>` used verbatim for non-Decoy routes.
 */
export function createLuregateEdgeMiddleware(options = {}) {
  const config = {
    decoyOrigin: options.decoyOrigin,
    appOrigin: options.appOrigin,
    timeoutMs: options.timeoutMs,
    passthrough: options.passthrough,
  };
  return function luregateEdgeMiddleware(request) {
    return handleLuregateEdgeRequest(request, config);
  };
}
