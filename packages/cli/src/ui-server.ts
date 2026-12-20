import { randomBytes, timingSafeEqual } from "node:crypto";
import { once } from "node:events";
import { lstat, readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { join, resolve } from "node:path";

interface UiServerOptions {
  assetsDir: string;
  getReport: () => Promise<string>;
}

const assets = new Map<string, readonly [string, string]>([
  ["/", ["index.html", "text/html; charset=utf-8"]],
  ["/app.js", ["app.js", "text/javascript; charset=utf-8"]],
  ["/app.css", ["app.css", "text/css; charset=utf-8"]],
  ["/logo.svg", ["logo.svg", "image/svg+xml"]],
] as const);

const headers = {
  "cache-control": "no-store",
  "content-security-policy": [
    "default-src 'none'", "script-src 'self'", "style-src 'self'", "img-src 'self'",
    "font-src 'self' data:", "connect-src 'self'", "base-uri 'none'",
    "form-action 'none'", "frame-ancestors 'none'", "object-src 'none'",
  ].join("; "),
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "cross-origin-resource-policy": "same-origin",
  "cross-origin-opener-policy": "same-origin",
};

function singleHeader(req: IncomingMessage, key: string): string | undefined {
  const values = req.headersDistinct[key];
  return values?.length === 1 ? values[0] : undefined;
}

function fail(res: ServerResponse, status: number, error: string) {
  res.writeHead(status, { ...headers, "content-type": "application/json; charset=utf-8" });
  res.end(JSON.stringify({ error }));
}

function wrongMethod(res: ServerResponse, allow: string) {
  res.setHeader("allow", allow);
  fail(res, 405, "Method not allowed.");
}

export async function startUiServer({ assetsDir, getReport }: UiServerOptions) {
  if (!assetsDir.trim() || typeof getReport !== "function") throw new TypeError("Invalid UI server options.");
  const root = resolve(assetsDir);
  const token = randomBytes(32).toString("hex");
  const expected = Buffer.from(`Bearer ${token}`);
  let host: string;

  async function handle(req: IncomingMessage, res: ServerResponse) {
    if (singleHeader(req, "host") !== host) return fail(res, 403, "Forbidden.");
    const url = req.url ?? "";
    if (url === "/api/report" || url.startsWith("/api/report?")) {
      if (req.method !== "POST") return wrongMethod(res, "POST");
      if (singleHeader(req, "origin") !== `http://${host}`) return fail(res, 403, "Forbidden.");
      const auth = Buffer.from(singleHeader(req, "authorization") ?? "");
      if (auth.length !== expected.length || !timingSafeEqual(auth, expected)) {
        res.setHeader("www-authenticate", "Bearer");
        return fail(res, 401, "Unauthorized.");
      }
      // The CLI fixes the target and check scope. No HTTP input can override them.
      if (url.includes("?") || req.headers["transfer-encoding"] || Number(req.headers["content-length"] ?? 0) !== 0) {
        res.setHeader("connection", "close");
        return fail(res, 400, "Expected an empty request.");
      }
      const report = await getReport();
      if (typeof report !== "string") return fail(res, 500, "Failed to generate report.");
      res.writeHead(200, { ...headers, "content-type": "application/json; charset=utf-8" });
      res.end(report);
      return;
    }

    const asset = assets.get(url);
    if (!asset) return fail(res, 404, "Not found.");
    if (req.method !== "GET") return wrongMethod(res, "GET");
    const [filename, mime] = asset;
    const path = join(root, filename);
    // Serve regular files from the packaged UI only, never a project path or a symlink.
    const info = await lstat(path).catch(() => undefined);
    if (!info?.isFile()) return fail(res, 404, "Not found.");
    const body = await readFile(path);
    res.writeHead(200, { ...headers, "content-type": mime });
    res.end(body);
  }

  const server = createServer((req, res) => {
    void handle(req, res).catch(() => fail(res, 500, "Failed to generate report."));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") {
    server.close();
    throw new Error("Missing UI server address.");
  }
  host = `127.0.0.1:${address.port}`;
  let closing: Promise<void> | undefined;
  return {
    url: `http://${host}/#${token}`,
    close() {
      return closing ??= new Promise<void>((done, reject) => {
        server.close(error => error ? reject(error) : done());
      });
    },
  };
}
