import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { request as httpRequest, type IncomingHttpHeaders } from "node:http";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { startUiServer } from "./ui-server.js";

const SAMPLE_HTML = "<!doctype html><html><head><link rel=\"stylesheet\" href=\"/app.css\"></head><body><script src=\"/app.js\"></script></body></html>";
const SAMPLE_JS = "console.log('luregate-ui');";
const SAMPLE_CSS = "body { color: #111; }";
const SAMPLE_SVG = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"></svg>";

function createTempAssetsDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "luregate-ui-assets-"));
  writeFileSync(join(dir, "index.html"), SAMPLE_HTML, "utf8");
  writeFileSync(join(dir, "app.js"), SAMPLE_JS, "utf8");
  writeFileSync(join(dir, "app.css"), SAMPLE_CSS, "utf8");
  writeFileSync(join(dir, "logo.svg"), SAMPLE_SVG, "utf8");
  writeFileSync(join(dir, "secret.txt"), "should-never-be-served", "utf8");
  return dir;
}

function parseServerUrl(printableUrl: string): {
  origin: string;
  host: string;
  port: number;
  token: string;
} {
  const match = /^http:\/\/(127\.0\.0\.1:(\d+))\/#([0-9a-f]{64})$/.exec(printableUrl);
  assert.ok(match, `Expected printable URL http://127.0.0.1:<port>/#<64-hex-token>, got: ${printableUrl}`);
  const host = match[1]!;
  const port = Number(match[2]!);
  const token = match[3]!;
  return {
    origin: `http://${host}`,
    host,
    port,
    token,
  };
}

interface RawHttpResponse {
  statusCode: number;
  headers: IncomingHttpHeaders;
  body: string;
}

function sendHttpRequest(options: {
  port: number;
  method: string;
  path: string;
  headers?: Record<string, string | string[]>;
  body?: string;
  chunkedBody?: string[];
}): Promise<RawHttpResponse> {
  return new Promise((resolveResponse, rejectResponse) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: options.port,
        method: options.method,
        path: options.path,
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer | string) => {
          chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        });
        res.on("end", () => {
          resolveResponse({
            statusCode: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );

    req.on("error", rejectResponse);

    if (options.chunkedBody) {
      for (const chunk of options.chunkedBody) {
        req.write(chunk);
      }
      req.end();
      return;
    }

    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

function assertSecurityHeaders(headers: Headers | IncomingHttpHeaders): void {
  const get = (name: string): string | undefined => {
    if (headers instanceof Headers) {
      return headers.get(name) ?? undefined;
    }
    const value = headers[name.toLowerCase()];
    if (Array.isArray(value)) {
      return value.join(", ");
    }
    return value;
  };

  assert.equal(get("cache-control"), "no-store");
  assert.equal(get("x-content-type-options"), "nosniff");
  assert.equal(get("referrer-policy"), "no-referrer");
  assert.equal(get("x-frame-options"), "DENY");
  assert.equal(get("cross-origin-resource-policy"), "same-origin");
  assert.equal(get("cross-origin-opener-policy"), "same-origin");

  const csp = get("content-security-policy");
  assert.ok(csp, "Expected Content-Security-Policy header");
  assert.match(csp, /\bdefault-src 'none'/);
  assert.match(csp, /\bscript-src 'self'/);
  assert.match(csp, /\bstyle-src 'self'/);
  assert.match(csp, /\bimg-src 'self'/);
  assert.match(csp, /\bfont-src 'self' data:/);
  assert.match(csp, /\bconnect-src 'self'/);
  assert.match(csp, /\bframe-ancestors 'none'/);
  assert.doesNotMatch(csp, /'unsafe-inline'/);
  assert.doesNotMatch(csp, /'unsafe-eval'/);

  const headerKeys =
    headers instanceof Headers
      ? Array.from(headers.keys())
      : Object.keys(headers).map((key) => key.toLowerCase());
  for (const key of headerKeys) {
    assert.ok(!key.startsWith("access-control-"), `Unexpected CORS header: ${key}`);
  }
}

test("startUiServer binds strictly to 127.0.0.1 with auto port, random hex token, and idempotent close", async () => {
  const assetsDir = createTempAssetsDir();
  try {
    const first = await startUiServer({
      assetsDir,
      getReport: async () => "{}",
    });
    const second = await startUiServer({
      assetsDir,
      getReport: async () => "{}",
    });

    try {
      const parsedFirst = parseServerUrl(first.url);
      const parsedSecond = parseServerUrl(second.url);

      assert.ok(parsedFirst.port > 0);
      assert.ok(parsedSecond.port > 0);
      assert.notEqual(parsedFirst.port, parsedSecond.port);
      assert.notEqual(parsedFirst.token, parsedSecond.token);

      await first.close();
      await first.close();

      await assert.rejects(() => fetch(`${parsedFirst.origin}/`));
    } finally {
      await first.close();
      await second.close();
    }
  } finally {
    rmSync(assetsDir, { recursive: true, force: true });
  }
});

test("startUiServer serves only the four allowlisted static routes with expected MIME types and security headers", async () => {
  const assetsDir = createTempAssetsDir();
  let reportCalls = 0;
  const server = await startUiServer({
    assetsDir,
    getReport: async () => {
      reportCalls += 1;
      return "{}";
    },
  });

  try {
    const { origin, port } = parseServerUrl(server.url);

    const expectedAssets: Array<{ path: string; contentType: string; body: string }> = [
      { path: "/", contentType: "text/html; charset=utf-8", body: SAMPLE_HTML },
      { path: "/app.js", contentType: "text/javascript; charset=utf-8", body: SAMPLE_JS },
      { path: "/app.css", contentType: "text/css; charset=utf-8", body: SAMPLE_CSS },
      { path: "/logo.svg", contentType: "image/svg+xml", body: SAMPLE_SVG },
    ];

    for (const asset of expectedAssets) {
      const res = await fetch(`${origin}${asset.path}`);
      assert.equal(res.status, 200, `Expected 200 for ${asset.path}`);
      assert.equal(res.headers.get("content-type"), asset.contentType);
      assertSecurityHeaders(res.headers);
      assert.equal(await res.text(), asset.body);
    }

    // Disallowed static paths and query strings return 404.
    for (const disallowedPath of [
      "/index.html",
      "/secret.txt",
      "/favicon.ico",
      "/../package.json",
      "/%2e%2e/package.json",
      "/?foo=bar",
      "/app.js?v=1",
      "/api/other",
    ]) {
      const res = await sendHttpRequest({
        port,
        method: "GET",
        path: disallowedPath,
        headers: { Host: `127.0.0.1:${port}` },
      });
      assert.equal(res.statusCode, 404, `Expected 404 for ${disallowedPath}`);
      assertSecurityHeaders(res.headers);
    }

    // Disallowed methods on static routes return 405 with Allow: GET and no CORS headers.
    for (const method of ["POST", "HEAD", "PUT", "DELETE", "OPTIONS"]) {
      const res = await sendHttpRequest({
        port,
        method,
        path: "/",
        headers: {
          Host: `127.0.0.1:${port}`,
          Origin: "https://evil.example",
        },
      });
      assert.equal(res.statusCode, 405, `Expected 405 for ${method} /`);
      assert.equal(res.headers.allow, "GET");
      assertSecurityHeaders(res.headers);
    }

    assert.equal(reportCalls, 0);
  } finally {
    await server.close();
    rmSync(assetsDir, { recursive: true, force: true });
  }
});

test("startUiServer rejects invalid or missing Host headers on every route", async () => {
  const assetsDir = createTempAssetsDir();
  let reportCalls = 0;
  const server = await startUiServer({
    assetsDir,
    getReport: async () => {
      reportCalls += 1;
      return "{\"ok\":true}";
    },
  });

  try {
    const { origin, port, token } = parseServerUrl(server.url);
    const badHosts = [
      `localhost:${port}`,
      `evil.example:${port}`,
      "127.0.0.1",
      `127.0.0.1:${port === 65535 ? 65534 : port + 1}`,
      `[::1]:${port}`,
    ];

    for (const badHost of badHosts) {
      const getRoot = await sendHttpRequest({
        port,
        method: "GET",
        path: "/",
        headers: { Host: badHost },
      });
      assert.equal(getRoot.statusCode, 403, `Expected 403 for GET / with Host: ${badHost}`);
      assertSecurityHeaders(getRoot.headers);

      const getUnknown = await sendHttpRequest({
        port,
        method: "GET",
        path: "/does-not-exist",
        headers: { Host: badHost },
      });
      assert.equal(getUnknown.statusCode, 403, `Expected 403 for unknown path with Host: ${badHost}`);
      assertSecurityHeaders(getUnknown.headers);

      const postReport = await sendHttpRequest({
        port,
        method: "POST",
        path: "/api/report",
        headers: {
          Host: badHost,
          Origin: origin,
          Authorization: `Bearer ${token}`,
        },
      });
      assert.equal(postReport.statusCode, 403, `Expected 403 for POST /api/report with Host: ${badHost}`);
      assertSecurityHeaders(postReport.headers);
    }

    // Raw HTTP/1.0 request without Host header must also be rejected.
    const rawResponse = await new Promise<string>((resolveRaw, rejectRaw) => {
      const socket = createConnection({ host: "127.0.0.1", port }, () => {
        socket.write("GET / HTTP/1.0\r\n\r\n");
      });
      const chunks: Buffer[] = [];
      socket.on("data", (chunk) => chunks.push(chunk));
      socket.on("end", () => resolveRaw(Buffer.concat(chunks).toString("utf8")));
      socket.on("error", rejectRaw);
    });
    assert.match(rawResponse, /^HTTP\/1\.1 403 Forbidden\r\n/);
    assert.equal(reportCalls, 0);
  } finally {
    await server.close();
    rmSync(assetsDir, { recursive: true, force: true });
  }
});

test("POST /api/report enforces method, exact Origin, Bearer token, no query, and no body", async () => {
  const assetsDir = createTempAssetsDir();
  let reportCalls = 0;
  const server = await startUiServer({
    assetsDir,
    getReport: async () => {
      reportCalls += 1;
      return `{\n  "call": ${reportCalls},\n  "overallStatus": "pass",\n  "findings": []\n}`;
    },
  });

  try {
    const { origin, host, port, token } = parseServerUrl(server.url);

    // Wrong methods on /api/report -> 405 with Allow: POST and no CORS headers.
    for (const method of ["GET", "OPTIONS", "PUT", "DELETE", "HEAD"]) {
      const res = await sendHttpRequest({
        port,
        method,
        path: "/api/report",
        headers: {
          Host: host,
          Origin: origin,
          Authorization: `Bearer ${token}`,
        },
      });
      assert.equal(res.statusCode, 405, `Expected 405 for ${method} /api/report`);
      assert.equal(res.headers.allow, "POST");
      assertSecurityHeaders(res.headers);
    }

    // Missing or mismatched Origin -> 403.
    const missingOriginRes = await sendHttpRequest({
      port,
      method: "POST",
      path: "/api/report",
      headers: {
        Host: host,
        Authorization: `Bearer ${token}`,
      },
    });
    assert.equal(missingOriginRes.statusCode, 403);
    assertSecurityHeaders(missingOriginRes.headers);

    for (const badOrigin of [
      `http://localhost:${port}`,
      `https://127.0.0.1:${port}`,
      `${origin}/`,
      "https://evil.example",
      "null",
    ]) {
      const res = await sendHttpRequest({
        port,
        method: "POST",
        path: "/api/report",
        headers: {
          Host: host,
          Origin: badOrigin,
          Authorization: `Bearer ${token}`,
        },
      });
      assert.equal(res.statusCode, 403, `Expected 403 for Origin: ${badOrigin}`);
      assertSecurityHeaders(res.headers);
    }

    // Missing or invalid Authorization -> 401.
    const wrongHexSameLength = `${token[0] === "0" ? "1" : "0"}${token.slice(1)}`;
    for (const authHeader of [
      undefined,
      "",
      token,
      `bearer ${token}`,
      `Basic ${token}`,
      `Bearer ${wrongHexSameLength}`,
      `Bearer ${token.slice(0, 16)}`,
      `Bearer  ${token}`,
      `Bearer ${token}0`,
    ]) {
      const headers: Record<string, string> = {
        Host: host,
        Origin: origin,
      };
      if (authHeader !== undefined) {
        headers.Authorization = authHeader;
      }
      const res = await sendHttpRequest({
        port,
        method: "POST",
        path: "/api/report",
        headers,
      });
      assert.equal(res.statusCode, 401, `Expected 401 for Authorization: ${String(authHeader)}`);
      assert.equal(res.headers["www-authenticate"], "Bearer");
      assertSecurityHeaders(res.headers);
    }

    // Query parameters on /api/report -> 400 (no path selection allowed).
    const queryRes = await sendHttpRequest({
      port,
      method: "POST",
      path: "/api/report?dir=/etc/passwd",
      headers: {
        Host: host,
        Origin: origin,
        Authorization: `Bearer ${token}`,
      },
    });
    assert.equal(queryRes.statusCode, 400);
    assertSecurityHeaders(queryRes.headers);

    // Non-empty body on /api/report -> 400 (no request body allowed).
    const jsonBodyRes = await fetch(`${origin}/api/report`, {
      method: "POST",
      headers: {
        Origin: origin,
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ path: "/etc/passwd" }),
    });
    assert.equal(jsonBodyRes.status, 400);
    assertSecurityHeaders(jsonBodyRes.headers);

    const chunkedBodyRes = await sendHttpRequest({
      port,
      method: "POST",
      path: "/api/report",
      headers: {
        Host: host,
        Origin: origin,
        Authorization: `Bearer ${token}`,
        "Transfer-Encoding": "chunked",
      },
      chunkedBody: ["x"],
    });
    assert.equal(chunkedBodyRes.statusCode, 400);
    assertSecurityHeaders(chunkedBodyRes.headers);

    assert.equal(reportCalls, 0);

    // Valid POST /api/report via fetch returns exact JSON string from getReport.
    const okRes1 = await fetch(`${origin}/api/report`, {
      method: "POST",
      headers: {
        Origin: origin,
        Authorization: `Bearer ${token}`,
      },
    });
    assert.equal(okRes1.status, 200);
    assert.equal(okRes1.headers.get("content-type"), "application/json; charset=utf-8");
    assertSecurityHeaders(okRes1.headers);
    assert.equal(
      await okRes1.text(),
      '{\n  "call": 1,\n  "overallStatus": "pass",\n  "findings": []\n}',
    );
    assert.equal(reportCalls, 1);

    // Valid POST /api/report via node:http without explicit Content-Length also succeeds.
    const okRes2 = await sendHttpRequest({
      port,
      method: "POST",
      path: "/api/report",
      headers: {
        Host: host,
        Origin: origin,
        Authorization: `Bearer ${token}`,
      },
    });
    assert.equal(okRes2.statusCode, 200);
    assert.equal(okRes2.headers["content-type"], "application/json; charset=utf-8");
    assertSecurityHeaders(okRes2.headers);
    assert.equal(
      okRes2.body,
      '{\n  "call": 2,\n  "overallStatus": "pass",\n  "findings": []\n}',
    );
    assert.equal(reportCalls, 2);
  } finally {
    await server.close();
    rmSync(assetsDir, { recursive: true, force: true });
  }
});

test("startUiServer never leaks internal errors from getReport or static asset failures", async () => {
  const assetsDir = mkdtempSync(join(tmpdir(), "luregate-ui-errors-"));
  const outsideFile = join(tmpdir(), `luregate-outside-${Date.now()}.txt`);
  writeFileSync(outsideFile, "TOP_SECRET_OUTSIDE_FILE", "utf8");

  try {
    // Only index.html is created as a symlink escaping assetsDir; app.js is missing; app.css is a directory.
    symlinkSync(outsideFile, join(assetsDir, "index.html"));
    mkdirSync(join(assetsDir, "app.css"));

    let mode: "reject" | "sync-throw" | "non-string" = "reject";
    const server = await startUiServer({
      assetsDir,
      getReport: (() => {
        if (mode === "sync-throw") {
          throw new Error("SYNC_BOOM /private/path/secret.env token=abc123");
        }
        if (mode === "non-string") {
          return Promise.resolve(12345 as unknown as string);
        }
        return Promise.reject(new Error("ENOENT: /home/internal/repo/.env leaked_secret_value"));
      }) as () => Promise<string>,
    });

    try {
      const { origin, token } = parseServerUrl(server.url);

      // Escaping symlink -> 404 without leaking file content or paths.
      const symlinkRes = await fetch(`${origin}/`);
      assert.equal(symlinkRes.status, 404);
      assertSecurityHeaders(symlinkRes.headers);
      const symlinkBody = await symlinkRes.text();
      assert.doesNotMatch(symlinkBody, /TOP_SECRET_OUTSIDE_FILE/);
      assert.doesNotMatch(symlinkBody, /ENOENT/);

      // Missing asset -> 404 without leaking paths or ENOENT.
      const missingRes = await fetch(`${origin}/app.js`);
      assert.equal(missingRes.status, 404);
      assertSecurityHeaders(missingRes.headers);
      const missingBody = await missingRes.text();
      assert.doesNotMatch(missingBody, /ENOENT/);
      assert.doesNotMatch(missingBody, new RegExp(assetsDir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));

      // Directory in place of static asset -> 404 without leaking EISDIR or paths.
      const dirAssetRes = await fetch(`${origin}/app.css`);
      assert.equal(dirAssetRes.status, 404);
      assertSecurityHeaders(dirAssetRes.headers);
      const dirAssetBody = await dirAssetRes.text();
      assert.doesNotMatch(dirAssetBody, /EISDIR/);

      // getReport rejection, sync throw, and non-string return -> 500 with generic English message only.
      for (const nextMode of ["reject", "sync-throw", "non-string"] as const) {
        mode = nextMode;
        const res = await fetch(`${origin}/api/report`, {
          method: "POST",
          headers: {
            Origin: origin,
            Authorization: `Bearer ${token}`,
          },
        });
        assert.equal(res.status, 500, `Expected 500 for getReport mode ${nextMode}`);
        assert.equal(res.headers.get("content-type"), "application/json; charset=utf-8");
        assertSecurityHeaders(res.headers);
        const bodyText = await res.text();
        assert.deepEqual(JSON.parse(bodyText), { error: "Failed to generate report." });
        assert.doesNotMatch(bodyText, /ENOENT|SYNC_BOOM|leaked_secret_value|abc123|\/home\/|\/private\//);
        assert.doesNotMatch(bodyText, new RegExp(token));
      }
    } finally {
      await server.close();
    }
  } finally {
    rmSync(assetsDir, { recursive: true, force: true });
    rmSync(outsideFile, { force: true });
  }
});

test("startUiServer validates required options", async () => {
  await assert.rejects(
    () =>
      startUiServer({
        assetsDir: "   ",
        getReport: async () => "{}",
      }),
    TypeError,
  );

  await assert.rejects(
    () =>
      startUiServer({
        assetsDir: tmpdir(),
        getReport: null as unknown as () => Promise<string>,
      }),
    TypeError,
  );
});
