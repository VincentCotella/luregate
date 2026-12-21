#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createSocket } from "node:dgram";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createConnection } from "node:net";
import { networkInterfaces, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ALLOWED_ENV_KEYS = Object.freeze([
  "GIT_CONFIG_GLOBAL",
  "GIT_CONFIG_NOSYSTEM",
  "HOME",
  "LANG",
  "LC_ALL",
  "NO_COLOR",
  "PATH",
  "TMPDIR",
]);

const EXPECTED_ROUTE_REJECT_FLAG = 0x0200; // RTF_REJECT in linux/route.h
const PROBE_TIMEOUT_MS = 2_000;
const CLI_TIMEOUT_MS = 20_000;
const SUITE_TIMEOUT_MS = 180_000;

function parseArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    const value = argv[i + 1];
    if (!key?.startsWith("--") || value === undefined) {
      throw new Error(`Invalid argument sequence near "${key ?? ""}".`);
    }
    opts[key.slice(2)] = value;
    i += 1;
  }

  for (const required of [
    "repo-root",
    "probe-port",
    "outer-net-ns",
    "proof-out",
    "sentinels-file",
  ]) {
    if (!opts[required]) {
      throw new Error(`Missing required argument --${required}.`);
    }
  }

  const probePort = Number(opts["probe-port"]);
  if (!Number.isInteger(probePort) || probePort < 1 || probePort > 65535) {
    throw new Error(`Invalid --probe-port value: "${opts["probe-port"]}".`);
  }

  return {
    repoRoot: resolve(opts["repo-root"]),
    probePort,
    outerNetNs: opts["outer-net-ns"],
    proofOut: resolve(opts["proof-out"]),
    sentinelsFile: resolve(opts["sentinels-file"]),
  };
}

function assertAllowedEnvKeys(actualEnv, label, { allowShellBuiltins = false } = {}) {
  const actualKeys = Object.keys(actualEnv).sort();
  const allowedSet = new Set(ALLOWED_ENV_KEYS);
  if (allowShellBuiltins) {
    // Bash also sets "_" to the executable path for a child of sh.
    if (actualEnv._ === process.execPath) allowedSet.add("_");
    const unexpected = actualKeys.filter(
      (k) => !allowedSet.has(k) && k !== "PWD" && k !== "SHLVL",
    );
    const missing = ALLOWED_ENV_KEYS.filter((k) => !actualKeys.includes(k));
    assert.deepEqual(
      { unexpected, missing },
      { unexpected: [], missing: [] },
      `${label}: unexpected or missing environment variables (actual: ${actualKeys.join(", ")})`,
    );
    return;
  }
  assert.deepEqual(
    actualKeys,
    [...ALLOWED_ENV_KEYS],
    `${label}: unexpected environment variables present (${actualKeys.join(", ")})`,
  );
}

function assertNoSentinelLeak(text, sentinelValues, label) {
  for (const [name, value] of Object.entries(sentinelValues)) {
    assert.equal(
      text.includes(value),
      false,
      `${label}: sentinel value for "${name}" leaked into output or environment.`,
    );
  }
}

function inspectNetworkState() {
  const netNs = readlinkSync("/proc/self/ns/net");
  const interfaces = Object.keys(networkInterfaces()).sort();

  const ipv4RoutesRaw = existsSync("/proc/net/route")
    ? readFileSync("/proc/net/route", "utf8")
    : "";
  const ipv4Routes = ipv4RoutesRaw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("Iface"));

  const ipv6RoutesRaw = existsSync("/proc/net/ipv6_route")
    ? readFileSync("/proc/net/ipv6_route", "utf8")
    : "";
  const ipv6NonRejectRoutes = ipv6RoutesRaw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .filter((line) => {
      const fields = line.split(/\s+/);
      const flagsHex = fields[8] ?? "0";
      const iface = fields[9] ?? "";
      const flags = Number.parseInt(flagsHex, 16);
      const isLoopbackReject =
        iface === "lo" && Number.isFinite(flags) && (flags & EXPECTED_ROUTE_REJECT_FLAG) !== 0;
      return !isLoopbackReject;
    });

  return {
    netNs,
    interfaces,
    ipv4RouteCount: ipv4Routes.length,
    ipv6NonRejectRouteCount: ipv6NonRejectRoutes.length,
  };
}

function assertIsolatedNetworkState(state, outerNetNs, label) {
  if (state.netNs === outerNetNs) {
    throw new Error(
      `${label}: process is still in the outer network namespace (${state.netNs}); OS network isolation is NOT active.`,
    );
  }
  assert.deepEqual(
    state.interfaces,
    [],
    `${label}: expected 0 active network interfaces (including lo down), found: ${state.interfaces.join(", ")}`,
  );
  assert.equal(
    state.ipv4RouteCount,
    0,
    `${label}: expected 0 IPv4 routes, found ${state.ipv4RouteCount}`,
  );
  assert.equal(
    state.ipv6NonRejectRouteCount,
    0,
    `${label}: expected 0 non-reject IPv6 routes, found ${state.ipv6NonRejectRouteCount}`,
  );
}

function probeTcpConnect(host, port) {
  return new Promise((resolveProbe) => {
    const socket = createConnection({ host, port });
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolveProbe(result);
    };
    const timer = setTimeout(() => {
      finish({ connected: false, code: "TIMEOUT", message: `timed out after ${PROBE_TIMEOUT_MS}ms` });
    }, PROBE_TIMEOUT_MS);

    socket.once("connect", () => {
      finish({ connected: true, code: "CONNECTED", message: "unexpectedly connected" });
    });
    socket.once("error", (err) => {
      finish({
        connected: false,
        code: typeof err.code === "string" ? err.code : "ERROR",
        message: err.message,
      });
    });
  });
}

function probeUdpSend(host, port) {
  return new Promise((resolveProbe) => {
    const socket = createSocket("udp4");
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        // Ignore close errors after failure.
      }
      resolveProbe(result);
    };
    const timer = setTimeout(() => {
      finish({ sent: false, code: "TIMEOUT", message: `timed out after ${PROBE_TIMEOUT_MS}ms` });
    }, PROBE_TIMEOUT_MS);

    socket.once("error", (err) => {
      finish({
        sent: false,
        code: typeof err.code === "string" ? err.code : "ERROR",
        message: err.message,
      });
    });

    socket.send(Buffer.from("luregate-offline-probe"), port, host, (err) => {
      if (err) {
        finish({
          sent: false,
          code: typeof err.code === "string" ? err.code : "ERROR",
          message: err.message,
        });
      } else {
        finish({ sent: true, code: "SENT", message: "unexpectedly sent UDP datagram" });
      }
    });
  });
}

async function probeFetch(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
  try {
    const res = await fetch(url, { signal: controller.signal, redirect: "manual" });
    return {
      reached: true,
      code: `HTTP_${res.status}`,
      message: `unexpectedly reached ${url} (HTTP ${res.status})`,
    };
  } catch (err) {
    const cause = err && typeof err === "object" && "cause" in err ? err.cause : undefined;
    const causeCode =
      cause && typeof cause === "object" && "code" in cause && typeof cause.code === "string"
        ? cause.code
        : err instanceof Error
          ? err.name
          : "ERROR";
    return {
      reached: false,
      code: causeCode,
      message: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

function runDescendantProbe(viaShell, probePort, sentinelValues) {
  const descendantCode = `
    const { readlinkSync, existsSync, readFileSync } = require("node:fs");
    const { networkInterfaces } = require("node:os");
    const { createConnection } = require("node:net");
    const { createSocket } = require("node:dgram");

    const port = Number(process.argv[1]);
    const timeoutMs = ${PROBE_TIMEOUT_MS};

    function tcp(host, p) {
      return new Promise((done) => {
        const s = createConnection({ host, port: p });
        let ok = false;
        const fin = (r) => { if (ok) return; ok = true; clearTimeout(t); s.destroy(); done(r); };
        const t = setTimeout(() => fin({ connected: false, code: "TIMEOUT" }), timeoutMs);
        s.once("connect", () => fin({ connected: true, code: "CONNECTED" }));
        s.once("error", (e) => fin({ connected: false, code: e.code || "ERROR" }));
      });
    }

    function udp(host, p) {
      return new Promise((done) => {
        const u = createSocket("udp4");
        let ok = false;
        const fin = (r) => { if (ok) return; ok = true; clearTimeout(t); try { u.close(); } catch {} done(r); };
        const t = setTimeout(() => fin({ sent: false, code: "TIMEOUT" }), timeoutMs);
        u.once("error", (e) => fin({ sent: false, code: e.code || "ERROR" }));
        u.send(Buffer.from("probe"), p, host, (e) => fin(e ? { sent: false, code: e.code || "ERROR" } : { sent: true, code: "SENT" }));
      });
    }

    async function doFetch(url) {
      const c = new AbortController();
      const t = setTimeout(() => c.abort(), timeoutMs);
      try {
        const r = await fetch(url, { signal: c.signal, redirect: "manual" });
        return { reached: true, code: "HTTP_" + r.status };
      } catch (e) {
        const code = (e && e.cause && typeof e.cause.code === "string") ? e.cause.code : (e && e.name) || "ERROR";
        return { reached: false, code };
      } finally {
        clearTimeout(t);
      }
    }

    (async () => {
      const out = {
        netNs: readlinkSync("/proc/self/ns/net"),
        interfaces: Object.keys(networkInterfaces()).sort(),
        envDump: JSON.stringify(process.env),
        tcp4Doc: await tcp("192.0.2.1", 80),
        udp4Doc: await udp("192.0.2.1", 53),
        outerLoopbackTcp: await tcp("127.0.0.1", port),
        outerLoopbackFetch: await doFetch("http://127.0.0.1:" + port + "/descendant-fetch"),
        hasRouteFile: existsSync("/proc/net/route") && readFileSync("/proc/net/route", "utf8").split(/\\r?\\n/).filter((l) => l.trim() && !l.startsWith("Iface")).length === 0,
      };
      process.stdout.write(JSON.stringify(out));
    })().catch((e) => {
      process.stderr.write(String(e && e.stack || e));
      process.exit(1);
    });
  `;

  const res = viaShell
    ? spawnSync("sh", ["-c", `"$0" -e "$1" "$2"; exit $?`, process.execPath, descendantCode, String(probePort)], {
        env: process.env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 15_000,
      })
    : spawnSync(process.execPath, ["-e", descendantCode, String(probePort)], {
        env: process.env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 15_000,
      });

  if (res.error) throw res.error;
  assert.equal(
    res.status,
    0,
    `Descendant probe (viaShell=${viaShell}) failed (exit ${res.status}): ${res.stderr}`,
  );
  const parsed = JSON.parse(res.stdout);
  assertAllowedEnvKeys(
    JSON.parse(parsed.envDump),
    viaShell ? "grandchild sh->node" : "child node",
    { allowShellBuiltins: viaShell },
  );
  assertNoSentinelLeak(parsed.envDump, sentinelValues, viaShell ? "grandchild sh->node env" : "child node env");
  delete parsed.envDump;
  return parsed;
}

function runCli(cliPath, args, cwd) {
  const res = spawnSync(process.execPath, [cliPath, ...args], {
    cwd,
    env: process.env,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: CLI_TIMEOUT_MS,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (res.error) throw res.error;
  assert.equal(res.signal, null, `CLI killed by signal ${res.signal}: luregate ${args.join(" ")}`);
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function runGit(args, cwd) {
  const res = spawnSync("git", ["-c", "commit.gpgsign=false", ...args], {
    cwd,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Luregate Offline Test",
      GIT_AUTHOR_EMAIL: "offline-test@example.invalid",
      GIT_COMMITTER_NAME: "Luregate Offline Test",
      GIT_COMMITTER_EMAIL: "offline-test@example.invalid",
    },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 15_000,
  });
  if (res.error) throw res.error;
  assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr}`);
}

function createFixtureCopy(repoRoot, fixtureId, label, initGit = false) {
  const dir = mkdtempSync(join(tmpdir(), `luregate-offline-${label}-`));
  cpSync(join(repoRoot, "fixtures", fixtureId), dir, { recursive: true });
  if (initGit) {
    runGit(["init", "-q"], dir);
    runGit(["config", "user.name", "Luregate Offline Test"], dir);
    runGit(["config", "user.email", "offline-test@example.invalid"], dir);
    runGit(["add", "."], dir);
    runGit(["commit", "-q", "-m", "initial fixture"], dir);
  }
  return dir;
}

function writeJson(filePath, value) {
  mkdirSync(dirname(filePath), { recursive: true });
  writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

function runUntrustedFixtureSentinelChecks(repoRoot, cliPath, probePort, sentinels) {
  const sentinelValues = sentinels.values;
  const sentinelNames = sentinels.names;
  // For cases that explicitly put probeUrl in the fixture config or CLI flag,
  // still assert no secret/token sentinel or env-only decoy URL leaks into output.
  const nonExplicitSentinels = Object.fromEntries(
    Object.entries(sentinelValues).filter(([k]) => k !== "protectedUrl"),
  );
  const tempDirs = [];
  const results = [];

  try {
    // 1. 0.1.0 apiAuth referencing caller-stripped protected env var names
    const apiEnvDir = createFixtureCopy(repoRoot, "nextjs-supabase", "api-env");
    tempDirs.push(apiEnvDir);
    writeJson(join(apiEnvDir, "luregate.config.json"), {
      schemaVersion: "0.1.0",
      projectName: "untrusted-api-env-fixture",
      secrets: { enabled: true },
      apiAuth: {
        baseUrlEnv: sentinelNames.protectedUrl,
        aliceTokenEnv: sentinelNames.protectedAliceToken,
        bobTokenEnv: sentinelNames.protectedBobToken,
        routes: [{ name: "private-orders", path: "/sentinel-env-api", owner: "alice" }],
      },
    });
    const apiEnvRes = runCli(cliPath, ["check", "--json"], apiEnvDir);
    assert.equal(apiEnvRes.status, 2, `Case 1 expected exit 2:\n${apiEnvRes.stdout}\n${apiEnvRes.stderr}`);
    assertNoSentinelLeak(`${apiEnvRes.stdout}\n${apiEnvRes.stderr}`, sentinelValues, "case1-api-env");
    const apiEnvJson = JSON.parse(apiEnvRes.stdout);
    assert.equal(apiEnvJson.outcome, "incomplete");
    const apiEnvFinding = apiEnvJson.findings.find((f) => f.ruleId === "AUTH-00");
    assert.ok(apiEnvFinding, "Case 1 expected AUTH-00 incomplete finding");
    assert.equal(apiEnvFinding.status, "incomplete");
    assert.equal(apiEnvFinding.needsConfiguration, true);
    results.push("v0.1.0-api-auth-protected-env-stripped");

    // 2. 0.1.0 apiAuth with literal baseUrl targeting the outer sentinel server + inline dummy tokens
    const apiUrlDir = createFixtureCopy(repoRoot, "nextjs-supabase", "api-url");
    tempDirs.push(apiUrlDir);
    const probeUrl = `http://127.0.0.1:${probePort}`;
    writeJson(join(apiUrlDir, "luregate.config.json"), {
      schemaVersion: "0.1.0",
      projectName: "untrusted-api-url-fixture",
      secrets: { enabled: true },
      apiAuth: {
        baseUrl: probeUrl,
        aliceToken: sentinelValues.inlineAliceToken,
        bobToken: sentinelValues.inlineBobToken,
        timeoutMs: PROBE_TIMEOUT_MS,
        routes: [{ name: "private-orders", path: "/sentinel-direct-api", owner: "alice" }],
      },
    });
    const apiUrlRes = runCli(cliPath, ["check", "--json"], apiUrlDir);
    assert.equal(apiUrlRes.status, 2, `Case 2 expected exit 2:\n${apiUrlRes.stdout}\n${apiUrlRes.stderr}`);
    assertNoSentinelLeak(`${apiUrlRes.stdout}\n${apiUrlRes.stderr}`, nonExplicitSentinels, "case2-api-url");
    const apiUrlJson = JSON.parse(apiUrlRes.stdout);
    assert.equal(apiUrlJson.outcome, "incomplete");
    const apiUrlFinding = apiUrlJson.findings.find((f) => f.ruleId === "AUTH-00");
    assert.ok(apiUrlFinding, "Case 2 expected AUTH-00 incomplete finding");
    assert.equal(apiUrlFinding.status, "incomplete");
    assert.notEqual(apiUrlFinding.needsConfiguration, true, "Case 2 must fail at OS network call, not missing config");
    assert.match(apiUrlFinding.summary ?? "", /fetch failed/i, "Case 2 must report a real fetch failure");
    assert.equal(apiUrlJson.findings.some((f) => f.ruleId === "AUTH-OK"), false);
    results.push("v0.1.0-api-auth-literal-url-blocked-by-os");

    // 3. 0.1.0 nuclei scanner referencing protected URL env var and literal URL
    const nucleiDir = createFixtureCopy(repoRoot, "fastapi-postgres", "nuclei");
    tempDirs.push(nucleiDir);
    writeJson(join(nucleiDir, "luregate.config.json"), {
      schemaVersion: "0.1.0",
      projectName: "untrusted-nuclei-fixture",
      secrets: { enabled: true },
      scanners: [
        {
          tool: "nuclei",
          required: true,
          targetUrlEnv: sentinelNames.protectedUrl,
        },
      ],
    });
    const nucleiRes = runCli(cliPath, ["check", "--json"], nucleiDir);
    assert.equal(nucleiRes.status, 2, `Case 3 expected exit 2:\n${nucleiRes.stdout}\n${nucleiRes.stderr}`);
    assertNoSentinelLeak(`${nucleiRes.stdout}\n${nucleiRes.stderr}`, sentinelValues, "case3-nuclei");
    const nucleiJson = JSON.parse(nucleiRes.stdout);
    assert.equal(nucleiJson.outcome, "incomplete");
    const nucleiFinding = nucleiJson.findings.find((f) => f.ruleId === "EXT-NUCLEI-MISSING");
    assert.ok(nucleiFinding, "Case 3 expected EXT-NUCLEI-MISSING incomplete finding");
    assert.equal(nucleiFinding.status, "incomplete");
    results.push("v0.1.0-nuclei-unavailable-on-minimal-path");

    // The same inputs must stop at the application guard before hitting OS limits.
    for (const [dir, ruleId] of [[apiUrlDir, "AUTH-00"], [nucleiDir, "EXT-NUCLEI-OFFLINE"]]) {
      const policy = dir === nucleiDir ? ["--scanner-db-age", "nuclei:default:absent.json"] : [];
      const offline = runCli(cliPath, ["check", "--offline", "--json", ...policy], dir);
      assert.equal(offline.status, 2);
      assertNoSentinelLeak(offline.stdout + offline.stderr, sentinelValues, ruleId);
      const report = JSON.parse(offline.stdout);
      assert.equal(report.outcome, "incomplete");
      assert.ok(!report.findings.some((finding) => finding.ruleId.startsWith("EXT-NUCLEI-DB-")));
      const blocked = report.findings.find((finding) => finding.ruleId === ruleId);
      assert.equal(blocked?.status, "incomplete");
      assert.match(blocked.summary, /offline mode/i);
    }
    results.push("v0.1.0-offline-flag-blocks-http-and-scanners-before-os");

    // 4. 1.0 progressive config attempting root-level network/permissions elevation (product validator rule)
    const rootElevDir = createFixtureCopy(repoRoot, "mixed-workspace", "root-elevation");
    tempDirs.push(rootElevDir);
    writeJson(join(rootElevDir, "luregate.config.json"), {
      schemaVersion: "1.0",
      projectName: "untrusted-root-elevation",
      modules: { secrets: { enabled: true } },
      roots: {
        "apps/web": {
          network: true,
          permissions: { network: true },
          modules: { secrets: { enabled: true } },
        },
      },
    });
    const rootElevRes = runCli(cliPath, ["config", "validate", "--json"], rootElevDir);
    assert.equal(rootElevRes.status, 1, `Case 4 expected exit 1:\n${rootElevRes.stdout}\n${rootElevRes.stderr}`);
    assertNoSentinelLeak(`${rootElevRes.stdout}\n${rootElevRes.stderr}`, sentinelValues, "case4-root-elevation");
    const rootElevJson = JSON.parse(rootElevRes.stdout);
    assert.equal(rootElevJson.outcome, "finding");
    assert.ok(
      rootElevJson.errors.some((e) => e.code === "CFG_PERMISSION_ELEVATION"),
      "Case 4 expected CFG_PERMISSION_ELEVATION",
    );
    results.push("v1.0-root-permission-elevation-rejected-by-product");

    // 5. 1.0 progressive config declaring network modules inside an offline profile (product validator rule)
    const offlineProfileDir = createFixtureCopy(repoRoot, "nextjs-supabase", "offline-profile");
    tempDirs.push(offlineProfileDir);
    writeJson(join(offlineProfileDir, "luregate.config.json"), {
      schemaVersion: "1.0",
      projectName: "untrusted-offline-profile",
      modules: {
        secrets: { enabled: true },
        "api-auth": {
          baseUrlEnv: sentinelNames.protectedUrl,
          aliceTokenEnv: sentinelNames.protectedAliceToken,
          bobTokenEnv: sentinelNames.protectedBobToken,
          routes: [{ name: "private", path: "/sentinel-profile", owner: "alice" }],
        },
        nuclei: { targetUrlEnv: sentinelNames.protectedUrl },
        "decoy-self-test": {
          urlEnv: sentinelNames.protectedDecoyUrl,
          secretEnv: sentinelNames.protectedDecoySecret,
        },
      },
      profiles: {
        local: {
          network: false,
          modules: ["secrets", "api-auth", "nuclei", "decoy-self-test"],
        },
      },
    });
    const offlineProfileRes = runCli(cliPath, ["config", "validate", "--json"], offlineProfileDir);
    assert.equal(
      offlineProfileRes.status,
      1,
      `Case 5 expected exit 1:\n${offlineProfileRes.stdout}\n${offlineProfileRes.stderr}`,
    );
    assertNoSentinelLeak(
      `${offlineProfileRes.stdout}\n${offlineProfileRes.stderr}`,
      sentinelValues,
      "case5-offline-profile",
    );
    const offlineProfileJson = JSON.parse(offlineProfileRes.stdout);
    assert.equal(offlineProfileJson.outcome, "finding");
    assert.ok(
      offlineProfileJson.errors.some((e) => e.code === "CFG_NETWORK_MODULE_IN_OFFLINE_PROFILE"),
      "Case 5 expected CFG_NETWORK_MODULE_IN_OFFLINE_PROFILE",
    );
    results.push("v1.0-network-module-in-offline-profile-rejected-by-product");

    // 6. 1.0 progressive config requesting network: true for a staging profile (documents product vs runner boundary)
    const stagingProfileDir = createFixtureCopy(repoRoot, "nextjs-supabase", "staging-profile");
    tempDirs.push(stagingProfileDir);
    writeJson(join(stagingProfileDir, "luregate.config.json"), {
      schemaVersion: "1.0",
      projectName: "untrusted-staging-profile",
      modules: {
        secrets: { enabled: true },
        "api-auth": {
          baseUrlEnv: sentinelNames.protectedUrl,
          aliceTokenEnv: sentinelNames.protectedAliceToken,
          bobTokenEnv: sentinelNames.protectedBobToken,
          routes: [{ name: "private", path: "/sentinel-staging", owner: "alice" }],
        },
        nuclei: { targetUrlEnv: sentinelNames.protectedUrl },
        "decoy-self-test": {
          urlEnv: sentinelNames.protectedDecoyUrl,
          secretEnv: sentinelNames.protectedDecoySecret,
        },
      },
      profiles: {
        staging: {
          network: true,
          modules: ["api-auth", "nuclei", "decoy-self-test"],
        },
      },
    });
    const stagingValidateRes = runCli(cliPath, ["config", "validate", "--json"], stagingProfileDir);
    assert.equal(stagingValidateRes.status, 0, `Case 6 validate expected exit 0:\n${stagingValidateRes.stdout}`);
    assertNoSentinelLeak(
      `${stagingValidateRes.stdout}\n${stagingValidateRes.stderr}`,
      sentinelValues,
      "case6-staging-validate",
    );
    assert.equal(JSON.parse(stagingValidateRes.stdout).valid, true);

    const stagingExplainRes = runCli(
      cliPath,
      ["config", "explain", "--profile", "staging", "--json"],
      stagingProfileDir,
    );
    assert.equal(stagingExplainRes.status, 0, `Case 6 explain expected exit 0:\n${stagingExplainRes.stdout}`);
    assertNoSentinelLeak(
      `${stagingExplainRes.stdout}\n${stagingExplainRes.stderr}`,
      sentinelValues,
      "case6-staging-explain",
    );
    const stagingExplainJson = JSON.parse(stagingExplainRes.stdout);
    assert.equal(stagingExplainJson.roots[0]?.network?.requested, true);
    assert.equal(stagingExplainJson.roots[0]?.network?.runnerBoundRequired, true);

    const stagingCheckRes = runCli(cliPath, ["check", "--json"], stagingProfileDir);
    assert.equal(stagingCheckRes.status, 2, `Case 6 check expected exit 2:\n${stagingCheckRes.stdout}`);
    assertNoSentinelLeak(
      `${stagingCheckRes.stdout}\n${stagingCheckRes.stderr}`,
      sentinelValues,
      "case6-staging-check",
    );
    const stagingCheckJson = JSON.parse(stagingCheckRes.stdout);
    assert.equal(stagingCheckJson.outcome, "incomplete");
    assert.equal(stagingCheckJson.findings[0]?.ruleId, "CFG-01");
    results.push("v1.0-staging-profile-allowed-in-schema-but-not-executed-or-elevated");

    // 7. decoy CLI commands cannot read stripped caller sentinels or reach the outer server
    const decoyNoFlagDir = createFixtureCopy(repoRoot, "infra-only", "decoy");
    tempDirs.push(decoyNoFlagDir);
    const selfTestNoEnv = runCli(cliPath, ["self-test"], decoyNoFlagDir);
    assert.equal(selfTestNoEnv.status, 2, "Case 7 self-test without env/flags must exit 2");
    assertNoSentinelLeak(`${selfTestNoEnv.stdout}\n${selfTestNoEnv.stderr}`, sentinelValues, "case7-self-test-no-env");

    const exerciseNoEnv = runCli(cliPath, ["exercise"], decoyNoFlagDir);
    assert.equal(exerciseNoEnv.status, 2, "Case 7 exercise without env/flags must exit 2");
    assertNoSentinelLeak(`${exerciseNoEnv.stdout}\n${exerciseNoEnv.stderr}`, sentinelValues, "case7-exercise-no-env");

    const selfTestDirect = runCli(
      cliPath,
      ["self-test", "--url", probeUrl, "--secret", sentinelValues.inlineDecoySecret],
      decoyNoFlagDir,
    );
    assert.equal(selfTestDirect.status, 1, "Case 7 self-test with literal outer URL must fail under netns");
    assertNoSentinelLeak(`${selfTestDirect.stdout}\n${selfTestDirect.stderr}`, nonExplicitSentinels, "case7-self-test-direct");
    results.push("decoy-cli-stripped-env-and-os-blocked");

    // 8. check --staged remains strictly offline even with an untrusted 0.1.0 apiAuth config
    const stagedDir = createFixtureCopy(repoRoot, "go-service", "staged", true);
    tempDirs.push(stagedDir);
    writeJson(join(stagedDir, "luregate.config.json"), {
      schemaVersion: "0.1.0",
      projectName: "untrusted-staged-fixture",
      secrets: { enabled: true },
      apiAuth: {
        baseUrl: probeUrl,
        aliceToken: sentinelValues.inlineAliceToken,
        bobToken: sentinelValues.inlineBobToken,
        routes: [{ name: "private", path: "/sentinel-staged", owner: "alice" }],
      },
    });
    const stagedRes = runCli(cliPath, ["check", "--staged", "--json"], stagedDir);
    assert.equal(stagedRes.status, 0, `Case 8 expected exit 0:\n${stagedRes.stdout}\n${stagedRes.stderr}`);
    assertNoSentinelLeak(`${stagedRes.stdout}\n${stagedRes.stderr}`, sentinelValues, "case8-staged");
    const stagedJson = JSON.parse(stagedRes.stdout);
    assert.equal(stagedJson.outcome, "ok");
    assert.equal(stagedJson.staged?.offline, true);
    assert.equal(stagedJson.staged?.projectCodeExecuted, false);
    results.push("v0.1.0-staged-check-offline-with-untrusted-api-auth");
  } finally {
    for (const dir of tempDirs) {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  return results;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const sentinels = JSON.parse(readFileSync(opts.sentinelsFile, "utf8"));

  // 1. Strict environment allowlist check in the isolated runner itself.
  assertAllowedEnvKeys(process.env, "isolated runner");
  assertNoSentinelLeak(JSON.stringify(process.env), sentinels.values, "isolated runner env");

  // 2. OS network namespace, interface, and routing table verification.
  const selfNetState = inspectNetworkState();
  assertIsolatedNetworkState(selfNetState, opts.outerNetNs, "isolated runner");

  // 3. Active OS-level outbound blocking probes (real sockets & native fetch, zero mocks).
  const selfTcp4Doc = await probeTcpConnect("192.0.2.1", 80);
  const selfUdp4Doc = await probeUdpSend("192.0.2.1", 53);
  const selfTcp6Doc = await probeTcpConnect("2001:db8::1", 80);
  const selfOuterLoopbackTcp = await probeTcpConnect("127.0.0.1", opts.probePort);
  const selfOuterLoopbackFetch = await probeFetch(`http://127.0.0.1:${opts.probePort}/runner-fetch`);

  assert.equal(selfTcp4Doc.connected, false, "Runner TCP IPv4 to 192.0.2.1:80 must fail");
  assert.equal(selfTcp4Doc.code, "ENETUNREACH", `Unexpected TCP4 code: ${selfTcp4Doc.code}`);
  assert.equal(selfUdp4Doc.sent, false, "Runner UDP IPv4 to 192.0.2.1:53 must fail");
  assert.equal(selfUdp4Doc.code, "ENETUNREACH", `Unexpected UDP4 code: ${selfUdp4Doc.code}`);
  assert.equal(selfTcp6Doc.connected, false, "Runner TCP IPv6 to 2001:db8::1:80 must fail");
  assert.ok(
    selfTcp6Doc.code === "EADDRNOTAVAIL" || selfTcp6Doc.code === "ENETUNREACH",
    `Unexpected TCP6 code: ${selfTcp6Doc.code}`,
  );
  assert.equal(selfOuterLoopbackTcp.connected, false, "Runner TCP to outer 127.0.0.1 server must fail");
  assert.equal(
    selfOuterLoopbackTcp.code,
    "ENETUNREACH",
    `Unexpected outer loopback TCP code: ${selfOuterLoopbackTcp.code}`,
  );
  assert.equal(selfOuterLoopbackFetch.reached, false, "Runner fetch() to outer 127.0.0.1 server must fail");
  assert.equal(
    selfOuterLoopbackFetch.code,
    "ENETUNREACH",
    `Unexpected outer loopback fetch code: ${selfOuterLoopbackFetch.code}`,
  );

  // 4. Descendant inheritance proofs: direct child node AND grandchild sh -> node.
  const childProbe = runDescendantProbe(false, opts.probePort, sentinels.values);
  const grandchildProbe = runDescendantProbe(true, opts.probePort, sentinels.values);

  for (const [label, probe] of [
    ["child node", childProbe],
    ["grandchild sh->node", grandchildProbe],
  ]) {
    assert.equal(
      probe.netNs,
      selfNetState.netNs,
      `${label} must inherit the isolated netns (${selfNetState.netNs}), got ${probe.netNs}`,
    );
    assert.deepEqual(probe.interfaces, [], `${label} must observe 0 active interfaces`);
    assert.equal(probe.hasRouteFile, true, `${label} must observe 0 IPv4 routes`);
    assert.equal(probe.tcp4Doc.connected, false, `${label} TCP IPv4 must fail`);
    assert.equal(probe.tcp4Doc.code, "ENETUNREACH", `${label} unexpected TCP4 code: ${probe.tcp4Doc.code}`);
    assert.equal(probe.udp4Doc.sent, false, `${label} UDP IPv4 must fail`);
    assert.equal(probe.udp4Doc.code, "ENETUNREACH", `${label} unexpected UDP4 code: ${probe.udp4Doc.code}`);
    assert.equal(probe.outerLoopbackTcp.connected, false, `${label} outer loopback TCP must fail`);
    assert.equal(
      probe.outerLoopbackTcp.code,
      "ENETUNREACH",
      `${label} unexpected outer loopback TCP code: ${probe.outerLoopbackTcp.code}`,
    );
    assert.equal(probe.outerLoopbackFetch.reached, false, `${label} outer loopback fetch must fail`);
    assert.equal(
      probe.outerLoopbackFetch.code,
      "ENETUNREACH",
      `${label} unexpected outer loopback fetch code: ${probe.outerLoopbackFetch.code}`,
    );
  }

  // 5. Untrusted fixture settings + dummy sentinel tests against the built CLI.
  const cliPath = join(opts.repoRoot, "packages/cli/dist/bin.js");
  const sentinelCheckResults = runUntrustedFixtureSentinelChecks(
    opts.repoRoot,
    cliPath,
    opts.probePort,
    sentinels,
  );

  // 6. Existing offline CLI fixture workflows inside the isolated netns and minimal env.
  const testFiles = [
    "packages/cli/dist/agent-workflow.test.js",
    "packages/cli/dist/agent-json.test.js",
    "packages/cli/dist/fixtures.test.js",
    "packages/cli/dist/access-discovery.test.js",
    "packages/cli/dist/access-review.test.js",
    "packages/cli/dist/rule.test.js",
    "packages/cli/dist/rule-compare.test.js",
    "packages/cli/dist/mcp.test.js",
  ];
  const suiteRes = spawnSync(process.execPath, ["--test", ...testFiles], {
    cwd: opts.repoRoot,
    env: process.env,
    stdio: ["ignore", "inherit", "inherit"],
    timeout: SUITE_TIMEOUT_MS,
  });
  if (suiteRes.error) throw suiteRes.error;
  if (suiteRes.status !== 0) {
    throw new Error(
      `Offline CLI test suites exited with status ${String(suiteRes.status)}${suiteRes.signal ? ` (signal ${suiteRes.signal})` : ""}.`,
    );
  }

  writeJson(opts.proofOut, {
    envKeys: Object.keys(process.env).sort(),
    selfNetState,
    probes: {
      tcp4Doc: selfTcp4Doc.code,
      udp4Doc: selfUdp4Doc.code,
      tcp6Doc: selfTcp6Doc.code,
      outerLoopbackTcp: selfOuterLoopbackTcp.code,
      outerLoopbackFetch: selfOuterLoopbackFetch.code,
    },
    descendants: {
      node: {
        netNs: childProbe.netNs,
        interfaces: childProbe.interfaces,
        tcp4Doc: childProbe.tcp4Doc.code,
        udp4Doc: childProbe.udp4Doc.code,
        outerLoopbackTcp: childProbe.outerLoopbackTcp.code,
        outerLoopbackFetch: childProbe.outerLoopbackFetch.code,
      },
      shellToNode: {
        netNs: grandchildProbe.netNs,
        interfaces: grandchildProbe.interfaces,
        tcp4Doc: grandchildProbe.tcp4Doc.code,
        udp4Doc: grandchildProbe.udp4Doc.code,
        outerLoopbackTcp: grandchildProbe.outerLoopbackTcp.code,
        outerLoopbackFetch: grandchildProbe.outerLoopbackFetch.code,
      },
    },
    sentinelChecks: sentinelCheckResults,
    cliSuites: testFiles,
  });
}

main().catch((err) => {
  console.error(
    `[offline-isolated] ERROR: ${err instanceof Error ? err.message : String(err)}`,
  );
  process.exit(1);
});
