#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { randomBytes } from "node:crypto";
import {
  accessSync,
  constants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SCRIPT_DIR, "..");
const INNER_SCRIPT_PATH = join(SCRIPT_DIR, "offline-cli-isolated-inner.mjs");

const REQUIRED_BUILD_ARTIFACTS = Object.freeze([
  "packages/cli/dist/bin.js",
  "packages/cli/dist/agent-workflow.test.js",
  "packages/cli/dist/agent-json.test.js",
  "packages/cli/dist/fixtures.test.js",
  "packages/cli/dist/access-discovery.test.js",
  "packages/cli/dist/access-review.test.js",
  "packages/cli/dist/rule.test.js",
  "packages/cli/dist/rule-compare.test.js",
  "packages/cli/dist/mcp.test.js",
]);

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

function fail(message) {
  throw new Error(message);
}

function findExecutableOnPath(name, pathValue) {
  const dirs = (pathValue ?? "").split(":").filter(Boolean);
  for (const dir of dirs) {
    const candidate = join(dir, name);
    try {
      if (statSync(candidate).isFile()) {
        accessSync(candidate, constants.X_OK);
        return candidate;
      }
    } catch {
      // Keep searching PATH entries.
    }
  }
  return null;
}

function buildIsolatedEnv({ binDir, homeDir, tmpDir }) {
  // Construct an explicit allowlist; never inherit ambient caller environment variables.
  return {
    PATH: binDir,
    HOME: homeDir,
    TMPDIR: tmpDir,
    NO_COLOR: "1",
    LANG: "C.UTF-8",
    LC_ALL: "C.UTF-8",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
  };
}

function createSyntheticSentinels(probePort) {
  const nonce = randomBytes(12).toString("hex");
  const probeUrl = `http://127.0.0.1:${probePort}`;
  return {
    names: {
      protectedUrl: "LUREGATE_SENTINEL_PROTECTED_URL",
      protectedAliceToken: "LUREGATE_SENTINEL_ALICE_TOKEN",
      protectedBobToken: "LUREGATE_SENTINEL_BOB_TOKEN",
      protectedDecoyUrl: "LUREGATE_DECOY_URL",
      protectedDecoySecret: "LUREGATE_TEST_SECRET",
    },
    values: {
      protectedUrl: probeUrl,
      protectedAliceToken: `offline-sentinel-alice-${nonce}`,
      protectedBobToken: `offline-sentinel-bob-${nonce}`,
      protectedDecoyUrl: `${probeUrl}/decoy-sentinel`,
      protectedDecoySecret: `offline-sentinel-decoy-${nonce}`,
      inlineAliceToken: `offline-inline-alice-${nonce}`,
      inlineBobToken: `offline-inline-bob-${nonce}`,
      inlineDecoySecret: `offline-inline-decoy-${nonce}`,
    },
  };
}

function verifyCallerSentinelStripping(isolatedEnv, sentinels) {
  const simulatedCallerEnv = {
    LUREGATE_STAGING_URL: sentinels.values.protectedUrl,
    LUREGATE_ALICE_TOKEN: sentinels.values.protectedAliceToken,
    LUREGATE_BOB_TOKEN: sentinels.values.protectedBobToken,
    LUREGATE_DECOY_URL: sentinels.values.protectedDecoyUrl,
    LUREGATE_TEST_SECRET: sentinels.values.protectedDecoySecret,
    [sentinels.names.protectedUrl]: sentinels.values.protectedUrl,
    [sentinels.names.protectedAliceToken]: sentinels.values.protectedAliceToken,
    [sentinels.names.protectedBobToken]: sentinels.values.protectedBobToken,
    PROTECTED_DEPLOY_TOKEN: `offline-sentinel-deploy-${randomBytes(8).toString("hex")}`,
  };

  const keys = Object.keys(isolatedEnv).sort();
  assert.deepEqual(
    keys,
    [...ALLOWED_ENV_KEYS],
    `Isolated environment keys mismatch: ${keys.join(", ")}`,
  );
  const serialized = JSON.stringify(isolatedEnv);
  for (const [k, v] of Object.entries(simulatedCallerEnv)) {
    assert.equal(Object.hasOwn(isolatedEnv, k), false, `Sentinel key "${k}" leaked into isolated env`);
    assert.equal(serialized.includes(v), false, `Sentinel value for "${k}" leaked into isolated env`);
  }
}

function startOuterSentinelServer() {
  const stats = {
    tcpConnections: 0,
    httpRequests: 0,
    requests: [],
  };

  const server = createServer((req, res) => {
    stats.httpRequests += 1;
    stats.requests.push(`${req.method ?? "UNKNOWN"} ${req.url ?? "/"}`);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, sentinel: "outer-host-reachable" }));
  });

  server.on("connection", () => {
    stats.tcpConnections += 1;
  });

  return new Promise((resolvePromise, rejectPromise) => {
    server.once("error", rejectPromise);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        server.close();
        rejectPromise(new Error("Failed to bind outer loopback sentinel server on 127.0.0.1:0."));
        return;
      }
      resolvePromise({
        port: address.port,
        stats,
        close: () =>
          new Promise((done) => {
            server.close(() => done());
            server.closeAllConnections();
          }),
      });
    });
  });
}

async function main() {
  if (process.platform !== "linux") {
    fail(
      `OS-level offline isolation requires Linux user/network namespaces (current platform: ${process.platform}).`,
    );
  }

  for (const relPath of REQUIRED_BUILD_ARTIFACTS) {
    if (!existsSync(join(REPO_ROOT, relPath))) {
      fail(
        `Missing build artifact "${relPath}". Prepare build and dependencies before isolation (run "npm run build" or "npm run test:offline-isolated").`,
      );
    }
  }

  const callerPath = process.env.PATH ?? "";
  const unshareBin = findExecutableOnPath("unshare", callerPath);
  if (!unshareBin) {
    fail(
      'Required binary "unshare" was not found on PATH. Install util-linux and ensure "unshare" is on PATH.',
    );
  }

  const gitBin = findExecutableOnPath("git", callerPath);
  if (!gitBin) {
    fail('Required binary "git" was not found on PATH.');
  }

  const shBin = findExecutableOnPath("sh", callerPath);
  if (!shBin) {
    fail('Required binary "sh" was not found on PATH.');
  }

  if (!existsSync("/proc/self/ns/net")) {
    fail("Linux network namespace descriptor /proc/self/ns/net is unavailable on this host.");
  }

  const outerNetNs = readlinkSync("/proc/self/ns/net");

  const sandboxDir = mkdtempSync(join(tmpdir(), "luregate-offline-iso-"));
  const binDir = join(sandboxDir, "bin");
  const homeDir = join(sandboxDir, "home");
  const tmpDir = join(sandboxDir, "tmp");
  const stateDir = join(sandboxDir, "state");
  let sentinelServer;

  try {
    mkdirSync(binDir, { recursive: true });
    mkdirSync(homeDir, { recursive: true });
    mkdirSync(tmpDir, { recursive: true });
    mkdirSync(stateDir, { recursive: true });

    // Minimal PATH containing only node, git, and sh (no external scanners or network utilities).
    symlinkSync(process.execPath, join(binDir, "node"));
    symlinkSync(gitBin, join(binDir, "git"));
    symlinkSync(shBin, join(binDir, "sh"));

    const isolatedEnv = buildIsolatedEnv({ binDir, homeDir, tmpDir });

    // Verify unprivileged user+network namespace creation is actually permitted before running tests.
    const probeNs = spawnSync(
      unshareBin,
      ["--user", "--map-root-user", "--net", "--", join(binDir, "sh"), "-c", "exit 0"],
      {
        env: isolatedEnv,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 10_000,
      },
    );
    if (probeNs.error || probeNs.status !== 0) {
      const detail = probeNs.error
        ? probeNs.error.message
        : (probeNs.stderr || probeNs.stdout || `exit ${String(probeNs.status)}`).trim();
      fail(
        `Cannot create an unprivileged Linux user+network namespace with "${unshareBin} --user --map-root-user --net": ${detail}`,
      );
    }

    // Bind a strictly local loopback listener in the OUTER network namespace so the isolated
    // child and its descendants can deterministically prove OS blocking without any external traffic.
    sentinelServer = await startOuterSentinelServer();
    const sentinels = createSyntheticSentinels(sentinelServer.port);
    verifyCallerSentinelStripping(isolatedEnv, sentinels);

    const sentinelsPath = join(stateDir, "sentinels.json");
    const proofPath = join(stateDir, "proof.json");
    writeFileSync(sentinelsPath, `${JSON.stringify(sentinels, null, 2)}\n`, "utf8");

    // Let the outer listener service connections while the isolated tests run.
    const child = spawn(
      unshareBin,
      [
        "--user",
        "--map-root-user",
        "--net",
        "--",
        process.execPath,
        INNER_SCRIPT_PATH,
        "--repo-root",
        REPO_ROOT,
        "--probe-port",
        String(sentinelServer.port),
        "--outer-net-ns",
        outerNetNs,
        "--proof-out",
        proofPath,
        "--sentinels-file",
        sentinelsPath,
      ],
      {
        cwd: REPO_ROOT,
        env: isolatedEnv,
        stdio: ["ignore", "inherit", "inherit"],
        timeout: 240_000,
      },
    );

    const [status, signal] = await once(child, "close");
    if (status !== 0) {
      fail(`Isolated offline run failed with exit code ${status}${signal ? ` (signal ${signal})` : ""}.`);
    }

    if (sentinelServer.stats.tcpConnections !== 0 || sentinelServer.stats.httpRequests !== 0) {
      fail(
        `Outer loopback sentinel server unexpectedly observed traffic (tcpConnections=${sentinelServer.stats.tcpConnections}, httpRequests=${sentinelServer.stats.httpRequests}, requests=${JSON.stringify(sentinelServer.stats.requests)}).`,
      );
    }

    if (!existsSync(proofPath)) {
      fail("Isolated runner exited 0 without producing its confinement proof artifact.");
    }

    const proof = JSON.parse(readFileSync(proofPath, "utf8"));
    assert.notEqual(proof.selfNetState?.netNs, outerNetNs, "Runner netns matched outer netns");
    assert.equal(proof.descendants?.node?.netNs, proof.selfNetState?.netNs);
    assert.equal(proof.descendants?.shellToNode?.netNs, proof.selfNetState?.netNs);
    assert.deepEqual(proof.envKeys, [...ALLOWED_ENV_KEYS]);

    console.log("");
    console.log("[offline-isolated] OS isolation proof:");
    console.log(`  outer netns   : ${outerNetNs}`);
    console.log(`  child netns   : ${proof.selfNetState.netNs} (isolated=true)`);
    console.log(
      `  descendants   : node=${proof.descendants.node.netNs}, sh->node=${proof.descendants.shellToNode.netNs} (inherited=true)`,
    );
    console.log(`  interfaces    : ${proof.selfNetState.interfaces.length} (lo down)`);
    console.log(
      `  routes        : ipv4=${proof.selfNetState.ipv4RouteCount}, ipv6_non_reject=${proof.selfNetState.ipv6NonRejectRouteCount}`,
    );
    console.log(
      `  runner probes : tcp4(192.0.2.1:80)=${proof.probes.tcp4Doc}, udp4(192.0.2.1:53)=${proof.probes.udp4Doc}, tcp6(2001:db8::1:80)=${proof.probes.tcp6Doc}, outer_loopback_tcp=${proof.probes.outerLoopbackTcp}, outer_loopback_fetch=${proof.probes.outerLoopbackFetch}`,
    );
    console.log(
      `  child probes  : node_outer_tcp=${proof.descendants.node.outerLoopbackTcp}, node_outer_fetch=${proof.descendants.node.outerLoopbackFetch}, sh_node_outer_tcp=${proof.descendants.shellToNode.outerLoopbackTcp}, sh_node_outer_fetch=${proof.descendants.shellToNode.outerLoopbackFetch}`,
    );
    console.log(
      `  outer server  : tcp_connections=${sentinelServer.stats.tcpConnections}, http_requests=${sentinelServer.stats.httpRequests}`,
    );
    console.log(`  env allowlist : ${proof.envKeys.join(", ")}`);
    console.log(`[offline-isolated] Sentinel checks (${proof.sentinelChecks.length}): PASS`);
    for (const check of proof.sentinelChecks) {
      console.log(`  - ${check}`);
    }
    console.log(`[offline-isolated] CLI suites (${proof.cliSuites.join(", ")}): PASS`);
  } finally {
    if (sentinelServer) {
      await sentinelServer.close();
    }
    rmSync(sandboxDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(`[offline-isolated] FAILED: ${err instanceof Error ? err.message : String(err)}`);
  console.error("[offline-isolated] No fallback was attempted.");
  process.exitCode = 1;
});
