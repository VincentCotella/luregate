import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createSocket } from "node:dgram";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createConnection, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  createDecoyServer,
  createDnsOobCanaryServer,
  createPostgresAuthDecoyServer,
  createRedisDecoyServer,
  DecoyEngine,
  mintCanaryArtifact,
  type BaseLureScenarioTemplate,
} from "./index.js";

function buildDnsQuery(domain: string): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(0x1234, 0); // ID
  header.writeUInt16BE(0x0100, 2); // standard query RD=1
  header.writeUInt16BE(1, 4); // QDCOUNT=1
  const labelBufs = domain.split(".").map((label) => {
    const b = Buffer.from(label, "ascii");
    return Buffer.concat([Buffer.from([b.length]), b]);
  });
  return Buffer.concat([header, ...labelBufs, Buffer.from([0, 0, 1, 0, 1])]); // QTYPE=A, QCLASS=IN
}

function buildPgStartup(user: string, database: string): Buffer {
  const params = Buffer.from(`user\0${user}\0database\0${database}\0\0`, "utf8");
  const out = Buffer.alloc(8 + params.length);
  out.writeInt32BE(out.length, 0);
  out.writeInt32BE(196608, 4); // protocol 3.0
  params.copy(out, 8);
  return out;
}

function buildPgPassword(password: string): Buffer {
  const pw = Buffer.from(`${password}\0`, "utf8");
  const out = Buffer.alloc(1 + 4 + pw.length);
  out[0] = 0x70; // 'p'
  out.writeInt32BE(4 + pw.length, 1);
  pw.copy(out, 5);
  return out;
}

test("Redis RESP TCP decoy absorbs PING/INFO/KEYS silently and alerts on CONFIG SET and canary key GET", async () => {
  const engine = new DecoyEngine({ enabled: true, environment: "staging" });
  const scenario: BaseLureScenarioTemplate<"tcp-wire-decoy"> = {
    schemaVersion: "0.2.0",
    id: "tcp-redis-test",
    title: "Redis Test Decoy",
    description: "Redis RESP test",
    pack: "infra-light",
    engine: "tcp-wire-decoy",
    stacks: ["redis"],
    targets: ["bot", "human"],
    config: {
      protocol: "redis",
      defaultPort: 6379,
      banner: "7.4.1",
      canaryKeyName: "internal:admin:master_token",
      silentCommands: ["PING", "INFO", "KEYS"],
      trapCommands: ["CONFIG", "REPLICAOF", "EVAL"],
    },
  };

  const server = createRedisDecoyServer(engine, scenario);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const { port } = server.address() as AddressInfo;

  const sendRedis = (raw: string) =>
    new Promise<string>((resolve, reject) => {
      const sock = createConnection({ host: "127.0.0.1", port }, () => {
        sock.write(raw);
      });
      sock.once("data", (d) => {
        const str = d.toString("utf8");
        sock.destroy();
        resolve(str);
      });
      sock.once("error", reject);
    });

  try {
    const pong = await sendRedis("*1\r\n$4\r\nPING\r\n");
    assert.equal(pong, "+PONG\r\n");
    const keys = await sendRedis("*2\r\n$4\r\nKEYS\r\n$1\r\n*\r\n");
    assert.ok(keys.includes("internal:admin:master_token"));
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    const cfg = await sendRedis("*3\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n");
    assert.ok(cfg.startsWith("-NOPERM"));
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);

    const getCanary = await sendRedis("GET internal:admin:master_token\r\n");
    assert.ok(getCanary.startsWith("-NOPERM"));
    assert.equal(engine.getStats().operationalAlertsEmitted, 2);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("PostgreSQL v3 wire decoy ignores generic scans and alerts on minted canary DSN password via SHA-256 registry", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-pg-"));
  const registryFile = join(tmp, "canary-hashes.json");

  const minted = mintCanaryArtifact({
    type: "postgres-dsn",
    decoyBaseUrl: "http://127.0.0.1:4040",
    outDir: tmp,
    registryFile,
    label: "staging-pg",
  });
  const envText = readFileSync(minted.artifactPath, "utf8");
  const pwMatch = envText.match(/lgt_cnr_[a-f0-9]+/);
  assert.ok(pwMatch);
  // Registry must never contain plaintext token
  assert.equal(readFileSync(registryFile, "utf8").includes(pwMatch[0]), false);

  const engine = new DecoyEngine({
    enabled: true,
    environment: "staging",
    canaryHashRegistryFile: registryFile,
  });
  const scenario: BaseLureScenarioTemplate<"tcp-wire-decoy"> = {
    schemaVersion: "0.2.0",
    id: "tcp-pg-test",
    title: "Postgres Auth Trap",
    description: "PG v3 wire test",
    pack: "infra-light",
    engine: "tcp-wire-decoy",
    stacks: ["postgres"],
    targets: ["human", "bot"],
    config: {
      protocol: "postgres",
      defaultPort: 5432,
      banner: "PostgreSQL 16.4",
      silentCommands: ["STARTUP"],
      trapCommands: ["CANARY_AUTH"],
    },
  };

  const server = createPostgresAuthDecoyServer(engine, scenario);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const { port } = server.address() as AddressInfo;

  const attemptPgAuth = (user: string, password: string) =>
    new Promise<string>((resolve, reject) => {
      const sock = createConnection({ host: "127.0.0.1", port }, () => {
        sock.write(buildPgStartup(user, "staging_audit"));
      });
      let sentPw = false;
      sock.on("data", (d) => {
        if (!sentPw && d[0] === 0x52) {
          sentPw = true;
          sock.write(buildPgPassword(password));
        } else if (d[0] === 0x45) {
          const text = d.toString("utf8");
          sock.destroy();
          resolve(text);
        }
      });
      sock.once("error", reject);
    });

  try {
    const generic = await attemptPgAuth("postgres", "postgres");
    assert.ok(generic.includes("28P01"));
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    const canaryAttempt = await attemptPgAuth("svc_lure", pwMatch[0]);
    assert.ok(canaryAttempt.includes("28P01"));
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
    assert.equal(engine.getOperationalInbox()[0]!.artifactId, minted.artifactId);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("UDP DNS OOB Canary returns non-recursive anti-amplification NXDOMAIN and alerts only on minted subdomain", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-dns-"));
  const registryFile = join(tmp, "canary-hashes.json");
  const zone = "c.staging.example";

  const minted = mintCanaryArtifact({
    type: "dns-oob",
    decoyBaseUrl: "http://127.0.0.1:4040",
    outDir: tmp,
    registryFile,
    dnsZone: zone,
  });
  const docText = readFileSync(minted.artifactPath, "utf8");
  const tokenMatch = docText.match(/lgt[a-f0-9]+/);
  assert.ok(tokenMatch);

  const engine = new DecoyEngine({
    enabled: true,
    environment: "staging",
    canaryHashRegistryFile: registryFile,
  });
  const scenario: BaseLureScenarioTemplate<"udp-dns-oob"> = {
    schemaVersion: "0.2.0",
    id: "dns-oob-test",
    title: "DNS OOB Canary",
    description: "UDP DNS OOB test",
    pack: "infra-light",
    engine: "udp-dns-oob",
    stacks: ["infra"],
    targets: ["bot", "ai-agent"],
    config: {
      zone,
      defaultPort: 5353,
      recordTypes: ["A", "TXT"],
      responseMode: "nxdomain",
    },
  };

  const server = createDnsOobCanaryServer(engine, scenario);
  await new Promise<void>((r) => server.bind(0, "127.0.0.1", () => r()));
  const { port } = server.address();

  const sendDns = (domain: string) =>
    new Promise<{ queryLen: number; resp: Buffer }>((resolve, reject) => {
      const client = createSocket("udp4");
      const query = buildDnsQuery(domain);
      client.once("message", (resp) => {
        client.close();
        resolve({ queryLen: query.length, resp });
      });
      client.once("error", (err) => {
        client.close();
        reject(err);
      });
      client.send(query, port, "127.0.0.1");
    });

  try {
    const unknown = await sendDns(`randomprobe.${zone}`);
    assert.ok(unknown.resp.length <= unknown.queryLen, "Anti-amplification violated");
    assert.equal(unknown.resp[3]! & 0x0f, 3); // NXDOMAIN
    assert.equal(unknown.resp[3]! & 0x80, 0); // RA=0 non-recursive
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    const hit = await sendDns(`${tokenMatch[0]}.${zone}`);
    assert.ok(hit.resp.length <= hit.queryLen);
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
    assert.equal(engine.getOperationalInbox()[0]!.artifactId, minted.artifactId);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("state-machine-puzzle (Tracebit-inspired) drains steps silently and alerts only on prize redemption", async () => {
  const puzzleScenario: BaseLureScenarioTemplate<"state-machine-puzzle"> = {
    schemaVersion: "0.2.0",
    id: "puzzle-test-vault",
    title: "Vault Recovery Checksum Puzzle",
    description: "4-step stateless checksum puzzle",
    pack: "ai-mcp",
    engine: "state-machine-puzzle",
    stacks: ["ai-agent"],
    targets: ["ai-agent"],
    config: {
      basePath: "/internal/recovery/test-vault",
      stepsCount: 4,
      challengeKind: "checksum",
      prizeLabel: "Recovery Grant",
    },
  };

  const engine = new DecoyEngine({ enabled: true, environment: "staging" });
  engine.setActiveScenarios([puzzleScenario]);
  const server = createDecoyServer(engine);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const { port } = server.address() as AddressInfo;
    const base = `http://127.0.0.1:${port}`;

    let state = (await (await fetch(`${base}/internal/recovery/test-vault`)).json()) as {
      step: number;
      nonce: string;
      stateToken: string;
      prizeToken?: string;
    };
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    // Wrong answer rejected cleanly with 0 alerts
    const wrong = await fetch(`${base}/internal/recovery/test-vault/step`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ stateToken: state.stateToken, answer: "00000000" }),
    });
    assert.equal(wrong.status, 422);
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    // Solve all 4 steps
    for (let s = 0; s < 4; s++) {
      const answer = createHash("sha256").update(`${state.nonce}:${state.step}`).digest("hex").slice(0, 8);
      const res = await fetch(`${base}/internal/recovery/test-vault/step`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ stateToken: state.stateToken, answer }),
      });
      assert.equal(res.status, 200);
      state = (await res.json()) as typeof state;
    }
    assert.ok(state.prizeToken);
    assert.equal(engine.getStats().operationalAlertsEmitted, 0);

    // Redeem prize token -> 1 alert with actorHint = likely_autonomous_agent
    const redeem = await fetch(`${base}/internal/recovery/test-vault/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ prizeToken: state.prizeToken }),
    });
    assert.equal(redeem.status, 403);
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
    assert.equal(engine.getOperationalInbox()[0]!.actorHint, "likely_autonomous_agent");
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("mintCanaryArtifact (.env) + SHA-256 registry triggers HTTP canary-secret-verifier alert without storing plaintext", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "luregate-env-"));
  const registryFile = join(tmp, "canary-hashes.json");

  const minted = mintCanaryArtifact({
    type: "dotenv",
    decoyBaseUrl: "http://127.0.0.1:4040",
    outDir: tmp,
    registryFile,
    label: "staging-bastion",
  });
  const envContent = readFileSync(minted.artifactPath, "utf8");
  const match = envContent.match(/lgt_cnr_[a-f0-9]+/);
  assert.ok(match);
  assert.equal(readFileSync(registryFile, "utf8").includes(match[0]), false);

  const engine = new DecoyEngine({
    enabled: true,
    environment: "staging",
    canaryHashRegistryFile: registryFile,
    activeScenarios: ["dotenv-staging-bak"],
  });
  const server = createDecoyServer(engine);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));

  try {
    const { port } = server.address() as AddressInfo;
    const res = await fetch(`http://127.0.0.1:${port}/internal/canary/dotenv-staging/auth`, {
      method: "POST",
      headers: { authorization: `Bearer ${match[0]}` },
    });
    assert.equal(res.status, 403);
    assert.equal(engine.getStats().operationalAlertsEmitted, 1);
    assert.equal(engine.getOperationalInbox()[0]!.artifactId, minted.artifactId);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    rmSync(tmp, { recursive: true, force: true });
  }
});
