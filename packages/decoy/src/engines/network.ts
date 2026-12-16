import { createSocket, type Socket as UdpSocket } from "node:dgram";
import { createServer as createTcpServer, type Server as TcpServer } from "node:net";
import type { BaseLureScenarioTemplate } from "../catalog/schema.js";
import type { DecoyEngine } from "../engine.js";

/**
 * Lightweight 0-dep Redis RESP wire decoy (`node:net`).
 * - T0 silent: PING, INFO, AUTH, DBSIZE, KEYS *
 * - T2 alert: CONFIG SET, REPLICAOF/SLAVEOF, EVAL, MODULE, SAVE/BGSAVE, or GET <canaryKeyName>
 */
export function createRedisDecoyServer(
  engine: DecoyEngine,
  scenario: BaseLureScenarioTemplate<"tcp-wire-decoy">,
): TcpServer {
  const canaryKey = scenario.config.canaryKeyName ?? "internal:admin:master_token";
  const trapSet = new Set(scenario.config.trapCommands.map((c) => c.toUpperCase()));

  return createTcpServer((socket) => {
    if (!engine.isEnabled()) {
      socket.end("-ERR Service temporarily disabled.\r\n");
      return;
    }

    socket.setTimeout(15_000, () => socket.destroy());
    const remoteKey = socket.remoteAddress ?? "unknown";
    let buffer = "";

    const handleCommand = async (parts: string[]) => {
      if (parts.length === 0) return;
      const cmd = parts[0]!.toUpperCase();
      const arg1 = parts[1] ?? "";

      if (cmd === "PING") {
        engine.recordScenarioProbe(scenario.id);
        socket.write("+PONG\r\n");
        return;
      }
      if (cmd === "AUTH") {
        engine.recordScenarioProbe(scenario.id);
        socket.write("+OK\r\n");
        return;
      }
      if (cmd === "INFO") {
        engine.recordScenarioProbe(scenario.id);
        const info = `# Server\r\nredis_version:${scenario.config.banner}\r\nrole:master\r\n`;
        socket.write(`$${Buffer.byteLength(info)}\r\n${info}\r\n`);
        return;
      }
      if (cmd === "DBSIZE") {
        engine.recordScenarioProbe(scenario.id);
        socket.write(":3\r\n");
        return;
      }
      if (cmd === "KEYS") {
        engine.recordScenarioProbe(scenario.id);
        const keys = ["session:demo:1", "cache:health", canaryKey];
        socket.write(`*${keys.length}\r\n` + keys.map((k) => `$${k.length}\r\n${k}\r\n`).join(""));
        return;
      }
      if (cmd === "QUIT") {
        socket.end("+OK\r\n");
        return;
      }

      const isCanaryGet = cmd === "GET" && arg1 === canaryKey;
      const isTrapCmd = trapSet.has(cmd);

      if (isCanaryGet || isTrapCmd) {
        await engine.emitScenarioAlert({
          scenario: scenario.id,
          pack: scenario.pack,
          engine: scenario.engine,
          dedupKey: `${remoteKey}:${cmd}:${isCanaryGet ? canaryKey : "cmd"}`,
          intentSignal: isCanaryGet ? `redis_canary_key_read:${canaryKey}` : `redis_exploit_cmd:${cmd}`,
          stage: "tcp_exploit_attempted",
        });
        socket.write("-NOPERM this user has no permissions to run this command\r\n");
        return;
      }

      engine.recordScenarioProbe(scenario.id);
      socket.write("$-1\r\n");
    };

    socket.on("data", (chunk) => {
      if (!engine.isEnabled()) {
        socket.end("-ERR Service temporarily disabled.\r\n");
        return;
      }
      buffer += chunk.toString("utf8");
      if (buffer.length > 4096) {
        socket.destroy();
        return;
      }

      // Parse RESP array or inline command lines
      while (buffer.includes("\r\n")) {
        if (buffer.startsWith("*")) {
          const lines = buffer.split("\r\n");
          const count = Number(lines[0]!.slice(1));
          if (!Number.isInteger(count) || count < 1 || count > 16) {
            socket.destroy();
            return;
          }
          const neededLines = 1 + count * 2;
          if (lines.length < neededLines + 1) break;
          const args: string[] = [];
          for (let i = 0; i < count; i++) {
            args.push(lines[2 + i * 2] ?? "");
          }
          const consumed = lines.slice(0, neededLines).join("\r\n").length + 2;
          buffer = buffer.slice(consumed);
          void handleCommand(args);
        } else {
          const idx = buffer.indexOf("\r\n");
          const line = buffer.slice(0, idx).trim();
          buffer = buffer.slice(idx + 2);
          if (line) {
            void handleCommand(line.split(/\s+/).slice(0, 16));
          }
        }
      }
    });
  });
}

function buildPgErrorPacket(code: string, message: string): Buffer {
  const fields = Buffer.concat([
    Buffer.from(`SERROR\0`, "utf8"),
    Buffer.from(`C${code}\0`, "utf8"),
    Buffer.from(`M${message}\0`, "utf8"),
    Buffer.from([0]),
  ]);
  const out = Buffer.alloc(1 + 4 + fields.length);
  out[0] = 0x45; // 'E' ErrorResponse
  out.writeInt32BE(4 + fields.length, 1);
  fields.copy(out, 5);
  return out;
}

/**
 * Lightweight 0-dep PostgreSQL v3 wire handshake/auth-trap (`node:net`).
 * - Generic brute-force (e.g., postgres/postgres) -> T0 silent probe + clean 28P01 error.
 * - Presentation of a minted canary username or canary password registered in DecoyEngine -> T2 0-FP alert!
 */
export function createPostgresAuthDecoyServer(
  engine: DecoyEngine,
  scenario: BaseLureScenarioTemplate<"tcp-wire-decoy">,
): TcpServer {
  return createTcpServer((socket) => {
    if (!engine.isEnabled()) {
      socket.destroy();
      return;
    }

    socket.setTimeout(10_000, () => socket.destroy());
    const remoteKey = socket.remoteAddress ?? "unknown";
    let phase: "startup" | "password" = "startup";
    let startupUser = "";
    let startupDb = "";
    let buf = Buffer.alloc(0);

    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > 4096) {
        socket.destroy();
        return;
      }

      if (phase === "startup") {
        if (buf.length < 8) return;
        const msgLen = buf.readInt32BE(0);
        if (msgLen < 8 || msgLen > 2048) {
          socket.destroy();
          return;
        }
        if (buf.length < msgLen) return;

        const code = buf.readInt32BE(4);
        // SSLRequest (80877103): politely decline SSL with 'N' and await StartupMessage
        if (code === 80877103) {
          buf = buf.subarray(msgLen);
          socket.write(Buffer.from("N", "ascii"));
          return;
        }

        // StartupMessage (protocol 3.0 = 196608)
        const payload = buf.subarray(8, msgLen).toString("utf8").split("\0");
        buf = buf.subarray(msgLen);
        for (let i = 0; i + 1 < payload.length; i += 2) {
          if (payload[i] === "user") startupUser = payload[i + 1] ?? "";
          if (payload[i] === "database") startupDb = payload[i + 1] ?? "";
        }

        phase = "password";
        // Request AuthenticationCleartextPassword: 'R' + int32(8) + int32(3)
        const authReq = Buffer.alloc(9);
        authReq[0] = 0x52; // 'R'
        authReq.writeInt32BE(8, 1);
        authReq.writeInt32BE(3, 5);
        socket.write(authReq);
        return;
      }

      if (phase === "password") {
        if (buf.length < 5) return;
        const tag = buf[0];
        const msgLen = buf.readInt32BE(1);
        if (tag !== 0x70 || msgLen < 5 || msgLen > 1024) {
          socket.destroy();
          return;
        }
        if (buf.length < 1 + msgLen) return;

        const password = buf.subarray(5, 1 + msgLen).toString("utf8").replace(/\0+$/, "");
        buf = buf.subarray(1 + msgLen);

        const registered = engine.lookupCanaryToken(password);
        const userMatched =
          Boolean(scenario.config.canaryUsername) && startupUser === scenario.config.canaryUsername;

        if (registered || userMatched) {
          void engine
            .emitScenarioAlert({
              scenario: registered?.scenario ?? scenario.id,
              pack: scenario.pack,
              engine: scenario.engine,
              dedupKey: registered?.tokenHash ?? `${remoteKey}:${startupUser}`,
              intentSignal: `postgres_canary_auth:${startupUser}@${startupDb || "default"}`,
              artifactId: registered?.artifactId,
              stage: "tcp_exploit_attempted",
            })
            .finally(() => {
              socket.end(
                buildPgErrorPacket("28P01", `password authentication failed for user "${startupUser}"`),
              );
            });
        } else {
          engine.recordScenarioProbe(scenario.id);
          socket.end(
            buildPgErrorPacket("28P01", `password authentication failed for user "${startupUser}"`),
          );
        }
      }
    });
  });
}

function parseDnsQname(packet: Buffer): { qname: string; questionEndOffset: number } | undefined {
  if (packet.length < 12) return undefined;
  let offset = 12;
  const labels: string[] = [];
  let guard = 0;

  while (offset < packet.length && guard < 64) {
    guard++;
    const len = packet[offset]!;
    offset += 1;
    if (len === 0) break;
    if ((len & 0xc0) !== 0 || offset + len > packet.length) return undefined;
    labels.push(packet.subarray(offset, offset + len).toString("ascii"));
    offset += len;
  }

  if (labels.length === 0 || offset + 4 > packet.length) return undefined;
  return { qname: labels.join(".").toLowerCase(), questionEndOffset: offset + 4 };
}

/**
 * Lightweight 0-dep non-recursive UDP DNS Out-of-Band (OOB) Canary listener (`node:dgram`).
 * - Strictly non-recursive (RA=0) and anti-amplification (response <= query size, NXDOMAIN).
 * - Unknown subdomains -> T0 silent probe.
 * - Minted high-entropy canary subdomain `<token>.<zone>` -> T2 0-FP alert!
 */
export function createDnsOobCanaryServer(
  engine: DecoyEngine,
  scenario: BaseLureScenarioTemplate<"udp-dns-oob">,
): UdpSocket {
  const zone = scenario.config.zone.toLowerCase();
  const socket = createSocket("udp4");

  socket.on("message", (msg, rinfo) => {
    if (!engine.isEnabled() || msg.length < 12 || msg.length > 512) return;
    if (!engine.checkRateLimit(`dns:${rinfo.address}`)) return;

    const parsed = parseDnsQname(msg);
    if (!parsed) return;

    const suffix = `.${zone}`;
    if (parsed.qname.endsWith(suffix)) {
      const sub = parsed.qname.slice(0, -suffix.length);
      const tokenLabel = sub.split(".")[0] ?? "";
      const registered = engine.lookupCanaryToken(tokenLabel);
      if (registered) {
        void engine.emitScenarioAlert({
          scenario: registered.scenario || scenario.id,
          pack: scenario.pack,
          engine: scenario.engine,
          dedupKey: registered.tokenHash,
          intentSignal: `dns_oob_canary:${zone}`,
          artifactId: registered.artifactId,
          stage: "dns_oob_resolved",
        });
      } else {
        engine.recordScenarioProbe(scenario.id);
      }
    } else {
      engine.recordScenarioProbe(scenario.id);
    }

    // Minimal non-recursive NXDOMAIN response (same size as query header + question -> zero amplification)
    const response = Buffer.from(msg.subarray(0, parsed.questionEndOffset));
    response[2] = 0x84; // QR=1, AA=1, RD=0
    response[3] = 0x03; // RA=0, RCODE=3 (NXDOMAIN)
    response.writeUInt16BE(1, 4); // QDCOUNT=1
    response.writeUInt16BE(0, 6); // ANCOUNT=0
    response.writeUInt16BE(0, 8); // NSCOUNT=0
    response.writeUInt16BE(0, 10); // ARCOUNT=0
    socket.send(response, rinfo.port, rinfo.address);
  });

  return socket;
}
