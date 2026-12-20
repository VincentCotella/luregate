import { createSocket } from "node:dgram";
import { createConnection, isIP } from "node:net";
import { redactOperationalError } from "../redaction.js";
import type { DecoySyslogConfig, ObservabilitySinkStatus } from "../types.js";
import type { DecoyTelemetryEvent } from "./otel.js";

export const DEFAULT_SYSLOG_APP_NAME = "luregate-decoy";
export const DEFAULT_SYSLOG_HOSTNAME = "luregate-decoy";
export const DEFAULT_SYSLOG_FACILITY = 16; // local0
export const DEFAULT_SYSLOG_PORT = 514;
export const DEFAULT_SYSLOG_TIMEOUT_MS = 2_000;
export const MAX_SYSLOG_TIMEOUT_MS = 10_000;
export const MAX_SYSLOG_UDP_BYTES = 2_048;

/**
 * Documentation Private Enterprise Number (RFC 5612) used in RFC 5424 structured data.
 */
export const LUREGATE_SYSLOG_SD_ID = "luregate@32473";

export interface SyslogSink {
  send(message: string): Promise<void> | void;
}

export interface FormatSyslogOptions {
  facility?: number;
  hostname?: string;
  appName?: string;
  procId?: string;
  secretsToRedact?: readonly (string | undefined)[];
}

function clampInt(value: number | undefined, fallback: number, min: number, max: number): number {
  if (value === undefined || !Number.isFinite(value)) return fallback;
  return Math.min(Math.max(Math.trunc(value), min), max);
}

function sanitizeHeaderToken(
  raw: string | undefined,
  fallback: string,
  maxLen: number,
  secretsToRedact: readonly (string | undefined)[],
): string {
  if (!raw || !raw.trim()) return fallback;
  const redacted = redactOperationalError(raw, secretsToRedact, maxLen);
  // RFC 5424 PRINTUSASCII (33..126), no whitespace
  const cleaned = redacted
    .replace(/[^\x21-\x7e]/g, "-")
    .replace(/-+/g, "-")
    .slice(0, maxLen);
  return cleaned || fallback;
}

/**
 * Escapes an RFC 5424 SD-PARAM value (`\`, `"`, and `]` per section 6.3.3)
 * after strictly redacting sensitive strings and stripping control characters.
 */
export function escapeSyslogParamValue(
  raw: string,
  secretsToRedact: readonly (string | undefined)[] = [],
  maxLen = 200,
): string {
  const safe = redactOperationalError(raw, secretsToRedact, maxLen);
  return safe.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\]/g, "\\]");
}

function computeSeverity(event: DecoyTelemetryEvent): number {
  const { alert, delivery, channel } = event;
  if (delivery.attempted && !delivery.delivered) {
    return channel === "operational" ? 3 : 4; // 3=Error, 4=Warning
  }
  if (alert.status === "self_test") return 6; // Informational
  if (alert.status === "exercise") return 5; // Notice
  return 4; // Warning
}

/**
 * Pure RFC 5424 Syslog message formatter.
 * Produces: `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG`
 * Strictly redacts secrets, webhook URLs, tokens, cookies, and raw IPs.
 */
export function formatSyslogRfc5424(
  event: DecoyTelemetryEvent,
  options: FormatSyslogOptions = {},
): string {
  const secrets = options.secretsToRedact ?? [];
  const facility = clampInt(options.facility, DEFAULT_SYSLOG_FACILITY, 0, 23);
  const severity = computeSeverity(event);
  const pri = facility * 8 + severity;

  const timestampMs = Number.isFinite(event.completedAtMs) ? event.completedAtMs : event.startedAtMs;
  const timestamp = Number.isFinite(timestampMs) ? new Date(timestampMs).toISOString() : "-";

  const hostname = sanitizeHeaderToken(
    options.hostname,
    DEFAULT_SYSLOG_HOSTNAME,
    255,
    secrets,
  );
  const appName = sanitizeHeaderToken(
    options.appName,
    DEFAULT_SYSLOG_APP_NAME,
    48,
    secrets,
  );
  const procId = sanitizeHeaderToken(
    options.procId ?? String(process.pid),
    "-",
    128,
    secrets,
  );

  const { alert, delivery, channel } = event;
  const deliveryFailed = delivery.attempted && !delivery.delivered;
  const msgId = deliveryFailed ? "decoy-delivery-failure" : "decoy-alert";

  const sdParams: Array<[string, string]> = [
    ["channel", channel],
    ["env", alert.environment],
    ["version", alert.releaseVersion],
    ["scenario", alert.scenario],
    ["status", alert.status],
    ["journeyId", alert.journeyId],
    ["attempted", String(delivery.attempted)],
    ["delivered", String(delivery.delivered)],
    ["attempts", String(delivery.attempts)],
  ];

  if (alert.pack) sdParams.push(["pack", alert.pack]);
  if (alert.engine) sdParams.push(["engine", alert.engine]);
  if (alert.intentSignal) sdParams.push(["signal", alert.intentSignal]);
  if (delivery.statusCode !== undefined) {
    sdParams.push(["statusCode", String(delivery.statusCode)]);
  }
  if (delivery.error) {
    sdParams.push(["error", delivery.error]);
  }

  const sdString = `[${LUREGATE_SYSLOG_SD_ID} ${sdParams
    .map(([k, v]) => `${k}="${escapeSyslogParamValue(v, secrets)}"`)
    .join(" ")}]`;

  const msgParts = [
    `channel=${channel}`,
    `scenario=${redactOperationalError(alert.scenario, secrets, 128)}`,
    `status=${alert.status}`,
    `journey=${redactOperationalError(alert.journeyId, secrets, 64)}`,
    `delivered=${delivery.delivered}`,
    `attempts=${delivery.attempts}`,
  ];
  if (delivery.error) {
    msgParts.push(`error=${redactOperationalError(delivery.error, secrets, 200)}`);
  }
  const msg = msgParts.join(" ");

  return `<${pri}>1 ${timestamp} ${hostname} ${appName} ${procId} ${msgId} ${sdString} ${msg}`;
}

export interface NetworkSyslogSinkOptions {
  host: string;
  port?: number;
  timeoutMs?: number;
}

function truncateUtf8(text: string, maxBytes: number): Buffer {
  const buf = Buffer.from(text, "utf8");
  if (buf.length <= maxBytes) return buf;
  return buf.subarray(0, maxBytes);
}

/**
 * Bounded UDP RFC 5424 Syslog sink built with Node's `node:dgram`.
 */
export function createUdpSyslogSink(options: NetworkSyslogSinkOptions): SyslogSink {
  const host = options.host;
  const port = clampInt(options.port, DEFAULT_SYSLOG_PORT, 1, 65_535);
  const timeoutMs = clampInt(options.timeoutMs, DEFAULT_SYSLOG_TIMEOUT_MS, 100, MAX_SYSLOG_TIMEOUT_MS);

  return {
    send(message: string): Promise<void> {
      return new Promise((resolve, reject) => {
        const socketType = isIP(host) === 6 ? "udp6" : "udp4";
        const socket = createSocket(socketType);
        let settled = false;

        const finish = (err?: Error) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          try {
            socket.close();
          } catch {
            // ignore close error
          }
          if (err) reject(err);
          else resolve();
        };

        const timer = setTimeout(() => {
          finish(new Error("UDP syslog send timed out"));
        }, timeoutMs);
        timer.unref?.();

        socket.once("error", (err) => finish(err));

        const payload = truncateUtf8(message, MAX_SYSLOG_UDP_BYTES);
        socket.send(payload, port, host, (err) => {
          finish(err ?? undefined);
        });
      });
    },
  };
}

/**
 * Bounded TCP RFC 5424 / RFC 6587 (octet-counting framed) Syslog sink built with `node:net`.
 */
export function createTcpSyslogSink(options: NetworkSyslogSinkOptions): SyslogSink {
  const host = options.host;
  const port = clampInt(options.port, DEFAULT_SYSLOG_PORT, 1, 65_535);
  const timeoutMs = clampInt(options.timeoutMs, DEFAULT_SYSLOG_TIMEOUT_MS, 100, MAX_SYSLOG_TIMEOUT_MS);

  return {
    send(message: string): Promise<void> {
      return new Promise((resolve, reject) => {
        const msgBuf = Buffer.from(message, "utf8");
        const frame = `${msgBuf.length} ${message}`;
        const socket = createConnection({ host, port });
        let settled = false;

        const finish = (err?: Error) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (err) {
            socket.destroy();
            reject(err);
          } else {
            socket.end();
            resolve();
          }
        };

        const timer = setTimeout(() => {
          finish(new Error("TCP syslog send timed out"));
        }, timeoutMs);
        timer.unref?.();

        socket.once("error", (err) => finish(err));
        socket.once("connect", () => {
          socket.write(frame, "utf8", (err) => {
            finish(err ?? undefined);
          });
        });
      });
    },
  };
}

async function runWithBoundedTimeout<T>(
  operation: () => Promise<T> | T,
  timeoutMs: number,
): Promise<{ ok: false } | { ok: true; value: T }> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeoutPromise = new Promise<{ ok: false }>((resolve) => {
      timer = setTimeout(() => resolve({ ok: false }), timeoutMs);
      timer.unref?.();
    });
    const opPromise = Promise.resolve()
      .then(() => operation())
      .then(
        (value) => ({ ok: true as const, value }),
        () => ({ ok: false as const }),
      );
    return await Promise.race([opPromise, timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export interface SyslogExporterOptions {
  config?: DecoySyslogConfig;
  sink?: SyslogSink;
  procId?: string;
  secretsToRedact?: readonly (string | undefined)[];
}

/**
 * Fault-isolated opt-in RFC 5424 Syslog exporter.
 * Disabled by default; failures are counted and never propagated to the decoy engine.
 */
export class SyslogObservabilityExporter {
  private readonly enabled: boolean;
  private readonly facility: number;
  private readonly hostname: string;
  private readonly appName: string;
  private readonly procId?: string;
  private readonly timeoutMs: number;
  private readonly sink?: SyslogSink;
  private readonly secretsToRedact: readonly (string | undefined)[];

  private emitted = 0;
  private failed = 0;

  constructor(options: SyslogExporterOptions = {}) {
    const cfg = options.config;
    this.enabled = cfg?.enabled === true;
    this.facility = clampInt(cfg?.facility, DEFAULT_SYSLOG_FACILITY, 0, 23);
    this.hostname = cfg?.hostname?.trim() || DEFAULT_SYSLOG_HOSTNAME;
    this.appName = cfg?.appName?.trim() || DEFAULT_SYSLOG_APP_NAME;
    this.procId = options.procId;
    this.timeoutMs = clampInt(cfg?.timeoutMs, DEFAULT_SYSLOG_TIMEOUT_MS, 100, MAX_SYSLOG_TIMEOUT_MS);
    this.secretsToRedact = options.secretsToRedact ?? [];

    if (this.enabled) {
      if (options.sink) {
        this.sink = options.sink;
      } else if (cfg?.host?.trim()) {
        const protocol = cfg.protocol === "tcp" ? "tcp" : "udp";
        const netOpts: NetworkSyslogSinkOptions = {
          host: cfg.host.trim(),
          port: cfg.port,
          timeoutMs: this.timeoutMs,
        };
        this.sink = protocol === "tcp" ? createTcpSyslogSink(netOpts) : createUdpSyslogSink(netOpts);
      }
    }
  }

  public isEnabled(): boolean {
    return this.enabled;
  }

  public getStatus(): ObservabilitySinkStatus {
    return {
      enabled: this.enabled,
      emitted: this.emitted,
      failed: this.failed,
    };
  }

  public async emit(event: DecoyTelemetryEvent): Promise<boolean> {
    if (!this.enabled) return false;
    if (!this.sink) {
      this.failed += 1;
      return false;
    }

    try {
      const formatted = formatSyslogRfc5424(event, {
        facility: this.facility,
        hostname: this.hostname,
        appName: this.appName,
        procId: this.procId,
        secretsToRedact: this.secretsToRedact,
      });
      const raced = await runWithBoundedTimeout(() => this.sink!.send(formatted), this.timeoutMs);
      if (!raced.ok) {
        this.failed += 1;
        return false;
      }
      this.emitted += 1;
      return true;
    } catch {
      this.failed += 1;
      return false;
    }
  }
}
