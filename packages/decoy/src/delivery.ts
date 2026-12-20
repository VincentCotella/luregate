import { redactSensitiveText } from "./redaction.js";
import type { DecoyAlertPayload, WebhookDeliveryResult } from "./types.js";
import { formatWebhookBody, type WebhookFormat } from "./webhooks.js";

export const DEFAULT_MAX_DELIVERY_ATTEMPTS = 2;
export const DEFAULT_DELIVERY_TIMEOUT_MS = 5000;

export interface DeliveryTransport {
  send(
    url: string,
    payload: DecoyAlertPayload,
    format?: WebhookFormat,
  ): Promise<{ ok: boolean; statusCode?: number; error?: string }>;
}

export function createFetchDeliveryTransport(
  timeoutMs = DEFAULT_DELIVERY_TIMEOUT_MS,
): DeliveryTransport {
  return {
    async send(url, payload, format = "auto") {
      try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), timeoutMs);
        try {
          const body = formatWebhookBody(url, payload, format);
          const res = await fetch(url, {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "user-agent": "luregate-decoy/0.2.0",
            },
            body: JSON.stringify(body),
            signal: controller.signal,
          });
          return { ok: res.ok, statusCode: res.status };
        } finally {
          clearTimeout(timeout);
        }
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    },
  };
}

export const defaultFetchTransport: DeliveryTransport = createFetchDeliveryTransport();

export interface WebhookDeliveryOptions {
  transport?: DeliveryTransport;
  operationalWebhookUrl?: string;
  testWebhookUrl?: string;
  webhookFormat?: WebhookFormat;
  maxAttempts?: number;
  secretsToRedact?: readonly (string | undefined)[];
}

export class WebhookDeliveryService {
  private readonly transport: DeliveryTransport;
  private readonly operationalWebhookUrl?: string;
  private readonly testWebhookUrl?: string;
  private readonly webhookFormat: WebhookFormat;
  private readonly maxAttempts: number;
  private readonly secretsToRedact: readonly (string | undefined)[];

  constructor(options: WebhookDeliveryOptions = {}) {
    this.transport = options.transport ?? defaultFetchTransport;
    this.operationalWebhookUrl = options.operationalWebhookUrl;
    this.testWebhookUrl = options.testWebhookUrl;
    this.webhookFormat = options.webhookFormat ?? "auto";
    this.maxAttempts = Math.min(
      Math.max(options.maxAttempts ?? DEFAULT_MAX_DELIVERY_ATTEMPTS, 1),
      5,
    );
    this.secretsToRedact = options.secretsToRedact ?? [
      options.operationalWebhookUrl,
      options.testWebhookUrl,
    ];
  }

  public getTargetUrl(target: "operational" | "test"): string | undefined {
    return target === "test" ? this.testWebhookUrl : this.operationalWebhookUrl;
  }

  public async deliver(
    target: "operational" | "test",
    payload: DecoyAlertPayload,
  ): Promise<WebhookDeliveryResult> {
    const url = this.getTargetUrl(target);
    if (!url) {
      return { target, attempted: false, delivered: false, attempts: 0 };
    }

    let lastStatusCode: number | undefined;
    let lastError: string | undefined;

    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      try {
        const res = await this.transport.send(url, payload, this.webhookFormat);
        lastStatusCode = res.statusCode;
        lastError = res.error;
        if (res.ok) {
          return {
            target,
            attempted: true,
            delivered: true,
            attempts: attempt,
            statusCode: res.statusCode,
          };
        }
      } catch (err) {
        lastStatusCode = undefined;
        lastError = err instanceof Error ? err.message : String(err);
      }
    }

    const rawError = lastError ?? `HTTP ${lastStatusCode ?? "error"}`;
    return {
      target,
      attempted: true,
      delivered: false,
      attempts: this.maxAttempts,
      statusCode: lastStatusCode,
      error: redactSensitiveText(rawError, this.secretsToRedact),
    };
  }
}
