import type { DecoyAlertPayload } from "./types.js";

export type WebhookFormat = "auto" | "json" | "slack" | "discord";

export function resolveWebhookFormat(url: string, format: WebhookFormat = "auto"): "json" | "slack" | "discord" {
  if (format !== "auto") return format;
  const lower = url.toLowerCase();
  if (lower.includes("hooks.slack.com")) return "slack";
  if (lower.includes("discord.com/api/webhooks") || lower.includes("discordapp.com/api/webhooks")) {
    return "discord";
  }
  return "json";
}

export function formatWebhookBody(
  url: string,
  payload: DecoyAlertPayload,
  format: WebhookFormat = "auto",
): unknown {
  const resolved = resolveWebhookFormat(url, format);
  if (resolved === "json") return payload;

  const badge =
    payload.status === "exercise"
      ? "[EXERCISE]"
      : payload.status === "self_test"
        ? "[SELF-TEST]"
        : "[LURE · TO QUALIFY]";

  const timelineText = payload.timeline
    .map((e) => `• \`${e.timestamp}\` ${e.stage}`)
    .join("\n");

  const scenarioLabel = payload.pack ? `${payload.pack}/${payload.scenario}` : payload.scenario;
  const header = `${badge} Luregate · ${payload.environment} · ${scenarioLabel} · v${payload.releaseVersion} · Journey #${payload.journeyId}`;

  if (resolved === "slack") {
    return {
      text: `${header}\n${payload.note}`,
      blocks: [
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `*${header}*\n${payload.note}\n\n*Timeline:*\n${timelineText}`,
          },
        },
      ],
    };
  }

  // Discord webhook embed format
  const color = payload.status === "exercise" ? 0x22c55e : 0xf59e0b;
  return {
    content: header,
    embeds: [
      {
        title: `${badge} ${scenarioLabel} (#${payload.journeyId})`,
        description: `${payload.note}\n\n**Timeline**\n${timelineText}`,
        color,
        footer: {
          text: `Luregate · ${payload.environment} · v${payload.releaseVersion}`,
        },
      },
    ],
  };
}
