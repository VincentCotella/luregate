export const LUREGATE_THEME = {
  name: "Monochrome + Signals",
  colors: {
    // Pure black / white / gray identity
    black: "#09090B",
    surface: "#141417",
    border: "#27272A",
    mutedBorder: "#3F3F46",
    muted: "#71717A",
    silver: "#A1A1AA",
    lightGray: "#E4E4E7",
    white: "#FAFAFA",
  },
  // Reserved strictly for semantic status signals
  status: {
    ok: "#22C55E",
    fail: "#EF4444",
    lure: "#F59E0B",
  },
  fonts: {
    display: "'Space Grotesk', 'Inter', system-ui, sans-serif",
    mono: "'JetBrains Mono', ui-monospace, SFMono-Regular, monospace",
  },
} as const;

export function supportsAnsiColor(): boolean {
  if (process.env.NO_COLOR !== undefined && process.env.NO_COLOR !== "") return false;
  if (process.env.FORCE_COLOR === "1") return true;
  return Boolean(process.stdout.isTTY);
}

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  white: "\x1b[38;2;250;250;250m",
  silver: "\x1b[38;2;161;161;170m",
  muted: "\x1b[38;2;113;113;122m",
  ok: "\x1b[38;2;34;197;94m",
  fail: "\x1b[38;2;239;68;68m",
  lure: "\x1b[38;2;245;158;11m",
} as const;

export type AnsiTone = "brand" | "white" | "silver" | "muted" | "ok" | "fail" | "lure";

export function styleAnsi(
  text: string,
  tone: AnsiTone,
  useColor = supportsAnsiColor(),
): string {
  if (!useColor) return text;
  if (tone === "brand") {
    return `${ANSI.bold}${ANSI.white}LURE${ANSI.muted}GATE${ANSI.reset}`;
  }
  if (tone === "ok") return `${ANSI.bold}${ANSI.ok}${text}${ANSI.reset}`;
  if (tone === "fail") return `${ANSI.bold}${ANSI.fail}${text}${ANSI.reset}`;
  if (tone === "lure") return `${ANSI.bold}${ANSI.lure}${text}${ANSI.reset}`;
  if (tone === "white") return `${ANSI.bold}${ANSI.white}${text}${ANSI.reset}`;
  if (tone === "silver") return `${ANSI.silver}${text}${ANSI.reset}`;
  return `${ANSI.muted}${text}${ANSI.reset}`;
}
