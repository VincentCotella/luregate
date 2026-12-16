# Luregate · Brand & Theme Guide (Monochrome + Signals)

**Tagline:** *Gate what ships. Lure what probes.*

---

## 1. The Mark

The logo ([assets/logo.svg](./assets/logo.svg)) relies strictly on **black, white, and gray contrast**:
- **The Gate (left):** Pure White (`#FAFAFA`) lintel and pillar — solid, verified, enforced in CI.
- **The Lure (right):** Silver Gray (`#A1A1AA`) hook and hollow beacon ring — the subtle decoy path that traps automated probes without exposing business access.

## 2. Monochrome Palette

95% of the interface stays pure black, white, and gray. Hierarchy comes from contrast, borders, solid fills, and dashed strokes (`dashed` = decoy).

| Role | Name | Hex | Usage |
|---|---|---|---|
| Primary background | **Carbon Black** | `#09090B` | Dark canvas, banners, CLI blocks |
| Card surface | **Graphite** | `#141417` | Cards, headers, panels |
| Border | **Zinc Border** | `#27272A` | 1px dividers and outlines |
| Secondary text | **Muted Gray** | `#71717A` | Timestamps, metadata, `GATE` wordmark |
| Secondary accent | **Silver Gray** | `#A1A1AA` | Decoy curve, dashed borders, muted text |
| Primary contrast | **Pure White** | `#FAFAFA` | Headings, active labels, Gate pillar |

## 3. Semantic Status Signals (Only Allowed Color Accents)

Color is strictly reserved for the 3 functional statuses so engineers scan CLI output, PR reports, or alerts in 0.2 seconds:

| Status | Badge | Hex | Usage |
|---|---|---|---|
| **Pass** | `✓ OK` | `#22C55E` | All checks passed, legitimate access intact |
| **Fail** | `✕ FAIL` | `#EF4444` | Policy broken, secret exposed, delivery blocked |
| **Lure / Incomplete** | `◈ LURE` / `! INCOMPLETE` | `#F59E0B` | Decoy alert to qualify, or missing/incomplete check |

## 4. Typography & Single Source of Truth

- **Display / UI:** `Space Grotesk`, `Inter`, `system-ui`
- **Code / CLI / Evidence:** `JetBrains Mono`, `ui-monospace`
- **Code tokens:** [packages/core/src/theme.ts](./packages/core/src/theme.ts) (hex tokens + ANSI helpers honoring `NO_COLOR`).
