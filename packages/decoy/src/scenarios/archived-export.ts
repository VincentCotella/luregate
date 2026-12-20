import type { SyntheticArchive } from "../types.js";

export const ARCHIVED_EXPORT_SCENARIO_ID = "archived-export";

export const SYNTHETIC_ARCHIVES: readonly SyntheticArchive[] = [
  {
    id: "Q3-2026-invoices-archive",
    title: "Q3 2026 Invoices Accounting Archive (synthetic)",
    period: "2026-07 -> 2026-09",
    recordCount: 142,
  },
  {
    id: "Q4-2026-audit-bundle",
    title: "Q4 2026 Audit Export Bundle (synthetic)",
    period: "2026-10 -> 2026-12",
    recordCount: 87,
  },
] as const;

export function findSyntheticArchive(archiveId: string): SyntheticArchive | undefined {
  return SYNTHETIC_ARCHIVES.find((archive) => archive.id === archiveId);
}
