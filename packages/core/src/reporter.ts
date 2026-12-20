import { formatGitLabSecurityReport } from "./ci-ingestion.js";
import { formatMarkdownReport, formatTerminalReport } from "./report.js";
import { formatSarifReport } from "./sarif.js";
import type { CheckReport } from "./types.js";

const REPORTER_SLUG_RE = /^[a-z][a-z0-9-]*$/;

export type ReportFormat = "json" | "markdown" | "sarif" | "terminal" | "gitlab-sast";

/**
 * Pure reporters never read or write the filesystem, touch the network,
 * spawn subprocesses, or perform notification delivery.
 */
export interface ReporterCapabilities {
  readonly filesystem: "none";
  readonly network: false;
  readonly subprocess: false;
}

/**
 * Pure report rendering adapter contract.
 * Delivery (webhooks, Slack, email, PR comments, or file writes) is strictly
 * outside the reporter contract and belongs to callers or separate integrations.
 */
export interface ReporterAdapter {
  readonly id: string;
  readonly version: string;
  readonly apiVersion: 1;
  readonly kind: "reporter";
  readonly format: string;
  readonly contentType: string;
  readonly capabilities: ReporterCapabilities;
  render(report: Readonly<CheckReport>): string;
}

export interface ReporterRegistry {
  readonly size: number;
  ids(): readonly string[];
  formats(): readonly string[];
  list(): readonly ReporterAdapter[];
  get(format: string): ReporterAdapter | undefined;
  getById(id: string): ReporterAdapter | undefined;
  has(format: string): boolean;
}

const PURE_REPORTER_CAPABILITIES: ReporterCapabilities = Object.freeze({
  filesystem: "none" as const,
  network: false as const,
  subprocess: false as const,
});

export function defineReporterAdapter(adapter: ReporterAdapter): ReporterAdapter {
  return adapter;
}

function validateAndFreezeReporter(raw: ReporterAdapter): ReporterAdapter {
  if (!raw || typeof raw !== "object") {
    throw new Error("Reporter adapter definition must be an object.");
  }
  const { id, version, apiVersion, kind, format, contentType, capabilities, render } = raw;
  if (typeof id !== "string" || !REPORTER_SLUG_RE.test(id)) {
    throw new Error(
      `Invalid reporter id "${String(id)}": expected lowercase alphanumeric slug matching ${REPORTER_SLUG_RE.source}.`,
    );
  }
  if (typeof version !== "string" || version.trim() === "") {
    throw new Error(`Invalid version for reporter "${id}": expected a non-empty string.`);
  }
  if (apiVersion !== 1) {
    throw new Error(`Invalid apiVersion for reporter "${id}": expected 1.`);
  }
  if (kind !== "reporter") {
    throw new Error(`Invalid kind for reporter "${id}": expected "reporter".`);
  }
  if (typeof format !== "string" || !REPORTER_SLUG_RE.test(format)) {
    throw new Error(
      `Invalid format for reporter "${id}": expected lowercase alphanumeric slug matching ${REPORTER_SLUG_RE.source}.`,
    );
  }
  if (typeof contentType !== "string" || contentType.trim() === "") {
    throw new Error(`Invalid contentType for reporter "${id}": expected a non-empty string.`);
  }
  if (!capabilities || typeof capabilities !== "object") {
    throw new Error(`Missing capabilities for reporter "${id}".`);
  }
  if (
    capabilities.filesystem !== "none" ||
    capabilities.network !== false ||
    capabilities.subprocess !== false
  ) {
    throw new Error(
      `Reporter "${id}" must be pure (capabilities: filesystem="none", network=false, subprocess=false). Notification delivery belongs outside reporters.`,
    );
  }
  if (typeof render !== "function") {
    throw new Error(`Reporter "${id}" must provide a render(report) function.`);
  }

  return Object.freeze({
    id,
    version,
    apiVersion: 1 as const,
    kind: "reporter" as const,
    format,
    contentType,
    capabilities: PURE_REPORTER_CAPABILITIES,
    render,
  });
}

export function createReporterRegistry(
  adapters: readonly ReporterAdapter[],
): ReporterRegistry {
  if (!Array.isArray(adapters)) {
    throw new Error("Reporter adapters must be an array.");
  }

  const ordered: ReporterAdapter[] = [];
  const byFormat = new Map<string, ReporterAdapter>();
  const byId = new Map<string, ReporterAdapter>();

  for (const raw of adapters) {
    const entry = validateAndFreezeReporter(raw);
    if (byId.has(entry.id)) {
      throw new Error(`Duplicate reporter id: "${entry.id}".`);
    }
    if (byFormat.has(entry.format)) {
      throw new Error(`Duplicate reporter format: "${entry.format}".`);
    }
    byId.set(entry.id, entry);
    byFormat.set(entry.format, entry);
    ordered.push(entry);
  }

  const frozenEntries = Object.freeze(ordered);
  const frozenIds = Object.freeze(ordered.map((entry) => entry.id));
  const frozenFormats = Object.freeze(ordered.map((entry) => entry.format));

  return Object.freeze({
    size: frozenEntries.length,
    ids: () => frozenIds,
    formats: () => frozenFormats,
    list: () => frozenEntries,
    get: (format: string) => byFormat.get(format),
    getById: (id: string) => byId.get(id),
    has: (format: string) => byFormat.has(format),
  });
}

export const jsonReporter: ReporterAdapter = defineReporterAdapter({
  id: "json",
  version: "1.0.0",
  apiVersion: 1,
  kind: "reporter",
  format: "json",
  contentType: "application/json",
  capabilities: PURE_REPORTER_CAPABILITIES,
  render(report: Readonly<CheckReport>): string {
    return JSON.stringify(report, null, 2);
  },
});

export const markdownReporter: ReporterAdapter = defineReporterAdapter({
  id: "markdown",
  version: "1.0.0",
  apiVersion: 1,
  kind: "reporter",
  format: "markdown",
  contentType: "text/markdown",
  capabilities: PURE_REPORTER_CAPABILITIES,
  render(report: Readonly<CheckReport>): string {
    return formatMarkdownReport(report as CheckReport);
  },
});

export const sarifReporter: ReporterAdapter = defineReporterAdapter({
  id: "sarif",
  version: "1.0.0",
  apiVersion: 1,
  kind: "reporter",
  format: "sarif",
  contentType: "application/sarif+json",
  capabilities: PURE_REPORTER_CAPABILITIES,
  render(report: Readonly<CheckReport>): string {
    return formatSarifReport(report as CheckReport);
  },
});

export const terminalReporter: ReporterAdapter = defineReporterAdapter({
  id: "terminal",
  version: "1.0.0",
  apiVersion: 1,
  kind: "reporter",
  format: "terminal",
  contentType: "text/plain",
  capabilities: PURE_REPORTER_CAPABILITIES,
  render(report: Readonly<CheckReport>): string {
    return formatTerminalReport(report as CheckReport);
  },
});

export const gitlabSastReporter: ReporterAdapter = defineReporterAdapter({
  id: "gitlab-sast",
  version: "1.0.0",
  apiVersion: 1,
  kind: "reporter",
  format: "gitlab-sast",
  contentType: "application/json",
  capabilities: PURE_REPORTER_CAPABILITIES,
  render(report: Readonly<CheckReport>): string {
    return formatGitLabSecurityReport(report as CheckReport);
  },
});

export const BUILTIN_REPORTERS: readonly ReporterAdapter[] = Object.freeze([
  jsonReporter,
  markdownReporter,
  sarifReporter,
  terminalReporter,
  gitlabSastReporter,
]);

export const BUILTIN_REPORTER_REGISTRY: ReporterRegistry =
  createReporterRegistry(BUILTIN_REPORTERS);

/**
 * Renders a CheckReport using a registered pure reporter adapter without performing
 * any delivery, network, or filesystem side effects.
 */
export function renderReport(
  report: Readonly<CheckReport>,
  format: ReportFormat | (string & {}),
  registry: ReporterRegistry = BUILTIN_REPORTER_REGISTRY,
): string {
  const adapter = registry.get(format);
  if (!adapter) {
    const supported = registry.formats().join(", ");
    throw new Error(
      `Unsupported report format "${format}". Supported formats: ${supported || "none"}.`,
    );
  }
  return adapter.render(report);
}
