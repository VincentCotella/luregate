#!/usr/bin/env node
/**
 * Offline, zero-network validator for Luregate deploy kits using real
 * `caddy`, `helm`, and `kubectl` binaries when available.
 *
 * Exit codes:
 *   0 - All executed checks passed (absent tools and cluster-only checks are reported `skipped`)
 *   1 - One or more executed checks failed
 *   2 - Usage / CLI argument error
 */

import { spawnSync } from "node:child_process";
import {
  accessSync,
  constants as fsConstants,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = resolve(__dirname, "..");
const REPORT_SCHEMA = "luregate.deploy-kits-validation.v1";

const EXPECTED_SECRET_KEYS = [
  "LUREGATE_TEST_SECRET",
  "LUREGATE_WEBHOOK_URL",
  "LUREGATE_TEST_WEBHOOK_URL",
];

const STRIPPED_HEADERS = [
  "Cookie",
  "Authorization",
  "Proxy-Authorization",
  "X-Luregate-Test-Secret",
  "X-Api-Key",
  "X-Auth-Token",
  "X-CSRF-Token",
  "X-XSRF-Token",
];

const PRIVATE_ROUTES = [
  "/decoy/self-test",
  "/decoy/self-test/",
  "/decoy/self-test/extra",
  "/decoy/SELF-TEST",
  "/decoy/SELF-TEST/",
  "/decoy/exercise",
  "/decoy/exercise/",
  "/decoy/EXERCISE/run",
  "/decoy/metrics",
  "/decoy/metrics/",
  "/decoy/METRICS",
  "/decoy/METRICS/",
  "/decoy/metrics/sub",
  "/metrics",
  "/metrics/",
  "/METRICS",
  "/METRICS/",
  "/metrics/prometheus",
];

const PUBLIC_DECOY_ROUTES = [
  "/decoy/",
  "/decoy/export-archive",
  "/decoy/export-archive/request",
  "/decoy/export-archive/redeem",
  "/decoy/export-archive/metrics-note",
  "/decoy/metrics-x",
  "/decoy/self-test-notes",
  "/decoy/exercise-info",
];

const UNROUTED_NON_DECOY_ROUTES = [
  "/",
  "/health",
  "/inbox",
  "/metrics-api",
  "/api/metrics",
];

const EXPECTED_DENY_PATTERNS = [
  "^/decoy/(self-test|exercise)(/|$)",
  "^/decoy/metrics(/|$)",
  "^/metrics(/|$)",
];

const COMMAND_TIMEOUT_MS = 30_000;

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "UsageError";
  }
}

class CheckFailure extends Error {
  constructor(message, details = undefined) {
    super(message);
    this.name = "CheckFailure";
    this.details = details;
  }
}

function assertCondition(condition, message, details = undefined) {
  if (!condition) {
    throw new CheckFailure(message, details);
  }
}

function usageText() {
  return [
    "Usage: node scripts/validate-deploy-kits.mjs [options]",
    "",
    "Offline, zero-network validator for Luregate deploy kits (caddy, helm, kubectl).",
    "",
    "Options:",
    "  --bin-dir <dir>    Look for caddy, helm, and kubectl only in <dir> (default: PATH)",
    "  --repo-root <dir>  Repository root containing kits/ (default: auto-detected)",
    "  --json             Emit JSON report to stdout",
    "  -h, --help         Show this help message",
    "",
    "Exit codes:",
    "  0  All executed checks passed (missing binaries / cluster-only checks are skipped)",
    "  1  One or more executed checks failed",
    "  2  Usage error",
  ].join("\n");
}

function parseArgs(argv) {
  const options = {
    binDir: null,
    repoRoot: DEFAULT_REPO_ROOT,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      options.help = true;
      continue;
    }
    if (arg === "--json") {
      options.json = true;
      continue;
    }
    if (arg === "--bin-dir") {
      if (i + 1 >= argv.length) {
        throw new UsageError("Missing value for --bin-dir");
      }
      const value = argv[i + 1];
      if (!value || value.trim() === "") {
        throw new UsageError("--bin-dir must be a non-empty directory path");
      }
      options.binDir = resolve(value);
      i += 1;
      continue;
    }
    if (arg.startsWith("--bin-dir=")) {
      const value = arg.slice("--bin-dir=".length);
      if (!value || value.trim() === "") {
        throw new UsageError("--bin-dir must be a non-empty directory path");
      }
      options.binDir = resolve(value);
      continue;
    }
    if (arg === "--repo-root") {
      if (i + 1 >= argv.length) {
        throw new UsageError("Missing value for --repo-root");
      }
      const value = argv[i + 1];
      if (!value || value.trim() === "") {
        throw new UsageError("--repo-root must be a non-empty directory path");
      }
      options.repoRoot = resolve(value);
      i += 1;
      continue;
    }
    if (arg.startsWith("--repo-root=")) {
      const value = arg.slice("--repo-root=".length);
      if (!value || value.trim() === "") {
        throw new UsageError("--repo-root must be a non-empty directory path");
      }
      options.repoRoot = resolve(value);
      continue;
    }
    throw new UsageError(`Unknown argument: ${arg}`);
  }

  if (!options.help) {
    if (!existsSync(options.repoRoot) || !statSync(options.repoRoot).isDirectory()) {
      throw new UsageError(`--repo-root directory does not exist: ${options.repoRoot}`);
    }
  }

  return options;
}

function isExecutableFile(candidate) {
  try {
    if (!statSync(candidate).isFile()) return false;
    accessSync(candidate, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function locateBinary(name, binDir) {
  if (binDir !== null) {
    const candidate = join(binDir, name);
    if (isExecutableFile(candidate)) {
      return { found: true, path: candidate, source: "bin-dir" };
    }
    return { found: false, path: null, source: "missing" };
  }

  const pathEnv = process.env.PATH ?? "";
  for (const dir of pathEnv.split(delimiter)) {
    if (!dir) continue;
    const candidate = join(dir, name);
    if (isExecutableFile(candidate)) {
      return { found: true, path: candidate, source: "path" };
    }
  }
  return { found: false, path: null, source: "missing" };
}

function createIsolatedEnv(isolatedRoot, extra = {}) {
  const helmCacheDir = join(isolatedRoot, "helm-cache");
  const helmConfigDir = join(isolatedRoot, "helm-config");
  const helmDataDir = join(isolatedRoot, "helm-data");
  const helmPluginsDir = join(isolatedRoot, "helm-plugins");
  const xdgConfigDir = join(isolatedRoot, "xdg-config");
  const xdgDataDir = join(isolatedRoot, "xdg-data");
  for (const dir of [
    helmCacheDir,
    helmConfigDir,
    helmDataDir,
    helmPluginsDir,
    xdgConfigDir,
    xdgDataDir,
  ]) {
    mkdirSync(dir, { recursive: true });
  }
  return {
    HOME: isolatedRoot,
    XDG_CONFIG_HOME: xdgConfigDir,
    XDG_DATA_HOME: xdgDataDir,
    // Point kubeconfig to a nonexistent file so no real cluster can ever be contacted.
    KUBECONFIG: join(isolatedRoot, "nonexistent-kubeconfig"),
    HELM_CACHE_HOME: helmCacheDir,
    HELM_CONFIG_HOME: helmConfigDir,
    HELM_DATA_HOME: helmDataDir,
    HELM_PLUGINS: helmPluginsDir,
    NO_PROXY: "*",
    ...extra,
  };
}

function runCommand(binaryPath, args, env) {
  return spawnSync(binaryPath, args, {
    encoding: "utf8",
    env,
    timeout: COMMAND_TIMEOUT_MS,
    maxBuffer: 16 * 1024 * 1024,
  });
}

function firstErrorLine(res) {
  if (res.error) return res.error.message;
  const text = (res.stderr || res.stdout || "").trim();
  if (!text) return `exit status ${res.status ?? "unknown"}`;
  return text.split(/\r?\n/).slice(0, 6).join(" | ");
}

// --- Strict minimal YAML subset parser for rendered Kubernetes manifests ---

function stripInlineComment(raw) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (inDouble) {
      if (ch === "\\") {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'" && raw[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "#" && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i).trimEnd();
    }
  }
  return raw.trimEnd();
}

function parseScalar(raw) {
  const s = stripInlineComment(raw).trim();
  if (s === "" || s === "null" || s === "~") return null;
  if (s === "true") return true;
  if (s === "false") return false;
  if (s === "{}") return {};
  if (s === "[]") return [];
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    return inner === "" ? [] : inner.split(",").map((part) => parseScalar(part));
  }
  if (s.startsWith('"') && s.endsWith('"')) {
    return JSON.parse(s);
  }
  if (s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (/^-?(?:0|[1-9]\d*)$/.test(s)) return Number.parseInt(s, 10);
  if (/^-?(?:0|[1-9]\d*)\.\d+$/.test(s)) return Number.parseFloat(s);
  return s;
}

function splitKeyValue(text) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (inDouble) {
      if (ch === "\\") {
        i += 1;
        continue;
      }
      if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'" && text[i + 1] === "'") {
        i += 1;
        continue;
      }
      if (ch === "'") inSingle = false;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === ":") {
      const next = text[i + 1];
      if (next === undefined || next === " " || next === "\t") {
        const keyRaw = text.slice(0, i).trim();
        const key = String(parseScalar(keyRaw));
        const rest = text.slice(i + 1).trim();
        return { key, rest };
      }
    }
  }
  return null;
}

function parseYamlDoc(docText) {
  const rawLines = docText.split(/\r?\n/);
  const lines = rawLines.map((text, idx) => {
    const trimmed = text.trim();
    const isBlankOrComment = trimmed === "" || trimmed.startsWith("#");
    const indent = text.match(/^(\s*)/)[1].length;
    return { text, trimmed, indent, isBlankOrComment, lineNo: idx + 1 };
  });

  let pos = 0;

  function skipIgnored() {
    while (pos < lines.length && lines[pos].isBlankOrComment) pos += 1;
  }

  function parseBlockScalar(parentIndent, style) {
    const chomp = style.endsWith("-") ? "strip" : style.endsWith("+") ? "keep" : "clip";
    const folded = style.startsWith(">");
    const collected = [];
    let blockIndent = null;
    while (pos < lines.length) {
      const line = lines[pos];
      if (line.trimmed === "") {
        collected.push("");
        pos += 1;
        continue;
      }
      if (blockIndent === null) {
        if (line.indent <= parentIndent) break;
        blockIndent = line.indent;
      } else if (line.indent < blockIndent) {
        break;
      }
      collected.push(line.text.slice(blockIndent));
      pos += 1;
    }
    while (chomp !== "keep" && collected.length > 0 && collected[collected.length - 1] === "") {
      collected.pop();
    }
    const joined = folded ? collected.join(" ") : collected.join("\n");
    return chomp === "strip" ? joined : `${joined}\n`;
  }

  function parseNode(expectedIndent) {
    skipIgnored();
    if (pos >= lines.length) return null;
    const line = lines[pos];
    if (line.indent < expectedIndent) return null;
    if (line.trimmed === "-" || line.trimmed.startsWith("- ")) {
      return parseSequence(line.indent);
    }
    return parseMapping(line.indent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (pos < lines.length) {
      skipIgnored();
      if (pos >= lines.length) break;
      const line = lines[pos];
      if (line.indent < seqIndent) break;
      if (line.indent !== seqIndent || !(line.trimmed === "-" || line.trimmed.startsWith("- "))) {
        break;
      }
      const afterDash = line.trimmed === "-" ? "" : line.trimmed.slice(2);
      const afterDashTrimmed = afterDash.trim();
      pos += 1;

      if (afterDashTrimmed === "") {
        skipIgnored();
        if (pos < lines.length && lines[pos].indent > seqIndent) {
          arr.push(parseNode(lines[pos].indent));
        } else {
          arr.push(null);
        }
        continue;
      }

      if (/^[|>][+-]?$/.test(afterDashTrimmed)) {
        arr.push(parseBlockScalar(seqIndent, afterDashTrimmed));
        continue;
      }

      const kv = splitKeyValue(afterDash);
      if (kv) {
        const itemIndent = seqIndent + 2;
        const obj = {};
        if (kv.rest === "") {
          skipIgnored();
          if (pos < lines.length && lines[pos].indent >= itemIndent) {
            obj[kv.key] = parseNode(lines[pos].indent);
          } else {
            obj[kv.key] = null;
          }
        } else if (/^[|>][+-]?$/.test(kv.rest)) {
          obj[kv.key] = parseBlockScalar(seqIndent, kv.rest);
        } else {
          obj[kv.key] = parseScalar(kv.rest);
        }
        while (pos < lines.length) {
          skipIgnored();
          if (pos >= lines.length) break;
          const next = lines[pos];
          if (next.indent < itemIndent) break;
          if (next.indent === seqIndent && (next.trimmed === "-" || next.trimmed.startsWith("- "))) {
            break;
          }
          const subKv = splitKeyValue(next.trimmed);
          assertCondition(subKv !== null, `Invalid YAML mapping line ${next.lineNo}: ${next.text}`);
          assertCondition(
            !Object.hasOwn(obj, subKv.key),
            `Duplicate YAML key "${subKv.key}" at line ${next.lineNo}`,
          );
          pos += 1;
          if (subKv.rest === "") {
            skipIgnored();
            if (
              pos < lines.length &&
              (lines[pos].indent > next.indent ||
                (lines[pos].indent === next.indent &&
                  (lines[pos].trimmed === "-" || lines[pos].trimmed.startsWith("- "))))
            ) {
              obj[subKv.key] = parseNode(lines[pos].indent);
            } else {
              obj[subKv.key] = null;
            }
          } else if (/^[|>][+-]?$/.test(subKv.rest)) {
            obj[subKv.key] = parseBlockScalar(next.indent, subKv.rest);
          } else {
            obj[subKv.key] = parseScalar(subKv.rest);
          }
        }
        arr.push(obj);
        continue;
      }

      arr.push(parseScalar(afterDashTrimmed));
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (pos < lines.length) {
      skipIgnored();
      if (pos >= lines.length) break;
      const line = lines[pos];
      if (line.indent < mapIndent) break;
      assertCondition(
        line.indent === mapIndent,
        `Unexpected indentation at line ${line.lineNo}: ${line.text}`,
      );
      if (line.trimmed === "-" || line.trimmed.startsWith("- ")) break;
      const kv = splitKeyValue(line.trimmed);
      assertCondition(kv !== null, `Invalid YAML mapping line ${line.lineNo}: ${line.text}`);
      assertCondition(
        !Object.hasOwn(obj, kv.key),
        `Duplicate YAML key "${kv.key}" at line ${line.lineNo}`,
      );
      pos += 1;
      if (kv.rest === "") {
        skipIgnored();
        if (
          pos < lines.length &&
          (lines[pos].indent > mapIndent ||
            (lines[pos].indent === mapIndent &&
              (lines[pos].trimmed === "-" || lines[pos].trimmed.startsWith("- "))))
        ) {
          obj[kv.key] = parseNode(lines[pos].indent);
        } else {
          obj[kv.key] = null;
        }
      } else if (/^[|>][+-]?$/.test(kv.rest)) {
        obj[kv.key] = parseBlockScalar(mapIndent, kv.rest);
      } else {
        obj[kv.key] = parseScalar(kv.rest);
      }
    }
    return obj;
  }

  skipIgnored();
  if (pos >= lines.length) return null;
  return parseNode(lines[pos].indent);
}

function parseYamlDocs(yamlText) {
  const chunks = yamlText.split(/^---\s*$/m);
  const docs = [];
  for (const chunk of chunks) {
    const parsed = parseYamlDoc(chunk);
    if (parsed !== null) {
      docs.push(parsed);
    }
  }
  return docs;
}

function singleByKind(docs, kind, label) {
  const matches = docs.filter((doc) => doc.kind === kind);
  assertCondition(
    matches.length === 1,
    `${label}: expected exactly 1 ${kind}, got ${matches.length}`,
  );
  return matches[0];
}

function assertSubset(superset, subset, label) {
  for (const [k, v] of Object.entries(subset ?? {})) {
    assertCondition(
      superset?.[k] === v,
      `${label}: expected ${k}=${JSON.stringify(v)}, got ${JSON.stringify(superset?.[k])}`,
    );
  }
}

function assertDeepEqual(actual, expected, message) {
  assertCondition(
    isDeepStrictEqual(actual, expected),
    `${message}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
  );
}

function assertNoSecretLeaks(docs, label) {
  for (const doc of docs) {
    assertCondition(doc.kind !== "Secret", `${label}: must not render Secret manifests`);
  }
  const deployments = docs.filter((doc) => doc.kind === "Deployment");
  for (const deployment of deployments) {
    for (const container of deployment.spec?.template?.spec?.containers ?? []) {
      assertCondition(
        !container.envFrom || container.envFrom.length === 0,
        `${label}: container must not use wildcard envFrom`,
      );
      for (const entry of container.env ?? []) {
        if (EXPECTED_SECRET_KEYS.includes(entry.name)) {
          assertCondition(
            !Object.hasOwn(entry, "value"),
            `${label}: secret env ${entry.name} must not inline a value`,
          );
          assertCondition(
            entry.valueFrom?.secretKeyRef?.name && entry.valueFrom.secretKeyRef.name !== "*",
            `${label}: secret env ${entry.name} must reference a concrete Secret name`,
          );
        }
        if (Object.hasOwn(entry, "value")) {
          assertCondition(
            typeof entry.value === "string",
            `${label}: env ${entry.name} value must be a string`,
          );
        }
      }
    }
  }
}

function assertHardenedWorkload(deployment, { label, expectedSecretName }) {
  assertCondition(deployment.apiVersion === "apps/v1", `${label}: Deployment apiVersion must be apps/v1`);
  assertCondition(deployment.spec?.replicas === 1, `${label}: replicas must be 1`);
  assertCondition(deployment.spec?.strategy?.type === "Recreate", `${label}: strategy.type must be Recreate`);

  const podSpec = deployment.spec?.template?.spec;
  assertCondition(Boolean(podSpec), `${label}: missing spec.template.spec`);
  assertCondition(
    podSpec.automountServiceAccountToken === false,
    `${label}: automountServiceAccountToken must be false`,
  );

  // Pod-level restricted PSS
  assertCondition(podSpec.securityContext?.runAsNonRoot === true, `${label}: pod runAsNonRoot must be true`);
  assertCondition(podSpec.securityContext?.runAsUser > 0, `${label}: pod runAsUser must be > 0`);
  assertCondition(podSpec.securityContext?.runAsGroup > 0, `${label}: pod runAsGroup must be > 0`);
  assertCondition(podSpec.securityContext?.fsGroup > 0, `${label}: pod fsGroup must be > 0`);
  assertCondition(
    podSpec.securityContext?.seccompProfile?.type === "RuntimeDefault",
    `${label}: pod seccompProfile must be RuntimeDefault`,
  );

  assertSubset(
    deployment.spec?.template?.metadata?.labels,
    deployment.spec?.selector?.matchLabels,
    `${label}: Deployment selector`,
  );

  assertCondition(podSpec.containers?.length === 1, `${label}: expected exactly 1 container`);
  const container = podSpec.containers[0];

  // Container-level restricted PSS
  assertCondition(
    container.securityContext?.allowPrivilegeEscalation === false,
    `${label}: allowPrivilegeEscalation must be false`,
  );
  assertCondition(
    container.securityContext?.readOnlyRootFilesystem === true,
    `${label}: readOnlyRootFilesystem must be true`,
  );
  assertDeepEqual(
    container.securityContext?.capabilities?.drop,
    ["ALL"],
    `${label}: capabilities.drop must be ["ALL"]`,
  );
  assertCondition(
    container.securityContext?.seccompProfile?.type === "RuntimeDefault",
    `${label}: container seccompProfile must be RuntimeDefault`,
  );

  // Resource requests & limits
  assertCondition(Boolean(container.resources?.requests?.cpu), `${label}: missing resources.requests.cpu`);
  assertCondition(Boolean(container.resources?.requests?.memory), `${label}: missing resources.requests.memory`);
  assertCondition(Boolean(container.resources?.limits?.cpu), `${label}: missing resources.limits.cpu`);
  assertCondition(Boolean(container.resources?.limits?.memory), `${label}: missing resources.limits.memory`);

  // Probes
  const port = container.ports?.[0];
  assertCondition(port?.name === "http" && port?.containerPort === 4040, `${label}: expected http port 4040`);
  assertCondition(
    container.readinessProbe?.httpGet?.path === "/health" &&
      container.readinessProbe?.httpGet?.port === "http",
    `${label}: readinessProbe must target /health on http`,
  );
  assertCondition(
    container.livenessProbe?.httpGet?.path === "/health" &&
      container.livenessProbe?.httpGet?.port === "http",
    `${label}: livenessProbe must target /health on http`,
  );

  // Writable killswitch emptyDir matches LUREGATE_KILL_SWITCH_FILE
  const ksVolume = (podSpec.volumes ?? []).find((v) => v.name === "killswitch");
  assertDeepEqual(ksVolume?.emptyDir, {}, `${label}: killswitch volume must be emptyDir: {}`);
  const ksMount = (container.volumeMounts ?? []).find((m) => m.name === "killswitch");
  assertCondition(ksMount?.mountPath === "/run/luregate", `${label}: killswitch mountPath must be /run/luregate`);

  const envByName = new Map((container.env ?? []).map((entry) => [entry.name, entry]));
  assertCondition(
    envByName.get("LUREGATE_KILL_SWITCH_FILE")?.value === "/run/luregate/DISABLE",
    `${label}: LUREGATE_KILL_SWITCH_FILE must be /run/luregate/DISABLE`,
  );
  assertCondition(
    envByName.get("LUREGATE_LOCAL_INBOX")?.value === "false",
    `${label}: LUREGATE_LOCAL_INBOX must be "false"`,
  );

  if (expectedSecretName === null) {
    for (const key of EXPECTED_SECRET_KEYS) {
      assertCondition(
        !envByName.has(key),
        `${label}: ${key} must be omitted when existingSecret is empty`,
      );
    }
  } else {
    for (const key of EXPECTED_SECRET_KEYS) {
      const entry = envByName.get(key);
      assertCondition(Boolean(entry), `${label}: missing env ${key}`);
      assertCondition(!Object.hasOwn(entry, "value"), `${label}: ${key} must not inline value`);
      assertDeepEqual(
        entry.valueFrom?.secretKeyRef,
        { name: expectedSecretName, key, optional: true },
        `${label}: ${key} secretKeyRef mismatch`,
      );
    }
  }
}

function assertServiceAndNetpol(deployment, service, netpol, label) {
  const podLabels = deployment.spec.template.metadata.labels;
  assertCondition(service.apiVersion === "v1", `${label}: Service apiVersion must be v1`);
  assertCondition(service.spec?.type === "ClusterIP", `${label}: Service type must be ClusterIP`);
  assertCondition(service.spec?.ports?.length === 1, `${label}: Service must expose 1 port`);
  assertCondition(service.spec.ports[0].port === 4040, `${label}: Service port must be 4040`);
  assertCondition(service.spec.ports[0].targetPort === "http", `${label}: Service targetPort must be http`);
  assertSubset(podLabels, service.spec.selector, `${label}: Service selector`);

  assertCondition(
    netpol.apiVersion === "networking.k8s.io/v1",
    `${label}: NetworkPolicy apiVersion must be networking.k8s.io/v1`,
  );
  assertSubset(podLabels, netpol.spec?.podSelector?.matchLabels, `${label}: NetworkPolicy podSelector`);
  assertDeepEqual(netpol.spec?.policyTypes, ["Ingress", "Egress"], `${label}: NetworkPolicy policyTypes`);
  assertCondition(netpol.spec?.ingress?.length === 1, `${label}: NetworkPolicy must have 1 ingress rule`);
  assertDeepEqual(
    netpol.spec.ingress[0].ports,
    [{ protocol: "TCP", port: 4040 }],
    `${label}: NetworkPolicy ingress port`,
  );
  const dnsRule = (netpol.spec?.egress ?? []).find(
    (rule) =>
      rule.ports?.some((p) => p.port === 53 && p.protocol === "UDP") &&
      rule.ports?.some((p) => p.port === 53 && p.protocol === "TCP"),
  );
  assertCondition(Boolean(dnsRule), `${label}: NetworkPolicy must allow DNS egress`);
}

function assertRenderedIngress(ingress, service, label) {
  assertCondition(
    ingress.apiVersion === "networking.k8s.io/v1",
    `${label}: Ingress apiVersion must be networking.k8s.io/v1`,
  );
  const annotations = ingress.metadata?.annotations ?? {};
  assertCondition(
    annotations["nginx.ingress.kubernetes.io/enable-access-log"] === "false",
    `${label}: enable-access-log must be "false"`,
  );
  assertCondition(
    annotations["nginx.ingress.kubernetes.io/proxy-buffering"] === "off",
    `${label}: proxy-buffering must be "off"`,
  );
  for (const key of ["proxy-connect-timeout", "proxy-send-timeout", "proxy-read-timeout"]) {
    assertCondition(
      annotations[`nginx.ingress.kubernetes.io/${key}`] === "5",
      `${label}: ${key} must be "5"`,
    );
  }

  const serverSnippet = annotations["nginx.ingress.kubernetes.io/server-snippet"] ?? "";
  const denyBlocks = [];
  for (const match of serverSnippet.matchAll(/location\s+~\*\s+(\S+)\s*\{([^}]*)\}/g)) {
    const [, pattern, body] = match;
    denyBlocks.push({
      pattern,
      regex: new RegExp(pattern, "i"),
      accessLogOff: /\baccess_log\s+off;/.test(body),
      noStore: /add_header\s+Cache-Control\s+"no-store"\s+always;/.test(body),
      status: /\breturn\s+403;/.test(body) ? 403 : null,
    });
  }
  for (const expected of EXPECTED_DENY_PATTERNS) {
    const block = denyBlocks.find((b) => b.pattern === expected);
    assertCondition(Boolean(block), `${label}: missing deny block ${expected}`);
    assertCondition(block.status === 403, `${label}: ${expected} must return 403`);
    assertCondition(block.accessLogOff, `${label}: ${expected} must disable access_log`);
    assertCondition(block.noStore, `${label}: ${expected} must set Cache-Control "no-store" always`);
  }
  for (const path of PRIVATE_ROUTES) {
    assertCondition(
      denyBlocks.some((b) => b.regex.test(path)),
      `${label}: ingress must deny private route ${path}`,
    );
  }
  for (const path of PUBLIC_DECOY_ROUTES) {
    assertCondition(
      !denyBlocks.some((b) => b.regex.test(path)),
      `${label}: ingress must preserve public decoy route ${path}`,
    );
  }
  for (const path of UNROUTED_NON_DECOY_ROUTES) {
    assertCondition(
      !denyBlocks.some((b) => b.regex.test(path)),
      `${label}: ingress must not false-match ${path}`,
    );
  }

  const cfgSnippet = annotations["nginx.ingress.kubernetes.io/configuration-snippet"] ?? "";
  assertCondition(/\baccess_log\s+off;/.test(cfgSnippet), `${label}: configuration-snippet must disable access_log`);
  assertCondition(/\bproxy_cache\s+off;/.test(cfgSnippet), `${label}: configuration-snippet must disable proxy_cache`);
  assertCondition(
    /proxy_set_header\s+X-Luregate-Public-Proxy\s+"1";/.test(cfgSnippet),
    `${label}: configuration-snippet must set X-Luregate-Public-Proxy "1"`,
  );
  for (const header of STRIPPED_HEADERS) {
    assertCondition(
      new RegExp(`proxy_set_header\\s+${header}\\s+"";`).test(cfgSnippet),
      `${label}: configuration-snippet must strip header ${header}`,
    );
  }
  assertCondition(
    /proxy_hide_header\s+Set-Cookie;/.test(cfgSnippet),
    `${label}: configuration-snippet must hide Set-Cookie`,
  );
  assertCondition(
    /add_header\s+Cache-Control\s+"no-store"\s+always;/.test(cfgSnippet),
    `${label}: configuration-snippet must set Cache-Control "no-store" always`,
  );

  const rules = ingress.spec?.rules ?? [];
  assertCondition(rules.length === 1, `${label}: expected exactly 1 ingress rule`);
  const paths = rules[0].http?.paths ?? [];
  assertCondition(paths.length === 1, `${label}: expected exactly 1 ingress path`);
  assertCondition(paths[0].path === "/decoy/", `${label}: ingress path must be /decoy/`);
  assertDeepEqual(
    paths[0].backend?.service,
    { name: service.metadata.name, port: { number: 4040 } },
    `${label}: ingress backend service mismatch`,
  );
}

function recordCheck(checks, id, tool, fn) {
  try {
    const outcome = fn();
    checks.push({
      id,
      tool,
      status: "pass",
      message: outcome?.message ?? "ok",
      ...(outcome?.details ? { details: outcome.details } : {}),
    });
  } catch (err) {
    checks.push({
      id,
      tool,
      status: "fail",
      message: err instanceof Error ? err.message : String(err),
      ...(err instanceof CheckFailure && err.details ? { details: err.details } : {}),
    });
  }
}

function skipToolChecks(checks, tool, reason, checkIds) {
  for (const id of checkIds) {
    checks.push({ id, tool, status: "skipped", message: reason });
  }
}

function validateCaddy(toolInfo, repoRoot, isolatedRoot, isolatedEnv, checks) {
  const checkIds = ["caddy.validate", "caddy.adapt_security"];
  if (!toolInfo.found) {
    skipToolChecks(checks, "caddy", "caddy binary not found", checkIds);
    return;
  }

  const verRes = runCommand(toolInfo.path, ["version"], isolatedEnv);
  if (verRes.error || verRes.status !== 0) {
    toolInfo.version = null;
    const msg = `caddy version failed: ${firstErrorLine(verRes)}`;
    checks.push({ id: "caddy.validate", tool: "caddy", status: "fail", message: msg });
    checks.push({ id: "caddy.adapt_security", tool: "caddy", status: "skipped", message: "caddy version failed" });
    return;
  }
  toolInfo.version = (verRes.stdout || verRes.stderr).trim().split(/\r?\n/)[0];

  const caddyDir = join(repoRoot, "kits/caddy");
  const snippetFile = join(caddyDir, "Caddyfile.decoy");
  const standaloneFile = join(caddyDir, "Caddyfile");
  const isSnippet = existsSync(snippetFile);
  const sourceConfig = isSnippet ? snippetFile : standaloneFile;

  if (!existsSync(sourceConfig)) {
    checks.push({
      id: "caddy.validate",
      tool: "caddy",
      status: "fail",
      message: `Missing Caddy config (checked Caddyfile.decoy and Caddyfile under ${caddyDir})`,
    });
    checks.push({
      id: "caddy.adapt_security",
      tool: "caddy",
      status: "skipped",
      message: "Caddy config missing",
    });
    return;
  }

  const caddyEnv = {
    ...isolatedEnv,
    LUREGATE_DECOY_UPSTREAM: "127.0.0.1:4040",
  };
  let targetConfig = sourceConfig;
  if (isSnippet) {
    const caddyWorkDir = join(isolatedRoot, "caddy");
    mkdirSync(caddyWorkDir, { recursive: true });
    targetConfig = join(caddyWorkDir, "Caddyfile");
    writeFileSync(
      targetConfig,
      [
        "{",
        "\tauto_https off",
        "\tadmin off",
        "}",
        "",
        `import ${snippetFile}`,
        "",
        "http://127.0.0.1:18080 {",
        "\timport luregate_decoy",
        "\thandle {",
        "\t\treverse_proxy 127.0.0.1:19000",
        "\t}",
        "}",
        "",
      ].join("\n"),
      "utf8",
    );
  }

  let validated = false;
  recordCheck(checks, "caddy.validate", "caddy", () => {
    const res = runCommand(
      toolInfo.path,
      ["validate", "--config", targetConfig, "--adapter", "caddyfile"],
      caddyEnv,
    );
    assertCondition(
      !res.error && res.status === 0,
      `caddy validate failed: ${firstErrorLine(res)}`,
    );
    validated = true;
    return {
      message: `validated ${isSnippet ? "kits/caddy/Caddyfile.decoy (via wrapper Caddyfile)" : "kits/caddy/Caddyfile"}`,
    };
  });

  if (!validated) {
    checks.push({
      id: "caddy.adapt_security",
      tool: "caddy",
      status: "skipped",
      message: "skipped because caddy.validate failed",
    });
    return;
  }

  recordCheck(checks, "caddy.adapt_security", "caddy", () => {
    const res = runCommand(
      toolInfo.path,
      ["adapt", "--config", targetConfig, "--adapter", "caddyfile"],
      caddyEnv,
    );
    assertCondition(!res.error && res.status === 0, `caddy adapt failed: ${firstErrorLine(res)}`);
    const adapted = JSON.parse(res.stdout);
    const siteRoutes = adapted?.apps?.http?.servers?.srv0?.routes?.[0]?.handle?.[0]?.routes;
    assertCondition(Array.isArray(siteRoutes) && siteRoutes.length >= 2, "unexpected adapted Caddy route tree");

    const denyHandlers = siteRoutes[0]?.handle?.[0]?.routes?.[0]?.handle ?? [];
    assertCondition(denyHandlers[0]?.log_skip === true, "deny handler must set log_skip: true");
    assertDeepEqual(
      denyHandlers[1]?.response?.set?.["Cache-Control"],
      ["no-store"],
      "deny handler must set Cache-Control: no-store",
    );
    assertCondition(denyHandlers[2]?.status_code === 403, "deny handler must return status 403");

    const decoyHandlers = siteRoutes[1]?.handle?.[0]?.routes?.[0]?.handle ?? [];
    assertCondition(decoyHandlers[0]?.log_skip === true, "decoy handler must set log_skip: true");
    const rp = decoyHandlers[1];
    assertCondition(rp?.handler === "reverse_proxy", "expected reverse_proxy handler for decoy route");
    assertDeepEqual(rp.upstreams, [{ dial: "127.0.0.1:4040" }], "decoy upstream mismatch");
    assertDeepEqual(
      rp.headers?.request?.set?.["X-Luregate-Public-Proxy"],
      ["1"],
      "must set X-Luregate-Public-Proxy header",
    );
    assertDeepEqual(
      rp.headers?.request?.delete,
      STRIPPED_HEADERS,
      "must strip all 8 sensitive request headers",
    );
    assertDeepEqual(rp.headers?.response?.delete, ["Set-Cookie"], "must strip Set-Cookie response header");
    assertDeepEqual(
      rp.headers?.response?.set?.["Cache-Control"],
      ["no-store"],
      "must set Cache-Control: no-store response header",
    );
    for (const key of ["dial_timeout", "read_timeout", "write_timeout", "response_header_timeout"]) {
      assertCondition(rp.transport?.[key] === 5_000_000_000, `transport.${key} must be 5s (5000000000ns)`);
    }

    // Verify private deny regex and public exclusion regex against route corpus
    const denyPattern = siteRoutes[0]?.match?.[0]?.path_regexp?.pattern;
    assertCondition(typeof denyPattern === "string" && denyPattern.startsWith("(?i)"), "missing case-insensitive deny path_regexp");
    const denyRe = new RegExp(denyPattern.slice(4), "i");
    for (const p of [...PRIVATE_ROUTES, "/decoy//metrics", "/decoy///SELF-TEST/"]) {
      assertCondition(denyRe.test(p), `Caddy deny regex must match private route ${p}`);
    }
    for (const p of [...PUBLIC_DECOY_ROUTES, ...UNROUTED_NON_DECOY_ROUTES]) {
      assertCondition(!denyRe.test(p), `Caddy deny regex must not match ${p}`);
    }

    return {
      message: "adapted JSON enforces 403 private/metrics deny, log_skip, 8 stripped headers, no-store, and 5s timeouts",
    };
  });
}

function validateHelm(toolInfo, repoRoot, isolatedEnv, checks) {
  const checkIds = [
    "helm.lint",
    "helm.template_default",
    "helm.template_ingress",
    "helm.template_guards",
    "helm.template_existing_secret",
  ];
  if (!toolInfo.found) {
    skipToolChecks(checks, "helm", "helm binary not found", checkIds);
    return;
  }

  const verRes = runCommand(toolInfo.path, ["version", "--short"], isolatedEnv);
  if (verRes.error || verRes.status !== 0) {
    toolInfo.version = null;
    checks.push({
      id: "helm.lint",
      tool: "helm",
      status: "fail",
      message: `helm version failed: ${firstErrorLine(verRes)}`,
    });
    skipToolChecks(checks, "helm", "helm version failed", checkIds.slice(1));
    return;
  }
  toolInfo.version = (verRes.stdout || verRes.stderr).trim();

  const chartDir = join(repoRoot, "kits/helm/luregate-decoy");
  if (!existsSync(chartDir)) {
    checks.push({
      id: "helm.lint",
      tool: "helm",
      status: "fail",
      message: `Missing Helm chart directory: ${chartDir}`,
    });
    skipToolChecks(checks, "helm", "Helm chart directory missing", checkIds.slice(1));
    return;
  }

  recordCheck(checks, "helm.lint", "helm", () => {
    for (const [label, extraArgs] of [
      ["default", []],
      ["ingress.enabled=true", ["--set", "ingress.enabled=true"]],
    ]) {
      const res = runCommand(toolInfo.path, ["lint", chartDir, "--strict", ...extraArgs], isolatedEnv);
      assertCondition(
        !res.error && res.status === 0,
        `helm lint --strict (${label}) failed: ${firstErrorLine(res)}`,
      );
    }
    return { message: "helm lint --strict passed for default and ingress-enabled values" };
  });

  recordCheck(checks, "helm.template_default", "helm", () => {
    const res = runCommand(
      toolInfo.path,
      ["template", "luregate-decoy", chartDir, "--namespace", "custom-ns"],
      isolatedEnv,
    );
    assertCondition(!res.error && res.status === 0, `helm template failed: ${firstErrorLine(res)}`);
    const docs = parseYamlDocs(res.stdout);
    assertDeepEqual(
      docs.map((d) => d.kind).sort(),
      ["Deployment", "NetworkPolicy", "Service"],
      "helm default template must render Deployment, NetworkPolicy, and Service only",
    );
    assertNoSecretLeaks(docs, "helm default");
    const deployment = singleByKind(docs, "Deployment", "helm default");
    const service = singleByKind(docs, "Service", "helm default");
    const netpol = singleByKind(docs, "NetworkPolicy", "helm default");
    assertHardenedWorkload(deployment, { label: "helm default", expectedSecretName: null });
    assertServiceAndNetpol(deployment, service, netpol, "helm default");
    return {
      message: "default render verified (non-root, readOnlyRootFilesystem, dropped ALL caps, resource limits, no secret leaks)",
    };
  });

  recordCheck(checks, "helm.template_ingress", "helm", () => {
    const res = runCommand(
      toolInfo.path,
      ["template", "luregate-decoy", chartDir, "--set", "ingress.enabled=true"],
      isolatedEnv,
    );
    assertCondition(
      !res.error && res.status === 0,
      `helm template (ingress.enabled=true) failed: ${firstErrorLine(res)}`,
    );
    const docs = parseYamlDocs(res.stdout);
    assertDeepEqual(
      docs.map((d) => d.kind).sort(),
      ["Deployment", "Ingress", "NetworkPolicy", "Service"],
      "helm ingress template must render Deployment, Ingress, NetworkPolicy, and Service",
    );
    assertNoSecretLeaks(docs, "helm ingress");
    const service = singleByKind(docs, "Service", "helm ingress");
    const ingress = singleByKind(docs, "Ingress", "helm ingress");
    assertRenderedIngress(ingress, service, "helm ingress");
    return {
      message: "ingress render enforces private /metrics & control route 403 deny, header stripping, no-store, and 5s timeouts",
    };
  });

  recordCheck(checks, "helm.template_guards", "helm", () => {
    const replicaRes = runCommand(
      toolInfo.path,
      ["template", "luregate-decoy", chartDir, "--set", "replicaCount=2"],
      isolatedEnv,
    );
    assertCondition(
      replicaRes.status !== 0 && /replicaCount:\s*1/.test(replicaRes.stderr || replicaRes.stdout),
      "helm template must reject replicaCount=2",
    );

    const metricsPathRes = runCommand(
      toolInfo.path,
      [
        "template",
        "luregate-decoy",
        chartDir,
        "--set",
        "ingress.enabled=true",
        "--set",
        "ingress.hosts[0].paths[0].path=/metrics",
      ],
      isolatedEnv,
    );
    assertCondition(
      metricsPathRes.status !== 0 &&
        /private Luregate Decoy or internal route/.test(metricsPathRes.stderr || metricsPathRes.stdout),
      "helm template must reject private /metrics ingress path",
    );
    return { message: "chart guards reject replicaCount=2 and private /metrics ingress path" };
  });

  recordCheck(checks, "helm.template_existing_secret", "helm", () => {
    const res = runCommand(
      toolInfo.path,
      ["template", "luregate-decoy", chartDir, "--set", "existingSecret=luregate-decoy-secrets"],
      isolatedEnv,
    );
    assertCondition(
      !res.error && res.status === 0,
      `helm template (existingSecret) failed: ${firstErrorLine(res)}`,
    );
    const docs = parseYamlDocs(res.stdout);
    assertNoSecretLeaks(docs, "helm existingSecret");
    const deployment = singleByKind(docs, "Deployment", "helm existingSecret");
    assertHardenedWorkload(deployment, {
      label: "helm existingSecret",
      expectedSecretName: "luregate-decoy-secrets",
    });
    return { message: "existingSecret uses secretKeyRef only with zero inline values or Secret manifests" };
  });
}

function validateKubectl(toolInfo, repoRoot, isolatedRoot, isolatedEnv, checks) {
  const offlineCheckIds = [
    "kubectl.kustomize_default",
    "kubectl.kustomize_ingress_overlay",
    "kubectl.secret_example",
  ];
  const clusterCheckId = "kubectl.cluster_schema";

  if (!toolInfo.found) {
    skipToolChecks(checks, "kubectl", "kubectl binary not found", [
      ...offlineCheckIds,
      clusterCheckId,
    ]);
    return;
  }

  const verRes = runCommand(toolInfo.path, ["version", "--client", "-o", "json"], isolatedEnv);
  if (verRes.error || verRes.status !== 0) {
    toolInfo.version = null;
    checks.push({
      id: "kubectl.kustomize_default",
      tool: "kubectl",
      status: "fail",
      message: `kubectl version --client failed: ${firstErrorLine(verRes)}`,
    });
    skipToolChecks(checks, "kubectl", "kubectl version --client failed", [
      ...offlineCheckIds.slice(1),
      clusterCheckId,
    ]);
    return;
  }
  try {
    const parsed = JSON.parse(verRes.stdout);
    toolInfo.version = `kubectl ${parsed.clientVersion?.gitVersion ?? "unknown"} / kustomize ${parsed.kustomizeVersion ?? "unknown"}`;
  } catch {
    toolInfo.version = (verRes.stdout || verRes.stderr).trim().replace(/\s+/g, " ");
  }

  const k8sDir = join(repoRoot, "kits/kubernetes");
  if (!existsSync(k8sDir)) {
    checks.push({
      id: "kubectl.kustomize_default",
      tool: "kubectl",
      status: "fail",
      message: `Missing Kubernetes kit directory: ${k8sDir}`,
    });
    skipToolChecks(checks, "kubectl", "Kubernetes kit directory missing", [
      ...offlineCheckIds.slice(1),
      clusterCheckId,
    ]);
    return;
  }

  recordCheck(checks, "kubectl.kustomize_default", "kubectl", () => {
    const res = runCommand(toolInfo.path, ["kustomize", k8sDir], isolatedEnv);
    assertCondition(!res.error && res.status === 0, `kubectl kustomize failed: ${firstErrorLine(res)}`);
    const docs = parseYamlDocs(res.stdout);
    assertDeepEqual(
      docs.map((d) => d.kind).sort(),
      ["Deployment", "Namespace", "NetworkPolicy", "Service"],
      "kustomize default bundle must render Deployment, Namespace, NetworkPolicy, and Service only",
    );
    assertNoSecretLeaks(docs, "kustomize default");
    const ns = singleByKind(docs, "Namespace", "kustomize default");
    const deployment = singleByKind(docs, "Deployment", "kustomize default");
    const service = singleByKind(docs, "Service", "kustomize default");
    const netpol = singleByKind(docs, "NetworkPolicy", "kustomize default");

    assertCondition(
      ns.metadata?.labels?.["pod-security.kubernetes.io/enforce"] === "restricted" &&
        ns.metadata?.labels?.["pod-security.kubernetes.io/audit"] === "restricted" &&
        ns.metadata?.labels?.["pod-security.kubernetes.io/warn"] === "restricted",
      "kustomize Namespace must enforce/audit/warn restricted Pod Security Standards",
    );
    assertHardenedWorkload(deployment, {
      label: "kustomize default",
      expectedSecretName: "luregate-decoy-secrets",
    });
    assertServiceAndNetpol(deployment, service, netpol, "kustomize default");
    return {
      message: "offline kubectl kustomize verified Namespace (restricted PSS), Deployment, Service, and NetworkPolicy",
    };
  });

  recordCheck(checks, "kubectl.kustomize_ingress_overlay", "kubectl", () => {
    const overlayDir = join(isolatedRoot, "k8s-ingress-overlay");
    cpSync(k8sDir, overlayDir, { recursive: true });
    const kustomizationPath = join(overlayDir, "kustomization.yaml");
    const original = readFileSync(kustomizationPath, "utf8");
    assertCondition(
      original.includes("# - ingress.yaml"),
      "expected commented '# - ingress.yaml' opt-in entry in kustomization.yaml",
    );
    writeFileSync(kustomizationPath, original.replace("# - ingress.yaml", "- ingress.yaml"), "utf8");

    const res = runCommand(toolInfo.path, ["kustomize", overlayDir], isolatedEnv);
    assertCondition(
      !res.error && res.status === 0,
      `kubectl kustomize (ingress overlay) failed: ${firstErrorLine(res)}`,
    );
    const docs = parseYamlDocs(res.stdout);
    assertDeepEqual(
      docs.map((d) => d.kind).sort(),
      ["Deployment", "Ingress", "Namespace", "NetworkPolicy", "Service"],
      "kustomize ingress overlay must render all 5 resources",
    );
    assertNoSecretLeaks(docs, "kustomize ingress overlay");
    const service = singleByKind(docs, "Service", "kustomize ingress overlay");
    const ingress = singleByKind(docs, "Ingress", "kustomize ingress overlay");
    assertRenderedIngress(ingress, service, "kustomize ingress overlay");
    return {
      message: "offline ingress overlay verified private /metrics & control route 403 deny, header stripping, no-store, and 5s timeouts",
    };
  });

  recordCheck(checks, "kubectl.secret_example", "kubectl", () => {
    const kustomizationRaw = readFileSync(join(k8sDir, "kustomization.yaml"), "utf8");
    assertCondition(
      !/^\s*-\s*secret\.example\.yaml\b/m.test(kustomizationRaw),
      "secret.example.yaml must not be included in kustomization.yaml",
    );
    const secretRaw = readFileSync(join(k8sDir, "secret.example.yaml"), "utf8");
    const docs = parseYamlDocs(secretRaw);
    const secret = singleByKind(docs, "Secret", "secret.example.yaml");
    assertCondition(secret.data === undefined, "secret.example.yaml must not contain base64 data:");
    assertDeepEqual(
      Object.keys(secret.stringData ?? {}).sort(),
      [...EXPECTED_SECRET_KEYS].sort(),
      "secret.example.yaml stringData keys",
    );
    for (const key of EXPECTED_SECRET_KEYS) {
      assertCondition(
        secret.stringData[key] === "",
        `secret.example.yaml key ${key} must be empty placeholder`,
      );
    }
    return { message: "secret.example.yaml has empty placeholders only and is excluded from kustomization.yaml" };
  });

  // Never contact a cluster: kubectl apply --dry-run=client still attempts REST discovery
  // against localhost:8080 when no kubeconfig/discovery cache is present.
  checks.push({
    id: clusterCheckId,
    tool: "kubectl",
    status: "skipped",
    message:
      "offline mode: cluster-side kubectl apply/OpenAPI schema validation requires an API server; no cluster was contacted",
  });
}

function summarize(checks) {
  let pass = 0;
  let fail = 0;
  let skipped = 0;
  for (const check of checks) {
    if (check.status === "pass") pass += 1;
    else if (check.status === "fail") fail += 1;
    else skipped += 1;
  }
  return { pass, fail, skipped, total: checks.length };
}

function formatTextReport(report) {
  const lines = [
    "Luregate deploy kits offline validation",
    `Repository: ${report.repoRoot}`,
    `Binary discovery: ${report.binDir ? `bin-dir (${report.binDir})` : "PATH"}`,
    "",
    "Tools:",
  ];
  for (const [name, info] of Object.entries(report.tools)) {
    const label = `${name}:`.padEnd(9);
    if (info.found) {
      lines.push(`  ${label} ${info.version ?? "unknown"} (${info.path})`);
    } else {
      lines.push(`  ${label} not found (skipped)`);
    }
  }
  lines.push("", "Checks:");
  for (const check of report.checks) {
    const badge =
      check.status === "pass"
        ? "[PASS]   "
        : check.status === "fail"
          ? "[FAIL]   "
          : "[SKIPPED]";
    lines.push(`  ${badge} ${check.id}: ${check.message}`);
  }
  lines.push(
    "",
    `Summary: ${report.summary.pass} passed, ${report.summary.fail} failed, ${report.summary.skipped} skipped (${report.summary.total} total)`,
  );
  return `${lines.join("\n")}\n`;
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n\n${usageText()}\n`);
    process.exit(2);
  }

  if (options.help) {
    process.stdout.write(`${usageText()}\n`);
    process.exit(0);
  }

  const tools = {
    caddy: { ...locateBinary("caddy", options.binDir), version: null },
    helm: { ...locateBinary("helm", options.binDir), version: null },
    kubectl: { ...locateBinary("kubectl", options.binDir), version: null },
  };
  const checks = [];
  const isolatedRoot = mkdtempSync(join(tmpdir(), "luregate-validate-deploy-kits-"));

  try {
    const isolatedEnv = createIsolatedEnv(isolatedRoot);
    validateCaddy(tools.caddy, options.repoRoot, isolatedRoot, isolatedEnv, checks);
    validateHelm(tools.helm, options.repoRoot, isolatedEnv, checks);
    validateKubectl(tools.kubectl, options.repoRoot, isolatedRoot, isolatedEnv, checks);
  } finally {
    rmSync(isolatedRoot, { recursive: true, force: true });
  }

  const summary = summarize(checks);
  const report = {
    schema: REPORT_SCHEMA,
    repoRoot: options.repoRoot,
    binDir: options.binDir,
    offline: true,
    status: summary.fail > 0 ? "fail" : "pass",
    summary,
    tools,
    checks,
  };

  if (options.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(formatTextReport(report));
  }

  process.exit(summary.fail > 0 ? 1 : 0);
}

main();
