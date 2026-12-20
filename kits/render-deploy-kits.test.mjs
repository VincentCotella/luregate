import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { after, describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..");
const helmChartPath = join(repoRoot, "kits/helm/luregate-decoy");
const k8sDir = join(repoRoot, "kits/kubernetes");

const REQUIRE_TOOLS = process.env.LUREGATE_REQUIRE_K8S_TOOLS === "1";

const VALID_DIGEST =
  "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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

// Isolated environment: never read user kubeconfig or Helm user config/cache.
const isolatedRoot = mkdtempSync(join(tmpdir(), "luregate-k8s-render-"));
const helmCacheDir = join(isolatedRoot, "helm-cache");
const helmConfigDir = join(isolatedRoot, "helm-config");
const helmDataDir = join(isolatedRoot, "helm-data");
const helmPluginsDir = join(isolatedRoot, "helm-plugins");
mkdirSync(helmCacheDir, { recursive: true });
mkdirSync(helmConfigDir, { recursive: true });
mkdirSync(helmDataDir, { recursive: true });
mkdirSync(helmPluginsDir, { recursive: true });

const isolatedEnv = {
  ...process.env,
  KUBECONFIG: join(isolatedRoot, "nonexistent-kubeconfig"),
  HELM_CACHE_HOME: helmCacheDir,
  HELM_CONFIG_HOME: helmConfigDir,
  HELM_DATA_HOME: helmDataDir,
  HELM_PLUGINS: helmPluginsDir,
};

after(() => {
  rmSync(isolatedRoot, { recursive: true, force: true });
});

function runCli(cmd, args) {
  return spawnSync(cmd, args, { encoding: "utf8", env: isolatedEnv });
}

function detectTool(cmd, versionArgs) {
  const res = runCli(cmd, versionArgs);
  if (res.error || res.status !== 0) {
    return null;
  }
  return (res.stdout || res.stderr).trim();
}

const helmVersion = detectTool("helm", ["version", "--short"]);
const kubectlVersionRaw = detectTool("kubectl", ["version", "--client", "-o", "json"]);
const kubectlVersion = (() => {
  if (!kubectlVersionRaw) return null;
  try {
    const parsed = JSON.parse(kubectlVersionRaw);
    return `kubectl ${parsed.clientVersion?.gitVersion ?? "unknown"} / kustomize ${parsed.kustomizeVersion ?? "unknown"}`;
  } catch {
    return kubectlVersionRaw.replace(/\s+/g, " ");
  }
})();

function skipOrFailMissingTool(t, toolName) {
  const msg = `${toolName} binary not available on PATH — live render validation NOT executed`;
  if (REQUIRE_TOOLS) {
    assert.fail(`${msg} (LUREGATE_REQUIRE_K8S_TOOLS=1)`);
  }
  t.skip(msg);
}

// --- Minimal strict YAML subset parser for rendered Kubernetes manifests ---

function stripInlineComment(raw) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === "'" && !inDouble) {
      if (inSingle && raw[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle) {
      if (ch === '"' && raw[i - 1] !== "\\") {
        inDouble = !inDouble;
      }
    } else if (ch === "#" && !inSingle && !inDouble && (i === 0 || /\s/.test(raw[i - 1]))) {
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
    if (ch === "'" && !inDouble) {
      if (inSingle && text[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && text[i - 1] !== "\\") {
      inDouble = !inDouble;
    } else if (ch === ":" && !inSingle && !inDouble) {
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
          assert.ok(subKv, `Invalid YAML mapping line ${next.lineNo}: ${next.text}`);
          assert.equal(
            Object.hasOwn(obj, subKv.key),
            false,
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
      if (line.indent > mapIndent) {
        assert.fail(`Unexpected indentation at line ${line.lineNo}: ${line.text}`);
      }
      if (line.trimmed === "-" || line.trimmed.startsWith("- ")) break;
      const kv = splitKeyValue(line.trimmed);
      assert.ok(kv, `Invalid YAML mapping line ${line.lineNo}: ${line.text}`);
      assert.equal(
        Object.hasOwn(obj, kv.key),
        false,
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

function byKind(docs, kind) {
  return docs.filter((doc) => doc.kind === kind);
}

function singleByKind(docs, kind) {
  const matches = byKind(docs, kind);
  assert.equal(matches.length, 1, `Expected exactly 1 ${kind}, got ${matches.length}`);
  return matches[0];
}

function assertSubset(superset, subset, label) {
  for (const [k, v] of Object.entries(subset)) {
    assert.equal(
      superset?.[k],
      v,
      `${label}: expected label ${k}=${JSON.stringify(v)}, got ${JSON.stringify(superset?.[k])}`,
    );
  }
}

function assertHardenedWorkload(deployment, { label, expectedSecretName, expectedImage, expectedReplicas = 1 }) {
  assert.equal(deployment.apiVersion, "apps/v1", `${label}: Deployment apiVersion`);
  assert.equal(deployment.spec.replicas, expectedReplicas, `${label}: single replica`);
  assert.equal(deployment.spec.strategy.type, "Recreate", `${label}: Recreate strategy`);

  const podSpec = deployment.spec.template.spec;
  assert.equal(podSpec.automountServiceAccountToken, false, `${label}: automountServiceAccountToken`);

  // Pod-level restricted PSS
  assert.equal(podSpec.securityContext.runAsNonRoot, true);
  assert.ok(podSpec.securityContext.runAsUser > 0);
  assert.ok(podSpec.securityContext.runAsGroup > 0);
  assert.ok(podSpec.securityContext.fsGroup > 0);
  assert.equal(podSpec.securityContext.seccompProfile?.type, "RuntimeDefault");

  // Selector matches pod template labels
  assertSubset(
    deployment.spec.template.metadata.labels,
    deployment.spec.selector.matchLabels,
    `${label}: Deployment selector`,
  );

  assert.equal(podSpec.containers.length, 1, `${label}: single container`);
  const container = podSpec.containers[0];
  if (expectedImage !== undefined) {
    assert.equal(container.image, expectedImage, `${label}: container image`);
  }

  // Container-level restricted PSS
  assert.equal(container.securityContext.allowPrivilegeEscalation, false);
  assert.equal(container.securityContext.readOnlyRootFilesystem, true);
  assert.deepEqual(container.securityContext.capabilities?.drop, ["ALL"]);
  assert.equal(container.securityContext.seccompProfile?.type, "RuntimeDefault");

  // Probes target named http port on /health
  assert.equal(container.ports[0].name, "http");
  assert.equal(container.ports[0].containerPort, 4040);
  assert.equal(container.ports[0].protocol, "TCP");
  assert.equal(container.readinessProbe.httpGet.path, "/health");
  assert.equal(container.readinessProbe.httpGet.port, "http");
  assert.equal(container.livenessProbe.httpGet.path, "/health");
  assert.equal(container.livenessProbe.httpGet.port, "http");

  // Resources defined
  assert.ok(container.resources?.requests?.cpu);
  assert.ok(container.resources?.requests?.memory);
  assert.ok(container.resources?.limits?.cpu);
  assert.ok(container.resources?.limits?.memory);

  // Kill-switch writable emptyDir matches LUREGATE_KILL_SWITCH_FILE
  const ksVolume = podSpec.volumes.find((v) => v.name === "killswitch");
  assert.deepEqual(ksVolume?.emptyDir, {}, `${label}: killswitch emptyDir`);
  const ksMount = container.volumeMounts.find((m) => m.name === "killswitch");
  assert.equal(ksMount?.mountPath, "/run/luregate");

  const envByName = new Map(container.env.map((entry) => [entry.name, entry]));
  for (const entry of container.env) {
    if (Object.hasOwn(entry, "value")) {
      assert.equal(typeof entry.value, "string", `${label}: env ${entry.name} must be string`);
    }
  }
  assert.equal(envByName.get("LUREGATE_KILL_SWITCH_FILE")?.value, "/run/luregate/DISABLE");
  assert.equal(envByName.get("LUREGATE_LOCAL_INBOX")?.value, "false");
  assert.equal(envByName.get("PORT")?.value, "4040");

  if (expectedSecretName === null) {
    for (const key of EXPECTED_SECRET_KEYS) {
      assert.equal(envByName.has(key), false, `${label}: ${key} must be omitted without existingSecret`);
    }
  } else {
    for (const key of EXPECTED_SECRET_KEYS) {
      const entry = envByName.get(key);
      assert.ok(entry, `${label}: missing env ${key}`);
      assert.equal(Object.hasOwn(entry, "value"), false, `${label}: ${key} must not inline value`);
      assert.deepEqual(entry.valueFrom?.secretKeyRef, {
        name: expectedSecretName,
        key,
        optional: true,
      });
    }
  }
}

function assertServiceAndNetpol(deployment, service, netpol, { label, expectedServicePort = 4040 }) {
  const podLabels = deployment.spec.template.metadata.labels;
  const containerPort = deployment.spec.template.spec.containers[0].ports[0];

  assert.equal(service.apiVersion, "v1");
  assert.equal(service.spec.type, "ClusterIP");
  assert.equal(service.spec.ports.length, 1);
  assert.equal(service.spec.ports[0].port, expectedServicePort);
  assert.equal(service.spec.ports[0].targetPort, containerPort.name);
  assert.equal(service.spec.ports[0].protocol, "TCP");
  assertSubset(podLabels, service.spec.selector, `${label}: Service selector`);

  assert.equal(netpol.apiVersion, "networking.k8s.io/v1");
  assertSubset(podLabels, netpol.spec.podSelector.matchLabels, `${label}: NetworkPolicy podSelector`);
  assert.deepEqual(netpol.spec.policyTypes, ["Ingress", "Egress"]);
  assert.equal(netpol.spec.ingress.length, 1);
  assert.deepEqual(netpol.spec.ingress[0].from, [
    { namespaceSelector: { matchLabels: { "luregate.dev/ingress-allowed": "true" } } },
  ]);
  assert.deepEqual(netpol.spec.ingress[0].ports, [{ protocol: "TCP", port: containerPort.containerPort }]);

  const dnsRule = netpol.spec.egress.find((rule) =>
    rule.ports?.some((p) => p.port === 53 && p.protocol === "UDP") &&
    rule.ports?.some((p) => p.port === 53 && p.protocol === "TCP"),
  );
  assert.ok(dnsRule, `${label}: NetworkPolicy must allow DNS egress`);
  assert.deepEqual(dnsRule.to, [
    {
      namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": "kube-system" } },
      podSelector: { matchLabels: { "k8s-app": "kube-dns" } },
    },
  ]);

  const httpsRule = netpol.spec.egress.find((rule) =>
    rule.ports?.some((p) => p.port === 443 && p.protocol === "TCP"),
  );
  assert.ok(httpsRule, `${label}: NetworkPolicy must allow HTTPS 443 egress`);
}

function assertRenderedIngress(ingress, service, { label, expectedServicePort = 4040 }) {
  assert.equal(ingress.apiVersion, "networking.k8s.io/v1");
  assert.equal(ingress.spec.ingressClassName, "nginx");

  const annotations = ingress.metadata.annotations;
  assert.equal(annotations["nginx.ingress.kubernetes.io/enable-access-log"], "false");
  assert.equal(annotations["nginx.ingress.kubernetes.io/proxy-buffering"], "off");
  assert.equal(annotations["nginx.ingress.kubernetes.io/proxy-connect-timeout"], "5");
  assert.equal(annotations["nginx.ingress.kubernetes.io/proxy-send-timeout"], "5");
  assert.equal(annotations["nginx.ingress.kubernetes.io/proxy-read-timeout"], "5");

  const serverSnippet = annotations["nginx.ingress.kubernetes.io/server-snippet"];
  assert.ok(serverSnippet, `${label}: missing server-snippet`);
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
  for (const expected of [
    "^/decoy/(self-test|exercise)(/|$)",
    "^/decoy/metrics(/|$)",
    "^/metrics(/|$)",
  ]) {
    const block = denyBlocks.find((b) => b.pattern === expected);
    assert.ok(block, `${label}: missing deny block ${expected}`);
    assert.equal(block.status, 403);
    assert.equal(block.accessLogOff, true);
    assert.equal(block.noStore, true);
  }
  for (const p of PRIVATE_ROUTES) {
    assert.equal(denyBlocks.some((b) => b.regex.test(p)), true, `${label}: must deny ${p}`);
  }
  for (const p of PUBLIC_DECOY_ROUTES) {
    assert.equal(denyBlocks.some((b) => b.regex.test(p)), false, `${label}: must allow ${p}`);
  }
  for (const p of UNROUTED_NON_DECOY_ROUTES) {
    assert.equal(denyBlocks.some((b) => b.regex.test(p)), false, `${label}: must not match ${p}`);
  }

  const cfgSnippet = annotations["nginx.ingress.kubernetes.io/configuration-snippet"];
  assert.ok(cfgSnippet, `${label}: missing configuration-snippet`);
  assert.match(cfgSnippet, /\baccess_log\s+off;/);
  assert.match(cfgSnippet, /\bproxy_cache\s+off;/);
  assert.match(cfgSnippet, /proxy_set_header\s+X-Luregate-Public-Proxy\s+"1";/);
  for (const header of STRIPPED_HEADERS) {
    assert.match(cfgSnippet, new RegExp(`proxy_set_header\\s+${header}\\s+"";`));
  }
  assert.match(cfgSnippet, /proxy_hide_header\s+Set-Cookie;/);
  assert.match(cfgSnippet, /add_header\s+Cache-Control\s+"no-store"\s+always;/);

  // Only /decoy/ is routed, pointing at the exact rendered Service name and port
  assert.equal(ingress.spec.rules.length, 1);
  const paths = ingress.spec.rules[0].http.paths;
  assert.equal(paths.length, 1);
  assert.equal(paths[0].path, "/decoy/");
  assert.equal(paths[0].pathType, "Prefix");
  assert.deepEqual(paths[0].backend.service, {
    name: service.metadata.name,
    port: { number: expectedServicePort },
  });
}

describe("Helm chart real render validation (helm lint + helm template)", () => {
  test("helm lint --strict passes on default, ingress-enabled, and production-like values", (t) => {
    if (!helmVersion) return skipOrFailMissingTool(t, "helm");
    t.diagnostic(`using helm ${helmVersion}`);

    const cases = [
      ["default", []],
      ["ingress enabled", ["--set", "ingress.enabled=true"]],
      [
        "digest + existingSecret + ingress",
        [
          "--namespace",
          "luregate-decoy",
          "--set",
          "image.repository=ghcr.io/example/luregate-decoy",
          "--set",
          `image.digest=${VALID_DIGEST}`,
          "--set",
          "existingSecret=luregate-decoy-secrets",
          "--set",
          "ingress.enabled=true",
        ],
      ],
    ];

    for (const [name, extraArgs] of cases) {
      const res = runCli("helm", ["lint", helmChartPath, "--strict", ...extraArgs]);
      assert.equal(res.status, 0, `helm lint (${name}) failed:\n${res.stdout}\n${res.stderr}`);
    }
  });

  test("default helm template renders hardened single-replica workload without Ingress or Secret", (t) => {
    if (!helmVersion) return skipOrFailMissingTool(t, "helm");
    t.diagnostic(`using helm ${helmVersion}`);

    const res = runCli("helm", ["template", "luregate-decoy", helmChartPath, "--namespace", "custom-ns"]);
    assert.equal(res.status, 0, `helm template failed:\n${res.stderr || res.stdout}`);

    const docs = parseYamlDocs(res.stdout);
    assert.deepEqual(
      docs.map((d) => d.kind).sort(),
      ["Deployment", "NetworkPolicy", "Service"],
      "default chart must render Deployment, Service, and NetworkPolicy only",
    );
    assert.equal(byKind(docs, "Ingress").length, 0);
    assert.equal(byKind(docs, "Secret").length, 0);

    const deployment = singleByKind(docs, "Deployment");
    const service = singleByKind(docs, "Service");
    const netpol = singleByKind(docs, "NetworkPolicy");

    // Helm omits metadata.namespace so --namespace controls placement at install time
    for (const doc of docs) {
      assert.equal(
        doc.metadata.namespace,
        undefined,
        `${doc.kind} should omit hardcoded metadata.namespace`,
      );
      assert.equal(doc.metadata.name, "luregate-decoy");
    }

    assertHardenedWorkload(deployment, {
      label: "helm default",
      expectedSecretName: null,
      expectedImage: "ghcr.io/OWNER/luregate-decoy:0.1.0",
    });
    assertServiceAndNetpol(deployment, service, netpol, { label: "helm default" });
  });

  test("custom release name and fullnameOverride keep all selectors and references coherent", (t) => {
    if (!helmVersion) return skipOrFailMissingTool(t, "helm");

    for (const [release, extraArgs, expectedName] of [
      ["pilot", [], "pilot-luregate-decoy"],
      ["pilot", ["--set", "fullnameOverride=custom-decoy"], "custom-decoy"],
    ]) {
      const res = runCli("helm", [
        "template",
        release,
        helmChartPath,
        "--set",
        "ingress.enabled=true",
        ...extraArgs,
      ]);
      assert.equal(res.status, 0, res.stderr || res.stdout);
      const docs = parseYamlDocs(res.stdout);
      const deployment = singleByKind(docs, "Deployment");
      const service = singleByKind(docs, "Service");
      const netpol = singleByKind(docs, "NetworkPolicy");
      const ingress = singleByKind(docs, "Ingress");

      for (const doc of docs) {
        assert.equal(doc.metadata.name, expectedName);
        assert.equal(doc.metadata.labels["app.kubernetes.io/instance"], release);
      }
      assertServiceAndNetpol(deployment, service, netpol, { label: `helm ${release}` });
      assertRenderedIngress(ingress, service, { label: `helm ${release}` });
    }
  });

  test("optional Ingress, image digest, external secret, TLS, custom port, and webhook CIDRs render cleanly", (t) => {
    if (!helmVersion) return skipOrFailMissingTool(t, "helm");

    const res = runCli("helm", [
      "template",
      "luregate-decoy",
      helmChartPath,
      "--namespace",
      "pilot-ns",
      "--set",
      "image.repository=ghcr.io/example/luregate-decoy",
      "--set",
      "image.tag=ignored-when-digest-is-set",
      "--set",
      `image.digest=${VALID_DIGEST}`,
      "--set",
      "existingSecret=my-external-secret",
      "--set",
      "service.port=8080",
      "--set",
      "ingress.enabled=true",
      "--set",
      "ingress.annotations.cert-manager\\.io/cluster-issuer=letsencrypt",
      "--set",
      "ingress.tls[0].secretName=decoy-tls",
      "--set",
      "ingress.tls[0].hosts[0]=decoy.example.invalid",
      "--set",
      "networkPolicy.webhookEgressCidrs[0]=203.0.113.10/32",
    ]);
    assert.equal(res.status, 0, res.stderr || res.stdout);

    const docs = parseYamlDocs(res.stdout);
    assert.deepEqual(
      docs.map((d) => d.kind).sort(),
      ["Deployment", "Ingress", "NetworkPolicy", "Service"],
    );
    assert.equal(byKind(docs, "Secret").length, 0);

    const deployment = singleByKind(docs, "Deployment");
    const service = singleByKind(docs, "Service");
    const netpol = singleByKind(docs, "NetworkPolicy");
    const ingress = singleByKind(docs, "Ingress");

    assertHardenedWorkload(deployment, {
      label: "helm prod-like",
      expectedSecretName: "my-external-secret",
      expectedImage: `ghcr.io/example/luregate-decoy@${VALID_DIGEST}`,
    });
    assertServiceAndNetpol(deployment, service, netpol, {
      label: "helm prod-like",
      expectedServicePort: 8080,
    });
    assertRenderedIngress(ingress, service, {
      label: "helm prod-like",
      expectedServicePort: 8080,
    });
    assert.equal(
      ingress.metadata.annotations["cert-manager.io/cluster-issuer"],
      "letsencrypt",
    );
    assert.deepEqual(ingress.spec.tls, [
      { hosts: ["decoy.example.invalid"], secretName: "decoy-tls" },
    ]);

    const httpsRule = netpol.spec.egress.find((rule) =>
      rule.ports?.some((p) => p.port === 443),
    );
    assert.deepEqual(httpsRule.to, [{ ipBlock: { cidr: "203.0.113.10/32" } }]);
  });

  test("replicaCount guard rejects > 1, negative, fractional, boolean, and non-numeric values", (t) => {
    if (!helmVersion) return skipOrFailMissingTool(t, "helm");

    for (const args of [
      ["--set", "replicaCount=2"],
      ["--set", "replicaCount=3"],
      ["--set-string", "replicaCount=2"],
    ]) {
      const res = runCli("helm", ["template", "luregate-decoy", helmChartPath, ...args]);
      assert.notEqual(res.status, 0, `expected failure for ${args.join(" ")}`);
      assert.match(res.stderr || res.stdout, /replicaCount:\s*1/);
    }

    for (const args of [
      ["--set", "replicaCount=-1"],
      ["--set", "replicaCount=1.5"],
      ["--set", "replicaCount=true"],
      ["--set-string", "replicaCount=abc"],
    ]) {
      const res = runCli("helm", ["template", "luregate-decoy", helmChartPath, ...args]);
      assert.notEqual(res.status, 0, `expected failure for ${args.join(" ")}`);
      assert.match(res.stderr || res.stdout, /non-negative integer/);
    }

    // replicaCount=0 is valid for emergency scale-down
    const zeroRes = runCli("helm", [
      "template",
      "luregate-decoy",
      helmChartPath,
      "--set",
      "replicaCount=0",
    ]);
    assert.equal(zeroRes.status, 0, zeroRes.stderr || zeroRes.stdout);
    const deployment = singleByKind(parseYamlDocs(zeroRes.stdout), "Deployment");
    assert.equal(deployment.spec.replicas, 0);
  });

  test("image.digest guard rejects malformed digests", (t) => {
    if (!helmVersion) return skipOrFailMissingTool(t, "helm");

    for (const badDigest of [
      "sha256:abc",
      `sha256:${"A".repeat(64)}`,
      "latest",
      "sha512:0123456789abcdef",
    ]) {
      const res = runCli("helm", [
        "template",
        "luregate-decoy",
        helmChartPath,
        "--set",
        `image.digest=${badDigest}`,
      ]);
      assert.notEqual(res.status, 0, `expected failure for bad digest ${badDigest}`);
      assert.match(res.stderr || res.stdout, /image\.digest must match/);
    }
  });

  test("ingress path guard rejects private and root paths while allowing public /decoy/ paths", (t) => {
    if (!helmVersion) return skipOrFailMissingTool(t, "helm");

    for (const badPath of [
      "/",
      "/health",
      "/inbox",
      "/metrics",
      "/METRICS/",
      "/decoy/metrics",
      "/decoy//METRICS/",
      "/decoy/self-test",
      "/decoy/exercise",
    ]) {
      const res = runCli("helm", [
        "template",
        "luregate-decoy",
        helmChartPath,
        "--set",
        "ingress.enabled=true",
        "--set",
        `ingress.hosts[0].paths[0].path=${badPath}`,
        "--set",
        "ingress.hosts[0].paths[0].pathType=Prefix",
      ]);
      assert.notEqual(res.status, 0, `expected failure for ingress path ${badPath}`);
      assert.match(res.stderr || res.stdout, /private Luregate Decoy or internal route/);
    }

    const okRes = runCli("helm", [
      "template",
      "luregate-decoy",
      helmChartPath,
      "--set",
      "ingress.enabled=true",
      "--set",
      "ingress.hosts[0].paths[0].path=/decoy/export-archive",
      "--set",
      "ingress.hosts[0].paths[0].pathType=Prefix",
    ]);
    assert.equal(okRes.status, 0, okRes.stderr || okRes.stdout);
  });
});

describe("Kubernetes Kustomize real render validation (kubectl kustomize)", () => {
  test("default kustomize bundle renders Namespace, Deployment, Service, NetworkPolicy without Ingress or Secret", (t) => {
    if (!kubectlVersion) return skipOrFailMissingTool(t, "kubectl");
    t.diagnostic(`using ${kubectlVersion}`);

    const res = runCli("kubectl", ["kustomize", k8sDir]);
    assert.equal(res.status, 0, `kubectl kustomize failed:\n${res.stderr || res.stdout}`);

    const docs = parseYamlDocs(res.stdout);
    assert.deepEqual(
      docs.map((d) => d.kind).sort(),
      ["Deployment", "Namespace", "NetworkPolicy", "Service"],
    );
    assert.equal(byKind(docs, "Ingress").length, 0);
    assert.equal(byKind(docs, "Secret").length, 0);

    const ns = singleByKind(docs, "Namespace");
    const deployment = singleByKind(docs, "Deployment");
    const service = singleByKind(docs, "Service");
    const netpol = singleByKind(docs, "NetworkPolicy");

    assert.equal(ns.metadata.name, "luregate-decoy");
    assert.equal(ns.metadata.labels["pod-security.kubernetes.io/enforce"], "restricted");
    assert.equal(ns.metadata.labels["pod-security.kubernetes.io/audit"], "restricted");
    assert.equal(ns.metadata.labels["pod-security.kubernetes.io/warn"], "restricted");

    for (const doc of [deployment, service, netpol]) {
      assert.equal(doc.metadata.namespace, "luregate-decoy", `${doc.kind} namespace`);
      assert.equal(doc.metadata.name, "luregate-decoy", `${doc.kind} name`);
    }

    assertHardenedWorkload(deployment, {
      label: "kustomize default",
      expectedSecretName: "luregate-decoy-secrets",
      expectedImage: "ghcr.io/OWNER/luregate-decoy:0.1.0",
    });
    assertServiceAndNetpol(deployment, service, netpol, { label: "kustomize default" });
  });

  test("temp kustomize overlay with ingress.yaml enabled and namespace override stays coherent", (t) => {
    if (!kubectlVersion) return skipOrFailMissingTool(t, "kubectl");
    t.diagnostic(`using ${kubectlVersion}`);

    const overlayDir = mkdtempSync(join(isolatedRoot, "k8s-overlay-"));
    cpSync(k8sDir, overlayDir, { recursive: true });
    const kustomizationPath = join(overlayDir, "kustomization.yaml");
    const enabledKustomization = readFileSync(kustomizationPath, "utf8").replace(
      "# - ingress.yaml",
      "- ingress.yaml",
    );
    writeFileSync(kustomizationPath, enabledKustomization, "utf8");

    const res = runCli("kubectl", ["kustomize", overlayDir]);
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const docs = parseYamlDocs(res.stdout);
    assert.deepEqual(
      docs.map((d) => d.kind).sort(),
      ["Deployment", "Ingress", "Namespace", "NetworkPolicy", "Service"],
    );
    const service = singleByKind(docs, "Service");
    const ingress = singleByKind(docs, "Ingress");
    assert.equal(ingress.metadata.namespace, "luregate-decoy");
    assertRenderedIngress(ingress, service, { label: "kustomize ingress overlay" });

    // Override namespace via kustomization.yaml and verify consistency across all 5 resources
    writeFileSync(
      kustomizationPath,
      enabledKustomization.replace("namespace: luregate-decoy", "namespace: staging-alt"),
      "utf8",
    );
    const altRes = runCli("kubectl", ["kustomize", overlayDir]);
    assert.equal(altRes.status, 0, altRes.stderr || altRes.stdout);
    const altDocs = parseYamlDocs(altRes.stdout);
    const altNs = singleByKind(altDocs, "Namespace");
    assert.equal(altNs.metadata.name, "staging-alt");
    for (const doc of altDocs.filter((d) => d.kind !== "Namespace")) {
      assert.equal(doc.metadata.namespace, "staging-alt", `${doc.kind} overridden namespace`);
    }
  });

  test("secret.example.yaml parses cleanly and matches Deployment secretKeyRef contract with empty values", () => {
    const raw = readFileSync(join(k8sDir, "secret.example.yaml"), "utf8");
    const docs = parseYamlDocs(raw);
    const secret = singleByKind(docs, "Secret");
    assert.equal(secret.metadata.name, "luregate-decoy-secrets");
    assert.equal(secret.metadata.namespace, "luregate-decoy");
    assert.equal(secret.type, "Opaque");
    assert.equal(secret.data, undefined);
    assert.deepEqual(Object.keys(secret.stringData).sort(), [...EXPECTED_SECRET_KEYS].sort());
    for (const key of EXPECTED_SECRET_KEYS) {
      assert.equal(secret.stringData[key], "");
    }
  });
});
