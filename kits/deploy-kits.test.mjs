import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "..");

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

const EXPECTED_FILES = [
  "kits/caddy/Caddyfile.decoy",
  "kits/caddy/README.md",
  "kits/systemd/luregate-decoy.service",
  "kits/systemd/luregate-decoy.env.example",
  "kits/systemd/README.md",
  "kits/kubernetes/namespace.yaml",
  "kits/kubernetes/deployment.yaml",
  "kits/kubernetes/service.yaml",
  "kits/kubernetes/networkpolicy.yaml",
  "kits/kubernetes/ingress.yaml",
  "kits/kubernetes/secret.example.yaml",
  "kits/kubernetes/kustomization.yaml",
  "kits/kubernetes/README.md",
  "kits/helm/luregate-decoy/Chart.yaml",
  "kits/helm/luregate-decoy/values.yaml",
  "kits/helm/luregate-decoy/templates/_helpers.tpl",
  "kits/helm/luregate-decoy/templates/deployment.yaml",
  "kits/helm/luregate-decoy/templates/service.yaml",
  "kits/helm/luregate-decoy/templates/ingress.yaml",
  "kits/helm/luregate-decoy/templates/networkpolicy.yaml",
  "kits/helm/luregate-decoy/templates/NOTES.txt",
  "kits/helm/luregate-decoy/README.md",
];

function readRepoFile(relPath) {
  return readFileSync(join(repoRoot, relPath), "utf8");
}

function hasCommand(cmd) {
  const res = spawnSync("which", [cmd], { encoding: "utf8" });
  return res.status === 0;
}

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

function compileGoCaseInsensitiveRegex(pattern, label) {
  assert.ok(
    pattern.startsWith("(?i)"),
    `${label}: expected case-insensitive (?i) regex, got: ${pattern}`,
  );
  return new RegExp(pattern.slice(4), "i");
}

function parseNginxDenyLocations(content, label) {
  const blocks = [];
  const locRe = /location\s+~\*\s+(\S+)\s*\{([^}]*)\}/g;
  for (const match of content.matchAll(locRe)) {
    const [, pattern, body] = match;
    blocks.push({
      pattern,
      regex: new RegExp(pattern, "i"),
      accessLogOff: /\baccess_log\s+off;/.test(body),
      noStore: /add_header\s+Cache-Control\s+"no-store"\s+always;/.test(body),
      status: /\breturn\s+403;/.test(body) ? 403 : null,
    });
  }
  assert.ok(blocks.length >= 3, `${label}: expected at least 3 regex deny location blocks`);
  return blocks;
}

function assertIngressNginxParity(content, label) {
  // Control and metrics route blocking (case-insensitive, trailing slash, subpaths)
  const expectedDenyPatterns = [
    "^/decoy/(self-test|exercise)(/|$)",
    "^/decoy/metrics(/|$)",
    "^/metrics(/|$)",
  ];
  const denyLocations = parseNginxDenyLocations(content, label);
  for (const expected of expectedDenyPatterns) {
    const loc = denyLocations.find((item) => item.pattern === expected);
    assert.ok(loc, `${label}: missing location ~* ${expected}`);
    assert.equal(loc.status, 403, `${label}: ${expected} must return 403`);
    assert.equal(loc.accessLogOff, true, `${label}: ${expected} must disable access_log`);
    assert.equal(
      loc.noStore,
      true,
      `${label}: ${expected} must add Cache-Control "no-store" always`,
    );
  }

  // Routing simulation: private control/metrics routes denied, public decoy routes preserved
  for (const path of PRIVATE_ROUTES) {
    assert.equal(
      denyLocations.some((loc) => loc.regex.test(path)),
      true,
      `${label}: must deny private route ${path}`,
    );
  }
  for (const path of PUBLIC_DECOY_ROUTES) {
    assert.equal(
      denyLocations.some((loc) => loc.regex.test(path)),
      false,
      `${label}: must not deny public decoy route ${path}`,
    );
    assert.equal(path.startsWith("/decoy/"), true, `${label}: expected /decoy/ prefix for ${path}`);
  }
  for (const path of UNROUTED_NON_DECOY_ROUTES) {
    assert.equal(
      denyLocations.some((loc) => loc.regex.test(path)),
      false,
      `${label}: must not false-match non-private route ${path}`,
    );
    assert.equal(path.startsWith("/decoy/"), false, `${label}: must not proxy ${path} to Decoy`);
  }

  // Must never route /health, /inbox, or /metrics publicly
  assert.doesNotMatch(
    content,
    /path:\s*\/(health|inbox|metrics)\b/,
    `${label}: must never route /health, /inbox, or /metrics publicly`,
  );

  // Public proxy marker
  assert.match(
    content,
    /proxy_set_header\s+X-Luregate-Public-Proxy\s+"1";/,
    `${label}: must set X-Luregate-Public-Proxy "1"`,
  );

  // Exact 8 stripped sensitive request headers
  for (const header of STRIPPED_HEADERS) {
    assert.match(
      content,
      new RegExp(`proxy_set_header\\s+${header}\\s+"";`),
      `${label}: must strip request header ${header}`,
    );
  }

  // Response hardening
  assert.match(content, /proxy_hide_header\s+Set-Cookie;/, `${label}: must hide Set-Cookie`);
  assert.match(
    content,
    /add_header\s+Cache-Control\s+"no-store"\s+always;/,
    `${label}: must enforce Cache-Control: no-store via add_header`,
  );
  assert.match(content, /proxy_cache\s+off;/, `${label}: must disable proxy_cache`);
  assert.match(
    content,
    /nginx\.ingress\.kubernetes\.io\/proxy-buffering:\s*"off"/,
    `${label}: must disable proxy buffering`,
  );

  // Bounded 5s timeouts
  for (const key of ["proxy-connect-timeout", "proxy-send-timeout", "proxy-read-timeout"]) {
    assert.match(
      content,
      new RegExp(`nginx\\.ingress\\.kubernetes\\.io/${key}:\\s*(?:"5"|\\{\\{\\s*\\.Values\\.timeouts\\.)`),
      `${label}: must configure ${key}`,
    );
  }

  // Disabled access logs
  assert.match(
    content,
    /nginx\.ingress\.kubernetes\.io\/enable-access-log:\s*"false"/,
    `${label}: must disable ingress access logs`,
  );
  assert.match(content, /access_log\s+off;/, `${label}: must set access_log off in snippets`);
}

describe("Deployment kits — files exist and are non-empty", () => {
  for (const relPath of EXPECTED_FILES) {
    test(`${relPath} exists and is non-empty`, () => {
      const fullPath = join(repoRoot, relPath);
      assert.equal(existsSync(fullPath), true, `Missing file: ${relPath}`);
      assert.ok(statSync(fullPath).size > 0, `Empty file: ${relPath}`);
    });
  }
});

describe("Caddy kit security parity", () => {
  const caddy = readRepoFile("kits/caddy/Caddyfile.decoy");
  const readme = readRepoFile("kits/caddy/README.md");

  test("blocks private control and metrics routes, preserves public /decoy/ routing, and excludes /health and /inbox", () => {
    const denyMatch = caddy.match(/@luregate_private_control\s+path_regexp\s+(\S+)/);
    assert.ok(denyMatch, "missing @luregate_private_control path_regexp");
    const denyRegex = compileGoCaseInsensitiveRegex(denyMatch[1], "Caddy deny");

    const handleBlockMatch = caddy.match(/handle\s+@luregate_private_control\s*\{([^}]*)\}/);
    assert.ok(handleBlockMatch, "missing handle @luregate_private_control block");
    assert.match(handleBlockMatch[1], /\blog_skip\b/);
    assert.match(handleBlockMatch[1], /\bheader\s+Cache-Control\s+"no-store"/);
    assert.match(handleBlockMatch[1], /\brespond\s+"Forbidden"\s+403\b/);

    const excludeMatch = caddy.match(/not\s+path_regexp\s+(\S+)/);
    assert.ok(excludeMatch, "missing not path_regexp exclusion on @luregate_public_decoy");
    const excludeRegex = compileGoCaseInsensitiveRegex(excludeMatch[1], "Caddy public exclude");
    assert.match(caddy, /path\s+\/decoy\/\*/);
    assert.doesNotMatch(caddy, /^\s*(?:path|handle)\s+\/(health|inbox|metrics)\b/m);

    // Caddy `path /decoy/*` matches case-insensitively in Caddy v2.
    const matchesPublicDecoy = (p) => /^\/decoy\//i.test(p) && !excludeRegex.test(p);

    for (const path of PRIVATE_ROUTES) {
      assert.equal(denyRegex.test(path), true, `Caddy must deny private route ${path}`);
      if (path.toLowerCase().startsWith("/decoy/")) {
        assert.equal(
          excludeRegex.test(path),
          true,
          `Caddy public matcher must exclude private decoy route ${path}`,
        );
      }
      assert.equal(matchesPublicDecoy(path), false, `Caddy must never proxy private route ${path}`);
    }

    for (const path of PUBLIC_DECOY_ROUTES) {
      assert.equal(denyRegex.test(path), false, `Caddy must not deny public decoy route ${path}`);
      assert.equal(
        matchesPublicDecoy(path),
        true,
        `Caddy must preserve public decoy route ${path}`,
      );
    }

    for (const path of UNROUTED_NON_DECOY_ROUTES) {
      assert.equal(denyRegex.test(path), false, `Caddy must not false-match ${path}`);
      assert.equal(matchesPublicDecoy(path), false, `Caddy must not proxy ${path} to Decoy`);
    }

    // Documented limitation: single-slash regex does not collapse duplicate slashes.
    assert.equal(
      denyRegex.test("/decoy//metrics"),
      false,
      "regression marker: duplicate-slash limit is documented, not hidden",
    );
  });

  test("sets X-Luregate-Public-Proxy and strips all 8 sensitive request headers", () => {
    assert.match(caddy, /header_up\s+X-Luregate-Public-Proxy\s+"1"/);
    for (const header of STRIPPED_HEADERS) {
      assert.match(caddy, new RegExp(`header_up\\s+-${header}\\b`), `Missing header_up -${header}`);
    }
  });

  test("hardens responses, bounds upstream timeouts to 5s, and skips access logs", () => {
    assert.match(caddy, /header_down\s+-Set-Cookie\b/);
    assert.match(caddy, /header_down\s+Cache-Control\s+"no-store"/);
    assert.match(caddy, /dial_timeout\s+5s/);
    assert.match(caddy, /read_timeout\s+5s/);
    assert.match(caddy, /write_timeout\s+5s/);
    assert.match(caddy, /response_header_timeout\s+5s/);
    assert.match(caddy, /\blog_skip\b/);
  });

  test("README documents install, verification, limitations, kill-switch, and clean removal", () => {
    assert.match(readme, /caddy validate/);
    assert.match(readme, /systemctl reload caddy/);
    assert.match(readme, /curl\s+-sS/);
    assert.match(readme, /\/decoy\/metrics/);
    assert.match(readme, /\/metrics/);
    assert.match(readme, /## Limitations/);
    assert.match(readme, /duplicate slashes/i);
    assert.match(readme, /DISABLE/);
    assert.match(readme, /rm\s+-f\s+\/etc\/caddy\/Caddyfile\.decoy/);
  });
});

describe("systemd kit hardening and lifecycle", () => {
  const unit = readRepoFile("kits/systemd/luregate-decoy.service");
  const envExample = readRepoFile("kits/systemd/luregate-decoy.env.example");
  const readme = readRepoFile("kits/systemd/README.md");

  test("enforces non-root, strict sandboxing, loopback bind, and V8 JIT compatibility", () => {
    assert.match(unit, /^(?:DynamicUser=yes|User=\S+)$/m);
    assert.match(unit, /^NoNewPrivileges=yes$/m);
    assert.match(unit, /^ProtectSystem=strict$/m);
    assert.match(unit, /^ProtectHome=yes$/m);
    assert.match(unit, /^PrivateTmp=yes$/m);
    assert.match(unit, /^PrivateDevices=yes$/m);
    assert.match(unit, /^ProtectKernelTunables=yes$/m);
    assert.match(unit, /^ProtectKernelModules=yes$/m);
    assert.match(unit, /^ProtectControlGroups=yes$/m);
    assert.match(unit, /^RestrictSUIDSGID=yes$/m);
    assert.match(unit, /^RestrictRealtime=yes$/m);
    assert.match(unit, /^LockPersonality=yes$/m);
    assert.match(unit, /^CapabilityBoundingSet=$/m);
    assert.match(unit, /^Restart=on-failure$/m);
    assert.match(unit, /^MemoryMax=\S+$/m);
    assert.match(unit, /^RuntimeDirectory=luregate-decoy$/m);
    assert.match(unit, /^EnvironmentFile=\/etc\/luregate-decoy\/luregate-decoy\.env$/m);
    assert.match(unit, /^Environment=HOST=127\.0\.0\.1$/m);
    assert.match(unit, /^Environment=LUREGATE_KILL_SWITCH_FILE=\/run\/luregate-decoy\/DISABLE$/m);
    // Node.js V8 JIT needs RWX pages: must NOT enable MemoryDenyWriteExecute=yes.
    assert.doesNotMatch(unit, /^MemoryDenyWriteExecute=yes$/m);
  });

  test("env example binds to loopback and contains zero inline secrets", () => {
    assert.match(envExample, /^HOST=127\.0\.0\.1$/m);
    assert.match(envExample, /^LUREGATE_TEST_SECRET=$/m);
    assert.match(envExample, /^LUREGATE_WEBHOOK_URL=$/m);
    assert.match(envExample, /^LUREGATE_TEST_WEBHOOK_URL=$/m);
  });

  test("README documents deploy, verification, kill-switch, and clean removal", () => {
    assert.match(readme, /systemctl enable --now luregate-decoy\.service/);
    assert.match(readme, /chmod|0600/);
    assert.match(readme, /self-test/);
    assert.match(readme, /touch \/run\/luregate-decoy\/DISABLE/);
    assert.match(readme, /systemctl disable --now luregate-decoy\.service/);
    assert.match(readme, /rm -rf \/etc\/luregate-decoy/);
  });
});

describe("Kubernetes kit invariants and security parity", () => {
  const ns = readRepoFile("kits/kubernetes/namespace.yaml");
  const deploy = readRepoFile("kits/kubernetes/deployment.yaml");
  const svc = readRepoFile("kits/kubernetes/service.yaml");
  const netpol = readRepoFile("kits/kubernetes/networkpolicy.yaml");
  const ingress = readRepoFile("kits/kubernetes/ingress.yaml");
  const secretExample = readRepoFile("kits/kubernetes/secret.example.yaml");
  const kustomization = readRepoFile("kits/kubernetes/kustomization.yaml");
  const readme = readRepoFile("kits/kubernetes/README.md");

  test("namespace enforces restricted Pod Security Standards", () => {
    assert.match(ns, /pod-security\.kubernetes\.io\/enforce:\s*restricted/);
  });

  test("deployment enforces single memory-backed replica and hardened securityContext", () => {
    assert.match(deploy, /^\s*replicas:\s*1$/m);
    assert.match(deploy, /type:\s*Recreate/);
    assert.match(deploy, /automountServiceAccountToken:\s*false/);
    assert.match(deploy, /runAsNonRoot:\s*true/);
    assert.match(deploy, /readOnlyRootFilesystem:\s*true/);
    assert.match(deploy, /allowPrivilegeEscalation:\s*false/);
    assert.match(deploy, /drop:\s*\n\s*-\s*ALL/);
    assert.match(deploy, /seccompProfile:\s*\n\s*type:\s*RuntimeDefault/);
    assert.match(deploy, /mountPath:\s*\/run\/luregate/);
    assert.match(deploy, /emptyDir:\s*\{\}/);
    assert.match(deploy, /secretKeyRef:/);
    assert.match(deploy, /LUREGATE_KILL_SWITCH_FILE/);
  });

  test("service is ClusterIP only on port 4040", () => {
    assert.match(svc, /type:\s*ClusterIP/);
    assert.match(svc, /port:\s*4040/);
  });

  test("networkpolicy restricts ingress and egress", () => {
    assert.match(netpol, /kind:\s*NetworkPolicy/);
    assert.match(netpol, /-\s*Ingress/);
    assert.match(netpol, /-\s*Egress/);
    assert.match(netpol, /port:\s*4040/);
    assert.match(netpol, /port:\s*53/);
  });

  test("ingress matches Nginx/Traefik/Caddy security parity", () => {
    assertIngressNginxParity(ingress, "kits/kubernetes/ingress.yaml");
    assert.match(ingress, /controller-specific/i);
  });

  test("secret example has empty placeholders only and is excluded from kustomization", () => {
    assert.match(secretExample, /LUREGATE_TEST_SECRET:\s*""/);
    assert.match(secretExample, /LUREGATE_WEBHOOK_URL:\s*""/);
    assert.match(secretExample, /LUREGATE_TEST_WEBHOOK_URL:\s*""/);
    assert.doesNotMatch(secretExample, /^\s*data:/m);
    assert.doesNotMatch(kustomization, /^\s*-\s*secret\.example\.yaml/m);
  });

  test("README documents deploy, verification, limitations, kill-switch, and clean removal", () => {
    assert.match(readme, /kubectl apply -k/);
    assert.match(readme, /self-test/);
    assert.match(readme, /\/decoy\/metrics/);
    assert.match(readme, /\/metrics/);
    assert.match(readme, /## Limitations/);
    assert.match(readme, /allow-snippet-annotations/);
    assert.match(readme, /merge_slashes/);
    assert.match(readme, /touch \/run\/luregate\/DISABLE/);
    assert.match(readme, /kubectl delete -k/);
    assert.match(readme, /kubectl delete namespace luregate-decoy/);
  });
});

describe("Helm chart invariants and security parity", () => {
  const chart = readRepoFile("kits/helm/luregate-decoy/Chart.yaml");
  const values = readRepoFile("kits/helm/luregate-decoy/values.yaml");
  const deploy = readRepoFile("kits/helm/luregate-decoy/templates/deployment.yaml");
  const svc = readRepoFile("kits/helm/luregate-decoy/templates/service.yaml");
  const netpol = readRepoFile("kits/helm/luregate-decoy/templates/networkpolicy.yaml");
  const ingress = readRepoFile("kits/helm/luregate-decoy/templates/ingress.yaml");
  const readme = readRepoFile("kits/helm/luregate-decoy/README.md");

  test("Chart.yaml declares apiVersion v2 and version 0.1.0", () => {
    assert.match(chart, /^apiVersion:\s*v2$/m);
    assert.match(chart, /^name:\s*luregate-decoy$/m);
    assert.match(chart, /^version:\s*0\.1\.0$/m);
    assert.match(chart, /^appVersion:\s*"0\.1\.0"$/m);
  });

  test("values.yaml defaults to single replica, ClusterIP, NetworkPolicy on, Ingress off, no inline secrets", () => {
    assert.match(values, /^replicaCount:\s*1$/m);
    assert.match(values, /^existingSecret:\s*""$/m);
    assert.match(values, /^automountServiceAccountToken:\s*false$/m);
    assert.match(values, /digest:\s*""/);
    assert.match(values, /type:\s*ClusterIP/);
    assert.match(values, /ingress:\s*\n\s*enabled:\s*false/);
    assert.match(values, /networkPolicy:\s*\n\s*enabled:\s*true/);
    assert.match(values, /runAsNonRoot:\s*true/);
    assert.match(values, /readOnlyRootFilesystem:\s*true/);
    assert.match(values, /allowPrivilegeEscalation:\s*false/);
    assert.match(values, /-\s*ALL/);
    assert.match(values, /type:\s*RuntimeDefault/);
    assert.match(values, /connectSeconds:\s*5/);
    assert.match(values, /sendSeconds:\s*5/);
    assert.match(values, /readSeconds:\s*5/);
  });

  test("deployment enforces replicaCount > 1 fail guard and secretKeyRef via existingSecret", () => {
    assert.match(deploy, /gt\s+\(int\s+\.Values\.replicaCount\)\s+1/);
    assert.match(deploy, /fail\s+"[^"]*replicaCount:\s*1/);
    assert.match(deploy, /if\s+\.Values\.existingSecret/);
    assert.match(deploy, /secretKeyRef:/);
    assert.match(deploy, /mountPath:\s*\/run\/luregate/);
  });

  test("service and networkpolicy templates preserve isolation defaults", () => {
    assert.match(svc, /type:\s*\{\{\s*\.Values\.service\.type\s*\}\}/);
    assert.match(netpol, /if\s+\.Values\.networkPolicy\.enabled/);
    assert.match(netpol, /-\s*Ingress/);
    assert.match(netpol, /-\s*Egress/);
    assert.match(netpol, /port:\s*4040/);
    assert.match(netpol, /port:\s*53/);
  });

  test("ingress template matches Nginx/Traefik/Caddy security parity", () => {
    assertIngressNginxParity(ingress, "kits/helm/luregate-decoy/templates/ingress.yaml");
  });

  test("README and NOTES document install, verification, limitations, kill-switch, and clean uninstall", () => {
    const notes = readRepoFile("kits/helm/luregate-decoy/templates/NOTES.txt");
    assert.match(readme, /helm upgrade --install/);
    assert.match(readme, /helm template/);
    assert.match(readme, /self-test/);
    assert.match(readme, /\/decoy\/metrics/);
    assert.match(readme, /\/metrics/);
    assert.match(readme, /## Limitations/);
    assert.match(readme, /allow-snippet-annotations/);
    assert.match(readme, /merge_slashes/);
    assert.match(readme, /touch \/run\/luregate\/DISABLE/);
    assert.match(readme, /helm uninstall/);
    assert.match(notes, /\/decoy\/metrics/);
    assert.match(notes, /\/metrics/);
  });
});

describe("Conditional external CLI validators", () => {
  test("caddy validate (if caddy is installed)", (t) => {
    if (!hasCommand("caddy")) {
      t.skip("caddy binary not available on PATH");
      return;
    }
    const dir = mkdtempSync(join(tmpdir(), "luregate-caddy-"));
    try {
      const cfg = join(dir, "Caddyfile");
      const snippetPath = join(repoRoot, "kits/caddy/Caddyfile.decoy");
      writeFileSync(
        cfg,
        `{\n\tauto_https off\n}\n\nimport ${snippetPath}\n\n:8080 {\n\timport luregate_decoy\n}\n`,
        "utf8",
      );
      const res = spawnSync("caddy", ["validate", "--config", cfg], { encoding: "utf8" });
      assert.equal(res.status, 0, `caddy validate failed: ${res.stderr || res.stdout}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("systemd-analyze verify (if systemd-analyze is installed)", (t) => {
    if (!hasCommand("systemd-analyze")) {
      t.skip("systemd-analyze binary not available on PATH");
      return;
    }
    const unitPath = join(repoRoot, "kits/systemd/luregate-decoy.service");
    const res = spawnSync("systemd-analyze", ["verify", unitPath], { encoding: "utf8" });
    const combined = `${res.stdout}\n${res.stderr}`;
    // On hosts where /etc/luregate-decoy/luregate-decoy.env or /opt/luregate-decoy/dist/bin.js
    // is not yet installed, systemd-analyze may emit path-missing warnings (and still exit 0 or non-zero).
    // Fail on any syntax/unknown-option/invalid-assignment errors.
    const fatalMatches = combined
      .split("\n")
      .filter((line) =>
        /(Unknown key|Failed to parse|Invalid assignment|syntax error|Unknown lvalue)/i.test(line),
      );
    assert.equal(
      fatalMatches.length,
      0,
      `systemd-analyze reported unit errors:\n${fatalMatches.join("\n")}`,
    );
  });

  test("kubectl kustomize (if kubectl is installed)", (t) => {
    if (!hasCommand("kubectl")) {
      t.skip("kubectl binary not available on PATH");
      return;
    }
    const res = spawnSync("kubectl", ["kustomize", join(repoRoot, "kits/kubernetes")], {
      encoding: "utf8",
    });
    assert.equal(res.status, 0, `kubectl kustomize failed: ${res.stderr || res.stdout}`);
    assert.match(res.stdout, /kind:\s*Deployment/);
    assert.match(res.stdout, /kind:\s*NetworkPolicy/);
  });

  test("helm template + replicaCount guard (if helm is installed)", (t) => {
    if (!hasCommand("helm")) {
      t.skip("helm binary not available on PATH");
      return;
    }
    const chartPath = join(repoRoot, "kits/helm/luregate-decoy");
    const okRes = spawnSync(
      "helm",
      ["template", "luregate-decoy", chartPath, "--set", "ingress.enabled=true"],
      { encoding: "utf8" },
    );
    assert.equal(okRes.status, 0, `helm template failed: ${okRes.stderr || okRes.stdout}`);
    assert.match(okRes.stdout, /kind:\s*Deployment/);
    assert.match(okRes.stdout, /kind:\s*Ingress/);

    const failRes = spawnSync(
      "helm",
      ["template", "luregate-decoy", chartPath, "--set", "replicaCount=2"],
      { encoding: "utf8" },
    );
    assert.notEqual(failRes.status, 0, "helm template must fail when replicaCount > 1");
  });
});
