import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");

const WORKFLOWS_TS = readFileSync(resolve(REPO_ROOT, "packages/core/src/workflows.ts"), "utf8");
const SCANNER_OPS_MD = readFileSync(resolve(REPO_ROOT, "docs/scanner-operations.md"), "utf8");
const DOCKERFILE_CORE = readFileSync(resolve(__dirname, "Dockerfile.core"), "utf8");
const DOCKERFILE_FULL = readFileSync(resolve(__dirname, "Dockerfile.full"), "utf8");
const DOCKERFILE_DECOY = readFileSync(resolve(__dirname, "Dockerfile.decoy"), "utf8");
const RELEASE_WORKFLOW = readFileSync(
  resolve(REPO_ROOT, ".github/workflows/luregate-release-images.yml"),
  "utf8",
);
const KIT_README = readFileSync(resolve(__dirname, "README.md"), "utf8");
const DOCS_OCI = readFileSync(resolve(REPO_ROOT, "docs/oci-images.md"), "utf8");

function readTsConst(name) {
  const re = new RegExp(`export const ${name}\\s*=\\s*"([^"]+)"`);
  const match = WORKFLOWS_TS.match(re);
  assert.ok(match, `Expected constant ${name} in packages/core/src/workflows.ts`);
  return match[1];
}

const CHECKOUT_SHA = readTsConst("CHECKOUT_SHA");
const SETUP_NODE_SHA = readTsConst("SETUP_NODE_SHA");
const PINNED_NODE_IMAGE = readTsConst("PINNED_GITLAB_NODE_IMAGE");
const PINNED_CLI_VERSION = readTsConst("PINNED_CLI_VERSION");

const DOCKERFILES = [
  ["Dockerfile.core", DOCKERFILE_CORE],
  ["Dockerfile.full", DOCKERFILE_FULL],
  ["Dockerfile.decoy", DOCKERFILE_DECOY],
];

function stripComments(text) {
  return text
    .split(/\r?\n/)
    .filter((line) => !line.trim().startsWith("#"))
    .join("\n");
}

function extractDockerfileValidateFunction() {
  const marker = "validate_and_install() {";
  const start = DOCKERFILE_FULL.indexOf(marker);
  assert.notEqual(start, -1, "Dockerfile.full must define validate_and_install().");
  const endMarker = "  }; \\";
  const end = DOCKERFILE_FULL.indexOf(endMarker, start);
  assert.notEqual(end, -1, "Expected closing brace for validate_and_install().");
  const raw = DOCKERFILE_FULL.slice(start, end + "  };".length);
  return raw
    .split(/\r?\n/)
    .map((line) => line.replace(/\s*\\\s*$/, ""))
    .join("\n");
}

function extractWorkflowBlockScalars(yamlText) {
  const lines = yamlText.split(/\r?\n/);
  const blocks = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (!/^\s*run:\s*\|\s*$/.test(lines[i])) continue;
    const baseIndent = lines[i].match(/^(\s*)/)[1].length;
    const body = [];
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j];
      if (line.trim() === "") {
        body.push("");
        continue;
      }
      const indent = line.match(/^(\s*)/)[1].length;
      if (indent <= baseIndent) break;
      body.push(line);
    }
    const nonEmpty = body.filter((l) => l.trim() !== "");
    if (nonEmpty.length === 0) continue;
    const contentIndent = Math.min(...nonEmpty.map((l) => l.match(/^(\s*)/)[1].length));
    const script = body
      .map((l) => (l.length >= contentIndent ? l.slice(contentIndent) : ""))
      .join("\n");
    blocks.push({ line: i + 1, script });
  }
  return blocks;
}

test("All Dockerfiles pin FROM references to the exact repo Node.js SHA-256 digest", () => {
  assert.match(PINNED_NODE_IMAGE, /^node:[^\s]+@sha256:[0-9a-f]{64}$/);

  for (const [name, content] of DOCKERFILES) {
    const active = stripComments(content);
    const argMatch = active.match(/^ARG\s+NODE_BASE_IMAGE=(\S+)$/m);
    assert.ok(argMatch, `${name} must declare ARG NODE_BASE_IMAGE.`);
    assert.equal(
      argMatch[1],
      PINNED_NODE_IMAGE,
      `${name} NODE_BASE_IMAGE must match PINNED_GITLAB_NODE_IMAGE in workflows.ts.`,
    );

    const fromLines = [...active.matchAll(/^FROM\s+(\S+)(?:\s+AS\s+\S+)?$/gim)].map((m) => m[1]);
    assert.ok(fromLines.length >= 2, `${name} must use multi-stage build (at least 2 FROMs).`);
    for (const ref of fromLines) {
      const resolved = ref === "${NODE_BASE_IMAGE}" ? argMatch[1] : ref;
      assert.match(
        resolved,
        /@sha256:[0-9a-f]{64}$/,
        `${name} FROM reference '${ref}' must resolve to an immutable @sha256 digest.`,
      );
      assert.equal(resolved, PINNED_NODE_IMAGE);
    }
  }
});

test("All Dockerfiles enforce non-root numeric user, read-only friendly env, and no unsafe patterns", () => {
  for (const [name, content] of DOCKERFILES) {
    const active = stripComments(content);

    assert.match(active, /^USER\s+1000:1000$/m, `${name} must run as numeric non-root 1000:1000.`);
    assert.doesNotMatch(active, /^USER\s+(root|0(:0)?)\s*$/m, `${name} must never run as root.`);
    assert.match(active, /HOME=\/tmp\b/, `${name} must set HOME=/tmp for read-only rootfs compatibility.`);
    assert.match(
      active,
      /org\.opencontainers\.image\.licenses="Apache-2\.0"/,
      `${name} must declare Apache-2.0 OCI license label.`,
    );
    assert.match(active, /COPY\s+--chown=0:0\s+LICENSE\s+NOTICE\b/, `${name} must copy LICENSE and NOTICE.`);

    // No mutable latest tag, no curl|sh / wget|sh, no inline secrets
    assert.doesNotMatch(active, /:latest\b/i, `${name} must not reference :latest.`);
    assert.doesNotMatch(active, /\bcurl\b[^|\n]*\|\s*(ba)?sh\b/i, `${name} must not use curl | sh.`);
    assert.doesNotMatch(active, /\bwget\b[^|\n]*\|\s*(ba)?sh\b/i, `${name} must not use wget | sh.`);
    assert.doesNotMatch(
      active,
      /\b(GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|LUREGATE_TEST_SECRET|API_KEY|PASSWORD)\s*=/i,
      `${name} must not embed secrets or tokens.`,
    );
    assert.doesNotMatch(active, /ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}/, `${name} must not contain token patterns.`);
  }
});

test("Dockerfile.core and Dockerfile.decoy stay minimal and scanner-free", () => {
  const coreActive = stripComments(DOCKERFILE_CORE);
  assert.match(coreActive, /@luregate\/core/);
  assert.match(coreActive, /@luregate\/cli/);
  assert.match(coreActive, /@luregate\/decoy/);
  assert.match(coreActive, /@luregate\/catalog/);
  assert.match(coreActive, /npm ci --ignore-scripts/);
  assert.doesNotMatch(coreActive, /\b(apt-get|curl|wget|gitleaks|betterleaks|trivy|opengrep|semgrep|nuclei)\b/i);
  assert.ok(coreActive.includes(`LUREGATE_VERSION=${PINNED_CLI_VERSION}`));

  const decoyActive = stripComments(DOCKERFILE_DECOY);
  assert.match(decoyActive, /--workspace=@luregate\/decoy/);
  assert.match(decoyActive, /LUREGATE_LOCAL_INBOX=false/);
  assert.match(decoyActive, /EXPOSE\s+4040/);
  assert.match(decoyActive, /HEALTHCHECK/);
  assert.match(decoyActive, /127\.0\.0\.1:4040\/health/);
  assert.doesNotMatch(decoyActive, /@luregate\/(cli|core|catalog)/);
  assert.doesNotMatch(decoyActive, /\b(apt-get|curl|wget|postgres|pg|mysql|sqlite|gitleaks|trivy|nuclei)\b/i);
});

test("Dockerfile.full enforces fail-closed pinned scanner ARGs with zero fabricated checksums", () => {
  const fullActive = stripComments(DOCKERFILE_FULL);

  // Baseline versions must match docs/scanner-operations.md
  const expectedVersions = {
    GITLEAKS: "v8.30.1",
    BETTERLEAKS: "v2.0.3",
    TRIVY: "v0.77.0",
    OPENGREP: "v2.2.0",
    NUCLEI: "v3.11.1",
    SEMGREP: "1.190.0",
  };
  for (const [tool, version] of Object.entries(expectedVersions)) {
    assert.ok(
      SCANNER_OPS_MD.includes(`\`${version}\``),
      `Expected ${tool} version ${version} in docs/scanner-operations.md.`,
    );
    assert.match(
      fullActive,
      new RegExp(`^ARG\\s+${tool}_VERSION=${version.replace(/\./g, "\\.")}$`, "m"),
      `Dockerfile.full must default ${tool}_VERSION to ${version}.`,
    );
    assert.match(
      fullActive,
      new RegExp(`^ARG\\s+${tool}_URL=""$`, "m"),
      `Dockerfile.full must leave ${tool}_URL empty by default (fail-closed).`,
    );
    assert.match(
      fullActive,
      new RegExp(`^ARG\\s+${tool}_SHA256=""$`, "m"),
      `Dockerfile.full must leave ${tool}_SHA256 empty by default (fail-closed, no fake checksum).`,
    );
  }

  // Semgrep is opt-in and no semgrep-rules or trivy-db are downloaded
  assert.match(fullActive, /^ARG\s+INCLUDE_SEMGREP=false$/m);
  assert.doesNotMatch(fullActive, /semgrep-rules/i);
  assert.doesNotMatch(fullActive, /trivy-db/i);
  assert.doesNotMatch(fullActive, /nuclei-templates/i);

  // Must not contain any 64-hex literal checksum other than the verified Node.js FROM digest
  const allHex64 = [...fullActive.matchAll(/[0-9a-f]{64}/g)].map((m) => m[0]);
  const nodeDigest = PINNED_NODE_IMAGE.split("@sha256:")[1];
  assert.ok(allHex64.length > 0);
  for (const digest of allHex64) {
    assert.equal(digest, nodeDigest, `Unexpected hardcoded SHA-256 '${digest}' in Dockerfile.full.`);
  }

  // Fetcher tooling must stay in the throwaway scanners stage, before runtime stage
  const aptIdx = fullActive.indexOf("apt-get install");
  const runtimeIdx = fullActive.indexOf("AS runtime");
  assert.ok(aptIdx !== -1 && runtimeIdx !== -1 && aptIdx < runtimeIdx);
  assert.doesNotMatch(fullActive.slice(runtimeIdx), /\b(apt-get|curl|wget|unzip)\b/);

  // Must verify SHA-256 strictly with HTTPS enforcement
  assert.match(fullActive, /--proto '=https'/);
  assert.match(fullActive, /--tlsv1\.2/);
  assert.match(fullActive, /sha256sum --check --strict/);
  assert.match(fullActive, /SEMGREP_SEND_METRICS=off/);
  assert.match(fullActive, /TRIVY_CACHE_DIR=\/tmp\/trivy-cache/);
});

test("Dockerfile.full validate_and_install shell guard passes sh -n and fails closed", () => {
  const fn = extractDockerfileValidateFunction();
  const syntax = spawnSync("sh", ["-n"], { input: `${fn}\n`, encoding: "utf8" });
  assert.equal(syntax.status, 0, `sh -n failed: ${syntax.stderr}`);

  const validHex = "a".repeat(64);
  const cases = [
    { label: "empty version", args: ["gitleaks", "", "https://example.invalid/g.tar.gz", validHex], err: /version ARG must not be empty/ },
    { label: "latest version", args: ["gitleaks", "latest", "https://example.invalid/g.tar.gz", validHex], err: /must be pinned/ },
    { label: "main version", args: ["gitleaks", "main", "https://example.invalid/g.tar.gz", validHex], err: /must be pinned/ },
    { label: "empty url", args: ["gitleaks", "v8.30.1", "", validHex], err: /URL ARG is required/ },
    { label: "http url", args: ["gitleaks", "v8.30.1", "http://example.invalid/g.tar.gz", validHex], err: /must use https:\/\// },
    { label: "empty sha256", args: ["gitleaks", "v8.30.1", "https://example.invalid/g.tar.gz", ""], err: /SHA-256 checksum ARG is required/ },
    { label: "short sha256", args: ["gitleaks", "v8.30.1", "https://example.invalid/g.tar.gz", "abcd1234"], err: /64 lowercase hex/ },
    { label: "uppercase sha256", args: ["gitleaks", "v8.30.1", "https://example.invalid/g.tar.gz", "A".repeat(64)], err: /64 lowercase hex/ },
  ];

  for (const c of cases) {
    const res = spawnSync(
      "sh",
      ["-c", `set -eu\n${fn}\nvalidate_and_install "$1" "$2" "$3" "$4"`, "--", ...c.args],
      { encoding: "utf8" },
    );
    assert.notEqual(res.status, 0, `Expected failure for case: ${c.label}`);
    assert.match(res.stderr, c.err, `Unexpected stderr for case: ${c.label}`);
  }
});

test("Release workflow enforces minimal permissions, pinned SHAs (no fake SHAs), SBOM, Cosign keyless, and immutable digests", () => {
  // Top-level minimal permissions
  assert.match(RELEASE_WORKFLOW, /^permissions: \{\}$/m);

  // Triggered by v* release tags or opt-in workflow_dispatch
  assert.match(RELEASE_WORKFLOW, /tags:\s*\n\s*-\s*"v\*"/);
  assert.match(RELEASE_WORKFLOW, /workflow_dispatch:/);
  assert.match(RELEASE_WORKFLOW, /push:\s*\n\s*description:[^\n]*\n\s*required:\s*false\s*\n\s*default:\s*false/);

  // Job permissions: validate is read-only; publish-sign has contents: read, packages: write, id-token: write
  const validateIdx = RELEASE_WORKFLOW.indexOf("  validate:");
  const publishIdx = RELEASE_WORKFLOW.indexOf("  publish-sign:");
  assert.ok(validateIdx !== -1 && publishIdx !== -1 && validateIdx < publishIdx);
  const validateBlock = RELEASE_WORKFLOW.slice(validateIdx, publishIdx);
  const publishBlock = RELEASE_WORKFLOW.slice(publishIdx);

  assert.match(validateBlock, /permissions:\s*\n\s*contents: read\s*\n/);
  assert.doesNotMatch(validateBlock, /packages:\s*write|id-token:\s*write|write-all/);
  assert.match(publishBlock, /permissions:\s*\n\s*contents: read\s*\n\s*packages: write\s*\n\s*id-token: write\s*\n/);
  assert.doesNotMatch(publishBlock, /write-all|contents:\s*write/);

  // Every `uses:` line must be pinned to a full 40-hex SHA or an explicit non-hex placeholder
  const usesLines = [...RELEASE_WORKFLOW.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  assert.ok(usesLines.length >= 8, "Expected release workflow to reference checkout, setup-node, build, sbom, cosign, and upload actions.");

  const placeholderRe = /^REPLACE_WITH_VERIFIED_40_HEX_SHA_[A-Z0-9_]+$/;
  const hex40Re = /^[0-9a-f]{40}$/;

  for (const spec of usesLines) {
    const [action, ref] = spec.split("@");
    assert.ok(ref, `Action '${spec}' must include @ref.`);
    assert.doesNotMatch(ref, /^(v\d+|main|master|latest|edge)$/i, `Action '${spec}' must not use a mutable tag.`);
    if (action === "actions/checkout") {
      assert.equal(ref, CHECKOUT_SHA, "actions/checkout must match CHECKOUT_SHA from workflows.ts.");
    } else if (action === "actions/setup-node") {
      assert.equal(ref, SETUP_NODE_SHA, "actions/setup-node must match SETUP_NODE_SHA from workflows.ts.");
    } else {
      assert.ok(
        hex40Re.test(ref) || placeholderRe.test(ref),
        `Action '${spec}' must use a verified 40-hex SHA or explicit REPLACE_WITH_VERIFIED_40_HEX_SHA_* placeholder.`,
      );
      if (hex40Re.test(ref)) {
        assert.doesNotMatch(ref, /^(.)\1{39}$/, `Suspicious repeated-char SHA in '${spec}'.`);
        assert.doesNotMatch(ref, /^(deadbeef|01234567|abcdef01)/, `Suspicious fake SHA in '${spec}'.`);
      }
    }
  }

  // Fail-closed guard for remaining placeholders
  assert.match(publishBlock, /grep -q 'REPLACE_WITH_VERIFIED_40_HEX_SHA_'/);

  // Never push :latest as a tag
  const activeWf = stripComments(RELEASE_WORKFLOW);
  assert.doesNotMatch(activeWf, /tags:[^\n]*:latest/i);
  assert.doesNotMatch(activeWf, /:latest\b/i);
  assert.match(activeWf, /persist-credentials:\s*false/);
  assert.match(activeWf, /runs-on:\s*ubuntu-24\.04/);

  // Fail-closed full scanner variable check
  for (const tool of ["GITLEAKS", "BETTERLEAKS", "TRIVY", "OPENGREP", "NUCLEI"]) {
    assert.ok(activeWf.includes(`${tool}_URL`));
    assert.ok(activeWf.includes(`${tool}_SHA256`));
  }

  // Digest validation, dual SBOMs, keyless Cosign sign/attest/verify
  assert.match(activeWf, /\^sha256:\[0-9a-f\]\{64\}\$/);
  assert.match(activeWf, /format:\s*spdx-json/);
  assert.match(activeWf, /format:\s*cyclonedx-json/);
  assert.match(activeWf, /image:\s*\$\{\{\s*steps\.ref\.outputs\.immutable_ref\s*\}\}/);
  assert.match(activeWf, /cosign sign --yes "\$IMMUTABLE_REF"/);
  assert.match(activeWf, /cosign attest --yes --type spdxjson/);
  assert.match(activeWf, /cosign attest --yes --type cyclonedx/);
  assert.match(activeWf, /cosign verify\b/);
  assert.match(activeWf, /cosign verify-attestation\b/);
  assert.match(activeWf, /https:\/\/token\.actions\.githubusercontent\.com/);
  assert.match(activeWf, /immutableRef/);

  // All inline workflow scripts pass bash -n
  const blocks = extractWorkflowBlockScalars(RELEASE_WORKFLOW);
  assert.ok(blocks.length >= 5, "Expected at least 5 inline run blocks in release workflow.");
  for (const block of blocks) {
    const check = spawnSync("bash", ["-n"], { input: `${block.script}\n`, encoding: "utf8" });
    assert.equal(check.status, 0, `bash -n failed for workflow script at line ${block.line}: ${check.stderr}`);
  }
});

test("OCI README and docs/oci-images.md document variants, pinning, SBOM, Cosign, and honest verification limits", () => {
  for (const [label, text] of [
    ["kits/oci/README.md", KIT_README],
    ["docs/oci-images.md", DOCS_OCI],
  ]) {
    assert.match(text, /Dockerfile\.core/, `${label} must mention Dockerfile.core.`);
    assert.match(text, /Dockerfile\.full/, `${label} must mention Dockerfile.full.`);
    assert.match(text, /Dockerfile\.decoy/, `${label} must mention Dockerfile.decoy.`);
    assert.match(text, /@sha256:/, `${label} must document immutable @sha256: consumption.`);
    assert.match(text, /SPDX/i, `${label} must mention SPDX SBOMs.`);
    assert.match(text, /CycloneDX/i, `${label} must mention CycloneDX SBOMs.`);
    assert.match(text, /cosign/i, `${label} must mention Cosign keyless signing.`);
    assert.match(text, /REPLACE_WITH_VERIFIED_40_HEX_SHA_/, `${label} must explain action SHA placeholders.`);
    assert.match(text, /not/i, `${label} must state what has not been tested live.`);
    assert.match(text, /semgrep-rules/i, `${label} must note semgrep-rules exclusion.`);
  }

  assert.match(KIT_README, /## Removal/);
  assert.match(KIT_README, /node --test kits\/oci\/oci-kit\.test\.mjs/);
  assert.match(DOCS_OCI, /Verified locally/);
  assert.match(DOCS_OCI, /Pending live execution/);
  assert.match(DOCS_OCI, /trivy/i);
  assert.match(DOCS_OCI, /syft/i);
});
