export const CHECKOUT_SHA = "d23441a48e516b6c34aea4fa41551a30e30af803"; // actions/checkout v6.1.0
export const CHECKOUT_VERSION = "v6.1.0";
export const SETUP_NODE_SHA = "249970729cb0ef3589644e2896645e5dc5ba9c38"; // actions/setup-node v6.5.0
export const SETUP_NODE_VERSION = "v6.5.0";
export const PINNED_RUNNER_IMAGE = "ubuntu-24.04";
export const PINNED_NODE_VERSION = "22.24.0";
export const PINNED_CLI_VERSION = "0.1.0";
export const PINNED_GITLAB_NODE_IMAGE =
  "node:22.24.0-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070";

export const DISTRIBUTED_CI_KIT_PATHS = {
  githubPr: "kits/github-actions/luregate-pr.yml",
  githubStaging: "kits/github-actions/luregate-staging.yml",
  gitlabCi: "kits/gitlab-ci/.gitlab-ci.luregate.yml",
  bitbucketPipelines: "kits/bitbucket-pipelines/bitbucket-pipelines.luregate.yml",
} as const;

export interface DistributedCiKit {
  relativePath: (typeof DISTRIBUTED_CI_KIT_PATHS)[keyof typeof DISTRIBUTED_CI_KIT_PATHS];
  content: string;
}

const CLI_MISSING_PRIMARY_MSG =
  "Pinned Luregate CLI v${LUREGATE_CLI_VERSION} is required. Unpinned 'npx --yes @luregate/cli' is disabled (@luregate/cli is not published on public npm yet).";
const CLI_MISSING_HINT_MSG =
  "Provide a lockfile-pinned install (./node_modules/.bin/luregate), a pre-installed 'luregate' binary, or set LUREGATE_CLI_BIN.";

function indentLines(text: string, spaces: number): string {
  const prefix = " ".repeat(spaces);
  return text
    .split("\n")
    .map((line) => (line.length === 0 ? "" : `${prefix}${line}`))
    .join("\n");
}

/**
 * Shared Node.js ESM verification script embedded in GitHub Actions, GitLab CI,
 * and Bitbucket Pipelines templates.
 * Must not contain single quotes because it is passed via `node --input-type=module -e '...'`.
 */
function renderCliVersionVerifierScript(): string {
  return [
    'import { existsSync, readFileSync, realpathSync } from "node:fs";',
    'import { dirname, resolve } from "node:path";',
    "const [binPath, expected, checkLocal] = process.argv.slice(1);",
    "const resolved = realpathSync(binPath);",
    "const candidates = [",
    '  resolve(dirname(resolved), "..", "package.json"),',
    '  resolve(dirname(resolved), "package.json"),',
    "];",
    'if (checkLocal === "true") {',
    '  candidates.push(resolve("node_modules/@luregate/cli/package.json"));',
    "}",
    "for (const pkgPath of candidates) {",
    "  if (!existsSync(pkgPath)) continue;",
    "  let pkg;",
    "  try {",
    '    pkg = JSON.parse(readFileSync(pkgPath, "utf8"));',
    "  } catch {",
    "    continue;",
    "  }",
    '  if (pkg?.name === "@luregate/cli") {',
    "    if (pkg.version !== expected) {",
    "      console.error(`Luregate CLI version mismatch (${pkgPath}): found ${pkg.version}, expected pinned ${expected}.`);",
    "      process.exit(2);",
    "    }",
    "    process.exit(0);",
    "  }",
    "}",
    'console.error("Cannot verify Luregate CLI version: missing or invalid @luregate/cli package metadata.");',
    "process.exit(2);",
  ].join("\n");
}

function renderGithubErrorReport(options: {
  title: string;
  summaryHeading?: string;
  writeStepSummary: boolean;
  writeStderr: boolean;
}): string {
  const lines = [`echo "::error title=${options.title}::\${MSG}"`];
  if (options.writeStepSummary && options.summaryHeading) {
    lines.push(
      'if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then',
      "  {",
      `    echo "${options.summaryHeading}"`,
      '    echo ""',
      '    echo "$MSG"',
      '  } >> "$GITHUB_STEP_SUMMARY"',
      "fi",
    );
  }
  if (options.writeStderr) {
    lines.push('echo "$MSG" >&2');
  }
  lines.push("exit 2");
  return lines.join("\n");
}

function renderGithubCliBootstrap(options: { writeStepSummary: boolean }): string {
  const missingConfiguredBin = indentLines(
    [
      'MSG="Configured LUREGATE_CLI_BIN not found: $LUREGATE_CLI_BIN (expected pinned @luregate/cli@${LUREGATE_CLI_VERSION})."',
      renderGithubErrorReport({
        title: "Pinned Luregate CLI not found",
        summaryHeading: "### Incomplete check: pinned Luregate CLI not found",
        writeStepSummary: options.writeStepSummary,
        writeStderr: true,
      }),
    ].join("\n"),
    4,
  );

  const missingCli = indentLines(
    [
      `MSG="${CLI_MISSING_PRIMARY_MSG} ${CLI_MISSING_HINT_MSG}"`,
      renderGithubErrorReport({
        title: "Pinned Luregate CLI not found",
        summaryHeading: "### Incomplete check: pinned Luregate CLI not found",
        writeStepSummary: options.writeStepSummary,
        writeStderr: true,
      }),
    ].join("\n"),
    2,
  );

  const versionMismatch = indentLines(
    [
      'MSG="Luregate CLI version does not match pinned v${LUREGATE_CLI_VERSION}."',
      renderGithubErrorReport({
        title: "Luregate CLI version mismatch",
        summaryHeading: "### Incomplete check: Luregate CLI version mismatch",
        writeStepSummary: options.writeStepSummary,
        writeStderr: false,
      }),
    ].join("\n"),
    2,
  );

  return [
    "set -euo pipefail",
    "CLI_CMD=()",
    'CHECK_LOCAL_NODE_MODULES="false"',
    'if [ -n "${LUREGATE_CLI_BIN:-}" ]; then',
    '  if [ -f "$LUREGATE_CLI_BIN" ] && [ -x "$LUREGATE_CLI_BIN" ]; then',
    '    CLI_CMD=("$LUREGATE_CLI_BIN")',
    '  elif [ -f "$LUREGATE_CLI_BIN" ]; then',
    '    CLI_CMD=("node" "$LUREGATE_CLI_BIN")',
    "  else",
    missingConfiguredBin,
    "  fi",
    '  CLI_TARGET="$LUREGATE_CLI_BIN"',
    'elif [ -f "./node_modules/.bin/luregate" ] && [ -x "./node_modules/.bin/luregate" ]; then',
    '  CLI_CMD=("./node_modules/.bin/luregate")',
    '  CLI_TARGET="./node_modules/.bin/luregate"',
    '  CHECK_LOCAL_NODE_MODULES="true"',
    "elif command -v luregate >/dev/null 2>&1; then",
    "  CLI_TARGET=$(command -v luregate)",
    '  CLI_CMD=("$CLI_TARGET")',
    "else",
    missingCli,
    "fi",
    "",
    "if ! node --input-type=module -e '",
    indentLines(renderCliVersionVerifierScript(), 2),
    '\' "$CLI_TARGET" "$LUREGATE_CLI_VERSION" "$CHECK_LOCAL_NODE_MODULES"; then',
    versionMismatch,
    "fi",
  ].join("\n");
}

function renderGithubSetupSteps(options: { fetchFullHistory: boolean }): string {
  const checkoutLines = [
    "- name: Checkout repository",
    `  uses: actions/checkout@${CHECKOUT_SHA} # ${CHECKOUT_VERSION}`,
    "  with:",
    "    persist-credentials: false",
  ];
  if (options.fetchFullHistory) {
    checkoutLines.push("    fetch-depth: 0");
  }

  const setupNodeLines = [
    "- name: Setup Node.js",
    `  uses: actions/setup-node@${SETUP_NODE_SHA} # ${SETUP_NODE_VERSION}`,
    "  with:",
    `    node-version: "${PINNED_NODE_VERSION}"`,
    "    package-manager-cache: false",
  ];

  return `${checkoutLines.join("\n")}\n\n${setupNodeLines.join("\n")}`;
}

function renderGithubControlDiffStep(): string {
  const runScript = [
    "set -euo pipefail",
    "MISSING=()",
    'if [ -z "${BASE_SHA:-}" ] || ! git cat-file -e "${BASE_SHA}^{commit}" 2>/dev/null; then',
    '  MISSING+=("base (${BASE_SHA:-unset})")',
    "fi",
    'if [ -z "${HEAD_SHA:-}" ] || ! git cat-file -e "${HEAD_SHA}^{commit}" 2>/dev/null; then',
    '  MISSING+=("head (${HEAD_SHA:-unset})")',
    "fi",
    'if [ "${#MISSING[@]}" -gt 0 ]; then',
    '  MSG="Comparison commit(s) unavailable in local checkout: ${MISSING[*]}. Security control changes could not be verified."',
    '  echo "::error title=Luregate comparison commits unavailable::${MSG}"',
    '  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then',
    "    {",
    '      echo "### Incomplete check: comparison commits unavailable"',
    '      echo ""',
    '      echo "$MSG"',
    '      echo "Ensure checkout fetches both PR base and head commits (for example, \\`fetch-depth: 0\\`)."',
    '    } >> "$GITHUB_STEP_SUMMARY"',
    "  fi",
    '  echo "$MSG" >&2',
    "  exit 2",
    "fi",
    "",
    'CHANGED=$(git diff --name-only "$BASE_SHA" "$HEAD_SHA" -- luregate.config.json \'supabase/tests/**\' \'.github/workflows/luregate*.yml\' \'AGENTS.md\')',
    'if [ -n "$CHANGED" ]; then',
    '  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then',
    "    {",
    '      echo "### Review required: security controls were modified"',
    '      echo "The following control files changed in this PR:"',
    "      echo '```'",
    '      echo "$CHANGED"',
    "      echo '```'",
    '    } >> "$GITHUB_STEP_SUMMARY"',
    "  fi",
    "fi",
  ].join("\n");

  return [
    "- name: Flag changes to security controls (PR review guard)",
    "  if: github.event_name == 'pull_request'",
    "  env:",
    "    BASE_SHA: ${{ github.event.pull_request.base.sha }}",
    "    HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
    "  run: |",
    indentLines(runScript, 4),
  ].join("\n");
}

function renderGithubEnvBlock(): string {
  return [
    "env:",
    `  LUREGATE_CLI_VERSION: "${PINNED_CLI_VERSION}"`,
    "  LUREGATE_CLI_BIN: ${{ vars.LUREGATE_CLI_BIN }}",
  ].join("\n");
}

/**
 * Shared GitHub Actions PR / main branch security gate workflow.
 * Used verbatim by both `luregate init` (`.github/workflows/luregate.yml`)
 * and the distributed kit (`kits/github-actions/luregate-pr.yml`).
 */
export function buildGithubPrWorkflowYaml(): string {
  const runCheckScript = [
    renderGithubCliBootstrap({ writeStepSummary: true }),
    "",
    "set +e",
    '"${CLI_CMD[@]}" check . --markdown > luregate-report.md',
    "EXIT_CODE=$?",
    "set -e",
    'if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then',
    '  cat luregate-report.md >> "$GITHUB_STEP_SUMMARY"',
    "fi",
    'if [ -n "${GITHUB_OUTPUT:-}" ]; then',
    '  echo "exit_code=$EXIT_CODE" >> "$GITHUB_OUTPUT"',
    "fi",
    'exit "$EXIT_CODE"',
  ].join("\n");

  const runCheckStep = [
    "- name: Run Luregate checks (fail on error OR incomplete)",
    "  id: luregate",
    "  run: |",
    indentLines(runCheckScript, 4),
  ].join("\n");

  return [
    "name: Luregate Security Gate",
    "",
    "on:",
    "  pull_request:",
    "    branches: [main]",
    "  push:",
    "    branches: [main]",
    "",
    "permissions: {}",
    "",
    "concurrency:",
    "  group: luregate-${{ github.ref }}",
    "  cancel-in-progress: true",
    "",
    renderGithubEnvBlock(),
    "",
    "jobs:",
    "  security-gate:",
    "    name: Luregate Security Gate",
    `    runs-on: ${PINNED_RUNNER_IMAGE}`,
    "    timeout-minutes: 10",
    "    permissions:",
    "      contents: read",
    "    steps:",
    indentLines(renderGithubSetupSteps({ fetchFullHistory: true }), 6),
    "",
    indentLines(renderGithubControlDiffStep(), 6),
    "",
    indentLines(runCheckStep, 6),
    "",
  ].join("\n");
}

/**
 * Alias preserved for existing callers (`luregate init` and `@luregate/core` consumers).
 */
export function buildPrWorkflowYaml(): string {
  return buildGithubPrWorkflowYaml();
}

/**
 * Shared GitHub Actions post-deploy staging self-test workflow (`kits/github-actions/luregate-staging.yml`).
 */
export function buildGithubStagingWorkflowYaml(): string {
  const selfTestScript = [
    renderGithubCliBootstrap({ writeStepSummary: false }),
    "",
    '"${CLI_CMD[@]}" self-test --url "$LUREGATE_DECOY_URL" --expect-version "$RELEASE_VERSION"',
  ].join("\n");

  const selfTestStep = [
    "- name: Run decoy self-test (test channel only)",
    "  env:",
    "    LUREGATE_DECOY_URL: ${{ secrets.LUREGATE_DECOY_URL }}",
    "    LUREGATE_TEST_SECRET: ${{ secrets.LUREGATE_TEST_SECRET }}",
    "    RELEASE_VERSION: ${{ inputs.release_version }}",
    "  run: |",
    indentLines(selfTestScript, 4),
  ].join("\n");

  return [
    "name: Luregate Post-Deploy Self-Test (Staging)",
    "",
    "on:",
    "  workflow_dispatch:",
    "    inputs:",
    "      release_version:",
    '        description: "Release version deployed to staging"',
    "        required: true",
    "        type: string",
    "",
    "permissions: {}",
    "",
    renderGithubEnvBlock(),
    "",
    "jobs:",
    "  decoy-self-test:",
    "    name: Staging Decoy Self-Test",
    `    runs-on: ${PINNED_RUNNER_IMAGE}`,
    "    timeout-minutes: 5",
    "    environment: staging",
    "    permissions:",
    "      contents: read",
    "    steps:",
    indentLines(renderGithubSetupSteps({ fetchFullHistory: false }), 6),
    "",
    indentLines(selfTestStep, 6),
    "",
  ].join("\n");
}

/**
 * Shared POSIX `sh` helper function embedded in GitLab CI and Bitbucket Pipelines templates.
 * Resolves the CLI in strict order (`LUREGATE_CLI_BIN` -> `./node_modules/.bin/luregate` -> `PATH`),
 * verifies pinned `@luregate/cli` package metadata before execution, and preserves exact exit codes.
 */
function renderPosixCliHelper(): string {
  return [
    "run_luregate() {",
    '  CLI_USE_NODE="false"',
    '  CHECK_LOCAL_NODE_MODULES="false"',
    '  if [ -n "${LUREGATE_CLI_BIN:-}" ]; then',
    '    if [ -f "$LUREGATE_CLI_BIN" ] && [ -x "$LUREGATE_CLI_BIN" ]; then',
    '      CLI_TARGET="$LUREGATE_CLI_BIN"',
    '    elif [ -f "$LUREGATE_CLI_BIN" ]; then',
    '      CLI_TARGET="$LUREGATE_CLI_BIN"',
    '      CLI_USE_NODE="true"',
    "    else",
    '      echo "Configured LUREGATE_CLI_BIN not found: $LUREGATE_CLI_BIN (expected pinned @luregate/cli@${LUREGATE_CLI_VERSION})." >&2',
    "      return 2",
    "    fi",
    '  elif [ -f "./node_modules/.bin/luregate" ] && [ -x "./node_modules/.bin/luregate" ]; then',
    '    CLI_TARGET="./node_modules/.bin/luregate"',
    '    CHECK_LOCAL_NODE_MODULES="true"',
    "  elif command -v luregate >/dev/null 2>&1; then",
    '    CLI_TARGET="$(command -v luregate)"',
    "  else",
    `    echo "${CLI_MISSING_PRIMARY_MSG}" >&2`,
    `    echo "${CLI_MISSING_HINT_MSG}" >&2`,
    "    return 2",
    "  fi",
    "",
    "  node --input-type=module -e '",
    indentLines(renderCliVersionVerifierScript(), 4),
    '  \' "$CLI_TARGET" "$LUREGATE_CLI_VERSION" "$CHECK_LOCAL_NODE_MODULES" || return 2',
    "",
    '  if [ "$CLI_USE_NODE" = "true" ]; then',
    '    node "$CLI_TARGET" "$@"',
    "  else",
    '    "$CLI_TARGET" "$@"',
    "  fi",
    "}",
  ].join("\n");
}

/**
 * Shared GitLab CI template (`kits/gitlab-ci/.gitlab-ci.luregate.yml`).
 * Preserves POSIX `sh` compatibility, single-execution multi-format reporting, and pinned metadata verification.
 */
export function buildGitlabCiYaml(): string {
  const cliHelper = renderPosixCliHelper();

  return [
    "# Include this template in your .gitlab-ci.yml:",
    "# include:",
    "#   - local: 'kits/gitlab-ci/.gitlab-ci.luregate.yml'",
    "#",
    "# Distribution note: @luregate/cli is not published on public npm yet.",
    `# Provide a pinned ${PINNED_CLI_VERSION} CLI binary before running (e.g. a lockfile-installed`,
    "# ./node_modules/.bin/luregate, a pre-installed 'luregate' binary on PATH, or",
    "# the LUREGATE_CLI_BIN CI variable).",
    "",
    "variables:",
    `  LUREGATE_CLI_VERSION: "${PINNED_CLI_VERSION}"`,
    "",
    "stages:",
    "  - security",
    "  - verify-staging",
    "",
    ".luregate_base:",
    `  image: ${PINNED_GITLAB_NODE_IMAGE}`,
    "  before_script:",
    "    - &luregate_cli_helper |",
    indentLines(cliHelper, 6),
    "",
    "luregate_gate:",
    "  stage: security",
    `  image: ${PINNED_GITLAB_NODE_IMAGE}`,
    "  script:",
    "    - *luregate_cli_helper",
    "    - run_luregate check . --markdown --sarif-out luregate.sarif --markdown-out luregate-report.md --gitlab-sast-out gl-sast-report.json",
    "  artifacts:",
    "    when: always",
    "    expire_in: 14 days",
    "    reports:",
    "      sast: gl-sast-report.json",
    "    paths:",
    "      - luregate.sarif",
    "      - luregate-report.md",
    "",
    "luregate_staging_self_test:",
    "  stage: verify-staging",
    `  image: ${PINNED_GITLAB_NODE_IMAGE}`,
    "  rules:",
    "    - if: '$LUREGATE_DECOY_URL && $LUREGATE_TEST_SECRET'",
    "      when: on_success",
    "    - when: never",
    "  script:",
    "    - *luregate_cli_helper",
    '    - run_luregate self-test --url "$LUREGATE_DECOY_URL" --expect-version "$CI_COMMIT_SHORT_SHA"',
    "",
  ].join("\n");
}

/**
 * Shared Bitbucket Pipelines template (`kits/bitbucket-pipelines/bitbucket-pipelines.luregate.yml`).
 * Preserves POSIX `sh` compatibility, single-execution multi-format reporting, pinned container digest,
 * and pinned CLI metadata verification.
 */
export function buildBitbucketPipelinesYaml(): string {
  const cliHelper = [
    `LUREGATE_CLI_VERSION="${PINNED_CLI_VERSION}"`,
    renderPosixCliHelper(),
  ].join("\n");

  return [
    "# Drop-in Bitbucket Pipelines configuration for Luregate.",
    "# Copy this file to bitbucket-pipelines.yml or merge its image, definitions,",
    "# and pipelines blocks into your existing bitbucket-pipelines.yml.",
    "#",
    "# Distribution note: @luregate/cli is not published on public npm yet.",
    `# Provide a pinned ${PINNED_CLI_VERSION} CLI binary before running (e.g. a lockfile-installed`,
    "# ./node_modules/.bin/luregate, a pre-installed 'luregate' binary on PATH, or",
    "# the LUREGATE_CLI_BIN repository/deployment variable).",
    "#",
    "# Verification note: Bitbucket Cloud execution has not been tested live in",
    "# this repository. Validate in a test branch before requiring this pipeline.",
    "",
    `image: ${PINNED_GITLAB_NODE_IMAGE}`,
    "",
    "definitions:",
    "  steps:",
    "    - step: &luregate-gate",
    "        name: Luregate Security Gate",
    `        image: ${PINNED_GITLAB_NODE_IMAGE}`,
    "        script:",
    "          - &luregate-cli-helper |",
    indentLines(cliHelper, 12),
    "          - run_luregate check . --markdown --sarif-out luregate.sarif --markdown-out luregate-report.md",
    "        artifacts:",
    "          - luregate.sarif",
    "          - luregate-report.md",
    "",
    "    - step: &luregate-staging-self-test",
    "        name: Luregate Staging Decoy Self-Test",
    `        image: ${PINNED_GITLAB_NODE_IMAGE}`,
    "        deployment: staging",
    "        script:",
    "          - *luregate-cli-helper",
    "          - |",
    '            if [ -z "${LUREGATE_DECOY_URL:-}" ] || [ -z "${LUREGATE_TEST_SECRET:-}" ]; then',
    '              echo "Staging self-test requires LUREGATE_DECOY_URL and LUREGATE_TEST_SECRET deployment variables." >&2',
    "              exit 2",
    "            fi",
    '            run_luregate self-test --url "$LUREGATE_DECOY_URL" --expect-version "$BITBUCKET_COMMIT"',
    "",
    "pipelines:",
    "  pull-requests:",
    "    '**':",
    "      - step: *luregate-gate",
    "",
    "  branches:",
    "    main:",
    "      - step: *luregate-gate",
    "",
    "  custom:",
    "    luregate-staging-self-test:",
    "      - step: *luregate-staging-self-test",
    "",
  ].join("\n");
}

/**
 * Returns the deterministic list of all distributed CI kit files rendered from shared templates.
 */
export function renderDistributedCiKits(): DistributedCiKit[] {
  return [
    {
      relativePath: DISTRIBUTED_CI_KIT_PATHS.githubPr,
      content: buildGithubPrWorkflowYaml(),
    },
    {
      relativePath: DISTRIBUTED_CI_KIT_PATHS.githubStaging,
      content: buildGithubStagingWorkflowYaml(),
    },
    {
      relativePath: DISTRIBUTED_CI_KIT_PATHS.gitlabCi,
      content: buildGitlabCiYaml(),
    },
    {
      relativePath: DISTRIBUTED_CI_KIT_PATHS.bitbucketPipelines,
      content: buildBitbucketPipelinesYaml(),
    },
  ];
}
