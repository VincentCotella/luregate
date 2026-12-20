import { resolve } from "node:path";
import {
  applyHooksInstallPlan,
  applyHooksUninstallPlan,
  formatHooksInstallPlan,
  formatHooksStatus,
  formatHooksUninstallPlan,
  GUIDANCE_TARGETS,
  HOOK_INTEGRATIONS,
  inspectHooksStatus,
  planHooksInstall,
  planHooksUninstall,
  type GuidanceTarget,
  type HookIntegration,
} from "@luregate/core";
import {
  AGENT_JSON_CONTRACT_VERSION,
  buildCliErrorEnvelope,
  buildHooksMutationDiagnostics,
  buildHooksStatusDiagnostics,
  hasJsonFlag,
  redactCliText,
  type AgentJsonCommand,
} from "./agent-json.js";
import { runCheckCommand } from "./check.js";

export type HooksSubcommand = "install" | "uninstall" | "status" | "run";

export interface ParsedHooksArgs {
  subcommand: HooksSubcommand;
  targetDir: string;
  hooks: HookIntegration[];
  guidance: GuidanceTarget[];
  apply: boolean;
  asJson: boolean;
  runArgs: string[];
}

export interface RunHooksCommandDeps {
  cwd?: string;
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
}

const HOOKS_USAGE = [
  "Usage:",
  "  luregate hooks install [dir] [--native] [--pre-commit] [--husky] [--lefthook] [--agents] [--claude] [--cursor] [--all-guidance] [--apply] [--json]",
  "  luregate hooks uninstall [dir] [--native] [--pre-commit] [--husky] [--lefthook] [--agents] [--claude] [--cursor] [--all-guidance] [--all-hooks] [--all] [--apply] [--json]",
  "  luregate hooks status [dir] [--json]",
  "  luregate hooks run [dir] [--json | --markdown | --sarif] [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>] [--gitlab-sast-out <file>] [--config <path>]",
].join("\n");

export function parseHooksArgs(args: string[]): ParsedHooksArgs {
  const sub = args[0];
  if (sub !== "install" && sub !== "uninstall" && sub !== "status" && sub !== "run") {
    throw new Error(
      sub
        ? `Unknown hooks subcommand: "${redactCliText(sub)}".\n${HOOKS_USAGE}`
        : `Missing hooks subcommand.\n${HOOKS_USAGE}`,
    );
  }

  const rest = args.slice(1);
  if (sub === "run") {
    return {
      subcommand: "run",
      targetDir: ".",
      hooks: [],
      guidance: [],
      apply: false,
      asJson: false,
      runArgs: rest,
    };
  }

  let targetDir = ".";
  let hasTargetDir = false;
  const hooks = new Set<HookIntegration>();
  const guidance = new Set<GuidanceTarget>();
  let apply = false;
  let asJson = false;
  let positionalOnly = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (!arg) continue;

    if (!positionalOnly && arg === "--") {
      positionalOnly = true;
      continue;
    }

    if (!positionalOnly && arg.startsWith("-")) {
      if (arg === "--json") {
        asJson = true;
        continue;
      }

      if (sub === "status") {
        throw new Error(`Unknown option for "luregate hooks status": ${redactCliText(arg)}`);
      }

      if (arg === "--apply") {
        apply = true;
        continue;
      }
      if (arg === "--native") {
        hooks.add("native");
        continue;
      }
      if (arg === "--pre-commit") {
        hooks.add("pre-commit");
        continue;
      }
      if (arg === "--husky") {
        hooks.add("husky");
        continue;
      }
      if (arg === "--lefthook") {
        hooks.add("lefthook");
        continue;
      }
      if (arg === "--agents") {
        guidance.add("agents");
        continue;
      }
      if (arg === "--claude") {
        guidance.add("claude");
        continue;
      }
      if (arg === "--cursor") {
        guidance.add("cursor");
        continue;
      }
      if (arg === "--all-guidance") {
        for (const g of GUIDANCE_TARGETS) guidance.add(g);
        continue;
      }
      if (sub === "uninstall" && arg === "--all-hooks") {
        for (const h of HOOK_INTEGRATIONS) hooks.add(h);
        continue;
      }
      if (sub === "uninstall" && arg === "--all") {
        for (const h of HOOK_INTEGRATIONS) hooks.add(h);
        for (const g of GUIDANCE_TARGETS) guidance.add(g);
        continue;
      }

      throw new Error(`Unknown option for "luregate hooks ${sub}": ${redactCliText(arg)}`);
    }

    if (hasTargetDir) {
      throw new Error(`Unexpected positional argument for "luregate hooks ${sub}": ${redactCliText(arg)}`);
    }
    targetDir = arg;
    hasTargetDir = true;
  }

  return {
    subcommand: sub,
    targetDir,
    hooks: [...hooks],
    guidance: [...guidance],
    apply,
    asJson,
    runArgs: [],
  };
}

function inferHooksCommand(args: string[]): AgentJsonCommand {
  const sub = args[0];
  if (sub === "status") return "hooks status";
  if (sub === "install") return "hooks install";
  if (sub === "uninstall") return "hooks uninstall";
  if (sub === "run") return "hooks run";
  return "hooks";
}

function classifyHooksError(
  sub: "install" | "uninstall" | "status",
  message: string,
): { code: string; remediation: string } {
  if (
    message.includes("Select at least one") ||
    message.includes("Specify at least one") ||
    message.includes("No hook or guidance target")
  ) {
    return {
      code: "CLI_USAGE_ERROR",
      remediation:
        sub === "uninstall"
          ? "Pass at least one target flag such as `--native`, `--claude`, `--cursor`, or `--all`."
          : "Pass at least one target flag such as `--native`, `--pre-commit`, `--husky`, `--lefthook`, `--agents`, `--claude`, or `--cursor`.",
    };
  }
  if (
    message.includes("Refusing to") ||
    message.includes("outside the repository") ||
    message.includes("core.hooksPath") ||
    message.includes("symlink") ||
    message.includes("Not inside a Git") ||
    message.includes("Git repository")
  ) {
    return {
      code: "CLI_UNSAFE_PATH",
      remediation:
        "Ensure you are inside a Git repository with a repository-local hooks directory, or use a declarative hook manager (`--pre-commit`, `--husky`, `--lefthook`).",
    };
  }
  return {
    code: "CLI_EXECUTION_ERROR",
    remediation: `Inspect repository state and permissions, then retry \`luregate hooks ${sub} --json\`.`,
  };
}

export async function runHooksCommand(
  args: string[],
  deps: RunHooksCommandDeps = {},
): Promise<number> {
  const cwd = deps.cwd ?? process.cwd();
  const writeStdout = deps.writeStdout ?? ((line: string) => console.log(line));
  const writeStderr = deps.writeStderr ?? ((line: string) => console.error(line));
  const wantsJson = hasJsonFlag(args);

  let parsed: ParsedHooksArgs;
  try {
    parsed = parseHooksArgs(args);
  } catch (err) {
    const safeMessage = redactCliText(err instanceof Error ? err.message : String(err));
    if (wantsJson) {
      const firstLine = safeMessage.split("\n")[0] ?? safeMessage;
      const envelope = buildCliErrorEnvelope({
        command: inferHooksCommand(args),
        code: "CLI_USAGE_ERROR",
        message: firstLine,
        remediation:
          "Use `luregate hooks status|install|uninstall|run` with valid options (run `luregate help` for usage).",
      });
      writeStdout(JSON.stringify(envelope, null, 2));
    } else {
      writeStderr(`luregate hooks: ${safeMessage}`);
    }
    return 2;
  }

  if (parsed.subcommand === "run") {
    const forwarded = parsed.runArgs.includes("--staged")
      ? parsed.runArgs
      : ["--staged", ...parsed.runArgs];
    return runCheckCommand(forwarded, {
      cwd,
      writeStdout,
      writeStderr,
      commandName: "hooks run",
    });
  }

  const targetDir = resolve(cwd, parsed.targetDir);

  if (parsed.subcommand === "status") {
    try {
      const status = inspectHooksStatus(targetDir);
      if (parsed.asJson) {
        const payload = {
          contractVersion: AGENT_JSON_CONTRACT_VERSION,
          command: "hooks status" as const,
          outcome: "ok" as const,
          exitCode: 0 as const,
          ...status,
          diagnostics: buildHooksStatusDiagnostics(status),
        };
        writeStdout(JSON.stringify(payload, null, 2));
      } else {
        writeStdout(formatHooksStatus(status));
      }
      return 0;
    } catch (err) {
      const safeMessage = redactCliText(err instanceof Error ? err.message : String(err));
      if (parsed.asJson) {
        const classified = classifyHooksError("status", safeMessage);
        const envelope = buildCliErrorEnvelope({
          command: "hooks status",
          code: classified.code,
          message: safeMessage,
          remediation: classified.remediation,
        });
        writeStdout(JSON.stringify(envelope, null, 2));
      } else {
        writeStderr(`luregate hooks status: ${safeMessage}`);
      }
      return 2;
    }
  }

  if (parsed.subcommand === "install") {
    try {
      const plan = planHooksInstall({
        targetDir,
        hooks: parsed.hooks,
        guidance: parsed.guidance,
      });
      if (parsed.apply) {
        applyHooksInstallPlan(plan);
      }
      if (parsed.asJson) {
        const pendingChanges = plan.changes.filter(
          (c) => c.action !== "unchanged" && c.action !== "preserved",
        ).length;
        const changes = plan.changes.map((c) => ({
          kind: c.kind,
          target: c.target,
          relativePath: c.relativePath,
          action: c.action,
          reason: c.reason,
        }));
        writeStdout(
          JSON.stringify(
            {
              contractVersion: AGENT_JSON_CONTRACT_VERSION,
              command: "hooks install",
              outcome: "ok",
              exitCode: 0,
              mode: parsed.apply ? "applied" : "dry-run",
              targetDir: plan.targetDir,
              pendingChanges,
              changes,
              diagnostics: buildHooksMutationDiagnostics(changes),
            },
            null,
            2,
          ),
        );
      } else {
        writeStdout(formatHooksInstallPlan(plan, parsed.apply));
      }
      return 0;
    } catch (err) {
      const safeMessage = redactCliText(err instanceof Error ? err.message : String(err));
      if (parsed.asJson) {
        const classified = classifyHooksError("install", safeMessage);
        const envelope = buildCliErrorEnvelope({
          command: "hooks install",
          code: classified.code,
          message: safeMessage,
          remediation: classified.remediation,
        });
        writeStdout(JSON.stringify(envelope, null, 2));
      } else {
        writeStderr(`luregate hooks install: ${safeMessage}`);
      }
      return 2;
    }
  }

  // uninstall
  try {
    const plan = planHooksUninstall({
      targetDir,
      hooks: parsed.hooks,
      guidance: parsed.guidance,
    });
    if (parsed.apply) {
      applyHooksUninstallPlan(plan);
    }
    if (parsed.asJson) {
      const pendingChanges = plan.changes.filter(
        (c) => c.action !== "unchanged" && c.action !== "preserved",
      ).length;
      const changes = plan.changes.map((c) => ({
        kind: c.kind,
        target: c.target,
        relativePath: c.relativePath,
        action: c.action,
        reason: c.reason,
      }));
      writeStdout(
        JSON.stringify(
          {
            contractVersion: AGENT_JSON_CONTRACT_VERSION,
            command: "hooks uninstall",
            outcome: "ok",
            exitCode: 0,
            mode: parsed.apply ? "applied" : "dry-run",
            targetDir: plan.targetDir,
            pendingChanges,
            changes,
            diagnostics: buildHooksMutationDiagnostics(changes),
          },
          null,
          2,
        ),
      );
    } else {
      writeStdout(formatHooksUninstallPlan(plan, parsed.apply));
    }
    return 0;
  } catch (err) {
    const safeMessage = redactCliText(err instanceof Error ? err.message : String(err));
    if (parsed.asJson) {
      const classified = classifyHooksError("uninstall", safeMessage);
      const envelope = buildCliErrorEnvelope({
        command: "hooks uninstall",
        code: classified.code,
        message: safeMessage,
        remediation: classified.remediation,
      });
      writeStdout(JSON.stringify(envelope, null, 2));
    } else {
      writeStderr(`luregate hooks uninstall: ${safeMessage}`);
    }
    return 2;
  }
}
