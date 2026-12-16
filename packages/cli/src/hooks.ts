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
  "  luregate hooks run [dir] [--json | --markdown | --sarif] [--json-out <file>] [--markdown-out <file>] [--sarif-out <file>] [--config <path>]",
].join("\n");

export function parseHooksArgs(args: string[]): ParsedHooksArgs {
  const sub = args[0];
  if (sub !== "install" && sub !== "uninstall" && sub !== "status" && sub !== "run") {
    throw new Error(
      sub
        ? `Unknown hooks subcommand: "${sub}".\n${HOOKS_USAGE}`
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
        throw new Error(`Unknown option for "luregate hooks status": ${arg}`);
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

      throw new Error(`Unknown option for "luregate hooks ${sub}": ${arg}`);
    }

    if (hasTargetDir) {
      throw new Error(`Unexpected positional argument for "luregate hooks ${sub}": ${arg}`);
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

export async function runHooksCommand(
  args: string[],
  deps: RunHooksCommandDeps = {},
): Promise<number> {
  const cwd = deps.cwd ?? process.cwd();
  const writeStdout = deps.writeStdout ?? ((line: string) => console.log(line));
  const writeStderr = deps.writeStderr ?? ((line: string) => console.error(line));

  let parsed: ParsedHooksArgs;
  try {
    parsed = parseHooksArgs(args);
  } catch (err) {
    writeStderr(`luregate hooks: ${err instanceof Error ? err.message : String(err)}`);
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
    });
  }

  const targetDir = resolve(cwd, parsed.targetDir);

  if (parsed.subcommand === "status") {
    const status = inspectHooksStatus(targetDir);
    if (parsed.asJson) {
      writeStdout(JSON.stringify(status, null, 2));
    } else {
      writeStdout(formatHooksStatus(status));
    }
    return 0;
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
        writeStdout(
          JSON.stringify(
            {
              mode: parsed.apply ? "applied" : "dry-run",
              targetDir: plan.targetDir,
              pendingChanges,
              changes: plan.changes.map((c) => ({
                kind: c.kind,
                target: c.target,
                relativePath: c.relativePath,
                action: c.action,
                reason: c.reason,
              })),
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
      writeStderr(`luregate hooks install: ${err instanceof Error ? err.message : String(err)}`);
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
      writeStdout(
        JSON.stringify(
          {
            mode: parsed.apply ? "applied" : "dry-run",
            targetDir: plan.targetDir,
            pendingChanges,
            changes: plan.changes.map((c) => ({
              kind: c.kind,
              target: c.target,
              relativePath: c.relativePath,
              action: c.action,
              reason: c.reason,
            })),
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
    writeStderr(`luregate hooks uninstall: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
}
