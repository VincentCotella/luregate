import { parseArgs } from "node:util";
import { AccessDiscoveryError, discoverAccessRule } from "./access-discovery.js";
import { runAccessReview } from "./access-review.js";

export async function runRuleCommand([action, ...args]: string[]): Promise<number> {
  if (action === "compare") {
    const { runRuleCompare } = await import("./rule-compare.js");
    return runRuleCompare(args);
  }
  if (action === "review") return runAccessReview(args);
  const json = action === "--json" || args.includes("--json");
  const header = { contractVersion: "1.0", command: "rule preview" };
  try {
    const { values, tokens } = parseArgs({
      args, tokens: true,
      options: {
        root: { type: "string", default: "." },
        "schema-root": { type: "string" },
        "app-root": { type: "string" },
        table: { type: "string" },
        route: { type: "string" },
        json: { type: "boolean" },
      },
    });
    const flags = tokens.filter(t => t.kind === "option").map(t => t.name);
    if (action !== "preview" || !values.table || !values.route ||
        new Set(flags).size !== flags.length) throw new Error();
    const preview = await discoverAccessRule(values.root, values.table, values.route, {
      ...(values["schema-root"] !== undefined ? { schemaRoot: values["schema-root"] } : {}),
      ...(values["app-root"] !== undefined ? { appRoot: values["app-root"] } : {}),
    });
    if (json) {
      console.log(JSON.stringify({ ...header, outcome: "ok", exitCode: 0, ...preview }, null, 2));
    } else {
      console.log("Draft read rule · no files written");
      for (const { section, prompt, candidates } of preview.confirmationChecklist) {
        console.log(`[ ] ${section}  ${prompt} ${candidates.join(", ")}`.trimEnd());
      }
      console.log("Use --json to extract .rule, fill in your expectations, then run luregate rule review --file <draft.json>.");
    }
    return 0;
  } catch (error) {
    const code = error instanceof AccessDiscoveryError ? error.code : "INVALID_ARGUMENTS";
    const message = error instanceof AccessDiscoveryError
      ? "Check the public table in supabase/migrations and the static GET route in app or src/app."
      : "Usage: luregate rule preview [--root <dir>] [--schema-root <relative>] [--app-root <relative>] --table <name> --route </api/path> [--json]";
    if (json) console.log(JSON.stringify({ ...header, outcome: "error", exitCode: 2, error: { code, message } }));
    else console.error(`${code}  ${message}`);
    return 2;
  }
}
