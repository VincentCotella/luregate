#!/usr/bin/env node
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { renderDistributedCiKits } from "../packages/core/dist/workflows.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");

function parseArgs(argv) {
  let check = false;
  let outDir = REPO_ROOT;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--check") {
      check = true;
    } else if (arg === "--out-dir") {
      const value = argv[++i];
      if (!value || value.startsWith("-")) {
        throw new Error("Missing directory path after --out-dir.");
      }
      outDir = resolve(value);
    } else if (arg.startsWith("--out-dir=")) {
      const value = arg.slice("--out-dir=".length);
      if (!value) {
        throw new Error("Missing directory path after --out-dir=.");
      }
      outDir = resolve(value);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return { check, outDir };
}

function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    console.error("Usage: node scripts/generate-workflows.mjs [--check] [--out-dir <dir>]");
    process.exit(2);
  }

  const kits = renderDistributedCiKits();
  const drifted = [];
  const written = [];

  for (const kit of kits) {
    const absPath = resolve(options.outDir, kit.relativePath);
    const current = existsSync(absPath) ? readFileSync(absPath, "utf8") : undefined;

    if (options.check) {
      if (current !== kit.content) {
        drifted.push(kit.relativePath);
      }
      continue;
    }

    if (current !== kit.content) {
      mkdirSync(dirname(absPath), { recursive: true });
      writeFileSync(absPath, kit.content, "utf8");
      written.push(kit.relativePath);
    }
  }

  if (options.check) {
    if (drifted.length > 0) {
      console.error("Distributed CI kits are out of sync with packages/core/src/workflows.ts:");
      for (const rel of drifted) {
        console.error(`  - ${rel}`);
      }
      console.error('Run "npm run generate:workflows" to regenerate them.');
      process.exit(1);
    }
    console.log(`All ${kits.length} distributed CI kits match shared workflow templates.`);
    return;
  }

  if (written.length === 0) {
    console.log(`All ${kits.length} distributed CI kits are already up to date.`);
  } else {
    console.log(`Generated ${written.length} distributed CI kit(s):`);
    for (const rel of written) {
      console.log(`  - ${rel}`);
    }
  }
}

main();
