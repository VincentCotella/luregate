import { build } from "esbuild";
import { copyFile, readFile, writeFile } from "node:fs/promises";

const out = "packages/cli/dist/ui";
await build({
  entryPoints: ["packages/cli/ui/app.tsx"],
  outdir: out,
  bundle: true,
  minify: true,
  target: "es2022",
  jsx: "automatic",
  loader: { ".woff2": "dataurl" },
});
await copyFile("packages/cli/ui/index.html", `${out}/index.html`);
await copyFile("assets/favicon.svg", `${out}/logo.svg`);

const packages = [
  "react", "react-dom", "scheduler", "lucide-react",
  "@fontsource-variable/inter", "@fontsource-variable/space-grotesk", "@fontsource/jetbrains-mono",
];
const notices = await Promise.all(packages.map(async (name) =>
  `${name}\n\n${await readFile(`node_modules/${name}/LICENSE`, "utf8")}`
));
await writeFile(`${out}/LICENSES.txt`, notices.join("\n\n"));
