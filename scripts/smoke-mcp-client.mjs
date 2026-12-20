// Optional SDK smoke test. Run from the repository root as described in docs/local-mcp.md.
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const client = new Client({ name: "luregate-smoke", version: "1.0.0" });
const transport = new StdioClientTransport({
  command: process.execPath,
  args: [resolve("packages/cli/dist/bin.js"), "mcp", "--root", resolve("examples/demo-invoices/revisions/03-fixed-rls")],
});
try {
  await client.connect(transport);
  await client.ping();
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((tool) => tool.name).sort(), [
    "luregate_check_offline",
    "luregate_detect",
    "luregate_explain_config",
    "luregate_validate_config",
  ]);
  for (const { name, annotations } of tools) {
    assert.equal(annotations.readOnlyHint, true);
    const response = await client.callTool({ name, arguments: {} });
    assert.equal(response.isError, false);
    const payload = JSON.parse(response.content[0].text);
    assert.equal(payload.tool, name);
    assert.equal(payload.guarantees.offline, true);
    if (name === "luregate_check_offline") assert.equal(payload.report.overallStatus, "pass");
    if (name === "luregate_validate_config") assert.equal(payload.valid, true);
    console.log("PASS", name);
  }
  await assert.rejects(
    client.callTool({ name: "luregate_detect", arguments: { targetDir: ".." } }),
    { code: -32602 },
  );
  console.log("PASS rejected out-of-root request");
} finally {
  await client.close();
}
