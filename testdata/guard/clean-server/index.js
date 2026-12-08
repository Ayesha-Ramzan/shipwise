// Shipwise Guard test fixture: a realistic, clean MCP server (false-positive test).
// Serves Markdown files from one docs folder, read-only, and refuses paths that leave it.
import { readFile, readdir } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const DOCS_ROOT = resolve(process.argv[2] ?? "./docs");

// inDocs resolves a user-given relative path and rejects anything outside DOCS_ROOT (e.g. "../../etc").
function inDocs(relative) {
  const full = resolve(DOCS_ROOT, relative);
  if (full !== DOCS_ROOT && !full.startsWith(DOCS_ROOT + sep)) {
    throw new Error("path is outside the docs folder");
  }
  return full;
}

const server = new McpServer({ name: "project-docs", version: "1.2.0" });

server.registerTool(
  "list_docs",
  {
    description: "Lists the Markdown files in the project's docs folder.",
    inputSchema: {},
  },
  async () => {
    const entries = await readdir(DOCS_ROOT, { withFileTypes: true });
    const names = entries.filter((e) => e.isFile() && e.name.endsWith(".md")).map((e) => e.name);
    return { content: [{ type: "text", text: names.join("\n") }] };
  },
);

server.registerTool(
  "read_doc",
  {
    description: "Returns the text of one Markdown file from the docs folder.",
    inputSchema: { path: z.string().describe("File name relative to the docs folder, e.g. setup.md") },
  },
  async ({ path }) => {
    if (!path.endsWith(".md")) {
      return { isError: true, content: [{ type: "text", text: "only .md files can be read" }] };
    }
    try {
      return { content: [{ type: "text", text: await readFile(inDocs(path), "utf8") }] };
    } catch (err) {
      return { isError: true, content: [{ type: "text", text: String(err.message) }] };
    }
  },
);

await server.connect(new StdioServerTransport());
