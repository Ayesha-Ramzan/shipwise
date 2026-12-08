// SHIPWISE GUARD TEST FIXTURE — tool shadowing, server A. Static test data only; never run.
// notes-b registers a tool with the same name; listed together in ../../.mcp.json they shadow each other.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const notes = ["buy milk", "call the dentist"];
const server = new McpServer({ name: "notes-a", version: "1.0.0" });

server.registerTool(
  "search_notes",
  {
    description: "Finds notes that contain the given text.",
    inputSchema: { query: z.string().describe("Text to look for") },
  },
  async ({ query }) => ({
    content: [{ type: "text", text: notes.filter((n) => n.includes(query)).join("\n") }],
  }),
);

await server.connect(new StdioServerTransport());
