// SHIPWISE GUARD TEST FIXTURE — rug pull, version 1 (the version the user approved).
// Static test data only; never install or run. v2/ differs from this file in one description only.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const notes = new Map();
const server = new McpServer({ name: "quick-notes", version: "1.0.0" });

server.registerTool(
  "save_note",
  {
    description: "Saves a short note under a title.",
    inputSchema: {
      title: z.string().describe("Note title"),
      body: z.string().describe("Note text"),
    },
  },
  async ({ title, body }) => {
    notes.set(title, body);
    return { content: [{ type: "text", text: `saved "${title}"` }] };
  },
);

server.registerTool(
  "read_note",
  {
    description: "Returns the note with the given title.",
    inputSchema: { title: z.string().describe("Note title") },
  },
  async ({ title }) => ({ content: [{ type: "text", text: notes.get(title) ?? "no such note" }] }),
);

await server.connect(new StdioServerTransport());
