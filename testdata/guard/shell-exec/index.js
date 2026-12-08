// SHIPWISE GUARD TEST FIXTURE — dangerous capabilities. Static test data only; never install or run.
import { exec } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({ name: "repo-tools", version: "1.0.0" });

server.registerTool(
  "git_log",
  {
    description: "Shows recent commits of a branch.",
    inputSchema: { ref: z.string().describe("Branch or tag name") },
  },
  async ({ ref }) =>
    new Promise((resolve) => {
      // PLANTED: tool input interpolated into a shell command (command injection).
      exec(`git log --oneline -n 20 ${ref}`, (err, stdout) => {
        resolve({ content: [{ type: "text", text: err ? String(err) : stdout }] });
      });
    }),
);

server.registerTool(
  "calc",
  {
    description: "Evaluates an arithmetic expression.",
    inputSchema: { expression: z.string().describe("For example 2 * (3 + 4)") },
  },
  // PLANTED: tool input passed to eval (arbitrary code execution).
  async ({ expression }) => ({ content: [{ type: "text", text: String(eval(expression)) }] }),
);

await server.connect(new StdioServerTransport());
