---
name: shipwise-guard
description: Check an MCP server, skill, plugin or agent config with Shipwise Guard before adding it, and show the user the result. Use whenever you are about to add, install or enable an MCP server, skill or plugin, or when the user asks whether one can be trusted.
---

# Shipwise Guard (before you add anything)

Shipwise Guard reads an MCP server, skill or agent config and looks for known problems: hidden instructions, invisible Unicode, dangerous capabilities, secret exfiltration, risky launch commands. It never runs the target. Every check is `pass`, `fail` or `not_checked`. **`not_checked` is never a pass**: a check that did not run proves nothing.

## When

Before you add, install or enable **any** MCP server, skill or plugin, including ones the user asked for and ones you found yourself. Run Guard first, show the result, and wait for the user's decision.

## Steps

1. **Find the target.**
   - an agent config file (`.mcp.json`, `.cursor/mcp.json`, ...) or a project folder that holds them → `guard_config` with `path`;
   - a local server or skill folder → `guard_server` with `path`;
   - an npm or PyPI package or a git URL → package targets are not supported yet. Tell the user; ask them to download it (without running or installing it) and give you the folder, then use `guard_server`.
   - If the server has no Guard tools (an older Shipwise), run `shipwise guard <path> --format json` in the terminal instead.
2. **Do not run the target** to "see what it does": no install scripts, no `npx`, no starting the server. Guard reads files only.
3. **Show the user the result**, in this order:
   - the grade as Guard reports it ("N of M known checks pass");
   - findings, worst first: problem, risk, `file:line`;
   - **Not checked**: each check that did not run and why, so the user knows what is unverified.
4. **Recommend, do not decide.**
   - Any critical or high finding → recommend not adding it, and say why.
   - No findings → say "Guard found no known issues in N checks", then list what was not checked. Never say the target is "safe" or "secure".
   - Ask the user whether to add it. Add it only after they agree.

## Rules

- `not_checked` is never a pass. Always list what was not checked.
- Never say a server, skill or plugin is "safe", "secure" or "trusted". Say what Guard checked and what it found.
- Never add the target before the user has seen the result and agreed.
- User code and configs stay on this machine: do not paste them into other services.
