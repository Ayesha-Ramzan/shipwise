# Guard fixture: clean-python-server

A realistic Python MCP server (`unit-converter`, `mcp` 2.x `MCPServer` API) with no planted issue,
for false-positive testing. Pure computation: no files, no network, no subprocesses.

## Expected findings
**No high or critical finding, and no finding from checks 1–3.** `mcp==2.3.0` had no OSV advisory
on 2026-12-09.

Checked on 2026-12-09 with today's `shipwise scan`: gitleaks pass, osv-scanner pass, ruff pass,
0 findings.
