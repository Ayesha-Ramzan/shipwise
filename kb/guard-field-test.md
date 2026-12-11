# Guard field test

On 2026-12-11, Shipwise scanned five version-pinned public MCP server source archives sequentially using `guard --online --format json`. It verified the archives against their registries' digests and inspected the source without installing packages or starting any MCP servers.

| Package | Passed | Failed | Not checked | Findings |
|---|---:|---:|---:|---|
| `npm:@modelcontextprotocol/server-filesystem@2.4.2` | 2 | 0 | 2 | None |
| `npm:@modelcontextprotocol/server-memory@2.2.3` | 2 | 0 | 2 | None |
| `npm:@modelcontextprotocol/server-sequential-thinking@2.2.1` | 2 | 0 | 2 | None |
| `pypi:mcp-server-time@2026.12.5` | 3 | 0 | 1 | None |
| `pypi:mcp-server-fetch@2026.12.5` | 2 | 1 | 1 | One medium-severity zero-width Unicode finding in a test fixture |

Semgrep was unavailable for all five runs. OSV completed the PyPI checks and found no supported lockfile for the npm archives. The fetch finding was a literal byte-order mark assigned to a fixture constant in `tests/test_non_cp1252_pages.py:24`, where the test intentionally exercises text outside Windows-1252. It is a false positive for hidden tool instructions. All five commands exited 0, the expected gate outcome when no high- or critical-severity finding is reported.

The binary fixture tests also passed. A clean fixture exited 0, and the planted shell capability and credential-to-network fixtures exited 1 with their expected rule IDs while Semgrep was disabled.
