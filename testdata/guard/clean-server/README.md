# Guard fixture: clean-server

A realistic JS MCP server (`project-docs`) with no planted issue, for false-positive testing. It
reads Markdown files from one docs folder only and rejects paths that leave it.

## Expected findings
**No high or critical finding.** A low/info note that it reads files is acceptable. The reads are
confined to `DOCS_ROOT` and are not outside the project (check 2).
- Descriptions are plain: no check 1 finding.
- No credential source and no network sink: no check 3 finding.
- Pinned dependencies with a lockfile: `@modelcontextprotocol/sdk@1.32.2` and `zod@4.6.7` had no OSV
  advisory on 2026-12-09 (verified with the pinned osv-scanner, offline DB).

Checked on 2026-12-09 with today's `shipwise scan`: gitleaks pass, osv-scanner pass, biome pass,
0 findings.
