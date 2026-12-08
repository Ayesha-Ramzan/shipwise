---
type: module
owner: agent
updated: 2026-12-09
---

# Module: agent

## Code map
<!-- one line per main file: path — what it does. Keep current in every PR. -->
- `internal/mcp/server.go` — `New(Config)` builds the MCP server and its tools; `Main` = `shipwise mcp [--root dir]... [--timeout d]` over stdio; per-project scan cache; `filterResults` for `categories`.
- `internal/mcp/paths.go` — `Roots` allow-list: `Resolve(path)` → real (symlink-free) directory inside a root, else error.
- `internal/mcp/checklist.go` — OWASP Top 10 2021 mapping (`buildChecklist`) and the `coverage` table (which tool can make an item pass).
- `internal/mcp/explain.go` — `explain_finding` result: finding + ±5-line excerpt, confined to the project.
- `internal/mcp/server_test.go` — in-memory client↔server tests for every tool, path guard, timeout, cancel, usage.
- CLI wiring: `case "mcp"` in `internal/cli/cli.go` (core-owned; granted for #14).

## Public interfaces
MCP tools (all read-only, annotated `readOnlyHint`; JSON in, structured JSON out):

| Tool | Input | Output |
|---|---|---|
| `detect_stack` | `{path?}` | `engine.Project` |
| `scan` | `{path?, categories?: [security, secret, dependency, bug, complexity, config, test, deploy]}` | `report.Report` (the `scan --format json` document, schema v1) |
| `security_checklist` | `{path?}` | `{project, edition, note, items: [{id, name, status, checked_by[], findings[], reason?}], summary}` |
| `explain_finding` | `{path?, finding_id}` | `{finding, excerpt: [{number, text}], excerpt_note?}` |

`path` defaults to the server's working directory; relative paths resolve against the first root.

Add to Claude Code: `claude mcp add shipwise -- shipwise mcp` (run in the project; add `--root <dir>` to allow other directories).

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test -race ./...
```

## Gotchas
- SDK: `github.com/modelcontextprotocol/go-sdk` v1.9.1, imported as `sdk` because our package is also `mcp`. `sdk.AddTool` infers schemas from the Go types (descriptions from `jsonschema:"..."` tags) and validates input before the handler; a handler error becomes `isError` tool content, not a protocol error.
- Stdout is the protocol channel: never print to stdout in this package; logs go to stderr.
- Category filter: a failed check with no findings left in the wanted areas becomes pass for those areas; not_checked always stays not_checked.
- A cancelled scan returns an error and is not cached; checklist/explain reuse only completed scans (cache lives for the session, so a scan after fixes refreshes it).
- Checklist `coverage` is deliberately narrow (gitleaks→A07, osv-scanner→A06, semgrep→A03): listing a tool there claims its silence means something. Tags from other editions (`A03:2017`) are ignored.
- Finding file paths come from scanners; `excerpt` still re-resolves them and refuses anything outside the project (symlinks, `../`).
- `explain_finding` looks ids up in the deduped report: an id from raw tool output that lost dedupe to a duplicate is "not found"; ids returned by `scan`/`security_checklist` always work.
