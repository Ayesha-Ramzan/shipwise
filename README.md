# Shipwise

*Ship with proof, not hope.*

A free, lightweight, single-binary toolkit that finds and fixes bugs and security problems in your project and proves every fix with tests. Runs as a CLI, as an MCP server for your coding agent, and installs skills and rules into it.

See [PLAN.md](PLAN.md) for the roadmap and [project state](kb/state/project-state.md) for the latest implementation and verification status.

```bash
make build
./bin/shipwise version
```

## CLI

| Command | Use |
|---|---|
| `shipwise scan [--format terminal\|json\|html\|sarif] [path]` | Run applicable checks and report findings and coverage. Use `--output` to save the report. |
| `shipwise review [--base HEAD] [path]` | Report scan findings on added or modified lines in tracked files, including staged and unstaged changes. Scanners use the project as context. |
| `shipwise test [--format json] [path]` | Run existing Go, Node, Python or Rust test suites from the project root. |
| `shipwise explain <finding-id\|rule-id> [path]` | Look up the problem, risk and solution in a fresh scan. |
| `shipwise deploy [path]` | Run static readiness checks and report GO or NO-GO. |
| `shipwise fix --patch change.diff [path]` | Review a patch, apply it with approval and keep it only if verification passes. |
| `shipwise fix --finding ID [path]` | Propose and verify a supported npm dependency upgrade. |
| `shipwise mcp [--root dir]` | Serve project scan, fix verification and Guard tools to an agent over stdio. |
| `shipwise init --dry-run` | Preview the MCP, skills and rules changes for your agent. |

The score counts checks that did not run in the denominator. Reports list the reason for each skipped check. Run `shipwise <command> --help` for options.

## Guard

```bash
shipwise guard
shipwise guard --format json ./my-mcp-server
shipwise guard --online npm:@modelcontextprotocol/server-filesystem
shipwise guard --online pypi:mcp-server-time
shipwise guard --online 'https://github.com/owner/repository#ref'
```

Guard reads configs, skills and source files. Package mode downloads npm, PyPI or public GitHub source archives into a temporary directory and scans their contents without running them. npm and PyPI downloads are checked against registry-provided hashes. MCP tools `guard_config` and `guard_server` accept paths inside configured roots. Use the CLI's `--online` flag for package downloads.

To track changes to a reviewed tool list, save a `tools/list` result with a top-level `tools` array as `tools.json` in the server folder. Run `shipwise guard lock ./my-mcp-server` and keep `shipwise-guard.lock` with the reviewed files. Later scans flag added, removed or changed tools.

## Development

```bash
make test
make lint
make install-test
```

For a low-CPU unit run, use `GOMAXPROCS=1 go test -p 1 -parallel 1 ./...`. The tagged release workflow builds Linux, macOS and Windows archives for amd64 and arm64 and signs the checksums. The install script supports Linux and macOS. Use the Windows ZIP and verify its checksum on Windows.
