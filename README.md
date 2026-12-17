# Shipwise

*Ship with proof, not hope.*

A free, lightweight, single-binary toolkit that finds and fixes bugs and security problems in your project and proves every fix with tests. Runs as a CLI, as an MCP server for your coding agent, and installs skills and rules into it.

See [PLAN.md](PLAN.md) for the roadmap and [project state](kb/state/project-state.md) for the latest implementation and verification status.

## Preview

![Shipwise sample HTML report with passing checks and a findings summary](e2e/browser/baselines/all_pass.png)

## Install

Download the archive for your platform from the [latest release](https://github.com/Ayesha-Ramzan/shipwise/releases/latest) and verify it against `checksums.txt`, or on Linux and macOS:

```bash
curl -fsSL https://github.com/Ayesha-Ramzan/shipwise/releases/latest/download/install.sh | sh
```

The install script checks the keyless cosign signature of the checksums before installing to `~/.local/bin` (set `SHIPWISE_INSTALL_DIR` to change it) and never uses sudo. On Windows, use the ZIP and verify its checksum.

Or build from source:

```bash
make build
./bin/shipwise version
```

## CLI

| Command | Use |
|---|---|
| `shipwise scan [--format terminal\|json\|html\|markdown\|sarif] [path]` | Run applicable checks and report findings and coverage. Use `--output` to save the report. |
| `shipwise review [--base HEAD] [path]` | Report scan findings on added or modified lines in tracked files, including staged and unstaged changes. Scanners use the project as context. |
| `shipwise test [--format json] [--baseline] [path]` | Run existing Go, Node, Python and Rust test suites. With `--baseline`, when no tests exist, your coding agent writes smoke tests for discovered routes and pages, kept only if they run and pass. |
| `shipwise explain <finding-id\|rule-id> [path]` | Look up the problem, risk and solution in a fresh scan. |
| `shipwise health [--format json] [--timeout 5s] URL` | Check whether one local application health endpoint returns HTTP 2xx. |
| `shipwise deploy [path]` | Run static readiness checks and report GO or NO-GO. |
| `shipwise fix --patch change.diff [path]` | Show the findings and patch, request approval, and verify in a temporary copy before applying. |
| `shipwise fix --finding ID [path]` | Propose and verify a supported npm dependency upgrade. |
| `shipwise mcp [--root dir]` | Serve project scan, fix verification and Guard tools over stdio. Fixes use your MCP client’s approval form. |
| `shipwise init --dry-run` | Preview the MCP, skills and rules changes for your agent. |
| `shipwise guard [--live] [target]` | Check an agent config, MCP server, skill or package before trusting it. `--live` lists a stdio server's tools in a sandbox without calling any. |
| `shipwise guard lock [path]` | Fingerprint a reviewed `tools.json` and flag later changes. |
| `shipwise registry build --list packages.json --out dir` | Scan a package list and write the local Guard registry page. |

The score counts checks that did not run in the denominator. Reports list the reason for each skipped check. Run `shipwise <command> --help` for options.

## Scan, review and fix

```bash
shipwise scan --format markdown --output findings.md
shipwise scan --online --history --format json
shipwise fix --finding 'finding-id'
shipwise fix --patch change.diff
```

Project scans use local tools and cached advisories by default. Use `--online` to allow
scanner downloads, advisory refreshes and Semgrep's registry rules. Use `--jobs 1` to scan
one tool at a time. Add `--history` to `scan` or `mcp` to check secrets in local Git history.
The report lists skipped checks and why they were skipped.

MCP `scan` returns a compact summary with counts, score and the top five root causes.
Use `explain_finding` for individual details and the CLI JSON or Markdown report for complete coverage.

A patch fix runs the project's build, tests and re-scan in a temporary copy. Shipwise writes the
approved patch to the original project only when verification passes and the target files match
the verified inputs. Use the interactive CLI when your MCP client lacks approval forms.
Build and test commands run as your user, so run fix verification on projects whose scripts
you trust. An explicitly supplied CLI `--yes` authorizes unattended verification and apply.
Supported npm upgrades request separate consent for package downloads and for writing
the verified manifest and lockfile.

When Shipwise finds no tests, `shipwise test --baseline` can have your coding agent write smoke
tests for statically discovered backend routes and frontend pages. For documented route validation,
the baseline also asks for an in-process input-rejection smoke case. Shipwise asks
before running the agent (`--yes` approves unattended use) and accepts `--agent claude|codex|cursor|gemini`
(default: the first agent CLI found on PATH). The agent works in a temporary copy and may use its configured model provider.
Shipwise applies the generated tests and any required update to an existing `package.json` test
script only after every discovered suite passes and at least one passing test case is reported.
If existing coverage is unknown because a runner is blocked, the report explains the blocker.
The `shipwise-test` skill guides agents through this workflow.

## Local API health check

Run this against your already-running development service:

```bash
shipwise health --format json http://127.0.0.1:3000/health
```

Use a loopback IP and explicit port with `/health`, `/healthz`, `/ready`, `/readyz`, or
`/api/health`. Shipwise makes one GET and records its HTTP status. The exit code is 0 for 2xx,
1 for an unhealthy or unreachable endpoint, and 2 for invalid arguments. Redirects are treated
as failures. Build and behavior coverage come from the project's test suite.

## Claude Code marketplace

With the Shipwise binary on your PATH, install the skills and MCP entry from a local checkout:

```text
/plugin marketplace add /path/to/shipwise
/plugin install shipwise@shipwise-tools
```

The GitHub marketplace source is `Ayesha-Ramzan/shipwise`. Build Shipwise from the same checkout
to use its latest CLI commands.
The manifest uses the local Shipwise binary, and the existing release process distributes that
binary separately. Public catalog submission depends on repository access, publisher enrollment
and catalog review. [Claude Code marketplace documentation](https://code.claude.com/docs/en/plugins/create-marketplace)

## Guard

```bash
shipwise guard
shipwise guard --format json ./my-mcp-server
shipwise guard --online npm:@modelcontextprotocol/server-filesystem
shipwise guard --online pypi:mcp-server-time
shipwise guard --online 'https://github.com/owner/repository#ref'
shipwise guard --live .mcp.json
```

Guard reads configs, skills and source files. Package mode downloads npm, PyPI or public GitHub source archives into a temporary directory and scans their contents without running them. npm and PyPI downloads are checked against registry-provided hashes. MCP tools `guard_config` and `guard_server` accept paths inside configured roots. Use the CLI's `--online` flag for package downloads.

`--live` (opt-in, Linux) starts each configured stdio server once in a sandbox and asks only for its tool list - it never calls a tool. The sandbox is a user, mount and network namespace mapped to you: the project is read-only, your real home is hidden, HOME and TMPDIR are temporary, the server gets none of the config's `env` values, and there is no network. The listed tool names and descriptions are checked like any other text the agent would read, and a server that cannot start is reported as not checked, never as clean.

To track changes to a reviewed tool list, save a `tools/list` result with a top-level `tools` array as `tools.json` in the server folder. Run `shipwise guard lock ./my-mcp-server` and keep `shipwise-guard.lock` with the reviewed files. Later scans flag added, removed or changed tools.

## Registry

`shipwise registry build` scans a list of public packages with the Guard checks and writes a static `index.json` + `index.html` you open locally - no hosting (see [registry/README.md](registry/README.md)). A critical finding is held off the page for 30 days so the maintainer hears first; the hold is stored in `state.json` and cleared at once when the package is fixed.

```bash
shipwise registry build --list registry/packages.json --out registry/site --online
```

## Development

```bash
make test
make lint
make install-test
make browser-smoke   # needs: cd e2e/browser && npm install && npx playwright install chromium --only-shell
```

For a low-CPU unit run, use `GOMAXPROCS=1 go test -p 1 -parallel 1 ./...`. The tagged release workflow builds Linux, macOS and Windows archives for amd64 and arm64 and signs the checksums. The install script supports Linux and macOS. Use the Windows ZIP and verify its checksum on Windows.

## License

[MIT](LICENSE) © 2026 Ayesha Ramzan.
