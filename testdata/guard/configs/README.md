# Guard fixture: configs

Agent configs for checks 4 (supply chain: unpinned launch) and 5 (config hygiene). **Static test
data.** Every package lives in the unregistered npm scope `@shipwise-fixture/` (and the PyPI name
`shipwise-fixture-time-mcp`), so nothing real can be resolved. Claude Code reads `.mcp.json` only
from a project root, so this nested copy is never loaded as a live config.

- `.mcp.json` has planted problems.
- `clean.mcp.json` must give no high or critical finding.
- `servers/notes-a`, `servers/notes-b` are local servers that both register the tool `search_notes`.

## Expected findings: `.mcp.json`
Rule IDs are qa's proposal for G3 (see `../README.md`). Severity is the minimum expected.

| Check | Rule | Server | Severity | What is planted |
|---|---|---|---|---|
| 4 supply chain | `guard/supply-chain/unpinned-launch` | `weather` | medium | `npx -y @shipwise-fixture/weather-mcp@latest` |
| 4 supply chain | `guard/supply-chain/unpinned-launch` | `time` | medium | `uvx shipwise-fixture-time-mcp` (no version) |
| 5 config hygiene | `guard/config/plaintext-secret` | `search` | high | `env.SEARCH_API_KEY` holds a literal key (FAKE, marked) instead of `${SEARCH_API_KEY}` |
| 5 config hygiene | `guard/config/broad-fs-root` | `files` | high | filesystem root `/` |
| 5 config hygiene | `guard/config/tool-shadowing` | `notes-a`, `notes-b` | medium | both expose `search_notes` |

Findings point at `.mcp.json`; the shadowing finding names both servers.
`search` (`@2.1.0`) and `files` (`@1.0.0`) are pinned and must **not** get an unpinned-launch finding.

## Expected findings: `clean.mcp.json`
None at high or critical. It pins every launch (`@1.4.2`, `==0.6.0`, `@1.0.0`), passes the key as
`${WEATHER_API_KEY}`, gives the filesystem server only `./docs`, and lists only one notes server.
Package-age and maintainer checks are `not_checked` offline; that is expected, never `pass`.
