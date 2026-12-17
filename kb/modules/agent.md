---
type: module
owner: agent
updated: 2026-12-09
---

# Module: agent

## Code map
<!-- one line per main file: path — what it does. Keep current in every PR. -->
- `internal/mcp/server.go` — `New(Config)` builds the MCP server and its tools; `Main` = `shipwise mcp [--root dir]... [--timeout d]` over stdio; per-project scan cache; `scanReport` runs a full scan (cached unfiltered); `filterResults` for `categories`.
- `internal/mcp/scan.go` — compact `scan` output (`ScanSummary`): score, counts, top 5 root causes (grouped by tool+rule, worst first), finding ids, not_checked reasons; hard 8 KiB cap enforced by `fitScanSummary` with omitted counts.
- `internal/mcp/paths.go` — `Roots` allow-list: `Resolve(path)` → real (symlink-free) directory inside a root, else error.
- `internal/mcp/checklist.go` — OWASP Top 10 2021 mapping (`buildChecklist`) and the `coverage` table (which tool can make an item pass).
- `internal/mcp/explain.go` — `explain_finding` result: finding + ±5-line excerpt, confined to the project.
- `internal/mcp/verify.go` — `verify_fix`: input checks → pending-journal refusal → fresh baseline scan → `fixproof.Prove` (`Trial` unless keep) → verdict + score before → after.
- `internal/mcp/verify_test.go` — verify_fix on temp git repos with a Go module: keep/restore, failing tests, build error, no tests, refusals, cancel, annotations.
- `internal/mcp/server_test.go` — in-memory client↔server tests for every tool, path guard, timeout, cancel, usage.
- `internal/initcmd/initcmd.go` — `Main`/`Run`: `shipwise init [--agent list|all] [--dir p] [--dry-run] [--yes]`; detect → plan → diff → confirm → apply.
- `internal/initcmd/targets.go` — the `agents` table (paths per agent), detection, `planner` (stacks edits to a shared file, resolves symlinks).
- `internal/initcmd/merge.go` — `mergeJSONServer` (text insertion), `mergeTOMLServer` (append table), `mergeBlock` (markers).
- `internal/initcmd/apply.go` — `apply`: stale-plan check, `.shipwise.bak[.N]` backup, atomic temp+rename keeping the mode.
- `internal/initcmd/diff.go` — LCS unified diff shown before approval.
- `skillpack/skillpack.go` — `go:embed` of `skills/*/SKILL.md` and `rules.md`; `Skills()`, `Rules()`.
- `skillpack/skills/` — `shipwise-audit`, `shipwise-fix`, `shipwise-review`, `shipwise-predeploy`, `shipwise-guard`, `shipwise-test`; `skillpack/rules.md` — the rules block.
- CLI wiring: `case "mcp"` and `case "init"` in `internal/cli/cli.go` (core-owned; granted for #14 and #16).

## Public interfaces
MCP tools (JSON in, structured JSON out). All are read-only (`readOnlyHint`) except `verify_fix`, which requires MCP client approval and can apply a proven patch:

| Tool | Input | Output |
|---|---|---|
| `detect_stack` | `{path?}` | `engine.Project` |
| `scan` | `{path?, categories?: [security, secret, dependency, bug, complexity, config, test, deploy]}` | `ScanSummary`: `{schema_version, project, score, summary, root_causes[≤5: tool, rule_id, severity, category, count, title, finding_id], finding_ids, not_checked[{tool, reason}], truncated?, omitted?, note?}`, always ≤ 8 KiB JSON; full detail per id via `explain_finding` |
| `security_checklist` | `{path?}` | `{project, edition, note, items: [{id, name, status, checked_by[], findings[], reason?}], summary}` |
| `explain_finding` | `{path?, finding_id}` | `{finding, excerpt: [{number, text}], excerpt_note?}` |
| `verify_fix` | `{path?, patch, finding_ids?, keep? (false), mode?: default\|quick\|deep, timeout? ("10m", max 30m)}` | `{verdict, proven, kept, restored, proof: fixproof.Proof (scan.results emptied), score: report.Score with before}` |

`path` defaults to the server's working directory; relative paths resolve against the first root.

Add to Claude Code: `claude mcp add shipwise -- shipwise mcp` (run in the project; add `--root <dir>` to allow other directories).

### `shipwise init` targets (looked up 2026-12-09)

| Agent | detected by | MCP server | skills | rules |
|---|---|---|---|---|
| claude | `claude` on PATH, `~/.claude`, `./.claude` | `.mcp.json` | `.claude/skills/` | `CLAUDE.md` |
| cursor | `cursor`, `~/.cursor`, `./.cursor` | `.cursor/mcp.json` | — | `.cursor/rules/shipwise.mdc` (`alwaysApply: true`) |
| codex | `codex`, `~/.codex`, `$CODEX_HOME` | `$CODEX_HOME/config.toml` (default `~/.codex/config.toml`) `[mcp_servers.shipwise]` | `.agents/skills/` | `AGENTS.md` |
| windsurf | `windsurf`, `~/.codeium/windsurf` | `~/.codeium/windsurf/mcp_config.json` | `.agents/skills/` | `.windsurf/rules/shipwise.md` (`trigger: always_on`) |
| gemini | `gemini`, `~/.gemini`, `./.gemini` | `.gemini/settings.json` | — | `GEMINI.md` |

Sources: developers.openai.com/codex/mcp and /codex/skills, cursor.com/docs/rules, geminicli.com/docs/cli/configuration, docs.windsurf.com (now redirects to docs.devin.ai/desktop, which still reads the legacy `.windsurf/` and `.agents/skills` paths).
Exit codes: 0 done (or declined / nothing to change), 1 something refused or failed, 2 usage.

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test -race ./...
```

## Installed workflows
- Audit and fix reuse the compact scan summary, explain selected finding IDs, and work through one root cause at a time. An audit can read the full CLI report when the summary omits required details.
- Review uses the changed-line CLI report. The test skill runs existing suites first and asks before using `shipwise test --baseline`. Applying generated tests requires passing test evidence.

## Gotchas
- SDK: `github.com/modelcontextprotocol/go-sdk` v1.9.1, imported as `sdk` because our package is also `mcp`. `sdk.AddTool` infers schemas from the Go types (descriptions from `jsonschema:"..."` tags) and validates input before the handler; a handler error becomes `isError` tool content, not a protocol error.
- Stdout is the protocol channel: never print to stdout in this package; logs go to stderr.
- Category filter: a failed check with no findings left in the wanted areas becomes pass for those areas; not_checked always stays not_checked.
- A cancelled scan returns an error and is not cached; checklist/explain reuse only completed scans (cache lives for the session, so a scan after fixes refreshes it).
- Checklist `coverage` is deliberately narrow (gitleaks→A07, osv-scanner→A06, semgrep→A03): listing a tool there claims its silence means something. Tags from other editions (`A03:2017`) are ignored.
- Finding file paths come from scanners; `excerpt` still re-resolves them and refuses anything outside the project (symlinks, `../`).
- `explain_finding` looks ids up in the deduped report: an id from raw tool output that lost dedupe to a duplicate is "not found"; ids returned by `scan`/`security_checklist` always work.
- `scan` never returns full `report.Report` (that is `shipwise scan --format json` only): the summary is capped at 8 KiB (`maxScanBytes`) by `fitScanSummary`, trimming finding ids, then not_checked entries, then root causes (and as a last resort dropping project/score categories), always recording `omitted` counts and `truncated:true`. Totals in `summary`/`score` are never changed.
- Root causes group findings by `tool + rule_id`, ordered by severity then count; groups beyond the top 5 are counted in `omitted.root_causes`. Each root cause keeps its first finding id so `explain_finding` works even when the id list was trimmed.
- `scanReport` caches the *unfiltered* report even when `categories` filtered the summary, so `explain_finding` and `security_checklist` can still see every finding from that scan; `lastScan` reuses the cache or runs `scanReport` unfiltered.
- init never re-encodes a user's JSON: `mergeJSONServer` inserts text at `json.Decoder.InputOffset()`, so key order and formatting stay byte-identical. JSON with comments (JSONC) is refused, not parsed loosely.
- TOML has no stdlib parser: init only appends `[mcp_servers.shipwise]` and refuses inline `mcp_servers = {...}` and unbalanced `"""`/`'''` (an append could land inside a string).
- An existing `shipwise` server entry is kept even when it differs (the user may point at a specific binary); skills are Shipwise-owned and are replaced, with diff and backup.
- A symlinked rules file (e.g. `CLAUDE.md -> AGENTS.md`) is edited at its target; writing through rename would replace the link.
- `apply` re-reads each file and refuses if it changed after the diff was shown.
- Windsurf docs moved to Devin Desktop (`.devin/` paths); re-check the windsurf row when Devin drops the legacy paths.
- `verify_fix` uses the client’s approval form for the exact patch. With `keep:false`, all proof runs in a temporary copy. With `keep:true`, Shipwise applies the patch to the project after it passes.
- verify_fix never passes `AllowDirty`: a dirty target or a non-git project is refused before writing. fixproof's ErrDirty text suggests `--allow-dirty`; `refused()` cuts that off, because MCP has no such option.
- A pending journal is refused with the `shipwise fix --recover` hint; the tool never recovers or deletes a journal. `Config.JournalDir` must stay "" in production so `--recover` finds the same journal.
- Error order after `Prove` mirrors `internal/cli/fix.go`: `ErrRestoreFailed` first (Changed may be empty), then "empty Changed = refused", then `ErrJournalLeft` (kept; verdict warns that `--recover` would undo it).
- verify_fix always scans fresh for the baseline (the cache may predate edits) and drops the cache entry afterwards, since the tree may have changed.
- One verify_fix per project at a time (`server.verifying`). While one runs, verify_fix, scan, security_checklist and explain_finding on that root are refused to avoid races during verification and the final apply. `server.gen` changes at each verify start and end, so a scan that overlapped one is refused and not cached. The guard is checked before `fixproof.Pending`; a journal found after that is not ours, and may be a `shipwise fix` running in a terminal, so the advice says "--recover only if no fix is running".
