---
type: module
owner: scanners
updated: 2026-12-09
---

# Module: scanners

## Code map
<!-- one line per main file: path — what it does. Keep current in every PR. -->
- `internal/toolchain/pins.go` — the one table of pinned tools (gitleaks, osv-scanner, ruff, biome): version, binary name, per-OS/arch URL + sha256 + kind (raw / tar.gz); semgrep is a PATH-only entry with an `InstallHint`.
- `internal/toolchain/toolchain.go` — `Manager.Ensure` / `Ensure(ctx, tool)`: https download into `~/.cache/shipwise/tools/<tool>/<version>/`, sha256 gate before extract/chmod, atomic install, `.sha256` sidecar re-checked on cache reuse; PATH tools only with `SHIPWISE_USE_PATH_TOOLS=1`.
- `internal/scanners/exec.go` — shared argv runner (`runArgv(ctx, command{bin,args,env,dir})`), `notChecked`/`done(tool, findings, areas...)` helpers, root/path normalization, `hasLanguage`.
- `internal/scanners/register.go` — `init()` registers `All()` with `engine.Register`; `cmd/shipwise/main.go` blank-imports the package.
- `internal/scanners/gitleaks.go` — `NewGitleaks()`: `gitleaks dir <abs root> --redact` → secret findings (CWE-798).
- `internal/scanners/osv.go` — `NewOSV()`: `osv-scanner scan source -r --offline --download-offline-databases` → dependency findings, one per alias group.
- `internal/scanners/semgrep.go` — `NewSemgrep()`: `semgrep scan --config p/default --json --metrics=off` (PATH opt-in only) → security findings with CWE/OWASP from rule metadata.
- `internal/scanners/biome.go` — `NewBiome()`: `biome lint --reporter=json --max-diagnostics=none`, run in the project root → JS/TS bug + security findings.
- `internal/scanners/ruff.go` — `NewRuff()`: `ruff check --output-format json --no-cache --exit-zero --extend-select S,B` → Python bug + bandit security findings.
- `internal/scanners/testdata/` — recorded/schema-based tool outputs; see its README for the source of each file.

## Public interfaces
- `toolchain.Ensure(ctx, tool) (path, error)`; errors wrap `ErrUnknownTool`, `ErrUnsupportedPlatform`, `ErrNoVerifiedBuild`, `ErrDownload`, `ErrTooLarge`, `ErrChecksumMismatch`, `ErrBinaryNotInArchive`.
- `scanners.New{Gitleaks,OSV,Semgrep,Biome,Ruff}()` implement `engine.Scanner`; `scanners.All()` lists them; all are registered in `init()`.
- Result areas: gitleaks → secret, osv → dependency, semgrep → security, biome/ruff → bug (their security findings add the security area through the finding category).

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test ./...
```

## Gotchas
- Upgrading a tool = new version + all four checksums in `pins.go`, copied from the upstream release checksum file, then re-record `testdata/`.
- Gitleaks checksums cover the `.tar.gz`; the cache sidecar stores `<asset sha256> <binary sha256>`. A cache hit needs the asset hash to equal the current pin (a pin change forces a reinstall) and the binary to match its recorded hash. `cached()` never deletes, because a concurrent install may be mid-way; the atomic rename replaces stale entries.
- Downloads and every redirect hop must be https (`CheckRedirect`); GitHub release URLs redirect to a CDN.
- Scan roots must be an existing directory, otherwise the result is `not_checked`: a tool given a missing path may report zero findings.
- osv-scanner exit 128 (no lockfile) is `not_checked`, not `pass`: nothing was checked.
- osv-scanner without `--offline` sends package names/versions to osv.dev — keep it offline unless the owner decides otherwise. The offline DB lives in `~/.cache/shipwise/osv-db` (env `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`; the `--local-db-path` flag is hidden upstream).
- Gitleaks writes `[]` for a clean run; an empty report file is treated as a failure.
- Biome publishes no checksums on GitHub: its pins are the npm platform tarballs (`@biomejs/cli-*`), checked against the registry's sha512 `dist.integrity` before the sha256 is recorded. Re-do that check on upgrade.
- Biome loads `biome.json` from its working directory **and walks up parent directories**, so it runs with `dir = root`; a stray parent config (e.g. in `$HOME`) applies too. It exits 1 both for lint errors and for real failures, so only a parseable `{"command":"lint","summary":…}` report counts; a config error prints no JSON → `not_checked`. Its `json` reporter is marked experimental upstream; re-record on upgrade.
- Ruff labels every diagnostic `"severity":"error"`; severity comes from the rule family (`invalid-syntax` high, `S*` medium security, `F82/F63/F7*` medium, rest low).
- Semgrep: no standalone binary, so it is never downloaded; it runs only from PATH with `SHIPWISE_USE_PATH_TOOLS=1`. `p/default` downloads rules from the registry (no code is uploaded); `--config auto` is avoided because it needs metrics. Semgrep rules are not bundled because the semgrep-rules license is not MIT/Apache-compatible.
- Never decode semgrep `extra.lines`, ruff `fix.edits[].content`, or gitleaks `Secret`/`Match`: they hold user code or secrets.
- First osv run downloads the offline DB for each ecosystem it sees (PyPI took ~2.5 min); later runs reuse `~/.cache/shipwise/osv-db`.
- Claude Code's worktree guard misreads `gitleaks` (contains "git") in compound commands and the osv `source` subcommand as the shell builtin; see issue #4.
