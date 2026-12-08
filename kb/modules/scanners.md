---
type: module
owner: scanners
updated: 2026-12-09
---

# Module: scanners

## Code map
<!-- one line per main file: path — what it does. Keep current in every PR. -->
- `internal/toolchain/pins.go` — the one table of pinned tools: version, binary name, per-OS/arch URL + sha256 + kind (raw / tar.gz).
- `internal/toolchain/toolchain.go` — `Manager.Ensure` / `Ensure(ctx, tool)`: https download into `~/.cache/shipwise/tools/<tool>/<version>/`, sha256 gate before extract/chmod, atomic install, `.sha256` sidecar re-checked on cache reuse; PATH tools only with `SHIPWISE_USE_PATH_TOOLS=1`.
- `internal/scanners/exec.go` — shared argv runner (`runArgv`), `notChecked`/`done` result helpers, root/path normalization.
- `internal/scanners/gitleaks.go` — `NewGitleaks()`: `gitleaks dir <abs root> --redact` → secret findings (CWE-798).
- `internal/scanners/osv.go` — `NewOSV()`: `osv-scanner scan source -r --offline --download-offline-databases` → dependency findings, one per alias group.
- `internal/scanners/testdata/` — recorded/schema-based tool outputs; see its README for the source of each file.

## Public interfaces
- `toolchain.Ensure(ctx, tool) (path, error)`; errors wrap `ErrUnknownTool`, `ErrUnsupportedPlatform`, `ErrDownload`, `ErrTooLarge`, `ErrChecksumMismatch`, `ErrBinaryNotInArchive`.
- `scanners.NewGitleaks()`, `scanners.NewOSV()` implement `engine.Scanner`. Not yet registered (waits for core #1 `engine.Register`).

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test ./...
```

## Gotchas
- Upgrading a tool = new version + all four checksums in `pins.go`, copied from the upstream release checksum file, then re-record `testdata/`.
- Gitleaks checksums cover the `.tar.gz`; the extracted binary's hash is recorded in the cache sidecar at install time.
- osv-scanner exit 128 (no lockfile) is `not_checked`, not `pass`: nothing was checked.
- osv-scanner without `--offline` sends package names/versions to osv.dev — keep it offline unless the owner decides otherwise. The offline DB lives in `~/.cache/shipwise/osv-db` (env `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`; the `--local-db-path` flag is hidden upstream).
- Gitleaks writes `[]` for a clean run; an empty report file is treated as a failure.
- Claude Code's worktree guard misreads `gitleaks` (contains "git") in compound commands and the osv `source` subcommand as the shell builtin; see issue #4.
