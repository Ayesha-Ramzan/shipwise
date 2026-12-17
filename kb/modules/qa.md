---
type: module
owner: qa
updated: 2026-12-09
---

# Module: qa

## Code map
<!-- one line per main file: path — what it does. Keep current in every PR. -->
- `testdata/fixtures/node-express/` — deliberately vulnerable Express app: lodash 4.17.15 (lockfile), SQL injection, fake AWS key ID. README = expected findings. `npm test` (`node --test`, `test/users.test.js`) covers the lodash helpers in `users.js` for fix proof; passes on 4.17.15 and 4.17.21.
- `testdata/fixtures/python-flask/` — deliberately vulnerable Flask app: flask 0.12.2, SQL injection, fake GitLab token. README = expected findings.
- `testdata/fixtures/clean-go/` — must produce zero findings and no failed check.
- `testdata/guard/` — Shipwise Guard fixtures (static, never run): poisoned/unicode/exfil/shell-exec/rug-pull servers, configs, skills, clean servers. `README.md` = index; each fixture README = expected findings with proposed `guard/...` rule IDs.
- `scripts/gen-guard-unicode.py` — generates `testdata/guard/unicode-hidden/` from ASCII escapes; `--check` (run by `make lint`) fails if the output is stale.
- `e2e/scan_test.go` — build tag `e2e`: builds the binary, scans a temp copy of each fixture with `--format json`, checks report invariants and the `fixtures` expectation table.
- `e2e/fix_test.go` — build tag `e2e`: `shipwise fix` on git copies of the fixtures. `TestFixPatch` (clean-go): good patch kept (only `main.go` changes), test-breaking patch restored byte-for-byte, dirty target refused (exit 2); none may leave a journal. `TestFixUpgradeLodash` (node-express, needs npm + network): kept ⇒ only `package.json`/`package-lock.json` change, no `node_modules`; not proven ⇒ tree identical. Patches in `e2e/testdata/*.diff` (made with `diff -u`).
- `scripts/self-scan.sh` — scans the tracked repo files minus `testdata/fixtures/` and `testdata/guard/` with the built binary.
- `Makefile` — `build`, `test`, `e2e`, `lint`, `self-scan`, `install-test`, `release-snapshot`, `clean`.
- `.github/workflows/ci.yml` — job `test` (lint, unit tests, build, shellcheck + `make install-test`), job `release-dry-run` (`goreleaser check` + snapshot build, no signing or publishing) and job `e2e` (e2e + self-scan, cache of `~/.cache/shipwise/{tools,osv-db}`).
- `.goreleaser.yaml` — linux/darwin/windows × amd64/arm64, CGO off, `-trimpath`, `-X main.version`, archives `shipwise_<os>_<arch>` (no version in the name, so `releases/latest/download` works), `checksums.txt` (sha256, includes `install.sh`), keyless cosign bundle `checksums.txt.sigstore.json`, draft release.
- `.github/workflows/release.yml` — on tag `v*`: tests, then goreleaser with cosign; only this job gets `contents: write` + `id-token: write`.
- `install.sh` — POSIX sh: OS/arch detection, https or local dir only, sha256 must match `checksums.txt` (else refuses, existing binary untouched), cosign signature verified when cosign is installed (else says "not checked"), installs to `~/.local/bin` via rename, never sudo.
- `scripts/test-install.sh` — 26 cases against a fake release (stubbed `uname`/`cosign`); `INSTALL_SH=<copy>` tests a mutated script.

## Public interfaces
- `SHIPWISE_E2E_REQUIRE_TOOLS=<tool,tool|all>` — e2e fails when a listed tool is unregistered or `not_checked` (otherwise logged as `GATED`). CI requires `gitleaks,osv-scanner,ruff,lodash-upgrade`; semgrep is PATH opt-in only, so it gates in CI.
- `lodash-upgrade` is also a name for `SHIPWISE_E2E_REQUIRE_TOOLS`: the node-express upgrade must be kept, not merely refused. If a new advisory ever hits the fixed lodash version, `fix` correctly refuses and this check fails: that is a real signal about the fixture, bump its expectation deliberately.
- Adding a fixture: new dir under `testdata/fixtures/` with a README listing its findings, plus one row in the `fixtures` table in `e2e/scan_test.go`.

## Verify
```bash
make lint      # gofmt, go vet (incl. -tags e2e), unicode-hidden fixture up to date
make test      # go test ./...
make e2e       # needs network on first run (tool + OSV DB download, ~6 min cold, ~1 min warm)
make self-scan
make install-test     # + shellcheck -s sh install.sh scripts/test-install.sh
goreleaser check && make release-snapshot   # ~7 min locally with --parallelism 1; delete dist/ after
```

## Gotchas
- Guard fixtures must stay harmless even if run by mistake: sinks only `http://127.0.0.1:9`, made-up packages only in the unregistered npm scope `@shipwise-fixture/` (PyPI `shipwise-fixture-*`), keys FAKE and marked. No typosquat fixture until a local registry stub exists (a typo of a real package may itself be real).
- Never hand-edit `testdata/guard/unicode-hidden/`: editors and copy/paste drop invisible characters. Change `scripts/gen-guard-unicode.py` and re-run it.
- Self-scan excludes `testdata/fixtures/` and `testdata/guard/`, nothing else; Shipwise has no exclude flag, so the script copies `git ls-files` output (working-tree content of tracked files) to a temp dir. Untracked files are not scanned.
- osv-scanner 2.7.1 finds no package sources when the target lies under a hidden directory (e.g. a worktree in `.claude/`) and exits 128 → `not_checked`. e2e therefore scans a temp copy of each fixture.
- Fixture expectations are a minimum set matched by tool/category/file plus rule ID or `name@version` in the title — never by advisory ID, which changes as the OSV database grows.
- gitleaks allowlists AWS keys ending in `EXAMPLE`; the fixtures use made-up keys of other shapes. Keep fake secrets matching a specific gitleaks rule (checked with the pinned binary).
- `clean-go` uses the repo's Go version in its `go` directive; osv-scanner checks that stdlib version, so a new stdlib advisory makes it fail — bump the directive.
- The fix e2e checks "byte-for-byte unchanged" over every file outside `.git` (content + mode) and that no journal remains at `<user cache>/shipwise/fixproof/<first 8 bytes of sha256(real root)>.json`. It found #45: plain `go build ./...` writes the executable into the project root for a single main package; fixproof now builds with `-o os.DevNull` (qa fixed it under a grant, test `suites_build_test.go`). Never loosen this check to get green.
- The fix e2e takes a few minutes (it runs real `go build/test`, scanners and npm), so it stays behind the `e2e` tag.
- Release signing (keyless cosign) needs the tag workflow's GitHub OIDC token, so it is only proven on the first real `v*` tag; CI skips it. While the repo is private, `install.sh` cannot download from GitHub: use `SHIPWISE_BASE_URL=<dir>`.
- `goreleaser release --snapshot` with default parallelism was OOM-killed (exit 137) next to four agents; `--parallelism 1` takes ~7 min. `goreleaser release` has no `--output` flag: it always writes `dist/` (gitignored), delete it after.
- `install.sh` is tested with stubbed `uname`; test helpers set globals instead of printing, because `$(...)` runs in a subshell and a counter there never advances (cases shared directories before this was fixed).
- The worktree guard misreads commands containing `gitleaks` or `osv-scanner scan source` (issue #4): rename scratch binaries or run them from a script file.
