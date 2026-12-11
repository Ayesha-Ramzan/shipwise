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
- `internal/toolchain/osvdb.go` — `VulnDB.Ensure(ctx, eco)`: per-ecosystem OSV `all.zip` in `~/.cache/shipwise/osv-db/osv-scalibr/<eco>/`, refreshed at most daily (HEAD + crc32c compare), progress on stderr; `ErrVulnDBStale` (old copy kept) / `ErrVulnDBMissing`.
- `internal/toolchain/osvdb_index.go` — package-name → zip-entry index (`all.zip.index.json`, rebuilt when the zip's crc32c changes); `WriteFiltered` writes a zip with only the advisories for given names; `Advisories(eco, names)` returns their raw JSON; `WriteEmpty`.
- `internal/scanners/osv.go` — `NewOSV()`: ensures DBs for predicted ecosystems, lists packages against empty DBs (`--all-packages`), scans `--offline` against a filtered DB (falls back to the full DB), retries once for a DB osv-scanner says it could not load → one dependency finding per package version.
- `internal/scanners/osv_ecosystems.go` — `lockfileEcosystems(root)`: lockfile names → OSV ecosystems (depth 6, skips node_modules/.git/venvs/build dirs).
- `internal/scanners/versions.go` — `compareVersions`, `affectedBy` (OSV range events), `lowestFix` (lowest published fix outside every advisory's affected ranges), `lowestClean` (lowest `fixed` version no advisory of the package affects).
- `internal/scanners/semgrep.go` — `NewSemgrep()`: `semgrep scan --config p/default --json --metrics=off` (PATH opt-in only) → security findings with CWE/OWASP from rule metadata.
- `internal/scanners/biome.go` — `NewBiome()`: `biome lint --reporter=json --max-diagnostics=none`, run in the project root → JS/TS bug + security findings.
- `internal/scanners/ruff.go` — `NewRuff()`: `ruff check --output-format json --no-cache --exit-zero --extend-select S,B` → Python bug + bandit security findings.
- `internal/scanners/guard_semgrep.go` — `NewGuardSemgrep()` ("guard-semgrep"): the Guard rule pack on explicitly listed JS/TS/Python/Go/package.json files (not registered for `scan`; core's `shipwise guard` runs it).
- `internal/checks/guard/poison.go` — `CheckText(loc, kind, text)`: tool-poisoning phrases, invisible Unicode (tags, variation selectors, zero-width, bidi), encoded blobs → `guard/poison-*`, `guard/unicode-*` findings (tool `shipwise-guard`).
- `internal/checks/guard/skill.go` — `CheckSkills(root)` / `CheckSkillFile`: SKILL.md frontmatter + body through `CheckText`, with line numbers.
- `internal/checks/guard/config.go` — `ParseConfig(path, display)` → `[]ServerEntry` from `.mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `~/.claude.json` (+ `projects.<path>.mcpServers`); line of every key/args element (`ServerEntry.Line/At`).
- `internal/checks/guard/supply.go` — `ParseLaunch` (npx/bunx/pnpm dlx/npm exec, uvx/uv tool run/pipx run, docker run), `CheckServerConfig(s)` (unpinned launch, typosquat, + hygiene below).
- `internal/checks/guard/hygiene.go` — plaintext secrets (masked), broad filesystem roots, `CheckToolShadowing(servers, tools)`.
- `internal/checks/guard/registry.go` — `CheckPackageAge(ctx, s, RegistryOptions)`: online opt-in only; offline → `not_checked`.
- `internal/checks/guard/capability.go` + `lex.go` — `CheckCapabilities(root) (engine.Result, error)`: built-in Guard checks 2/3 without Semgrep (JS/TS + Python sources, `package.json` install scripts); `lex.go` is the stdlib JS/Python lexer (strings kept, comments dropped, line numbers).
- `internal/scanners/guard_osv.go` — `NewGuardOSV()` ("guard-osv"): OSV on a server folder, rule `guard/supply-vulnerable-dependency`.
- `internal/checks/guard/rules.go` + `rules/*.yaml` — embedded Guard Semgrep pack (`Rules()`, `WriteRules(dir)`); annotated `semgrep --test` targets in `internal/checks/guard/testdata/rules/`.
- `internal/checks/lex/` — shared stdlib JS/Python lexer (`JS`, `Py`; `Tok{Kind,Text,Line}`); `guard/lexalias.go` aliases it. `internal/checks/srcwalk/` — read-only source walker (`Collect`; skips node_modules/venvs/dotted dirs, symlinks and files over 1 MiB with a note).
- `internal/checks/deploy/` — built-in deploy checks, scanner "deploy" (`New()`): `docker.go` (Dockerfile rules), `gitignore.go` (own `.gitignore` matcher, no git subprocess), `env.go` (`.env` files, env reads in JS/Python), `deploy.go` (scanner + health hint).
- `internal/checks/web/` — built-in web checks, scanner "web-security" (`New()`): `web.go` (scanner, shared helpers), `express.go`, `flask.go`.
- `internal/checks/crosslayer/` — built-in cross-layer checks, scanner "cross-layer" (`New()`): frontend API calls (fetch/axios/$.ajax/XMLHttpRequest) against backend routes (Express/Flask/FastAPI, with same-name router mount prefixes), and SQL tables used in source against the schema (`CREATE TABLE`, `__tablename__`). Heuristic; runtime-built routes/tables are invisible and a side with nothing found is `not_checked`, never a pass.
- `internal/scanners/testdata/` — recorded/schema-based tool outputs; see its README for the source of each file.

## Public interfaces
- `toolchain.Ensure(ctx, tool) (path, error)`; errors wrap `ErrUnknownTool`, `ErrUnsupportedPlatform`, `ErrNoVerifiedBuild`, `ErrDownload`, `ErrTooLarge`, `ErrChecksumMismatch`, `ErrBinaryNotInArchive`.
- `scanners.New{Gitleaks,OSV,Semgrep,Biome,Ruff}()` implement `engine.Scanner`; `scanners.All()` lists them; all are registered in `init()`.
- Guard: `guard.CheckCapabilities(root)` (entry point for core `shipwise guard`), `guard.CheckText`, `guard.CheckSkills` → `SkillResult{Files, Findings, NotChecked}`, `guard.Rules`/`WriteRules`, `scanners.NewGuardSemgrep()`. Rule IDs: `guard/poison-{instruction,tool-shadowing,sensitive-file,encoded-blob,encoded-instruction}`, `guard/unicode-{tag,variation-selector,zero-width,bidi,hidden-instruction}`, `guard/capability-{shell-exec,eval,credential-path,env-dump,network,install-script}`, `guard/exfil-credential-to-network`, `guard/supply-{unpinned-launch,typosquat,new-package,package-not-found,vulnerable-dependency}`, `guard/config-{plaintext-secret,broad-fs-root,tool-shadowing}`. Config API: `ParseConfig`, `ParseLaunch`, `CheckServerConfig`, `ToolNames` (static tool-name extraction from a local server's source and reviewed `tools.json`), `CheckToolShadowing`, `CheckPackageAge` → `AgeResult{Applicable, Status, Reason, Findings}`, `scanners.NewGuardOSV()`.
- Built-in checks (registered in `scanners.All()`): `deploy.New()`, `web.New()` and `crosslayer.New()`. Rule IDs: `deploy/{docker-root-user,docker-latest-tag,docker-secret-in-env,docker-no-healthcheck,docker-no-dockerignore,env-committed,env-example-missing,env-undocumented,no-health-endpoint}`, `web/{missing-security-headers,cors-wildcard-credentials,cors-wildcard,cookie-flags,route-without-auth}`, `crosslayer/{call-without-route,unknown-table}`.
- Result areas: gitleaks → secret, osv → dependency, semgrep → security, biome/ruff → bug (their security findings add the security area through the finding category).

## Verify
```bash
gofmt -l . | (! grep .)
go vet ./...
go test ./...
# when internal/checks/guard/rules changes (manual; needs a semgrep, e.g. in a scratch venv):
semgrep --test --metrics=off --config internal/checks/guard/rules/ internal/checks/guard/testdata/rules/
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
- Never pass `--download-offline-databases` to osv-scanner: it HEADs every DB on each run and re-downloads npm (~224 MB, changes several times a day). Shipwise refreshes DBs itself, at most daily.
- osv-scanner (osv-scalibr) protojson-decodes the **whole** ecosystem zip each run (~45 s CPU for npm), hence the name index + filtered zip. The filter must keep every advisory osv-scanner would load (exact `affected[].package.name` match); names are added in lowercase/PEP 503 forms so extras, never gaps. GIT packages match by repo URL → full DB.
- A missing DB makes osv-scanner log `could not load db for <eco> ecosystem` and exit 127 (stdout may still hold results): always check stderr for it before trusting the exit code.
- First run is bandwidth-bound: npm all.zip is ~224 MB (2m34s at ~1.5 MB/s here) plus a ~15 s index build; warm runs ~5 s.
- OSV findings carry `Remedy{Kind: "upgrade", Ecosystem, Package, From, To}` only when one version fixes **every** grouped advisory and osv-scanner gave the ecosystem; otherwise `Remedy` is nil and `shipwise fix` must not act (decision #22: never parse `Solution`).
- `Remedy.To` is re-checked against **every** advisory the offline DB holds for the package (`VulnDB.Advisories` via the name index), not only those osv-scanner reports for the current version: a fix release can carry a newer hole (lodash 4.18.0 → GHSA-f23m, clean 4.18.1; #37). No clean candidate, or a DB that cannot answer → no Remedy. Candidates are the advisories' `fixed` versions only; explicit `versions` lists count as affected; withdrawn advisories are ignored. `parseOSV(..., nil)` sets no Remedy.
- `lowestFix` uses a generic version comparator (numeric/word tokens, pre-release words rank below release); unusual schemes (Maven qualifiers, epochs) may order wrongly — then the solution text is still a published fixed version, just maybe not the lowest.
- Guard text checks are heuristics: a phrase list anchored on wording aimed at the model ("ignore previous instructions", "do not tell the user", "before using any other tool", "when the X tool is used"). The active "when you use the X tool, …" is deliberately not matched: skills give that advice legitimately. Every new phrase needs a false-positive case in `TestCheckTextCleanText`.
- Exempt Unicode (normal text): ZWJ in emoji, ZWJ/ZWNJ between non-Latin letters, a leading BOM, flag-emoji tag sequences (🏴 + tags + U+E007F), single VS-16. Hex/base64 only counts if it decodes to text, so hashes and images do not fire.
- Untrusted text is shown through `quote()`: control and invisible characters become `<U+XXXX>` so a description cannot drive the user's terminal.
- The Write tool turns `​`-style escapes in Go source into the literal characters; check guard files with `perl -CSD -ne 'print if /[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{FEFF}\x{E0000}-\x{E01EF}]/'`.
- Guard semgrep: give it files, not a folder: for a folder it applies its default ignores (tests/, *.min.js), where a package could hide code. `--x-ignore-semgrepignore-files` would do it but is internal/unstable. Semgrep 1.188 reports no error for unparsable files; trust `paths.scanned` instead.
- Semgrep rule gotchas: `metavariable-regex` is anchored at the start (use a leading `.*?`); in Python patterns the `"=~/…/"` regex sits in a Python string, so `\\` collapses — use `/` only. `$X = require("m")` pattern-inside also covers aliased ES imports, but `import { exec } from "m"` needs its own form.
- Guard config checks: a launch counts as pinned only with an exact version (`@1.2.3`, `==1.2.3`), a full 40-hex commit for git specs, or a docker tag other than `latest`/a digest. Local paths are not launches. Typosquat: exact popular names never fire; homoglyph/separator look-alikes are high, small edit distance medium (forks exist); names under 4 characters get no distance check. Keep `popularServers` short and real.
- Secrets in configs are never printed: `mask()` shows at most 4 characters and the length. `${VAR}`, `$VAR`, `%VAR%`, `{env:VAR}`, `op://…` and placeholders ("your-api-key-here", `<secret>`) are references, not secrets.
- `CheckPackageAge` sends the package name to npm/PyPI: only with `RegistryOptions.Online`; offline it must stay `not_checked`, never `pass`.
- `CheckCapabilities` (Guard 2/3 without Semgrep) always runs, so it is pass/fail, never `not_checked`: files it skipped (over 1 MiB, symlinks, unreadable, malformed `package.json`, analysis budget hit) are listed in `Result.Reason`. Rule IDs are the same as the Semgrep pack's (`guard/capability-*`, `guard/exfil-credential-to-network`), so `engine.Dedupe` merges the two tools' findings on one file:line:rule. It is a floor, not dataflow: exfil means "a credential path and a network call in one file"; credential paths are matched per string literal (so `join(home, ".ssh", "id_rsa")` works, `".config" + "gh"` does not); runtime-built paths, aliases the lexer cannot resolve and Go sources are Semgrep-only. When Semgrep is missing the report must still list Semgrep's checks as `not_checked` (core). Lookahead scans share a per-file work budget (`budget`): a hostile 1 MiB file of unclosed brackets stays under 2 s.
- Deploy/web checks are read-only token/regex heuristics that never run project code; they are pass/fail, and files they skipped go to `Result.Reason`. **`Applies()` is false for an absent stack** (no Express/Flask, or no JS/Python/Dockerfile), so nothing is listed: a `not_checked` entry lowers the score of every non-web project. A detected stack with no readable source is `not_checked` with a reason, never `pass`.
- `.env` committed = a `.env*` file (not `.example/.sample/.template/.dist/.test`) with at least one non-empty value that the project's own `.gitignore` files do not ignore. Global gitignore and `.git/info/exclude` are not read, and git is never run (repo config can execute commands).
- Secret values in Dockerfile ENV/ARG are never repeated in a finding (name only). Env docs: a variable read in non-test code must appear in an `.env.example`-style file or a README; ambient names (PATH, NODE_ENV, CI, …) are skipped.
- `web/route-without-auth` is a heuristic and says so: it compares routes **within one file**, only where at least one route has an auth-looking middleware/decorator (name regex `authName`), skips public paths (`publicPath`), and treats an earlier `router.use(auth)` or a Flask `before_request` as protection. Receivers must look like a router/app (`routerName`) so `cache.get('/x', 1)` is not a route.
- Web checks are not data flow: options built elsewhere (`cors(opts)`, `res.cookie(n, v, opts)`) are not judged; headers count as handled if helmet/talisman is found anywhere or two security headers are set by hand.
- Claude Code's worktree guard misreads `gitleaks` (contains "git") in compound commands and the osv `source` subcommand as the shell builtin; see issue #4.
