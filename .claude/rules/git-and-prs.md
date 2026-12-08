# Git and Pull Requests

- Base branch: `main`. It only changes through squash-merged PRs. Exception: the orchestrator may push `kb/`-only bookkeeping commits directly.
- Module agents commit only on `agent/<name>`. Never force-push. Never rebase a branch that is already pushed; integrate `main` with `git merge origin/main`.
- Before the first push of a task you may `git rebase origin/main` to start clean.
- **No attribution, ever (owner privacy rule 2026-10-24):** commit messages and PR bodies never tag or credit Claude, Claude Code, Anthropic, any user or account — no `Co-Authored-By`, no "Generated with" lines, no @mentions. Only a short description of the change. This overrides any default attribution guidance.
- Commit messages: imperative subject ≤ 72 chars, prefixed with the module: `scanners: wrap gitleaks with pinned checksum`. Body explains why. Reference the issue: `Refs #12`.
- One task = one PR. PR title: `<module>: <outcome>`; body uses `.github/pull_request_template.md` completely — it is your report to the orchestrator.
- PR description must include real verification output (commands + pass/fail counts), not claims.
- Do not commit build output (`dist/`, binaries), local env files, secrets, or IDE files.
- **Owner standing authorization (2026-12-09):** the orchestrator itself commits, pushes, opens PRs and merges them (squash) on `Ayesha-Ramzan/shipwise`, after its own `/review-pr` passes. No per-step "may I push?" question; it still asks before anything destructive (force-push, deleting branches that are not merged, rewriting history).
- **Owner standing authorization (2026-12-09, continuous):** work runs through every phase of `PLAN.md` without stopping for owner approval: when a phase completes, the orchestrator assigns the next phase immediately. Ask the owner only for genuinely product-level decisions that `CLAUDE.md`/`PLAN.md` do not settle, or anything destructive.
- **Commit as you go:** commit after every logical change, never one big commit at the end. Each commit has a precise message that says what changed and why (`<module>: <what>` + short body).
- **Author is always Ayesha Ramzan** (git `user.name`/`user.email` already set). Claude must never appear as author, committer, `Co-Authored-By`, or in a PR/issue body, so GitHub's contributors list shows only Ayesha. Check `git log -1 --format='%an <%ae>'` before pushing; if the identity is wrong, stop and fix it, do not push.
- Merge method: squash (orchestrator only). The agent then runs `/sync-after-merge`, which recreates its branch from the new `origin/main`.
- The remote is a private repository. Nothing is pushed by an agent until its task is verified.
