---
type: log
owner: orchestrator
updated: 2026-12-09
---

# Lessons Learned

Corrections made during review. When the same lesson appears twice, turn it into a rule in `.claude/rules/` and link it here. Product rules live in `CLAUDE.md`.

| Date | PR | Module | Lesson | Promoted to rule? |
|---|---|---|---|---|
| 2026-12-09 | #29 | scanners | Secret-shaped literals in Go tests fail CI's self-scan; build fake values at runtime (`"abcd1234" + "efgh5678"`), never add allow comments or self-scan exclusions. PR reports must state CI status, not only local runs. | no |
| 2026-12-09 | #30 | core | GitHub auto-closes on "close #N" even inside "does not close #N"; write "Refs #N" and avoid the phrase. #21 was reopened. | no |
| 2026-12-09 | — | team | Agents cannot `SendMessage` "orchestrator"/"core"… because every session has the same display name; messages go through tmux until session names are set to roles. | no |
