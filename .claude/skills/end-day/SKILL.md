---
name: end-day
description: Orchestrator — end the working session when the owner says "session khatam karo" (or similar): every running agent commits WIP locally, agents are stopped, state is saved. Conversations, worktrees and branches are kept for the next start.
---

# End of day (orchestrator)

1. `.claude/team/bin/team status` → the running agents.
2. `SendMessage` each: `Shutdown: commit WIP locally on your branch (wip: message, do not push), reply ready.` Wait for the replies (max ~2 min each).
3. `.claude/team/bin/team down`.
4. Update `kb/state/project-state.md` (keep it under 60 lines): WIP commits per agent, open PRs, what waits on the owner. `kb/`-only bookkeeping may be pushed directly to `main`.
5. Tell the owner in Roman Urdu: what is saved, what is pending, and that tomorrow `.claude/team/bin/start-lead.sh` continues from here.
