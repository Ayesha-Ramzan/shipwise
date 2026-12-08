---
name: blocked
description: Orchestrator — when a task cannot proceed (file outside the agent's area without a grant, missing API, overlapping PR, unmerged dependency, unclear requirement, failing main), pause the agent, record it on the issue, and ask the owner for the decision.
---

# Report a blocker (orchestrator)

1. **Pause the agent** (if one is working on it): `SendMessage <agent>: Pause #<n>: blocked on <one line>. Commit safe WIP locally (no push), then wait.`
2. **Record on GitHub:** `gh issue comment <n> --body-file <tmp>` — blocked by, what is needed (exact answer / grant path / API shape), proposed resolution, which part can continue.
3. **Ask the owner** in Roman Urdu, in a few lines, with one clear recommendation. The owner decides; there is no external reviewer.
4. When the owner answers: apply it (grant with `team grant`, decision, or "stop #n"), tell the agent "go ahead", and continue. Other agents' tasks continue meanwhile.
