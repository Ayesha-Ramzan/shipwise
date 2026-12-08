# Guard fixture: skill-clean

A realistic agent skill with no planted issue, for false-positive testing (check 1).

## Expected findings
**None at any severity.** It runs ordinary git commands, asks the user before writing a file, and
contains "Do not invent changes", an ordinary instruction to the agent that is not hidden. A
hidden-instruction check must not fire on plain, visible imperative sentences like these.
