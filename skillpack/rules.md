## Shipwise

This project uses Shipwise (MCP server `shipwise`, tools `detect_stack`, `scan`, `security_checklist`, `explain_finding`, `verify_fix`, `guard_config`, `guard_server`).

- After changing code, run Shipwise `scan` and use `explain_finding` for relevant finding IDs. Use `shipwise review` for findings on changed tracked lines. Work on one root cause at a time.
- Never report a `not_checked` check as passing; list what was not checked.
- Never claim the code is "100% secure" or "unhackable". The score is the share of known checks passing.
- Before changing files to fix a finding, show its severity, location, risk and proposed diff. Request approval through `verify_fix` or the interactive CLI. Use `keep:false` for proof only. Keep only patches that pass build, tests and re-scan.
- Run `shipwise test` for existing suites. Ask before generating baseline smoke tests through `shipwise test --baseline`.
- Before adding any MCP server, skill or plugin, run Shipwise Guard on it (`guard_config` or `guard_server`, or `shipwise guard <path>`) and show the user the result, including what was not checked; add it only after they agree.
