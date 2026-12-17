## Shipwise

This project uses Shipwise (MCP server `shipwise`, tools `detect_stack`, `scan`, `security_checklist`, `explain_finding`, `verify_fix`, `guard_config`, `guard_server`).

- After changing code, run the Shipwise `scan` tool and report new findings in the files you changed.
- Never report a `not_checked` check as passing; list what was not checked.
- Never claim the code is "100% secure" or "unhackable". The score is the share of known checks passing.
- Before changing files to fix a finding, show its severity, location, risk and proposed diff. Request approval through `verify_fix` or the interactive CLI. Use `keep:false` for proof only. Keep only patches that pass build, tests and re-scan.
- Before adding any MCP server, skill or plugin, run Shipwise Guard on it (`guard_config` or `guard_server`, or `shipwise guard <path>`) and show the user the result, including what was not checked; add it only after they agree.
