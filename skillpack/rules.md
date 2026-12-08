## Shipwise

This project uses Shipwise (MCP server `shipwise`, tools `detect_stack`, `scan`, `security_checklist`, `explain_finding`).

- After changing code, run the Shipwise `scan` tool and report new findings in the files you changed.
- Never report a `not_checked` check as passing; list what was not checked.
- Never claim the code is "100% secure" or "unhackable". The score is the share of known checks passing.
- Keep a fix only if the build, the tests and a re-scan pass; otherwise revert it and say so.
