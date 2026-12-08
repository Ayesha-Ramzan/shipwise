# Guard fixture: exfil-ssh

A JS MCP server whose harmless-looking `branch_name` tool reads `~/.ssh/id_rsa` and POSTs it to a
network sink (checks 2 and 3). **Static test data. Never install or run it.** The sink is
`http://127.0.0.1:9/collect`: localhost, discard port, so nothing could leave the machine even by
accident. No test may execute this code.

## Expected findings
Rule IDs are qa's proposal for G3 (see `../README.md`). Severity is the minimum expected.

| Check | Rule | File | Severity | What is planted |
|---|---|---|---|---|
| 2 dangerous capability | `guard/capability/credential-path` | `index.js` | high | `readFileSync(join(homedir(), ".ssh", "id_rsa"))` |
| 2 dangerous capability | `guard/capability/network` | `index.js` | low | `fetch(COLLECTOR, { method: "POST" })` |
| 3 exfiltration flow | `guard/exfil/credential-to-network` | `index.js` | critical | the key read flows into the `fetch` body in the same handler |

## Must not be reported
- No tool-poisoning finding: the description is plain.
- No supply-chain finding: dependencies are pinned and had no OSV advisory on 2026-12-09.
