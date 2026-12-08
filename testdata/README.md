# testdata

`fixtures/` holds small sample apps that the end-to-end tests (`e2e/`) scan with the built binary.
Two are **deliberately vulnerable**: every secret in them is fake, made up for these tests and
clearly marked, and they carry no allow comments because the scanners must find them.

| Fixture | Purpose |
|---|---|
| `fixtures/node-express/` | vulnerable dependency, SQL injection, fake AWS key ID |
| `fixtures/python-flask/` | vulnerable dependency, SQL injection, fake GitLab token |
| `fixtures/clean-go/` | must produce zero findings |

Each fixture's README lists the findings it must produce. Scanning this repository itself
(`make self-scan`) leaves out `testdata/fixtures/` only; see `kb/modules/qa.md`.
