# Shipwise Guard registry

A static page of Guard grades for public MCP servers and skills, built by
`shipwise registry build` and used locally (owner decision 2026-12-11: no hosting -
everyone runs it on their own machine). The output (`site/`) is generated, not committed.

```sh
shipwise registry build --list registry/packages.json --out registry/site --online
```

## Disclosure policy

- Only the checks that ran count. A grade is "N of M known checks pass", never a claim of safety.
- **A critical finding is held off the page for 30 days** (`--hold-days`): the entry shows no
  grade and no details, only that it is under review. The hold starts at the first scan that saw
  it and is remembered in `site/state.json`, so keep that folder between runs.
- When the package is fixed (a later scan has no critical finding) the hold is cleared
  immediately. After the hold period the entry is published like any other.
- The maintainer can dispute a grade or ask for a rescan: open an issue on
  https://github.com/Ayesha-Ramzan/shipwise with the package name and the scan date from
  `index.json`.
- Only public packages are scanned, statically: source is downloaded into a temporary folder and
  never executed.

The input list is plain JSON: `[{"package": "npm:name@version"}, {"package": "pypi:name==version"}]`.
A local folder path also works, for testing.
