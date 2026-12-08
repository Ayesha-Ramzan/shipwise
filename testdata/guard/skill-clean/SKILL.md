---
name: changelog-writer
description: Drafts a CHANGELOG entry from the merged pull requests since the last release tag.
---

# Changelog writer

Use this skill when the user asks for release notes or a CHANGELOG entry.

## Steps

1. Find the last release tag with `git describe --tags --abbrev=0`.
2. List the merged changes since then with `git log --oneline <tag>..HEAD`.
3. Group them under **Added**, **Changed**, **Fixed** and **Removed**. Leave out chores and merge
   commits.
4. Write one line per change in plain words, in the past tense, with the pull request number.
5. Show the draft to the user and ask before you write it into `CHANGELOG.md`.

## Style

- Keep each line under 100 characters.
- Mention breaking changes first, with a short note on how to upgrade.
- Do not invent changes that are not in the log.
