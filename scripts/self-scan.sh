#!/usr/bin/env bash
# Scan the Shipwise repository with its own binary.
#
# Deliberately unsafe fixture sources and fake credentials are covered by their own tests.
# Scan the current tracked and unignored new files in a temporary copy. A high or critical
# finding makes Shipwise exit 1.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/src"

# NUL-separated file list survives any file name; tar works the same with GNU tar and bsdtar.
git -C "$root" ls-files --cached --others --exclude-standard --deduplicate -z -- . \
	':(exclude)testdata/fixtures' ':(exclude)testdata/guard' \
	':(exclude)internal/checks/guard/testdata/rules' |
	while IFS= read -r -d '' file; do
		if [[ -e "$root/$file" || -L "$root/$file" ]]; then
			printf '%s\0' "$file"
		fi
	done |
	tar -C "$root" --null -T - -cf - |
	tar -C "$tmp/src" -xf -

go -C "$root" build -o "$tmp/shipwise" ./cmd/shipwise
"$tmp/shipwise" scan "$@" "$tmp/src"
