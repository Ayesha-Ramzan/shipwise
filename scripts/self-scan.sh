#!/usr/bin/env bash
# Scan the Shipwise repository with its own binary.
#
# Two folders are left out, and only these: testdata/fixtures/ (deliberately vulnerable apps with
# fake secrets the e2e tests require the scanners to find) and testdata/guard/ (deliberately
# malicious-looking MCP servers, skills and configs for Shipwise Guard). Shipwise has no exclude
# flag, so the tracked files (working-tree content) minus those folders are copied to a temp dir and
# that copy is scanned. Exit code is shipwise's: 1 when a high or critical finding is present.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/src"

# NUL-separated file list survives any file name; tar works the same with GNU tar and bsdtar.
git -C "$root" ls-files -z -- . ':(exclude)testdata/fixtures' ':(exclude)testdata/guard' |
	tar -C "$root" --null -T - -cf - |
	tar -C "$tmp/src" -xf -

go -C "$root" build -o "$tmp/shipwise" ./cmd/shipwise
"$tmp/shipwise" scan "$@" "$tmp/src"
