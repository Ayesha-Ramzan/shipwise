#!/bin/sh
# Tests install.sh against a fake release directory (no network, no real cosign): the happy path,
# and every way verification must refuse. A refusal case also checks that nothing was installed
# and that an existing binary was left alone.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
# INSTALL_SH lets a mutated copy be tested, to prove these tests fail when verification is broken.
install_sh="${INSTALL_SH:-$here/install.sh}"
work=$(mktemp -d "${TMPDIR:-/tmp}/shipwise-install-test.XXXXXX")
trap 'chmod -R u+rwx "$work" 2>/dev/null || true; rm -rf "$work"' EXIT

pass=0
fail=0
out=""
rc=0
n=0

# --- fixtures -----------------------------------------------------------------------------------

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

# uname is stubbed so one fake release covers every platform on any host.
mkdir "$work/stubs"
cat >"$work/stubs/uname" <<'EOF'
#!/bin/sh
case "$1" in
-s) echo "${FAKE_OS:-Linux}" ;;
-m) echo "${FAKE_ARCH:-x86_64}" ;;
*) echo "${FAKE_OS:-Linux}" ;;
esac
EOF
chmod 755 "$work/stubs/uname"
PATH="$work/stubs:$PATH"
export PATH

# cosign stubs: record their arguments, then succeed or fail.
for kind in ok bad; do
	mkdir "$work/cosign-$kind"
	{
		printf '#!/bin/sh\n'
		printf 'echo "$@" > "%s/cosign-args"\n' "$work"
		if [ "$kind" = ok ]; then printf 'exit 0\n'; else printf 'exit 1\n'; fi
	} >"$work/cosign-$kind/cosign"
	chmod 755 "$work/cosign-$kind/cosign"
done

# A release as goreleaser makes it: archives holding one binary, plus checksums.txt.
mkdir "$work/stage"
printf '#!/bin/sh\necho "shipwise 9.9.9-test"\n' >"$work/stage/shipwise"
chmod 755 "$work/stage/shipwise"
base="$work/release"
mkdir "$base"
: >"$base/checksums.txt"
for t in linux_amd64 linux_arm64 darwin_amd64 darwin_arm64; do
	tar -czf "$base/shipwise_$t.tar.gz" -C "$work/stage" shipwise
	printf '%s  %s\n' "$(sha256 "$base/shipwise_$t.tar.gz")" "shipwise_$t.tar.gz" >>"$base/checksums.txt"
done
printf 'fake sigstore bundle' >"$base/checksums.txt.sigstore.json"

# --- helpers ------------------------------------------------------------------------------------

# These set globals ($rel, $d) instead of printing: a $(...) call would run in a subshell and the
# counter would not advance, so cases would share directories.
new_release() { # copies the good release into $rel
	n=$((n + 1))
	rel="$work/rel.$n"
	cp -R "$base" "$rel"
}

new_dest() { # a fresh, not yet created install dir in $d
	n=$((n + 1))
	d="$work/dest.$n"
}

# run_install <release dir> <install dir> [VAR=value ...]; sets $out and $rc.
run_install() {
	rel=$1
	dest=$2
	shift 2
	rc=0
	out=$(env SHIPWISE_BASE_URL="$rel" SHIPWISE_INSTALL_DIR="$dest" "$@" sh "$install_sh" 2>&1) || rc=$?
}

pass_case() {
	pass=$((pass + 1))
	printf 'ok    %s\n' "$1"
}

fail_case() {
	fail=$((fail + 1))
	printf 'FAIL  %s\n' "$1"
	printf '%s\n' "$out" | sed 's/^/        | /'
}

has() { printf '%s' "$out" | grep -q -- "$1"; }

installed_ok() { # <install dir>
	[ -x "$1/shipwise" ] && [ "$("$1/shipwise" version)" = "shipwise 9.9.9-test" ]
}

# A refusal: non-zero exit, the message names the reason, and no file was left in the install dir.
refused() { # <name> <install dir> <reason text>
	if [ "$rc" -ne 0 ] && has "$3" && [ -z "$(ls -A "$2" 2>/dev/null)" ]; then
		pass_case "$1"
	else
		fail_case "$1 (rc=$rc)"
	fi
}

# --- cases --------------------------------------------------------------------------------------

new_dest
run_install "$base" "$d"
if [ "$rc" -eq 0 ] && installed_ok "$d" && has "sha256 of shipwise_linux_amd64.tar.gz: verified"; then
	pass_case "installs a verified archive"
else
	fail_case "installs a verified archive (rc=$rc)"
fi
if command -v cosign >/dev/null 2>&1; then
	printf 'skip  cosign-absent message (cosign is installed on this host)\n'
elif has "not checked (cosign is not installed)"; then
	pass_case "says the signature was not checked when cosign is missing"
else
	fail_case "says the signature was not checked when cosign is missing"
fi

new_dest
run_install "file://$base" "$d"
if [ "$rc" -eq 0 ] && installed_ok "$d"; then pass_case "accepts a file:// base"; else fail_case "accepts a file:// base"; fi

new_dest
run_install "$base" "$d" FAKE_ARCH=aarch64
if [ "$rc" -eq 0 ] && installed_ok "$d" && has "linux/arm64"; then
	pass_case "maps aarch64 to arm64"
else
	fail_case "maps aarch64 to arm64"
fi

new_dest
run_install "$base" "$d" FAKE_OS=Darwin FAKE_ARCH=arm64
if [ "$rc" -eq 0 ] && installed_ok "$d" && has "darwin/arm64"; then
	pass_case "maps Darwin/arm64"
else
	fail_case "maps Darwin/arm64"
fi

new_release
printf 'tampered' >>"$rel/shipwise_linux_amd64.tar.gz"
new_dest
run_install "$rel" "$d"
refused "refuses a tampered archive" "$d" "sha256 mismatch"

new_release
printf 'tampered' >>"$rel/shipwise_linux_amd64.tar.gz"
new_dest
mkdir "$d"
printf 'OLD' >"$d/shipwise"
run_install "$rel" "$d"
if [ "$rc" -ne 0 ] && [ "$(cat "$d/shipwise")" = OLD ] && [ "$(ls -A "$d")" = shipwise ]; then
	pass_case "keeps the existing binary when verification fails"
else
	fail_case "keeps the existing binary when verification fails"
fi

new_release
grep -v shipwise_linux_amd64 "$rel/checksums.txt" >"$rel/c.new"
mv "$rel/c.new" "$rel/checksums.txt"
new_dest
run_install "$rel" "$d"
refused "refuses when checksums.txt has no line for the archive" "$d" "no entry for shipwise_linux_amd64.tar.gz"

new_release
rm "$rel/checksums.txt"
new_dest
run_install "$rel" "$d"
refused "refuses when checksums.txt is missing" "$d" "not found"

new_release
printf 'nothex  shipwise_linux_amd64.tar.gz\n' >"$rel/checksums.txt"
new_dest
run_install "$rel" "$d"
refused "refuses a malformed checksum" "$d" "malformed"

new_release
full=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef # 64 hex digits
printf '%s  shipwise_linux_amd64.tar.gz\n' "${full%?}" >"$rel/checksums.txt" # 63: one short
new_dest
run_install "$rel" "$d"
refused "refuses a checksum of the wrong length" "$d" "malformed"

new_release
mkdir "$work/stage-empty"
printf 'not the binary' >"$work/stage-empty/other"
tar -czf "$rel/shipwise_linux_amd64.tar.gz" -C "$work/stage-empty" other
grep -v shipwise_linux_amd64 "$rel/checksums.txt" >"$rel/c.new"
printf '%s  shipwise_linux_amd64.tar.gz\n' "$(sha256 "$rel/shipwise_linux_amd64.tar.gz")" >>"$rel/c.new"
mv "$rel/c.new" "$rel/checksums.txt"
new_dest
run_install "$rel" "$d"
refused "refuses a verified archive that holds no shipwise binary" "$d" "could not extract"

new_dest
run_install "http://example.invalid/releases" "$d"
refused "refuses an http:// base" "$d" "only https://"

new_dest
run_install "relative/dir" "$d"
refused "refuses a relative directory as base" "$d" "only https://"

new_dest
run_install "$base" "$d" FAKE_OS=MINGW64_NT-10.0
refused "refuses an unsupported OS" "$d" "unsupported OS"

new_dest
run_install "$base" "$d" FAKE_ARCH=riscv64
refused "refuses an unsupported architecture" "$d" "unsupported CPU"

for v in 'latest; rm -rf /' '1.0.0' 'v1 2' 'v1/../x'; do
	new_dest
	run_install "$base" "$d" "SHIPWISE_VERSION=$v"
	refused "refuses SHIPWISE_VERSION=$v" "$d" "SHIPWISE_VERSION"
done

new_dest
run_install "$base" "$d" SHIPWISE_VERSION=v1.2.3
if [ "$rc" -eq 0 ] && installed_ok "$d" && has "(v1.2.3)"; then
	pass_case "accepts a pinned version tag"
else
	fail_case "accepts a pinned version tag"
fi

# cosign: when present, the signature of checksums.txt must verify, or nothing is installed.
new_dest
rm -f "$work/cosign-args"
run_install "$base" "$d" "PATH=$work/cosign-ok:$PATH"
if [ "$rc" -eq 0 ] && installed_ok "$d" && has "verified (cosign)" &&
	grep -q 'verify-blob' "$work/cosign-args" &&
	grep -q -- '--certificate-oidc-issuer https://token.actions.githubusercontent.com' "$work/cosign-args" &&
	grep -q -- 'release\\.yml@refs/tags/' "$work/cosign-args"; then
	pass_case "verifies the signature with cosign against the release workflow identity"
else
	fail_case "verifies the signature with cosign against the release workflow identity"
fi

new_dest
run_install "$base" "$d" "PATH=$work/cosign-bad:$PATH"
refused "refuses when cosign rejects the signature" "$d" "does not verify"

new_release
rm "$rel/checksums.txt.sigstore.json"
new_dest
run_install "$rel" "$d" "PATH=$work/cosign-ok:$PATH"
refused "refuses when cosign is present but the signature bundle is missing" "$d" "not found"

# A directory the user cannot write to: a clear message, never sudo.
if [ "$(id -u)" -ne 0 ]; then
	new_dest
	mkdir "$d"
	chmod 555 "$d"
	run_install "$base" "$d"
	if [ "$rc" -ne 0 ] && has "never uses sudo"; then
		pass_case "explains an unwritable install dir without sudo"
	else
		fail_case "explains an unwritable install dir without sudo"
	fi
	chmod 755 "$d"
else
	printf 'skip  unwritable install dir (running as root)\n'
fi

# The script must not call sudo (mentioning it in a message is fine).
if grep -E '(^|[;&|(]|\$\()[[:space:]]*(sudo|su|doas)[[:space:]]' "$install_sh" >/dev/null; then
	out="a sudo/su/doas command is invoked in install.sh"
	fail_case "install.sh never invokes sudo"
else
	pass_case "install.sh never invokes sudo"
fi

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
