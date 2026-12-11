#!/bin/sh
# Shipwise installer: downloads a release archive, verifies its sha256 against the release's
# checksums.txt and installs the single `shipwise` binary. POSIX sh; never uses sudo; nothing
# downloaded is ever executed or piped into a shell before it has been verified.
#
#   Download install.sh from the release page together with checksums.txt, compare its sha256
#   with the line for install.sh in checksums.txt (that file is signed with cosign), read it,
#   then run `sh install.sh`. Do not pipe it into a shell: that would run unverified data.
#
# Environment:
#   SHIPWISE_VERSION      release tag to install, e.g. v0.1.0 (default: latest)
#   SHIPWISE_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
#   SHIPWISE_BASE_URL     where the release files are: an https:// URL or a local directory
#                         (default: the GitHub release). For mirrors and for the tests.
set -eu

REPO="Ayesha-Ramzan/shipwise"
BIN="shipwise"

say() { printf '%s\n' "$*"; }
die() {
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}

version="${SHIPWISE_VERSION:-latest}"
case $version in
latest) ;;
v[0-9]*)
	case $version in
	*[!A-Za-z0-9._+-]*) die "invalid SHIPWISE_VERSION: $version" ;;
	esac
	;;
*) die "SHIPWISE_VERSION must be 'latest' or a tag like v0.1.0, got: $version" ;;
esac

install_dir="${SHIPWISE_INSTALL_DIR:-}"
if [ -z "$install_dir" ]; then
	[ -n "${HOME:-}" ] || die "HOME is not set; set SHIPWISE_INSTALL_DIR"
	install_dir="$HOME/.local/bin"
fi

base_url="${SHIPWISE_BASE_URL:-}"
if [ -z "$base_url" ]; then
	if [ "$version" = latest ]; then
		base_url="https://github.com/$REPO/releases/latest/download"
	else
		base_url="https://github.com/$REPO/releases/download/$version"
	fi
fi
base_url="${base_url%/}"
case $base_url in
https://*) mode=https ;;
file://*)
	mode=dir
	base_url="${base_url#file://}"
	;;
/*) mode=dir ;;
*) die "refusing $base_url: only https:// URLs or an absolute local directory are allowed" ;;
esac

os=$(uname -s)
case $os in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) die "unsupported OS: $os (on Windows, download the .zip from the releases page and compare it with checksums.txt)" ;;
esac
arch=$(uname -m)
case $arch in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "unsupported CPU architecture: $arch" ;;
esac

archive="${BIN}_${os}_${arch}.tar.gz"

fetch() { # fetch <file name> <destination>
	case $mode in
	dir)
		[ -f "$base_url/$1" ] || die "not found: $base_url/$1"
		cp "$base_url/$1" "$2" || die "could not copy $base_url/$1"
		;;
	https)
		if command -v curl >/dev/null 2>&1; then
			curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL -o "$2" "$base_url/$1" ||
				die "download failed: $base_url/$1"
		elif command -v wget >/dev/null 2>&1; then
			wget --https-only -q -O "$2" "$base_url/$1" || die "download failed: $base_url/$1"
		else
			die "need curl or wget to download"
		fi
		;;
	esac
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{print $1}'
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | awk '{print $1}'
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$1" | awk '{print $NF}'
	else
		die "no sha256 tool found (sha256sum, shasum or openssl): cannot verify, so not installing"
	fi
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/shipwise-install.XXXXXX") || die "could not create a temporary directory"
staging=""
cleanup() {
	rm -rf "$tmp"
	if [ -n "$staging" ]; then rm -rf "$staging"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

say "Installing shipwise ($version) for $os/$arch"
fetch "$archive" "$tmp/$archive"
fetch checksums.txt "$tmp/checksums.txt"

# Signature of checksums.txt (keyless cosign, signed by this repo's release workflow). Without
# cosign the check cannot run; say so instead of implying it passed.
if command -v cosign >/dev/null 2>&1; then
	fetch checksums.txt.sigstore.json "$tmp/checksums.txt.sigstore.json"
	cosign verify-blob \
		--bundle "$tmp/checksums.txt.sigstore.json" \
		--certificate-identity-regexp "^https://github.com/$REPO/\\.github/workflows/release\\.yml@refs/tags/v.+\$" \
		--certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
		"$tmp/checksums.txt" >/dev/null 2>&1 ||
		die "the signature of checksums.txt does not verify: refusing to install"
	say "Signature of checksums.txt: verified (cosign)"
else
	say "Signature of checksums.txt: not checked (cosign is not installed)."
	say "  The sha256 below only proves the archive matches checksums.txt from the same release."
fi

expected=$(awk -v n="$archive" '$2 == n || $2 == "*" n { print $1 }' "$tmp/checksums.txt")
[ -n "$expected" ] || die "checksums.txt has no entry for $archive: refusing to install"
case $expected in
*[!0-9a-fA-F]*) die "checksums.txt has a malformed entry for $archive: refusing to install" ;;
esac
[ "${#expected}" -eq 64 ] || die "checksums.txt has a malformed entry for $archive: refusing to install"
actual=$(sha256_of "$tmp/$archive")
expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
if [ "$actual" != "$expected" ]; then
	die "sha256 mismatch for $archive (expected $expected, got $actual): refusing to install"
fi
say "sha256 of $archive: verified"

mkdir "$tmp/extract"
tar -xzf "$tmp/$archive" -C "$tmp/extract" "$BIN" || die "could not extract $BIN from $archive"
[ -f "$tmp/extract/$BIN" ] && [ ! -L "$tmp/extract/$BIN" ] || die "$archive does not contain a regular file named $BIN"

mkdir -p "$install_dir" || die "could not create $install_dir"
[ -w "$install_dir" ] || die "cannot write to $install_dir (this script never uses sudo; set SHIPWISE_INSTALL_DIR to a directory you own)"
# Copy next to the target, then rename: an interrupted install never leaves a half-written binary.
staging=$(mktemp -d "$install_dir/.$BIN.new.XXXXXX") || die "could not stage the install"
staged="$staging/$BIN"
cp "$tmp/extract/$BIN" "$staged" || die "could not write to $install_dir"
chmod 755 "$staged"
[ ! -d "$install_dir/$BIN" ] || die "$install_dir/$BIN is a directory"
"$staged" version || die "the downloaded binary does not run"
mv -f "$staged" "$install_dir/$BIN" || die "could not install to $install_dir/$BIN"

say "Installed: $install_dir/$BIN"
case ":${PATH:-}:" in
*":$install_dir:"*) ;;
*) say "Add $install_dir to your PATH to run it as '$BIN'." ;;
esac
