#!/bin/sh
# Installs pqcheck from its GitHub release on Linux and macOS.
#
# Environment:
#   PQCHECK_VERSION      a release tag such as v0.1.0 (default: latest)
#   PQCHECK_INSTALL_DIR  where pqcheck goes (default: ~/.local/bin)
#   PQCHECK_BASE_URL     the releases root (default:
#                        https://github.com/afsharid/pqcheck/releases);
#                        https, or http only for 127.0.0.1 and localhost
#
# It prints each URL it requests before it fetches it (redirects curl
# follows are not printed) and installs nothing unless the binary's
# SHA-256 matches its line in SHA256SUMS. It uses no sudo
# and changes no shell startup file and no PATH. It does not check the
# release signature (see README, "Install").
#
# Everything runs inside main, so a download cut short runs nothing.

main() {
	# Bracket ranges such as [a-f] follow the locale; bash 3.2, the /bin/sh
	# of macOS, matches uppercase with them under UTF-8. C keeps them ASCII.
	LC_ALL=C
	export LC_ALL
	set -eu
	version=${PQCHECK_VERSION:-latest}
	base=${PQCHECK_BASE_URL:-https://github.com/afsharid/pqcheck/releases}
	base=${base%/}
	tmp=
	part=

	cleanup() {
		[ -z "$tmp" ] || rm -rf "$tmp"
		[ -z "$part" ] || rm -f "$part"
	}
	trap cleanup EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM

	case $version in
	latest) ;;
	v[0-9]*)
		case $version in
		*[!0-9A-Za-z.+-]*) fail "PQCHECK_VERSION holds a character a tag cannot: $version" ;;
		esac
		;;
	*) fail "PQCHECK_VERSION must be latest or a tag such as v0.1.0: $version" ;;
	esac

	# https anywhere; plain http only to this machine, for testing.
	scheme=https
	case $base in
	https://*) rest=${base#https://} ;;
	http://*)
		scheme=http
		rest=${base#http://}
		;;
	*) fail "PQCHECK_BASE_URL must start with https://: $base" ;;
	esac
	hostport=${rest%%/*}
	case $hostport in
	"" | *@* | *[!0-9A-Za-z.:-]*) fail "PQCHECK_BASE_URL has an unusable host: $base" ;;
	esac
	if [ "$scheme" = http ]; then
		case $hostport in
		127.0.0.1 | localhost) ;;
		127.0.0.1:* | localhost:*)
			port=${hostport#*:}
			case $port in
			"" | *[!0-9]*) fail "PQCHECK_BASE_URL has an unusable port: $base" ;;
			esac
			;;
		*) fail "http is allowed only for 127.0.0.1 and localhost; use https: $base" ;;
		esac
	fi

	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) fail "this script is for Linux and macOS; on Windows use install.ps1" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) fail "no pqcheck build for this processor: $(uname -m)" ;;
	esac
	# An x86_64 shell under Rosetta on Apple silicon still gets arm64.
	if [ "$os" = darwin ] && [ "$arch" = amd64 ] &&
		[ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
		arch=arm64
	fi
	name=pqcheck_${os}_${arch}

	if [ -n "${PQCHECK_INSTALL_DIR:-}" ]; then
		dir=$PQCHECK_INSTALL_DIR
	elif [ -n "${HOME:-}" ]; then
		dir=$HOME/.local/bin
	else
		fail "HOME is not set; set PQCHECK_INSTALL_DIR"
	fi
	target=$dir/pqcheck
	if [ -d "$target" ]; then
		fail "$target is a directory"
	fi

	command -v curl >/dev/null 2>&1 || fail "curl is needed and was not found; nothing installed"
	if command -v sha256sum >/dev/null 2>&1; then
		sumtool=sha256sum
	elif command -v shasum >/dev/null 2>&1; then
		sumtool=shasum
	else
		fail "neither sha256sum nor shasum was found, so the download cannot be checked; nothing installed"
	fi

	if [ "$version" = latest ]; then
		url=$base/latest/download
	else
		url=$base/download/$version
	fi
	tmp=$(mktemp -d 2>/dev/null || mktemp -d -t pqcheck)
	fetch "$url/SHA256SUMS" "$tmp/SHA256SUMS"
	fetch "$url/$name" "$tmp/$name"

	want=$(awk -v n="$name" '$2 == n && NF == 2 { print $1; c++ } END { if (c != 1) exit 1 }' "$tmp/SHA256SUMS") ||
		fail "SHA256SUMS has no single line for $name; nothing installed"
	case $want in
	*[!0-9a-f]*) fail "SHA256SUMS line for $name is not a SHA-256; nothing installed" ;;
	esac
	[ ${#want} -eq 64 ] || fail "SHA256SUMS line for $name is not a SHA-256; nothing installed"
	if [ "$sumtool" = sha256sum ]; then
		got=$(sha256sum <"$tmp/$name" | cut -c1-64)
	else
		got=$(shasum -a 256 <"$tmp/$name" | cut -c1-64)
	fi
	if [ "$got" != "$want" ]; then
		fail "SHA-256 of $name is $got, SHA256SUMS says $want; nothing installed"
	fi
	echo "SHA-256 matches SHA256SUMS: $got  $name"

	mkdir -p "$dir"
	part=$(mktemp "$dir/.pqcheck.part.XXXXXX") || fail "could not create a file in $dir; nothing installed"
	cp "$tmp/$name" "$part"
	chmod 0755 "$part"
	mv -f "$part" "$target"
	part=
	echo "installed $target"

	case ":${PATH:-}:" in
	*":$dir:"*) ;;
	*)
		echo "$dir is not on your PATH. To add it, put this line in your shell startup file:"
		echo "  export PATH=\"$dir:\$PATH\""
		;;
	esac
	echo "next: pqcheck version, then pqcheck audit"
}

fail() {
	echo "pqcheck install: $*" >&2
	exit 1
}

fetch() {
	echo "fetching $1"
	if [ "$scheme" = http ]; then
		# A local test server: follow no redirect, so none can leave it.
		curl --proto '=http' -sSfL --max-redirs 0 -o "$2" "$1" || fail "could not fetch $1; nothing installed"
	else
		curl --proto '=https' --tlsv1.2 -sSfL -o "$2" "$1" || fail "could not fetch $1; nothing installed"
	fi
}

main "$@"
