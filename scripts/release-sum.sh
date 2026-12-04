#!/bin/sh
# Prints the SHA-256 of one file as 64 lowercase hex digits, or exits 2
# when the digest tool fails or prints anything else.
#
#   scripts/release-sum.sh <file>

# Bracket ranges such as [a-f] follow the locale; bash 3.2, the /bin/sh
# of macOS, matches uppercase with them under UTF-8. C keeps them ASCII.
LC_ALL=C
export LC_ALL
set -eu

die() {
	echo "release-sum: $*" >&2
	exit 2
}

[ $# -eq 1 ] || die "usage: scripts/release-sum.sh <file>"
[ -f "$1" ] || die "no file $1"
if command -v sha256sum >/dev/null 2>&1; then
	out=$(sha256sum <"$1") || die "sha256sum failed for $1"
else
	out=$(shasum -a 256 <"$1") || die "shasum failed for $1"
fi
h=${out%% *}
case $h in
*[!0-9a-f]* | "") die "no SHA-256 for $1" ;;
esac
[ ${#h} -eq 64 ] || die "no SHA-256 for $1"
echo "$h"
