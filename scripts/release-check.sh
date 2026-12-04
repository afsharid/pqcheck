#!/bin/sh
# Checks a release directory before it is signed or published.
#
#   scripts/release-check.sh <dist directory> <checkout> [<sha256 of SHA256SUMS>]
#
# SHA256SUMS must hold no CR and exactly the names scripts/release-files.sh
# prints, in that order and each once, each after a 64-digit lowercase hex
# SHA-256 that matches the file, one line each, every line ending in a
# newline (the last one too), no empty line and no NUL byte. install.sh
# and install.ps1 must equal the checkout's copies byte for byte. With a
# third argument, the SHA-256 of SHA256SUMS itself must equal it; the
# argument, when given, must be 64 lowercase hex digits, or the script
# refuses it (exit 2) before it looks at anything else: an empty value is
# no reason to skip the comparison.
#
# On success the only line on stdout is "sums=<SHA-256 of SHA256SUMS>",
# ready for $GITHUB_OUTPUT; everything else goes to stderr. Exit codes:
# 0 checked, 1 refused, 2 usage.

# Bracket ranges such as [a-f] follow the locale; bash 3.2, the /bin/sh
# of macOS, matches uppercase with them under UTF-8. C keeps them ASCII.
LC_ALL=C
export LC_ALL
set -eu

die() {
	echo "release-check: $*" >&2
	exit 1
}

if [ $# -ne 2 ] && [ $# -ne 3 ]; then
	echo "usage: scripts/release-check.sh <dist directory> <checkout> [<sha256 of SHA256SUMS>]" >&2
	exit 2
fi
dist=$1
co=$2
if [ $# -eq 3 ]; then
	want=$3
	case $want in
	*[!0-9a-f]* | "") want=bad ;;
	esac
	if [ ${#want} -ne 64 ]; then
		echo "release-check: the third argument must be the SHA-256 of SHA256SUMS, 64 lowercase hex digits; it is not" >&2
		exit 2
	fi
fi
here=$(cd "$(dirname "$0")" && pwd)
sums=$dist/SHA256SUMS

[ -f "$sums" ] || die "no $sums"
# The last byte as hex: $(tail -c 1) alone would drop a NUL as well as a
# newline, and a tail that fails prints nothing; neither reads as 0a.
last=$(tail -c 1 "$sums" | od -An -tx1 | tr -d ' \t\n')
[ "$last" = 0a ] ||
	die "SHA256SUMS is empty or its last byte is not a newline (0a): it is ${last:-missing}"
# A NUL: the byte count with NULs removed differs. grep's handling of
# binary input differs between implementations, so it is not used here.
size=$(wc -c <"$sums" | tr -d ' \t')
nonul=$(tr -d '\000' <"$sums" | wc -c | tr -d ' \t')
[ -n "$size" ] && [ "$size" = "$nonul" ] ||
	die "SHA256SUMS holds a NUL byte ($size bytes, ${nonul:-?} without NULs)"
if grep -q "$(printf '\r')" "$sums"; then
	die "SHA256SUMS holds a CR"
fi
if grep -Evq '^[0-9a-f]{64}  [^ /]+$' "$sums"; then
	die "SHA256SUMS has a line that is not <64 lowercase hex digits><two spaces><name>"
fi
[ "$(cut -c67- "$sums")" = "$(sh "$here/release-files.sh")" ] ||
	die "SHA256SUMS does not list exactly the files of scripts/release-files.sh, in order, each once"
while IFS= read -r line || [ -n "$line" ]; do
	name=${line#*  }
	h=$(sh "$here/release-sum.sh" "$dist/$name") || die "cannot hash $name"
	[ "$h" = "${line%%  *}" ] || die "$name does not match its SHA256SUMS line"
done <"$sums"
for name in install.sh install.ps1; do
	cmp -s "$co/$name" "$dist/$name" || die "$name differs from the checkout's $co/$name"
done
got=$(sh "$here/release-sum.sh" "$sums") || die "cannot hash SHA256SUMS"
if [ $# -eq 3 ] && [ "$got" != "$want" ]; then
	die "SHA256SUMS has SHA-256 $got, the build published $want"
fi
echo "release-check: $dist checked" >&2
echo "sums=$got"
