#!/bin/sh
# Fills the package templates in packaging/ for one version. The dry run
# and the tag release both use it.
#
#   scripts/release-packaging.sh <version> <SHA256SUMS> <download url> \
#       <source url> <source sha256> <output dir>
#
#   version        the tag, such as v0.1.0
#   SHA256SUMS     the release's SHA256SUMS file (gives the Windows hashes)
#   download url   where the release binaries are, such as
#                  https://github.com/afsharid/pqcheck/releases/download/v0.1.0
#   source url     the source tarball the Homebrew formula builds from
#   source sha256  that tarball's SHA-256
#   output dir     must be absent or empty
#
# It writes <output dir>/homebrew/pqcheck.rb and the three winget manifest
# files in <output dir>/winget/. URLs must be https; http is accepted only
# for 127.0.0.1 and localhost, and file:// only for the source tarball,
# so that a dry run can stay on one machine.

# Bracket ranges such as [a-f] follow the locale; bash 3.2, the /bin/sh
# of macOS, matches uppercase with them under UTF-8. C keeps them ASCII.
LC_ALL=C
export LC_ALL
set -eu

die() {
	echo "release-packaging: $*" >&2
	exit 2
}

[ $# -eq 6 ] || die "usage: scripts/release-packaging.sh <version> <SHA256SUMS> <download url> <source url> <source sha256> <output dir>"
tag=$1
sums=$2
dl=${3%/}
src=$4
srcsum=$5
out=$6
root=$(cd "$(dirname "$0")/.." && pwd)

case $tag in
v[0-9]*.[0-9]*.[0-9]*) ;;
*) die "version must look like v1.2.3: $tag" ;;
esac
case ${tag#v} in
*[!0-9A-Za-z.-]* | .* | *. | *..*) die "version holds a character a package version cannot: $tag" ;;
esac
ver=${tag#v}

# url <what> <value> <file allowed>
url() {
	case $2 in
	*[!0-9A-Za-z._~:/%+-]*) die "$1 holds a character this script does not accept: $2" ;;
	https://?*) ;;
	http://*)
		# Host and port as install.sh splits them: the port is digits only,
		# so http://localhost:8.evil.example/ is not local.
		hostport=${2#http://}
		hostport=${hostport%%/*}
		case $hostport in
		127.0.0.1 | localhost) ;;
		127.0.0.1:* | localhost:*)
			case ${hostport#*:} in
			"" | *[!0-9]*) die "$1 has an unusable port: $2" ;;
			esac
			;;
		*) die "$1 must be https (http only for 127.0.0.1 and localhost): $2" ;;
		esac
		;;
	file:///?*) [ "$3" = yes ] || die "$1 must be https: $2" ;;
	*) die "$1 must be https (http only for 127.0.0.1 and localhost): $2" ;;
	esac
}
url "download url" "$dl" no
url "source url" "$src" yes

hex64() {
	case $2 in
	*[!0-9a-f]*) die "$1 is not a lowercase SHA-256: $2" ;;
	esac
	[ ${#2} -eq 64 ] || die "$1 is not a lowercase SHA-256: $2"
}
hex64 "source sha256" "$srcsum"

[ -f "$sums" ] || die "no SHA256SUMS file: $sums"
line() {
	awk -v n="$1" '$2 == n && NF == 2 { print $1; c++ } END { if (c != 1) exit 1 }' "$sums" ||
		die "$sums has no single line for $1"
}
amd64=$(line pqcheck_windows_amd64.exe)
arm64=$(line pqcheck_windows_arm64.exe)
hex64 pqcheck_windows_amd64.exe "$amd64"
hex64 pqcheck_windows_arm64.exe "$arm64"
up() { printf '%s' "$1" | tr a-f A-F; }

if [ -e "$out" ]; then
	[ -d "$out" ] && [ -z "$(ls -A "$out")" ] || die "output dir exists and is not empty: $out"
fi
mkdir -p "$out/homebrew" "$out/winget"

fill() {
	sed -e "s|@VERSION@|$ver|g" \
		-e "s|@DOWNLOAD_URL@|$dl|g" \
		-e "s|@SOURCE_URL@|$src|g" \
		-e "s|@SOURCE_SHA256@|$srcsum|g" \
		-e "s|@SHA256_WINDOWS_AMD64@|$(up "$amd64")|g" \
		-e "s|@SHA256_WINDOWS_ARM64@|$(up "$arm64")|g" \
		"$1" >"$2"
	if grep -n '@[A-Z0-9_]*@' "$2" >&2; then
		die "$2 still has a template field"
	fi
	echo "wrote $2"
}

fill "$root/packaging/homebrew/pqcheck.rb.in" "$out/homebrew/pqcheck.rb"
for f in afsharid.pqcheck.yaml afsharid.pqcheck.installer.yaml afsharid.pqcheck.locale.en-US.yaml; do
	fill "$root/packaging/winget/$f.in" "$out/winget/$f"
done
