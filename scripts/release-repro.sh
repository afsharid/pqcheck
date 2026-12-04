#!/bin/sh
# Reproducibility check for the release build.
#
#   scripts/release-repro.sh [version [second version]]
#
# Exports the committed HEAD twice, into two different absolute paths,
# and runs scripts/release-build.sh in each with its own empty GOCACHE,
# HOME, GOPATH, TMPDIR and time zone. The six binaries, the two install
# scripts and SHA256SUMS must then be identical byte for byte. The module
# cache is shared: its content is checked against go.sum either way.
#
# A second version different from the first is the negative control:
# the builds then differ and the script exits 1.
#
# Exit codes: 0 identical, 1 different, 2 usage, other: a step failed.

# Bracket ranges such as [a-f] follow the locale; bash 3.2, the /bin/sh
# of macOS, matches uppercase with them under UTF-8. C keeps them ASCII.
LC_ALL=C
export LC_ALL
set -eu

[ $# -le 2 ] || { echo "usage: scripts/release-repro.sh [version [second version]]" >&2; exit 2; }
ver=${1:-v0.0.0}
ver2=${2:-$ver}
root=$(cd "$(dirname "$0")/.." && pwd)
commit=$(git -C "$root" rev-parse HEAD)
modcache=$(cd "$root" && GOENV=off go env GOMODCACHE)
work=$(mktemp -d "${TMPDIR:-/tmp}/pqcheck-repro.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

a=$work/a
b=$work/second/build/with/a/longer/path
build() {
	dir=$1
	v=$2
	tz=$3
	mkdir -p "$dir/src" "$dir/home" "$dir/tmp" "$dir/gocache"
	git -C "$root" archive "$commit" | tar -x -C "$dir/src"
	(cd "$dir/src" && env HOME="$dir/home" GOPATH="$dir/home/go" TMPDIR="$dir/tmp" \
		TZ="$tz" GOCACHE="$dir/gocache" GOMODCACHE="$modcache" LC_ALL=C \
		sh scripts/release-build.sh "$v" "$dir/out" >/dev/null)
}
echo "release-repro: commit $commit"
build "$a" "$ver" UTC
build "$b" "$ver2" Asia/Tokyo

files="pqcheck_darwin_amd64 pqcheck_darwin_arm64 pqcheck_linux_amd64 pqcheck_linux_arm64 pqcheck_windows_amd64.exe pqcheck_windows_arm64.exe install.ps1 install.sh SHA256SUMS"

# The comparison must be able to fail: a copy with one byte changed has
# to compare as different, or this check proves nothing.
cp "$a/out/pqcheck_linux_amd64" "$work/flipped"
byte=$(dd if="$work/flipped" bs=1 skip=4096 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
[ -n "$byte" ] || { echo "release-repro: could not read byte 4096" >&2; exit 3; }
# Write X there, or Y when the byte already is X (0x58).
if [ "$byte" = 58 ]; then flip=Y; else flip=X; fi
printf '%s' "$flip" | dd of="$work/flipped" bs=1 seek=4096 conv=notrunc 2>/dev/null
if cmp -s "$a/out/pqcheck_linux_amd64" "$work/flipped"; then
	echo "release-repro: cmp did not see a changed byte" >&2
	exit 3
fi

[ "$(ls "$a/out" | sort)" = "$(echo "$files" | tr ' ' '\n' | sort)" ] || { echo "release-repro: unexpected files in $a/out" >&2; exit 3; }
[ "$(ls "$b/out" | sort)" = "$(echo "$files" | tr ' ' '\n' | sort)" ] || { echo "release-repro: unexpected files in $b/out" >&2; exit 3; }

echo "first build ($ver, TZ=UTC):"
cat "$a/out/SHA256SUMS"
echo "second build ($ver2, TZ=Asia/Tokyo):"
cat "$b/out/SHA256SUMS"
status=0
for f in $files; do
	if cmp -s "$a/out/$f" "$b/out/$f"; then
		echo "same:      $f"
	else
		echo "DIFFERENT: $f"
		status=1
	fi
done
if [ $status -eq 0 ]; then
	echo "release-repro: identical"
else
	echo "release-repro: the two builds differ"
fi
exit $status
