#!/bin/sh
# Prints the extra flags of `gh release create` for one release tag:
# --prerelease when the tag has a hyphen (v1.2.3-rc1), nothing otherwise.
#
#   scripts/release-flags.sh <tag>
#
# The release workflow passes the output unquoted, so it must stay one
# word or empty.
set -eu

if [ $# -ne 1 ] || [ -z "$1" ]; then
	echo "usage: release-flags.sh <tag>" >&2
	exit 2
fi

case $1 in
*-*) echo --prerelease ;;
esac
