#!/bin/sh
# Exits 0 when the argument is a release tag such as v1.2.3 or
# v1.2.3-rc.1, 1 when it is not. The release workflow and
# release-packaging.sh both ask this script, so they accept the same tags.
#
#   scripts/release-tag.sh <tag>

# Bracket ranges such as [A-Z] follow the locale; C keeps them ASCII.
LC_ALL=C
export LC_ALL
set -eu
[ $# -eq 1 ] || { echo "usage: scripts/release-tag.sh <tag>" >&2; exit 2; }
# grep matches line by line; a second line must not hide behind a first.
nl='
'
case $1 in
*"$nl"*) exit 1 ;;
esac
# After the hyphen: identifiers of letters and digits, separated by
# single dots (rc1, rc.1); an empty one (rc..1, rc., .rc) is refused.
printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'
