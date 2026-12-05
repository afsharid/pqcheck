#!/bin/sh
# Exits 0 when <commit> is <ref> or an ancestor of it, and 1 otherwise:
# when the commit is not on <ref>, or either is missing from this clone.
#
#   scripts/release-ancestor.sh <commit> <ref>
#
# The release workflow runs it before signing, as
# `release-ancestor.sh "$GITHUB_SHA" origin/main`, so a tag on a commit
# that is not on main gets no signature. A tag name works as <commit>.
set -eu

if [ $# -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
	echo "usage: release-ancestor.sh <commit> <ref>" >&2
	exit 2
fi

if ! commit=$(git rev-parse --verify --quiet "$1^{commit}"); then
	echo "release-ancestor: $1 is not a commit in this clone" >&2
	exit 1
fi
if ! ref=$(git rev-parse --verify --quiet "$2^{commit}"); then
	echo "release-ancestor: no ref $2 in this clone (a checkout with fetch-depth 0 fetches origin/*)" >&2
	exit 1
fi
if git merge-base --is-ancestor "$commit" "$ref"; then
	echo "release-ancestor: $1 ($commit) is on $2 ($ref)"
else
	echo "release-ancestor: $1 ($commit) is not on $2 ($ref); refusing" >&2
	exit 1
fi
