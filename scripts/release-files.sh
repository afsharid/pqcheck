#!/bin/sh
# Prints the eight release files, one per line, in the order SHA256SUMS
# lists them: the six binaries, then the two install scripts. This is the
# one list; scripts/release-build.sh builds from it and
# scripts/release-check.sh checks SHA256SUMS against it.
set -eu
for f in \
	pqcheck_darwin_amd64 \
	pqcheck_darwin_arm64 \
	pqcheck_linux_amd64 \
	pqcheck_linux_arm64 \
	pqcheck_windows_amd64.exe \
	pqcheck_windows_arm64.exe \
	install.ps1 \
	install.sh; do
	echo "$f"
done
