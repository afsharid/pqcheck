#!/bin/sh
# Builds the six release binaries from this checkout, copies its
# install.sh and install.ps1, and writes SHA256SUMS for all eight files.
#
#   scripts/release-build.sh <version> <output directory>
#
# The Go release comes from the toolchain line in go.mod and is forced
# with GOTOOLCHAIN. Inputs the environment could change are pinned or
# cleared, so that the same commit gives the same bytes on any host.
# The output directory must not exist or must be empty.

# Bracket ranges such as [a-f] follow the locale; bash 3.2, the /bin/sh
# of macOS, matches uppercase with them under UTF-8. C keeps them ASCII.
LC_ALL=C
export LC_ALL
set -eu

die() {
	echo "release-build: $*" >&2
	exit 2
}

[ $# -eq 2 ] || die "usage: scripts/release-build.sh <version> <output directory>"
ver=$1
out=$2
case $ver in
v[0-9]*) ;;
*) die "version must start with v and a digit: $ver" ;;
esac
case $ver in
*[!0-9A-Za-z.+-]*) die "version may hold only letters, digits, '.', '+' and '-': $ver" ;;
esac
if [ -e "$out" ] && [ -n "$(ls -A "$out")" ]; then
	die "output directory is not empty: $out"
fi
mkdir -p "$out"
out=$(cd "$out" && pwd)

cd "$(dirname "$0")/.."
tc=$(awk '$1 == "toolchain" { print $2 }' go.mod | tr -d '\r')
case $tc in
go1.[0-9]*) ;;
*) die "go.mod has no toolchain line" ;;
esac

# Pinned: no go env file, no workspace, no cgo, the exact toolchain, the
# default instruction set levels and FIPS mode, and no extra flags.
unset GOFLAGS GOEXPERIMENT GODEBUG GOARM GO386 GOMIPS GOMIPS64 GOPPC64 GORISCV64 GOWASM GOOS GOARCH
export GOENV=off GOWORK=off GO111MODULE=on CGO_ENABLED=0 GOTOOLCHAIN="$tc"
export GOAMD64=v1 GOARM64=v8.0 GOFIPS140=off GOFLAGS=-mod=readonly
# Modules come from Go's default proxy and are checked against Go's
# default checksum database, with no exceptions: the values go itself
# uses when none is set (docs/FACTS.md, "Release build and toolchain").
export GOPROXY=https://proxy.golang.org,direct GOSUMDB=sum.golang.org
export GONOSUMDB= GOINSECURE= GOPRIVATE= GONOPROXY=

got=$(go env GOVERSION)
[ "$got" = "$tc" ] || die "go runs $got, want $tc"

sum() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum <"$1"
	else
		shasum -a 256 <"$1"
	fi | cut -c1-64
}

: >"$out/SHA256SUMS.tmp"
# The names and their order come from scripts/release-files.sh: the six
# binaries, pqcheck_<os>_<arch>[.exe], then the two install scripts.
for name in $(sh scripts/release-files.sh); do
	case $name in
	pqcheck_*)
		t=${name#pqcheck_}
		t=${t%.exe}
		os=${t%_*}
		arch=${t#*_}
		GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
			-ldflags "-s -w -buildid= -X main.version=$ver" \
			-o "$out/$name" ./cmd/pqcheck
		h=$(sum "$out/$name")
		case $h in
		*[!0-9a-f]* | "") die "no SHA-256 for $name" ;;
		esac
		[ ${#h} -eq 64 ] || die "no SHA-256 for $name"
		;;
	*)
		# The install scripts are signed with the binaries. A CR would
		# make a Windows checkout's copy differ from the Linux one
		# (.gitattributes).
		if grep -q "$(printf '\r')" "$name"; then
			die "$name has a CR; the checkout must keep LF line ends"
		fi
		cp "$name" "$out/$name"
		h=$(sum "$out/$name")
		;;
	esac
	printf '%s  %s\n' "$h" "$name" >>"$out/SHA256SUMS.tmp"
done
mv "$out/SHA256SUMS.tmp" "$out/SHA256SUMS"
echo "release-build: $ver with $tc into $out"
cat "$out/SHA256SUMS"
