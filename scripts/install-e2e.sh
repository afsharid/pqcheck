#!/bin/sh
# End-to-end check of install.sh in Docker containers that have no
# network: a static server on 127.0.0.1 inside each container serves a
# release, install.sh runs with its defaults (~/.local/bin), and the
# installed pqcheck runs "version" and "audit". A tampered copy of the
# release must install nothing.
#
#   scripts/install-e2e.sh [release dir]
#
# Without a release dir it builds one with scripts/release-build.sh.
# The release dir is only read (SHA256SUMS, install.sh and the one Linux
# binary); other files in it are ignored and nothing is written there.
# The images are a Debian one (dash, coreutils, curl) and an Alpine one
# (BusyBox sh and sha256sum, curl), both run as an unprivileged user and
# with the Docker host's own architecture.
#
# Exit status: 0 when every image passes, 1 when one fails, 2 on a
# usage or setup error.

# Bracket ranges such as [a-f] follow the locale; bash 3.2, the /bin/sh
# of macOS, matches uppercase with them under UTF-8. C keeps them ASCII.
LC_ALL=C
export LC_ALL
set -eu

images="buildpack-deps:bookworm-scm curlimages/curl:8.23.0"

die() {
	echo "install-e2e: $*" >&2
	exit 2
}

[ $# -le 1 ] || die "usage: scripts/install-e2e.sh [release dir]"
given=
if [ $# -eq 1 ]; then
	given=$(CDPATH= cd -- "$1" && pwd) || die "no release dir $1"
fi
cd "$(dirname "$0")/.."
command -v docker >/dev/null 2>&1 || die "docker not found"
arch=$(docker version -f '{{.Server.Arch}}') || die "docker is not running"
case $arch in
amd64 | arm64) ;;
*) die "no pqcheck build for Docker architecture $arch" ;;
esac
name=pqcheck_linux_$arch

work=$(mktemp -d "${TMPDIR:-/tmp}/pqcheck-e2e.XXXXXX")
trap 'rm -rf "$work"' EXIT
if [ -n "$given" ]; then
	rel=$given
else
	rel=$work/release
	sh scripts/release-build.sh v0.0.0 "$rel" >/dev/null
fi
[ -s "$rel/SHA256SUMS" ] && [ -s "$rel/$name" ] || die "$rel lacks SHA256SUMS or $name"
# The release's install.sh is the one SHA256SUMS lists; the run below uses
# the checkout's, so the two must be the same bytes.
cmp install.sh "$rel/install.sh" || die "$rel/install.sh differs from the checkout's"

mkdir -p "$work/srv/latest/download" "$work/bad/latest/download"
cp "$rel/SHA256SUMS" "$rel/$name" "$work/srv/latest/download/"
cp "$rel/SHA256SUMS" "$work/bad/latest/download/"
{
	printf 'tampered'
	cat "$rel/$name"
} >"$work/bad/latest/download/$name"
cp install.sh "$work/install.sh"
CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$work/serve" ./internal/release/testdata/serve.go
chmod -R a+rX "$work"

cat >"$work/run.sh" <<'EOF'
set -eu
/e2e/serve /e2e/srv 18080 >/tmp/serve.log 2>&1 &
/e2e/serve /e2e/bad 18081 >/tmp/bad.log 2>&1 &
i=0
until curl -sf -o /dev/null http://127.0.0.1:18080/latest/download/SHA256SUMS &&
	curl -sf -o /dev/null http://127.0.0.1:18081/latest/download/SHA256SUMS; do
	i=$((i + 1))
	[ $i -lt 100 ] || { echo "the local server did not start"; exit 1; }
	sleep 0.1
done

echo "== install from 127.0.0.1"
PQCHECK_BASE_URL=http://127.0.0.1:18080 sh /e2e/install.sh
bin=$HOME/.local/bin/pqcheck
want=$(awk -v n="$NAME" '$2 == n { print $1 }' /e2e/srv/latest/download/SHA256SUMS)
got=$(sha256sum <"$bin" | cut -c1-64)
[ "$got" = "$want" ] || { echo "installed SHA-256 $got, SHA256SUMS says $want"; exit 1; }
echo "installed binary matches SHA256SUMS: $got"

echo "== pqcheck version"
"$bin" version | tee /tmp/version
grep -q '^pqcheck v' /tmp/version || { echo "unexpected version output"; exit 1; }

echo "== pqcheck audit (id and status only)"
set +e
"$bin" audit --json >/tmp/audit.json 2>/tmp/audit.err
code=$?
set -e
echo "audit exit $code"
case $code in
0 | 1 | 4) ;;
*) echo "audit failed"; exit 1 ;;
esac
grep -oE '"(id|status)": ?"[^"]*"' /tmp/audit.json |
	awk -F'"' '$2 == "id" { id = $4 } $2 == "status" { print "  " id " " $4 }' >/tmp/audit.txt
cat /tmp/audit.txt
for p in ssh. browser. openssl. files.age files.gnupg vpn. messaging. disk.; do
	grep -q "^  $p" /tmp/audit.txt || { echo "no finding with prefix $p"; exit 1; }
done

echo "== tampered release must install nothing"
if PQCHECK_BASE_URL=http://127.0.0.1:18081 PQCHECK_INSTALL_DIR=/tmp/bad sh /e2e/install.sh; then
	echo "the tampered binary was installed"
	exit 1
fi
[ ! -e /tmp/bad/pqcheck ] || { echo "/tmp/bad/pqcheck exists"; exit 1; }
echo "tampered release refused, nothing installed"
EOF

fail=0
for img in $images; do
	echo "=== $img ($arch)"
	docker pull -q --platform "linux/$arch" "$img" >/dev/null || die "cannot pull $img"
	if docker run --rm --network none --platform "linux/$arch" --user 1000:1000 \
		--entrypoint sh -e HOME=/tmp/home -e NAME="$name" \
		-v "$work:/e2e:ro" "$img" /e2e/run.sh; then
		echo "=== $img: pass"
	else
		echo "=== $img: FAIL"
		fail=1
	fi
done
exit $fail
