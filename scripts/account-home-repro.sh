#!/bin/sh
# Runs audit against the real OpenSSH client of each image below, with
# $HOME set to the account's home, to another directory, and unset, as root
# and as a normal user. The account's ~/.ssh/config has a Host pattern that
# matches the probe names and gives them a hybrid that OpenSSH 9.2 and 10.0
# both list, so the honest answer is unknown; a wrong
# capable here is the bug found on bd1f658 (then reported as protected,
# before the capable status existed). No network inside the
# container.
#
# Images: golang:1.27 (OpenSSH 10.0, release line "debug1: OpenSSH_...")
# and buildpack-deps:bookworm-scm (OpenSSH 9.2, plain "OpenSSH_..."). Each
# must have ssh and print one of the two forms, or the script fails.
#
# Usage: scripts/account-home-repro.sh [image...]   (needs docker and go)
set -eu
cd "$(dirname "$0")/.."
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH="$(go env GOARCH)" go build -o "$bin/pqcheck" ./cmd/pqcheck

[ $# -gt 0 ] || set -- golang:1.27 buildpack-deps:bookworm-scm
status=0
for image in "$@"; do
echo "== $image"
docker run --rm --network none -v "$bin:/pq:ro" "$image" sh -eu -c '
command -v ssh >/dev/null || { echo "FAIL no ssh in this image"; exit 1; }
# The bind mount keeps the host directory mode (mktemp -d makes it 0700 for
# the runner uid), so the normal user could not run /pq/pqcheck on Linux.
# root copies it to a path every user can run.
install -m 0755 /pq/pqcheck /usr/local/bin/pqcheck
ssh -V
first=$(ssh -v -o CanonicalizeHostname=no -G pqcheck.invalid 2>&1 >/dev/null | head -1)
case "$first" in
"debug1: OpenSSH_"*) echo "release line form: debug1" ;;
"OpenSSH_"*) echo "release line form: plain" ;;
*) echo "FAIL unexpected first -v line: $first"; exit 1 ;;
esac
useradd -m u
probe="Host p*\n    KexAlgorithms sntrup761x25519-sha512@openssh.com\nHost *\n    KexAlgorithms curve25519-sha256\n"
plain="Host *\n    KexAlgorithms curve25519-sha256\n"
put() { # put <home> <owner> <body>; empty body removes the file
	mkdir -p "$1/.ssh"; rm -f "$1/.ssh/config"
	if [ -n "$3" ]; then printf "$3" > "$1/.ssh/config"; fi
	chown -R "$2" "$1/.ssh"; chmod 700 "$1/.ssh"
}
mkdir -p /tmp/other; chmod 777 /tmp/other
fail=0
run() { # run <who> <want> <label> <env...>
	who=$1 want=$2 label=$3; shift 3
	if [ "$who" = root ]; then
		raw=$(env "$@" /usr/local/bin/pqcheck audit 2>&1 || true)
	else
		raw=$(su u -s /bin/sh -c "env $* /usr/local/bin/pqcheck audit" 2>&1 || true)
	fi
	got=$(printf "%s\n" "$raw" | grep -m1 "SSH key exchange default" || true)
	case "$got" in "[$want]"*) r=ok ;; *) r=FAIL; fail=1 ;; esac
	echo "$r $who $label: $got"
	if [ $r = FAIL ]; then printf "%s\n" "$raw" | head -8 | sed "s/^/    raw: /"; fi
}
for who in root u; do
	if [ $who = root ]; then home=/root; else home=/home/u; fi
	put "$home" $who "$probe"
	run $who unknown "A HOME=account" HOME=$home
	run $who unknown "B HOME=/tmp/other" HOME=/tmp/other
	run $who unknown "C HOME unset" -u HOME
	put "$home" $who "$plain"
	run $who unprotected "D classical, HOME=/tmp/other" HOME=/tmp/other
	run $who unprotected "D classical, HOME unset" -u HOME
	put "$home" $who ""
	run $who capable "E no user config" HOME=$home
	run $who capable "E no user config, HOME unset" -u HOME
	put "$home" $who ""
done
exit $fail
' || status=1
done
exit $status
