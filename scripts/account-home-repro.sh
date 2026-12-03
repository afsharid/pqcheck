#!/bin/sh
# Runs audit against the real OpenSSH client of the golang:1.27 image, with
# $HOME set to the account's home, to another directory, and unset, as root
# and as a normal user. The account's ~/.ssh/config has a Host pattern that
# matches the probe names, so the honest answer is unknown; a wrong
# protected here is the bug found on bd1f658. No network inside the
# container.
#
# Usage: scripts/account-home-repro.sh   (needs docker and go)
set -eu
cd "$(dirname "$0")/.."
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH="$(go env GOARCH)" go build -o "$bin/pqcheck" ./cmd/pqcheck

docker run --rm --network none -v "$bin:/pq:ro" golang:1.27 sh -eu -c '
ssh -V
useradd -m u
probe="Host p*\n    KexAlgorithms mlkem768x25519-sha256\nHost *\n    KexAlgorithms curve25519-sha256\n"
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
		got=$(env "$@" /pq/pqcheck audit 2>&1 | grep -m1 "SSH key exchange default" || true)
	else
		got=$(su u -s /bin/sh -c "env $* /pq/pqcheck audit" 2>&1 | grep -m1 "SSH key exchange default" || true)
	fi
	case "$got" in "[$want]"*) r=ok ;; *) r=FAIL; fail=1 ;; esac
	echo "$r $who $label: $got"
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
	run $who protected "E no user config" HOME=$home
	run $who protected "E no user config, HOME unset" -u HOME
	put "$home" $who ""
done
exit $fail
'
