#!/bin/sh
# End to end with the real OpenSSH client of each image, as a normal user
# in a container without network: audit unprotected -> fix (writes
# nothing) -> fix --apply -> audit protected -> fix --undo -> the user
# config byte for byte as before (cmp), for an existing config, a CRLF
# config, and no config at all (the classical default then comes from a
# file in the container's /etc/ssh/ssh_config.d, which fix must not touch).
# The written KexAlgorithms line must start with the first hybrid of the
# client's built-in default: mlkem768x25519-sha256 on OpenSSH 10, an
# sntrup761x25519-sha512 name on OpenSSH 9. A config the user breaks after
# --apply is found by --undo and left alone.
#
# Usage: scripts/fix-e2e.sh [image...]   (needs docker and go)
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
ssh -V
case "$(ssh -V 2>&1)" in
OpenSSH_1[0-9].*) want_first=mlkem768x25519-sha256 ;;
OpenSSH_9.*) want_first="sntrup761x25519-sha512*" ;;
*) echo "FAIL no expected first hybrid for $(ssh -V 2>&1)"; exit 1 ;;
esac
# The bind mount keeps the host mode (0700 on Linux); see account-home-repro.sh.
install -m 0755 /pq/pqcheck /usr/local/bin/pqcheck
useradd -m u
fail=0
as_u() { su u -s /bin/sh -c "$*"; }
verdict() { # the SSH audit verdict, or the raw output when there is none
	out=$(as_u "${1:-} pqcheck audit" 2>&1 || true)
	v=$(printf "%s\n" "$out" | grep -m1 "SSH key exchange default" | cut -d" " -f1)
	if [ -z "$v" ]; then printf "%s\n" "$out" | head -8 | sed "s/^/    raw: /" >&2; fi
	echo "$v"
}
check() { # check <label> <want> <got>
	if [ "$2" = "$3" ]; then echo "ok   $1: $3"; else echo "FAIL $1: got $3, want $2"; fail=1; fi
}
code() { set +e; as_u "$*" > /tmp/fixout 2>&1; c=$?; set -e; echo $c; }
show_on_fail() { [ "$1" = "$2" ] || sed "s/^/    out: /" /tmp/fixout; }
etc_sum() { find /etc/ssh -type f -exec sha256sum {} + | sort; }

roundtrip() { # roundtrip <label> <printf body or empty for none> [HOME override]
	label=$1 body=$2 envs=${3:-}
	rm -rf /home/u/.ssh
	if [ -n "$body" ]; then
		as_u "mkdir -m 700 /home/u/.ssh && printf \"$body\" > /home/u/.ssh/config && chmod 640 /home/u/.ssh/config"
		cp /home/u/.ssh/config /tmp/orig
	fi
	etc0=$(etc_sum); home0=$(ls -la /home/u)
	check "$label: audit before" "[unprotected]" "$(verdict "$envs")"
	c=$(code "$envs pqcheck fix"); check "$label: fix exit" 0 "$c"; show_on_fail 0 "$c"
	if [ -n "$body" ]; then cmp -s /tmp/orig /home/u/.ssh/config && r=same || r=changed; check "$label: fix writes nothing" same "$r"; fi
	[ "$(ls -la /home/u)" = "$home0" ] && r=same || r=changed; check "$label: home after fix" same "$r"
	c=$(code "$envs pqcheck fix --apply"); check "$label: apply exit" 0 "$c"; show_on_fail 0 "$c"
	line=$(grep -m1 "^+.*KexAlgorithms" /tmp/fixout | tr -d "\r" | sed "s/^+[[:space:]]*KexAlgorithms[[:space:]]*//" || true)
	echo "     written: KexAlgorithms $line"
	first=$(printf "%s\n" "$line" | sed "s/^\^//" | cut -d, -f1)
	case "$first" in $want_first) r=yes ;; *) r="no ($first)" ;; esac
	check "$label: written line starts with $want_first" yes "$r"
	tr -d "\r" < /home/u/.ssh/config | sed "s/^[[:space:]]*//" | grep -qxF "KexAlgorithms $line" && r=yes || r=no
	check "$label: that line is in the file" yes "$r"
	check "$label: audit after apply" "[protected]" "$(verdict "$envs")"
	if [ -n "$body" ]; then
		check "$label: mode kept" 640 "$(stat -c %a /home/u/.ssh/config)"
		check "$label: backup mode" 640 "$(stat -c %a /home/u/.ssh/pqcheck-backup/*.bak)"
	else
		check "$label: new .ssh mode" 700 "$(stat -c %a /home/u/.ssh)"
		check "$label: new config mode" 600 "$(stat -c %a /home/u/.ssh/config)"
	fi
	[ ! -e /tmp/other/.ssh ] && r=absent || r=present; check "$label: nothing under \$HOME=/tmp/other" absent "$r"
	c=$(code "$envs pqcheck fix --undo"); check "$label: undo exit" 0 "$c"; show_on_fail 0 "$c"
	if [ -n "$body" ]; then
		cmp /tmp/orig /home/u/.ssh/config && r=identical || r=differs; check "$label: cmp after undo" identical "$r"
		[ ! -e /home/u/.ssh/pqcheck-backup ] && r=absent || r=present; check "$label: backup dir after undo" absent "$r"
	else
		[ ! -e /home/u/.ssh ] && r=absent || r=present; check "$label: .ssh after undo" absent "$r"
	fi
	[ "$(etc_sum)" = "$etc0" ] && r=same || r=changed; check "$label: /etc/ssh untouched" same "$r"
	c=$(code "$envs pqcheck fix --undo"); check "$label: second undo has no backup" 1 "$c"
}
mkdir -p /tmp/other; chmod 777 /tmp/other
named="Host pqcheck-named.example\n    KexAlgorithms ecdh-sha2-nistp256\n"
roundtrip "existing config" "${named}Host *\n    KexAlgorithms curve25519-sha256\n"
roundtrip "CRLF config" "Host *\r\n    KexAlgorithms curve25519-sha256\r\n"
roundtrip "HOME elsewhere" "KexAlgorithms curve25519-sha256\n" "HOME=/tmp/other"

# After --apply the user adds a line ssh refuses: ssh no longer reads the
# config, yet --undo finds it, sees it changed since --apply, leaves it
# alone (exit 1) and names the backup.
label="broken after apply"
rm -rf /home/u/.ssh
as_u "mkdir -m 700 /home/u/.ssh && printf \"KexAlgorithms curve25519-sha256\n\" > /home/u/.ssh/config"
c=$(code "pqcheck fix --apply"); check "$label: apply exit" 0 "$c"; show_on_fail 0 "$c"
as_u "printf \"KexAlgorithms no-such-kex-pqcheck\n\" >> /home/u/.ssh/config"
cp /home/u/.ssh/config /tmp/broken
set +e; as_u "ssh -G x" >/dev/null 2>&1; c=$?; set -e
check "$label: ssh refuses the config" 255 "$c"
c=$(code "pqcheck fix --undo"); check "$label: undo exit" 1 "$c"; show_on_fail 1 "$c"
grep -q "changed after pqcheck wrote it" /tmp/fixout && r=yes || r=no; check "$label: says changed after pqcheck wrote it" yes "$r"
grep -q "/home/u/.ssh/pqcheck-backup/config\..*\.bak" /tmp/fixout && r=yes || r=no; check "$label: names the backup" yes "$r"
cmp -s /tmp/broken /home/u/.ssh/config && r=untouched || r=changed; check "$label: file left alone" untouched "$r"
sed "s/^/    out: /" /tmp/fixout

mkdir -p /etc/ssh/ssh_config.d
printf "KexAlgorithms curve25519-sha256\n" > /etc/ssh/ssh_config.d/50-pqcheck-test.conf
roundtrip "no user config" ""
exit $fail
' || status=1
done
exit $status
