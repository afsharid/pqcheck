#!/bin/sh
# Signs and checks SHA256SUMS with an SSH signature (ssh-keygen -Y,
# Ed25519, namespace pqcheck-release, signer identity pqcheck-release).
#
#   scripts/release-sign.sh dry-run <dir>
#       Makes a throwaway key, signs <dir>/SHA256SUMS with it and writes
#       <dir>/SHA256SUMS.sig and <dir>/allowed_signers.dry-run. The key is
#       deleted on exit. For runs that publish nothing.
#   scripts/release-sign.sh sign <private key file> <dir>
#       Signs <dir>/SHA256SUMS with an Ed25519 key; writes SHA256SUMS.sig.
#   scripts/release-sign.sh verify <allowed_signers file> <dir>
#       Checks <dir>/SHA256SUMS.sig against <dir>/SHA256SUMS.
#
# No key material is printed.

# Bracket ranges such as [a-f] follow the locale; bash 3.2, the /bin/sh
# of macOS, matches uppercase with them under UTF-8. C keeps them ASCII.
LC_ALL=C
export LC_ALL
set -eu

ns=pqcheck-release
id=pqcheck-release

die() {
	echo "release-sign: $*" >&2
	exit 2
}

need() {
	[ -s "$1/SHA256SUMS" ] || die "no $1/SHA256SUMS"
}

sign() {
	key=$1
	dir=$2
	need "$dir"
	# -P '' gives the empty passphrase: a key with a passphrase then fails
	# at once. Without it ssh-keygen asks on /dev/tty even with stdin
	# closed (docs/FACTS.md, "Release signature").
	case $(ssh-keygen -y -P '' -f "$key" </dev/null 2>/dev/null | cut -d' ' -f1) in
	ssh-ed25519) ;;
	*) die "the signing key is not a readable Ed25519 private key without a passphrase" ;;
	esac
	rm -f "$dir/SHA256SUMS.sig"
	ssh-keygen -q -Y sign -P '' -f "$key" -n "$ns" "$dir/SHA256SUMS" </dev/null >/dev/null 2>&1 ||
		die "ssh-keygen -Y sign failed"
	[ -s "$dir/SHA256SUMS.sig" ] || die "no SHA256SUMS.sig written"
	echo "release-sign: signed $dir/SHA256SUMS"
}

verify() {
	allowed=$1
	dir=$2
	need "$dir"
	[ -s "$allowed" ] || die "no allowed signers file: $allowed"
	grep -q " ssh-ed25519 " "$allowed" || die "$allowed has no ssh-ed25519 key"
	ssh-keygen -Y verify -f "$allowed" -I "$id" -n "$ns" \
		-s "$dir/SHA256SUMS.sig" <"$dir/SHA256SUMS"
}

[ $# -ge 1 ] || die "usage: scripts/release-sign.sh dry-run <dir> | sign <key> <dir> | verify <allowed_signers> <dir>"
case $1 in
dry-run)
	[ $# -eq 2 ] || die "usage: scripts/release-sign.sh dry-run <dir>"
	need "$2"
	tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqcheck-sign.XXXXXX")
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM
	echo "DRY RUN: throwaway key, not a release key"
	ssh-keygen -q -t ed25519 -N '' -C "pqcheck-release dry run" -f "$tmp/key" >/dev/null
	sign "$tmp/key" "$2"
	printf '%s namespaces="%s" %s\n' "$id" "$ns" "$(cut -d' ' -f1,2 "$tmp/key.pub")" >"$2/allowed_signers.dry-run"
	verify "$2/allowed_signers.dry-run" "$2"
	;;
sign)
	[ $# -eq 3 ] || die "usage: scripts/release-sign.sh sign <private key file> <dir>"
	sign "$2" "$3"
	;;
verify)
	[ $# -eq 3 ] || die "usage: scripts/release-sign.sh verify <allowed_signers file> <dir>"
	verify "$2" "$3"
	;;
*) die "unknown mode: $1" ;;
esac
