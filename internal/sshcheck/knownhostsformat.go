package sshcheck

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// pqcheck uses a known_hosts file only when every line has a form that
// OpenSSH (hostfile.c, match.c) and x/crypto's knownhosts read the same
// way, or one where x/crypto finds a subset of the keys OpenSSH finds for
// the host. Any other line makes the whole file, and so the result,
// unknown. Sources: docs/FACTS.md "known_hosts line format".

// khMaxLine is the longest line pqcheck reads, in bytes.
const khMaxLine = 4096

// khMaxPattern is the longest host pattern pqcheck reads, in bytes. OpenSSH
// matches nothing for a list with a pattern of 1023 bytes or more
// (match.c match_pattern_list, sub[1024]).
const khMaxPattern = 255

// khMaxStars is the most "*" one host pattern may hold, and two stars may
// never stand next to each other. x/crypto's wildcardMatch is a
// backtracking glob (knownhosts.go L78-L107); the bound keeps a bounded
// file and name's match short (docs/FACTS.md "known_hosts line format").
const khMaxStars = 2

// khMaxFile is the largest known_hosts file pqcheck reads, in bytes, and
// the largest total over all the files a config names. With the pattern
// and name bounds it keeps one match well under a second on a slow
// machine, and under the race detector well under the verifier's 10s
// limit (docs/FACTS.md "known_hosts line format").
const khMaxFile = 8 << 10

// khMarkers are the markers pqcheck reads (hostfile.c check_markers,
// knownhosts.go parseLine).
var khMarkers = []string{"@cert-authority", "@revoked"}

// khKeyTypes are the key types pqcheck reads in a known_hosts line. The
// rule: no key type pqcheck cannot offer in a handshake stays on the
// list (x/crypto common.go supportedHostKeyAlgos, insecureHostKeyAlgos,
// verify.go offerable). OpenSSH (sshkey.c) and x/crypto (keys.go
// parsePubKey) must also parse the type the same way: the sk- types fail
// both rules (a sk key's application string is read to a NUL by OpenSSH,
// past it by x/crypto), and so do ssh-dss, ML-DSA and certificate types
// (docs/FACTS.md "known_hosts line format").
var khKeyTypes = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSA,
}

// khBadLine returns the 1-based number of the first line of data that
// breaks the accepted format, and why, as a clause after "line N"; or 0.
// Lines end at LF or CRLF, and the last one may lack it.
func khBadLine(data []byte) (int, string) {
	lines := bytes.Split(data, []byte("\n"))
	last := len(lines) - 1
	endsInLF := false
	if len(lines[last]) == 0 {
		lines = lines[:last]
		endsInLF = true
	}
	for i, l := range lines {
		// A CR that ends a line closed by LF is part of a CRLF end, which
		// Win32-OpenSSH writes into known_hosts itself. OpenSSH keeps it
		// inside the last word, where sshkey_read's b64_pton and the
		// comment both ignore it; x/crypto's ScanLines drops it. The two
		// read the same line, so it is accepted. A CR at the end of the
		// file with no LF after it is not a line end, and a CR anywhere
		// else is a control byte below.
		if i < len(lines)-1 || endsInLF {
			l = bytes.TrimSuffix(l, []byte("\r"))
		}
		if why := khLine(string(l)); why != "" {
			return i + 1, why
		}
	}
	return 0, ""
}

// khLine says why one line breaks the format, or returns "".
func khLine(l string) string {
	if strings.IndexByte(l, 0) >= 0 {
		// OpenSSH ends the line at a NUL; x/crypto reads past it.
		return "holds a NUL byte"
	}
	for i := 0; i < len(l); i++ {
		if b := l[i]; b < 0x20 || b == 0x7f {
			return fmt.Sprintf("holds the control byte %#02x", b)
		}
	}
	if len(l) > khMaxLine {
		return fmt.Sprintf("is longer than %d bytes", khMaxLine)
	}
	if !utf8.ValidString(l) {
		return "is not valid UTF-8"
	}
	if l == "" || l[0] == '#' {
		return ""
	}
	if l[0] == ' ' {
		return "starts with a space"
	}
	rest := l
	if l[0] == '@' {
		marker, r, _ := strings.Cut(l, " ")
		if !slices.Contains(khMarkers, marker) {
			return "has a marker pqcheck does not read"
		}
		rest = r
	}
	// Host field, key type and key, each after one space. What follows
	// the key after a space is a comment both readers ignore (sshkey.c
	// sshkey_read, knownhosts.go parseLine).
	hosts, rest, _ := strings.Cut(rest, " ")
	typ, rest, _ := strings.Cut(rest, " ")
	blob, _, _ := strings.Cut(rest, " ")
	if hosts == "" || typ == "" || blob == "" {
		return "is not a host field, a key type and a key, each after a single space"
	}
	if why := khHosts(hosts); why != "" {
		return why
	}
	if !slices.Contains(khKeyTypes, typ) {
		return fmt.Sprintf("has the key type %q, which pqcheck does not read", typ)
	}
	raw, ok := khBase64(blob)
	if !ok {
		return "has a key that is not canonical base64"
	}
	key, err := ssh.ParsePublicKey(raw)
	if err != nil || key.Type() != typ {
		return "has a key that does not parse as its key type"
	}
	if !bytes.Equal(key.Marshal(), raw) {
		// x/crypto accepts encodings it does not write back (an mpint
		// with leading zero bytes); only the canonical bytes are read.
		return "has a key that does not re-encode to the bytes it was read from"
	}
	return ""
}

// khBase64 decodes s as standard base64 and reports whether s is the
// canonical encoding of what it decodes to: Go's decoder skips CR and LF
// and accepts non-zero unused bits, OpenSSH's does not compare them the
// same way (hostfile.c extract_salt, match_maybe_hashed).
func khBase64(s string) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(raw) != s {
		return nil, false
	}
	return raw, true
}

// khHosts says why a host field breaks the format, or returns "".
func khHosts(h string) string {
	if h[0] == '|' {
		// Exactly what ssh-keygen -H writes: |1|salt|hash, 20 bytes each
		// (hostfile.c host_hash, extract_salt).
		p := strings.Split(h, "|")
		if len(p) == 4 && p[0] == "" && p[1] == "1" {
			salt, ok1 := khBase64(p[2])
			hash, ok2 := khBase64(p[3])
			if ok1 && ok2 && len(salt) == 20 && len(hash) == 20 {
				return ""
			}
		}
		return "has a hashed host name that is not in the form ssh-keygen -H writes"
	}
	if strings.ContainsFunc(h, func(r rune) bool { return r >= 'A' && r <= 'Z' }) {
		return "has an upper-case letter in its host field"
	}
	for _, p := range strings.Split(h, ",") {
		switch {
		case p == "":
			return "has an empty host pattern"
		case p[0] == '!':
			return "has a negated host pattern"
		case len(p) > khMaxPattern:
			return fmt.Sprintf("has a host pattern longer than %d bytes", khMaxPattern)
		case khStars(p) != "":
			return khStars(p)
		case p[0] == '[':
			if why := khBracketed(p); why != "" {
				return why
			}
		case strings.Contains(p, ":"):
			if !khIPv6(p) {
				return "has a host pattern with a port but no brackets"
			}
		case !khBare(p):
			return "has a host pattern with a character pqcheck does not read"
		}
	}
	return ""
}

// khStars says why the "*" wildcards in p break the bound, or returns "".
func khStars(p string) string {
	if strings.Contains(p, "**") {
		return `has a host pattern with "*" next to "*"`
	}
	if n := strings.Count(p, "*"); n > khMaxStars {
		return fmt.Sprintf("has a host pattern with %d \"*\", more than %d", n, khMaxStars)
	}
	return ""
}

// khBracketed checks a "[host]:port" pattern.
func khBracketed(p string) string {
	host, port, ok := strings.Cut(p[1:], "]:")
	if !ok || host == "" || !(khBare(host) || khIPv6(host)) {
		return "has a bracketed host pattern pqcheck does not read"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "has a bracketed host pattern whose port is not a number from 1 to 65535"
	}
	if n == 22 {
		// OpenSSH looks a port-22 host up without brackets, so it never
		// matches "[host]:22"; x/crypto's knownhosts does.
		return "has a host pattern for port 22 in brackets"
	}
	return ""
}

// khBare reports whether p is a lower-case name or IPv4 pattern: letters,
// digits, ".", "-", "_" and the wildcards "*" and "?".
func khBare(p string) bool {
	for i := 0; i < len(p); i++ {
		b := p[i]
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '-' || b == '_' || b == '*' || b == '?') {
			return false
		}
	}
	return p != ""
}

// khLookupName says why a name known_hosts is searched for — the host
// name or HostKeyAlias, lowercased as OpenSSH lowercases them — is not
// in the form both readers accept, or returns "". Accepted: 1 to
// khMaxName bytes; every byte in [a-z0-9._-] and no "." at the end; or a
// bare lower-case IPv6 address in canonical form, which is what
// netip.ParseAddr writes back ("::1" yes; "[::1]", "fe80::1%lo0" and
// "0:0:0:0:0:0:0:1" no). OpenSSH looks the name up literally, so a name
// outside the form never matches what a file the library reads could
// mean (docs/FACTS.md "the name known_hosts is searched for").
func khLookupName(h string) string {
	if h == "" {
		return "is empty"
	}
	if len(h) > khMaxName {
		return fmt.Sprintf("is %d bytes; a DNS name is at most %d (RFC 1035)", len(h), khMaxName)
	}
	if strings.IndexByte(h, ':') >= 0 {
		if a, err := netip.ParseAddr(h); err == nil && a.Is6() && a.Zone() == "" && a.String() == h {
			return ""
		}
		return "is not a bare IPv6 address in canonical form"
	}
	for i := 0; i < len(h); i++ {
		b := h[i]
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '-' || b == '_') {
			return fmt.Sprintf("holds the byte %#02x; a name holds letters, digits, '.', '-' and '_'", b)
		}
	}
	if strings.HasSuffix(h, ".") {
		return `ends in "."`
	}
	return ""
}

// khIPv6 reports whether p is a lower-case IPv6 address without a zone or
// wildcard.
func khIPv6(p string) bool {
	for i := 0; i < len(p); i++ {
		b := p[i]
		if !(b >= 'a' && b <= 'f' || b >= '0' && b <= '9' || b == ':' || b == '.') {
			return false
		}
	}
	a, err := netip.ParseAddr(p)
	return err == nil && a.Is6()
}
