package sshcheck

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/knownhosts"
)

// E1 of round Z. OpenSSH (hostfile.c) and x/crypto's knownhosts split a
// known_hosts line on ASCII space and tab only, so a no-break space, a
// vertical tab, a form feed or a CR inside the host field does not end it.
// An upper-case negation after such a byte must still make the result
// unknown before connecting.
func TestVerifyKnownHostsUpperCaseAfterOtherSpace(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	for _, tc := range []struct{ name, sep string }{
		{"no-break space", " "},
		{"vertical tab", "\x0b"},
		{"form feed", "\x0c"},
		{"CR inside the line", "\r"},
	} {
		kh := knownHostsFile(t, "# comment", "[*]:"+port+",!a"+tc.sep+"b,![LocalHost]:"+port+" "+key)
		c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
		before := s.accepted.Load()
		r := caseRun(t, s, c)
		wantNoConnection(t, tc.name, s, before, r)
		if want := fmt.Sprintf("%q line 2", kh); !strings.Contains(r.f.Detail, want) {
			t.Errorf("%s: detail %q does not name %s", tc.name, r.f.Detail, want)
		}
	}
}

// A CRLF file is refused before connecting, at its first line, whether
// its host fields are lower case or not: pqcheck reads no line with a
// control byte (docs/FACTS.md "known_hosts line format").
func TestVerifyKnownHostsCRLFCase(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	crlf := func(lines ...string) string {
		p := filepath.Join(t.TempDir(), "known_hosts")
		if err := os.WriteFile(p, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, kh := range map[string]string{
		"lowercase CRLF file":       crlf("# A Comment", "", "  # Indented Comment", "[localhost]:"+port+" "+key),
		"upper case in a CRLF file": crlf("# comment", "", "[*]:"+port+",![LocalHost]:"+port+" "+key),
	} {
		c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
		before := s.accepted.Load()
		r := caseRun(t, s, c)
		wantNoConnection(t, name, s, before, r)
		if want := fmt.Sprintf("%q line 1 holds the control byte 0x0d", kh); !strings.Contains(r.f.Evidence, want) {
			t.Errorf("%s: evidence %q does not say %s", name, r.f.Evidence, want)
		}
	}
}
