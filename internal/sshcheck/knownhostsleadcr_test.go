package sshcheck

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/knownhosts"
)

// E1b of round Z. OpenSSH (hostfile.c) skips only spaces and tabs at the
// start of a known_hosts line, and x/crypto's knownhosts trims only spaces
// and tabs, so a line that starts with a CR and goes on with "#" or "|1|"
// is a host line to both, not a comment or a hashed name. An upper-case
// negation in it must make the result unknown before connecting.
func TestVerifyKnownHostsLeadingCRIsHostLine(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	for _, tc := range []struct{ name, start string }{
		{"CR then #", "\r#"},
		{"space, CR then #", " \r#"},
		{"CR then |1|", "\r|1|x"},
	} {
		kh := knownHostsFile(t, "# comment", tc.start+",![LocalHost]:"+port+",[*]:"+port+" "+key)
		c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
		before := s.accepted.Load()
		r := caseRun(t, s, c)
		wantNoConnection(t, tc.name, s, before, r)
		if want := fmt.Sprintf("%q line 2", kh); !strings.Contains(r.f.Detail, want) {
			t.Errorf("%s: detail %q does not name %s", tc.name, r.f.Detail, want)
		}
	}
}

// The same leading CR without an upper-case letter, which ssh and
// x/crypto both read, is refused too: pqcheck reads no line with a
// control byte (docs/FACTS.md "known_hosts line format").
func TestVerifyKnownHostsLeadingCRLowerCase(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	kh := knownHostsFile(t, "# comment", "\r#,[*]:"+port+" "+key)
	c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
	before := s.accepted.Load()
	r := caseRun(t, s, c)
	wantNoConnection(t, "leading CR, lower case", s, before, r)
	if want := fmt.Sprintf("%q line 2 holds the control byte 0x0d", kh); !strings.Contains(r.f.Evidence, want) {
		t.Errorf("leading CR, lower case: evidence %q does not say %s", r.f.Evidence, want)
	}
}
