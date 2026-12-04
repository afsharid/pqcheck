package sshcheck

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/afsharid/pqcheck/internal/finding"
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

// Guards: CRLF line ends, blank and comment lines with a CR, and an
// all-lowercase host field read as before; an upper-case host field in a
// CRLF file is still unknown.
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
	client := func(kh string) Client {
		return Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
	}
	ok := crlf("# A Comment", "", "  # Indented Comment", "[localhost]:"+port+" "+key)
	if r := caseRun(t, s, client(ok)); r.f.Status != finding.Protected || r.dials != 1 {
		t.Errorf("lowercase CRLF file: status %s, dials %d, evidence %q, detail %q; want protected",
			r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
	}
	bad := crlf("# comment", "", "[*]:"+port+",![LocalHost]:"+port+" "+key)
	before := s.accepted.Load()
	r := caseRun(t, s, client(bad))
	wantNoConnection(t, "upper case in a CRLF file", s, before, r)
	if want := fmt.Sprintf("%q line 3", bad); !strings.Contains(r.f.Detail, want) {
		t.Errorf("upper case in a CRLF file: detail %q does not name %s", r.f.Detail, want)
	}
}
