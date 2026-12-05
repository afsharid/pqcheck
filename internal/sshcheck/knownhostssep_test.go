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

// A CRLF file is read, because Win32-OpenSSH writes its known_hosts
// entries CRLF-terminated and reads them back (the real-ssh comparison,
// CI run 47455607102). A line in any other bad form inside such a file
// is still named and refused before connecting.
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
	for name, tc := range map[string]struct {
		kh   string
		want string
	}{
		"indented comment in a CRLF file": {crlf("# comment", "", "  # Indented Comment", "[localhost]:"+port+" "+key), "line 3"},
		"upper case in a CRLF file":       {crlf("# comment", "", "[*]:"+port+",![LocalHost]:"+port+" "+key), "line 3"},
		"a CR inside the line":            {crlf("# comment", "", "[*]:"+port+",!a\rb,![LocalHost]:"+port+" "+key), "line 3"},
	} {
		c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{tc.kh}}
		before := s.accepted.Load()
		r := caseRun(t, s, c)
		wantNoConnection(t, name, s, before, r)
		if want := fmt.Sprintf("%q %s", tc.kh, tc.want); !strings.Contains(r.f.Evidence, want) {
			t.Errorf("%s: evidence %q does not name %s", name, r.f.Evidence, want)
		}
	}
}
