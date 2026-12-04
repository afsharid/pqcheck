package sshcheck

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/afsharid/pqcheck/internal/finding"
)

// N1. OpenSSH reads a known_hosts line as a C string, so a NUL byte ends
// the line for it, and x/crypto's knownhosts reads past the NUL. With
// `[*]:P,x<NUL>y <key>` ssh sees `[*]:P,x` with no key and refuses the
// host key; pqcheck must not say protected. Any NUL in any known_hosts
// file pqcheck reads makes the result unknown before connecting, and the
// evidence says why and names the file and line as the message quotes
// it (%q, which doubles a backslash on Windows).
func TestVerifyKnownHostsNULIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	clean := "[*]:" + port + " " + key
	for _, tc := range []struct {
		name   string
		user   []string // lines of the user file
		global []string // lines of a second file, nil for none
		file   int      // the file with the NUL: 0 user, 1 global
		line   int
	}{
		{"in the host field", []string{"# comment", "[*]:" + port + ",x\x00y " + key}, nil, 0, 2},
		{"in the comment after the key", []string{"# comment", clean + " note\x00x"}, nil, 0, 2},
		{"at the start of a line", []string{"# comment", clean, "\x00" + clean}, nil, 0, 3},
		{"in a second file", []string{clean}, []string{"# comment", "[*]:" + port + ",x\x00y " + key}, 1, 2},
	} {
		files := []string{knownHostsFile(t, tc.user...)}
		c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: files[:1]}
		if tc.global != nil {
			files = append(files, knownHostsFile(t, tc.global...))
			c.GlobalKnownHosts = files[1:]
		}
		before := s.accepted.Load()
		r := caseRun(t, s, c)
		wantNoConnection(t, tc.name, s, before, r)
		want := fmt.Sprintf("%q line %d holds a NUL byte", files[tc.file], tc.line)
		if !strings.Contains(r.f.Evidence, want) {
			t.Errorf("%s: evidence %q does not say %s", tc.name, r.f.Evidence, want)
		}
	}
}

// Guard: the same file without the NUL is read as before.
func TestVerifyKnownHostsNoNULStillProtected(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	kh := knownHostsFile(t, "# comment", "[*]:"+port+" "+key)
	c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
	if r := caseRun(t, s, c); r.f.Status != finding.Protected || r.dials != 1 {
		t.Errorf("no NUL: status %s, dials %d, evidence %q, detail %q; want protected and one connection",
			r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
	}
}

// The NUL cases round N1 did not test: a NUL at byte 0 of line 1 and a
// NUL in a "#" comment line, which ssh skips. Both are unknown before
// connecting, and neither is Absent: the file is there.
func TestVerifyKnownHostsNULFirstByteAndComment(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	clean := "[*]:" + port + " " + key
	for _, tc := range []struct {
		name  string
		lines []string
		line  int
	}{
		{"at byte 0 of line 1", []string{"\x00" + clean}, 1},
		{"in a comment line", []string{"# com\x00ment", clean}, 1},
		{"in a comment line after a good line", []string{clean, "#\x00"}, 2},
	} {
		kh := knownHostsFile(t, tc.lines...)
		c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
		before := s.accepted.Load()
		r := caseRun(t, s, c)
		wantNoConnection(t, tc.name, s, before, r)
		if want := fmt.Sprintf("%q line %d holds a NUL byte", kh, tc.line); !strings.Contains(r.f.Evidence, want) {
			t.Errorf("%s: evidence %q does not say %s", tc.name, r.f.Evidence, want)
		}
		if r.f.Absent {
			t.Errorf("%s: absent is set; the file is there", tc.name)
		}
	}
}
