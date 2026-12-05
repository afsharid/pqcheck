package sshcheck

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/afsharid/pqcheck/internal/finding"
)

// Y3 of round Y. OpenSSH lowercases the host name (ssh.c, sshconnect.c
// ssh_login) and HostKeyAlias (ssh.c), and matches known_hosts patterns
// lowercased (match.c match_hostname); x/crypto's knownhosts compares
// case-sensitively. With 9.2p1 and 10.0p2 a "*,!T" line gives no key for
// t, and HostKeyAlias MyAlias finds a "myalias" line and is refused by a
// "*,!myalias" one (docs/FACTS.md "Upper case in known_hosts").

// caseRun verifies c, with every dial going to the test server.
func caseRun(t *testing.T, s *testServer, c Client) run {
	t.Helper()
	var log bytes.Buffer
	var r run
	v := Verifier{Log: &log, Timeout: 5 * time.Second,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			r.dials++
			return (&net.Dialer{}).DialContext(ctx, network, s.addr)
		}}
	r.f = v.VerifyClient(context.Background(), "test-host", c)
	r.log = log.String()
	if n := s.auths.Load(); n != 0 {
		t.Errorf("server saw %d authentication requests, want 0", n)
	}
	return r
}

// (a) An unhashed host field with an ASCII upper-case letter is unknown
// before connecting, and the message names the file and the line as it
// prints it (%q, which doubles a backslash). Outside Windows a file name
// with a backslash shows that quoting on every system.
func TestVerifyKnownHostsUpperCaseIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	names := []string{"known_hosts"}
	if runtime.GOOS != "windows" {
		names = append(names, `known\hosts`)
	}
	for _, tc := range []struct{ name, line string }{
		{"negated name", "[*]:" + port + ",![LocalHost]:" + port + " " + key},
		{"after a marker", "@revoked [Localhost]:" + port + " " + key},
	} {
		for _, name := range names {
			kh := filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(kh, []byte("# A Comment\n\n[*]:"+port+" "+key+"\n"+tc.line+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid}, UserKnownHosts: []string{kh}}
			before := s.accepted.Load()
			r := caseRun(t, s, c)
			wantNoConnection(t, tc.name, s, before, r)
			if want := fmt.Sprintf("%q line 4", kh); !strings.Contains(r.f.Detail, want) {
				t.Errorf("%s: detail %q does not name %s", tc.name, r.f.Detail, want)
			}
		}
	}
}

// (b) The host name and HostKeyAlias are looked up lowercased.
func TestVerifyKnownHostsLowercasedLookup(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	for _, tc := range []struct{ name, hostname, alias, line string }{
		{"host name", "Example.Test", "", "[*]:" + port + ",![example.test]:" + port + " " + key},
		{"alias", "localhost", "MyAlias", "*,!myalias " + key},
	} {
		c := Client{Hostname: tc.hostname, HostKeyAlias: tc.alias, Port: port, Kex: []string{hybrid},
			UserKnownHosts: []string{knownHostsFile(t, tc.line)}}
		if r := caseRun(t, s, c); r.f.Status == finding.Protected {
			t.Errorf("%s: protected though ssh finds no key; evidence %q", tc.name, r.f.Evidence)
		}
	}
}

// (c) OpenSSH looks the name up literally, but the library gets it back
// from the host:port form with net.SplitHostPort, which strips one
// bracket pair: "[myalias]" reads as "myalias". A name that does not
// come back unchanged is unknown before connecting.
func TestVerifyKnownHostsBracketNameIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	for _, tc := range []struct{ name, hostname, alias, line string }{
		{"alias [myalias]", "localhost", "[myalias]", "myalias " + key},
		{"alias [localhost]", "localhost", "[localhost]", "localhost " + key},
		{"host name [myalias]", "[myalias]", "", "myalias " + key},
	} {
		c := Client{Hostname: tc.hostname, HostKeyAlias: tc.alias, Port: port, Kex: []string{hybrid},
			UserKnownHosts: []string{knownHostsFile(t, tc.line)}}
		before := s.accepted.Load()
		r := caseRun(t, s, c)
		wantNoConnection(t, tc.name, s, before, r)
	}
}

// (d) The looked-up name must also be in the one form OpenSSH and the
// library read alike, lowercased: a plain name or IPv4 address of
// [a-z0-9._-] not ending in ".", or a bare IPv6 address in canonical
// form; and the port a decimal 1-65535 without a leading zero. Anything
// else is unknown before connecting — ssh would look such a name up
// literally and find nothing a file the library reads could match.
func TestVerifyKnownHostsNameFormIsUnknown(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	for _, tc := range []struct{ name, line string }{
		{"[myalias]", "myalias " + key},
		{"[::1]", "::1 " + key},
		{"0:0:0:0:0:0:0:1", "::1 " + key},
		{"myalias.", "myalias " + key},
		{"my alias", "myalias " + key},
		{"*", "myalias " + key},
		{"*.example.com", "*.example.com " + key},
		{"my%alias", "myalias " + key},
		{"fe80::1%lo0", "::1 " + key},
		{"h\x1bc\u202eh", "myalias " + key},
		{"\u0130", "myalias " + key},
	} {
		for _, use := range []string{"host name", "alias"} {
			c := Client{Hostname: "localhost", Port: port, Kex: []string{hybrid},
				UserKnownHosts: []string{knownHostsFile(t, tc.line)}}
			if use == "host name" {
				c.Hostname = tc.name
			} else {
				c.HostKeyAlias = tc.name
			}
			before := s.accepted.Load()
			r := caseRun(t, s, c)
			wantNoConnection(t, use+" "+tc.name, s, before, r)
		}
	}
	for _, p := range []string{"0", "022", "65536", "ssh"} {
		c := Client{Hostname: "localhost", Port: p, Kex: []string{hybrid},
			UserKnownHosts: []string{knownHostsFile(t, "localhost "+key)}}
		before := s.accepted.Load()
		r := caseRun(t, s, c)
		wantNoConnection(t, "port "+p, s, before, r)
	}
	for _, tc := range []struct{ name, hostname, alias, line string }{
		{"alias MYALIAS", "localhost", "MYALIAS", "myalias " + key},
		{"host name LOCALHOST", "LOCALHOST", "", "[localhost]:" + port + " " + key},
		{"alias ::1", "localhost", "::1", "::1 " + key},
		{"host name ::1", "::1", "", "[::1]:" + port + " " + key},
		{"host name 127.0.0.1", "127.0.0.1", "", "[127.0.0.1]:" + port + " " + key},
		{"alias h_1.example-2.com", "localhost", "h_1.example-2.com", "h_1.example-2.com " + key},
	} {
		c := Client{Hostname: tc.hostname, HostKeyAlias: tc.alias, Port: port, Kex: []string{hybrid},
			UserKnownHosts: []string{knownHostsFile(t, "# Comment", tc.line)}}
		if r := caseRun(t, s, c); r.f.Status != finding.Protected || r.dials != 1 {
			t.Errorf("%s: status %s, dials %d, evidence %q, detail %q; want protected",
				tc.name, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
		}
	}
	for _, p := range []string{"22", "2222", "65535"} {
		line := "localhost " + key
		if p != "22" {
			line = "[localhost]:" + p + " " + key
		}
		c := Client{Hostname: "localhost", Port: p, Kex: []string{hybrid},
			UserKnownHosts: []string{knownHostsFile(t, line)}}
		if r := caseRun(t, s, c); r.f.Status != finding.Protected || r.dials != 1 {
			t.Errorf("port %s: status %s, dials %d, evidence %q, detail %q; want protected",
				p, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
		}
	}
}

// Guards: an all-lowercase file, a hashed line (its base64 holds upper
// case) and an upper-case host name against lowercase lines stay
// protected.
func TestVerifyKnownHostsCaseGuards(t *testing.T) {
	s := startServer(t, hybrid)
	_, port, _ := net.SplitHostPort(s.addr)
	key := strings.TrimPrefix(knownhosts.Line([]string{"x"}, s.hostKey), "x ")
	hashed := knownhosts.HashHostname(knownhosts.Normalize("localhost:" + port))
	for _, tc := range []struct{ name, hostname, alias, line string }{
		{"lowercase", "localhost", "", "[localhost]:" + port + " " + key},
		{"hashed", "localhost", "", hashed + " " + key},
		{"hashed, upper-case host name", "LocalHost", "", hashed + " " + key},
		{"upper-case host name", "LocalHost", "", "[localhost]:" + port + " " + key},
		{"upper-case alias", "localhost", "MyAlias", "myalias " + key},
	} {
		c := Client{Hostname: tc.hostname, HostKeyAlias: tc.alias, Port: port, Kex: []string{hybrid},
			UserKnownHosts: []string{knownHostsFile(t, "# Comment", tc.line)}}
		if r := caseRun(t, s, c); r.f.Status != finding.Protected || r.dials != 1 {
			t.Errorf("%s: status %s, dials %d, evidence %q, detail %q; want protected",
				tc.name, r.f.Status, r.dials, r.f.Evidence, r.f.Detail)
		}
	}
}
