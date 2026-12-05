package sshcheck

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/afsharid/pqcheck/internal/finding"
)

// `ssh -G` values are taken as printed: nothing is trimmed, so a
// whitespace-only value stays white space and fails the name and port
// checks below. Only a single CR at the end of a line is dropped, and
// the first line for a key wins.
func TestParseGKeepsWhitespaceValues(t *testing.T) {
	c := ParseG("hostname    \nport    \n")
	if c.Hostname != "   " {
		t.Errorf("hostname %q, want %q", c.Hostname, "   ")
	}
	if c.Port != "   " {
		t.Errorf("port %q, want %q", c.Port, "   ")
	}
	c = ParseG("hostname  x\nport 22\r\nhostname y\n")
	if c.Hostname != " x" {
		t.Errorf("hostname %q, want %q", c.Hostname, " x")
	}
	if c.Port != "22" {
		t.Errorf("port %q, want %q", c.Port, "22")
	}
	if !slices.Contains(c.DuplicateKeys, "hostname") {
		t.Errorf("DuplicateKeys %v, want hostname", c.DuplicateKeys)
	}
}

// A HostName pqcheck would not dial itself — empty, over the 253-byte DNS
// limit, holding white space, a control, invisible or bidirectional
// character, a non-ASCII byte or a bracket, or an address or DNS name in a
// form dial and resolution could read another way than ssh does — is
// unknown before pqcheck connects. The non-canonical IPv4 forms
// (inet_aton reads 0177.0.0.1, 127.1, 2130706433 and 0x7f000001 as
// 127.0.0.1 while Go's dialer refuses them and asks DNS) and a last label
// of digits or 0x… cover every reading that could reach another server
// (RFC 3986 §3.2.2).
func TestVerifyClientRefusedHostNamesConnectNowhere(t *testing.T) {
	for _, h := range []string{
		"", "   ", "127.0.0.1 ", " 127.0.0.1", "127.0.0.1\t", "127.0.0.1\u00a0",
		"[127.0.0.1]", "[::1]", "h\x1bc\u202eh", strings.Repeat("a", 254),
		"0177.0.0.1", "127.1", "2130706433", "0x7f000001", "127.0.0.1.",
		"foo:2222", "*.example.com", "/tmp/sock", "user@host", "a..b",
		".example.com", "-bad.example.com", "bad-.example.com",
		strings.Repeat("a", 64) + ".com", "fe80::1%lo/0",
	} {
		s := startServer(t, hybrid)
		r := verifyWith(t, s, Client{Hostname: h, Port: "22", Kex: []string{hybrid}}, nil)
		wantNoConnection(t, h, s, 0, r)
		if r.f.Evidence == "" || r.f.Detail == "" {
			t.Errorf("hostname %q: no reason given", h)
		}
	}
}

// A HostName in the accepted form — a canonical dotted IPv4 address, a
// bare IPv6 address (a zone of [A-Za-z0-9._-] stays) or an ASCII DNS name
// of 1–63-byte labels whose last label is not all digits or 0x… — is
// dialed as `ssh -G` printed it: case and a single trailing "." stay.
func TestVerifyClientAcceptedHostNamesDial(t *testing.T) {
	for _, h := range []string{
		"127.0.0.1", "::1", "localhost", "example.com",
		"Example.COM", "example.com.", "fe80::1%lo0",
		"web1", "db_1.internal", "my-host.local",
	} {
		dials := 0
		var log bytes.Buffer
		v := Verifier{Log: &log, Timeout: 5 * time.Second, Dial: func(context.Context, string, string) (net.Conn, error) {
			dials++
			return nil, errors.New("no network in this test")
		}}
		f := v.VerifyClient(context.Background(), "alias", Client{Hostname: h, Port: "9", Kex: []string{hybrid}})
		if dials != 1 || f.Status != finding.Unknown {
			t.Errorf("hostname %q: dials %d, status %s; want 1 dial, unknown", h, dials, f.Status)
		}
	}
}

// A Port that is empty, not all digits, out of range or padded is
// unknown before pqcheck connects. The evidence names the port and its
// problem; no leftover host-key note hangs on it.
func TestVerifyClientRefusedPortsConnectNowhere(t *testing.T) {
	for _, p := range []string{"", " ", "22 ", " 22", "0", "022", "+22", "65536", "ssh"} {
		s := startServer(t, hybrid)
		r := verifyWith(t, s, Client{Hostname: "127.0.0.1", Port: p, Kex: []string{hybrid}}, nil)
		wantNoConnection(t, "port "+p, s, 0, r)
		if strings.Contains(r.f.Evidence, "host key") {
			t.Errorf("port %q: evidence %q mentions the host key check", p, r.f.Evidence)
		}
	}
}
